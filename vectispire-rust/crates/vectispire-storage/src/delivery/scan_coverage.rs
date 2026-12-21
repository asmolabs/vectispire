//! What the scan coverage report reads (lot I §2; `vectispire_domain::scan_coverage`): the targets a reader sees,
//! when each scanner last succeeded and last failed on each, and each forge's latest listing against the targets.
//!
//! **One statement per kind, aggregated by the engine**: a target's whole history is folded into ten dates, never
//! handed over scan by scan. Each scanner's success and failure are predicates over the columns every finished
//! scan stores ([`vectispire_domain::scan_coverage::footprint`]), written once here for both engines — `concat`,
//! `coalesce`, `like` and `case` mean the same on each. **Every nullable column is coalesced** before it is
//! tested: a `NULL` predicate under `not` is `NULL` again, and a failure would vanish into it.
//!
//! The visibility is in the statement, as every target list's is (`narrowing`).

use crate::SqlText;
use crate::text;
use crate::{Database, Result, forges as forge_store, narrowing, on};
use std::collections::{BTreeSet, HashMap};
use uuid::Uuid;
use vectispire_domain::forges::discovery::DiscoveryState;
use vectispire_domain::forges::selection;
use vectispire_domain::scan_coverage::{
    ConnectionListing, NamedTarget, Scanner, ScannerSightings, TargetSightings, footprint,
};
use vectispire_domain::target::{
    ScanTarget, TargetKind, image_display_name, redact_url, repository_display_name,
};
use vectispire_domain::target_view::image_reference;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_kernel::instant::Instant;

/// The order the row's columns are read in.
const SCANNERS: [Scanner; 5] = [
    Scanner::Syft,
    Scanner::Grype,
    Scanner::Gitleaks,
    Scanner::Semgrep,
    Scanner::Checkov,
];

/// The predicate true of a finished scan whose row shows `scanner`'s result.
fn succeeded(scanner: Scanner) -> SqlText {
    let print = footprint(scanner);
    let mut either: Vec<SqlText> = print
        .examined
        .iter()
        .map(|kind| {
            text!(
                "concat(',', coalesce(s.examined_types, ''), ',') like '%,{},%'",
                kind.wire_name()
            )
        })
        .collect();
    if print.sbom {
        either.push(SqlText::from("s.sbom is not null"));
    }
    text!("({})", SqlText::joined(either, " or "))
}

/// The predicate true of a finished scan in which `scanner` did not produce and failed: its step among the
/// failures (`step: reason`, joined by ` | `), or the whole scan failed — which observed nothing.
fn failed(scanner: Scanner) -> SqlText {
    let step = footprint(scanner).step;
    text!(
        "(not {} and (s.status = 'failed' or coalesce(s.error, '') like '{step}:%' or coalesce(s.error, '') like '%| {step}:%'))",
        succeeded(scanner),
        step
    )
}

#[derive(sqlx::FromRow)]
struct SightingRow {
    target_id: i64,
    last_scan: Option<time::OffsetDateTime>,
    ok_syft: Option<time::OffsetDateTime>,
    failed_syft: Option<time::OffsetDateTime>,
    ok_grype: Option<time::OffsetDateTime>,
    failed_grype: Option<time::OffsetDateTime>,
    ok_gitleaks: Option<time::OffsetDateTime>,
    failed_gitleaks: Option<time::OffsetDateTime>,
    ok_semgrep: Option<time::OffsetDateTime>,
    failed_semgrep: Option<time::OffsetDateTime>,
    ok_checkov: Option<time::OffsetDateTime>,
    failed_checkov: Option<time::OffsetDateTime>,
}

impl SightingRow {
    fn sightings(&self) -> TargetSightings {
        let pairs = [
            (self.ok_syft, self.failed_syft),
            (self.ok_grype, self.failed_grype),
            (self.ok_gitleaks, self.failed_gitleaks),
            (self.ok_semgrep, self.failed_semgrep),
            (self.ok_checkov, self.failed_checkov),
        ];
        TargetSightings {
            last_scan: self.last_scan.map(Instant::from),
            scanners: SCANNERS
                .iter()
                .zip(pairs)
                .map(|(scanner, (ok, failed))| {
                    (
                        *scanner,
                        ScannerSightings {
                            last_success: ok.map(Instant::from),
                            last_failure: failed.map(Instant::from),
                        },
                    )
                })
                .collect(),
        }
    }
}

/// The statement folding one kind's finished scans per target.
fn sightings_sql(kind: TargetKind, visible: &Visibility) -> SqlText {
    let column = match kind {
        TargetKind::Repository => "repo_id",
        TargetKind::Container => "container_id",
    };
    let mut select = text!(
        "select s.{column} as target_id, max(s.created_at) as last_scan",
        column
    );
    for scanner in SCANNERS {
        let name = scanner.wire_name();
        select.push(text!(
            ",\n max(case when {} then s.created_at end) as ok_{name},\n max(case when {} then s.created_at end) as failed_{name}", succeeded(scanner), failed(scanner), name));
    }
    let narrow = visible.as_filter().map(|targets| {
        let predicate = match kind {
            TargetKind::Repository => narrowing::repositories_in("s.repo_id", targets),
            TargetKind::Container => narrowing::containers_in("s.container_id", targets),
        };
        text!(" and {predicate}", predicate)
    });
    // A container's scan names no repository; a repository's names no image.
    let other = match kind {
        TargetKind::Repository => "",
        TargetKind::Container => " and s.repo_id is null",
    };
    text!(
        "{select}\n from t_scan s where s.status in ('completed', 'failed') and s.{column} is not null{other}{}\n group by s.{column}",
        narrow.unwrap_or_default(),
        select,
        column,
        other
    )
}

/// When each scanner last succeeded and failed, for every target `visible` permits that finished a scan.
pub async fn sightings(
    db: &Database,
    visible: &Visibility,
) -> Result<HashMap<ScanTarget, TargetSightings>> {
    let mut found = HashMap::new();
    if visible.is_empty() {
        return Ok(found);
    }
    for kind in [TargetKind::Repository, TargetKind::Container] {
        let sql = sightings_sql(kind, visible);
        let rows: Vec<SightingRow> = on!(db, |pool, engine| {
            sqlx::query_as(&engine.sql(&sql)).fetch_all(pool).await?
        });
        found.extend(
            rows.iter()
                .map(|row| (ScanTarget::of(kind, row.target_id), row.sightings())),
        );
    }
    Ok(found)
}

/// Every target `visible` permits, repositories then images, each by id, named and located as the lists do.
pub async fn targets(db: &Database, visible: &Visibility) -> Result<Vec<NamedTarget>> {
    if visible.is_empty() {
        return Ok(Vec::new());
    }
    let narrow = |predicate: SqlText| text!(" where {predicate}", predicate);
    let repository_filter = visible
        .as_filter()
        .map(|t| narrow(narrowing::repositories_in("id", t)))
        .unwrap_or_default();
    let container_filter = visible
        .as_filter()
        .map(|t| narrow(narrowing::containers_in("id", t)))
        .unwrap_or_default();
    let repository_sql = text!(
        "select id, name, url from t_repository{repository_filter} order by id",
        repository_filter
    );
    let repositories: Vec<(i64, Option<String>, String)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&repository_sql))
            .fetch_all(pool)
            .await?
    });
    let container_sql = text!(
        "select id, registry, image_name, tag from t_container{container_filter} order by id",
        container_filter
    );
    let containers: Vec<(i64, Option<String>, String, String)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&container_sql))
            .fetch_all(pool)
            .await?
    });
    let mut named: Vec<NamedTarget> = repositories
        .into_iter()
        .map(|(id, name, url)| NamedTarget {
            target: ScanTarget::Repository(RepositoryId(id)),
            name: repository_display_name(name.as_deref(), &url),
            location: redact_url(&url).into_owned(),
        })
        .collect();
    named.extend(
        containers
            .into_iter()
            .map(|(id, registry, image, tag)| NamedTarget {
                target: ScanTarget::Container(ContainerId(id)),
                name: image_display_name(&image, &tag),
                location: image_reference(registry.as_deref(), &image, &tag),
            }),
    );
    Ok(named)
}

/// The connection's latest run that ended — completed, partial or failed.
async fn latest_finished(db: &Database, connection: Uuid) -> Result<Option<i64>> {
    let id: Option<i64> = on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql(
            "select id from t_forge_discovery where connection_id = ? and state in ('completed', 'partial', 'failed')
              order by requested_at desc, id desc limit 1",
        ))
        .bind(connection.to_string())
        .fetch_optional(pool)
        .await?
    });
    Ok(id)
}

/// Whether a run of the connection waits or runs.
async fn in_progress(db: &Database, connection: Uuid) -> Result<bool> {
    let count: i64 = on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql(
            "select count(id) from t_forge_discovery where connection_id = ? and state in ('pending', 'running')",
        ))
        .bind(connection.to_string())
        .fetch_one(pool)
        .await?
    });
    Ok(count > 0)
}

/// Every forge connection with its latest finished listing and, for each repository listed, whether a target
/// files it: one an import from this connection made that still exists, or any target at its clone address.
pub async fn forge_listings(db: &Database) -> Result<Vec<ConnectionListing>> {
    let present = forge_store::present_by_identity(db).await?;
    let existing: BTreeSet<i64> = present.values().flatten().copied().collect();
    let mut listings = Vec::new();
    for connection in forge_store::connections(db).await? {
        let finished = match latest_finished(db, connection.id).await? {
            Some(id) => forge_store::discovery(db, connection.id, id)
                .await?
                .map(|stored| stored.view),
            None => None,
        };
        let repositories = match &finished {
            Some(run)
                if matches!(
                    run.state,
                    DiscoveryState::Completed | DiscoveryState::Partial
                ) =>
            {
                let listed = forge_store::listed_by(db, connection.id, run.id).await?;
                let links = forge_store::import_links(db, connection.id).await?;
                selection::rows(connection.kind, listed, &links, &present)
                    .into_iter()
                    .map(|row| {
                        let filed = !row.present_as.is_empty()
                            || row.imported_targets.iter().any(|id| existing.contains(id));
                        (row.repository, filed)
                    })
                    .collect()
            }
            _ => Vec::new(),
        };
        listings.push(ConnectionListing {
            in_progress: in_progress(db, connection.id).await?,
            connection,
            finished,
            repositories,
        });
    }
    listings.sort_by(|a, b| {
        a.connection
            .name
            .to_lowercase()
            .cmp(&b.connection.name.to_lowercase())
    });
    Ok(listings)
}
