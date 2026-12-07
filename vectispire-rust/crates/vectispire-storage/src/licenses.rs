//! What the licence inventory is read from — the scans with their SBOMs, their component rows, their
//! licence findings (`LicenseGovernanceService.inventoryOf`) — the targets' names, and the policy's row
//! (`t_license_policy`).
//!
//! **Narrowed in the statement**: a reader's inventory is read from the scans attributed to the targets
//! they see — the repository when the scan names one, else the image — written as integer literals
//! (`narrowing::targets_in`), never filtered after reading the estate's SBOMs.

use crate::narrowing::targets_in;
use crate::{Database, Engine, Result, on};
use vectispire_domain::instant::Instant;
use vectispire_domain::license_inventory::TargetNames;
use vectispire_domain::license_policy::{ComponentRow, LicenceFinding, ScanSbom};
use vectispire_domain::visibility::Visibility;

/// Scans per `in (…)`: far under every engine's bind-parameter ceiling.
const SCAN_BATCH: usize = 1_000;

/// Which scans an inventory is read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scans {
    /// Every scan naming the repository.
    Repository(i64),
    /// Every scan naming the image — **its SBOM only when the scan names no repository**: such a scan is
    /// the repository's, though its components and findings stay in the image's read, as in Java.
    Container(i64),
    /// The scans attributed to the targets the reader sees; every scan, those of no target included, for
    /// a reader of the whole estate.
    Visible(Visibility),
}

/// What an inventory is read from: the scans with their SBOMs, their component rows in scan and row
/// order, and their licence findings.
#[derive(Debug, Default)]
pub struct LicenceRows {
    pub scans: Vec<ScanSbom>,
    pub components: Vec<ComponentRow>,
    pub findings: Vec<LicenceFinding>,
}

#[derive(sqlx::FromRow)]
struct ScanRow {
    id: i64,
    repo_id: Option<i64>,
    container_id: Option<i64>,
    sbom: Option<String>,
}

#[derive(sqlx::FromRow)]
struct ComponentNameRow {
    scan_id: Option<i64>,
    name: Option<String>,
    version: Option<String>,
    purl: Option<String>,
    origin: Option<String>,
    scanned_version: Option<String>,
    declared_license: Option<String>,
}

#[derive(sqlx::FromRow)]
struct FindingRow {
    id: i64,
    scan_id: Option<i64>,
    identifier: Option<String>,
    package_name: Option<String>,
    package_version: Option<String>,
    purl: Option<String>,
}

/// The scans' predicate: a bound id, or the reader's targets as literals.
fn condition(scans: &Scans) -> (String, Option<i64>) {
    match scans {
        Scans::Repository(id) => ("repo_id = ?".to_owned(), Some(*id)),
        Scans::Container(id) => ("container_id = ?".to_owned(), Some(*id)),
        Scans::Visible(Visibility::Everything) => ("1 = 1".to_owned(), None),
        Scans::Visible(Visibility::Only(targets)) => {
            (targets_in("repo_id", "container_id", targets), None)
        }
    }
}

/// The rows of the scans `scans` names.
pub async fn rows(db: &Database, scans: Scans) -> Result<LicenceRows> {
    let (predicate, bound) = condition(&scans);
    let read: Vec<ScanRow> = on!(db, |pool, engine| {
        let text = format!("select id, repo_id, container_id, sbom from t_scan where {predicate}");
        let sql = engine.sql(&text);
        let mut query = sqlx::query_as(&sql);
        if let Some(id) = bound {
            query = query.bind(id);
        }
        query.fetch_all(pool).await?
    });
    let reads_repository_sboms = !matches!(scans, Scans::Container(_));
    let mut ids: Vec<i64> = read.iter().map(|scan| scan.id).collect();
    let mut rows = LicenceRows {
        scans: read
            .into_iter()
            .map(|scan| ScanSbom {
                id: scan.id,
                sbom: scan
                    .sbom
                    .filter(|_| reads_repository_sboms || scan.repo_id.is_none()),
                repo_id: scan.repo_id,
                container_id: scan.container_id,
            })
            .collect(),
        ..LicenceRows::default()
    };
    // The batches go in id order, each ordered by scan and row: the rows come in scan and row order.
    ids.sort_unstable();
    for batch in ids.chunks(SCAN_BATCH) {
        // `chunks` yields no empty batch: no `in ()` reaches an engine.
        let marks = vec!["?"; batch.len()].join(", ");
        let components: Vec<ComponentNameRow> = on!(db, |pool, engine| {
            let text = format!(
                "select scan_id, name, version, purl, origin, scanned_version, declared_license from t_component
                  where scan_id in ({marks}) order by scan_id, id"
            );
            let sql = engine.sql(&text);
            let mut query = sqlx::query_as::<_, ComponentNameRow>(&sql);
            for id in batch {
                query = query.bind(*id);
            }
            query.fetch_all(pool).await?
        });
        rows.components
            .extend(components.into_iter().map(|c| ComponentRow {
                scan_id: c.scan_id,
                name: c.name,
                version: c.version,
                purl: c.purl,
                origin: c.origin,
                scanned_version: c.scanned_version,
                declared_license: c.declared_license,
            }));
        let findings: Vec<FindingRow> = on!(db, |pool, engine| {
            let text = format!(
                "select id, scan_id, identifier, package_name, package_version, purl from t_finding
                  where scan_id in ({marks}) and (lower(type) = 'license' or lower(source) like '%license%')"
            );
            let sql = engine.sql(&text);
            let mut query = sqlx::query_as::<_, FindingRow>(&sql);
            for id in batch {
                query = query.bind(*id);
            }
            query.fetch_all(pool).await?
        });
        rows.findings
            .extend(findings.into_iter().map(|f| LicenceFinding {
                id: f.id,
                scan_id: f.scan_id,
                identifier: f.identifier,
                package_name: f.package_name,
                package_version: f.package_version,
                purl: f.purl,
            }));
    }
    Ok(rows)
}

/// Every target's name of the moment: a repository's, an image's `name:tag`.
pub async fn target_names(db: &Database) -> Result<TargetNames> {
    let repositories: Vec<(i64, String)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql("select id, name from t_repository"))
            .fetch_all(pool)
            .await?
    });
    let containers: Vec<(i64, String, String)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql("select id, image_name, tag from t_container"))
            .fetch_all(pool)
            .await?
    });
    Ok(TargetNames {
        repositories: repositories.into_iter().collect(),
        containers: containers
            .into_iter()
            .map(|(id, image, tag)| (id, format!("{image}:{tag}")))
            .collect(),
    })
}

/// Stores the policy's row (the one row, id 1): its three columns as written.
pub async fn save_policy(
    db: &Database,
    categories: &str,
    allowed: &str,
    disallowed: &str,
    now: Instant,
) -> Result<()> {
    on!(db, |pool, engine| {
        let upsert = match engine {
            Engine::MySql => {
                "insert into t_license_policy (id, disallowed_categories, allowed_licenses, disallowed_licenses, updated_at)
                 values (1, ?, ?, ?, ?)
                 on duplicate key update disallowed_categories = values(disallowed_categories),
                    allowed_licenses = values(allowed_licenses), disallowed_licenses = values(disallowed_licenses),
                    updated_at = values(updated_at)"
            }
            Engine::Postgres => {
                "insert into t_license_policy (id, disallowed_categories, allowed_licenses, disallowed_licenses, updated_at)
                 values (1, $1, $2, $3, $4)
                 on conflict (id) do update set disallowed_categories = excluded.disallowed_categories,
                    allowed_licenses = excluded.allowed_licenses, disallowed_licenses = excluded.disallowed_licenses,
                    updated_at = excluded.updated_at"
            }
        };
        sqlx::query(upsert)
            .bind(categories)
            .bind(allowed)
            .bind(disallowed)
            .bind(now.offset_date_time())
            .execute(pool)
            .await?;
        Ok(())
    })
}
