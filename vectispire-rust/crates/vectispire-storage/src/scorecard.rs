//! What a repository's grade and its published badge read — Java's `TargetCatalog` badge token
//! (`t_repository.badge_token`), the open backlog as `IssueAggregateQueries.countForGradingByTarget`
//! groups it, `ScanCatalog.hasScanWithStatus`, and the rows `LicenseGovernanceService.inventoryOf` reads
//! for one repository with the policy in force (`t_license_policy`).

use crate::{Database, Result, on};
use vectispire_domain::issue::TriageStatus;
use vectispire_domain::license_policy::{ComponentRow, LicenceFinding, LicensePolicy, ScanSbom};
use vectispire_domain::scorecard::GradingRow;

/// Scans per `in (…)`: far under every engine's bind-parameter ceiling.
const SCAN_BATCH: usize = 1_000;

/// The repository's badge token: `None` when the repository does not exist, `Some(None)` when nothing
/// is published.
pub async fn badge_token(db: &Database, repository: i64) -> Result<Option<Option<String>>> {
    on!(db, |pool, engine| {
        Ok(
            sqlx::query_scalar(&engine.sql("select badge_token from t_repository where id = ?"))
                .bind(repository)
                .fetch_optional(pool)
                .await?,
        )
    })
}

/// The repository published under this token. An unknown token and a revoked one are the same absence.
pub async fn repository_with_badge(db: &Database, token: &str) -> Result<Option<i64>> {
    on!(db, |pool, engine| {
        Ok(
            sqlx::query_scalar(&engine.sql("select id from t_repository where badge_token = ?"))
                .bind(token)
                .fetch_optional(pool)
                .await?,
        )
    })
}

/// Publishes `token`, or revokes with `None`. A publish only writes over no token, so two people
/// publishing at once keep the first token — and the answer says which (`false`: another was there).
pub async fn set_badge_token(db: &Database, repository: i64, token: Option<&str>) -> Result<bool> {
    on!(db, |pool, engine| {
        let publish = engine
            .sql("update t_repository set badge_token = ? where id = ? and badge_token is null");
        let revoke = engine.sql(
            "update t_repository set badge_token = null where id = ? and badge_token is not null",
        );
        let changed = match token {
            Some(token) => sqlx::query(&publish).bind(token).bind(repository),
            None => sqlx::query(&revoke).bind(repository),
        }
        .execute(pool)
        .await?
        .rows_affected();
        Ok(changed > 0)
    })
}

#[derive(sqlx::FromRow)]
struct CountRow {
    severity: Option<String>,
    kev: i64,
    state: Option<String>,
    count: i64,
}

/// The repository's issues grouped as the grading counts them, a settled triage left out — `not
/// (triage_status in (…))`, as Java writes it, so a status no version knows still counts, and a row with
/// no status at all is left out on both engines, as Java's clause leaves it.
pub async fn grading_rows(db: &Database, repository: i64) -> Result<Vec<GradingRow>> {
    let settled: Vec<&str> = TriageStatus::ALL
        .iter()
        .filter(|status| status.is_settled())
        .map(|status| status.wire_name())
        .collect();
    let rows: Vec<CountRow> = on!(db, |pool, engine| {
        let text = format!(
            "select severity, {} as kev, state, {} as count from t_issue
              where repo_id = ? and not (triage_status in ({}))
              group by repo_id, container_id, severity, is_kev, state",
            engine.flag("is_kev"),
            engine.as_bigint("count(id)"),
            vec!["?"; settled.len()].join(", ")
        );
        let sql = engine.sql(&text);
        let mut query = sqlx::query_as::<_, CountRow>(&sql).bind(repository);
        for status in &settled {
            query = query.bind(*status);
        }
        query.fetch_all(pool).await?
    });
    Ok(rows
        .into_iter()
        .map(|row| GradingRow {
            severity: row.severity,
            kev: crate::flag(row.kev),
            state: row.state,
            count: u64::try_from(row.count).unwrap_or_default(),
        })
        .collect())
}

/// Whether the repository holds a completed scan — the condition for a grade at all.
pub async fn has_completed_scan(db: &Database, repository: i64) -> Result<bool> {
    on!(db, |pool, engine| {
        let found: Option<i64> = sqlx::query_scalar(&engine.sql(&format!(
            "select {} from t_scan where repo_id = ? and upper(status) = upper(?) limit 1",
            engine.as_bigint("1")
        )))
        .bind(repository)
        .bind("completed")
        .fetch_optional(pool)
        .await?;
        Ok(found.is_some())
    })
}

/// The policy in force: the row, or the default when there is none.
pub async fn license_policy(db: &Database) -> Result<LicensePolicy> {
    let row: Option<(Option<String>, Option<String>, Option<String>)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(
            "select disallowed_categories, allowed_licenses, disallowed_licenses from t_license_policy where id = 1",
        ))
        .fetch_optional(pool)
        .await?
    });
    Ok(row.map_or_else(
        LicensePolicy::default,
        |(categories, allowed, disallowed)| {
            LicensePolicy::stored(
                categories.as_deref(),
                allowed.as_deref(),
                disallowed.as_deref(),
            )
        },
    ))
}

/// What the repository's licence inventory is read from: its scans with their SBOMs, their component
/// rows in scan and row order, and their licence findings.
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
}

/// The rows of every scan naming the repository.
pub async fn licence_rows(db: &Database, repository: i64) -> Result<LicenceRows> {
    let scans: Vec<ScanRow> = on!(db, |pool, engine| {
        sqlx::query_as(
            &engine.sql("select id, repo_id, container_id, sbom from t_scan where repo_id = ?"),
        )
        .bind(repository)
        .fetch_all(pool)
        .await?
    });
    let ids: Vec<i64> = scans.iter().map(|scan| scan.id).collect();
    let mut rows = LicenceRows {
        scans: scans
            .into_iter()
            .map(|scan| ScanSbom {
                id: scan.id,
                repo_id: scan.repo_id,
                container_id: scan.container_id,
                sbom: scan.sbom,
            })
            .collect(),
        ..LicenceRows::default()
    };
    // The batches go in id order, each ordered by scan and row: the rows come in scan and row order.
    let mut sorted = ids;
    sorted.sort_unstable();
    for batch in sorted.chunks(SCAN_BATCH) {
        // `chunks` yields no empty batch: no `in ()` reaches an engine.
        let marks = vec!["?"; batch.len()].join(", ");
        let components: Vec<ComponentNameRow> = on!(db, |pool, engine| {
            let text = format!(
                "select scan_id, name, version, origin, scanned_version, declared_license from t_component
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
                origin: c.origin,
                scanned_version: c.scanned_version,
                declared_license: c.declared_license,
            }));
        let findings: Vec<FindingRow> = on!(db, |pool, engine| {
            let text = format!(
                "select id, scan_id, identifier, package_name, package_version from t_finding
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
            }));
    }
    Ok(rows)
}
