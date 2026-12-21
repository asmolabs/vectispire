//! A scan's side of an SBOM comparison — its target, project version, SBOM, component rows and findings —
//! and a target's two newest scans (Java's `ScanCatalog.scan`, `recentIds`, `findings` and
//! `ComponentRepository.findByScanId`, as `SbomDiffService` asks them).

use crate::text;
use crate::{Database, Result, on};
use vectispire_domain::sbom_diff::{ComponentRow, FindingRow, ScanSide};
use vectispire_domain::target::ScanTarget;

#[derive(sqlx::FromRow)]
struct ScanRow {
    version: Option<String>,
    sbom: Option<String>,
}

#[derive(sqlx::FromRow)]
struct Component {
    name: String,
    version: Option<String>,
    purl: Option<String>,
    kind: Option<String>,
    direct: Option<i64>,
    scanned_version: Option<String>,
    declared_license: Option<String>,
}

#[derive(sqlx::FromRow)]
struct Finding {
    kind: String,
    identifier: Option<String>,
    severity: Option<String>,
    package_name: Option<String>,
    package_version: Option<String>,
    file_path: Option<String>,
}

/// The target a scan belongs to, or `None` when the scan does not exist; `Some(None)` for a scan naming
/// neither column.
pub async fn target_of(db: &Database, scan_id: i64) -> Result<Option<Option<ScanTarget>>> {
    let row: Option<(Option<i64>, Option<i64>)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql("select repo_id, container_id from t_scan where id = ?"))
            .bind(scan_id)
            .fetch_optional(pool)
            .await?
    });
    Ok(row.map(|(repository, container)| ScanTarget::of_columns(repository, container)))
}

/// One side of the comparison, or `None` when the scan is gone.
pub async fn side(db: &Database, scan_id: i64) -> Result<Option<ScanSide>> {
    let scan: Option<ScanRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql("select version, sbom from t_scan where id = ?"))
            .bind(scan_id)
            .fetch_optional(pool)
            .await?
    });
    let Some(scan) = scan else { return Ok(None) };
    let components: Vec<Component> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&text!(
            "select name, version, purl, type as kind, {} as direct, scanned_version, declared_license
               from t_component where scan_id = ? order by id", engine.flag("is_direct"))))
        .bind(scan_id)
        .fetch_all(pool)
        .await?
    });
    let findings: Vec<Finding> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(
            "select type as kind, identifier, severity, package_name, package_version, file_path
               from t_finding where scan_id = ? order by id",
        ))
        .bind(scan_id)
        .fetch_all(pool)
        .await?
    });
    Ok(Some(ScanSide {
        id: scan_id,
        version: scan.version,
        sbom: scan.sbom,
        components: components
            .into_iter()
            .map(|c| ComponentRow {
                name: c.name,
                version: c.version,
                purl: c.purl,
                kind: c.kind,
                direct: c.direct.map(crate::flag),
                scanned_version: c.scanned_version,
                declared_license: c.declared_license,
            })
            .collect(),
        findings: findings
            .into_iter()
            .map(|f| FindingRow {
                kind: f.kind.into(),
                identifier: f.identifier,
                severity: f.severity.map(Into::into),
                package_name: f.package_name,
                package_version: f.package_version,
                file_path: f.file_path,
            })
            .collect(),
    }))
}

/// The target's two newest scans, newest first.
pub async fn newest_two(db: &Database, target: ScanTarget) -> Result<Vec<i64>> {
    let (column, id) = match target {
        ScanTarget::Repository(id) => ("repo_id", id.0),
        ScanTarget::Container(id) => ("container_id", id.0),
    };
    // A container's scan names no repository; a repository's may name an image too (a scan of both).
    let extra = if column == "container_id" {
        " and repo_id is null"
    } else {
        ""
    };
    on!(db, |pool, engine| {
        Ok(sqlx::query_scalar(&engine.sql(&text!(
            "select id from t_scan where {column} = ?{extra} order by created_at desc, id desc limit 2"
        , column, extra)))
        .bind(id)
        .fetch_all(pool)
        .await?)
    })
}
