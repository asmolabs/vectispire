//! The component inventory searched by name — Java's `ComponentRepository.search` and `versionsOf` as
//! `InventoryQueryService` asks them, **narrowed to the caller's targets in the statement**: Java read the
//! estate and filtered after the cap, so a restricted reader's answer came back short of what they could see.

use crate::SqlText;
use crate::narrowing::targets_in;
use crate::text;
use crate::{Database, Result, on};
use vectispire_domain::component_search::{ComponentQuery, ComponentRow, MAX_ROWS, SearchTerm};
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::instant::Instant;

#[derive(sqlx::FromRow)]
struct Row {
    name: String,
    version: Option<String>,
    purl: Option<String>,
    kind: Option<String>,
    direct: Option<i64>,
    repo_id: Option<i64>,
    container_id: Option<i64>,
    scan_id: i64,
    scan_created_at: Option<time::OffsetDateTime>,
    origin: Option<String>,
    scanned_version: Option<String>,
    branch: Option<String>,
    project_version: Option<String>,
}

fn narrowed(visible: &Visibility) -> SqlText {
    visible.as_filter().map_or_else(
        || SqlText::from("1 = 1"),
        |targets| targets_in("c.repo_id", "c.container_id", targets),
    )
}

/// The occurrences of a component the caller may see, newest scan first then by name — one past
/// [`MAX_ROWS`], so a cut is known. A scan gone takes its rows with it (the join).
pub async fn search(
    db: &Database,
    query: &ComponentQuery,
    visible: &Visibility,
) -> Result<Vec<ComponentRow>> {
    if visible.is_empty() {
        return Ok(Vec::new());
    }
    let pattern = query.name.contains_pattern();
    let version_clause = if query.version.is_some() {
        "and c.version = ?"
    } else {
        ""
    };
    let narrowed = narrowed(visible);
    let rows: Vec<Row> = on!(db, |pool, engine| {
        let sql = text!(
        "select c.name, c.version, c.purl, c.type as kind, {flag} as direct, c.repo_id, c.container_id,
                c.scan_id, c.scan_created_at, c.origin, c.scanned_version, s.branch, s.version as project_version
           from t_component c
           join t_scan s on s.id = c.scan_id
          where (lower(c.name) like ? or lower(c.purl) like ?) {version_clause} and {narrowed}
          order by c.scan_created_at desc, c.name asc, c.id asc
          limit {}", MAX_ROWS + 1, flag = engine.flag("c.is_direct"), version_clause, narrowed);
        let sql = engine.sql(&sql);
        let mut statement = sqlx::query_as::<_, Row>(&sql).bind(&pattern).bind(&pattern);
        if let Some(version) = &query.version {
            statement = statement.bind(version);
        }
        statement.fetch_all(pool).await?
    });
    Ok(rows
        .into_iter()
        .map(|row| ComponentRow {
            name: row.name,
            version: row.version,
            purl: row.purl,
            kind: row.kind,
            direct: row.direct.map(crate::flag),
            repository_id: row.repo_id,
            container_id: row.container_id,
            scan_id: row.scan_id,
            scanned_at: row.scan_created_at.map(Instant::from),
            origin: row.origin,
            scanned_version: row.scanned_version,
            branch: row.branch,
            project_version: row.project_version,
        })
        .collect())
}

/// The distinct versions of a component the caller may see, highest first in the column's order, at most
/// [`MAX_ROWS`]. Distinct by version — Java capped (version, target) rows, so a version present on many
/// targets crowded others out.
pub async fn versions(
    db: &Database,
    name: &SearchTerm,
    visible: &Visibility,
) -> Result<Vec<String>> {
    if visible.is_empty() {
        return Ok(Vec::new());
    }
    let pattern = name.contains_pattern();
    let text = text!(
        "select distinct c.version from t_component c
          where (lower(c.name) like ? or lower(c.purl) like ?) and c.version is not null and {}
          order by c.version desc
          limit {MAX_ROWS}",
        narrowed(visible),
        MAX_ROWS
    );
    on!(db, |pool, engine| {
        Ok(sqlx::query_scalar(&engine.sql(&text))
            .bind(&pattern)
            .bind(&pattern)
            .fetch_all(pool)
            .await?)
    })
}

/// The targets the caller sees — every repository and image for a reader who sees everything.
pub async fn visible_targets(
    db: &Database,
    visible: &Visibility,
) -> Result<std::collections::BTreeSet<vectispire_domain::target::ScanTarget>> {
    use vectispire_domain::target::ScanTarget;
    use vectispire_kernel::ids::{ContainerId, RepositoryId};
    if let Some(targets) = visible.as_filter() {
        return Ok(targets.clone());
    }
    let repositories: Vec<i64> = on!(db, |pool, _engine| {
        sqlx::query_scalar("select id from t_repository")
            .fetch_all(pool)
            .await?
    });
    let containers: Vec<i64> = on!(db, |pool, _engine| {
        sqlx::query_scalar("select id from t_container")
            .fetch_all(pool)
            .await?
    });
    Ok(repositories
        .into_iter()
        .map(|id| ScanTarget::Repository(RepositoryId(id)))
        .chain(
            containers
                .into_iter()
                .map(|id| ScanTarget::Container(ContainerId(id))),
        )
        .collect())
}

/// A package an open issue names: its repository or image, its name and version.
type PackageRow = (Option<i64>, Option<i64>, String, Option<String>);

/// The packages an open vulnerability names, on the targets the caller sees: what makes a component in
/// the inventory "vulnerable" — on the target that carries it, not anywhere.
pub async fn vulnerable_packages(
    db: &Database,
    visible: &Visibility,
) -> Result<std::collections::HashSet<vectispire_domain::component_search::VulnerableOn>> {
    use vectispire_domain::target::ScanTarget;
    if visible.is_empty() {
        return Ok(std::collections::HashSet::new());
    }
    let text = text!(
        "select distinct c.repo_id, c.container_id, c.package_name, c.package_version from t_issue c
          where c.state = 'open' and c.type = 'vulnerability'
            and c.package_name is not null and {}", narrowed(visible));
    let rows: Vec<PackageRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&text)).fetch_all(pool).await?
    });
    Ok(rows
        .into_iter()
        .filter_map(|(repository, container, name, version)| {
            ScanTarget::of_columns(repository, container).map(|target| (target, name, version))
        })
        .collect())
}
