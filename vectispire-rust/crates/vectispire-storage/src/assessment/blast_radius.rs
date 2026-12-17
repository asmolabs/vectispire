//! The findings a blast radius is drawn from, and the packages' reach — Java's `FindingGraphQueries.forGraph`
//! and `packageImpacts`, **narrowed to the caller's targets in the statement**: the filter that scopes the
//! read is the filter that authorises it.

use crate::narrowing::targets_in;
use crate::{Database, Result, on};
use vectispire_domain::blast_radius::{GraphQuery, GraphRow, MAX_FINDINGS, PackageImpact};
use vectispire_domain::target_names::TargetNames;
use vectispire_domain::visibility::Visibility;

#[derive(sqlx::FromRow)]
struct Row {
    scan_id: i64,
    repo_id: Option<i64>,
    container_id: Option<i64>,
    branch: Option<String>,
    tag: Option<String>,
    package_name: String,
    package_version: Option<String>,
    purl: Option<String>,
    identifier: Option<String>,
    file_path: Option<String>,
    direct: Option<i64>,
    cvss_score: Option<f64>,
}

#[derive(sqlx::FromRow)]
struct Impact {
    package_name: String,
    any_purl: Option<String>,
    repositories: i64,
    containers: i64,
    direct: i64,
    total: i64,
    cves: i64,
    max_cvss: Option<f64>,
}

fn narrowed(visible: &Visibility) -> String {
    visible.as_filter().map_or_else(
        || "1 = 1".to_owned(),
        |targets| targets_in("s.repo_id", "s.container_id", targets),
    )
}

/// A finding with a package — a secret is never a graph node — matching the query, at most one past
/// [`MAX_FINDINGS`], by scan then finding.
pub async fn rows(
    db: &Database,
    query: &GraphQuery,
    visible: &Visibility,
    names: &TargetNames,
) -> Result<Vec<GraphRow>> {
    if visible.is_empty() {
        return Ok(Vec::new());
    }
    let matching = match query {
        GraphQuery::Everything => "",
        // Exact, case aside: a substring would answer CVE-2021-4 with every identifier containing it.
        GraphQuery::Cve(_) => "and lower(f.identifier) = ?",
        GraphQuery::Package(_) => "and (lower(f.package_name) like ? or lower(f.purl) like ?)",
    };
    let text = format!(
        "select f.scan_id, s.repo_id, s.container_id, s.branch, c.tag, f.package_name, f.package_version, f.purl,
                f.identifier, f.file_path, {{direct}} as direct, f.cvss_score
           from t_finding f
           join t_scan s on s.id = f.scan_id
           left join t_container c on c.id = s.container_id
          where f.package_name is not null and trim(f.package_name) <> ''
            and (f.type is null or lower(f.type) <> 'secret')
            {matching} and {}
          order by f.scan_id, f.id
          limit {}",
        narrowed(visible),
        MAX_FINDINGS + 1
    );
    let rows: Vec<Row> = on!(db, |pool, engine| {
        let sql = text.replace("{direct}", &engine.flag("f.is_direct_dependency"));
        let sql = engine.sql(&sql);
        let mut statement = sqlx::query_as::<_, Row>(&sql);
        match query {
            GraphQuery::Everything => {}
            GraphQuery::Cve(id) => statement = statement.bind(id),
            GraphQuery::Package(term) => {
                let pattern = term.contains_pattern();
                statement = statement.bind(pattern.clone()).bind(pattern);
            }
        }
        statement.fetch_all(pool).await?
    });
    Ok(rows
        .into_iter()
        .map(|row| GraphRow {
            target_name: match (row.repo_id, row.container_id) {
                (Some(id), _) => names.repositories.get(&id).cloned(),
                (None, Some(id)) => names.containers.get(&id).cloned(),
                (None, None) => None,
            },
            scan_id: row.scan_id,
            repository_id: row.repo_id,
            container_id: row.container_id,
            branch: row.branch,
            tag: row.tag,
            package_name: row.package_name,
            package_version: row.package_version,
            purl: row.purl,
            identifier: row.identifier,
            file_path: row.file_path,
            // A null column is "not direct", as Java's `Boolean.TRUE.equals`.
            direct: row.direct.is_some_and(crate::flag),
            cvss: row.cvss_score,
        })
        .collect())
}

/// Each package's reach over the findings the caller may see, grouped by the database: distinct targets —
/// a repository, or an image scanned without one — not scans, direct uses, distinct CVEs, the highest CVSS.
pub async fn impacts(db: &Database, visible: &Visibility) -> Result<Vec<PackageImpact>> {
    if visible.is_empty() {
        return Ok(Vec::new());
    }
    let text = format!(
        "select f.package_name,
                min(f.purl) as any_purl,
                {{repositories}} as repositories,
                {{containers}} as containers,
                {{direct}} as direct,
                {{total}} as total,
                {{cves}} as cves,
                max(f.cvss_score) as max_cvss
           from t_finding f
           join t_scan s on s.id = f.scan_id
          where f.package_name is not null and trim(f.package_name) <> '' and {}
          group by f.package_name",
        narrowed(visible)
    );
    let rows: Vec<Impact> = on!(db, |pool, engine| {
        let direct_flag = engine.flag("f.is_direct_dependency");
        let sql = text
            .replace("{repositories}", &engine.as_bigint("count(distinct s.repo_id)"))
            .replace(
                "{containers}",
                &engine.as_bigint("count(distinct case when s.repo_id is null then s.container_id end)"),
            )
            .replace(
                "{direct}",
                &engine.as_bigint(&format!("coalesce(sum(case when {direct_flag} = 1 then 1 else 0 end), 0)")),
            )
            .replace("{total}", &engine.as_bigint("count(f.id)"))
            .replace(
                "{cves}",
                &engine.as_bigint("count(distinct case when lower(f.identifier) like 'cve-%' then f.identifier end)"),
            );
        sqlx::query_as::<_, Impact>(&engine.sql(&sql))
            .fetch_all(pool)
            .await?
    });
    Ok(rows
        .into_iter()
        .map(|row| PackageImpact {
            package_name: row.package_name,
            any_purl: row.any_purl,
            distinct_targets: usize::try_from(row.repositories + row.containers).unwrap_or(0),
            direct: usize::try_from(row.direct).unwrap_or(0),
            transitive: usize::try_from(row.total - row.direct).unwrap_or(0),
            distinct_cves: usize::try_from(row.cves).unwrap_or(0),
            max_cvss: row.max_cvss,
        })
        .collect())
}
