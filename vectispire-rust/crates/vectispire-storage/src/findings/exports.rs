//! The reads the exported documents are built from — Java's `ExportQueryService` and the generators'
//! reads through `IssueCatalog`, `ScanCatalog`, `ComponentCatalog` and `SolutionQueryService`.
//!
//! **An aggregate is narrowed in the statement** — [`cve_issues`] takes the caller's visibility and
//! cannot be called without one: the estate's CVEs, read whole and filtered afterwards, is how an
//! aggregate export once handed a restricted reader every identifier, package and version it had not
//! been given. **Rows come back by id**, the order Java's unsorted reads return on MySQL.

use crate::SqlText;
use crate::narrowing::targets_in;
use crate::text;
use crate::{Database, Result, flag, on};
use std::collections::{BTreeSet, HashMap};
use vectispire_domain::exports::cyclonedx::{ListedComponent, NewestScan};
use vectispire_domain::exports::exportable::IssueRecord;
use vectispire_domain::exports::{FindingRecord, MAX_EXPORTED};
use vectispire_domain::inventory::completion::Origin;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_kernel::instant::Instant;

const ISSUE_COLUMNS: &str = "i.id, i.repo_id, i.container_id, i.fingerprint, i.type, i.identifier, i.severity, i.cvss_score,
     i.epss_score, i.package_name, i.package_version, i.purl, i.file_path, i.line, i.fix_state, i.fix_versions,
     i.link, i.description, i.state, i.triage_status, i.triage_justification, i.triage_comment, i.triaged_by,
     i.triaged_at, i.triage_expires_at, i.first_seen_at, i.last_seen_at, i.times_seen, i.triage_rule_id";

fn select_issues(engine: crate::Engine) -> SqlText {
    text!(
        "select {ISSUE_COLUMNS}, {} as is_kev, {} as is_direct_dependency from t_issue i",
        engine.flag("i.is_kev"),
        engine.flag("i.is_direct_dependency"),
        ISSUE_COLUMNS
    )
}

#[derive(sqlx::FromRow)]
struct IssueRow {
    id: i64,
    repo_id: Option<i64>,
    container_id: Option<i64>,
    fingerprint: String,
    #[sqlx(rename = "type")]
    kind: String,
    identifier: Option<String>,
    severity: Option<String>,
    cvss_score: Option<f64>,
    epss_score: Option<f64>,
    is_kev: i64,
    package_name: Option<String>,
    package_version: Option<String>,
    purl: Option<String>,
    is_direct_dependency: Option<i64>,
    file_path: Option<String>,
    line: Option<i32>,
    fix_state: Option<String>,
    fix_versions: Option<String>,
    link: Option<String>,
    description: Option<String>,
    state: String,
    triage_status: String,
    triage_justification: Option<String>,
    triage_comment: Option<String>,
    triaged_by: Option<String>,
    triaged_at: Option<time::OffsetDateTime>,
    triage_expires_at: Option<time::OffsetDateTime>,
    first_seen_at: time::OffsetDateTime,
    last_seen_at: time::OffsetDateTime,
    times_seen: i32,
    triage_rule_id: Option<i64>,
}

impl From<IssueRow> for IssueRecord {
    fn from(r: IssueRow) -> Self {
        Self {
            id: r.id,
            repo_id: r.repo_id,
            container_id: r.container_id,
            fingerprint: r.fingerprint,
            kind: r.kind,
            identifier: r.identifier,
            severity: r.severity,
            cvss_score: r.cvss_score,
            epss_score: r.epss_score,
            is_kev: flag(r.is_kev),
            package_name: r.package_name,
            package_version: r.package_version,
            purl: r.purl,
            is_direct_dependency: r.is_direct_dependency.map(flag),
            file_path: r.file_path,
            line: r.line,
            fix_state: r.fix_state,
            fix_versions: r.fix_versions,
            link: r.link,
            description: r.description,
            state: r.state,
            triage_status: r.triage_status,
            triage_justification: r.triage_justification,
            triage_comment: r.triage_comment,
            triaged_by: r.triaged_by,
            triaged_at: r.triaged_at.map(Instant::from),
            triage_expires_at: r.triage_expires_at.map(Instant::from),
            first_seen_at: r.first_seen_at.into(),
            last_seen_at: r.last_seen_at.into(),
            times_seen: r.times_seen,
            triage_rule_id: r.triage_rule_id,
        }
    }
}

/// One target's backlog, at most [`MAX_EXPORTED`] issues — in one triage state (`state`, compared as the
/// column compares) or in all of them. The route has refused a target the caller may not see.
pub async fn target_issues(
    db: &Database,
    target: ScanTarget,
    state: Option<&str>,
) -> Result<Vec<IssueRecord>> {
    let column = match target {
        ScanTarget::Repository(_) => "i.repo_id",
        ScanTarget::Container(_) => "i.container_id",
    };
    let rows: Vec<IssueRow> = on!(db, |pool, engine| {
        let state_clause = if state.is_some() {
            " and i.state = ?"
        } else {
            ""
        };
        let sql = text!(
            "{} where {column} = ?{state_clause} order by i.id limit ?",
            select_issues(engine),
            column,
            state_clause
        );
        let sql = engine.sql(&sql);
        let mut query = sqlx::query_as::<_, IssueRow>(&sql).bind(target.id());
        if let Some(state) = state {
            query = query.bind(state);
        }
        query.bind(MAX_EXPORTED).fetch_all(pool).await?
    });
    Ok(rows.into_iter().map(IssueRecord::from).collect())
}

/// The issues carrying a CVE identifier (`upper(identifier) like 'CVE-%'`) **among the targets
/// `visible` permits** — the one read every aggregate document is built from.
pub async fn cve_issues(db: &Database, visible: &Visibility) -> Result<Vec<IssueRecord>> {
    let narrowing = visible
        .as_filter()
        .map(|targets| {
            text!(
                " and {}",
                targets_in("i.repo_id", "i.container_id", targets)
            )
        })
        .unwrap_or_default();
    let rows: Vec<IssueRow> = on!(db, |pool, engine| {
        let sql = text!(
            "{} where upper(i.identifier) like 'CVE-%'{narrowing} order by i.id",
            select_issues(engine),
            narrowing
        );
        sqlx::query_as::<_, IssueRow>(&engine.sql(&sql))
            .fetch_all(pool)
            .await?
    });
    Ok(rows.into_iter().map(IssueRecord::from).collect())
}

/// The first issue carrying `identifier` (compared as the column compares — case aside on MySQL) of a
/// scan's repository, or of its image when it names one — how a scan's CycloneDX document finds the
/// triage of a finding. `None` for a scan naming neither.
pub async fn issue_of_scan_target(
    db: &Database,
    identifier: &str,
    repository: Option<i64>,
    container: Option<i64>,
) -> Result<Option<IssueRecord>> {
    let mut either = Vec::with_capacity(2);
    if repository.is_some() {
        either.push("i.repo_id = ?");
    }
    if container.is_some() {
        either.push("i.container_id = ?");
    }
    if either.is_empty() {
        return Ok(None);
    }
    let row: Option<IssueRow> = on!(db, |pool, engine| {
        let sql = text!(
            "{} where i.identifier = ? and ({}) order by i.id limit 1",
            select_issues(engine),
            SqlText::joined(&either, " or ")
        );
        let sql = engine.sql(&sql);
        let mut query = sqlx::query_as::<_, IssueRow>(&sql).bind(identifier);
        for id in [repository, container].into_iter().flatten() {
            query = query.bind(id);
        }
        query.fetch_optional(pool).await?
    });
    Ok(row.map(IssueRecord::from))
}

#[derive(sqlx::FromRow)]
struct FindingRow {
    id: i64,
    identifier: Option<String>,
    package_name: Option<String>,
    package_version: Option<String>,
    purl: Option<String>,
    severity: Option<String>,
    cvss_score: Option<f64>,
    description: Option<String>,
    fix_versions: Option<String>,
}

/// Every finding of a scan, by id. The route has refused a scan the caller may not see.
pub async fn scan_findings(db: &Database, scan_id: i64) -> Result<Vec<FindingRecord>> {
    let rows: Vec<FindingRow> = on!(db, |pool, engine| {
        sqlx::query_as::<_, FindingRow>(&engine.sql(
            "select id, identifier, package_name, package_version, purl, severity, cvss_score, description, fix_versions
               from t_finding where scan_id = ? order by id",
        ))
        .bind(scan_id)
        .fetch_all(pool)
        .await?
    });
    Ok(rows
        .into_iter()
        .map(|r| FindingRecord {
            id: r.id,
            identifier: r.identifier,
            package_name: r.package_name,
            package_version: r.package_version,
            purl: r.purl,
            severity: r.severity,
            cvss_score: r.cvss_score,
            description: r.description,
            fix_versions: r.fix_versions,
        })
        .collect())
}

/// A project's name and every target filed in it now, visible or not — what `partial` is measured
/// against. `None` for a project that does not exist.
pub async fn project(db: &Database, id: i64) -> Result<Option<(String, BTreeSet<ScanTarget>)>> {
    let found: Option<(String, Vec<i64>, Vec<i64>)> = on!(db, |pool, engine| {
        let name: Option<String> =
            sqlx::query_scalar(&engine.sql("select name from t_project where id = ?"))
                .bind(id)
                .fetch_optional(pool)
                .await?;
        match name {
            None => None,
            Some(name) => {
                let repositories: Vec<i64> = sqlx::query_scalar(
                    &engine.sql("select id from t_repository where project_id = ? order by id"),
                )
                .bind(id)
                .fetch_all(pool)
                .await?;
                let containers: Vec<i64> = sqlx::query_scalar(
                    &engine.sql("select id from t_container where project_id = ? order by id"),
                )
                .bind(id)
                .fetch_all(pool)
                .await?;
                Some((name, repositories, containers))
            }
        }
    });
    Ok(found.map(|(name, repositories, containers)| {
        let targets = repositories
            .into_iter()
            .map(|id| ScanTarget::Repository(RepositoryId(id)))
            .chain(
                containers
                    .into_iter()
                    .map(|id| ScanTarget::Container(ContainerId(id))),
            )
            .collect();
        (name, targets)
    }))
}

/// `id, …` of the integers, written into the statement: they are `i64`s, whose decimal form carries
/// nothing else, and a scope is sized by the data.
fn literal_list(ids: impl Iterator<Item = i64>) -> SqlText {
    SqlText::joined(ids, ", ")
}

#[derive(sqlx::FromRow)]
struct NewestRow {
    repo_id: Option<i64>,
    container_id: Option<i64>,
    id: i64,
    has_sbom: i64,
    #[sqlx(try_from = "time::OffsetDateTime")]
    created_at: Instant,
}

/// Each target's newest completed scan (the highest id) and whether it holds an SBOM; a target with
/// none is absent.
pub async fn newest_completed(
    db: &Database,
    targets: &BTreeSet<ScanTarget>,
) -> Result<HashMap<ScanTarget, NewestScan>> {
    let repositories = literal_list(targets.iter().filter_map(|t| match t {
        ScanTarget::Repository(id) => Some(id.0),
        ScanTarget::Container(_) => None,
    }));
    let containers = literal_list(targets.iter().filter_map(|t| match t {
        ScanTarget::Container(id) => Some(id.0),
        ScanTarget::Repository(_) => None,
    }));
    let mut newest = HashMap::new();
    for (column, ids) in [("repo_id", repositories), ("container_id", containers)] {
        // `in ()` is a syntax error on one engine and everything on others: no list, no statement.
        if ids.is_empty() {
            continue;
        }
        let rows: Vec<NewestRow> = on!(db, |pool, engine| {
            let sql = text!(
                "select s.repo_id, s.container_id, s.id, {} as has_sbom, s.created_at from t_scan s
                  where s.{column} in ({ids})
                    and s.id = (select max(l.id) from t_scan l where l.{column} = s.{column} and l.status = 'completed')", engine.flag("s.has_sbom"), column, ids);
            sqlx::query_as::<_, NewestRow>(&engine.sql(&sql))
                .fetch_all(pool)
                .await?
        });
        for row in rows {
            if let Some(target) = ScanTarget::of_columns(row.repo_id, row.container_id) {
                newest.insert(
                    target,
                    NewestScan {
                        scan_id: row.id,
                        has_sbom: flag(row.has_sbom),
                        created_at: row.created_at,
                    },
                );
            }
        }
    }
    Ok(newest)
}

#[derive(sqlx::FromRow)]
struct ComponentRow {
    scan_id: i64,
    name: String,
    version: Option<String>,
    purl: Option<String>,
    kind: Option<String>,
    origin: Option<String>,
}

/// The components the inventory holds for these scans, by id.
pub async fn components_of(db: &Database, scans: &[i64]) -> Result<Vec<ListedComponent>> {
    if scans.is_empty() {
        return Ok(Vec::new());
    }
    let ids = literal_list(scans.iter().copied());
    let rows: Vec<ComponentRow> = on!(db, |pool, engine| {
        let sql = text!(
            "select scan_id, name, version, purl, `type` as kind, origin from t_component where scan_id in ({ids}) order by id",
            ids
        );
        sqlx::query_as::<_, ComponentRow>(&engine.sql(&sql))
            .fetch_all(pool)
            .await?
    });
    Ok(rows
        .into_iter()
        .map(|r| ListedComponent {
            scan_id: r.scan_id,
            name: r.name,
            version: r.version,
            purl: r.purl,
            kind: r.kind,
            origin: Origin::of_stored(r.origin.as_deref()),
        })
        .collect())
}
