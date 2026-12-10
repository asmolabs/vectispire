//! What a project's export reads beside the parts other modules own — Java's `TargetCatalog.repositories`,
//! `IssueCatalog.count/issues/countByTypeSeverityStateAndTriage` over the project's targets,
//! `GateRegisterService.lastForRepository/lastForContainer` and `AccountNames`.
//!
//! **The project's targets, every one, read by id**: the caller has passed the whole-project guard, so the
//! export is built over the targets filed in it — never narrowed to part of them. Each `in (…)` is guarded:
//! an empty list writes no statement.

use crate::{Database, Result, flag, on};
use std::collections::BTreeMap;
use vectispire_domain::issue::IssueState;
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

fn ids(targets: &[ScanTarget]) -> (String, String) {
    let list = |pick: &dyn Fn(&ScanTarget) -> Option<i64>| {
        targets
            .iter()
            .filter_map(pick)
            .map(|id| id.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    (
        list(&|t| match t {
            ScanTarget::Repository(r) => Some(r.0),
            ScanTarget::Container(_) => None,
        }),
        list(&|t| match t {
            ScanTarget::Container(c) => Some(c.0),
            ScanTarget::Repository(_) => None,
        }),
    )
}

/// The issues of these targets: a repository's by its column, an image's where no repository is named.
fn of_targets(targets: &[ScanTarget]) -> Option<String> {
    let (repositories, containers) = ids(targets);
    let mut parts = Vec::new();
    if !repositories.is_empty() {
        parts.push(format!("i.repo_id in ({repositories})"));
    }
    if !containers.is_empty() {
        parts.push(format!(
            "(i.repo_id is null and i.container_id in ({containers}))"
        ));
    }
    (!parts.is_empty()).then(|| format!("({})", parts.join(" or ")))
}

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct RepositoryRow {
    pub id: i64,
    pub name: String,
    pub url: String,
    pub branch: Option<String>,
    pub sub_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ContainerRow {
    pub id: i64,
    pub registry: Option<String>,
    pub image_name: String,
    pub tag: Option<String>,
}

/// The repositories and images of these targets, by id.
pub async fn targets(
    db: &Database,
    targets: &[ScanTarget],
) -> Result<(Vec<RepositoryRow>, Vec<ContainerRow>)> {
    let (repositories, containers) = ids(targets);
    let mut found = (Vec::new(), Vec::new());
    if !repositories.is_empty() {
        found.0 = on!(db, |pool, engine| {
            sqlx::query_as(&engine.sql(&format!(
                "select id, name, url, branch, sub_path from t_repository where id in ({repositories}) order by id"
            )))
            .fetch_all(pool)
            .await?
        });
    }
    if !containers.is_empty() {
        found.1 = on!(db, |pool, engine| {
            sqlx::query_as(&engine.sql(&format!(
                "select id, registry, image_name, tag from t_container where id in ({containers}) order by id"
            )))
            .fetch_all(pool)
            .await?
        });
    }
    Ok(found)
}

/// How many open issues these targets hold — asked before one is read, so a bound refuses without loading.
pub async fn open_count(db: &Database, targets: &[ScanTarget]) -> Result<i64> {
    let Some(clause) = of_targets(targets) else {
        return Ok(0);
    };
    on!(db, |pool, engine| {
        let sql = format!(
            "select {} from t_issue i where i.state = 'open' and {clause}",
            engine.as_bigint("count(*)")
        );
        Ok(sqlx::query_scalar(&engine.sql(&sql))
            .fetch_one(pool)
            .await?)
    })
}

/// An open issue as the export reads it.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct IssueRow {
    pub id: i64,
    pub repo_id: Option<i64>,
    pub container_id: Option<i64>,
    #[sqlx(rename = "type")]
    pub kind: String,
    pub severity: String,
    pub identifier: Option<String>,
    pub description: Option<String>,
    pub tool: Option<String>,
    pub source: Option<String>,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub purl: Option<String>,
    pub file_path: Option<String>,
    pub line: Option<i32>,
    #[sqlx(try_from = "time::OffsetDateTime")]
    pub first_seen_at: Instant,
    #[sqlx(try_from = "time::OffsetDateTime")]
    pub last_seen_at: Instant,
    pub state: String,
    pub is_kev: i64,
    pub epss_score: Option<f64>,
    pub cvss_score: Option<f64>,
    pub fix_versions: Option<String>,
    pub triage_status: Option<String>,
    pub triage_justification: Option<String>,
    pub triage_comment: Option<String>,
    pub triaged_by: Option<String>,
    pub triaged_at: Option<time::OffsetDateTime>,
    pub triage_expires_at: Option<time::OffsetDateTime>,
}

impl IssueRow {
    #[must_use]
    pub const fn kev(&self) -> bool {
        flag(self.is_kev)
    }

    /// Whether the stored state is `open` — read as the enumeration, a spelling it lacks being no
    /// state at all. The column is kept as text because the export writes it back as stored.
    #[must_use]
    pub fn is_open(&self) -> bool {
        Lenient::<IssueState>::read(self.state.as_str()).is(IssueState::Open)
    }
}

/// The open issues of these targets, by id.
pub async fn open_issues(db: &Database, targets: &[ScanTarget]) -> Result<Vec<IssueRow>> {
    let Some(clause) = of_targets(targets) else {
        return Ok(Vec::new());
    };
    on!(db, |pool, engine| {
        let sql = format!(
            "select i.id, i.repo_id, i.container_id, i.type, i.severity, i.identifier, i.description, i.tool, i.source,
                    i.package_name, i.package_version, i.purl, i.file_path, i.line, i.first_seen_at, i.last_seen_at,
                    i.state, {} as is_kev, i.epss_score, i.cvss_score, i.fix_versions, i.triage_status,
                    i.triage_justification, i.triage_comment, i.triaged_by, i.triaged_at, i.triage_expires_at
               from t_issue i where i.state = 'open' and {clause} order by i.id",
            engine.flag("i.is_kev")
        );
        Ok(sqlx::query_as(&engine.sql(&sql)).fetch_all(pool).await?)
    })
}

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct CountRow {
    #[sqlx(rename = "type")]
    pub kind: String,
    pub severity: String,
    pub state: String,
    pub triage_status: Option<String>,
    pub count: i64,
}

/// Every issue of these targets — open or not — counted by type, severity, state and triage status.
pub async fn counts(db: &Database, targets: &[ScanTarget]) -> Result<Vec<CountRow>> {
    let Some(clause) = of_targets(targets) else {
        return Ok(Vec::new());
    };
    on!(db, |pool, engine| {
        let sql = format!(
            "select i.type, i.severity, i.state, i.triage_status, {} as count from t_issue i where {clause}
              group by i.type, i.severity, i.state, i.triage_status",
            engine.as_bigint("count(*)")
        );
        Ok(sqlx::query_as(&engine.sql(&sql)).fetch_all(pool).await?)
    })
}

/// A verdict as the register holds it, for the export.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct VerdictRow {
    pub passed: i64,
    #[sqlx(try_from = "time::OffsetDateTime")]
    pub decided_at: Instant,
    pub fail_on_severity: Option<String>,
    pub policy_source: String,
    pub policy_version: Option<i64>,
    pub relaxations_ignored: i64,
    pub evaluated: i32,
    pub violations: i32,
    pub critical_count: i64,
    pub high_count: i64,
    pub medium_count: i64,
    pub low_count: i64,
}

/// The target's last verdict, ever.
pub async fn last_verdict(db: &Database, target: ScanTarget) -> Result<Option<VerdictRow>> {
    let (column, id) = match target {
        ScanTarget::Repository(r) => ("repo_id", r.0),
        ScanTarget::Container(c) => ("container_id", c.0),
    };
    on!(db, |pool, engine| {
        let sql = format!(
            "select {} as passed, decided_at, fail_on_severity, policy_source, policy_version,
                    {} as relaxations_ignored, evaluated, violations, critical_count, high_count, medium_count, low_count
               from t_gate_verdict where {column} = ? order by decided_at desc, id desc limit 1",
            engine.flag("passed"),
            engine.flag("relaxations_ignored")
        );
        Ok(sqlx::query_as(&engine.sql(&sql))
            .bind(id)
            .fetch_optional(pool)
            .await?)
    })
}

/// An account as a document names it: its id, and its display name and address — the display name is
/// printed only when it is not an address (`vectispire_domain::project_export::printable_name`).
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct NamedRow {
    pub id: i64,
    pub username: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
}

/// The accounts holding these user names, by user name. Bound, a parameter per name.
pub async fn by_usernames(
    db: &Database,
    usernames: &[String],
) -> Result<BTreeMap<String, NamedRow>> {
    if usernames.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut found = BTreeMap::new();
    for chunk in usernames.chunks(500) {
        let marks = vec!["?"; chunk.len()].join(", ");
        let rows: Vec<NamedRow> = on!(db, |pool, engine| {
            let text = format!(
                "select id, username, display_name, email from t_user where username in ({marks})"
            );
            let sql = engine.sql(&text);
            let mut query = sqlx::query_as(&sql);
            for name in chunk {
                query = query.bind(name);
            }
            query.fetch_all(pool).await?
        });
        found.extend(rows.into_iter().map(|r| (r.username.clone(), r)));
    }
    Ok(found)
}

/// One account by id.
pub async fn by_id(db: &Database, id: i64) -> Result<Option<NamedRow>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_as(
            &engine.sql("select id, username, display_name, email from t_user where id = ?"),
        )
        .bind(id)
        .fetch_optional(pool)
        .await?)
    })
}

/// The revisions of a project, newest first.
pub async fn revisions(
    db: &Database,
    project_id: i64,
) -> Result<Vec<vectispire_domain::checklists::views::ChecklistRow>> {
    let mut all = crate::checklists::checklists(db, project_id).await?;
    all.sort_by_key(|a| std::cmp::Reverse(a.revision));
    Ok(all)
}
