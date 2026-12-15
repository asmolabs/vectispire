//! The gate's tables: stored policies (`t_gate_policy`, versioned, one active per scope) and the
//! verdict register (`t_gate_verdict`) — and the reads a verdict is made of.

use crate::eviction::rerun_on_eviction;
use crate::narrowing::targets_in;
use crate::{Database, Engine, Result, StorageError, flag, is_lock_failure, on};
use std::collections::HashMap;
use vectispire_domain::api::PolicyKind;
use vectispire_domain::gate::{GateIssue, GatePolicy, PolicyScope, PolicyVersion, StoredPolicy};
use vectispire_domain::issue::{FindingType, IssueState, Severity, TriageStatus};
use vectispire_domain::scan::ScanStatus;
use vectispire_domain::siem::CefEvent;
use vectispire_domain::target::{ScanTarget, image_display_name, repository_display_name};
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

#[derive(sqlx::FromRow)]
struct PolicyRow {
    target_kind: String,
    target_id: i64,
    version: i32,
    fail_on_severity: Option<String>,
    fail_on_kev: i64,
    fixable_only: i64,
    include_triaged: i64,
    include_ai_review: i64,
    fail_on_uncovered_languages: i64,
    include_plugins: i64,
    note: Option<String>,
    created_by: Option<String>,
    #[sqlx(try_from = "time::OffsetDateTime")]
    created_at: Instant,
}

/// Java's `ActiveGatePolicies.thresholdOf`: blank is the rule switched off; a stored value nobody
/// can read falls back to the built-in threshold rather than to `unknown`, which would fail nothing.
fn threshold_of(stored: Option<&str>) -> Option<Severity> {
    let stored = stored.filter(|s| !vectispire_kernel::text::java_strip(s).is_empty())?;
    match Severity::lenient(Some(stored)) {
        Severity::Unknown => GatePolicy::BUILT_IN.fail_on_severity,
        severity => Some(severity),
    }
}

impl PolicyRow {
    fn into_version(self) -> Option<PolicyVersion> {
        // A kind this version does not know is no policy at all, never the global one.
        let scope = match PolicyKind::from_wire(&self.target_kind)? {
            PolicyKind::Global => PolicyScope::Global,
            PolicyKind::Repository => {
                PolicyScope::Target(ScanTarget::Repository(RepositoryId(self.target_id)))
            }
            PolicyKind::Container => {
                PolicyScope::Target(ScanTarget::Container(ContainerId(self.target_id)))
            }
            PolicyKind::BuiltIn => return None,
        };
        Some(PolicyVersion {
            scope,
            stored: StoredPolicy {
                policy: GatePolicy {
                    fail_on_severity: threshold_of(self.fail_on_severity.as_deref()),
                    fail_on_kev: flag(self.fail_on_kev),
                    fixable_only: flag(self.fixable_only),
                    include_triaged: flag(self.include_triaged),
                    include_ai_review: flag(self.include_ai_review),
                    fail_on_uncovered_languages: flag(self.fail_on_uncovered_languages),
                    include_plugins: flag(self.include_plugins),
                },
                version: self.version,
            },
            note: self.note,
            created_by: self.created_by,
            created_at: self.created_at,
        })
    }
}

/// Every active version. A row of a kind this build does not know is skipped, as Java's lookup by
/// scope key never matches it.
pub async fn active_policies(db: &Database) -> Result<Vec<PolicyVersion>> {
    let rows: Vec<PolicyRow> = on!(db, |pool, engine| {
        let sql = format!(
            "select target_kind, target_id, version, fail_on_severity, {}, {}, {}, {}, {}, {}, note, created_by, created_at
               from t_gate_policy where is_active is true order by id",
            alias(engine, "fail_on_kev"),
            alias(engine, "fixable_only"),
            alias(engine, "include_triaged"),
            alias(engine, "include_ai_review"),
            alias(engine, "fail_on_uncovered_languages"),
            alias(engine, "include_plugins"),
        );
        sqlx::query_as::<_, PolicyRow>(sqlx::AssertSqlSafe(sql))
            .fetch_all(pool)
            .await?
    });
    Ok(rows
        .into_iter()
        .filter_map(PolicyRow::into_version)
        .collect())
}

fn alias(engine: Engine, column: &str) -> String {
    format!("{} as {column}", engine.flag(column))
}

/// A new active version for the scope: the previous one superseded, the version one past the
/// highest, in one transaction. Concurrent stores race on `uq_gate_policy_version` or
/// `uq_gate_policy_active` and retry cleanly.
pub async fn store(
    db: &Database,
    scope: PolicyScope,
    policy: &GatePolicy,
    note: Option<&str>,
    author: &str,
    now: Instant,
) -> Result<PolicyVersion> {
    const ATTEMPTS: u32 = 8;
    let note = note
        .map(vectispire_kernel::text::java_trim)
        .filter(|n| !n.is_empty() && !vectispire_kernel::text::java_strip(n).is_empty());
    let (kind, id) = (scope.kind(), scope.id());
    let severity = policy.fail_on_severity.map(Severity::wire_name);
    for attempt in 1..=ATTEMPTS {
        match rerun_on_eviction(|| store_once(db, scope, policy, note, author, now, severity)).await
        {
            Err(StorageError::Database(error))
                if attempt < ATTEMPTS && is_store_contention(&error) =>
            {
                tokio::time::sleep(std::time::Duration::from_millis(10 * u64::from(attempt))).await;
            }
            outcome => return outcome,
        }
    }
    Err(StorageError::Corrupt(format!(
        "gate policy store for {kind} {id} could not settle after {ATTEMPTS} attempts"
    )))
}

fn is_store_contention(error: &sqlx::Error) -> bool {
    is_lock_failure(error)
        || error
            .as_database_error()
            .is_some_and(sqlx::error::DatabaseError::is_unique_violation)
}

async fn store_once(
    db: &Database,
    scope: PolicyScope,
    policy: &GatePolicy,
    note: Option<&str>,
    author: &str,
    now: Instant,
    severity: Option<&'static str>,
) -> Result<PolicyVersion> {
    let (kind, id) = (scope.kind(), scope.id());
    let row: PolicyRow = on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        sqlx::query(&engine.sql(
            "update t_gate_policy set is_active = null where target_kind = ? and target_id = ? and is_active = true",
        ))
        .bind(kind)
        .bind(id)
        .execute(&mut *transaction)
        .await?;
        let highest: i64 = sqlx::query_scalar(&engine.sql(&format!(
            "select {} from t_gate_policy where target_kind = ? and target_id = ?",
            engine.as_bigint("coalesce(max(version), 0)")
        )))
        .bind(kind)
        .bind(id)
        .fetch_one(&mut *transaction)
        .await?;
        let highest = i32::try_from(highest).map_err(|_| {
            crate::StorageError::Corrupt(format!("policy version {highest} past i32"))
        })?;
        let version = highest + 1;
        sqlx::query(&engine.sql(
            "insert into t_gate_policy (target_kind, target_id, version, is_active, fail_on_severity, fail_on_kev, fixable_only,
                 include_triaged, include_ai_review, fail_on_uncovered_languages, include_plugins, note, created_by, created_at)
             values (?, ?, ?, true, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(kind)
        .bind(id)
        .bind(version)
        .bind(severity)
        .bind(policy.fail_on_kev)
        .bind(policy.fixable_only)
        .bind(policy.include_triaged)
        .bind(policy.include_ai_review)
        .bind(policy.fail_on_uncovered_languages)
        .bind(policy.include_plugins)
        .bind(note)
        .bind(author)
        .bind(now.offset_date_time())
        .execute(&mut *transaction)
        .await?;
        let sql = format!(
            "select target_kind, target_id, version, fail_on_severity, {}, {}, {}, {}, {}, {}, note, created_by, created_at
               from t_gate_policy where target_kind = ? and target_id = ? and version = ?",
            alias(engine, "fail_on_kev"),
            alias(engine, "fixable_only"),
            alias(engine, "include_triaged"),
            alias(engine, "include_ai_review"),
            alias(engine, "fail_on_uncovered_languages"),
            alias(engine, "include_plugins"),
        );
        let row: PolicyRow = sqlx::query_as::<_, PolicyRow>(&engine.sql(&sql))
            .bind(kind)
            .bind(id)
            .bind(version)
            .fetch_one(&mut *transaction)
            .await?;
        transaction.commit().await?;
        row
    });
    row.into_version().ok_or_else(|| {
        crate::StorageError::Corrupt(format!(
            "the policy just stored for {kind} {id} has an unknown kind"
        ))
    })
}

/// The scope's active version superseded; whether there was one.
pub async fn clear(db: &Database, scope: PolicyScope) -> Result<bool> {
    rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            let done = sqlx::query(&engine.sql(
                "update t_gate_policy set is_active = null where target_kind = ? and target_id = ? and is_active = true",
            ))
            .bind(scope.kind())
            .bind(scope.id())
            .execute(pool)
            .await?;
            Ok(done.rows_affected() > 0)
        })
    })
    .await
}

#[derive(sqlx::FromRow)]
struct IssueRow {
    id: i64,
    /// Typed where it is read: an exact `open` is open; any other spelling (MySQL's collation lets `OPEN`
    /// through the `where`) is kept as it was and counts as nothing, as the text comparison it replaces did.
    #[sqlx(try_from = "String")]
    state: Lenient<IssueState>,
    #[sqlx(rename = "type")]
    kind: String,
    severity: Option<String>,
    identifier: Option<String>,
    package_name: Option<String>,
    fix_versions: Option<String>,
    is_kev: i64,
    triage_status: Option<String>,
}

/// A target's open issues as the gate reads them — Java's `IssueCatalog.gateIssuesOf`. A container's
/// are those with no repository: a row filling both columns is the repository's.
pub async fn open_issues(db: &Database, target: ScanTarget) -> Result<Vec<GateIssue>> {
    let condition = match target {
        ScanTarget::Repository(_) => "repo_id = ?",
        ScanTarget::Container(_) => "repo_id is null and container_id = ?",
    };
    let rows: Vec<IssueRow> = on!(db, |pool, engine| {
        let sql = format!(
            "select id, state, type, severity, identifier, package_name, fix_versions, {} as is_kev, triage_status
               from t_issue where state = 'open' and {condition} order by id",
            engine.flag("is_kev")
        );
        sqlx::query_as::<_, IssueRow>(&engine.sql(&sql))
            .bind(target.id())
            .fetch_all(pool)
            .await?
    });
    Ok(rows.into_iter().map(GateIssue::from).collect())
}

impl From<IssueRow> for GateIssue {
    fn from(r: IssueRow) -> Self {
        Self {
            id: r.id,
            open: r.state.is(IssueState::Open),
            kind: FindingType::from_wire(&r.kind),
            severity: Severity::lenient(r.severity.as_deref()),
            identifier: r.identifier,
            package_name: r.package_name,
            fix_versions: r.fix_versions,
            kev: flag(r.is_kev),
            // Java's `triageOf`: an unreadable status is under review.
            triage: Some(
                r.triage_status
                    .as_deref()
                    .and_then(TriageStatus::lenient)
                    .unwrap_or(TriageStatus::UnderReview),
            ),
        }
    }
}

#[derive(sqlx::FromRow)]
struct AttributedIssueRow {
    repo_id: Option<i64>,
    container_id: Option<i64>,
    #[sqlx(flatten)]
    issue: IssueRow,
}

/// Every open issue of the targets a caller sees, by the target it is attributed to — its repository,
/// else its image — for the security overview: Java's `GateService.openIssuesByTarget`, read once
/// rather than per target. An issue naming neither is nobody's and is left out.
pub async fn open_issues_by_target(
    db: &Database,
    visible: &Visibility,
) -> Result<HashMap<ScanTarget, Vec<GateIssue>>> {
    let narrowed = visible.as_filter().map_or_else(String::new, |targets| {
        format!(" and {}", targets_in("repo_id", "container_id", targets))
    });
    let rows: Vec<AttributedIssueRow> = on!(db, |pool, engine| {
        let sql = format!(
            "select repo_id, container_id, id, state, type, severity, identifier, package_name, fix_versions, {} as is_kev,
                    triage_status
               from t_issue where state = 'open'{narrowed} order by id",
            engine.flag("is_kev")
        );
        sqlx::query_as::<_, AttributedIssueRow>(&engine.sql(&sql))
            .fetch_all(pool)
            .await?
    });
    let mut by_target: HashMap<ScanTarget, Vec<GateIssue>> = HashMap::new();
    for row in rows {
        let target = row
            .repo_id
            .map(|id| ScanTarget::Repository(RepositoryId(id)))
            .or_else(|| {
                row.container_id
                    .map(|id| ScanTarget::Container(ContainerId(id)))
            });
        if let Some(target) = target {
            by_target
                .entry(target)
                .or_default()
                .push(GateIssue::from(row.issue));
        }
    }
    Ok(by_target)
}

/// The status of the target's newest *finished* scan — completed or failed — or `None`: never
/// examined. Newest by id, as Java reads it.
pub async fn latest_finished_scan(db: &Database, target: ScanTarget) -> Result<Option<ScanStatus>> {
    let column = match target {
        ScanTarget::Repository(_) => "repo_id",
        ScanTarget::Container(_) => "container_id",
    };
    let status: Option<String> = on!(db, |pool, engine| {
        let sql = format!(
            "select status from t_scan where {column} = ? and status in ('completed', 'failed') order by id desc limit 1"
        );
        sqlx::query_scalar(&engine.sql(&sql))
            .bind(target.id())
            .fetch_optional(pool)
            .await?
    });
    Ok(status.as_deref().and_then(ScanStatus::lenient))
}

/// Whether a target row exists — a policy for a target that does not is a 404.
pub async fn target_exists(db: &Database, target: ScanTarget) -> Result<bool> {
    let table = match target {
        ScanTarget::Repository(_) => "t_repository",
        ScanTarget::Container(_) => "t_container",
    };
    let count: i64 = on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql(&format!("select count(*) from {table} where id = ?")))
            .bind(target.id())
            .fetch_one(pool)
            .await?
    });
    Ok(count > 0)
}

/// Every target's display name — Java's `TargetNaming.all`.
pub async fn target_names(db: &Database) -> Result<HashMap<ScanTarget, String>> {
    /// `(id, chosen name, url)` and `(id, image, tag)`.
    type Rows = (
        Vec<(i64, Option<String>, String)>,
        Vec<(i64, String, String)>,
    );
    let (repositories, containers): Rows = on!(db, |pool, _engine| {
        (
            sqlx::query_as("select id, name, url from t_repository")
                .fetch_all(pool)
                .await?,
            sqlx::query_as("select id, image_name, tag from t_container")
                .fetch_all(pool)
                .await?,
        )
    });
    let mut names = HashMap::new();
    for (id, name, url) in repositories {
        names.insert(
            ScanTarget::of(vectispire_domain::target::TargetKind::Repository, id),
            repository_display_name(name.as_deref(), &url),
        );
    }
    for (id, image, tag) in containers {
        names.insert(
            ScanTarget::of(vectispire_domain::target::TargetKind::Container, id),
            image_display_name(&image, &tag),
        );
    }
    Ok(names)
}

/// A verdict as the register keeps it.
#[derive(Debug, Clone)]
pub struct VerdictRecord<'a> {
    pub target: ScanTarget,
    pub passed: bool,
    pub evaluated: i32,
    pub violations: i32,
    pub counts: [i64; 4],
    pub fail_on_severity: Option<&'a str>,
    pub policy_source: &'a str,
    pub policy_version: Option<i64>,
    pub relaxations_ignored: bool,
    pub decided_at: Instant,
    pub decided_by: Option<&'a str>,
    pub ip_address: Option<&'a str>,
}

/// Records a verdict, and the SIEM event of a refusal **in its transaction** (Java's
/// `GateService.record`). Should the two fail together, the verdict is written alone and the event
/// queued apart: the register a pipeline's answer is audited by must not depend on the SIEM.
pub async fn record_verdict(
    db: &Database,
    verdict: &VerdictRecord<'_>,
    event: Option<&CefEvent>,
) -> Result<uuid::Uuid> {
    match write_verdict(db, verdict, event).await {
        Ok(id) => Ok(id),
        Err(error) => {
            let Some(event) = event else {
                return Err(error);
            };
            tracing::warn!(%error, "a gate verdict and its SIEM event could not be written together; the verdict is written alone");
            let id = write_verdict(db, verdict, None).await?;
            if let Err(failure) = crate::siem::queue(db, event, verdict.decided_at).await {
                tracing::error!(%failure, "the SIEM event of a refused gate could not be queued");
            }
            Ok(id)
        }
    }
}

async fn write_verdict(
    db: &Database,
    verdict: &VerdictRecord<'_>,
    event: Option<&CefEvent>,
) -> Result<uuid::Uuid> {
    use vectispire_kernel::text::truncate_utf16;
    let id = uuid::Uuid::new_v4();
    let (repo, container) = match verdict.target {
        ScanTarget::Repository(_) => (Some(verdict.target.id()), None),
        ScanTarget::Container(_) => (None, Some(verdict.target.id())),
    };
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        sqlx::query(&engine.sql(
            "insert into t_gate_verdict (id, repo_id, container_id, passed, evaluated, violations, critical_count, high_count,
                 medium_count, low_count, fail_on_severity, policy_source, policy_version, relaxations_ignored, decided_at,
                 decided_by, ip_address)
             values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(id.to_string())
        .bind(repo)
        .bind(container)
        .bind(verdict.passed)
        .bind(verdict.evaluated)
        .bind(verdict.violations)
        .bind(verdict.counts[0])
        .bind(verdict.counts[1])
        .bind(verdict.counts[2])
        .bind(verdict.counts[3])
        .bind(verdict.fail_on_severity)
        .bind(verdict.policy_source)
        .bind(verdict.policy_version)
        .bind(verdict.relaxations_ignored)
        .bind(verdict.decided_at.offset_date_time())
        .bind(verdict.decided_by.map(|v| truncate_utf16(v, 255)))
        .bind(verdict.ip_address.map(|v| truncate_utf16(v, 64)))
        .execute(&mut *transaction)
        .await?;
        if let Some(event) = event {
            crate::siem::queue_in(&mut transaction, event, verdict.decided_at).await?;
        }
        transaction.commit().await?;
        Ok(id)
    })
}
