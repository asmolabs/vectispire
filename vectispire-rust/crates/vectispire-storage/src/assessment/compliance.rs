//! What the compliance summary is computed from — the reads behind Java's `ComplianceService`: the
//! security overview's inputs (`GateService.overview`), the open counts grouped by target, the overdue
//! ones, the resolutions the MTTR averages, the targets with an inventory, and the platform's own
//! switches. **Each read is narrowed to the caller's visibility in the statement**, or filtered to the
//! visible targets, which the overview lists, before anything is computed from it.

use crate::SqlText;
use crate::narrowing::{containers_in, repositories_in, targets_in};
use crate::text;
use crate::{Database, Engine, Result, StorageError, gate, on, settings};
use std::collections::{BTreeSet, HashMap};
use vectispire_domain::audit::compute_entry_hash;
use vectispire_domain::compliance::PasswordAccounts;
use vectispire_domain::compliance::mttr::ResolvedIssue;
use vectispire_domain::compliance::scope::{self, ScopeChange};
use vectispire_domain::compliance::soa::{
    Applicability, Declaration, EvidenceSource, Implementation, NewDeclaration,
};
use vectispire_domain::compliance::summary::{
    LatestScan, OpenGroup, OverdueGroup, OverviewInput, ResolvedRow,
};
use vectispire_domain::issue::{Severity, TriageStatus};
use vectispire_domain::scan::ScanStatus;
use vectispire_domain::sla::{RemediationSla, java_parse_int};
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::text::is_java_whitespace;

/// `compliance_freshness_days` and its catalogue default.
const FRESHNESS: (&str, i32) = ("compliance_freshness_days", 30);
/// `triage_four_eyes_required`, on by default.
const FOUR_EYES: (&str, bool) = ("triage_four_eyes_required", true);
/// How many recent audit entries the summary checks against their own hashes — Java's
/// `RECENT_INTEGRITY_WINDOW`. Bounded: the full verification reads every row and is asked for.
const RECENT_INTEGRITY_WINDOW: i64 = 500;

/// The rows the summary reads, all narrowed to one visibility.
#[derive(Debug)]
pub struct EstateRows {
    pub overview: OverviewInput,
    pub open: Vec<OpenGroup>,
    pub overdue: Vec<OverdueGroup>,
    pub resolved: Vec<ResolvedRow>,
    pub with_inventory: BTreeSet<ScanTarget>,
    /// At least zero; zero disables the freshness cap.
    pub freshness_days: i32,
    pub four_eyes_required: bool,
    pub password_accounts: PasswordAccounts,
    pub audit_chain_valid: bool,
}

#[derive(sqlx::FromRow)]
struct OpenRow {
    repo_id: Option<i64>,
    container_id: Option<i64>,
    severity: Option<String>,
    #[sqlx(rename = "type")]
    kind: Option<String>,
    kev: i64,
    n: i64,
}

#[derive(sqlx::FromRow)]
struct LatestRow {
    id: i64,
    repo_id: Option<i64>,
    container_id: Option<i64>,
    status: String,
    created_at: time::OffsetDateTime,
}

#[derive(sqlx::FromRow)]
struct ResolvedGroupRow {
    repo_id: Option<i64>,
    container_id: Option<i64>,
    severity: Option<String>,
    days: i64,
    n: i64,
}

/// Whole 24-hour days between `first_seen_at` and `resolved_at` (already filtered to `resolved_at >=
/// first_seen_at`), clamped to at least 1 — matching `vectispire_domain::compliance::mttr::calculate`'s
/// `((resolved - first).whole_hours() / 24).max(1)` down to the microsecond on both engines.
fn resolution_days_sql(engine: Engine) -> &'static str {
    match engine {
        Engine::MySql => {
            "greatest(cast(timestampdiff(SECOND, i.first_seen_at, i.resolved_at) div 86400 as signed), 1)"
        }
        Engine::Postgres => {
            "greatest((trunc(extract(epoch from (i.resolved_at - i.first_seen_at)))::bigint) / 86400, 1::bigint)"
        }
    }
}

/// The predicates narrowing `t_repository`-keyed and `t_container`-keyed statements to `visible`:
/// `None` when that target kind has zero visible targets (so the query is skipped outright).
fn split_predicates(
    repo_col: &'static str,
    container_col: &'static str,
    visible: &Visibility,
) -> (Option<SqlText>, Option<SqlText>) {
    match visible {
        Visibility::Everything => (
            Some(text!("{repo_col} is not null", repo_col)),
            Some(text!("{container_col} is not null", container_col)),
        ),
        Visibility::Only(targets) => {
            let repos = repositories_in(repo_col, targets);
            let containers = containers_in(container_col, targets);
            (
                (repos != "1 = 0").then_some(repos),
                (containers != "1 = 0").then_some(containers),
            )
        }
    }
}

/// The settled triage statuses, which no count here includes: a triage decision is not lateness, nor
/// an open finding.
fn settled() -> Vec<&'static str> {
    TriageStatus::ALL
        .iter()
        .filter(|s| s.is_settled())
        .map(|s| s.wire_name())
        .collect()
}

use crate::marks;

/// Everything the summary reads, for a caller who sees `visible`.
pub async fn estate(
    db: &Database,
    visible: &Visibility,
    sla: &RemediationSla,
    now: Instant,
) -> Result<EstateRows> {
    let narrowed = |repository: &'static str, container: &'static str| {
        visible.as_filter().map_or_else(SqlText::new, |targets| {
            text!(" and {}", targets_in(repository, container, targets))
        })
    };
    let issues_narrowed = narrowed("i.repo_id", "i.container_id");
    let settled = settled();
    let thresholds = sla.overdue_thresholds(now);

    let (open, overdue, resolved, components) = if visible.is_empty() {
        (Vec::new(), Vec::new(), Vec::new(), Vec::new())
    } else {
        let (repo_comp_pred, container_comp_pred) =
            split_predicates("repo_id", "container_id", visible);
        on!(db, |pool, engine| {
            let open_sql = text!(
                "select i.repo_id, i.container_id, i.severity, i.type, {kev} as kev, {n} as n
                   from t_issue i
                  where i.state = 'open' and i.triage_status not in ({settled}){issues_narrowed}
                  group by i.repo_id, i.container_id, i.severity, i.type, i.is_kev",
                kev = engine.flag("i.is_kev"),
                n = engine.as_bigint("count(i.id)"),
                settled = marks(settled.len()),
                issues_narrowed
            );
            let open_text = engine.sql(&open_sql);
            let mut query = sqlx::query_as::<_, OpenRow>(&open_text);
            for status in &settled {
                query = query.bind(*status);
            }
            let open = query.fetch_all(pool).await?;

            // No window at all asks nothing: an empty `or` has two readings, "none late" and "all late".
            let overdue: Vec<(Option<i64>, Option<i64>, i64)> = if thresholds.is_empty() {
                Vec::new()
            } else {
                let late = SqlText::joined(
                    std::iter::repeat_n(
                        "(i.severity = ? and i.first_seen_at < ?)",
                        thresholds.len(),
                    ),
                    " or ",
                );
                let sql = text!(
                    "select i.repo_id, i.container_id, {n}
                       from t_issue i
                      where i.state = 'open' and i.triage_status not in ({settled}) and ({late}){issues_narrowed}
                      group by i.repo_id, i.container_id", n = engine.as_bigint("count(i.id)"), settled = marks(settled.len()), late, issues_narrowed);
                let text = engine.sql(&sql);
                let mut query = sqlx::query_as(&text);
                for status in &settled {
                    query = query.bind(*status);
                }
                for (severity, before) in &thresholds {
                    query = query
                        .bind(severity.wire_name())
                        .bind(before.offset_date_time());
                }
                query.fetch_all(pool).await?
            };

            let resolved_sql = text!(
                "select r.repo_id, r.container_id, r.severity, r.days, {n} as n
                   from (
                       select i.repo_id, i.container_id, i.severity, {days} as days
                         from t_issue i
                        where i.state = 'resolved'
                          and i.resolved_at is not null
                          and i.resolved_at >= i.first_seen_at{issues_narrowed}
                   ) r
                  group by r.repo_id, r.container_id, r.severity, r.days",
                days = resolution_days_sql(engine),
                n = engine.as_bigint("count(*)"),
                issues_narrowed
            );
            let resolved = sqlx::query_as::<_, ResolvedGroupRow>(&engine.sql(&resolved_sql))
                .fetch_all(pool)
                .await?;

            // Two reads, not a union — an untyped `null` column has no common type with a bigint on
            // PostgreSQL — each narrowed to the visible targets of its kind.
            let with_components: Vec<i64> = match &repo_comp_pred {
                Some(pred) => {
                    let sql = text!(
                        "select distinct repo_id from t_component where {pred}",
                        pred
                    );
                    sqlx::query_scalar(&engine.sql(&sql))
                        .fetch_all(pool)
                        .await?
                }
                None => Vec::new(),
            };
            let images_with_components: Vec<i64> = match &container_comp_pred {
                Some(pred) => {
                    let sql = text!(
                        "select distinct container_id from t_component where {pred}",
                        pred
                    );
                    sqlx::query_scalar(&engine.sql(&sql))
                        .fetch_all(pool)
                        .await?
                }
                None => Vec::new(),
            };
            let components: Vec<ScanTarget> = with_components
                .into_iter()
                .map(|id| ScanTarget::Repository(RepositoryId(id)))
                .chain(
                    images_with_components
                        .into_iter()
                        .map(|id| ScanTarget::Container(ContainerId(id))),
                )
                .collect();
            (open, overdue, resolved, components)
        })
    };

    let overview = overview(db, visible).await?;
    let total_resolved: usize = resolved
        .iter()
        .map(|r| usize::try_from(r.n).unwrap_or(0))
        .fold(0, usize::saturating_add);
    let mut resolved_rows = Vec::with_capacity(total_resolved);
    for group in resolved {
        let count = usize::try_from(group.n).unwrap_or(0);
        if count == 0 {
            continue;
        }
        let resolved_at = Instant::EPOCH
            .offset_date_time()
            .checked_add(time::Duration::days(group.days))
            .map(Instant::from)
            .unwrap_or(Instant::EPOCH);
        let row = ResolvedRow {
            repository: group.repo_id,
            container: group.container_id,
            issue: ResolvedIssue {
                severity: Severity::lenient(group.severity.as_deref()),
                first_seen_at: Some(Instant::EPOCH),
                resolved_at: Some(resolved_at),
            },
        };
        resolved_rows.extend(std::iter::repeat_n(row, count));
    }

    Ok(EstateRows {
        overview,
        open: open
            .into_iter()
            .map(|r| OpenGroup {
                repository: r.repo_id,
                container: r.container_id,
                severity: r.severity,
                kind: r.kind,
                kev: crate::flag(r.kev),
                count: r.n,
            })
            .collect(),
        overdue: overdue
            .into_iter()
            .map(|(repository, container, count)| OverdueGroup {
                repository,
                container,
                count,
            })
            .collect(),
        resolved: resolved_rows,
        with_inventory: components.into_iter().collect(),
        freshness_days: freshness_days(db).await?,
        four_eyes_required: settings::get(db, FOUR_EYES.0)
            .await?
            .map_or(FOUR_EYES.1, |value| value == "true"),
        password_accounts: password_accounts(db).await?,
        audit_chain_valid: recent_entries_match_their_hashes(db).await?,
    })
}

/// The security overview's inputs over the targets `visible` permits — `GateService.overview`'s reads:
/// the targets and their names, the policies, the open issues, each target's newest scan, its newest
/// finished one and its newest successful one — the last being what compliance is measured on, whatever
/// failed or started after it.
pub async fn overview(db: &Database, visible: &Visibility) -> Result<OverviewInput> {
    if visible.is_empty() {
        return Ok(OverviewInput {
            policies: gate::active_policies(db).await?,
            active_rules: crate::rule_sets::active_set(db).await?,
            ..OverviewInput::default()
        });
    }
    let finished: Vec<&'static str> = ScanStatus::ALL
        .iter()
        .filter(|s| !s.is_in_flight())
        .map(|s| s.wire_name())
        .collect();
    let (repo_target_pred, container_target_pred) = match visible {
        Visibility::Everything => (Some(SqlText::from("1 = 1")), Some(SqlText::from("1 = 1"))),
        Visibility::Only(targets) => {
            let repos = repositories_in("id", targets);
            let containers = containers_in("id", targets);
            (
                (repos != "1 = 0").then_some(repos),
                (containers != "1 = 0").then_some(containers),
            )
        }
    };
    let (repo_scan_pred, container_scan_pred) =
        split_predicates("l.repo_id", "l.container_id", visible);
    let (repositories, containers, mut latest, mut latest_finished, mut last_success) =
        on!(db, |pool, engine| {
            let repositories: Vec<i64> = match &repo_target_pred {
                Some(pred) => {
                    let sql = text!("select id from t_repository where {pred} order by id", pred);
                    sqlx::query_scalar(&engine.sql(&sql))
                        .fetch_all(pool)
                        .await?
                }
                None => Vec::new(),
            };
            let containers: Vec<i64> = match &container_target_pred {
                Some(pred) => {
                    let sql = text!("select id from t_container where {pred} order by id", pred);
                    sqlx::query_scalar(&engine.sql(&sql))
                        .fetch_all(pool)
                        .await?
                }
                None => Vec::new(),
            };
            // Split by target kind instead of a top-level correlated `or`, so `idx_scan_repo (repo_id, id)`
            // and `idx_scan_container (container_id, id)` answer each in one index scan narrowed to `visible`.
            let mut latest = Vec::new();
            for (column, pred) in [
                ("container_id", &container_scan_pred),
                ("repo_id", &repo_scan_pred),
            ] {
                if let Some(pred) = pred {
                    let sql = text!(
                        "select s.id, s.repo_id, s.container_id, s.status, s.created_at
                       from t_scan s
                      where s.id in (
                          select max(l.id) from t_scan l where {pred} group by l.{column}
                      )",
                        pred,
                        column
                    );
                    latest.extend(
                        sqlx::query_as::<_, LatestRow>(&engine.sql(&sql))
                            .fetch_all(pool)
                            .await?,
                    );
                }
            }
            let mut latest_finished = Vec::new();
            let finished_marks = marks(finished.len());
            for (column, pred) in [
                ("container_id", &container_scan_pred),
                ("repo_id", &repo_scan_pred),
            ] {
                if let Some(pred) = pred {
                    let sql = text!(
                        "select s.id, s.repo_id, s.container_id, s.status, s.created_at
                       from t_scan s
                      where s.id in (
                          select max(l.id) from t_scan l
                           where {pred} and l.status in ({finished_marks})
                           group by l.{column}
                      )",
                        pred,
                        finished_marks,
                        column
                    );
                    let text = engine.sql(&sql);
                    let mut query = sqlx::query_as::<_, LatestRow>(&text);
                    for status in &finished {
                        query = query.bind(*status);
                    }
                    latest_finished.extend(query.fetch_all(pool).await?);
                }
            }
            // The newest success, however old: the freshness window is applied by the domain, against the one
            // clock the rest of the summary reads — a second `now` in SQL would let a scan sit on both sides
            // of the cutoff in the same answer.
            let mut last_success = Vec::new();
            for (column, pred) in [
                ("container_id", &container_scan_pred),
                ("repo_id", &repo_scan_pred),
            ] {
                if let Some(pred) = pred {
                    let sql = text!(
                        "select s.id, s.repo_id, s.container_id, s.status, s.created_at
                       from t_scan s
                      where s.id in (
                          select max(l.id) from t_scan l
                           where {pred} and l.status = ?
                           group by l.{column}
                      )",
                        pred,
                        column
                    );
                    last_success.extend(
                        sqlx::query_as::<_, LatestRow>(&engine.sql(&sql))
                            .bind(ScanStatus::Completed.wire_name())
                            .fetch_all(pool)
                            .await?,
                    );
                }
            }
            (
                repositories,
                containers,
                latest,
                latest_finished,
                last_success,
            )
        });
    latest.sort_by_key(|row| row.id);
    latest_finished.sort_by_key(|row| row.id);
    last_success.sort_by_key(|row| row.id);
    let names = gate::target_names(db).await?;
    let targets: Vec<(ScanTarget, String)> = repositories
        .into_iter()
        .map(|id| ScanTarget::Repository(RepositoryId(id)))
        .chain(
            containers
                .into_iter()
                .map(|id| ScanTarget::Container(ContainerId(id))),
        )
        .filter(|target| visible.permits(*target))
        .map(|target| {
            let name = names.get(&target).cloned().unwrap_or_default();
            (target, name)
        })
        .collect();

    Ok(OverviewInput {
        targets,
        policies: gate::active_policies(db).await?,
        open_issues: gate::open_issues_by_target(db, visible).await?,
        latest_scans: by_target(latest),
        latest_finished: by_target(latest_finished),
        last_success: by_target(last_success),
        active_rules: crate::rule_sets::active_set(db).await?,
        purl_types: crate::rule_sets::purl_types_by_target(db).await?,
    })
}

/// Each target's scan, keyed by the target; a status this version does not know reads as no scan —
/// the cautious answer, which the verdict then refuses.
fn by_target(rows: Vec<LatestRow>) -> HashMap<ScanTarget, LatestScan> {
    rows.into_iter()
        .filter_map(|row| {
            let target = row
                .repo_id
                .map(|id| ScanTarget::Repository(RepositoryId(id)))
                .or_else(|| {
                    row.container_id
                        .map(|id| ScanTarget::Container(ContainerId(id)))
                })?;
            let status = ScanStatus::from_wire(&row.status)?;
            Some((
                target,
                LatestScan {
                    id: row.id,
                    status,
                    created_at: Instant::from(row.created_at),
                },
            ))
        })
        .collect()
}

/// `SettingsService.asInt`: `Integer.parseInt` of the trimmed value, the default when unreadable —
/// then at least zero.
async fn freshness_days(db: &Database) -> Result<i32> {
    let stored = settings::get(db, FRESHNESS.0).await?;
    let days = stored
        .as_deref()
        .and_then(java_parse_int)
        .and_then(|days| i32::try_from(days).ok())
        .unwrap_or(FRESHNESS.1);
    Ok(days.max(0))
}

/// `TotpService.enrolment`: the active accounts holding a local password, and of those the ones with
/// no second factor — clamped, the two counts being read apart.
async fn password_accounts(db: &Database) -> Result<PasswordAccounts> {
    let (accounts, without): (i64, i64) = on!(db, |pool, engine| {
        let active = engine.flag("is_active");
        let accounts: i64 = sqlx::query_scalar(&engine.sql(&text!(
            "select {} from t_user where {active} = 1 and password is not null",
            engine.as_bigint("count(*)"),
            active
        )))
        .fetch_one(pool)
        .await?;
        let without: i64 = sqlx::query_scalar(&engine.sql(&text!(
            "select {} from t_user where {active} = 1 and password is not null and {} = 0",
            engine.as_bigint("count(*)"),
            engine.flag("mfa_enabled"),
            active
        )))
        .fetch_one(pool)
        .await?;
        (accounts, without)
    });
    Ok(PasswordAccounts {
        accounts,
        without_second_factor: without.min(accounts),
    })
}

#[derive(sqlx::FromRow)]
struct RecentEntry {
    #[sqlx(flatten)]
    entry: crate::audit::StoredEntry,
}

/// `AuditLogService.recentEntriesMatchTheirHashes`: the newest entries each still hash to what they
/// store — the modification case. An entry from before the chaining (no hash) is skipped.
pub async fn recent_entries_match_their_hashes(db: &Database) -> Result<bool> {
    let rows: Vec<RecentEntry> = on!(db, |pool, engine| {
        sqlx::query_as::<_, RecentEntry>(&engine.sql(&text!(
            "select {} from t_audit_log order by `timestamp` desc, id desc limit ?",
            crate::audit::COLUMNS
        )))
        .bind(RECENT_INTEGRITY_WINDOW)
        .fetch_all(pool)
        .await?
    });
    Ok(rows.iter().all(|row| {
        let verifiable = row.entry.verifiable();
        // An erased entry no longer hashes to what it stores, by design: its personal data was pseudonymised after
        // it was hashed. Whether that erasure is genuine — recorded in the chain, at or before it — is
        // `audit::verify_chain`'s to say; counted here, every account deletion would fail the control.
        if verifiable.erased_by.is_some() {
            return true;
        }
        match verifiable.entry_hash.as_deref() {
            None => true,
            Some(stored) if stored.chars().all(is_java_whitespace) => true,
            Some(stored) => stored == compute_entry_hash(&verifiable.entry),
        }
    }))
}

// ------------------------------------------------------------------- the Statement of Applicability

#[derive(sqlx::FromRow)]
struct DeclarationRow {
    framework: String,
    control_id: String,
    applicability: String,
    justification: Option<String>,
    implementation: Option<String>,
    evidence_source: String,
    external_evidence: Option<String>,
    control_owner: Option<String>,
    decided_by: Option<String>,
    decided_at: time::OffsetDateTime,
    reviewed_at: Option<time::OffsetDateTime>,
    review_due_at: Option<time::OffsetDateTime>,
}

const DECLARATION_COLUMNS: &str =
    "framework, control_id, applicability, justification, implementation, evidence_source,
    external_evidence, control_owner, decided_by, decided_at, reviewed_at, review_due_at";

impl TryFrom<DeclarationRow> for Declaration {
    type Error = StorageError;

    /// A value no constant names is a corrupt row, reported — as Java's `valueOf` throws on it.
    fn try_from(row: DeclarationRow) -> Result<Self> {
        let corrupt = |what: &str, value: &str| {
            StorageError::Corrupt(format!(
                "t_control_declaration {}/{}: {what} {value:?}",
                row.framework, row.control_id
            ))
        };
        let applicability = Applicability::from_wire(&row.applicability)
            .ok_or_else(|| corrupt("applicability", &row.applicability))?;
        let evidence_source = EvidenceSource::from_wire(&row.evidence_source)
            .ok_or_else(|| corrupt("evidence source", &row.evidence_source))?;
        let implementation = match row.implementation.as_deref() {
            None => None,
            Some(value) => Some(
                Implementation::from_wire(value).ok_or_else(|| corrupt("implementation", value))?,
            ),
        };
        Ok(Self {
            applicability,
            evidence_source,
            implementation,
            justification: row.justification,
            external_evidence: row.external_evidence,
            owner: row.control_owner,
            decided_by: row.decided_by,
            decided_at: Instant::from(row.decided_at),
            reviewed_at: row.reviewed_at.map(Instant::from),
            review_due_at: row.review_due_at.map(Instant::from),
            framework: row.framework,
            control_id: row.control_id,
        })
    }
}

/// Every declaration, of every framework — the OWASP Top 10's included.
pub async fn declarations(db: &Database) -> Result<Vec<Declaration>> {
    let rows: Vec<DeclarationRow> = on!(db, |pool, engine| {
        sqlx::query_as::<_, DeclarationRow>(&engine.sql(&text!(
            "select {DECLARATION_COLUMNS} from t_control_declaration order by framework, control_id"
        , DECLARATION_COLUMNS)))
        .fetch_all(pool)
        .await?
    });
    rows.into_iter().map(Declaration::try_from).collect()
}

/// The lines whose review date has passed, oldest first, across every framework.
pub async fn reviews_overdue(db: &Database, now: Instant) -> Result<Vec<Declaration>> {
    let rows: Vec<DeclarationRow> = on!(db, |pool, engine| {
        sqlx::query_as::<_, DeclarationRow>(&engine.sql(&text!(
            "select {DECLARATION_COLUMNS} from t_control_declaration
              where review_due_at is not null and review_due_at < ? order by review_due_at asc",
            DECLARATION_COLUMNS
        )))
        .bind(now.offset_date_time())
        .fetch_all(pool)
        .await?
    });
    rows.into_iter().map(Declaration::try_from).collect()
}

/// Writes or revises one line. Writing it is confirming it holds: `reviewed_at` is now.
///
/// **One line per control, whoever writes first.** An update, and an insert only where there was
/// nothing to update; two first declarations at once meet at the unique index on (framework,
/// control), and the one that loses updates the line the other inserted — a revision, as if it had
/// come a moment later.
pub async fn declare(
    db: &Database,
    framework: &str,
    control_id: &str,
    line: &NewDeclaration,
    actor: &str,
    now: Instant,
) -> Result<Declaration> {
    for _ in 0..2 {
        if declare_once(db, framework, control_id, line, actor, now).await? {
            break;
        }
    }
    let row: DeclarationRow = on!(db, |pool, engine| {
        sqlx::query_as::<_, DeclarationRow>(&engine.sql(&text!(
            "select {DECLARATION_COLUMNS} from t_control_declaration where framework = ? and control_id = ?"
        , DECLARATION_COLUMNS)))
        .bind(framework)
        .bind(control_id)
        .fetch_one(pool)
        .await?
    });
    Declaration::try_from(row)
}

/// One attempt: `false` when an insert lost the race to another and the update should be tried again.
async fn declare_once(
    db: &Database,
    framework: &str,
    control_id: &str,
    line: &NewDeclaration,
    actor: &str,
    now: Instant,
) -> Result<bool> {
    let at = now.offset_date_time();
    let due = line.review_due_at.map(Instant::offset_date_time);
    let implementation = line.implementation.map(Implementation::wire_name);
    on!(db, |pool, engine| {
        let updated = sqlx::query(&engine.sql(
            "update t_control_declaration
                set applicability = ?, justification = ?, implementation = ?, evidence_source = ?, external_evidence = ?,
                    control_owner = ?, decided_by = ?, decided_at = ?, reviewed_at = ?, review_due_at = ?
              where framework = ? and control_id = ?",
        ))
        .bind(line.applicability.wire_name())
        .bind(&line.justification)
        .bind(implementation)
        .bind(line.evidence_source.wire_name())
        .bind(&line.external_evidence)
        .bind(&line.owner)
        .bind(actor)
        .bind(at)
        .bind(at)
        .bind(due)
        .bind(framework)
        .bind(control_id)
        .execute(pool)
        .await?;
        if updated.rows_affected() > 0 {
            return Ok(true);
        }
        let inserted = sqlx::query(&engine.sql(
            "insert into t_control_declaration (id, framework, control_id, applicability, justification, implementation,
                                                evidence_source, external_evidence, control_owner, decided_by, decided_at,
                                                reviewed_at, review_due_at)
             values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(framework)
        .bind(control_id)
        .bind(line.applicability.wire_name())
        .bind(&line.justification)
        .bind(implementation)
        .bind(line.evidence_source.wire_name())
        .bind(&line.external_evidence)
        .bind(&line.owner)
        .bind(actor)
        .bind(at)
        .bind(at)
        .bind(due)
        .execute(pool)
        .await;
        match inserted {
            Ok(_) => Ok(true),
            Err(sqlx::Error::Database(error)) if error.is_unique_violation() => Ok(false),
            Err(error) => Err(error.into()),
        }
    })
}

// ------------------------------------------------------------------------------ the certified scope

/// What the certified scope's view is computed from.
#[derive(Debug)]
pub struct ScopeRows {
    pub statement: String,
    pub declared_assets: i64,
    /// Repositories then images, each by id, narrowed to the caller.
    pub in_scope: Vec<ScanTarget>,
    /// Each target's newest scan's creation, whatever its status.
    pub last_scans: HashMap<ScanTarget, Instant>,
    /// `compliance_freshness_days`, at least zero.
    pub freshness_days: i32,
}

/// The certified scope as a caller who sees `visible` reads it.
pub async fn scope(db: &Database, visible: &Visibility) -> Result<ScopeRows> {
    let (repositories, containers, latest) = if visible.is_empty() {
        (Vec::new(), Vec::new(), Vec::new())
    } else {
        let (repo_target_pred, container_target_pred) = match visible {
            Visibility::Everything => (SqlText::new(), SqlText::new()),
            Visibility::Only(targets) => (
                text!(" and {}", repositories_in("id", targets)),
                text!(" and {}", containers_in("id", targets)),
            ),
        };
        let (repo_scan_pred, container_scan_pred) =
            split_predicates("l.repo_id", "l.container_id", visible);
        on!(db, |pool, engine| {
            let repositories: Vec<i64> = if repo_scan_pred.is_some() {
                sqlx::query_scalar(&engine.sql(&text!(
                    "select id from t_repository where {} = 1{repo_target_pred} order by id",
                    engine.flag("in_certified_scope"),
                    repo_target_pred
                )))
                .fetch_all(pool)
                .await?
            } else {
                Vec::new()
            };
            let containers: Vec<i64> = if container_scan_pred.is_some() {
                sqlx::query_scalar(&engine.sql(&text!(
                    "select id from t_container where {} = 1{container_target_pred} order by id",
                    engine.flag("in_certified_scope"),
                    container_target_pred
                )))
                .fetch_all(pool)
                .await?
            } else {
                Vec::new()
            };
            let mut latest: Vec<(Option<i64>, Option<i64>, time::OffsetDateTime)> = Vec::new();
            for (column, pred) in [
                ("container_id", &container_scan_pred),
                ("repo_id", &repo_scan_pred),
            ] {
                if let Some(pred) = pred {
                    let sql = text!(
                        "select s.repo_id, s.container_id, s.created_at
                           from t_scan s
                          where s.id in (
                              select max(l.id) from t_scan l where {pred} group by l.{column}
                          )",
                        pred,
                        column
                    );
                    latest.extend(
                        sqlx::query_as::<_, (Option<i64>, Option<i64>, time::OffsetDateTime)>(
                            &engine.sql(&sql),
                        )
                        .fetch_all(pool)
                        .await?,
                    );
                }
            }
            (repositories, containers, latest)
        })
    };
    let in_scope = repositories
        .into_iter()
        .map(|id| ScanTarget::Repository(RepositoryId(id)))
        .chain(
            containers
                .into_iter()
                .map(|id| ScanTarget::Container(ContainerId(id))),
        )
        .filter(|target| visible.permits(*target))
        .collect();
    let mut last_scans: HashMap<ScanTarget, Instant> = HashMap::new();
    for (repository, container, created_at) in latest {
        // The repository's row when it names both, as every per-target table reads its pair.
        let target = repository
            .map(|id| ScanTarget::Repository(RepositoryId(id)))
            .or_else(|| container.map(|id| ScanTarget::Container(ContainerId(id))));
        if let Some(target) = target {
            let at = Instant::from(created_at);
            last_scans
                .entry(target)
                .and_modify(|seen| *seen = (*seen).max(at))
                .or_insert(at);
        }
    }
    let declared_assets = settings::get(db, scope::ASSETS)
        .await?
        .as_deref()
        .and_then(java_parse_int)
        .unwrap_or(0);
    Ok(ScopeRows {
        statement: settings::get(db, scope::STATEMENT)
            .await?
            .unwrap_or_default(),
        declared_assets,
        in_scope,
        last_scans,
        freshness_days: freshness_days(db).await?,
    })
}

/// Marks a target inside or outside the certified scope — written only where it differs, so the
/// answer says whether anything changed and a concurrent identical change is audited once.
pub async fn set_in_scope(
    db: &Database,
    target: ScanTarget,
    in_scope: bool,
) -> Result<ScopeChange> {
    let table = match target {
        ScanTarget::Repository(_) => "t_repository",
        ScanTarget::Container(_) => "t_container",
    };
    on!(db, |pool, engine| {
        let changed = sqlx::query(&engine.sql(&text!(
            "update {table} set in_certified_scope = ? where id = ? and {} <> ?",
            engine.flag("in_certified_scope"),
            table
        )))
        .bind(in_scope)
        .bind(target.id())
        .bind(i64::from(in_scope))
        .execute(pool)
        .await?;
        if changed.rows_affected() > 0 {
            return Ok(ScopeChange::Changed);
        }
        let exists: i64 = sqlx::query_scalar(&engine.sql(&text!(
            "select {} from {table} where id = ?",
            engine.as_bigint("count(*)"),
            table
        )))
        .bind(target.id())
        .fetch_one(pool)
        .await?;
        Ok(if exists > 0 {
            ScopeChange::Unchanged
        } else {
            ScopeChange::Absent
        })
    })
}
