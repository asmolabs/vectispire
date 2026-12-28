//! `t_triage_rule` — standing triage rules (decision 0050): Java's `TriageRuleRepository`, the writes of
//! `TriageRuleService`, `IssueTriageService.withdrawRuleDecisions` and `StandingRuleApplication`.
//!
//! **Optimistic, as Java's `@Version`.** Every gesture writes the rule back `where revision = ?`, raising
//! it: an approval and a refusal of one rule at the same moment cannot both win — the second matches no
//! row and is answered [`Gesture::ChangedMeanwhile`]. Rules are never deleted, and never edited past their
//! state: the match, the scope and the decision are written once.
//!
//! **The application runs in the sync's transaction** ([`apply_in`]): the issues a scan or an import has
//! just created, each written only while its triage is the `under_review` the sync just gave it, its
//! history entry, the SOC's `TRIAGE_SETTLED` and the audit entry's outbox message all commit with the
//! issues they describe, or none does.

use crate::audit::{Audited, Record};
use crate::{Database, InTransaction, Result, StorageError, on, within};
use crate::{SqlText, text};
use std::collections::{BTreeSet, HashMap};
use time::OffsetDateTime;
use vectispire_domain::account_admin::AccountGesture;
use vectispire_domain::backlog::Filed;
use vectispire_domain::issue::TriageStatus;
use vectispire_domain::issue_view::IssueView;
use vectispire_domain::observation::ObservedFinding;
use vectispire_domain::outbox::Outgoing;
use vectispire_domain::siem::{CefEvent, SecurityEventType};
use vectispire_domain::target::ScanTarget;
use vectispire_domain::triage::TriageOrigin;
use vectispire_domain::triage_rules::TriageRuleViewExt;
use vectispire_domain::triage_rules::{
    Application, Candidate, CreatedBy, Match, RuleScope, Terms, TriageRuleState, TriageRuleView,
    audit_delivery, target_of,
};
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::instant::Instant;

/// Ids per statement: far under every engine's bind-parameter ceiling.
const BATCH: usize = 1_000;
/// How many issues a revocation reads at a time: a rule over a busy repository may carry thousands.
const WITHDRAWAL_PAGE: i64 = 500;

const COLUMNS: &str = "id, state, finding_type, identifier, path_glob, tool, repository_id, project_id, status,
    justification, comment, expires_at, proposed_by, proposed_by_id, proposed_at, approved_by, approved_at,
    ended_by, ended_at, ended_reason, revision, approval";

#[derive(sqlx::FromRow)]
struct RuleRow {
    id: i64,
    state: String,
    finding_type: String,
    identifier: Option<String>,
    path_glob: String,
    tool: Option<String>,
    repository_id: Option<i64>,
    project_id: Option<i64>,
    status: String,
    justification: Option<String>,
    comment: String,
    expires_at: OffsetDateTime,
    proposed_by: String,
    proposed_by_id: Option<i64>,
    proposed_at: OffsetDateTime,
    approved_by: Option<String>,
    approved_at: Option<OffsetDateTime>,
    ended_by: Option<String>,
    ended_at: Option<OffsetDateTime>,
    ended_reason: Option<String>,
    revision: i64,
    approval: Option<String>,
}

/// A rule as stored: what the API shows, the proposer's account id the approver's independence reads, and
/// the revision a gesture's write must name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub view: TriageRuleView,
    pub proposed_by_id: Option<i64>,
    pub revision: i64,
}

impl From<RuleRow> for Rule {
    fn from(r: RuleRow) -> Self {
        Self {
            view: TriageRuleView {
                id: r.id,
                state: r.state.into(),
                finding_type: r.finding_type,
                identifier: r.identifier,
                path_glob: r.path_glob,
                tool: r.tool,
                repository_id: r.repository_id,
                project_id: r.project_id,
                status: r.status.into(),
                justification: r.justification,
                comment: r.comment,
                expires_at: r.expires_at.into(),
                proposed_by: r.proposed_by,
                proposed_at: r.proposed_at.into(),
                approved_by: r.approved_by,
                approved_at: r.approved_at.map(Instant::from),
                approval: r.approval,
                ended_by: r.ended_by,
                ended_at: r.ended_at.map(Instant::from),
                ended_reason: r.ended_reason,
            },
            proposed_by_id: r.proposed_by_id,
            revision: r.revision,
        }
    }
}

// ------------------------------------------------------------------ reads

/// Every rule, newest first: the audit dossier's, whose reader sees every target. A list for a caller goes
/// through [`seen`], which narrows it in the statement.
pub async fn all(db: &Database) -> Result<Vec<Rule>> {
    let rows: Vec<RuleRow> = on!(db, |pool, engine| {
        sqlx::query_as::<_, RuleRow>(&engine.sql(&text!(
            "select {COLUMNS} from t_triage_rule order by id desc",
            COLUMNS
        )))
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(Rule::from).collect())
}

/// Who reads the rules: what it sees of the estate, and the projects granted to it as such.
#[derive(Debug, Clone, Copy)]
pub struct Reader<'a> {
    pub visibility: &'a Visibility,
    pub granted_projects: &'a BTreeSet<i64>,
}

/// The predicate true of a rule whose scope `reader` sees, or `None` for a reader of everything — the
/// tree's rule (`SolutionQueryService.visibleProject`): a rule over a repository when the repository is seen;
/// a rule over a project when the project is granted as such or one target filed in it is seen. A row naming
/// neither scope is seen by nobody but a reader of everything, as the check constraint should have refused it.
fn seen_by(reader: Reader<'_>) -> Option<SqlText> {
    let Visibility::Only(targets) = reader.visibility else {
        return None;
    };
    let granted = crate::narrowing::ids_in(
        "project_id",
        &SqlText::joined(reader.granted_projects.iter().copied(), ", "),
    );
    Some(text!(
        "({} or (repository_id is null and ({granted}
            or project_id in (select project_id from t_repository where {})
            or project_id in (select project_id from t_container where {}))))",
        crate::narrowing::repositories_in("repository_id", targets),
        granted,
        crate::narrowing::repositories_in("id", targets),
        crate::narrowing::containers_in("id", targets)
    ))
}

/// The rules whose scope `reader` sees, in `state` or in every one, newest first — **narrowed in the
/// statement** (A-9). The list once read every rule and asked, rule by rule, whether the caller saw its scope:
/// a read of the whole table and a query per project for a reader who sees one repository.
pub async fn seen(
    db: &Database,
    state: Option<TriageRuleState>,
    reader: Reader<'_>,
) -> Result<Vec<Rule>> {
    let mut conditions = Vec::with_capacity(2);
    if state.is_some() {
        conditions.push(SqlText::from("state = ?"));
    }
    conditions.extend(seen_by(reader));
    let narrowed = if conditions.is_empty() {
        SqlText::new()
    } else {
        text!(" where {}", SqlText::joined(conditions, " and "))
    };
    let rows: Vec<RuleRow> = on!(db, |pool, engine| {
        let text = text!(
            "select {COLUMNS} from t_triage_rule{narrowed} order by id desc",
            COLUMNS,
            narrowed
        );
        let sql = engine.sql(&text);
        let mut query = sqlx::query_as::<_, RuleRow>(&sql);
        if let Some(state) = state {
            query = query.bind(state.wire_name());
        }
        query.fetch_all(pool).await?
    });
    Ok(rows.into_iter().map(Rule::from).collect())
}

/// The rules in one of `states`, newest first: what the exceptions register and the approval queue read,
/// each asking afterwards whether its reader sees the rule's scope **whole**.
pub async fn in_states(db: &Database, states: &[TriageRuleState]) -> Result<Vec<Rule>> {
    if states.is_empty() {
        return Ok(Vec::new());
    }
    let marks = crate::marks(states.len());
    let rows: Vec<RuleRow> = on!(db, |pool, engine| {
        let text = text!(
            "select {COLUMNS} from t_triage_rule where state in ({marks}) order by id desc",
            COLUMNS,
            marks
        );
        let sql = engine.sql(&text);
        let mut query = sqlx::query_as::<_, RuleRow>(&sql);
        for state in states {
            query = query.bind(state.wire_name());
        }
        query.fetch_all(pool).await?
    });
    Ok(rows.into_iter().map(Rule::from).collect())
}

/// One rule, or `None`.
pub async fn find(db: &Database, id: i64) -> Result<Option<Rule>> {
    let row: Option<RuleRow> = on!(db, |pool, engine| {
        sqlx::query_as::<_, RuleRow>(&engine.sql(&text!(
            "select {COLUMNS} from t_triage_rule where id = ?",
            COLUMNS
        )))
        .bind(id)
        .fetch_optional(pool)
        .await?
    });
    Ok(row.map(Rule::from))
}

/// [`find`], in the caller's transaction: the rule as the gesture being written leaves it.
async fn find_in(tx: &mut InTransaction<'_, '_>, id: i64) -> Result<Option<Rule>> {
    let row: Option<RuleRow> = within!(tx, |connection, engine| {
        sqlx::query_as::<_, RuleRow>(&engine.sql(&text!(
            "select {COLUMNS} from t_triage_rule where id = ?",
            COLUMNS
        )))
        .bind(id)
        .fetch_optional(&mut *connection)
        .await?
    });
    Ok(row.map(Rule::from))
}

/// The rule as the gesture left it, read in its transaction, with the audit entries `audit` makes of it held
/// there too — **a rule granted, refused or withdrawn commits with its entry, or neither does** (A-4).
async fn audited(
    tx: &mut InTransaction<'_, '_>,
    id: i64,
    audit: &impl Fn(&Rule) -> Vec<Record>,
    now: Instant,
) -> Result<Option<Audited<Rule>>> {
    let Some(rule) = find_in(tx, id).await? else {
        return Ok(None);
    };
    let held = crate::audit::hold_all(tx, &audit(&rule), now).await?;
    Ok(Some(Audited { value: rule, held }))
}

/// The rules of these ids that exist, by id — what an export names an issue's rule and its approver by.
pub async fn by_ids(db: &Database, ids: &[i64]) -> Result<HashMap<i64, Rule>> {
    let mut found = HashMap::new();
    for batch in ids.chunks(BATCH) {
        let marks = crate::marks(batch.len());
        let rows: Vec<RuleRow> = on!(db, |pool, engine| {
            let text = text!(
                "select {COLUMNS} from t_triage_rule where id in ({marks})",
                COLUMNS,
                marks
            );
            let sql = engine.sql(&text);
            let mut query = sqlx::query_as::<_, RuleRow>(&sql);
            for id in batch {
                query = query.bind(*id);
            }
            query.fetch_all(pool).await?
        });
        found.extend(rows.into_iter().map(|row| (row.id, Rule::from(row))));
    }
    Ok(found)
}

/// How many issues carry each of these rules' decision now; a rule carried by none has no entry.
pub async fn issue_counts(db: &Database, ids: &[i64]) -> Result<HashMap<i64, i64>> {
    let mut counts = HashMap::new();
    for batch in ids.chunks(BATCH) {
        let marks = crate::marks(batch.len());
        let rows: Vec<(i64, i64)> = on!(db, |pool, engine| {
            let text = text!(
                "select triage_rule_id, {} from t_issue where triage_rule_id in ({marks}) group by triage_rule_id",
                engine.as_bigint("count(id)"),
                marks
            );
            let sql = engine.sql(&text);
            let mut query = sqlx::query_as::<_, (i64, i64)>(&sql);
            for id in batch {
                query = query.bind(*id);
            }
            query.fetch_all(pool).await?
        });
        counts.extend(rows);
    }
    Ok(counts)
}

/// The project a target is filed in now, if any.
pub async fn project_of(db: &Database, target: ScanTarget) -> Result<Option<i64>> {
    let project: Option<Option<i64>> = on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql(&text!(
            "select project_id from {} where id = ?",
            table_of(target)
        )))
        .bind(target.id())
        .fetch_optional(pool)
        .await?
    });
    Ok(project.flatten())
}

const fn table_of(target: ScanTarget) -> &'static str {
    match target {
        ScanTarget::Repository(_) => "t_repository",
        ScanTarget::Container(_) => "t_container",
    }
}

/// The most recent gesture `administrator` made on `account`'s account since `since` — created it, reset its
/// password, changed its role — or `None`: what the approver's independence refuses on.
pub async fn administered(
    db: &Database,
    administrator: i64,
    account: i64,
    since: Instant,
) -> Result<Option<AccountGesture>> {
    let gestures: Vec<String> = on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql(
            "select gesture from t_account_administration
              where administrator_id = ? and account_id = ? and administrator_id <> account_id and occurred_at >= ?
              order by occurred_at desc, id desc",
        ))
        .bind(administrator)
        .bind(account)
        .bind(since.offset_date_time())
        .fetch_all(pool)
        .await?
    });
    Ok(gestures
        .iter()
        .find_map(|gesture| AccountGesture::from_wire(gesture)))
}

// ------------------------------------------------------------------ gestures

/// A rule as proposed, validated, scoped and attributed.
#[derive(Debug, Clone, Copy)]
pub struct Proposed<'a> {
    pub terms: &'a Terms,
    pub scope: RuleScope,
    pub proposed_by: &'a str,
    pub proposed_by_id: i64,
    pub at: Instant,
}

/// Writes a new rule; the rule as stored, and the entries `audit` makes of it, held with it.
pub async fn insert(
    db: &Database,
    proposed: &Proposed<'_>,
    audit: impl Fn(&Rule) -> Vec<Record>,
) -> Result<Audited<Rule>> {
    crate::eviction::rerun_on_eviction(|| insert_once(db, proposed, &audit)).await
}

async fn insert_once(
    db: &Database,
    proposed: &Proposed<'_>,
    audit: &impl Fn(&Rule) -> Vec<Record>,
) -> Result<Audited<Rule>> {
    let Proposed {
        terms,
        scope,
        proposed_by,
        proposed_by_id,
        at,
    } = *proposed;
    // Always waiting for a second person (lot I §4): a rule is an exception standing for every issue it will
    // settle, and its proposer never approves it — an approver's own proposal and four-eyes switched off
    // included. 2.0 made such a proposal active at once; V12 marks those rules `legacy`.
    let state = TriageRuleState::PendingApproval;
    let (repository_id, project_id) = match scope {
        RuleScope::Repository(id) => (Some(id), None),
        RuleScope::Project(id) => (None, Some(id)),
    };
    let sql = "insert into t_triage_rule (state, finding_type, identifier, path_glob, tool, repository_id, project_id,
                   status, justification, comment, expires_at, proposed_by, proposed_by_id, proposed_at, revision)
               values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)";
    macro_rules! bound {
        ($query:expr) => {
            $query
                .bind(state.wire_name())
                .bind(terms.matching.kind.wire_name())
                .bind(&terms.matching.identifier)
                .bind(terms.matching.path.pattern())
                .bind(&terms.matching.tool)
                .bind(repository_id)
                .bind(project_id)
                .bind(terms.decision.status.wire_name())
                .bind(terms.decision.justification.map(|j| j.wire_name()))
                .bind(&terms.decision.comment)
                .bind(terms.decision.expires_at.offset_date_time())
                .bind(proposed_by)
                .bind(proposed_by_id)
                .bind(at.offset_date_time())
        };
    }
    let vanished = |id: i64| StorageError::Corrupt(format!("rule {id} vanished after its insert"));
    match db.pool() {
        crate::Pool::MySql(pool) => {
            let mut transaction = pool.begin().await?;
            let done = bound!(sqlx::query(sql)).execute(&mut *transaction).await?;
            let id = i64::try_from(done.last_insert_id())
                .map_err(|_| StorageError::Corrupt("a rule id past i64".to_owned()))?;
            let written = audited(&mut (&mut transaction).into(), id, audit, at)
                .await?
                .ok_or_else(|| vanished(id))?;
            transaction.commit().await?;
            Ok(written)
        }
        crate::Pool::Postgres(pool) => {
            let mut transaction = pool.begin().await?;
            let text = text!("{} returning id", crate::Engine::Postgres.sql(sql));
            let id = bound!(sqlx::query_scalar::<_, i64>(
                &crate::Engine::Postgres.sql(&text)
            ))
            .fetch_one(&mut *transaction)
            .await?;
            let written = audited(&mut (&mut transaction).into(), id, audit, at)
                .await?
                .ok_or_else(|| vanished(id))?;
            transaction.commit().await?;
            Ok(written)
        }
    }
}

/// What a gesture's write found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Gesture<T> {
    Done(T),
    /// Somebody else's gesture on the rule committed first: nothing was written.
    ChangedMeanwhile,
    /// A revocation found one of the rule's issues written by a scan or a person meanwhile: nothing was
    /// written, the rule's state included.
    IssueChangedMeanwhile,
}

/// Makes a waiting rule active, approved by `approver` now — if nobody acted on it since it was read.
pub async fn activate(
    db: &Database,
    rule: &Rule,
    approver: &str,
    at: Instant,
    audit: impl Fn(&Rule) -> Vec<Record>,
) -> Result<Gesture<Audited<Rule>>> {
    crate::eviction::rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            let mut transaction = pool.begin().await?;
            let updated = sqlx::query(&engine.sql(
                "update t_triage_rule set state = ?, approved_by = ?, approved_at = ?, approval = ?, revision = revision + 1
                  where id = ? and revision = ?",
            ))
            .bind(TriageRuleState::Active.wire_name())
            .bind(approver)
            .bind(at.offset_date_time())
            .bind(vectispire_domain::triage::Approval::FourEyes.wire_name())
            .bind(rule.view.id)
            .bind(rule.revision)
            .execute(&mut *transaction)
            .await?
            .rows_affected();
            let written = reread(&mut (&mut transaction).into(), rule.view.id, updated, &audit, at).await?;
            transaction.commit().await?;
            Ok(written)
        })
    })
    .await
}

/// How a rule stopped applying.
#[derive(Debug, Clone, Copy)]
pub struct Ending<'a> {
    pub state: TriageRuleState,
    /// `None` for a lapse, which nobody decided.
    pub actor: Option<&'a str>,
    pub at: Instant,
    pub reason: Option<&'a str>,
}

/// Ends a rule — refused, retired — if nobody acted on it since it was read. A revocation is [`revoke`]:
/// its issues move with it.
pub async fn end(
    db: &Database,
    rule: &Rule,
    ending: Ending<'_>,
    audit: impl Fn(&Rule) -> Vec<Record>,
) -> Result<Gesture<Audited<Rule>>> {
    crate::eviction::rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            let mut transaction = pool.begin().await?;
            let updated = sqlx::query(&engine.sql(END))
                .bind(ending.state.wire_name())
                .bind(ending.actor)
                .bind(ending.at.offset_date_time())
                .bind(ending.reason)
                .bind(rule.view.id)
                .bind(rule.revision)
                .execute(&mut *transaction)
                .await?
                .rows_affected();
            let written = reread(
                &mut (&mut transaction).into(),
                rule.view.id,
                updated,
                &audit,
                ending.at,
            )
            .await?;
            transaction.commit().await?;
            Ok(written)
        })
    })
    .await
}

const END: &str = "update t_triage_rule set state = ?, ended_by = ?, ended_at = ?, ended_reason = ?, revision = revision + 1
                    where id = ? and revision = ?";

async fn reread(
    tx: &mut InTransaction<'_, '_>,
    id: i64,
    updated: u64,
    audit: &impl Fn(&Rule) -> Vec<Record>,
    now: Instant,
) -> Result<Gesture<Audited<Rule>>> {
    // The revision always moves, so MySQL's affected rows (changed, not matched) is one exactly when the row
    // matched. Nothing written, nothing held: the commit that follows commits nothing.
    if updated != 1 {
        return Ok(Gesture::ChangedMeanwhile);
    }
    Ok(audited(tx, id, audit, now)
        .await?
        .map_or(Gesture::ChangedMeanwhile, Gesture::Done))
}

/// Withdraws a rule and sends back under review every issue still carrying its decision — each with a
/// `review` entry naming the rule and the person who revoked it — **in one transaction**: a rule marked
/// revoked whose issues still read settled would be the one inconsistency nobody would look for. An issue a
/// scan or a person wrote meanwhile refuses the whole revocation by its revision, as a bulk triage would be
/// refused. Only the issues carrying the rule now: one a person decided since, or that came back through its
/// expiry, carries none and is left as it stands. The rule as revoked, and how many issues went back.
pub async fn revoke(
    db: &Database,
    rule: &Rule,
    ending: Ending<'_>,
    comment: &str,
    audit: impl Fn(&Rule, usize) -> Vec<Record>,
) -> Result<Gesture<Audited<(Rule, usize)>>> {
    crate::eviction::rerun_on_eviction(|| revoke_once(db, rule, ending, comment, &audit)).await
}

async fn revoke_once(
    db: &Database,
    rule: &Rule,
    ending: Ending<'_>,
    comment: &str,
    audit: &impl Fn(&Rule, usize) -> Vec<Record>,
) -> Result<Gesture<Audited<(Rule, usize)>>> {
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        let updated = sqlx::query(&engine.sql(END))
            .bind(TriageRuleState::Revoked.wire_name())
            .bind(ending.actor)
            .bind(ending.at.offset_date_time())
            .bind(ending.reason)
            .bind(rule.view.id)
            .bind(rule.revision)
            .execute(&mut *transaction)
            .await?
            .rows_affected();
        if updated != 1 {
            // Dropped without a commit: rolled back.
            return Ok(Gesture::ChangedMeanwhile);
        }
        let Some(withdrawn) = withdraw_in(
            &mut (&mut transaction).into(),
            rule.view.id,
            ending.actor,
            comment,
            ending.at,
        )
        .await?
        else {
            return Ok(Gesture::IssueChangedMeanwhile);
        };
        let Some(written) = audited(
            &mut (&mut transaction).into(),
            rule.view.id,
            &|revoked: &Rule| audit(revoked, withdrawn),
            ending.at,
        )
        .await?
        else {
            return Ok(Gesture::ChangedMeanwhile);
        };
        transaction.commit().await?;
        Ok(Gesture::Done(Audited {
            value: (written.value, withdrawn),
            held: written.held,
        }))
    })
}

#[derive(sqlx::FromRow)]
struct Carried {
    id: i64,
    revision: i64,
    triage_status: Option<String>,
    triage_justification: Option<String>,
    last_seen_scan_id: Option<i64>,
}

/// `None` when an issue changed meanwhile: the caller rolls back.
async fn withdraw_in(
    tx: &mut InTransaction<'_, '_>,
    rule_id: i64,
    actor: Option<&str>,
    comment: &str,
    at: Instant,
) -> Result<Option<usize>> {
    let mut withdrawn = 0;
    let mut after = 0_i64;
    loop {
        let page: Vec<Carried> = within!(tx, |conn, engine| {
            sqlx::query_as::<_, Carried>(&engine.sql(
                "select id, revision, triage_status, triage_justification, last_seen_scan_id from t_issue
                  where triage_rule_id = ? and id > ? order by id limit ?",
            ))
            .bind(rule_id)
            .bind(after)
            .bind(WITHDRAWAL_PAGE)
            .fetch_all(&mut *conn)
            .await?
        });
        let Some(last) = page.last() else {
            return Ok(Some(withdrawn));
        };
        after = last.id;
        for issue in &page {
            // Cleared like a revoked review's: a date left would bring the withdrawn decision back through
            // the expiry as though it had merely lapsed.
            let updated = within!(tx, |conn, engine| {
                sqlx::query(&engine.sql(
                    "update t_issue set triage_status = ?, triage_expires_at = null, triage_requested_status = null,
                            triage_rule_id = null, revision = revision + 1
                      where id = ? and revision = ?",
                ))
                .bind(TriageStatus::UnderReview.wire_name())
                .bind(issue.id)
                .bind(issue.revision)
                .execute(&mut *conn)
                .await?
                .rows_affected()
            });
            if updated != 1 {
                return Ok(None);
            }
            within!(tx, |conn, engine| {
                sqlx::query(&engine.sql(
                    "insert into t_issue_triage_event (issue_id, from_status, to_status, justification, comment, actor,
                                                       origin, occurred_at, expires_at, scan_id, rule_id)
                     values (?, ?, ?, ?, ?, ?, ?, ?, null, ?, ?)",
                ))
                .bind(issue.id)
                .bind(
                    issue
                        .triage_status
                        .as_deref()
                        .unwrap_or(TriageStatus::UnderReview.wire_name()),
                )
                .bind(TriageStatus::UnderReview.wire_name())
                .bind(&issue.triage_justification)
                .bind(comment)
                .bind(actor)
                .bind(TriageOrigin::Review.wire_name())
                .bind(at.offset_date_time())
                .bind(issue.last_seen_scan_id)
                .bind(rule_id)
                .execute(&mut *conn)
                .await?;
            });
            withdrawn += 1;
        }
    }
}

/// Marks lapsed every rule — active, or still waiting — whose review date has come, from the maintenance
/// turn: the rules marked. Their issues come back under review through the triage expiry, which they reach
/// the same hour: each took the rule's date as its own. A rule somebody acted on meanwhile is left as they
/// left it; the next turn reads it again.
pub async fn lapse_due(
    db: &Database,
    now: Instant,
    audit: impl Fn(&Rule) -> Vec<Record>,
) -> Result<Vec<Audited<Rule>>> {
    let due: Vec<RuleRow> = on!(db, |pool, engine| {
        sqlx::query_as::<_, RuleRow>(&engine.sql(&text!(
            "select {COLUMNS} from t_triage_rule where state in (?, ?) and expires_at <= ? order by id"
        , COLUMNS)))
        .bind(TriageRuleState::Active.wire_name())
        .bind(TriageRuleState::PendingApproval.wire_name())
        .bind(now.offset_date_time())
        .fetch_all(pool)
        .await?
    });
    let mut lapsed = Vec::new();
    for rule in due.into_iter().map(Rule::from) {
        let ending = Ending {
            state: TriageRuleState::Lapsed,
            actor: None,
            at: now,
            reason: Some("Its review date passed."),
        };
        if let Gesture::Done(rule) = end(db, &rule, ending, &audit).await? {
            lapsed.push(rule);
        }
    }
    Ok(lapsed)
}

/// A target's open issues of one type still under review, by id after `after` — the candidates a rule's
/// preview reads its glob over. The identifier, the tool and the path are matched by the rule itself, the
/// only place the glob is understood.
pub async fn candidates(
    db: &Database,
    target: ScanTarget,
    kind: &str,
    after: i64,
    limit: i64,
) -> Result<Vec<IssueView>> {
    crate::issues::under_review_after(db, target, kind, after, limit).await
}

// ------------------------------------------------------------------ the application

/// A created issue, and the finding it was created from, whole.
#[derive(Debug, Clone, Copy)]
pub struct Created<'a> {
    /// Its place among the fold's new issues.
    pub index: usize,
    pub finding: &'a ObservedFinding,
}

/// A rule that may apply now, with its match read once for the whole scan.
struct Standing {
    view: TriageRuleView,
    matching: Match,
}

/// Settles each created issue the oldest matching active rule covers, in the sync's transaction — the issue,
/// its history entry, the SOC's event and the audit entry's message. `issues` are the fold's new issues; those
/// settled are updated in place, so the leak events that follow name their rule. One [`Application`] per rule.
pub async fn apply_in(
    tx: &mut InTransaction<'_, '_>,
    target: ScanTarget,
    by: CreatedBy<'_>,
    issues: &mut [Filed],
    created: &[Created<'_>],
    now: Instant,
) -> Result<Vec<Application>> {
    if created.is_empty() {
        return Ok(Vec::new());
    }
    let standing = active_for(tx, target, now).await?;
    if standing.is_empty() {
        return Ok(Vec::new());
    }
    let scan_id = match by {
        CreatedBy::Scan(id) => Some(id),
        CreatedBy::Import(_) => None,
    };
    let mut applications: Vec<Application> = Vec::new();
    for one in created {
        let Some(filed) = issues.get_mut(one.index) else {
            continue;
        };
        if filed.issue.triage.status != TriageStatus::UnderReview {
            continue;
        }
        let finding = one.finding;
        let candidate = Candidate {
            kind: finding.kind.wire_name(),
            identifier: finding.identifier.as_deref(),
            path: finding.file_path.as_deref(),
            tool: finding.tool.as_deref(),
        };
        // Oldest first: when several match, the oldest applies and the history names it. No merging.
        let Some(rule) = standing.iter().find(|s| s.matching.matches(&candidate)) else {
            continue;
        };
        let rule = &rule.view;
        let updated = within!(tx, |conn, engine| {
            // Nobody looked at this issue: naming the rule's author or approver here would attribute a
            // decision to a person who never saw it — the reason an expiry and a reopening carry no actor.
            sqlx::query(&engine.sql(
                "update t_issue set triage_status = ?, triage_justification = ?, triage_comment = ?, triaged_by = null,
                        triaged_at = ?, triage_expires_at = ?, triage_requested_status = null, triage_rule_id = ?,
                        revision = revision + 1
                  where id = ? and triage_status = ?",
            ))
            .bind(rule.status.as_str())
            .bind(&rule.justification)
            .bind(&rule.comment)
            .bind(now.offset_date_time())
            .bind(rule.expires_at.offset_date_time())
            .bind(rule.id)
            .bind(filed.id)
            .bind(TriageStatus::UnderReview.wire_name())
            .execute(&mut *conn)
            .await?
            .rows_affected()
        });
        if updated != 1 {
            continue;
        }
        within!(tx, |conn, engine| {
            sqlx::query(&engine.sql(
                "insert into t_issue_triage_event (issue_id, from_status, to_status, justification, comment, actor,
                                                   origin, occurred_at, expires_at, scan_id, rule_id)
                 values (?, ?, ?, ?, ?, null, ?, ?, ?, ?, ?)",
            ))
            .bind(filed.id)
            .bind(TriageStatus::UnderReview.wire_name())
            .bind(rule.status.as_str())
            .bind(&rule.justification)
            .bind(&rule.comment)
            .bind(TriageOrigin::Rule.wire_name())
            .bind(now.offset_date_time())
            .bind(rule.expires_at.offset_date_time())
            .bind(scan_id)
            .bind(rule.id)
            .execute(&mut *conn)
            .await?;
        });
        if let Some(status) = TriageStatus::from_wire(&rule.status) {
            filed.issue.triage.status = status;
        }
        filed
            .issue
            .triage
            .justification
            .clone_from(&rule.justification);
        filed.issue.triage.triaged_by = None;
        filed.issue.triage.triaged_at = Some(now);
        filed.issue.triage.rule_id = Some(rule.id);
        match applications.iter_mut().find(|a| a.rule_id == rule.id) {
            Some(application) => application.count += 1,
            None => applications.push(Application {
                rule_id: rule.id,
                identifier: rule.identifier.clone(),
                decision: rule.decision(),
                count: 1,
            }),
        }
    }
    for application in &applications {
        let sentence = application.sentence(target, by, now);
        let event = CefEvent::builder(SecurityEventType::TriageSettled, now)
            .message(Some(&sentence))
            .target(Some(&target_of(target)))
            .identifier(application.identifier.as_deref())
            .action(Some(TriageOrigin::Rule.wire_name()))
            .build();
        crate::siem::queue_in(reborrow(tx), &event, now).await?;
        let queued = audit_delivery::Queued {
            rule_id: application.rule_id,
            description: sentence,
        };
        let message = Outgoing::new(audit_delivery::TYPE, &queued).map_err(|error| {
            StorageError::Corrupt(format!("a rule's audit did not serialize: {error}"))
        })?;
        crate::outbox::enqueue_in(reborrow(tx), &message, None, now).await?;
    }
    Ok(applications)
}

/// The target's active rules — its own and its project's, read now so that a repository filed into the
/// project later is covered and one moved out is not — still before their review date, oldest first.
async fn active_for(
    tx: &mut InTransaction<'_, '_>,
    target: ScanTarget,
    now: Instant,
) -> Result<Vec<Standing>> {
    let table = table_of(target);
    let rows: Vec<RuleRow> = within!(tx, |conn, engine| {
        let mut sql = text!(
            "select {COLUMNS} from t_triage_rule
              where state = ? and (project_id = (select project_id from {table} where id = ?)",
            COLUMNS,
            table
        );
        if matches!(target, ScanTarget::Repository(_)) {
            sql.push(" or repository_id = ?");
        }
        sql.push(") order by id");
        let text = engine.sql(&sql);
        let mut query = sqlx::query_as::<_, RuleRow>(&text)
            .bind(TriageRuleState::Active.wire_name())
            .bind(target.id());
        if matches!(target, ScanTarget::Repository(_)) {
            query = query.bind(target.id());
        }
        query.fetch_all(&mut *conn).await?
    });
    Ok(rows
        .into_iter()
        .map(Rule::from)
        // The hourly turn marks a rule lapsed; until it has, its date already says it decides nothing.
        .filter(|rule| rule.view.expires_at > now)
        .filter_map(|rule| {
            let matching = rule.view.matching();
            if matching.is_none() {
                tracing::warn!(
                    rule = rule.view.id,
                    "a standing triage rule no longer reads (its type or its glob); it applies to nothing"
                );
            }
            matching.map(|matching| Standing {
                view: rule.view,
                matching,
            })
        })
        .collect())
}

fn reborrow<'a, 'c>(tx: &'a mut InTransaction<'_, 'c>) -> InTransaction<'a, 'c> {
    match tx {
        InTransaction::MySql(transaction) => InTransaction::MySql(transaction),
        InTransaction::Postgres(transaction) => InTransaction::Postgres(transaction),
    }
}
