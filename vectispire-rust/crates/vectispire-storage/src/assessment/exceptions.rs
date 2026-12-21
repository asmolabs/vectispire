//! The exceptions register and its periodic review — Java's `IssueRepository.findWithException…` and
//! `IssueTriageService.review` over `t_issue` and `t_issue_triage_event`.
//!
//! **A restricted reader's page is read within its targets, in the statement**, and the figures are counted
//! there too: nothing the reader cannot see is read, so nothing of it can leak through a page boundary.

use crate::SqlText;
use crate::narrowing::targets_in;
use crate::text;
use crate::{Database, Result, on};
use std::collections::HashMap;
use vectispire_domain::exceptions::{
    Applied, Change, DECISIONS, ExceptedIssue, HistoryEntry, RegisterCounts, ReviewDecision,
};
use vectispire_domain::issue::TriageStatus;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::target_names::TargetNames;
use vectispire_domain::triage::{Refusal, TriageOrigin};
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::instant::Instant;

fn statuses() -> SqlText {
    SqlText::joined(DECISIONS.iter().map(|s| text!("'{}'", s.wire_name())), ", ")
}

/// The reader's register: an issue naming no target is listed to a reader of the whole estate only.
fn narrowed(visible: &Visibility) -> SqlText {
    visible.as_filter().map_or_else(
        || SqlText::from("1 = 1"),
        |targets| targets_in("i.repo_id", "i.container_id", targets),
    )
}

#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    identifier: Option<String>,
    severity: Option<String>,
    repo_id: Option<i64>,
    container_id: Option<i64>,
    triage_status: String,
    triage_requested_status: Option<String>,
    triage_justification: Option<String>,
    triage_comment: Option<String>,
    triaged_by: Option<String>,
    triaged_at: Option<time::OffsetDateTime>,
    triage_expires_at: Option<time::OffsetDateTime>,
    triage_rule_id: Option<i64>,
    triage_requested_by: Option<String>,
    triage_requested_at: Option<time::OffsetDateTime>,
    triage_approved_by: Option<String>,
    triage_approved_at: Option<time::OffsetDateTime>,
    triage_approval: Option<String>,
}

/// One page of the register, newest decision first — a decision with no date last on both engines — each
/// issue with its history oldest first.
pub async fn page(
    db: &Database,
    visible: &Visibility,
    window: ListWindow,
    names: &TargetNames,
) -> Result<Vec<(ExceptedIssue, Vec<HistoryEntry>)>> {
    read(
        db,
        visible,
        &text!("i.triage_status in ({})", statuses()),
        window,
        names,
    )
    .await
}

/// The four-eyes queue the reader sees: every exception waiting for a second person, newest request first, at
/// most `window`'s page.
pub async fn pending(
    db: &Database,
    visible: &Visibility,
    window: ListWindow,
    names: &TargetNames,
) -> Result<Vec<(ExceptedIssue, Vec<HistoryEntry>)>> {
    read(
        db,
        visible,
        &text!(
            "i.triage_status = '{}'",
            TriageStatus::PendingApproval.wire_name()
        ),
        window,
        names,
    )
    .await
}

async fn read(
    db: &Database,
    visible: &Visibility,
    condition: &SqlText,
    window: ListWindow,
    names: &TargetNames,
) -> Result<Vec<(ExceptedIssue, Vec<HistoryEntry>)>> {
    if visible.is_empty() {
        return Ok(Vec::new());
    }
    let text = text!(
        "select i.id, i.identifier, i.severity, i.repo_id, i.container_id, i.triage_status, i.triage_requested_status,
                i.triage_justification, i.triage_comment, i.triaged_by, i.triaged_at, i.triage_expires_at,
                i.triage_rule_id, i.triage_requested_by, i.triage_requested_at, i.triage_approved_by,
                i.triage_approved_at, i.triage_approval
           from t_issue i
          where {condition} and {}
          order by case when i.triaged_at is null then 1 else 0 end, i.triaged_at desc, i.id desc
          limit ? offset ?", narrowed(visible), condition);
    let rows: Vec<Row> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&text))
            .bind(i64::from(window.limit()))
            .bind(i64::from(window.offset()))
            .fetch_all(pool)
            .await?
    });
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    #[derive(sqlx::FromRow)]
    struct EventRow {
        issue_id: i64,
        to_status: String,
        origin: Option<String>,
        actor: Option<String>,
        occurred_at: time::OffsetDateTime,
    }
    let marks = crate::marks(rows.len());
    let event_sql = text!(
        "select issue_id, to_status, origin, actor, occurred_at from t_issue_triage_event
          where issue_id in ({marks}) order by occurred_at asc, id asc",
        marks
    );
    let events: Vec<EventRow> = on!(db, |pool, engine| {
        let sql = engine.sql(&event_sql);
        let mut query = sqlx::query_as(&sql);
        for row in &rows {
            query = query.bind(row.id);
        }
        query.fetch_all(pool).await?
    });
    let mut histories: HashMap<i64, Vec<HistoryEntry>> = HashMap::with_capacity(rows.len());
    for event in events {
        histories
            .entry(event.issue_id)
            .or_default()
            .push(HistoryEntry {
                to_status: event.to_status,
                origin: event.origin,
                actor: event.actor,
                occurred_at: Instant::from(event.occurred_at),
            });
    }
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let target_name = match ScanTarget::of_columns(row.repo_id, row.container_id) {
            Some(_) => Some(names.of(row.repo_id, row.container_id)),
            None => None,
        };
        let history = histories.remove(&row.id).unwrap_or_default();
        out.push((
            ExceptedIssue {
                id: row.id,
                identifier: row.identifier,
                severity: row.severity.map(Into::into),
                repository_id: row.repo_id,
                container_id: row.container_id,
                target_name,
                triage_status: row.triage_status.into(),
                requested_status: row.triage_requested_status.map(Into::into),
                justification: row.triage_justification,
                comment: row.triage_comment,
                triaged_by: row.triaged_by,
                triaged_at: row.triaged_at.map(Instant::from),
                expires_at: row.triage_expires_at.map(Instant::from),
                rule_id: row.triage_rule_id,
                requested_by: row.triage_requested_by,
                requested_at: row.triage_requested_at.map(Instant::from),
                approved_by: row.triage_approved_by,
                approved_at: row.triage_approved_at.map(Instant::from),
                approval: row.triage_approval,
            },
            history,
        ));
    }
    Ok(out)
}

/// The register's figures over everything the reader may see.
pub async fn counts(db: &Database, visible: &Visibility, now: Instant) -> Result<RegisterCounts> {
    if visible.is_empty() {
        return Ok(RegisterCounts::default());
    }
    let (statuses, narrowed) = (statuses(), narrowed(visible));
    let (granted, awaiting, lapsed, never): (i64, i64, i64, i64) = on!(db, |pool, engine| {
        let sum = |condition: &'static str| {
            engine.as_bigint(text!(
                "coalesce(sum(case when {condition} then 1 else 0 end), 0)",
                condition
            ))
        };
        let sql = text!(
            "select {granted}, {awaiting}, {lapsed}, {never}
           from t_issue i
          where i.triage_status in ({statuses}) and {narrowed}",
            granted = sum("i.triage_status in ('not_affected', 'will_not_fix')"),
            awaiting = sum("i.triage_status = 'pending_approval'"),
            lapsed = sum("i.triage_expires_at is not null and i.triage_expires_at < ?"),
            never = sum(
                "not exists (select 1 from t_issue_triage_event e where e.issue_id = i.id and e.origin = 'review')"
            ),
            statuses,
            narrowed
        );
        sqlx::query_as(&engine.sql(&sql))
            .bind(now.offset_date_time())
            .fetch_one(pool)
            .await?
    });
    Ok(RegisterCounts {
        granted,
        awaiting_approval: awaiting,
        lapsed,
        never_reviewed: never,
    })
}

#[derive(sqlx::FromRow)]
struct Held {
    revision: i64,
    repo_id: Option<i64>,
    container_id: Option<i64>,
    triage_status: Option<String>,
    triage_justification: Option<String>,
    triage_expires_at: Option<time::OffsetDateTime>,
    last_seen_scan_id: Option<i64>,
    triage_rule_id: Option<i64>,
    triage_requested_by: Option<String>,
}

/// Why a review was not written.
#[derive(Debug, thiserror::Error)]
pub enum ReviewFailure {
    #[error(transparent)]
    Refused(#[from] Refusal),
    #[error(transparent)]
    Invalid(#[from] vectispire_domain::exceptions::InvalidReview),
    #[error(transparent)]
    Storage(#[from] crate::StorageError),
}

impl From<sqlx::Error> for ReviewFailure {
    // `#[track_caller]` so that the operation recorded is the statement\'s place, not this line.
    #[track_caller]
    fn from(error: sqlx::Error) -> Self {
        Self::Storage(crate::StorageError::from(error))
    }
}

/// Records a review of one issue's exception, by `actor`, at `now`: the issue's status, expiry and request
/// as the outcome says, written only if nobody wrote the issue since it was read, and a history entry of
/// origin `review` — **a confirmation writes the entry and changes nothing else**.
pub async fn review(
    db: &Database,
    issue_id: i64,
    visible: &Visibility,
    decision: &ReviewDecision,
    actor: &str,
    now: Instant,
) -> Result<(), ReviewFailure> {
    crate::eviction::rerun_on_eviction(|| async {
        match review_once(db, issue_id, visible, decision, actor, now).await {
            Err(ReviewFailure::Storage(error)) => Err(error),
            other => Ok(other),
        }
    })
    .await?
}

async fn review_once(
    db: &Database,
    issue_id: i64,
    visible: &Visibility,
    decision: &ReviewDecision,
    actor: &str,
    now: Instant,
) -> Result<(), ReviewFailure> {
    on!(db, |pool, engine| {
        let mut tx = pool.begin().await?;
        let held: Option<Held> = sqlx::query_as(&engine.sql(
            "select revision, repo_id, container_id, triage_status, triage_justification, triage_expires_at,
                    last_seen_scan_id, triage_rule_id, triage_requested_by
               from t_issue where id = ? for update",
        ))
        .bind(issue_id)
        .fetch_optional(&mut *tx)
        .await?;
        let held = held
            .filter(|h| visible.permits_row(ScanTarget::of_columns(h.repo_id, h.container_id)))
            .ok_or(Refusal::NotFound)?;
        let Applied {
            to,
            expiry,
            clears_request,
        } = decision.applied_to(held.triage_status.as_deref())?;
        // An extension is a new term for the risk: the four-eyes rule that granted it holds for the new term
        // too, so whoever asked for the exception does not extend it alone (lot I §4).
        if matches!(expiry, Change::Set(_)) {
            vectispire_domain::triage::require_second_pair(
                held.triage_requested_by.as_deref(),
                actor,
            )?;
        }
        let expires_at = match expiry {
            Change::Kept => held.triage_expires_at.map(Instant::from),
            Change::Set(at) => Some(at),
            Change::Cleared => None,
        };
        // A revocation takes back what was approved: the request and its approval go with it.
        let request_clause = if clears_request {
            ", triage_requested_status = null, triage_requested_by = null, triage_requested_at = null,
               triage_approved_by = null, triage_approved_at = null, triage_approval = null"
        } else {
            ""
        };
        // Nor does the issue carry a standing rule's decision once a person revoked it (decision 0050).
        let rule_clause = if to == TriageStatus::UnderReview {
            ", triage_rule_id = null"
        } else {
            ""
        };
        // `SELECT ... FOR UPDATE` above holds the exclusive row lock until commit, so a pure
        // confirmation records the review event without bumping `t_issue.revision`.
        if expiry != Change::Kept
            || clears_request
            || held.triage_status.as_deref() != Some(to.wire_name())
        {
            let updated = sqlx::query(&engine.sql(&text!(
                "update t_issue set triage_status = ?, triage_expires_at = ?{request_clause}{rule_clause}, revision = revision + 1
                  where id = ? and revision = ?"
            , request_clause, rule_clause)))
            .bind(to.wire_name())
            .bind(expires_at.map(Instant::offset_date_time))
            .bind(issue_id)
            .bind(held.revision)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if updated != 1 {
                return Err(Refusal::ChangedMeanwhile.into());
            }
        }
        // A row written before triage ever ran carries no status: `under_review` is what it behaves as.
        let from = held
            .triage_status
            .clone()
            .filter(|s| !vectispire_kernel::text::java_strip(s).is_empty())
            .unwrap_or_else(|| "under_review".to_owned());
        sqlx::query(&engine.sql(
            "insert into t_issue_triage_event (issue_id, from_status, to_status, justification, comment, actor, origin,
                                               occurred_at, expires_at, scan_id, rule_id)
             values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(issue_id)
        .bind(from)
        .bind(to.wire_name())
        .bind(held.triage_justification)
        .bind(decision.comment.as_deref())
        .bind(actor)
        .bind(TriageOrigin::Review.wire_name())
        .bind(now.offset_date_time())
        .bind(expires_at.map(Instant::offset_date_time))
        .bind(held.last_seen_scan_id)
        // Read before the revocation cleared it: the entry says whose decision was reviewed.
        .bind(held.triage_rule_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    })
}
