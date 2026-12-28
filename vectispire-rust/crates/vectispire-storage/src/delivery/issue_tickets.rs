//! The tickets on an issue — Java's `IssueTicketRepository` (`t_issue_ticket`, links a person records) and the
//! ticket columns of `t_issue` as `IssueRepository` moves them: the reference a person attaches, and the
//! sweep's claim, reference and closing mark.
//!
//! **Every write the sweep makes is conditional**, because every instance runs the sweep and a tracker does
//! not deduplicate: the claim is taken only on an issue with no reference and no live claim — its holder's
//! included — the reference written only where none is, the closing mark only while the issue still carries
//! the reference that was closed. The row count names the winner.

use crate::SqlText;
use crate::text;
use crate::{Database, Pool, Result, StorageError, flag, on};
use vectispire_domain::dependency_graph::Directness;
use vectispire_domain::exports::exportable::FixState;
use vectispire_domain::gate::GateIssue;
use vectispire_domain::issue::{FindingType, Severity, TriageStatus};
use vectispire_domain::target::ScanTarget;
use vectispire_domain::tickets::links::{Attachment, IssueTicketView, NewLink};
use vectispire_domain::tickets::sweep::SweepCandidate;
use vectispire_domain::tickets::tracker::TicketableIssue;
use vectispire_kernel::instant::Instant;

/// What a decision about an issue's tickets needs: where it belongs, and the reference it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueTicketRef {
    pub target: Option<ScanTarget>,
    pub ticket_ref: Option<String>,
}

/// The issue's target and reference; `None` when there is no such issue.
pub async fn issue(db: &Database, id: i64) -> Result<Option<IssueTicketRef>> {
    let row: Option<(Option<i64>, Option<i64>, Option<String>)> = on!(db, |pool, engine| {
        sqlx::query_as(
            &engine.sql("select repo_id, container_id, ticket_ref from t_issue where id = ?"),
        )
        .bind(id)
        .fetch_optional(pool)
        .await?
    });
    Ok(row.map(|(repo, container, ticket_ref)| IssueTicketRef {
        target: ScanTarget::of_columns(repo, container),
        ticket_ref,
    }))
}

#[derive(sqlx::FromRow)]
struct LinkRow {
    id: i64,
    issue_id: i64,
    provider: String,
    ticket_key: String,
    ticket_url: String,
    status: String,
    created_at: time::OffsetDateTime,
    updated_at: time::OffsetDateTime,
}

impl From<LinkRow> for IssueTicketView {
    fn from(row: LinkRow) -> Self {
        Self {
            id: row.id,
            issue_id: row.issue_id,
            provider: row.provider,
            ticket_key: row.ticket_key,
            ticket_url: row.ticket_url,
            status: row.status,
            created_at: row.created_at.into(),
            updated_at: row.updated_at.into(),
        }
    }
}

const LINK_COLUMNS: &str =
    "id, issue_id, provider, ticket_key, ticket_url, status, created_at, updated_at";

/// The issue's links, newest first and by id among those of one instant.
pub async fn links(db: &Database, issue_id: i64) -> Result<Vec<IssueTicketView>> {
    let rows: Vec<LinkRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&text!(
            "select {LINK_COLUMNS} from t_issue_ticket where issue_id = ? order by created_at desc, id desc"
        , LINK_COLUMNS)))
        .bind(issue_id)
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(IssueTicketView::from).collect())
}

/// Records a link, `OPEN`; the row as stored.
pub async fn insert_link(
    db: &Database,
    issue_id: i64,
    link: &NewLink,
    now: Instant,
) -> Result<IssueTicketView> {
    const INSERT: &str = "insert into t_issue_ticket (issue_id, provider, ticket_key, ticket_url, status, created_at, updated_at)
         values (?, ?, ?, ?, 'OPEN', ?, ?)";
    let id: i64 = match db.pool() {
        Pool::MySql(pool) => {
            let done = sqlx::query(INSERT)
                .bind(issue_id)
                .bind(link.provider.wire_name())
                .bind(&link.key)
                .bind(&link.url)
                .bind(now.offset_date_time())
                .bind(now.offset_date_time())
                .execute(pool)
                .await?;
            i64::try_from(done.last_insert_id())
                .map_err(|_| StorageError::Corrupt("a ticket link id past i64".to_owned()))?
        }
        Pool::Postgres(pool) => {
            let text = text!("{} returning id", crate::Engine::Postgres.sql(INSERT));
            sqlx::query_scalar(&crate::Engine::Postgres.sql(&text))
                .bind(issue_id)
                .bind(link.provider.wire_name())
                .bind(&link.key)
                .bind(&link.url)
                .bind(now.offset_date_time())
                .bind(now.offset_date_time())
                .fetch_one(pool)
                .await?
        }
    };
    let row: LinkRow = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&text!(
            "select {LINK_COLUMNS} from t_issue_ticket where id = ?",
            LINK_COLUMNS
        )))
        .bind(id)
        .fetch_one(pool)
        .await?
    });
    Ok(row.into())
}

/// Writes the reference a person attached, and who: Vectispire will not close that ticket. `false` when the
/// issue is gone.
pub async fn attach_by_person(
    db: &Database,
    id: i64,
    attachment: &Attachment,
    by: &str,
) -> Result<bool> {
    let updated = on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_issue set ticket_ref = ?, ticket_url = ?, ticket_attached_by = ?, revision = revision + 1
              where id = ?",
        ))
        .bind(&attachment.reference)
        .bind(attachment.url.as_deref())
        .bind(by)
        .bind(id)
        .execute(pool)
        .await?
        .rows_affected()
    });
    Ok(updated == 1)
}

// ------------------------------------------------------------------------------------------ the sweep

#[derive(sqlx::FromRow)]
struct CandidateRow {
    id: i64,
    repo_id: Option<i64>,
    container_id: Option<i64>,
    fingerprint: String,
    #[sqlx(rename = "type")]
    kind: String,
    identifier: Option<String>,
    severity: Option<String>,
    package_name: Option<String>,
    package_version: Option<String>,
    fix_versions: Option<String>,
    fix_state: Option<String>,
    is_direct_dependency: Option<i64>,
    file_path: Option<String>,
    line: Option<i32>,
    is_kev: i64,
    epss_score: Option<f64>,
    link: Option<String>,
    description: Option<String>,
    triage_status: Option<String>,
}

impl From<CandidateRow> for SweepCandidate {
    fn from(row: CandidateRow) -> Self {
        let kind = FindingType::from_wire(&row.kind);
        let severity = Severity::lenient(row.severity.as_deref());
        let gate = GateIssue {
            id: row.id,
            open: true,
            kind,
            severity,
            identifier: row.identifier.clone(),
            package_name: row.package_name.clone(),
            fix_versions: row.fix_versions.clone(),
            kev: flag(row.is_kev),
            // An unreadable status is under review, never a dismissal.
            triage: Some(
                row.triage_status
                    .as_deref()
                    .and_then(TriageStatus::lenient)
                    .unwrap_or(TriageStatus::UnderReview),
            ),
        };
        let ticketable = kind.map(|kind| TicketableIssue {
            id: row.id,
            kind,
            identifier: row.identifier,
            severity,
            package_name: row.package_name,
            package_version: row.package_version,
            fix_versions: row.fix_versions,
            fix_state: row
                .fix_state
                .as_deref()
                .and_then(FixState::from_wire)
                .unwrap_or(FixState::Unknown),
            directness: match row.is_direct_dependency.map(flag) {
                Some(true) => Directness::Direct,
                Some(false) => Directness::Transitive,
                None => Directness::Unknown,
            },
            file_path: row.file_path,
            line: row.line,
            kev: flag(row.is_kev),
            epss_score: row.epss_score,
            link: row.link,
            description: row.description,
            fingerprint: row.fingerprint,
        });
        Self {
            target: ScanTarget::of_columns(row.repo_id, row.container_id),
            gate,
            ticketable,
        }
    }
}

/// Open, not settled — an accepted risk's included, none of them is work to ticket — and with no ticket yet;
/// **most severe first**, so that the per-pass ceiling serves what matters most.
pub async fn actionable_without_ticket(db: &Database, limit: i64) -> Result<Vec<SweepCandidate>> {
    let settled: Vec<&str> = TriageStatus::ALL
        .iter()
        .filter(|status| status.is_settled())
        .map(|status| status.wire_name())
        .collect();
    // Never empty — the statuses are a constant table — but guarded as every `in` list is.
    let exclusion = if settled.is_empty() {
        SqlText::new()
    } else {
        text!("and triage_status not in ({})", crate::marks(settled.len()))
    };
    let rows: Vec<CandidateRow> = on!(db, |pool, engine| {
        let text = text!(
            "select id, repo_id, container_id, fingerprint, type, identifier, severity, package_name, package_version,
                    fix_versions, fix_state, {} as is_direct_dependency, file_path, line, {} as is_kev, epss_score,
                    link, description, triage_status
               from t_issue
              where state = 'open' and ticket_ref is null {exclusion}
              order by case severity when 'critical' then 0 when 'high' then 1 when 'medium' then 2
                                     when 'low' then 3 when 'negligible' then 4 else 5 end, id
              limit ?", engine.flag("is_direct_dependency"), engine.flag("is_kev"), exclusion);
        let sql = engine.sql(&text);
        let mut query = sqlx::query_as(&sql);
        for status in &settled {
            query = query.bind(*status);
        }
        query.bind(limit).fetch_all(pool).await?
    });
    Ok(rows.into_iter().map(SweepCandidate::from).collect())
}

/// Claims the issue for `holder` until `until`: `true` when it is now `holder`'s — no reference, and no claim
/// still running at `at`, **its own included**: two passes in one process are two askers too.
pub async fn claim(
    db: &Database,
    id: i64,
    holder: &str,
    at: Instant,
    until: Instant,
) -> Result<bool> {
    let updated = on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_issue set ticket_claimed_by = ?, ticket_claim_until = ?
              where id = ? and ticket_ref is null and (ticket_claim_until is null or ticket_claim_until <= ?)",
        ))
        .bind(holder)
        .bind(until.offset_date_time())
        .bind(id)
        .bind(at.offset_date_time())
        .execute(pool)
        .await?
        .rows_affected()
    });
    Ok(updated == 1)
}

/// Gives `holder`'s claim up — the tracker refused, or a person attached a reference meanwhile.
pub async fn release(db: &Database, id: i64, holder: &str) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_issue set ticket_claimed_by = null, ticket_claim_until = null
              where id = ? and ticket_claimed_by = ?",
        ))
        .bind(id)
        .bind(holder)
        .execute(pool)
        .await?;
    });
    Ok(())
}

/// Records the ticket the sweep opened — **only on an issue that carries none**, `false` when a person
/// attached one meanwhile: theirs is kept. Set once and never cleared: it is the sweep's deduplication key.
/// The claim goes with it.
pub async fn attach_opened(db: &Database, id: i64, reference: &str, url: &str) -> Result<bool> {
    let updated = on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_issue set ticket_ref = ?, ticket_url = ?, revision = revision + 1,
                    ticket_claimed_by = null, ticket_claim_until = null
              where id = ? and ticket_ref is null",
        ))
        .bind(reference)
        .bind(url)
        .bind(id)
        .execute(pool)
        .await?
        .rows_affected()
    });
    Ok(updated == 1)
}

/// Resolved findings whose ticket Vectispire opened and has not closed yet, by id. **Only those it
/// opened**: a reference a person attached names a ticket somebody else may own, and closing it with the
/// integration's token would let anyone close any ticket by attaching it to a finding they can resolve.
pub async fn resolved_with_open_ticket(db: &Database, limit: i64) -> Result<Vec<(i64, String)>> {
    let rows: Vec<(i64, String)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(
            "select id, ticket_ref from t_issue
              where state = 'resolved' and ticket_ref is not null and ticket_ref not like 'CLOSED:%'
                and ticket_attached_by is null
              order by id limit ?",
        ))
        .bind(limit)
        .fetch_all(pool)
        .await?
    });
    Ok(rows)
}

/// Marks the ticket the sweep closed — `CLOSED:` before its reference — while the issue still carries that
/// reference; `false` when a person replaced it meanwhile, whose ticket this does not describe.
pub async fn mark_closed(db: &Database, id: i64, reference: &str) -> Result<bool> {
    let updated = on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_issue set ticket_ref = ?, revision = revision + 1 where id = ? and ticket_ref = ?",
        ))
        .bind(format!("CLOSED:{reference}"))
        .bind(id)
        .bind(reference)
        .execute(pool)
        .await?
        .rows_affected()
    });
    Ok(updated == 1)
}
