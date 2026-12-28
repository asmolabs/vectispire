//! The OWASP module's reads and writes — Java's `OwaspCoverageService` reading, `OwaspWeeklyCoverageRepository`
//! (`t_owasp_weekly_coverage`), `IssueAggregateQueries.weeklyFlows`, `ReopeningsRecord`, and
//! `AiReviewResultRepository` (`t_ai_review_result`).
//!
//! **Every reader's count carries their visibility in the statement**, written as integer literals
//! ([`crate::narrowing`]); the capture's reads are of the whole estate, the record being per target.
//! **What is written is data** both control planes read until the switch: the states by their Java names,
//! the week by its Monday at 00:00 UTC, a review's status in lower case.

use crate::SqlText;
use crate::narrowing::{kind_and_id_in, targets_in};
use crate::text;
use crate::{Database, Engine, Result, on};
use sqlx::Row as _;
use vectispire_domain::issue::{FindingType, TriageStatus};
use vectispire_domain::owasp::State;
use vectispire_domain::owasp::coverage::category_of;
use vectispire_domain::owasp::review::{ReviewStatus, StoredReview};
use vectispire_domain::owasp::weekly::StateCount;
use vectispire_domain::scan::ScanStatus;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::lenient::Lenient;

/// The triage statuses that settle an issue, bound as text.
fn settled_statuses() -> Vec<&'static str> {
    TriageStatus::ALL
        .iter()
        .filter(|s| s.is_settled())
        .map(|s| s.wire_name())
        .collect()
}

use crate::marks;

/// Every target that exists: the repositories, then the images, each by id.
pub async fn targets(db: &Database) -> Result<Vec<ScanTarget>> {
    let (repositories, containers): (Vec<i64>, Vec<i64>) = on!(db, |pool, engine| {
        let repositories =
            sqlx::query_scalar(&engine.sql("select id from t_repository order by id"))
                .fetch_all(pool)
                .await?;
        let containers = sqlx::query_scalar(&engine.sql("select id from t_container order by id"))
            .fetch_all(pool)
            .await?;
        (repositories, containers)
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

/// One target's newest **finished** scan — newest by id, as the gate reads it: a running re-scan has
/// changed nothing in the backlog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewestFinished {
    pub target: ScanTarget,
    pub status: String,
    pub examined_types: Option<String>,
    pub detected_languages: Option<String>,
    pub sast_languages: Option<String>,
}

#[derive(sqlx::FromRow)]
struct NewestRow {
    repo_id: Option<i64>,
    container_id: Option<i64>,
    status: String,
    examined_types: Option<String>,
    detected_languages: Option<String>,
    sast_languages: Option<String>,
}

/// Every target's newest finished scan; a target with none is absent.
pub async fn newest_finished(db: &Database) -> Result<Vec<NewestFinished>> {
    let finished: Vec<&'static str> = ScanStatus::ALL
        .iter()
        .filter(|s| !s.is_in_flight())
        .map(|s| s.wire_name())
        .collect();
    let mut found = Vec::new();
    for column in ["repo_id", "container_id"] {
        let rows: Vec<NewestRow> = on!(db, |pool, engine| {
            let text = text!(
                "select s.repo_id, s.container_id, s.status, s.examined_types, s.detected_languages, s.sast_languages
                   from t_scan s
                  where s.{column} is not null
                    and s.id = (select max(l.id) from t_scan l where l.{column} = s.{column} and l.status in ({}))", marks(finished.len()), column);
            let sql = engine.sql(&text);
            let mut query = sqlx::query_as::<_, NewestRow>(&sql);
            for status in &finished {
                query = query.bind(*status);
            }
            query.fetch_all(pool).await?
        });
        found.extend(rows.into_iter().filter_map(|row| {
            let target = if column == "repo_id" {
                ScanTarget::Repository(RepositoryId(row.repo_id?))
            } else {
                ScanTarget::Container(ContainerId(row.container_id?))
            };
            Some(NewestFinished {
                target,
                status: row.status,
                examined_types: row.examined_types,
                detected_languages: row.detected_languages,
                sast_languages: row.sast_languages,
            })
        }));
    }
    Ok(found)
}

/// Open issues the grid can count, grouped: by target, type, declared category and whether their triage
/// is settled. One statement for every grid of a pass, rather than a dozen counts per target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenCount {
    /// The issue's target — its repository when it names both; `None` for a row attached to neither.
    pub target: Option<ScanTarget>,
    pub kind: Lenient<FindingType>,
    pub category: Option<String>,
    pub settled: bool,
    pub count: i64,
}

#[derive(sqlx::FromRow)]
struct OpenCountRow {
    repo_id: Option<i64>,
    container_id: Option<i64>,
    kind: String,
    category: Option<String>,
    settled: i64,
    count: i64,
}

/// The open issues `visible` permits that a type places, and every open code-analysis finding — the latter
/// with or without a category, so the ones no category holds can be counted beside the grid.
pub async fn open_counts(db: &Database, visible: &Visibility) -> Result<Vec<OpenCount>> {
    if visible.is_empty() {
        return Ok(Vec::new());
    }
    let placed: Vec<&'static str> = FindingType::ALL
        .iter()
        .filter(|t| category_of(**t).is_some())
        .map(|t| t.wire_name())
        .collect();
    let settled = settled_statuses();
    let narrowed = visible.as_filter().map_or_else(SqlText::new, |targets| {
        text!("and {}", targets_in("i.repo_id", "i.container_id", targets))
    });
    let rows: Vec<OpenCountRow> = on!(db, |pool, engine| {
        let text = text!(
            "select i.repo_id, i.container_id, i.type as kind, i.owasp_category as category,
                    {} as settled, {} as count
               from t_issue i
              where i.state = 'open'
                and (i.type in ({}) or i.type = 'sast' or (i.type in ('plugin', 'imported') and i.owasp_category is not null)) {narrowed}
              group by i.repo_id, i.container_id, i.type, i.owasp_category, i.triage_status", engine.as_bigint(text!(
                "case when i.triage_status in ({}) then 1 else 0 end", marks(settled.len()))), engine.as_bigint("count(i.id)"), marks(placed.len()), narrowed);
        let sql = engine.sql(&text);
        let mut query = sqlx::query_as::<_, OpenCountRow>(&sql);
        for status in &settled {
            query = query.bind(*status);
        }
        for kind in &placed {
            query = query.bind(*kind);
        }
        query.fetch_all(pool).await?
    });
    Ok(rows
        .into_iter()
        .map(|row| OpenCount {
            target: ScanTarget::of_columns(row.repo_id, row.container_id),
            kind: Lenient::read(row.kind),
            category: row.category,
            settled: row.settled != 0,
            count: row.count,
        })
        .collect())
}

// ------------------------------------------------------------------------------ the weekly record

/// One line the capture writes: one category of one target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WeeklyLine {
    pub target: ScanTarget,
    pub category: String,
    pub state: State,
    pub open: i64,
    pub settled: i64,
}

/// When this week was last written, by any instance — the capture's gate.
pub async fn newest_capture(db: &Database, week: Instant) -> Result<Option<Instant>> {
    let at: Option<time::OffsetDateTime> = on!(db, |pool, engine| {
        sqlx::query_scalar(
            &engine
                .sql("select max(captured_at) from t_owasp_weekly_coverage where week_start = ?"),
        )
        .bind(week.offset_date_time())
        .fetch_one(pool)
        .await?
    });
    Ok(at.map(Instant::from))
}

/// Rows per insert statement: nine columns each, far below either engine's bound-parameter ceiling.
const ROWS_PER_INSERT: usize = 500;

/// The week's rows replaced by these, in one transaction — after asking again, inside it, whether the week
/// is due. `false` when it turned out fresh: another instance committed it meanwhile. Two instances passing
/// the gate together meet at the unique key, and the one that loses rolls back whole — never two sets mixed.
pub async fn replace_week(
    db: &Database,
    week: Instant,
    now: Instant,
    interval: Duration,
    lines: &[WeeklyLine],
) -> Result<bool> {
    let week_at = week.offset_date_time();
    let captured = now.offset_date_time();
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        let newest: Option<time::OffsetDateTime> = sqlx::query_scalar(
            &engine
                .sql("select max(captured_at) from t_owasp_weekly_coverage where week_start = ?"),
        )
        .bind(week_at)
        .fetch_one(&mut *transaction)
        .await?;
        if newest.is_some_and(|at| Instant::from(at) > now - interval) {
            transaction.rollback().await?;
            return Ok(false);
        }
        sqlx::query(&engine.sql("delete from t_owasp_weekly_coverage where week_start = ?"))
            .bind(week_at)
            .execute(&mut *transaction)
            .await?;
        for chunk in lines.chunks(ROWS_PER_INSERT) {
            let text = text!(
                "insert into t_owasp_weekly_coverage (week_start, target_kind, target_id, category, state, open_count,
                                                      settled_count, captured_at) values {}", SqlText::joined(std::iter::repeat_n("(?, ?, ?, ?, ?, ?, ?, ?)", chunk.len()), ", "));
            let sql = engine.sql(&text);
            let mut query = sqlx::query(&sql);
            for line in chunk {
                query = query
                    .bind(week_at)
                    .bind(line.target.kind().wire_name())
                    .bind(line.target.id())
                    .bind(line.category.as_str())
                    .bind(line.state.wire_name())
                    .bind(line.open)
                    .bind(line.settled)
                    .bind(captured);
            }
            query.execute(&mut *transaction).await?;
        }
        transaction.commit().await?;
        Ok(true)
    })
}

/// Every week starting before `monday` — the evidence window's purge. How many rows went.
pub async fn purge_weeks_before(db: &Database, monday: Instant) -> Result<u64> {
    on!(db, |pool, engine| {
        Ok(
            sqlx::query(&engine.sql("delete from t_owasp_weekly_coverage where week_start < ?"))
                .bind(monday.offset_date_time())
                .execute(pool)
                .await?
                .rows_affected(),
        )
    })
}

#[derive(sqlx::FromRow)]
struct StateCountRow {
    week_start: time::OffsetDateTime,
    category: String,
    state: String,
    open: i64,
    settled: i64,
    captured_at: time::OffsetDateTime,
}

/// The record in `[from, to]` summed over the targets `visible` permits, per week, category and state —
/// at most a few thousand rows whatever the estate. A week with no row for them is absent.
pub async fn recorded(
    db: &Database,
    from: Instant,
    to: Instant,
    visible: &Visibility,
) -> Result<Vec<StateCount>> {
    if visible.is_empty() {
        return Ok(Vec::new());
    }
    let narrowed = visible.as_filter().map_or_else(SqlText::new, |targets| {
        text!(
            "and {}",
            kind_and_id_in("c.target_kind", "c.target_id", targets)
        )
    });
    let rows: Vec<StateCountRow> = on!(db, |pool, engine| {
        let text = text!(
            "select c.week_start, c.category, c.state, {} as open, {} as settled, max(c.captured_at) as captured_at
               from t_owasp_weekly_coverage c
              where c.week_start >= ? and c.week_start <= ? {narrowed}
              group by c.week_start, c.category, c.state", engine.as_bigint("sum(c.open_count)"), engine.as_bigint("sum(c.settled_count)"), narrowed);
        sqlx::query_as::<_, StateCountRow>(&engine.sql(&text))
            .bind(from.offset_date_time())
            .bind(to.offset_date_time())
            .fetch_all(pool)
            .await?
    });
    Ok(rows
        .into_iter()
        .map(|row| StateCount {
            week_start: Instant::from(row.week_start),
            category: row.category,
            state: row.state,
            open: row.open,
            settled: row.settled,
            captured_at: Instant::from(row.captured_at),
        })
        .collect())
}

/// What the issues' dates say of one type and declared category in one week.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowRow {
    pub week_start: Instant,
    pub kind: String,
    pub category: Option<String>,
    pub open_at_end: i64,
    pub opened: i64,
    pub resolved: i64,
    pub reopened: i64,
}

/// Weeks per statement: thirteen — a quarter — keep the select list and the binds small on every engine.
const WEEKS_PER_STATEMENT: usize = 13;

/// A reopening the triage history recorded, with the resolution it ended (V68), satisfying `condition`.
fn reopening(condition: &'static str) -> SqlText {
    text!(
        "exists (select e.id from t_issue_triage_event e where e.issue_id = i.id and e.origin = 'reopen'
                 and e.previous_resolved_at is not null and {condition})"
    , condition)
}

/// Per week, per type and declared category: the issues open at its end, opened, resolved and reopened in
/// it — the backlog's own clauses (`openAt`, `resolvedWithin`, `reopenedWithin`), so a cell and the list it
/// opens cannot disagree. Every state, every triage: the dates decide.
pub async fn flows(db: &Database, visible: &Visibility, weeks: &[Instant]) -> Result<Vec<FlowRow>> {
    if visible.is_empty() || weeks.is_empty() {
        return Ok(Vec::new());
    }
    let mut sorted = weeks.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut flows = Vec::new();
    for batch in sorted.chunks(WEEKS_PER_STATEMENT) {
        flows.extend(flows_of(db, visible, batch).await?);
    }
    Ok(flows)
}

async fn flows_of(db: &Database, visible: &Visibility, weeks: &[Instant]) -> Result<Vec<FlowRow>> {
    let week = Duration::days(7);
    let narrowed = visible.as_filter().map_or_else(SqlText::new, |targets| {
        text!("and {}", targets_in("i.repo_id", "i.container_id", targets))
    });
    let one_when = |engine: Engine, condition: &SqlText| {
        engine.as_bigint(text!(
            "sum(case when {condition} then 1 else 0 end)",
            condition
        ))
    };
    let open_at = text!(
        "i.first_seen_at < ? and (i.resolved_at is null or i.resolved_at >= ?) and not {}",
        reopening("e.previous_resolved_at < ? and e.occurred_at >= ?")
    );
    let opened = SqlText::from("i.first_seen_at >= ? and i.first_seen_at < ?");
    let resolved = text!(
        "(i.resolved_at is not null and i.resolved_at >= ? and i.resolved_at < ?) or {}",
        reopening("e.previous_resolved_at >= ? and e.previous_resolved_at < ?")
    );
    let reopened = SqlText::from(
        "exists (select e.id from t_issue_triage_event e where e.issue_id = i.id and e.origin = 'reopen'
                     and e.occurred_at is not null and e.occurred_at >= ? and e.occurred_at < ?)",
    );
    let first = weeks[0].offset_date_time();
    let last_end = (weeks[weeks.len() - 1] + week).offset_date_time();
    let rows: Vec<(String, Option<String>, Vec<i64>)> = on!(db, |pool, engine| {
        let columns = SqlText::joined(
            weeks.iter().flat_map(|_| {
                [
                    one_when(engine, &open_at),
                    one_when(engine, &opened),
                    one_when(engine, &resolved),
                    one_when(engine, &reopened),
                ]
            }),
            ", ",
        );
        let text = text!(
            "select i.type, i.owasp_category, {} from t_issue i
              where i.first_seen_at < ? and (i.resolved_at is null or i.resolved_at >= ?) {narrowed}
              group by i.type, i.owasp_category",
            &columns,
            narrowed
        );
        let sql = engine.sql(&text);
        let mut query = sqlx::query(&sql);
        for start in weeks {
            let start_at = start.offset_date_time();
            let end_at = (*start + week).offset_date_time();
            query = query
                .bind(end_at)
                .bind(end_at)
                .bind(end_at)
                .bind(end_at)
                .bind(start_at)
                .bind(end_at)
                .bind(start_at)
                .bind(end_at)
                .bind(start_at)
                .bind(end_at)
                .bind(start_at)
                .bind(end_at);
        }
        let fetched = query.bind(last_end).bind(first).fetch_all(pool).await?;
        let mut rows = Vec::with_capacity(fetched.len());
        for row in fetched {
            let kind: String = row.try_get(0)?;
            let category: Option<String> = row.try_get(1)?;
            let mut figures = Vec::with_capacity(weeks.len() * 4);
            for index in 0..weeks.len() * 4 {
                figures.push(row.try_get::<i64, _>(index + 2)?);
            }
            rows.push((kind, category, figures));
        }
        rows
    });
    let mut flows = Vec::new();
    for (kind, category, figures) in rows {
        for (index, start) in weeks.iter().enumerate() {
            let f = &figures[index * 4..index * 4 + 4];
            if f.iter().sum::<i64>() > 0 {
                flows.push(FlowRow {
                    week_start: *start,
                    kind: kind.clone(),
                    category: category.clone(),
                    open_at_end: f[0],
                    opened: f[1],
                    resolved: f[2],
                    reopened: f[3],
                });
            }
        }
    }
    Ok(flows)
}

/// Since when reopenings are recorded: Rust's `t_schema_milestone` (its V2) — the day Java's V68 was
/// applied, carried by `vectispire migrate`, or the day a fresh installation was created. `None` when the
/// row is missing, and then no week's reopenings are known. The caller adds its margin: the day Java's
/// Flyway recorded held no zone.
pub async fn reopenings_recorded_since(db: &Database) -> Result<Option<Instant>> {
    let at: Vec<time::OffsetDateTime> =
        on!(db, |pool, engine| {
            sqlx::query_scalar(&engine.sql(
                "select reached_at from t_schema_milestone where name = 'reopenings_recorded'",
            ))
            .fetch_all(pool)
            .await?
        });
    Ok(at.into_iter().map(Instant::from).min())
}

// ------------------------------------------------------------------------------- the reviews

#[derive(sqlx::FromRow)]
struct ReviewRow {
    id: i64,
    scan_id: i64,
    repo_id: Option<i64>,
    model: String,
    inputs: Option<String>,
    evidence_identifiers: Option<String>,
    response: Option<String>,
    status: String,
    error: Option<String>,
    created_at: time::OffsetDateTime,
    deadline_at: Option<time::OffsetDateTime>,
}

impl From<ReviewRow> for StoredReview {
    fn from(row: ReviewRow) -> Self {
        Self {
            id: row.id,
            scan_id: row.scan_id,
            repo_id: row.repo_id,
            model: row.model,
            inputs: row.inputs,
            evidence_identifiers: row.evidence_identifiers,
            response: row.response,
            status: Lenient::read(row.status),
            error: row.error,
            created_at: Instant::from(row.created_at),
            deadline_at: row.deadline_at.map(Instant::from),
        }
    }
}

const REVIEW_COLUMNS: &str =
    "id, scan_id, repo_id, model, inputs, evidence_identifiers, response, status, error,
                              created_at, deadline_at";

/// The newest review of a repository, whichever scan it was built from.
pub async fn latest_review(
    db: &Database,
    repository: RepositoryId,
) -> Result<Option<StoredReview>> {
    let row: Option<ReviewRow> = on!(db, |pool, engine| {
        let text = text!(
            "select {REVIEW_COLUMNS} from t_ai_review_result where repo_id = ?
              order by created_at desc, id desc limit 1",
            REVIEW_COLUMNS
        );
        sqlx::query_as::<_, ReviewRow>(&engine.sql(&text))
            .bind(repository.0)
            .fetch_optional(pool)
            .await?
    });
    Ok(row.map(StoredReview::from))
}

/// One review, as a second transaction reads it back.
pub async fn review(db: &Database, id: i64) -> Result<Option<StoredReview>> {
    let row: Option<ReviewRow> = on!(db, |pool, engine| {
        let text = text!(
            "select {REVIEW_COLUMNS} from t_ai_review_result where id = ?",
            REVIEW_COLUMNS
        );
        sqlx::query_as::<_, ReviewRow>(&engine.sql(&text))
            .bind(id)
            .fetch_optional(pool)
            .await?
    });
    Ok(row.map(StoredReview::from))
}

/// A review asked for: what the model will be shown, recorded `running` with its deadline.
#[derive(Debug, Clone)]
pub struct Requested<'a> {
    pub scan_id: i64,
    pub repository: RepositoryId,
    pub model: &'a str,
    pub prompt: &'a str,
    pub inputs: &'a str,
    pub evidence_identifiers: &'a str,
    pub created_at: Instant,
    pub deadline_at: Instant,
}

/// Records the request and commits it before the model is asked; its id.
pub async fn request_review(db: &Database, review: &Requested<'_>) -> Result<i64> {
    const INSERT: &str = "insert into t_ai_review_result (scan_id, repo_id, model, prompt, inputs, evidence_identifiers,
                                                          status, created_at, deadline_at)
                          values (?, ?, ?, ?, ?, ?, ?, ?, ?)";
    macro_rules! bound {
        ($query:expr) => {
            $query
                .bind(review.scan_id)
                .bind(review.repository.0)
                .bind(review.model)
                .bind(review.prompt)
                .bind(review.inputs)
                .bind(review.evidence_identifiers)
                .bind(ReviewStatus::Running.wire_name())
                .bind(review.created_at.offset_date_time())
                .bind(review.deadline_at.offset_date_time())
        };
    }
    match db.pool() {
        crate::Pool::MySql(pool) => {
            let done = bound!(sqlx::query(INSERT)).execute(pool).await?;
            i64::try_from(done.last_insert_id())
                .map_err(|_| crate::StorageError::Corrupt("a review id past i64".to_owned()))
        }
        crate::Pool::Postgres(pool) => {
            let text = text!("{} returning id", Engine::Postgres.sql(INSERT));
            Ok(bound!(sqlx::query_scalar::<_, i64>(
                &crate::Engine::Postgres.sql(&text)
            ))
            .fetch_one(pool)
            .await?)
        }
    }
}

/// What the model answered, or why it did not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Answered(String),
    Failed(String),
}

/// The second transaction: the answer or the failure written over whatever the row says now — the sweep's
/// included, since an answer that did arrive is truer than "nothing was waiting". `false` when the row is
/// gone (its scan purged meanwhile): it is not written again.
pub async fn settle_review(db: &Database, id: i64, outcome: &Outcome) -> Result<bool> {
    let (status, response, error) = match outcome {
        Outcome::Answered(text) => (ReviewStatus::Completed, Some(text.as_str()), None),
        Outcome::Failed(reason) => (ReviewStatus::Failed, None, Some(reason.as_str())),
    };
    on!(db, |pool, engine| {
        let text = match outcome {
            Outcome::Answered(_) => {
                "update t_ai_review_result set deadline_at = null, status = ?, response = ? where id = ?"
            }
            Outcome::Failed(_) => {
                "update t_ai_review_result set deadline_at = null, status = ?, error = ? where id = ?"
            }
        };
        let updated = sqlx::query(&engine.sql(text))
            .bind(status.wire_name())
            .bind(response.or(error))
            .bind(id)
            .execute(pool)
            .await?;
        Ok(updated.rows_affected() > 0)
    })
}

/// The hourly sweep: every review still running past its deadline becomes a failed one — conditional on
/// the status, so a review settled by its own request at the same moment keeps what the model said.
pub async fn settle_abandoned(db: &Database, now: Instant, reason: &str) -> Result<u64> {
    on!(db, |pool, engine| {
        Ok(sqlx::query(&engine.sql(
            "update t_ai_review_result set status = ?, error = ?, deadline_at = null
              where status = ? and deadline_at < ?",
        ))
        .bind(ReviewStatus::Failed.wire_name())
        .bind(reason)
        .bind(ReviewStatus::Running.wire_name())
        .bind(now.offset_date_time())
        .execute(pool)
        .await?
        .rows_affected())
    })
}

/// Whether some review of any repository is under way and still awaited.
pub async fn any_running(db: &Database, now: Instant) -> Result<bool> {
    let found: Option<i64> = on!(db, |pool, engine| {
        let text = text!(
            "select {} from t_ai_review_result where status = ? and deadline_at > ? limit 1",
            engine.as_bigint("id")
        );
        sqlx::query_scalar(&engine.sql(&text))
            .bind(ReviewStatus::Running.wire_name())
            .bind(now.offset_date_time())
            .fetch_optional(pool)
            .await?
    });
    Ok(found.is_some())
}

/// A scan a report is built from: its id, its repository, the version it recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportedScan {
    pub id: i64,
    pub repository: Option<i64>,
    pub version: Option<String>,
}

/// The repository's newest scan, whatever its status — newest by creation, then id.
pub async fn newest_scan(db: &Database, repository: RepositoryId) -> Result<Option<ReportedScan>> {
    let row: Option<(i64, Option<i64>, Option<String>)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(
            "select id, repo_id, version from t_scan where repo_id = ? order by created_at desc, id desc limit 1",
        ))
        .bind(repository.0)
        .fetch_optional(pool)
        .await?
    });
    Ok(row.map(|(id, repository, version)| ReportedScan {
        id,
        repository,
        version,
    }))
}

/// One scan, as a report after it reads it.
pub async fn scan(db: &Database, id: i64) -> Result<Option<ReportedScan>> {
    let row: Option<(i64, Option<i64>, Option<String>)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql("select id, repo_id, version from t_scan where id = ?"))
            .bind(id)
            .fetch_optional(pool)
            .await?
    });
    Ok(row.map(|(id, repository, version)| ReportedScan {
        id,
        repository,
        version,
    }))
}

/// The repository's open issues `visible` permits, by id and identifier — what a report's links resolve.
pub async fn open_identified(
    db: &Database,
    repository: RepositoryId,
    visible: &Visibility,
) -> Result<Vec<(i64, Option<String>)>> {
    if visible.is_empty() {
        return Ok(Vec::new());
    }
    let narrowed = visible.as_filter().map_or_else(SqlText::new, |targets| {
        text!("and {}", targets_in("i.repo_id", "i.container_id", targets))
    });
    on!(db, |pool, engine| {
        let text = text!(
            "select i.id, i.identifier from t_issue i where i.state = 'open' and i.repo_id = ? {narrowed} order by i.id",
            narrowed
        );
        Ok(sqlx::query_as(&engine.sql(&text))
            .bind(repository.0)
            .fetch_all(pool)
            .await?)
    })
}

/// A repository as a report names it: its URL, its chosen name, its branch.
pub async fn repository(
    db: &Database,
    id: RepositoryId,
) -> Result<Option<(String, Option<String>, Option<String>)>> {
    on!(db, |pool, engine| {
        Ok(
            sqlx::query_as(&engine.sql("select url, name, branch from t_repository where id = ?"))
                .bind(id.0)
                .fetch_optional(pool)
                .await?,
        )
    })
}

/// The repository's open issues, every one of them — `IssueCatalog.countByStateAndRepository("open", id)`,
/// the figure a report's PDF prints beside its provenance. The repository was already checked visible.
pub async fn open_issue_count(db: &Database, repository: RepositoryId) -> Result<i64> {
    on!(db, |pool, engine| {
        let text = text!(
            "select {} from t_issue where repo_id = ? and state = 'open'",
            engine.as_bigint("count(*)")
        );
        let (count,): (i64,) = sqlx::query_as(&engine.sql(&text))
            .bind(repository.0)
            .fetch_one(pool)
            .await?;
        Ok(count)
    })
}
