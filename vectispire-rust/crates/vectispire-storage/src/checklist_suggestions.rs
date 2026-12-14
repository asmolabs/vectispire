//! A model's suggestions on a checklist, the requests that made them, their sealed exchanges, and the excerpts
//! a scan read for them — decision 0051 §3, §4, §6.
//!
//! **Nothing here is an answer.** These tables are never read by what counts, submits or signs a revision:
//! an answer written from a suggestion is a person's row of `t_checklist_answer`, which names it.
//!
//! **Sealed text is stored as handed over.** The excerpts and the exchanges are source code: sealed by the
//! key custody before they reach this module, opened after they leave it.

use crate::{Database, Result, flag, on};
use std::collections::BTreeMap;
use vectispire_domain::checklists::suggestions::{
    ChapterResult, Citation, RequestRow, RequestStatus, SourceRef, SuggestionRow,
};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

fn at(value: time::OffsetDateTime) -> Instant {
    Instant::from(value)
}

// ------------------------------------------------------------------------------------------ the project's ask

/// Whether the project asks its scans for excerpts.
pub async fn excerpts_requested(db: &Database, project: i64) -> Result<bool> {
    let value: Option<i64> = on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql(&format!(
            "select {} from t_project where id = ?",
            engine.flag("asvs_excerpts")
        )))
        .bind(project)
        .fetch_optional(pool)
        .await?
    });
    Ok(value.is_some_and(|v| v == 1))
}

/// Sets the project's ask; whether the project exists.
pub async fn request_excerpts(db: &Database, project: i64, on: bool) -> Result<bool> {
    let updated = on!(db, |pool, engine| {
        sqlx::query(&engine.sql("update t_project set asvs_excerpts = ? where id = ?"))
            .bind(on)
            .bind(project)
            .execute(pool)
            .await?
            .rows_affected()
    });
    Ok(updated == 1)
}

// ------------------------------------------------------------------------------------------ excerpts

/// The excerpts a scan read, sealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredExcerpts {
    pub scan_id: i64,
    pub repository_id: i64,
    pub chapters: Vec<String>,
    pub size_bytes: i64,
    pub truncated: bool,
    pub sha256: String,
    pub sealed: String,
    pub created_at: Instant,
}

/// Stores a scan's excerpts, and forgets the repository's earlier ones: only the newest scan's are ever sent,
/// and what was sent is kept in its exchange.
pub async fn store_excerpts(db: &Database, excerpts: &StoredExcerpts) -> Result<()> {
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        sqlx::query(
            &engine
                .sql("delete from t_scan_asvs_excerpts where repository_id = ? and scan_id <> ?"),
        )
        .bind(excerpts.repository_id)
        .bind(excerpts.scan_id)
        .execute(&mut *transaction)
        .await?;
        sqlx::query(&engine.sql("delete from t_scan_asvs_excerpts where scan_id = ?"))
            .bind(excerpts.scan_id)
            .execute(&mut *transaction)
            .await?;
        sqlx::query(&engine.sql(
            "insert into t_scan_asvs_excerpts (scan_id, repository_id, chapters, size_bytes, truncated, sha256,
                 sealed, created_at)
             values (?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(excerpts.scan_id)
        .bind(excerpts.repository_id)
        .bind(excerpts.chapters.join(","))
        .bind(excerpts.size_bytes)
        .bind(excerpts.truncated)
        .bind(&excerpts.sha256)
        .bind(&excerpts.sealed)
        .bind(excerpts.created_at.offset_date_time())
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
    });
    Ok(())
}

#[derive(sqlx::FromRow)]
struct ExcerptRecord {
    scan_id: i64,
    repository_id: i64,
    chapters: String,
    size_bytes: i64,
    truncated: i64,
    sha256: String,
    sealed: String,
    created_at: time::OffsetDateTime,
}

/// The newest excerpts of each of these repositories.
pub async fn latest_excerpts(db: &Database, repositories: &[i64]) -> Result<Vec<StoredExcerpts>> {
    let mut found = Vec::new();
    for repository in repositories {
        let row: Option<ExcerptRecord> = on!(db, |pool, engine| {
            sqlx::query_as(&engine.sql(&format!(
                "select scan_id, repository_id, chapters, size_bytes, {} as truncated, sha256, sealed, created_at
                   from t_scan_asvs_excerpts where repository_id = ? order by scan_id desc limit 1",
                engine.flag("truncated")
            )))
            .bind(repository)
            .fetch_optional(pool)
            .await?
        });
        if let Some(r) = row {
            found.push(StoredExcerpts {
                scan_id: r.scan_id,
                repository_id: r.repository_id,
                chapters: r
                    .chapters
                    .split(',')
                    .filter(|c| !c.is_empty())
                    .map(str::to_owned)
                    .collect(),
                size_bytes: r.size_bytes,
                truncated: flag(r.truncated),
                sha256: r.sha256,
                sealed: r.sealed,
                created_at: at(r.created_at),
            });
        }
    }
    Ok(found)
}

// ------------------------------------------------------------------------------------------ requests

/// A request to store, before any chapter is asked.
#[derive(Debug, Clone)]
pub struct NewRequest<'a> {
    pub checklist_id: i64,
    pub project_id: i64,
    pub chapters: &'a [String],
    pub sources: &'a [SourceRef],
    pub provider: &'a str,
    pub model: &'a str,
    pub prompt_version: &'a str,
    pub parameters: &'a str,
    pub requested_by: &'a str,
    pub requested_by_id: i64,
    pub now: Instant,
}

/// Stores a running request; its id.
pub async fn insert_request(db: &Database, new: &NewRequest<'_>) -> Result<i64> {
    let sources = serde_json::to_string(new.sources).unwrap_or_else(|_| "[]".to_owned());
    let chapters = new.chapters.join(",");
    Ok(on!(db, |pool, engine| {
        let mut conn = pool.acquire().await?;
        let sql = "insert into t_checklist_suggestion_request (checklist_id, project_id, chapters, sources, provider,
                model, prompt_version, parameters, status, outcomes, requested_by, requested_by_id, requested_at)
             values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        match engine {
            crate::Engine::MySql => {
                sqlx::query(sql)
                    .bind(new.checklist_id)
                    .bind(new.project_id)
                    .bind(&chapters)
                    .bind(&sources)
                    .bind(new.provider)
                    .bind(new.model)
                    .bind(new.prompt_version)
                    .bind(new.parameters)
                    .bind(RequestStatus::Running.wire_name())
                    .bind("{}")
                    .bind(new.requested_by)
                    .bind(new.requested_by_id)
                    .bind(new.now.offset_date_time())
                    .execute(&mut *conn)
                    .await?;
                sqlx::query_scalar::<_, i64>("select cast(last_insert_id() as signed)")
                    .fetch_one(&mut *conn)
                    .await?
            }
            crate::Engine::Postgres => {
                let text = format!("{} returning id", engine.sql(sql));
                sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(text))
                    .bind(new.checklist_id)
                    .bind(new.project_id)
                    .bind(&chapters)
                    .bind(&sources)
                    .bind(new.provider)
                    .bind(new.model)
                    .bind(new.prompt_version)
                    .bind(new.parameters)
                    .bind(RequestStatus::Running.wire_name())
                    .bind("{}")
                    .bind(new.requested_by)
                    .bind(new.requested_by_id)
                    .bind(new.now.offset_date_time())
                    .fetch_one(&mut *conn)
                    .await?
            }
        }
    }))
}

/// A chapter's outcome recorded as it ends — the request's outcomes so far, the model's identity once known.
pub async fn record_outcomes(
    db: &Database,
    request: i64,
    outcomes: &BTreeMap<String, ChapterResult>,
    model_identity: Option<&str>,
) -> Result<()> {
    let text = serde_json::to_string(outcomes).unwrap_or_else(|_| "{}".to_owned());
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_checklist_suggestion_request set outcomes = ?, model_identity = coalesce(?, model_identity)
              where id = ?",
        ))
        .bind(&text)
        .bind(model_identity)
        .bind(request)
        .execute(pool)
        .await?;
    });
    Ok(())
}

/// The request ended: its status, the digest of everything sent, when.
pub async fn complete_request(
    db: &Database,
    request: i64,
    status: RequestStatus,
    input_sha256: Option<&str>,
    now: Instant,
) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_checklist_suggestion_request set status = ?, input_sha256 = ?, completed_at = ?
              where id = ? and status = ?",
        ))
        .bind(status.wire_name())
        .bind(input_sha256)
        .bind(now.offset_date_time())
        .bind(request)
        .bind(RequestStatus::Running.wire_name())
        .execute(pool)
        .await?;
    });
    Ok(())
}

/// Requests still running that were asked before `before`: a process that stopped left them so. Marked
/// interrupted — what they finished is kept. How many.
pub async fn interrupt_abandoned(db: &Database, before: Instant, now: Instant) -> Result<u64> {
    Ok(on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_checklist_suggestion_request set status = ?, completed_at = ?
              where status = ? and requested_at < ?",
        ))
        .bind(RequestStatus::Interrupted.wire_name())
        .bind(now.offset_date_time())
        .bind(RequestStatus::Running.wire_name())
        .bind(before.offset_date_time())
        .execute(pool)
        .await?
        .rows_affected()
    }))
}

#[derive(sqlx::FromRow)]
struct RequestRecord {
    id: i64,
    checklist_id: i64,
    project_id: i64,
    chapters: String,
    sources: String,
    provider: String,
    model: String,
    model_identity: Option<String>,
    prompt_version: String,
    parameters: String,
    input_sha256: Option<String>,
    status: String,
    outcomes: Option<String>,
    requested_by: String,
    requested_by_id: i64,
    requested_at: time::OffsetDateTime,
    completed_at: Option<time::OffsetDateTime>,
}

impl From<RequestRecord> for RequestRow {
    fn from(r: RequestRecord) -> Self {
        Self {
            id: r.id,
            checklist_id: r.checklist_id,
            project_id: r.project_id,
            chapters: r
                .chapters
                .split(',')
                .filter(|c| !c.is_empty())
                .map(str::to_owned)
                .collect(),
            sources: serde_json::from_str(&r.sources).unwrap_or_default(),
            provider: r.provider,
            model: r.model,
            model_identity: r.model_identity,
            prompt_version: r.prompt_version,
            parameters: r.parameters,
            input_sha256: r.input_sha256,
            status: Lenient::read(r.status),
            outcomes: r
                .outcomes
                .as_deref()
                .and_then(|o| serde_json::from_str(o).ok())
                .unwrap_or_default(),
            requested_by: r.requested_by,
            requested_by_id: r.requested_by_id,
            requested_at: at(r.requested_at),
            completed_at: r.completed_at.map(at),
        }
    }
}

const REQUEST_SELECT: &str = "select id, checklist_id, project_id, chapters, sources, provider, model, model_identity,
        prompt_version, parameters, input_sha256, status, outcomes, requested_by, requested_by_id, requested_at,
        completed_at
   from t_checklist_suggestion_request";

/// A revision's requests, newest first.
pub async fn requests(db: &Database, checklist_id: i64) -> Result<Vec<RequestRow>> {
    let rows: Vec<RequestRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "{REQUEST_SELECT} where checklist_id = ? order by id desc"
        )))
        .bind(checklist_id)
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(Into::into).collect())
}

pub async fn request(db: &Database, id: i64) -> Result<Option<RequestRow>> {
    let row: Option<RequestRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!("{REQUEST_SELECT} where id = ?")))
            .bind(id)
            .fetch_optional(pool)
            .await?
    });
    Ok(row.map(Into::into))
}

/// A request still running on any revision of the project.
pub async fn running_on_project(db: &Database, project: i64) -> Result<bool> {
    let count: i64 = on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql(&format!(
            "select {} from t_checklist_suggestion_request where project_id = ? and status = ?",
            engine.as_bigint("count(*)")
        )))
        .bind(project)
        .bind(RequestStatus::Running.wire_name())
        .fetch_one(pool)
        .await?
    });
    Ok(count > 0)
}

// ------------------------------------------------------------------------------------------ suggestions

/// One suggestion to store.
#[derive(Debug, Clone)]
pub struct NewSuggestion<'a> {
    pub item_id: i64,
    pub chapter: &'a str,
    pub value: &'static str,
    pub rationale: &'a str,
    pub citations: &'a [Citation],
    pub citations_offered: i64,
    pub support: &'static str,
}

/// Stores a chapter's suggestions and its sealed exchange, in one transaction: a chapter's suggestions never
/// exist without what they were read from.
pub async fn store_chapter(
    db: &Database,
    request: (i64, i64),
    chapter: &str,
    exchange: (&str, &str),
    suggestions: &[NewSuggestion<'_>],
    now: Instant,
) -> Result<()> {
    let (request_id, checklist_id) = request;
    let (sha256, sealed) = exchange;
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        sqlx::query(&engine.sql(
            "insert into t_checklist_suggestion_exchange (request_id, chapter, sha256, sealed, created_at)
             values (?, ?, ?, ?, ?)",
        ))
        .bind(request_id)
        .bind(chapter)
        .bind(sha256)
        .bind(sealed)
        .bind(now.offset_date_time())
        .execute(&mut *transaction)
        .await?;
        for s in suggestions {
            sqlx::query(&engine.sql(
                "insert into t_checklist_suggestion (request_id, checklist_id, item_id, chapter, proposed_value,
                     rationale, citations, citations_offered, citations_kept, support, created_at)
                 values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ))
            .bind(request_id)
            .bind(checklist_id)
            .bind(s.item_id)
            .bind(s.chapter)
            .bind(s.value)
            .bind(s.rationale)
            .bind(serde_json::to_string(s.citations).unwrap_or_else(|_| "[]".to_owned()))
            .bind(s.citations_offered)
            .bind(i64::try_from(s.citations.len()).unwrap_or(i64::MAX))
            .bind(s.support)
            .bind(now.offset_date_time())
            .execute(&mut *transaction)
            .await?;
        }
        transaction.commit().await?;
    });
    Ok(())
}

#[derive(sqlx::FromRow)]
struct SuggestionRecord {
    id: i64,
    request_id: i64,
    checklist_id: i64,
    item_id: i64,
    chapter: String,
    proposed_value: String,
    rationale: String,
    citations: String,
    citations_offered: i64,
    citations_kept: i64,
    support: String,
    created_at: time::OffsetDateTime,
    dismissed_by: Option<String>,
    dismissed_at: Option<time::OffsetDateTime>,
}

impl From<SuggestionRecord> for SuggestionRow {
    fn from(r: SuggestionRecord) -> Self {
        Self {
            id: r.id,
            request_id: r.request_id,
            checklist_id: r.checklist_id,
            item_id: r.item_id,
            chapter: r.chapter,
            value: Lenient::read(r.proposed_value),
            rationale: r.rationale,
            citations: serde_json::from_str(&r.citations).unwrap_or_default(),
            citations_offered: r.citations_offered,
            citations_kept: r.citations_kept,
            support: Lenient::read(r.support),
            created_at: at(r.created_at),
            dismissed_by: r.dismissed_by,
            dismissed_at: r.dismissed_at.map(at),
        }
    }
}

fn suggestion_select(engine: crate::Engine) -> String {
    format!(
        "select id, request_id, checklist_id, item_id, chapter, proposed_value, rationale, citations,
                {offered} as citations_offered, {kept} as citations_kept, support, created_at, dismissed_by,
                dismissed_at
           from t_checklist_suggestion",
        offered = engine.as_bigint("citations_offered"),
        kept = engine.as_bigint("citations_kept"),
    )
}

/// A revision's suggestions, oldest first.
pub async fn suggestions(db: &Database, checklist_id: i64) -> Result<Vec<SuggestionRow>> {
    let rows: Vec<SuggestionRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "{} where checklist_id = ? order by id",
            suggestion_select(engine)
        )))
        .bind(checklist_id)
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(Into::into).collect())
}

/// These suggestions, by id — what the answers of a revision name, whatever revision made them.
pub async fn suggestions_by_id(db: &Database, ids: &[i64]) -> Result<Vec<SuggestionRow>> {
    let mut found = Vec::new();
    for batch in ids.chunks(1_000) {
        let list = vec!["?"; batch.len()].join(", ");
        let rows: Vec<SuggestionRecord> = on!(db, |pool, engine| {
            let text = format!(
                "{} where id in ({list}) order by id",
                suggestion_select(engine)
            );
            let sql = engine.sql(&text);
            let mut query = sqlx::query_as::<_, SuggestionRecord>(&sql);
            for id in batch {
                query = query.bind(*id);
            }
            query.fetch_all(pool).await?
        });
        found.extend(rows.into_iter().map(SuggestionRow::from));
    }
    Ok(found)
}

pub async fn suggestion(db: &Database, id: i64) -> Result<Option<SuggestionRow>> {
    Ok(suggestions_by_id(db, &[id]).await?.into_iter().next())
}

/// Dismisses a suggestion nobody dismissed yet; whether this did.
pub async fn dismiss(db: &Database, id: i64, by: (&str, i64), now: Instant) -> Result<bool> {
    let updated = on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_checklist_suggestion set dismissed_by = ?, dismissed_by_id = ?, dismissed_at = ?
              where id = ? and dismissed_at is null",
        ))
        .bind(by.0)
        .bind(by.1)
        .bind(now.offset_date_time())
        .bind(id)
        .execute(pool)
        .await?
        .rows_affected()
    });
    Ok(updated == 1)
}

// ------------------------------------------------------------------------------------------ exchanges

/// A chapter's sealed exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredExchange {
    pub chapter: String,
    pub sha256: String,
    pub sealed: String,
    pub created_at: Instant,
}

/// A request's exchanges, by chapter.
pub async fn exchanges(db: &Database, request: i64) -> Result<Vec<StoredExchange>> {
    let rows: Vec<(String, String, String, time::OffsetDateTime)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(
            "select chapter, sha256, sealed, created_at from t_checklist_suggestion_exchange
              where request_id = ? order by id",
        ))
        .bind(request)
        .fetch_all(pool)
        .await?
    });
    Ok(rows
        .into_iter()
        .map(|(chapter, sha256, sealed, created)| StoredExchange {
            chapter,
            sha256,
            sealed,
            created_at: at(created),
        })
        .collect())
}

/// Exchanges behind nothing, kept past their retention (§6): those of requests completed before `before`
/// whose suggestions no answer of a signed-off revision rests on. How many were deleted.
pub async fn purge_exchanges(db: &Database, before: Instant) -> Result<u64> {
    Ok(on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "delete from t_checklist_suggestion_exchange
              where request_id in (
                select r.id from t_checklist_suggestion_request r
                 where r.completed_at is not null and r.completed_at < ?
                   and not exists (
                     select 1 from t_checklist_suggestion s
                       join t_checklist_answer a on a.suggestion_id = s.id
                       join t_checklist c on c.id = a.checklist_id
                      where s.request_id = r.id and c.status = 'signed_off'))",
        ))
        .bind(before.offset_date_time())
        .execute(pool)
        .await?
        .rows_affected()
    }))
}

/// Where one sealed value of the two stores is — and what its context is bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealedPlace {
    /// A scan's ASVS excerpts, by scan.
    Excerpts { scan_id: i64 },
    /// One chapter's exchange with a model, by row; its context names the request and the chapter.
    Exchange {
        id: i64,
        request_id: i64,
        chapter: String,
    },
}

/// Every sealed value of the two stores, for the key rotation and the census.
pub async fn sealed_values(db: &Database) -> Result<Vec<(SealedPlace, String)>> {
    let excerpts: Vec<(i64, String)> = on!(db, |pool, engine| {
        sqlx::query_as(
            &engine.sql("select scan_id, sealed from t_scan_asvs_excerpts order by scan_id"),
        )
        .fetch_all(pool)
        .await?
    });
    let exchanges: Vec<(i64, i64, String, String)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(
            "select id, request_id, chapter, sealed from t_checklist_suggestion_exchange order by id",
        ))
        .fetch_all(pool)
        .await?
    });
    Ok(excerpts
        .into_iter()
        .map(|(scan_id, sealed)| (SealedPlace::Excerpts { scan_id }, sealed))
        .chain(
            exchanges
                .into_iter()
                .map(|(id, request_id, chapter, sealed)| {
                    (
                        SealedPlace::Exchange {
                            id,
                            request_id,
                            chapter,
                        },
                        sealed,
                    )
                }),
        )
        .collect())
}

/// One sealed value written again — the key rotation's — if it is still the one read.
pub async fn reseal(db: &Database, place: &SealedPlace, read: &str, sealed: &str) -> Result<bool> {
    let (sql, id) = match place {
        SealedPlace::Excerpts { scan_id } => (
            "update t_scan_asvs_excerpts set sealed = ? where scan_id = ? and sealed = ?",
            *scan_id,
        ),
        SealedPlace::Exchange { id, .. } => (
            "update t_checklist_suggestion_exchange set sealed = ? where id = ? and sealed = ?",
            *id,
        ),
    };
    let updated = on!(db, |pool, engine| {
        sqlx::query(&engine.sql(sql))
            .bind(sealed)
            .bind(id)
            .bind(read)
            .execute(pool)
            .await?
            .rows_affected()
    });
    Ok(updated == 1)
}
