//! Project checklist revisions: listing, paging, opening, and template lookups.

use super::{BATCH, Person, at, at_opt};
use crate::{Database, Engine, Result, StorageError, flag, on, within};
use std::collections::BTreeMap;
use vectispire_domain::checklists::answers::ChecklistStatus;
use vectispire_domain::checklists::revision::{CarriedAnswer, CarriedProof};
use vectispire_domain::checklists::views::ChecklistRow;
use vectispire_domain::paging::ListWindow;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

#[derive(sqlx::FromRow)]
struct ChecklistRecord {
    id: i64,
    project_id: i64,
    template_version_id: i64,
    revision: i64,
    status: String,
    edition: i64,
    author_id: i64,
    author: String,
    opened_at: time::OffsetDateTime,
    opened_by: String,
    supersedes_id: Option<i64>,
    submitted_at: Option<time::OffsetDateTime>,
    submitted_by: Option<String>,
    submitted_by_id: Option<i64>,
    returned_at: Option<time::OffsetDateTime>,
    returned_by: Option<String>,
    return_reason: Option<String>,
    signed_off_at: Option<time::OffsetDateTime>,
    signed_off_by: Option<String>,
    signed_off_by_id: Option<i64>,
    sign_off_four_eyes: Option<i64>,
    superseded_at: Option<time::OffsetDateTime>,
    superseded_by: Option<String>,
}

impl From<ChecklistRecord> for ChecklistRow {
    fn from(r: ChecklistRecord) -> Self {
        Self {
            id: r.id,
            project_id: r.project_id,
            template_version_id: r.template_version_id,
            revision: r.revision,
            status: Lenient::read(r.status),
            edition: r.edition,
            author_id: r.author_id,
            author: r.author,
            opened_at: at(r.opened_at),
            opened_by: r.opened_by,
            supersedes_id: r.supersedes_id,
            submitted_at: at_opt(r.submitted_at),
            submitted_by: r.submitted_by,
            submitted_by_id: r.submitted_by_id,
            returned_at: at_opt(r.returned_at),
            returned_by: r.returned_by,
            return_reason: r.return_reason,
            signed_off_at: at_opt(r.signed_off_at),
            signed_off_by: r.signed_off_by,
            signed_off_by_id: r.signed_off_by_id,
            sign_off_four_eyes: r.sign_off_four_eyes.map(flag),
            superseded_at: at_opt(r.superseded_at),
            superseded_by: r.superseded_by,
        }
    }
}

fn checklist_select(engine: Engine) -> String {
    format!(
        "select id, project_id, template_version_id, {revision} as revision, status, {edition} as edition, author_id,
                author, opened_at, opened_by, supersedes_id, submitted_at, submitted_by, submitted_by_id, returned_at,
                returned_by, return_reason, signed_off_at, signed_off_by, signed_off_by_id,
                {four_eyes} as sign_off_four_eyes, superseded_at, superseded_by
           from t_checklist",
        revision = engine.as_bigint("revision"),
        edition = engine.as_bigint("edition"),
        four_eyes = engine.flag("sign_off_four_eyes"),
    )
}

/// A project's revisions, newest first.
pub async fn checklists(db: &Database, project_id: i64) -> Result<Vec<ChecklistRow>> {
    let rows: Vec<ChecklistRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "{} where project_id = ? order by revision desc",
            checklist_select(engine)
        )))
        .bind(project_id)
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(Into::into).collect())
}

/// The project's newest revision — one row read, not its whole history.
pub async fn latest(db: &Database, project_id: i64) -> Result<Option<ChecklistRow>> {
    Ok(checklists_page(db, project_id, Some(ListWindow::FIRST))
        .await?
        .into_iter()
        .next())
}

/// The project's newest revision on one template (decision 0051 §2: a project holds one open revision per
/// template, and opening, moving and reopening follow only that template's history).
pub async fn latest_of_template(
    db: &Database,
    project_id: i64,
    template_id: i64,
) -> Result<Option<ChecklistRow>> {
    let row: Option<ChecklistRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "{} where project_id = ? and template_id = ? order by revision desc limit 1",
            checklist_select(engine)
        )))
        .bind(project_id)
        .bind(template_id)
        .fetch_optional(pool)
        .await?
    });
    Ok(row.map(Into::into))
}

/// The templates a project has revisions on, by id, oldest first by their first revision.
pub async fn templates_of_project(db: &Database, project_id: i64) -> Result<Vec<i64>> {
    let rows: Vec<(i64, i64)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "select template_id, {} as first from t_checklist where project_id = ? group by template_id order by first",
            engine.as_bigint("min(revision)")
        )))
        .bind(project_id)
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(|(t, _)| t).collect())
}

/// The template a revision is on — its column, written at opening (decision 0051 §2).
pub async fn template_of_checklist(db: &Database, checklist_id: i64) -> Result<Option<i64>> {
    Ok(on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql("select template_id from t_checklist where id = ?"))
            .bind(checklist_id)
            .fetch_optional(pool)
            .await?
    }))
}

/// The revision an answer row belongs to.
pub async fn checklist_of_answer(db: &Database, answer_id: i64) -> Result<Option<i64>> {
    Ok(on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql("select checklist_id from t_checklist_answer where id = ?"))
            .bind(answer_id)
            .fetch_optional(pool)
            .await?
    }))
}

/// A page of a project's revisions, newest first — the whole history without a window. The page is cut by
/// the statement: a project's history is read a page at a time, whatever its length.
pub async fn checklists_page(
    db: &Database,
    project_id: i64,
    window: Option<ListWindow>,
) -> Result<Vec<ChecklistRow>> {
    let Some(window) = window else {
        return checklists(db, project_id).await;
    };
    let rows: Vec<ChecklistRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "{} where project_id = ? order by revision desc limit ? offset ?",
            checklist_select(engine)
        )))
        .bind(project_id)
        .bind(i64::from(window.limit()))
        .bind(i64::from(window.offset()))
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(Into::into).collect())
}

/// The revision number of each of these checklists, by id — what a page names the revisions it superseded
/// by, read in one statement per thousand.
pub async fn revision_numbers(db: &Database, ids: &[i64]) -> Result<BTreeMap<i64, i64>> {
    let mut numbers = BTreeMap::new();
    for batch in ids.chunks(BATCH) {
        let list = crate::marks(batch.len());
        let rows: Vec<(i64, i64)> = on!(db, |pool, engine| {
            let text = format!(
                "select id, {} from t_checklist where id in ({list})",
                engine.as_bigint("revision")
            );
            let sql = engine.sql(&text);
            let mut query = sqlx::query_as::<_, (i64, i64)>(&sql);
            for id in batch {
                query = query.bind(*id);
            }
            query.fetch_all(pool).await?
        });
        numbers.extend(rows);
    }
    Ok(numbers)
}

pub async fn revision(
    db: &Database,
    project_id: i64,
    revision: i64,
) -> Result<Option<ChecklistRow>> {
    let row: Option<ChecklistRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "{} where project_id = ? and revision = ?",
            checklist_select(engine)
        )))
        .bind(project_id)
        .bind(revision)
        .fetch_optional(pool)
        .await?
    });
    Ok(row.map(Into::into))
}

pub async fn checklist(db: &Database, id: i64) -> Result<Option<ChecklistRow>> {
    let row: Option<ChecklistRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!("{} where id = ?", checklist_select(engine))))
            .bind(id)
            .fetch_optional(pool)
            .await?
    });
    Ok(row.map(Into::into))
}

/// A revision to open.
#[derive(Debug)]
pub struct Opening<'a> {
    pub project_id: i64,
    /// The version's template: the open slot is the project's *and the template's* (decision 0051 §2).
    pub template_id: i64,
    pub version_id: i64,
    pub revision: i64,
    /// The revision it follows, superseded when open, at the edition read.
    pub previous: Option<(&'a ChecklistRow, bool)>,
    pub opener: Person<'a>,
    pub answers: &'a [CarriedAnswer],
    pub proofs: &'a [CarriedProof],
    pub now: Instant,
}

/// What opening a revision did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opened {
    Revision(i64),
    /// The revision it follows changed meanwhile, or somebody else took the number or the open slot.
    Stale,
}

/// Opens a revision in one transaction: the previous one superseded if it was open, the new row, and
/// what it carries.
pub async fn open(db: &Database, opening: &Opening<'_>) -> Result<Opened> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        match open_once(db, opening).await {
            Err(StorageError::Database(error))
                if error
                    .as_database_error()
                    .is_some_and(sqlx::error::DatabaseError::is_unique_violation) =>
            {
                return Ok(Opened::Stale);
            }
            // A deadlock's victim wrote nothing: decided again, it meets the other's keys or opens.
            Err(StorageError::Database(error)) if attempt < 3 && crate::is_lock_failure(&error) => {
            }
            other => return other,
        }
    }
}

async fn open_once(db: &Database, o: &Opening<'_>) -> Result<Opened> {
    transaction!(db, |tx| {
        let mut stale = false;
        if let Some((previous, true)) = o.previous {
            let updated = within!(tx, |conn, engine| {
                sqlx::query(&engine.sql(
                    "update t_checklist set status = ?, edition = edition + 1, open_slot = null, superseded_at = ?,
                            superseded_by = ?
                      where id = ? and edition = ? and status in (?, ?)",
                ))
                .bind(ChecklistStatus::Superseded.wire_name())
                .bind(o.now.offset_date_time())
                .bind(o.opener.name)
                .bind(previous.id)
                .bind(previous.edition)
                .bind(ChecklistStatus::Draft.wire_name())
                .bind(ChecklistStatus::Submitted.wire_name())
                .execute(&mut *conn)
                .await?
                .rows_affected()
            });
            stale = updated != 1;
        }
        if stale {
            (false, Opened::Stale)
        } else {
            const OPEN: &str = "insert into t_checklist (project_id, template_version_id, revision, status, edition,
                    open_slot, author_id, author, opened_at, opened_by, supersedes_id, template_id)
                values (?, ?, ?, ?, 1, 1, ?, ?, ?, ?, ?, ?)";
            let id = crate::insert_returning_id!(in tx, OPEN, |q| q
                .bind(o.project_id)
                .bind(o.version_id)
                .bind(o.revision)
                .bind(ChecklistStatus::Draft.wire_name())
                .bind(o.opener.id)
                .bind(o.opener.name)
                .bind(o.now.offset_date_time())
                .bind(o.opener.name)
                .bind(o.previous.map(|(p, _)| p.id))
                .bind(o.template_id))?;
            for carried in o.answers {
                let a = &carried.source;
                within!(tx, |conn, engine| {
                    sqlx::query(&engine.sql(
                        "insert into t_checklist_answer (checklist_id, item_id, answer_value, answer_comment, answered_by,
                             answered_by_id, answered_by_kind, answered_at, carried_from_id, carried_by, carried_by_id,
                             carried_at, needs_confirmation, withdrawn, edition, suggestion_id)
                         values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
                    ))
                    .bind(id)
                    .bind(carried.item_id)
                    // As stored, byte for byte — a spelling this version does not know included.
                    .bind(a.value.as_str())
                    .bind(a.comment.as_deref())
                    .bind(&a.answered_by)
                    .bind(a.answered_by_id)
                    .bind(a.answered_by_kind.as_str())
                    .bind(a.answered_at.offset_date_time())
                    .bind(a.id)
                    .bind(o.opener.name)
                    .bind(o.opener.id)
                    .bind(o.now.offset_date_time())
                    .bind(carried.needs_confirmation)
                    .bind(false)
                    // A carried answer still rests on the suggestion its person accepted: the document names it.
                    .bind(a.suggestion_id)
                    .execute(&mut *conn)
                    .await?
                    .rows_affected()
                });
            }
            for carried in o.proofs {
                let p = &carried.source;
                let performed = vectispire_domain::checklists::answers::day_of(p.performed_on);
                let until = vectispire_domain::checklists::answers::valid_until(
                    performed,
                    carried.validity_months,
                )
                .map(vectispire_domain::checklists::answers::start_of);
                within!(tx, |conn, engine| {
                    sqlx::query(&engine.sql(
                        "insert into t_checklist_evidence (checklist_id, item_id, kind, link, file_id, file_name, media_type,
                             file_size, file_sha256, performed_on, valid_until, added_by, added_by_id, added_at,
                             carried_from_id, carried_by_id, edition)
                         values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)",
                    ))
                    .bind(id)
                    .bind(carried.item_id)
                    .bind(&p.kind)
                    .bind(p.link.as_deref())
                    .bind(p.file_id)
                    .bind(p.file_name.as_deref())
                    .bind(p.media_type.as_deref())
                    .bind(p.file_size)
                    .bind(p.file_sha256.as_deref())
                    .bind(p.performed_on.offset_date_time())
                    .bind(until.map(Instant::offset_date_time))
                    .bind(&p.added_by)
                    .bind(p.added_by_id)
                    .bind(p.added_at.offset_date_time())
                    .bind(p.id)
                    .bind(o.opener.id)
                    .execute(&mut *conn)
                    .await?
                    .rows_affected()
                });
            }
            (true, Opened::Revision(id))
        }
    })
}

/// The project a repository is filed in, if any.
pub async fn project_of_repository(db: &Database, repository: i64) -> Result<Option<i64>> {
    let project: Option<Option<i64>> = on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql("select project_id from t_repository where id = ?"))
            .bind(repository)
            .fetch_optional(pool)
            .await?
    });
    Ok(project.flatten())
}

/// Every draft revision, by project — `findByStatusOrderByProjectIdAsc(DRAFT)`: what the weekly reminders read.
pub async fn drafts(db: &Database) -> Result<Vec<ChecklistRow>> {
    let rows: Vec<ChecklistRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "{} where status = ? order by project_id, id",
            checklist_select(engine)
        )))
        .bind("draft")
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(Into::into).collect())
}
