//! Checklist profile contacts per project and template.

use crate::{Database, Result, StorageError, on};
use vectispire_kernel::instant::Instant;

/// A project and template's links, profile by profile: `(profile, account)`.
pub async fn contacts(
    db: &Database,
    project_id: i64,
    template_id: i64,
) -> Result<Vec<(String, i64)>> {
    Ok(on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(
            "select profile, account_id from t_checklist_contact
              where project_id = ? and template_id = ? order by profile",
        ))
        .bind(project_id)
        .bind(template_id)
        .fetch_all(pool)
        .await?
    }))
}

/// Links a profile of a project's template to an account: the account it was linked to before, if
/// any. Two links of one profile at once meet at its key; the second reads the first's row and
/// replaces it.
pub async fn link(
    db: &Database,
    project_id: i64,
    template_id: i64,
    profile: &str,
    account_id: i64,
    by: &str,
    now: Instant,
) -> Result<Option<i64>> {
    for attempt in 0..2 {
        let previous: Option<i64> = on!(db, |pool, engine| {
            sqlx::query_scalar(&engine.sql(
                "select account_id from t_checklist_contact
                  where project_id = ? and template_id = ? and profile = ?",
            ))
            .bind(project_id)
            .bind(template_id)
            .bind(profile)
            .fetch_optional(pool)
            .await?
        });
        if previous == Some(account_id) {
            return Ok(previous);
        }
        let written = on!(db, |pool, engine| {
            let text = match previous {
                Some(_) => "update t_checklist_contact set account_id = ?, linked_by = ?, linked_at = ?
                             where project_id = ? and template_id = ? and profile = ?",
                None => "insert into t_checklist_contact (account_id, linked_by, linked_at, project_id, template_id, profile)
                         values (?, ?, ?, ?, ?, ?)",
            };
            sqlx::query(&engine.sql(text))
                .bind(account_id)
                .bind(by)
                .bind(now.offset_date_time())
                .bind(project_id)
                .bind(template_id)
                .bind(profile)
                .execute(pool)
                .await
                .map(|done| done.rows_affected())
        });
        match written {
            // The row unlinked between the read and the update: read again, and insert.
            Ok(0) if attempt == 0 => {}
            Ok(_) => return Ok(previous),
            Err(error)
                if attempt == 0
                    && error
                        .as_database_error()
                        .is_some_and(sqlx::error::DatabaseError::is_unique_violation) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Err(StorageError::Corrupt(format!(
        "the contact {profile} of project {project_id} template {template_id} could not be linked"
    )))
}

/// Unlinks a profile (on one template when `template_id` is `Some`, or across all templates of the
/// project when `None`): the account it was linked to, when a row was deleted.
pub async fn unlink(
    db: &Database,
    project_id: i64,
    template_id: Option<i64>,
    profile: &str,
) -> Result<Option<i64>> {
    match template_id {
        Some(template_id) => {
            let linked: Option<i64> = on!(db, |pool, engine| {
                sqlx::query_scalar(&engine.sql(
                    "select account_id from t_checklist_contact
                      where project_id = ? and template_id = ? and profile = ?",
                ))
                .bind(project_id)
                .bind(template_id)
                .bind(profile)
                .fetch_optional(pool)
                .await?
            });
            let Some(account) = linked else {
                return Ok(None);
            };
            let deleted = on!(db, |pool, engine| {
                sqlx::query(&engine.sql(
                    "delete from t_checklist_contact
                      where project_id = ? and template_id = ? and profile = ? and account_id = ?",
                ))
                .bind(project_id)
                .bind(template_id)
                .bind(profile)
                .bind(account)
                .execute(pool)
                .await?
                .rows_affected()
            });
            Ok((deleted > 0).then_some(account))
        }
        None => {
            let linked: Option<i64> = on!(db, |pool, engine| {
                sqlx::query_scalar(&engine.sql(
                    "select account_id from t_checklist_contact
                      where project_id = ? and profile = ? order by id limit 1",
                ))
                .bind(project_id)
                .bind(profile)
                .fetch_optional(pool)
                .await?
            });
            let Some(account) = linked else {
                return Ok(None);
            };
            let deleted =
                on!(db, |pool, engine| {
                    sqlx::query(&engine.sql(
                        "delete from t_checklist_contact where project_id = ? and profile = ?",
                    ))
                    .bind(project_id)
                    .bind(profile)
                    .execute(pool)
                    .await?
                    .rows_affected()
                });
            Ok((deleted > 0).then_some(account))
        }
    }
}
