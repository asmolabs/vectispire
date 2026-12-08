//! Every repository row given its identity and, where it is free, its guard (V73) — Java's
//! `RepositoryIdentityService.keyUnkeyed`, hourly.
//!
//! **Why after the start, and every hour.** The identity is computed from the URL, so V73 left both columns
//! null; until a row holds its guard, the unique index cannot see it and a second filing of the same
//! target is accepted. Rows written before V73, and by an instance of an earlier version during a rolling
//! upgrade, are keyed here.
//!
//! **Oldest first, and nothing taken from anyone.** Of two rows already filing one target, the older takes
//! the guard and the younger keeps none: both stay served and scanned, and the pair is listed as duplicates
//! until an administrator merges it. **Every instance runs it**: each write is conditional on the row still
//! holding no guard and still naming what was read, so two instances keying together write one value and
//! the second finds nothing to do; a write refused because a filing took the guard in between leaves the
//! row for the next turn.

use crate::{Database, Result, on};
use vectispire_domain::target_admin::RepositoryIdentity;

/// What one turn did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Keyed {
    /// Rows that took their guard.
    pub keyed: usize,
    /// Rows left without one because another row files the same target.
    pub twins: usize,
}

#[derive(sqlx::FromRow)]
struct Unkeyed {
    id: i64,
    url: String,
    branch: Option<String>,
    sub_path: Option<String>,
    url_identity: Option<String>,
}

/// Keys every row holding no guard, oldest first.
pub async fn key_unkeyed(db: &Database) -> Result<Keyed> {
    let rows: Vec<Unkeyed> = on!(db, |pool, _engine| {
        sqlx::query_as(
            "select id, url, branch, sub_path, url_identity from t_repository
              where identity_guard is null order by id",
        )
        .fetch_all(pool)
        .await?
    });
    let mut done = Keyed::default();
    for row in rows {
        let Some(identity) =
            RepositoryIdentity::of(&row.url, row.branch.as_deref(), row.sub_path.as_deref())
        else {
            // A URL naming no host — a row older than the URL's validation. Nothing to compare.
            continue;
        };
        let guard = identity.guard();
        let free = guard_is_free(db, &guard).await?;
        if !free && row.url_identity.as_deref() == Some(identity.repository.as_str()) {
            done.twins += 1;
            continue;
        }
        match key(
            db,
            &row,
            &identity.repository,
            free.then_some(guard.as_str()),
        )
        .await
        {
            Ok(true) if free => done.keyed += 1,
            Ok(true) => done.twins += 1,
            Ok(false) => {}
            // Most likely a filing took the guard between the read and the write. The row is as it was,
            // and the next turn reads it again.
            Err(error) => {
                tracing::debug!(%error, repository = row.id, "repository not keyed this turn")
            }
        }
    }
    Ok(done)
}

async fn guard_is_free(db: &Database, guard: &str) -> Result<bool> {
    let holder: Option<i64> = on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql("select id from t_repository where identity_guard = ?"))
            .bind(guard)
            .fetch_optional(pool)
            .await?
    });
    Ok(holder.is_none())
}

/// Writes a row's identity, and its guard when it is free — only over a row still holding none and still
/// naming the URL, branch and sub-path read: one an operator edited since was keyed by the edit, and would
/// otherwise get the identity of what it no longer names. Whether the row was written.
async fn key(db: &Database, row: &Unkeyed, identity: &str, guard: Option<&str>) -> Result<bool> {
    // A null branch compares equal to nothing, as in Java's update: such a row is left as it is.
    let Some(branch) = row.branch.as_deref() else {
        return Ok(false);
    };
    on!(db, |pool, engine| {
        Ok(sqlx::query(&engine.sql(
            "update t_repository set url_identity = ?, identity_guard = ?
              where id = ? and identity_guard is null
                and url = ? and branch = ? and coalesce(sub_path, '') = ?",
        ))
        .bind(identity)
        .bind(guard)
        .bind(row.id)
        .bind(&row.url)
        .bind(branch)
        .bind(row.sub_path.as_deref().unwrap_or(""))
        .execute(pool)
        .await?
        .rows_affected()
            == 1)
    })
}
