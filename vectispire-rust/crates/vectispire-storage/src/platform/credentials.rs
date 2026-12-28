//! SSH deployment keys and HTTPS tokens (`t_ssh_key`, `t_git_token`) as their administration lists, adds
//! and deletes them — Java's `SshKeyRepository`, `GitTokenRepository` and the repository counts beside them.
//!
//! **Only ciphertexts are written and read**: the sealing is the server's (`vectispire-crypto`), and the id
//! is chosen before the row exists because it is the ciphertext's associated data.
//!
//! **A deletion counts and deletes under the credential's row lock.** Java counts, then deletes: a
//! repository attached in between is detached silently by the foreign key's `on delete set null`, and its
//! next clone fails far from here. Here the attachment's own foreign-key check waits on the lock (a shared
//! lock on the parent row on both engines), so it either commits before the count — and the deletion is
//! refused — or finds no key and fails.

use crate::text;
use crate::{Database, Result, StorageError, on};
use uuid::Uuid;
use vectispire_domain::credentials::{CredentialKind, NewGitToken, NewSshKey};
use vectispire_kernel::instant::Instant;

/// A deployment key as stored — its private half sealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSshKey {
    pub id: Uuid,
    pub name: String,
    pub public_key: Option<String>,
    /// The ciphertext, for the state the screen shows; never handed out.
    pub sealed: String,
    pub created_at: Instant,
    pub used_by: i64,
}

/// An HTTPS token as stored — sealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredGitToken {
    pub id: Uuid,
    pub name: String,
    pub host: String,
    pub username: Option<String>,
    pub sealed: String,
    pub created_at: Instant,
    pub used_by: i64,
}

/// The table and the repository column of a kind.
const fn place(kind: CredentialKind) -> (&'static str, &'static str) {
    match kind {
        CredentialKind::SshKey => ("t_ssh_key", "ssh_key_id"),
        CredentialKind::HttpsToken => ("t_git_token", "https_token_id"),
    }
}

/// A `char(36)` id — blank-padded on PostgreSQL.
fn id_of(column: &str) -> Result<Uuid> {
    Uuid::try_parse(column.trim())
        .map_err(|_| StorageError::Corrupt(format!("a credential id: {column:?}")))
}

#[derive(sqlx::FromRow)]
struct KeyRow {
    id: String,
    name: String,
    public_key: Option<String>,
    private_key: String,
    created_at: time::OffsetDateTime,
    used_by: i64,
}

#[derive(sqlx::FromRow)]
struct TokenRow {
    id: String,
    name: String,
    host: String,
    username: Option<String>,
    token: String,
    created_at: time::OffsetDateTime,
    used_by: i64,
}

/// Every key, newest first and by id among those of one instant — so that a page is the list cut.
pub async fn ssh_keys(db: &Database) -> Result<Vec<StoredSshKey>> {
    let rows: Vec<KeyRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&text!(
            "select k.id, k.name, k.public_key, k.private_key, k.created_at,
                    {} as used_by
               from t_ssh_key k
              order by k.created_at desc, k.id desc",
            engine.as_bigint("(select count(r.id) from t_repository r where r.ssh_key_id = k.id)")
        )))
        .fetch_all(pool)
        .await?
    });
    rows.into_iter()
        .map(|row| {
            Ok(StoredSshKey {
                id: id_of(&row.id)?,
                name: row.name,
                public_key: row.public_key,
                sealed: row.private_key,
                created_at: row.created_at.into(),
                used_by: row.used_by,
            })
        })
        .collect()
}

/// Every token, in the keys' order.
pub async fn git_tokens(db: &Database) -> Result<Vec<StoredGitToken>> {
    let rows: Vec<TokenRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&text!(
            "select t.id, t.name, t.host, t.username, t.token, t.created_at,
                    {} as used_by
               from t_git_token t
              order by t.created_at desc, t.id desc",
            engine.as_bigint(
                "(select count(r.id) from t_repository r where r.https_token_id = t.id)"
            )
        )))
        .fetch_all(pool)
        .await?
    });
    rows.into_iter()
        .map(|row| {
            Ok(StoredGitToken {
                id: id_of(&row.id)?,
                name: row.name,
                host: row.host,
                username: row.username,
                sealed: row.token,
                created_at: row.created_at.into(),
                used_by: row.used_by,
            })
        })
        .collect()
}

/// Files a key under the id its ciphertext was sealed for.
pub async fn insert_ssh_key(
    db: &Database,
    id: Uuid,
    key: &NewSshKey,
    sealed: &str,
    now: Instant,
) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "insert into t_ssh_key (id, name, private_key, public_key, created_at) values (?, ?, ?, ?, ?)",
        ))
        .bind(id.to_string())
        .bind(&key.name)
        .bind(sealed)
        .bind(key.public_key.as_deref())
        .bind(now.offset_date_time())
        .execute(pool)
        .await
        .map(drop)?
    });
    Ok(())
}

/// Files a token under the id its ciphertext was sealed for.
pub async fn insert_git_token(
    db: &Database,
    id: Uuid,
    token: &NewGitToken,
    sealed: &str,
    now: Instant,
) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "insert into t_git_token (id, name, host, username, token, created_at) values (?, ?, ?, ?, ?, ?)",
        ))
        .bind(id.to_string())
        .bind(&token.name)
        .bind(token.host.as_str())
        .bind(token.username.as_deref())
        .bind(sealed)
        .bind(now.offset_date_time())
        .execute(pool)
        .await
        .map(drop)?
    });
    Ok(())
}

/// What a deletion did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Removal {
    /// Gone, with the name the audit entry gives.
    Deleted {
        name: String,
    },
    /// Still attached to this many repositories: nothing deleted.
    InUse(i64),
    Absent,
}

/// Deletes a key or a token unless a repository uses it — counted under the row's lock, in one
/// transaction (see the module).
pub async fn delete(db: &Database, kind: CredentialKind, id: Uuid) -> Result<Removal> {
    let (table, column) = place(kind);
    on!(db, |pool, engine| {
        let mut tx = pool.begin().await?;
        let name: Option<String> = sqlx::query_scalar(&engine.sql(&text!(
            "select name from {table} where id = ? for update",
            table
        )))
        .bind(id.to_string())
        .fetch_optional(&mut *tx)
        .await?;
        let Some(name) = name else {
            return Ok(Removal::Absent);
        };
        let used: i64 = sqlx::query_scalar(&engine.sql(&text!(
            "select {} from t_repository where {column} = ?",
            engine.as_bigint("count(id)"),
            column
        )))
        .bind(id.to_string())
        .fetch_one(&mut *tx)
        .await?;
        if used > 0 {
            return Ok(Removal::InUse(used));
        }
        sqlx::Executor::execute(
            &mut *tx,
            sqlx::raw_sql(&engine.sql(&text!("delete from {table} where id = '{id}'", table, id))),
        )
        .await?;
        tx.commit().await?;
        Ok(Removal::Deleted { name })
    })
}
