//! Forge connection rows (`t_forge_connection`).

use super::{corrupt, uuid_of};
use crate::{Database, Engine, Result, StorageError, flag, on};
use std::collections::HashMap;
use uuid::Uuid;
use vectispire_domain::forges::{ForgeEdition, ForgeKind, StoredConnection};
use vectispire_kernel::instant::Instant;

#[derive(sqlx::FromRow)]
struct ConnectionRow {
    id: String,
    name: String,
    kind: String,
    edition: String,
    base_url: String,
    owner: Option<String>,
    internal_network: i64,
    ca_pem: Option<String>,
    token: String,
    credential_kind: String,
    scopes: Option<String>,
    can_write: Option<i64>,
    token_expires_at: Option<time::OffsetDateTime>,
    forge_version: Option<String>,
    probed_at: time::OffsetDateTime,
    created_at: time::OffsetDateTime,
    created_by: String,
    updated_at: time::OffsetDateTime,
    updated_by: String,
}

impl TryFrom<ConnectionRow> for StoredConnection {
    type Error = StorageError;

    fn try_from(row: ConnectionRow) -> Result<Self> {
        Ok(Self {
            id: uuid_of(&row.id)?,
            kind: ForgeKind::from_wire(&row.kind).ok_or_else(|| corrupt("kind", &row.kind))?,
            edition: ForgeEdition::from_wire(&row.edition.to_lowercase())
                .ok_or_else(|| corrupt("edition", &row.edition))?,
            name: row.name,
            base_url: row.base_url,
            owner: row.owner,
            internal_network: flag(row.internal_network),
            ca_pem: row.ca_pem,
            sealed_token: row.token,
            credential_kind: row.credential_kind,
            scopes: row.scopes,
            can_write: row.can_write.map(flag),
            token_expires_at: row.token_expires_at.map(Instant::from),
            forge_version: row.forge_version,
            probed_at: row.probed_at.into(),
            created_at: row.created_at.into(),
            created_by: row.created_by,
            updated_at: row.updated_at.into(),
            updated_by: row.updated_by,
        })
    }
}

fn connection_columns(engine: Engine) -> String {
    format!(
        "select id, name, kind, edition, base_url, owner, {} as internal_network, ca_pem, token, credential_kind, scopes,
                {} as can_write, token_expires_at, forge_version, probed_at, created_at, created_by, updated_at, updated_by
           from t_forge_connection",
        engine.flag("internal_network"),
        engine.flag("can_write")
    )
}

/// Every connection, by name.
pub async fn connections(db: &Database) -> Result<Vec<StoredConnection>> {
    let rows: Vec<ConnectionRow> = on!(db, |pool, engine| {
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{} order by name, id",
            connection_columns(engine)
        )))
        .fetch_all(pool)
        .await?
    });
    rows.into_iter().map(StoredConnection::try_from).collect()
}

pub async fn connection(db: &Database, id: Uuid) -> Result<Option<StoredConnection>> {
    let row: Option<ConnectionRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!("{} where id = ?", connection_columns(engine))))
            .bind(id.to_string())
            .fetch_optional(pool)
            .await?
    });
    row.map(StoredConnection::try_from).transpose()
}

/// Whether another connection holds the name, case aside.
pub async fn name_taken(db: &Database, name: &str, except: Option<Uuid>) -> Result<bool> {
    let found: Option<String> = on!(db, |pool, engine| {
        sqlx::query_scalar(
            &engine
                .sql("select id from t_forge_connection where upper(name) = upper(?) and id <> ?"),
        )
        .bind(name)
        .bind(except.map_or_else(String::new, |id| id.to_string()))
        .fetch_optional(pool)
        .await?
    });
    Ok(found.is_some())
}

/// A connection's name another holds, the unique key's verdict read back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NameTaken;

macro_rules! connection_values {
    ($query:expr, $c:expr) => {
        $query
            .bind(&$c.name)
            .bind($c.kind.wire_name())
            .bind($c.edition.wire_name())
            .bind(&$c.base_url)
            .bind(&$c.owner)
            .bind($c.internal_network)
            .bind(&$c.ca_pem)
            .bind(&$c.sealed_token)
            .bind(&$c.credential_kind)
            .bind(&$c.scopes)
            .bind($c.can_write)
            .bind($c.token_expires_at.map(Instant::offset_date_time))
            .bind(&$c.forge_version)
            .bind($c.probed_at.offset_date_time())
            .bind($c.updated_at.offset_date_time())
            .bind(&$c.updated_by)
    };
}

/// Files a connection under the id its token was sealed for; a name taken in a race is answered as the
/// check answers it.
pub async fn insert_connection(
    db: &Database,
    connection: &StoredConnection,
) -> Result<std::result::Result<(), NameTaken>> {
    let written: Result<()> = on!(db, |pool, engine| {
        connection_values!(
            sqlx::query(&engine.sql(
                "insert into t_forge_connection (name, kind, edition, base_url, owner, internal_network, ca_pem, token,
                        credential_kind, scopes, can_write, token_expires_at, forge_version, probed_at, updated_at,
                        updated_by, id, created_at, created_by)
                 values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )),
            connection
        )
        .bind(connection.id.to_string())
        .bind(connection.created_at.offset_date_time())
        .bind(&connection.created_by)
        .execute(pool)
        .await
        .map(drop)
        .map_err(StorageError::from)
    });
    match written {
        Ok(()) => Ok(Ok(())),
        Err(failure) if name_taken(db, &connection.name, Some(connection.id)).await? => {
            drop(failure);
            Ok(Err(NameTaken))
        }
        Err(failure) => Err(failure),
    }
}

/// Writes a connection over its row; `Ok(false)` when it is gone.
pub async fn update_connection(
    db: &Database,
    connection: &StoredConnection,
) -> Result<std::result::Result<bool, NameTaken>> {
    let written: Result<u64> = on!(db, |pool, engine| {
        connection_values!(
            sqlx::query(&engine.sql(
                "update t_forge_connection set name = ?, kind = ?, edition = ?, base_url = ?, owner = ?,
                        internal_network = ?, ca_pem = ?, token = ?, credential_kind = ?, scopes = ?, can_write = ?,
                        token_expires_at = ?, forge_version = ?, probed_at = ?, updated_at = ?, updated_by = ?
                  where id = ?",
            )),
            connection
        )
        .bind(connection.id.to_string())
        .execute(pool)
        .await
        .map(|done| done.rows_affected())
        .map_err(StorageError::from)
    });
    match written {
        Ok(rows) => Ok(Ok(rows == 1)),
        Err(failure) if name_taken(db, &connection.name, Some(connection.id)).await? => {
            drop(failure);
            Ok(Err(NameTaken))
        }
        Err(failure) => Err(failure),
    }
}

/// Deletes a connection with its discoveries, its snapshot, its provenance links, its change-review readings
/// and what was said of its token, in one transaction. **No target goes with it**: an imported repository is a
/// target like any other. The discoveries first: a running one writes each page in a transaction that renews
/// its lease, holding its row — deleting the runs waits for that page to commit.
pub async fn delete_connection(db: &Database, id: Uuid) -> Result<bool> {
    let id = id.to_string();
    on!(db, |pool, engine| {
        let mut tx = pool.begin().await?;
        for table in [
            "t_forge_discovery",
            "t_forge_repository",
            "t_forge_import_link",
            "t_forge_review_reading",
        ] {
            sqlx::query(&engine.sql(&format!("delete from {table} where connection_id = ?")))
                .bind(&id)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query(&engine.sql("delete from t_setting where `key` = ?"))
            .bind(format!("forge_token_announced:{id}"))
            .execute(&mut *tx)
            .await?;
        let deleted = sqlx::query(&engine.sql("delete from t_forge_connection where id = ?"))
            .bind(&id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        tx.commit().await?;
        Ok(deleted == 1)
    })
}

/// How many targets were imported through each connection and still exist.
pub async fn imported_counts(db: &Database) -> Result<HashMap<Uuid, i64>> {
    let rows: Vec<(String, i64)> = on!(db, |pool, engine| {
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "select connection_id, {} from t_forge_import_link group by connection_id",
            engine.as_bigint("count(*)")
        )))
        .fetch_all(pool)
        .await?
    });
    rows.into_iter()
        .map(|(id, count)| Ok((uuid_of(&id)?, count)))
        .collect()
}
