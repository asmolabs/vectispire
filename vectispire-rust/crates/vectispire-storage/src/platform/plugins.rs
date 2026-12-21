//! The plugin registry's manifests — Java's `PluginManifestRepository`. Every manifest a plugin ever
//! had is kept by its digest and never rewritten: a task queued before an update names the older one.

use crate::SqlText;
use crate::text;
use crate::{Database, Result, on};

/// The stored manifest (its JSON, as the registration wrote it) under `digest` **and** `plugin` —
/// both halves of a task's reference: a digest under another plugin's id is not this plugin.
///
/// The row is returned as stored; whether it still hashes to its key is the domain's question
/// (`PluginManifest::named_by`). Compared by the columns' collation, as in Java: MySQL's folds case.
pub async fn manifest(db: &Database, plugin: &str, digest: &str) -> Result<Option<String>> {
    let stored = on!(db, |pool, engine| {
        sqlx::query_scalar::<_, String>(
            &engine
                .sql("select manifest from t_plugin_manifest where digest = ? and plugin_id = ?"),
        )
        .bind(digest)
        .bind(plugin)
        .fetch_optional(pool)
        .await?
    });
    Ok(stored)
}

// ------------------------------------------------------------------ the registry (`PluginService`)

use crate::{InTransaction, StorageError, flag, within};
use vectispire_domain::plugins::PluginActivationView;
use vectispire_kernel::instant::Instant;

/// A registry row (`t_plugin`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginRow {
    pub id: String,
    pub name: String,
    pub manifest_digest: String,
    pub enabled: bool,
    pub created_at: Instant,
    pub created_by: String,
    pub updated_at: Instant,
    pub updated_by: String,
    pub unsigned_waiver: Option<String>,
    pub unsigned_waived_by: Option<String>,
    pub unsigned_waived_at: Option<Instant>,
}

#[derive(sqlx::FromRow)]
struct Row {
    id: String,
    name: String,
    manifest_digest: String,
    enabled: i64,
    #[sqlx(try_from = "time::OffsetDateTime")]
    created_at: Instant,
    created_by: String,
    #[sqlx(try_from = "time::OffsetDateTime")]
    updated_at: Instant,
    updated_by: String,
    unsigned_waiver: Option<String>,
    unsigned_waived_by: Option<String>,
    unsigned_waived_at: Option<time::OffsetDateTime>,
}

impl From<Row> for PluginRow {
    fn from(row: Row) -> Self {
        Self {
            id: row.id,
            name: row.name,
            manifest_digest: row.manifest_digest,
            enabled: flag(row.enabled),
            created_at: row.created_at,
            created_by: row.created_by,
            updated_at: row.updated_at,
            updated_by: row.updated_by,
            unsigned_waiver: row.unsigned_waiver,
            unsigned_waived_by: row.unsigned_waived_by,
            unsigned_waived_at: row.unsigned_waived_at.map(Instant::from),
        }
    }
}

fn columns(engine: crate::Engine) -> SqlText {
    text!(
        "id, name, manifest_digest, {} as enabled, created_at, created_by, updated_at, updated_by, \
         unsigned_waiver, unsigned_waived_by, unsigned_waived_at",
        engine.flag("enabled")
    )
}

/// Every plugin, by id.
pub async fn list(db: &Database) -> Result<Vec<PluginRow>> {
    let rows: Vec<Row> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&text!(
            "select {} from t_plugin order by id",
            columns(engine)
        )))
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(Into::into).collect())
}

pub async fn find(db: &Database, id: &str) -> Result<Option<PluginRow>> {
    let row: Option<Row> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&text!(
            "select {} from t_plugin where id = ?",
            columns(engine)
        )))
        .bind(id)
        .fetch_optional(pool)
        .await?
    });
    Ok(row.map(Into::into))
}

/// The manifests by their digest, as stored — one read for a page of plugins.
pub async fn manifests(db: &Database, digests: &[&str]) -> Result<Vec<(String, String)>> {
    if digests.is_empty() {
        return Ok(Vec::new());
    }
    let marks = crate::marks(digests.len());
    on!(db, |pool, engine| {
        let text = text!(
            "select digest, manifest from t_plugin_manifest where digest in ({marks})",
            marks
        );
        let sql = engine.sql(&text);
        let mut query = sqlx::query_as(&sql);
        for digest in digests {
            query = query.bind(*digest);
        }
        Ok(query.fetch_all(pool).await?)
    })
}

/// A manifest to store: its digest, its plugin and its JSON as written.
#[derive(Debug, Clone, Copy)]
pub struct NewManifest<'a> {
    pub digest: &'a str,
    pub plugin_id: &'a str,
    pub name: &'a str,
    pub json: &'a str,
}

/// The id is taken: registered already, or by a registration that won the race.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdTaken;

/// Stores a manifest unless a row has its digest — a plugin set back to a manifest it had before; the
/// row is never rewritten.
async fn store_manifest_in(
    tx: &mut InTransaction<'_, '_>,
    manifest: NewManifest<'_>,
    now: Instant,
) -> Result<()> {
    let known: Option<String> = within!(tx, |connection, engine| {
        sqlx::query_scalar(&engine.sql("select digest from t_plugin_manifest where digest = ?"))
            .bind(manifest.digest)
            .fetch_optional(&mut *connection)
            .await?
    });
    if known.is_none() {
        within!(tx, |connection, engine| {
            sqlx::query(&engine.sql(
                "insert into t_plugin_manifest (digest, plugin_id, manifest, created_at) values (?, ?, ?, ?)",
            ))
            .bind(manifest.digest)
            .bind(manifest.plugin_id)
            .bind(manifest.json)
            .bind(now.offset_date_time())
            .execute(&mut *connection)
            .await?;
        });
    }
    Ok(())
}

async fn find_in(tx: &mut InTransaction<'_, '_>, id: &str) -> Result<Option<PluginRow>> {
    let row: Option<Row> = within!(tx, |connection, engine| {
        sqlx::query_as(&engine.sql(&text!(
            "select {} from t_plugin where id = ? for update",
            columns(engine)
        )))
        .bind(id)
        .fetch_optional(&mut *connection)
        .await?
    });
    Ok(row.map(Into::into))
}

/// Registers a plugin under a new id, enabled. A second registration of the id — before or racing this
/// one — is [`IdTaken`]: the primary key decides the race.
pub async fn register(
    db: &Database,
    manifest: NewManifest<'_>,
    actor: &str,
    now: Instant,
) -> Result<Result<PluginRow, IdTaken>> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let registered = {
            let mut tx: InTransaction<'_, '_> = (&mut transaction).into();
            if find_in(&mut tx, manifest.plugin_id).await?.is_some() {
                None
            } else {
                store_manifest_in(&mut tx, manifest, now).await?;
                let inserted = within!(&mut tx, |connection, engine| {
                    sqlx::query(&engine.sql(
                        "insert into t_plugin (id, name, manifest_digest, enabled, created_at, created_by, updated_at, updated_by)
                         values (?, ?, ?, true, ?, ?, ?, ?)",
                    ))
                    .bind(manifest.plugin_id)
                    .bind(manifest.name)
                    .bind(manifest.digest)
                    .bind(now.offset_date_time())
                    .bind(actor)
                    .bind(now.offset_date_time())
                    .bind(actor)
                    .execute(&mut *connection)
                    .await
                    .map(|_| ())
                });
                match inserted {
                    Ok(_) => find_in(&mut tx, manifest.plugin_id).await?,
                    Err(error)
                        if error
                            .as_database_error()
                            .is_some_and(|e| e.is_unique_violation()) =>
                    {
                        None
                    }
                    Err(error) => return Err(StorageError::from(error)),
                }
            }
        };
        match registered {
            Some(row) => {
                transaction.commit().await?;
                Ok(Ok(row))
            }
            None => Ok(Err(IdTaken)),
        }
    })
}

/// A gesture on a plugin: its row as it stands after, and whether this call changed it. `None`: no such
/// plugin.
pub type Changed = Option<(PluginRow, bool)>;

/// Gives a plugin a new manifest; the same digest again changes nothing. The previous digest is the
/// caller's, read under the lock: `Some(previous)` when this call moved it.
pub async fn update(
    db: &Database,
    manifest: NewManifest<'_>,
    actor: &str,
    now: Instant,
) -> Result<Option<(PluginRow, Option<String>)>> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let updated = {
            let mut tx: InTransaction<'_, '_> = (&mut transaction).into();
            match find_in(&mut tx, manifest.plugin_id).await? {
                None => None,
                Some(row) if row.manifest_digest == manifest.digest => Some((row, None)),
                Some(row) => {
                    store_manifest_in(&mut tx, manifest, now).await?;
                    within!(&mut tx, |connection, engine| {
                        sqlx::query(&engine.sql(
                            "update t_plugin set name = ?, manifest_digest = ?, updated_at = ?, updated_by = ? where id = ?",
                        ))
                        .bind(manifest.name)
                        .bind(manifest.digest)
                        .bind(now.offset_date_time())
                        .bind(actor)
                        .bind(manifest.plugin_id)
                        .execute(&mut *connection)
                        .await?;
                    });
                    let after = find_in(&mut tx, manifest.plugin_id).await?;
                    after.map(|after| (after, Some(row.manifest_digest)))
                }
            }
        };
        transaction.commit().await?;
        Ok(updated)
    })
}

/// The change a gesture writes on a plugin's row, when its state calls for one.
#[derive(Debug, Clone)]
pub enum Gesture<'a> {
    /// Enabled or disabled; the same state again writes nothing.
    Enabled(bool),
    /// The signature waiver granted; the same justification again writes nothing.
    Waive(&'a str),
    /// The waiver withdrawn — absent, it is refused by the caller, nothing written.
    Revoke,
}

/// Applies `gesture` under the row's lock: `None` when there is no such plugin; the row after and whether
/// it changed. A revocation of no waiver changes nothing and says so.
pub async fn apply(
    db: &Database,
    id: &str,
    gesture: Gesture<'_>,
    actor: &str,
    now: Instant,
) -> Result<Changed> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let applied = {
            let mut tx: InTransaction<'_, '_> = (&mut transaction).into();
            apply_in(&mut tx, id, gesture, actor, now).await?
        };
        if applied.as_ref().is_some_and(|(_, changed)| *changed) {
            transaction.commit().await?;
        }
        Ok(applied)
    })
}

async fn apply_in(
    tx: &mut InTransaction<'_, '_>,
    id: &str,
    gesture: Gesture<'_>,
    actor: &str,
    now: Instant,
) -> Result<Changed> {
    let Some(row) = find_in(tx, id).await? else {
        return Ok(None);
    };
    let at = now.offset_date_time();
    let changed = match gesture {
        Gesture::Enabled(enabled) if row.enabled != enabled => {
            within!(tx, |connection, engine| {
                sqlx::query(&engine.sql(
                    "update t_plugin set enabled = ?, updated_at = ?, updated_by = ? where id = ?",
                ))
                .bind(enabled)
                .bind(at)
                .bind(actor)
                .bind(id)
                .execute(&mut *connection)
                .await?;
            });
            true
        }
        Gesture::Waive(reason) if row.unsigned_waiver.as_deref() != Some(reason) => {
            within!(tx, |connection, engine| {
                sqlx::query(&engine.sql(
                    "update t_plugin set unsigned_waiver = ?, unsigned_waived_by = ?, unsigned_waived_at = ?, \
                     updated_at = ?, updated_by = ? where id = ?",
                ))
                .bind(reason)
                .bind(actor)
                .bind(at)
                .bind(at)
                .bind(actor)
                .bind(id)
                .execute(&mut *connection)
                .await?;
            });
            true
        }
        Gesture::Revoke if row.unsigned_waiver.is_some() => {
            within!(tx, |connection, engine| {
                sqlx::query(&engine.sql(
                    "update t_plugin set unsigned_waiver = null, unsigned_waived_by = null, unsigned_waived_at = null, \
                     updated_at = ?, updated_by = ? where id = ?",
                ))
                .bind(at)
                .bind(actor)
                .bind(id)
                .execute(&mut *connection)
                .await?;
            });
            true
        }
        _ => false,
    };
    if !changed {
        return Ok(Some((row, false)));
    }
    Ok(find_in(tx, id).await?.map(|after| (after, true)))
}

/// A plugin's activation, with its project's names when the project row could be read.
#[derive(sqlx::FromRow)]
struct ActivationRow {
    id: i64,
    plugin_id: String,
    project_id: i64,
    project_name: Option<String>,
    solution_id: Option<i64>,
    solution_name: Option<String>,
    #[sqlx(try_from = "time::OffsetDateTime")]
    activated_at: Instant,
    activated_by: String,
}

impl From<ActivationRow> for PluginActivationView {
    fn from(row: ActivationRow) -> Self {
        Self {
            id: row.id,
            plugin_id: row.plugin_id,
            project_id: row.project_id,
            project_name: row.project_name,
            solution_id: row.solution_id,
            solution_name: row.solution_name,
            activated_at: row.activated_at,
            activated_by: row.activated_by,
        }
    }
}

/// The projects a plugin is switched on for, by project id.
pub async fn activations_of(db: &Database, plugin: &str) -> Result<Vec<PluginActivationView>> {
    let rows: Vec<ActivationRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(
            "select a.id, a.plugin_id, a.project_id, p.name as project_name, s.id as solution_id, s.name as solution_name,
                    a.activated_at, a.activated_by
               from t_plugin_activation a
               left join t_project p on p.id = a.project_id
               left join t_solution s on s.id = p.solution_id
              where a.plugin_id = ? order by a.project_id",
        ))
        .bind(plugin)
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(Into::into).collect())
}

// ------------------------------------------------------------------ activations per project

const ACTIVATION_COLUMNS: &str =
    "select a.id, a.plugin_id, a.project_id, p.name as project_name, s.id as solution_id,
        s.name as solution_name, a.activated_at, a.activated_by
   from t_plugin_activation a
   left join t_project p on p.id = a.project_id
   left join t_solution s on s.id = p.solution_id";

/// The plugins switched on for a project, by plugin id.
pub async fn activations_for(db: &Database, project: i64) -> Result<Vec<PluginActivationView>> {
    let rows: Vec<ActivationRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&text!(
            "{ACTIVATION_COLUMNS} where a.project_id = ? order by a.plugin_id",
            ACTIVATION_COLUMNS
        )))
        .bind(project)
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(Into::into).collect())
}

async fn activation(
    db: &Database,
    plugin: &str,
    project: i64,
) -> Result<Option<PluginActivationView>> {
    let row: Option<ActivationRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&text!(
            "{ACTIVATION_COLUMNS} where a.plugin_id = ? and a.project_id = ?",
            ACTIVATION_COLUMNS
        )))
        .bind(plugin)
        .bind(project)
        .fetch_optional(pool)
        .await?
    });
    Ok(row.map(Into::into))
}

/// Switches a plugin on for a project; `None` when there is no such plugin. Whether this call created the
/// activation: repeating it — or losing the race to another — changes nothing.
pub async fn activate(
    db: &Database,
    plugin: &str,
    project: i64,
    actor: &str,
    now: Instant,
) -> Result<Option<(PluginActivationView, bool)>> {
    if find(db, plugin).await?.is_none() {
        return Ok(None);
    }
    let inserted = on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "insert into t_plugin_activation (plugin_id, project_id, activated_at, activated_by) values (?, ?, ?, ?)",
        ))
        .bind(plugin)
        .bind(project)
        .bind(now.offset_date_time())
        .bind(actor)
        .execute(pool)
        .await
        .map(|_| ())
    });
    let created = match inserted {
        Ok(()) => true,
        Err(error)
            if error
                .as_database_error()
                .is_some_and(|e| e.is_unique_violation()) =>
        {
            false
        }
        Err(error) => return Err(error.into()),
    };
    Ok(activation(db, plugin, project)
        .await?
        .map(|view| (view, created)))
}

/// Switches it off; whether it was on.
pub async fn deactivate(db: &Database, plugin: &str, project: i64) -> Result<bool> {
    on!(db, |pool, engine| {
        Ok(sqlx::query(
            &engine.sql("delete from t_plugin_activation where plugin_id = ? and project_id = ?"),
        )
        .bind(plugin)
        .bind(project)
        .execute(pool)
        .await?
        .rows_affected()
            > 0)
    })
}
