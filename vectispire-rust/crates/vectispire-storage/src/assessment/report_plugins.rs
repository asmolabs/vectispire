//! The report plugins' registry (`t_report_plugin`, `t_report_plugin_manifest`) — Java's
//! `ReportPluginRepository`, `ReportPluginManifestRepository` and the writes `ReportPluginService` makes.
//!
//! **Every gesture is decided under the plugin's row lock**, where Java read, decided and saved under
//! an optimistic `revision`: two governors' gestures at once are serialized here rather than the second
//! answered "changed meanwhile". `revision` still moves with every write, so a Java control plane's
//! optimistic check on the same row sees the change.

use crate::SqlText;
use crate::text;
use crate::{Database, InTransaction, Result, StorageError, flag, on, within};
use vectispire_domain::account_admin::AccountGesture;
use vectispire_domain::report_plugins::{
    ManifestStatus, ReportPluginManifest, ReportPluginManifestView, ReportPluginRefusal,
};
use vectispire_kernel::instant::{Duration, Instant};

/// A registry row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginRow {
    pub id: String,
    pub name: String,
    pub approved_digest: Option<String>,
    pub pending_digest: Option<String>,
    pub enabled: bool,
    pub created_at: Instant,
    pub created_by: String,
    pub updated_at: Instant,
    pub updated_by: String,
}

#[derive(sqlx::FromRow)]
struct Row {
    id: String,
    name: String,
    approved_digest: Option<String>,
    pending_digest: Option<String>,
    enabled: i64,
    #[sqlx(try_from = "time::OffsetDateTime")]
    created_at: Instant,
    created_by: String,
    #[sqlx(try_from = "time::OffsetDateTime")]
    updated_at: Instant,
    updated_by: String,
}

impl From<Row> for PluginRow {
    fn from(row: Row) -> Self {
        Self {
            id: row.id,
            name: row.name,
            approved_digest: row.approved_digest,
            pending_digest: row.pending_digest,
            enabled: flag(row.enabled),
            created_at: row.created_at,
            created_by: row.created_by,
            updated_at: row.updated_at,
            updated_by: row.updated_by,
        }
    }
}

fn plugin_columns(engine: crate::Engine) -> SqlText {
    text!(
        "id, name, approved_digest, pending_digest, {} as enabled, created_at, created_by, updated_at, updated_by",
        engine.flag("enabled")
    )
}

/// A manifest row, its JSON read back.
#[derive(sqlx::FromRow)]
struct ManifestRow {
    digest: String,
    plugin_id: String,
    manifest: String,
    status: String,
    #[sqlx(try_from = "time::OffsetDateTime")]
    registered_at: Instant,
    registered_by: String,
    registered_by_id: i64,
    approved_at: Option<time::OffsetDateTime>,
    approved_by: Option<String>,
    approval_four_eyes: Option<i64>,
    withdrawn_at: Option<time::OffsetDateTime>,
    withdrawn_by: Option<String>,
    withdrawal_justification: Option<String>,
}

fn manifest_columns(engine: crate::Engine) -> SqlText {
    text!(
        "digest, plugin_id, manifest, status, registered_at, registered_by, registered_by_id, approved_at, approved_by, \
         {} as approval_four_eyes, withdrawn_at, withdrawn_by, withdrawal_justification",
        engine.flag("approval_four_eyes")
    )
}

impl ManifestRow {
    fn status(&self) -> Result<ManifestStatus> {
        ManifestStatus::from_wire(&self.status).ok_or_else(|| {
            StorageError::Corrupt(format!(
                "Unknown report plugin manifest status \"{}\".",
                self.status
            ))
        })
    }

    fn view(self) -> Result<(String, ReportPluginManifestView)> {
        let status = self.status()?;
        let manifest = ReportPluginManifest::read(&self.manifest).map_err(|e| {
            StorageError::Corrupt(format!(
                "Stored report plugin manifest {} is unreadable: {e}",
                self.digest
            ))
        })?;
        Ok((
            self.plugin_id,
            ReportPluginManifestView {
                digest: self.digest,
                status,
                manifest,
                registered_at: self.registered_at,
                registered_by: self.registered_by,
                approved_at: self.approved_at.map(Instant::from),
                approved_by: self.approved_by,
                approval_four_eyes: self.approval_four_eyes.map(flag),
                withdrawn_at: self.withdrawn_at.map(Instant::from),
                withdrawn_by: self.withdrawn_by,
                withdrawal_justification: self.withdrawal_justification,
            },
        ))
    }
}

/// Every plugin, by id.
pub async fn list(db: &Database) -> Result<Vec<PluginRow>> {
    let rows: Vec<Row> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&text!(
            "select {} from t_report_plugin order by id",
            plugin_columns(engine)
        )))
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(Into::into).collect())
}

pub async fn find(db: &Database, id: &str) -> Result<Option<PluginRow>> {
    let row: Option<Row> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&text!(
            "select {} from t_report_plugin where id = ?",
            plugin_columns(engine)
        )))
        .bind(id)
        .fetch_optional(pool)
        .await?
    });
    Ok(row.map(Into::into))
}

/// The manifests of these plugins, newest first then by digest, each with its plugin's id.
pub async fn history(
    db: &Database,
    plugins: &[&str],
) -> Result<Vec<(String, ReportPluginManifestView)>> {
    if plugins.is_empty() {
        return Ok(Vec::new());
    }
    let marks = crate::marks(plugins.len());
    let rows: Vec<ManifestRow> = on!(db, |pool, engine| {
        let text = text!(
            "select {} from t_report_plugin_manifest where plugin_id in ({marks}) order by registered_at desc, digest asc",
            manifest_columns(engine),
            marks
        );
        let sql = engine.sql(&text);
        let mut query = sqlx::query_as(&sql);
        for plugin in plugins {
            query = query.bind(*plugin);
        }
        query.fetch_all(pool).await?
    });
    rows.into_iter().map(ManifestRow::view).collect()
}

/// A manifest to store.
#[derive(Debug, Clone, Copy)]
pub struct NewManifest<'a> {
    pub digest: &'a str,
    pub plugin_id: &'a str,
    pub name: &'a str,
    pub json: &'a str,
}

/// The account a gesture is made by: its id — what four-eyes compares — and its name.
#[derive(Debug, Clone, Copy)]
pub struct Person<'a> {
    pub id: i64,
    pub username: &'a str,
}

async fn lock_in(tx: &mut InTransaction<'_, '_>, id: &str) -> Result<Option<PluginRow>> {
    let row: Option<Row> = within!(tx, |connection, engine| {
        sqlx::query_as(&engine.sql(&text!(
            "select {} from t_report_plugin where id = ? for update",
            plugin_columns(engine)
        )))
        .bind(id)
        .fetch_optional(&mut *connection)
        .await?
    });
    Ok(row.map(Into::into))
}

async fn manifest_in(
    tx: &mut InTransaction<'_, '_>,
    digest: &str,
    plugin: Option<&str>,
) -> Result<Option<ManifestRow>> {
    within!(tx, |connection, engine| {
        let text = text!(
            "select {} from t_report_plugin_manifest where digest = ?{}",
            manifest_columns(engine),
            if plugin.is_some() {
                " and plugin_id = ?"
            } else {
                ""
            }
        );
        let sql = engine.sql(&text);
        let mut query = sqlx::query_as(&sql).bind(digest);
        if let Some(plugin) = plugin {
            query = query.bind(plugin);
        }
        Ok(query.fetch_optional(&mut *connection).await?)
    })
}

/// `ReportPluginService.store`: the manifest's row inserted, or — a digest set aside before anybody
/// approved it, registered again — made pending or approved again with its new registrant. Never its
/// content: the digest is it.
async fn store_in(
    tx: &mut InTransaction<'_, '_>,
    manifest: NewManifest<'_>,
    registrant: Person<'_>,
    pending: bool,
    now: Instant,
) -> Result<()> {
    let at = now.offset_date_time();
    let exists = manifest_in(tx, manifest.digest, None).await?.is_some();
    let status = if pending {
        ManifestStatus::PendingApproval
    } else {
        ManifestStatus::Approved
    };
    let approved_at = (!pending).then_some(at);
    let approved_by = (!pending).then_some(registrant.username);
    let approved_by_id = (!pending).then_some(registrant.id);
    let four_eyes = (!pending).then_some(false);
    within!(tx, |connection, engine| {
        if exists {
            // A pending registration leaves an earlier approval's columns as they were, as Java's save does.
            let text = if pending {
                "update t_report_plugin_manifest set registered_at = ?, registered_by = ?, registered_by_id = ?, status = ?
                  where digest = ?"
            } else {
                "update t_report_plugin_manifest set registered_at = ?, registered_by = ?, registered_by_id = ?, status = ?,
                        approved_at = ?, approved_by = ?, approved_by_id = ?, approval_four_eyes = ?
                  where digest = ?"
            };
            let sql = engine.sql(text);
            let mut query = sqlx::query(&sql)
                .bind(at)
                .bind(registrant.username)
                .bind(registrant.id)
                .bind(status.wire_name());
            if !pending {
                query = query
                    .bind(approved_at)
                    .bind(approved_by)
                    .bind(approved_by_id)
                    .bind(four_eyes);
            }
            query
                .bind(manifest.digest)
                .execute(&mut *connection)
                .await?;
        } else {
            sqlx::query(&engine.sql(
                "insert into t_report_plugin_manifest (digest, plugin_id, manifest, status, registered_at, registered_by,
                        registered_by_id, approved_at, approved_by, approved_by_id, approval_four_eyes)
                 values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ))
            .bind(manifest.digest)
            .bind(manifest.plugin_id)
            .bind(manifest.json)
            .bind(status.wire_name())
            .bind(at)
            .bind(registrant.username)
            .bind(registrant.id)
            .bind(approved_at)
            .bind(approved_by)
            .bind(approved_by_id)
            .bind(four_eyes)
            .execute(&mut *connection)
            .await?;
        }
    });
    Ok(())
}

/// The plugin's row written back — `revision` moved, for Java's optimistic check.
async fn save_in(tx: &mut InTransaction<'_, '_>, plugin: &PluginRow) -> Result<()> {
    within!(tx, |connection, engine| {
        sqlx::query(&engine.sql(
            "update t_report_plugin set name = ?, approved_digest = ?, pending_digest = ?, enabled = ?, updated_at = ?,
                    updated_by = ?, revision = revision + 1
              where id = ?",
        ))
        .bind(&plugin.name)
        .bind(&plugin.approved_digest)
        .bind(&plugin.pending_digest)
        .bind(plugin.enabled)
        .bind(plugin.updated_at.offset_date_time())
        .bind(&plugin.updated_by)
        .bind(&plugin.id)
        .execute(&mut *connection)
        .await?;
    });
    Ok(())
}

/// Runs `body` in a transaction committed only when it answers `Ok(Ok(_))`.
macro_rules! decided {
    ($db:expr, |$tx:ident| $body:expr) => {
        on!($db, |pool, _engine| {
            let mut transaction = pool.begin().await?;
            let outcome = {
                let mut tx: InTransaction<'_, '_> = (&mut transaction).into();
                let $tx = &mut tx;
                $body
            };
            if outcome.is_ok() {
                transaction.commit().await?;
            }
            Ok(outcome)
        })
    };
}

/// Registers a plugin under a new id: approved at once with four-eyes off, pending a second person's
/// approval with it on.
pub async fn register(
    db: &Database,
    manifest: NewManifest<'_>,
    registrant: Person<'_>,
    four_eyes: bool,
    now: Instant,
) -> Result<Result<PluginRow, ReportPluginRefusal>> {
    decided!(db, |tx| register_in(
        tx, manifest, registrant, four_eyes, now
    )
    .await?)
}

async fn register_in(
    tx: &mut InTransaction<'_, '_>,
    manifest: NewManifest<'_>,
    registrant: Person<'_>,
    four_eyes: bool,
    now: Instant,
) -> Result<Result<PluginRow, ReportPluginRefusal>> {
    let taken = || {
        Ok(Err(ReportPluginRefusal::IdTaken(
            manifest.plugin_id.to_owned(),
        )))
    };
    if lock_in(tx, manifest.plugin_id).await?.is_some() {
        return taken();
    }
    store_in(tx, manifest, registrant, four_eyes, now).await?;
    let at = now.offset_date_time();
    let inserted = within!(tx, |connection, engine| {
        sqlx::query(&engine.sql(
            "insert into t_report_plugin (id, name, approved_digest, pending_digest, enabled, revision, created_at, created_by,
                    updated_at, updated_by)
             values (?, ?, ?, ?, true, 0, ?, ?, ?, ?)",
        ))
        .bind(manifest.plugin_id)
        .bind(manifest.name)
        .bind((!four_eyes).then_some(manifest.digest))
        .bind(four_eyes.then_some(manifest.digest))
        .bind(at)
        .bind(registrant.username)
        .bind(at)
        .bind(registrant.username)
        .execute(&mut *connection)
        .await
        .map(|_| ())
    });
    match inserted {
        Ok(()) => {}
        Err(error)
            if error
                .as_database_error()
                .is_some_and(|e| e.is_unique_violation()) =>
        {
            return taken();
        }
        Err(error) => return Err(error.into()),
    }
    Ok(lock_in(tx, manifest.plugin_id)
        .await?
        .ok_or_else(|| ReportPluginRefusal::Unknown(manifest.plugin_id.to_owned())))
}

/// What an update did: nothing, or the outcome and the pending digest it set aside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Updated {
    pub plugin: PluginRow,
    /// `None`: the manifest was the pending one, or the approved one with nothing pending.
    pub outcome: Option<String>,
    pub set_aside: Option<String>,
}

/// Gives a plugin a new manifest under its id (`ReportPluginService.update`).
pub async fn update(
    db: &Database,
    manifest: NewManifest<'_>,
    registrant: Person<'_>,
    four_eyes: bool,
    now: Instant,
) -> Result<Result<Updated, ReportPluginRefusal>> {
    decided!(db, |tx| update_in(tx, manifest, registrant, four_eyes, now)
        .await?)
}

async fn update_in(
    tx: &mut InTransaction<'_, '_>,
    manifest: NewManifest<'_>,
    registrant: Person<'_>,
    four_eyes: bool,
    now: Instant,
) -> Result<Result<Updated, ReportPluginRefusal>> {
    let id = manifest.plugin_id;
    let Some(mut plugin) = lock_in(tx, id).await? else {
        return Ok(Err(ReportPluginRefusal::Unknown(id.to_owned())));
    };
    let digest = manifest.digest;
    if plugin.pending_digest.as_deref() == Some(digest)
        || (plugin.approved_digest.as_deref() == Some(digest) && plugin.pending_digest.is_none())
    {
        return Ok(Ok(Updated {
            plugin,
            outcome: None,
            set_aside: None,
        }));
    }
    let known = match manifest_in(tx, digest, None).await? {
        Some(row) => Some(row.status()?),
        None => None,
    };
    if known == Some(ManifestStatus::Withdrawn) {
        return Ok(Err(ReportPluginRefusal::WithdrawnDigest {
            id: id.to_owned(),
            digest: digest.to_owned(),
        }));
    }
    let set_aside = plugin.pending_digest.take();
    if let Some(pending) = &set_aside {
        within!(tx, |connection, engine| {
            sqlx::query(
                &engine.sql("update t_report_plugin_manifest set status = ? where digest = ?"),
            )
            .bind(ManifestStatus::Superseded.wire_name())
            .bind(pending)
            .execute(&mut *connection)
            .await?;
        });
    }
    let outcome = if known == Some(ManifestStatus::Approved) && !four_eyes {
        plugin.approved_digest = Some(digest.to_owned());
        manifest.name.clone_into(&mut plugin.name);
        "serving at once — approved before (four-eyes off)".to_owned()
    } else if four_eyes {
        store_in(tx, manifest, registrant, true, now).await?;
        plugin.pending_digest = Some(digest.to_owned());
        format!(
            "{}pending a second person's approval (four-eyes); {}",
            if known == Some(ManifestStatus::Approved) {
                "approved before, set back: "
            } else {
                ""
            },
            plugin.approved_digest.as_deref().map_or_else(
                || "no approved manifest serves meanwhile".to_owned(),
                |approved| format!("manifest {approved} serves meanwhile")
            )
        )
    } else {
        store_in(tx, manifest, registrant, false, now).await?;
        plugin.approved_digest = Some(digest.to_owned());
        manifest.name.clone_into(&mut plugin.name);
        "in effect at once (four-eyes off)".to_owned()
    };
    plugin.updated_at = now;
    registrant.username.clone_into(&mut plugin.updated_by);
    save_in(tx, &plugin).await?;
    Ok(Ok(Updated {
        plugin,
        outcome: Some(outcome),
        set_aside,
    }))
}

/// Why an approval was refused: the registry's state, or an approver the registrant administered (or
/// who administered the registrant) within the independence window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalRefused {
    Registry(ReportPluginRefusal),
    NotIndependent {
        author: String,
        gesture: AccountGesture,
        /// The approver administered the author, rather than the other way round.
        by_approver: bool,
    },
}

/// The most recent gesture `administrator` made on `account` since `since`.
async fn newest_gesture(
    tx: &mut InTransaction<'_, '_>,
    account: i64,
    administrator: i64,
    since: Instant,
) -> Result<Option<AccountGesture>> {
    if account == administrator {
        return Ok(None);
    }
    let gestures: Vec<String> = within!(tx, |connection, engine| {
        sqlx::query_scalar(&engine.sql(
            "select gesture from t_account_administration where account_id = ? and administrator_id = ? and occurred_at >= ?
              order by occurred_at desc, id desc",
        ))
        .bind(account)
        .bind(administrator)
        .bind(since.offset_date_time())
        .fetch_all(&mut *connection)
        .await?
    });
    Ok(gestures.iter().find_map(|g| AccountGesture::from_wire(g)))
}

/// Approves the plugin's pending digest — by somebody else than its registrant, whatever four-eyes says
/// now: only a registration made under four-eyes is pending. `window`: the independence window, `None`
/// when switched off.
pub async fn approve(
    db: &Database,
    id: &str,
    digest: &str,
    approver: Person<'_>,
    window: Option<Duration>,
    now: Instant,
) -> Result<Result<(PluginRow, String), ApprovalRefused>> {
    decided!(db, |tx| approve_in(tx, id, digest, approver, window, now)
        .await?)
}

async fn approve_in(
    tx: &mut InTransaction<'_, '_>,
    id: &str,
    digest: &str,
    approver: Person<'_>,
    window: Option<Duration>,
    now: Instant,
) -> Result<Result<(PluginRow, String), ApprovalRefused>> {
    let refuse = |refusal| Ok(Err(ApprovalRefused::Registry(refusal)));
    let Some(mut plugin) = lock_in(tx, id).await? else {
        return refuse(ReportPluginRefusal::Unknown(id.to_owned()));
    };
    let Some(row) = manifest_in(tx, digest, Some(id)).await? else {
        return refuse(ReportPluginRefusal::UnknownManifest {
            id: id.to_owned(),
            digest: digest.to_owned(),
        });
    };
    if row.status()? != ManifestStatus::PendingApproval
        || plugin.pending_digest.as_deref() != Some(row.digest.as_str())
    {
        return refuse(ReportPluginRefusal::NotPending {
            id: id.to_owned(),
            digest: digest.to_owned(),
            status: row.status.clone(),
        });
    }
    if approver.id == row.registered_by_id {
        return refuse(ReportPluginRefusal::FourEyes {
            id: id.to_owned(),
            digest: digest.to_owned(),
            registrant: row.registered_by.clone(),
        });
    }
    if let Some(window) = window {
        let since = now - window;
        let author = row.registered_by_id;
        if let Some(gesture) = newest_gesture(tx, approver.id, author, since).await? {
            return Ok(Err(ApprovalRefused::NotIndependent {
                author: row.registered_by,
                gesture,
                by_approver: false,
            }));
        }
        if let Some(gesture) = newest_gesture(tx, author, approver.id, since).await? {
            return Ok(Err(ApprovalRefused::NotIndependent {
                author: row.registered_by,
                gesture,
                by_approver: true,
            }));
        }
    }
    let at = now.offset_date_time();
    within!(tx, |connection, engine| {
        sqlx::query(&engine.sql(
            "update t_report_plugin_manifest set status = ?, approved_at = ?, approved_by = ?, approved_by_id = ?,
                    approval_four_eyes = true
              where digest = ?",
        ))
        .bind(ManifestStatus::Approved.wire_name())
        .bind(at)
        .bind(approver.username)
        .bind(approver.id)
        .bind(&row.digest)
        .execute(&mut *connection)
        .await?;
    });
    let name = ReportPluginManifest::read(&row.manifest)
        .map_err(|e| {
            StorageError::Corrupt(format!(
                "Stored report plugin manifest {digest} is unreadable: {e}"
            ))
        })?
        .name()
        .to_owned();
    plugin.approved_digest = Some(row.digest);
    plugin.pending_digest = None;
    plugin.name = name;
    plugin.updated_at = now;
    approver.username.clone_into(&mut plugin.updated_by);
    save_in(tx, &plugin).await?;
    Ok(Ok((plugin, row.registered_by)))
}

/// Enables or disables a plugin: `None` when there is no such plugin; whether it changed.
pub async fn set_enabled(
    db: &Database,
    id: &str,
    enabled: bool,
    actor: &str,
    now: Instant,
) -> Result<Result<(PluginRow, bool), ReportPluginRefusal>> {
    decided!(db, |tx| {
        match lock_in(tx, id).await? {
            None => Err(ReportPluginRefusal::Unknown(id.to_owned())),
            Some(plugin) if plugin.enabled == enabled => Ok((plugin, false)),
            Some(mut plugin) => {
                plugin.enabled = enabled;
                plugin.updated_at = now;
                actor.clone_into(&mut plugin.updated_by);
                save_in(tx, &plugin).await?;
                Ok((plugin, true))
            }
        }
    })
}

/// What a withdrawal did: the status the manifest had, and the documents withdrawn with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Withdrawn {
    pub plugin: PluginRow,
    pub was: String,
    pub documents: i64,
}

/// Withdraws a digest, with its justification: it never runs again; the plugin's pending or approved
/// digest, if it was this one, is cleared.
pub async fn withdraw(
    db: &Database,
    id: &str,
    digest: &str,
    reason: &str,
    actor: &str,
    now: Instant,
) -> Result<Result<Withdrawn, ReportPluginRefusal>> {
    decided!(db, |tx| withdraw_in(tx, id, digest, reason, actor, now)
        .await?)
}

async fn withdraw_in(
    tx: &mut InTransaction<'_, '_>,
    id: &str,
    digest: &str,
    reason: &str,
    actor: &str,
    now: Instant,
) -> Result<Result<Withdrawn, ReportPluginRefusal>> {
    let Some(mut plugin) = lock_in(tx, id).await? else {
        return Ok(Err(ReportPluginRefusal::Unknown(id.to_owned())));
    };
    let Some(row) = manifest_in(tx, digest, Some(id)).await? else {
        return Ok(Err(ReportPluginRefusal::UnknownManifest {
            id: id.to_owned(),
            digest: digest.to_owned(),
        }));
    };
    if row.status()? == ManifestStatus::Withdrawn {
        return Ok(Err(ReportPluginRefusal::AlreadyWithdrawn {
            id: id.to_owned(),
            digest: digest.to_owned(),
        }));
    }
    let at = now.offset_date_time();
    within!(tx, |connection, engine| {
        sqlx::query(&engine.sql(
            "update t_report_plugin_manifest set status = ?, withdrawn_at = ?, withdrawn_by = ?, withdrawal_justification = ?
              where digest = ?",
        ))
        .bind(ManifestStatus::Withdrawn.wire_name())
        .bind(at)
        .bind(actor)
        .bind(reason)
        .bind(&row.digest)
        .execute(&mut *connection)
        .await?;
    });
    if plugin.approved_digest.as_deref() == Some(row.digest.as_str()) {
        plugin.approved_digest = None;
    }
    if plugin.pending_digest.as_deref() == Some(row.digest.as_str()) {
        plugin.pending_digest = None;
    }
    plugin.updated_at = now;
    actor.clone_into(&mut plugin.updated_by);
    save_in(tx, &plugin).await?;
    let documents: i64 = within!(tx, |connection, engine| {
        sqlx::query_scalar(&engine.sql(&text!(
            "select {} from t_report_run where manifest_digest = ? and state = 'produced'",
            engine.as_bigint("count(*)")
        )))
        .bind(digest)
        .fetch_one(&mut *connection)
        .await?
    });
    Ok(Ok(Withdrawn {
        plugin,
        was: row.status,
        documents,
    }))
}

// ------------------------------------------------------------------ activations per project

use vectispire_domain::report_plugins::ReportPluginActivationView;

#[derive(sqlx::FromRow)]
struct ActivationRow {
    id: i64,
    plugin_id: String,
    plugin_name: Option<String>,
    project_id: i64,
    #[sqlx(try_from = "time::OffsetDateTime")]
    activated_at: Instant,
    activated_by: String,
}

impl From<ActivationRow> for ReportPluginActivationView {
    fn from(row: ActivationRow) -> Self {
        Self {
            id: row.id,
            plugin_id: row.plugin_id,
            plugin_name: row.plugin_name,
            project_id: row.project_id,
            activated_at: row.activated_at,
            activated_by: row.activated_by,
        }
    }
}

const ACTIVATION_COLUMNS: &str =
    "select a.id, a.plugin_id, r.name as plugin_name, a.project_id, a.activated_at, a.activated_by
   from t_report_plugin_activation a left join t_report_plugin r on r.id = a.plugin_id";

/// The targets filed in a project: its repositories and its images, by id.
pub async fn project_targets(db: &Database, project: i64) -> Result<(Vec<i64>, Vec<i64>)> {
    let repositories: Vec<i64> = on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql("select id from t_repository where project_id = ?"))
            .bind(project)
            .fetch_all(pool)
            .await?
    });
    let containers: Vec<i64> = on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql("select id from t_container where project_id = ?"))
            .bind(project)
            .fetch_all(pool)
            .await?
    });
    Ok((repositories, containers))
}

/// The report plugins switched on for a project, by plugin id.
pub async fn activations_for(
    db: &Database,
    project: i64,
) -> Result<Vec<ReportPluginActivationView>> {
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

/// Switches a report plugin on for a project under the plugin's row lock: an existing activation is
/// answered as it is; a plugin with no approved manifest is refused. Whether this call created it.
pub async fn activate(
    db: &Database,
    plugin: &str,
    project: i64,
    actor: &str,
    now: Instant,
) -> Result<Result<(ReportPluginActivationView, bool), ReportPluginRefusal>> {
    decided!(db, |tx| activate_in(tx, plugin, project, actor, now)
        .await?)
}

async fn activate_in(
    tx: &mut InTransaction<'_, '_>,
    plugin: &str,
    project: i64,
    actor: &str,
    now: Instant,
) -> Result<Result<(ReportPluginActivationView, bool), ReportPluginRefusal>> {
    let Some(row) = lock_in(tx, plugin).await? else {
        return Ok(Err(ReportPluginRefusal::Unknown(plugin.to_owned())));
    };
    if let Some(existing) = find_activation_in(tx, plugin, project).await? {
        return Ok(Ok((existing, false)));
    }
    if row.approved_digest.is_none() {
        return Ok(Err(ReportPluginRefusal::NotApproved(plugin.to_owned())));
    }
    within!(tx, |connection, engine| {
        sqlx::query(&engine.sql(
            "insert into t_report_plugin_activation (plugin_id, project_id, activated_at, activated_by) values (?, ?, ?, ?)",
        ))
        .bind(plugin)
        .bind(project)
        .bind(now.offset_date_time())
        .bind(actor)
        .execute(&mut *connection)
        .await?;
    });
    let created = find_activation_in(tx, plugin, project)
        .await?
        .ok_or_else(|| StorageError::Corrupt("an activation written went missing".to_owned()))?;
    Ok(Ok((created, true)))
}

async fn find_activation_in(
    tx: &mut InTransaction<'_, '_>,
    plugin: &str,
    project: i64,
) -> Result<Option<ReportPluginActivationView>> {
    let sql = text!(
        "{ACTIVATION_COLUMNS} where a.plugin_id = ? and a.project_id = ?",
        ACTIVATION_COLUMNS
    );
    let found: Option<ActivationRow> = within!(tx, |connection, engine| {
        sqlx::query_as(&engine.sql(&sql))
            .bind(plugin)
            .bind(project)
            .fetch_optional(&mut *connection)
            .await?
    });
    Ok(found.map(ReportPluginActivationView::from))
}

/// Switches it off; whether it was on.
pub async fn deactivate(db: &Database, plugin: &str, project: i64) -> Result<bool> {
    on!(db, |pool, engine| {
        Ok(sqlx::query(
            &engine.sql(
                "delete from t_report_plugin_activation where plugin_id = ? and project_id = ?",
            ),
        )
        .bind(plugin)
        .bind(project)
        .execute(pool)
        .await?
        .rows_affected()
            > 0)
    })
}
