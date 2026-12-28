//! Filing, changing and deleting repositories and images — the writes of Java's
//! `RepositoryAdministrationService`, `ContainerAdministrationService` and `TargetDeletionService`.
//!
//! **A deletion is one transaction**, the target's row locked first: every row naming the target goes with
//! it, children before parents, in the order of Java's `TargetPurge.Phase` — so the purge never depends on
//! a cascade a migration may have lost — or nothing goes. A scan requested meanwhile waits on the lock and
//! then finds no target.

use crate::SqlText;
use crate::eviction::rerun_on_eviction;
use crate::text;
use crate::{Database, Engine, Pool, Result, StorageError, flag, on};
use uuid::Uuid;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::target_admin::{
    CredentialChoices, HttpsTokenChoice, ImageSettings, RepositoryIdentity, RepositorySettings,
    Schedule, SshKeyChoice,
};
use vectispire_domain::target_view::image_reference;

/// A credential id as read from a `char(36)` column — blank-padded on PostgreSQL.
fn credential_id(column: Option<String>) -> Result<Option<Uuid>> {
    column
        .map(|id| {
            Uuid::try_parse(id.trim())
                .map_err(|_| StorageError::Corrupt(format!("a credential id: {id:?}")))
        })
        .transpose()
}

/// The keys and tokens a repository may be attached to, by name — never the secrets.
pub async fn credential_choices(db: &Database) -> Result<CredentialChoices> {
    let keys: Vec<(String, String)> = on!(db, |pool, _engine| {
        sqlx::query_as("select id, name from t_ssh_key order by name, id")
            .fetch_all(pool)
            .await?
    });
    let tokens: Vec<(String, String, String)> = on!(db, |pool, _engine| {
        sqlx::query_as("select id, name, host from t_git_token order by name, id")
            .fetch_all(pool)
            .await?
    });
    Ok(CredentialChoices {
        ssh_keys: keys
            .into_iter()
            .map(|(id, name)| {
                Ok(SshKeyChoice {
                    id: credential_id(Some(id))?.unwrap_or_default(),
                    name,
                })
            })
            .collect::<Result<_>>()?,
        https_tokens: tokens
            .into_iter()
            .map(|(id, name, host)| {
                Ok(HttpsTokenChoice {
                    id: credential_id(Some(id))?.unwrap_or_default(),
                    name,
                    host,
                })
            })
            .collect::<Result<_>>()?,
    })
}

#[derive(sqlx::FromRow)]
struct RepositoryRow {
    url: String,
    branch: String,
    name: Option<String>,
    sub_path: Option<String>,
    scan_manual_only: i64,
    scan_interval_minutes: Option<i32>,
    scan_cron: Option<String>,
    required_agent_label: Option<String>,
    ssh_key_id: Option<String>,
    https_token_id: Option<String>,
    tier: String,
}

/// A repository's settings as stored, for a change to start from.
pub async fn repository(db: &Database, id: i64) -> Result<Option<RepositorySettings>> {
    let row: Option<RepositoryRow> = on!(db, |pool, engine| {
        let sql = text!(
            "select url, branch, name, sub_path, {} as scan_manual_only, scan_interval_minutes, scan_cron,
                    required_agent_label, ssh_key_id, https_token_id, tier
               from t_repository where id = ?", engine.flag("scan_manual_only"));
        sqlx::query_as::<_, RepositoryRow>(&engine.sql(&sql))
            .bind(id)
            .fetch_optional(pool)
            .await?
    });
    row.map(|r| {
        Ok(RepositorySettings {
            url: r.url,
            branch: r.branch,
            name: r.name,
            sub_path: r.sub_path,
            schedule: Schedule {
                manual_only: flag(r.scan_manual_only),
                interval_minutes: r.scan_interval_minutes,
                cron: r.scan_cron,
            },
            required_agent_label: r.required_agent_label,
            ssh_key_id: credential_id(r.ssh_key_id)?,
            https_token_id: credential_id(r.https_token_id)?,
            tier: r.tier,
        })
    })
    .transpose()
}

/// The repository holding a duplicate guard: its id, display name parts and identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardHolder {
    pub id: i64,
    pub name: Option<String>,
    pub url: String,
}

/// Who holds `guard`, if anybody.
pub async fn guard_holder(db: &Database, guard: &str) -> Result<Option<GuardHolder>> {
    let row: Option<(i64, Option<String>, String)> = on!(db, |pool, engine| {
        sqlx::query_as(
            &engine.sql("select id, name, url from t_repository where identity_guard = ?"),
        )
        .bind(guard)
        .fetch_optional(pool)
        .await?
    });
    Ok(row.map(|(id, name, url)| GuardHolder { id, name, url }))
}

/// The identity columns a repository row is written with: `url_identity` always, `identity_guard` only
/// when this row holds it — a row filed twice before the rule (V73) keeps its settings editable with no
/// guard, the twin holding it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Stamp {
    pub url_identity: Option<String>,
    pub guard: Option<String>,
}

impl Stamp {
    #[must_use]
    pub fn of(identity: Option<&RepositoryIdentity>, holds_guard: bool) -> Self {
        Self {
            url_identity: identity.map(|i| i.repository.clone()),
            guard: identity
                .filter(|_| holds_guard)
                .map(RepositoryIdentity::guard),
        }
    }
}

macro_rules! repository_values {
    ($query:expr, $settings:expr, $stamp:expr) => {
        $query
            .bind(&$settings.url)
            .bind(&$settings.branch)
            .bind(&$settings.name)
            .bind(&$settings.sub_path)
            .bind($settings.schedule.manual_only)
            .bind($settings.schedule.interval_minutes)
            .bind(&$settings.schedule.cron)
            .bind(&$settings.required_agent_label)
            .bind($settings.ssh_key_id.map(|id| id.to_string()))
            .bind($settings.https_token_id.map(|id| id.to_string()))
            .bind(&$settings.tier)
            .bind(&$stamp.url_identity)
            .bind(&$stamp.guard)
    };
}

/// Files a repository; its id. A unique-guard collision is the caller's to read as the race it may be.
pub async fn insert_repository(
    db: &Database,
    settings: &RepositorySettings,
    stamp: &Stamp,
) -> Result<i64> {
    rerun_on_eviction(|| async {
        const INSERT: &str = "insert into t_repository (url, branch, name, sub_path, scan_manual_only, scan_interval_minutes,
                scan_cron, required_agent_label, ssh_key_id, https_token_id, tier, url_identity, identity_guard)
             values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        // The inserted id: `last_insert_id` on MySQL, `returning id` on PostgreSQL.
        match db.pool() {
            Pool::MySql(pool) => {
                let done = repository_values!(sqlx::query(INSERT), settings, stamp)
                    .execute(pool)
                    .await?;
                i64::try_from(done.last_insert_id())
                    .map_err(|_| StorageError::Corrupt("a repository id past i64".to_owned()))
            }
            Pool::Postgres(pool) => {
                let text = text!("{} returning id", Engine::Postgres.sql(INSERT));
                Ok(repository_values!(
                    sqlx::query_scalar::<_, i64>(&crate::Engine::Postgres.sql(&text)),
                    settings,
                    stamp
                )
                .fetch_one(pool)
                .await?)
            }
        }
    })
    .await
}

/// Writes a repository's settings over its row; `false` when the row is gone.
pub async fn update_repository(
    db: &Database,
    id: i64,
    settings: &RepositorySettings,
    stamp: &Stamp,
) -> Result<bool> {
    rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            let done = repository_values!(
                sqlx::query(&engine.sql(
                    "update t_repository set url = ?, branch = ?, name = ?, sub_path = ?, scan_manual_only = ?,
                            scan_interval_minutes = ?, scan_cron = ?, required_agent_label = ?, ssh_key_id = ?,
                            https_token_id = ?, tier = ?, url_identity = ?, identity_guard = ?
                      where id = ?",
                )),
                settings,
                stamp
            )
            .bind(id)
            .execute(pool)
            .await?;
            Ok(done.rows_affected() > 0)
        })
    })
    .await
}

#[derive(sqlx::FromRow)]
struct ContainerRow {
    registry: Option<String>,
    image_name: String,
    tag: String,
    scan_manual_only: i64,
    scan_interval_minutes: Option<i32>,
    scan_cron: Option<String>,
    required_agent_label: Option<String>,
    tier: String,
}

/// An image's settings as stored.
pub async fn container(db: &Database, id: i64) -> Result<Option<ImageSettings>> {
    let row: Option<ContainerRow> = on!(db, |pool, engine| {
        let sql = text!(
            "select registry, image_name, tag, {} as scan_manual_only, scan_interval_minutes, scan_cron,
                    required_agent_label, tier
               from t_container where id = ?", engine.flag("scan_manual_only"));
        sqlx::query_as::<_, ContainerRow>(&engine.sql(&sql))
            .bind(id)
            .fetch_optional(pool)
            .await?
    });
    Ok(row.map(|r| ImageSettings {
        registry: r.registry,
        image_name: r.image_name,
        tag: r.tag,
        schedule: Schedule {
            manual_only: flag(r.scan_manual_only),
            interval_minutes: r.scan_interval_minutes,
            cron: r.scan_cron,
        },
        required_agent_label: r.required_agent_label,
        tier: r.tier,
    }))
}

macro_rules! container_values {
    ($query:expr, $settings:expr) => {
        $query
            .bind(&$settings.registry)
            .bind(&$settings.image_name)
            .bind(&$settings.tag)
            .bind($settings.schedule.manual_only)
            .bind($settings.schedule.interval_minutes)
            .bind(&$settings.schedule.cron)
            .bind(&$settings.required_agent_label)
            .bind(&$settings.tier)
    };
}

/// Files an image; its id.
pub async fn insert_container(db: &Database, settings: &ImageSettings) -> Result<i64> {
    rerun_on_eviction(|| async {
        const INSERT: &str = "insert into t_container (registry, image_name, tag, scan_manual_only, scan_interval_minutes,
                scan_cron, required_agent_label, tier)
             values (?, ?, ?, ?, ?, ?, ?, ?)";
        match db.pool() {
            Pool::MySql(pool) => {
                let done = container_values!(sqlx::query(INSERT), settings)
                    .execute(pool)
                    .await?;
                i64::try_from(done.last_insert_id())
                    .map_err(|_| StorageError::Corrupt("an image id past i64".to_owned()))
            }
            Pool::Postgres(pool) => {
                let text = text!("{} returning id", Engine::Postgres.sql(INSERT));
                Ok(container_values!(
                    sqlx::query_scalar::<_, i64>(&crate::Engine::Postgres.sql(&text)),
                    settings
                )
                .fetch_one(pool)
                .await?)
            }
        }
    })
    .await
}

/// Writes an image's settings over its row; `false` when the row is gone.
pub async fn update_container(db: &Database, id: i64, settings: &ImageSettings) -> Result<bool> {
    rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            let done = container_values!(
                sqlx::query(&engine.sql(
                    "update t_container set registry = ?, image_name = ?, tag = ?, scan_manual_only = ?,
                            scan_interval_minutes = ?, scan_cron = ?, required_agent_label = ?, tier = ?
                      where id = ?",
                )),
                settings
            )
            .bind(id)
            .execute(pool)
            .await?;
            Ok(done.rows_affected() > 0)
        })
    })
    .await
}

/// What a deletion took with the target, for its audit entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deleted {
    /// The repository's URL as stored (redacted by whoever writes it down), or the image's reference.
    pub described: String,
    /// Grants to accounts and teams naming the target.
    pub grants: u64,
    /// The integration keys restricted to it — revoked, each named: a pipeline that stops
    /// authenticating the day its repository went is found under its key's own id.
    pub keys: Vec<(Uuid, String)>,
}

/// What a statement of the purge targets.
enum Scope {
    /// `{column} = ?` on the table.
    Own(&'static str),
    /// `{column} in (select id from {table} where {target column} = ?)`.
    Through(&'static str, &'static str),
    /// `target_kind = ? and target_id = ?`.
    KindAndId,
}

/// The purge, children before parents — Java's `TargetPurge.Phase` (references, issue children,
/// findings, issues, scan children, scans). The grants and keys go first, apart. `t_gate_verdict`,
/// `t_api_endpoint` and `t_api_contract` are the schema's cascade, as in Java.
fn purge(target: ScanTarget) -> Vec<(&'static str, Scope)> {
    let column = match target {
        ScanTarget::Repository(_) => "repo_id",
        ScanTarget::Container(_) => "container_id",
    };
    let mut steps = Vec::new();
    if matches!(target, ScanTarget::Repository(_)) {
        steps.extend([
            ("t_sarif_import", Scope::Own("repo_id")),
            (
                "t_coverage_package",
                Scope::Through("import_id", "t_coverage_import"),
            ),
            ("t_coverage_import", Scope::Own("repo_id")),
            (
                "t_test_suite_result",
                Scope::Through("import_id", "t_test_report_import"),
            ),
            ("t_test_report_import", Scope::Own("repo_id")),
            ("t_sarif_source", Scope::Own("repository_id")),
            (
                "t_build_sbom_component",
                Scope::Through("import_id", "t_build_sbom"),
            ),
            ("t_build_sbom", Scope::Own("repo_id")),
            ("t_forge_import_link", Scope::Own("repository_id")),
            ("t_forge_review_reading", Scope::Own("repository_id")),
        ]);
    }
    steps.extend([
        ("t_owasp_weekly_coverage", Scope::KindAndId),
        ("t_gate_policy", Scope::KindAndId),
        ("t_issue_ticket", Scope::Through("issue_id", "t_issue")),
        (
            "t_issue_triage_event",
            Scope::Through("issue_id", "t_issue"),
        ),
        ("t_finding", Scope::Through("scan_id", "t_scan")),
        // A child of the scan like its findings, deleted in the same phase: the key cascades too, and naming it
        // keeps the order the purge states rather than leaving it to the schema (Java's `ScanPurge`).
        ("t_scan_evidence", Scope::Through("scan_id", "t_scan")),
        ("t_finding", Scope::Through("issue_id", "t_issue")),
        ("t_issue", Scope::Own(column)),
        ("t_component", Scope::Through("scan_id", "t_scan")),
        ("t_ai_review_result", Scope::Through("scan_id", "t_scan")),
        // The source excerpts a scan read for a model (decision 0051 §4): code, gone with the scan.
        ("t_scan_asvs_excerpts", Scope::Through("scan_id", "t_scan")),
        ("t_scan", Scope::Own(column)),
    ]);
    steps
}

/// A purge statement, its values written in: the target's id, an `i64`, and its kind, one of two
/// constants — nothing a caller typed. Sent as text rather than prepared (see [`delete`]).
fn statement(table: &'static str, scope: &Scope, target: ScanTarget) -> SqlText {
    let (column, id, kind) = match target {
        ScanTarget::Repository(id) => ("repo_id", id.0, "repository"),
        ScanTarget::Container(id) => ("container_id", id.0, "container"),
    };
    match scope {
        Scope::Own(own) => text!("delete from {table} where {own} = {id}", table, own, id),
        // An import's parent names its repository as `repo_id`, like a scan or an issue.
        Scope::Through(child, parent) => text!(
            "delete from {table} where {child} in (select p.id from {parent} p where p.{column} = {id})",
            table,
            child,
            parent,
            column,
            id
        ),
        Scope::KindAndId => {
            text!(
                "delete from {table} where target_kind = '{kind}' and target_id = {id}",
                table,
                kind,
                id
            )
        }
    }
}

/// Deletes a target and every row naming it, in one transaction; `None` when there is no such target.
///
/// **The purge is sent as text, not prepared.** Deleting from `t_scan` makes MySQL open the definition of
/// every table cascading from it; under a full table-definition cache (a server of many schemas) the
/// prepared form failed with 1615 on every attempt, the text form does not. Its statements carry only
/// the target's id and kind ([`statement`]). A transaction still refused for a statement to prepare
/// again — the row lock, the key lookups — is rolled back whole and run again ([`rerun_on_eviction`]).
pub async fn delete(db: &Database, target: ScanTarget) -> Result<Option<Deleted>> {
    rerun_on_eviction(|| delete_once(db, target)).await
}

async fn delete_once(db: &Database, target: ScanTarget) -> Result<Option<Deleted>> {
    let kind = target.kind().wire_name();
    let id = target.id();
    on!(db, |pool, engine| {
        let mut tx = pool.begin().await?;
        let described = match target {
            ScanTarget::Repository(_) => {
                let row: Option<(String,)> = sqlx::query_as(
                    &engine.sql("select url from t_repository where id = ? for update"),
                )
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
                row.map(|(url,)| url)
            }
            ScanTarget::Container(_) => {
                let row: Option<(Option<String>, String, String)> = sqlx::query_as(&engine.sql(
                    "select registry, image_name, tag from t_container where id = ? for update",
                ))
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
                row.map(|(registry, image, tag)| image_reference(registry.as_deref(), &image, &tag))
            }
        };
        let Some(described) = described else {
            return Ok(None);
        };

        // The grants name the target by kind and id, which no foreign key follows: revoked here, or
        // they would grant a target nobody chose should an id be handed out again.
        let mut grants = 0;
        for table in ["t_user_target", "t_team_target"] {
            grants += sqlx::query(&engine.sql(&text!(
                "delete from {table} where target_kind = ? and target_id = ?",
                table
            )))
            .persistent(false)
            .bind(kind)
            .bind(id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        }
        // The key itself, never its restriction: a key without one acts with its account's whole
        // visibility, so the pipeline key for one repository would wake up reading the estate. An
        // agent's key has no owner and belongs to its agent.
        let restricted: Vec<(String, String)> = sqlx::query_as(&engine.sql(
            "select id, name from t_api_key where target_kind = ? and target_id = ? and owner_user_id is not null order by id",
        ))
        .bind(kind)
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;
        let mut keys = Vec::with_capacity(restricted.len());
        for (key, name) in restricted {
            // Trimmed before it is read: `t_api_key.id` is `char(36)`, blank-padded on PostgreSQL.
            let trimmed = key.trim();
            let literal = crate::eviction::stored_key_literal(&key)?;
            let parsed = Uuid::try_parse(trimmed)
                .map_err(|_| StorageError::Corrupt(format!("an API key id: {key:?}")))?;
            sqlx::Executor::execute(
                &mut *tx,
                sqlx::raw_sql(&engine.sql(&text!(
                    "delete from t_api_key where id = {literal}",
                    literal
                ))),
            )
            .await?;
            keys.push((parsed, name));
        }

        let target_table = match target {
            ScanTarget::Repository(_) => "t_repository",
            ScanTarget::Container(_) => "t_container",
        };
        let steps = purge(target)
            .into_iter()
            .map(|(table, scope)| statement(table, &scope, target))
            .chain([text!(
                "delete from {target_table} where id = {id}",
                target_table,
                id
            )]);
        for sql in steps {
            sqlx::Executor::execute(&mut *tx, sqlx::raw_sql(&engine.sql(&sql))).await?;
        }
        tx.commit().await?;
        Ok(Some(Deleted {
            described,
            grants,
            keys,
        }))
    })
}
