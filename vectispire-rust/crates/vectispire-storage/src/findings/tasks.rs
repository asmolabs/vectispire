//! What a repository scan's task is built from: the repository, its clone credential, the active rule
//! set, the plugins of its project. Read at the claim, never by the executor — an agent has no database,
//! and two executors scanning one target must be handed the same rules and plugins.

use crate::text;
use crate::{Database, Result, StorageError, on};
use std::collections::BTreeSet;
use vectispire_domain::rules::StoredFile;
use vectispire_domain::task::PluginRef;

/// A repository as its task names it.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Repository {
    pub id: i64,
    pub url: String,
    pub branch: String,
    pub sub_path: Option<String>,
    pub ssh_key_id: Option<String>,
    pub https_token_id: Option<String>,
    pub project_id: Option<i64>,
}

/// `char(36)` comes back blank-padded on PostgreSQL, and a padded id bound again as text matches nothing.
fn unpadded(id: Option<String>) -> Option<String> {
    id.map(|id| id.trim_end().to_owned())
}

pub async fn repository(db: &Database, id: i64) -> Result<Option<Repository>> {
    let row: Option<Repository> = on!(db, |pool, engine| {
        sqlx::query_as::<_, Repository>(&engine.sql(
            "select id, url, branch, sub_path, ssh_key_id, https_token_id, project_id from t_repository where id = ?",
        ))
        .bind(id)
        .fetch_optional(pool)
        .await?
    });
    Ok(row.map(|r| Repository {
        ssh_key_id: unpadded(r.ssh_key_id),
        https_token_id: unpadded(r.https_token_id),
        ..r
    }))
}

/// Of these repositories, those cloned with a credential of their own — an SSH key or an HTTPS token:
/// the same two columns the task is built from. Asked a page at a time; an empty page asks nothing.
pub async fn carrying_credentials(
    db: &Database,
    repositories: &BTreeSet<i64>,
) -> Result<BTreeSet<i64>> {
    if repositories.is_empty() {
        return Ok(BTreeSet::new());
    }
    let text = text!(
        "select id from t_repository where id in ({}) and (ssh_key_id is not null or https_token_id is not null)",
        crate::marks(repositories.len())
    );
    let ids: Vec<i64> = on!(db, |pool, engine| {
        let sql = engine.sql(&text);
        let mut query = sqlx::query_scalar(&sql);
        for id in repositories {
            query = query.bind(*id);
        }
        query.fetch_all(pool).await?
    });
    Ok(ids.into_iter().collect())
}

/// A stored SSH deployment key: its name, for the refusal, and its ciphertext.
#[derive(Clone, sqlx::FromRow)]
pub struct SshKey {
    pub id: String,
    pub name: String,
    pub private_key: String,
}

impl std::fmt::Debug for SshKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshKey")
            .field("id", &self.id)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

pub async fn ssh_key(db: &Database, id: &str) -> Result<Option<SshKey>> {
    let row: Option<SshKey> = on!(db, |pool, engine| {
        sqlx::query_as::<_, SshKey>(
            &engine.sql("select id, name, private_key from t_ssh_key where id = ?"),
        )
        .bind(id)
        .fetch_optional(pool)
        .await?
    });
    // The id is the ciphertext's associated data: padded, it would open nothing.
    Ok(row.map(|k| SshKey {
        id: k.id.trim_end().to_owned(),
        ..k
    }))
}

/// A stored HTTPS token: the host and user name it is for, in the clear, and its ciphertext.
#[derive(Clone, sqlx::FromRow)]
pub struct GitToken {
    pub id: String,
    pub name: String,
    pub host: String,
    pub username: Option<String>,
    pub token: String,
}

impl std::fmt::Debug for GitToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitToken")
            .field("id", &self.id)
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

pub async fn git_token(db: &Database, id: &str) -> Result<Option<GitToken>> {
    let row: Option<GitToken> = on!(db, |pool, engine| {
        sqlx::query_as::<_, GitToken>(
            &engine.sql("select id, name, host, username, token from t_git_token where id = ?"),
        )
        .bind(id)
        .fetch_optional(pool)
        .await?
    });
    Ok(row.map(|t| GitToken {
        id: t.id.trim_end().to_owned(),
        ..t
    }))
}

/// The active rule set: its content hash, which the task carries, and its files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveRules {
    pub content_hash: String,
    pub files: Vec<StoredFile>,
}

/// `None` when no set is active. A set whose files cannot be read back is an error, never "no rules":
/// falling back to the bundled rule would silently narrow what every scan looks for.
pub async fn active_rules(db: &Database) -> Result<Option<ActiveRules>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: i64,
        content_hash: String,
        files: String,
    }
    let row: Option<Row> = on!(db, |pool, engine| {
        let sql = text!(
            "select id, content_hash, files from t_semgrep_rule_set where {} = 1",
            engine.flag("is_active")
        );
        sqlx::query_as::<_, Row>(&engine.sql(&sql))
            .fetch_optional(pool)
            .await?
    });
    row.map(|row| {
        vectispire_domain::rules::read_files(&row.files)
            .map(|files| ActiveRules {
                content_hash: row.content_hash,
                files,
            })
            .ok_or_else(|| {
                StorageError::Corrupt(format!(
                    "The stored rules of set {} cannot be read back.",
                    row.id
                ))
            })
    })
    .transpose()
}

/// The enabled plugins switched on for a project, by id — what a scan of its repositories runs, with
/// the governor's waiver for an unsigned one travelling with the reference.
pub async fn plugins_for_project(db: &Database, project: i64) -> Result<Vec<PluginRef>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: String,
        manifest_digest: String,
        waived: i64,
    }
    let rows: Vec<Row> = on!(db, |pool, engine| {
        let sql = text!(
            "select p.id, p.manifest_digest, {} as waived
               from t_plugin p join t_plugin_activation a on a.plugin_id = p.id
              where a.project_id = ? and {} = 1
              order by p.id",
            engine.as_bigint("case when p.unsigned_waiver is null then 0 else 1 end"),
            engine.flag("p.enabled")
        );
        sqlx::query_as::<_, Row>(&engine.sql(&sql))
            .bind(project)
            .fetch_all(pool)
            .await?
    });
    Ok(rows
        .into_iter()
        .map(|r| PluginRef {
            id: r.id,
            digest: r.manifest_digest,
            runs_unsigned: r.waived != 0,
        })
        .collect())
}

/// The languages the rules this scan's task carries read — written again at every build, so a scan
/// taken over after a lapse keeps the rules its last task carried. Every repository task runs SAST, so a
/// repository scan's column is never left null by a task built since; a null is a scan from before.
pub async fn record_sast_languages(db: &Database, scan: i64, languages: &str) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql("update t_scan set sast_languages = ? where id = ?"))
            .bind(languages)
            .bind(scan)
            .execute(pool)
            .await?;
        Ok(())
    })
}

/// A stored set by its content hash — the first filed, when two sets hold the same rules — with its
/// id, for a refusal that names it, and its `files` column as stored.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct StoredRules {
    pub id: i64,
    pub content_hash: String,
    pub files: String,
}

pub async fn rules_by_hash(db: &Database, hash: &str) -> Result<Option<StoredRules>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_as::<_, StoredRules>(&engine.sql(
            "select id, content_hash, files from t_semgrep_rule_set where content_hash = ? order by id asc limit 1",
        ))
        .bind(hash)
        .fetch_optional(pool)
        .await?)
    })
}
