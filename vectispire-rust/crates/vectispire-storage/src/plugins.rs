//! The plugin registry's manifests — Java's `PluginManifestRepository`. Every manifest a plugin ever
//! had is kept by its digest and never rewritten: a task queued before an update names the older one.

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
