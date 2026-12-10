//! What a notification reads — Java's `SettingsService` for its settings, `Integrations.isEnabled` for its
//! switches (`t_integration`), `TeamChannels` (`t_team_target`, `t_team_webhook`) and `TargetNaming`.
//!
//! **The routing reads inside the scan's transaction** ([`listeners_in`]), as Java's `ScanDeltaNotifier` did:
//! the messages it queues commit with the issues they describe. The relay's reads ([`settings`],
//! [`switched_on`], [`team_webhook`]) happen at delivery, never at queue time — an operator fixing a URL must
//! not have to re-run a scan, and a setting written straight into the database must not become an unchecked
//! destination.

use crate::{Database, InTransaction, Result, flag, on, within};
use sqlx::QueryBuilder;
use std::collections::{BTreeSet, HashMap};
use vectispire_domain::notification_channel::ChannelKind;
use vectispire_domain::notifications::{
    Listeners, NotifiableIssue, NotificationSettings, ScanDelta, setting,
};
use vectispire_domain::target::{
    ScanTarget, TargetKind, image_display_name, repository_display_name,
};

/// `t_team_target.target_kind` of a project grant — Java's `TeamRules.KIND_PROJECT`.
const KIND_PROJECT: &str = "project";
/// What a scan is called once its target is gone — Java's `TargetNaming.DELETED`.
const DELETED: &str = "deleted target";

/// Who may be told about `target`'s scan, read in **the caller's open transaction**, which it neither
/// commits nor rolls back.
pub async fn listeners_in<'t, 'c: 't>(
    transaction: impl Into<InTransaction<'t, 'c>>,
    target: ScanTarget,
) -> Result<Listeners> {
    let mut tx = transaction.into();
    let settings = settings_in(&mut tx).await?;
    let switched_on = switches_in(&mut tx).await?;
    let any_team_channel: i64 = within!(&mut tx, |connection, engine| {
        sqlx::query_scalar(&engine.sql(&format!(
            "select {} from t_team_webhook",
            engine.as_bigint("count(*)")
        )))
        .fetch_one(&mut *connection)
        .await?
    });
    let teams = teams_to_tell_in(&mut tx, target).await?;
    let target_name = target_name_in(&mut tx, target).await?;
    Ok(Listeners {
        settings,
        switched_on,
        any_team_channel: any_team_channel > 0,
        teams,
        target_name,
    })
}

/// [`listeners_in`] for a caller with no transaction of its own.
pub async fn listeners(db: &Database, target: ScanTarget) -> Result<Listeners> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let listeners = listeners_in(&mut transaction, target).await?;
        transaction.commit().await?;
        Ok(listeners)
    })
}

/// The notification settings as they stand — read at delivery.
pub async fn settings(db: &Database) -> Result<NotificationSettings> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let settings = settings_in(&mut (&mut transaction).into()).await?;
        transaction.commit().await?;
        Ok(settings)
    })
}

/// Whether the channel's integration is on. **A key without a row is off** (decision 0040 §5): an
/// integration that arrived after the registry reads disabled until a governor enables it.
pub async fn switched_on(db: &Database, kind: ChannelKind) -> Result<bool> {
    on!(db, |pool, engine| {
        let enabled: Option<i64> = sqlx::query_scalar(&engine.sql(&format!(
            "select {} from t_integration where integration_key = ?",
            engine.flag("enabled")
        )))
        .bind(kind.integration_key())
        .fetch_optional(pool)
        .await?;
        Ok(enabled.is_some_and(flag))
    })
}

/// The team's own webhook as stored; `None` when it has none — deleted, or its channel cleared.
pub async fn team_webhook(db: &Database, team_id: i64) -> Result<Option<String>> {
    on!(db, |pool, engine| {
        Ok(
            sqlx::query_scalar(&engine.sql("select url from t_team_webhook where team_id = ?"))
                .bind(team_id)
                .fetch_optional(pool)
                .await?,
        )
    })
}

async fn settings_in(tx: &mut InTransaction<'_, '_>) -> Result<NotificationSettings> {
    let keys = setting::ALL.map(|setting| setting.key);
    let text = format!(
        "select `key`, value from t_setting where `key` in ({})",
        vec!["?"; keys.len()].join(", ")
    );
    let rows: Vec<(String, Option<String>)> = within!(tx, |connection, engine| {
        let sql = engine.sql(&text);
        let mut query = sqlx::query_as(&sql);
        for key in keys {
            query = query.bind(key);
        }
        query.fetch_all(&mut *connection).await?
    });
    // A row whose value is null reads as "", like a cleared one: Java's `SettingsService.get`.
    let stored: HashMap<String, String> = rows
        .into_iter()
        .map(|(key, value)| (key, value.unwrap_or_default()))
        .collect();
    Ok(NotificationSettings::read(|key| stored.get(key).cloned()))
}

async fn switches_in(tx: &mut InTransaction<'_, '_>) -> Result<BTreeSet<ChannelKind>> {
    let rows: Vec<(String, i64)> = within!(tx, |connection, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "select integration_key, {} from t_integration where integration_key like 'notification.%'",
            engine.flag("enabled")
        )))
        .fetch_all(&mut *connection)
        .await?
    });
    Ok(ChannelKind::ALL
        .iter()
        .copied()
        .filter(|kind| {
            rows.iter()
                .any(|(key, enabled)| key == kind.integration_key() && flag(*enabled))
        })
        .collect())
}

/// The teams that own the target — granted it, or granted the project it is filed in, read now (decision
/// 0023 and its amendment of 2026-09-30) — **and** have a webhook of their own: a copy queued for a team
/// with none would only ever be abandoned.
async fn teams_to_tell_in(tx: &mut InTransaction<'_, '_>, target: ScanTarget) -> Result<Vec<i64>> {
    let table = match target.kind() {
        TargetKind::Repository => "t_repository",
        TargetKind::Container => "t_container",
    };
    let mut owners: Vec<i64> = granted_in(tx, target.kind().wire_name(), target.id()).await?;
    let project: Option<Option<i64>> = within!(&mut *tx, |connection, engine| {
        sqlx::query_scalar(&engine.sql(&format!("select project_id from {table} where id = ?")))
            .bind(target.id())
            .fetch_optional(&mut *connection)
            .await?
    });
    if let Some(project) = project.flatten() {
        owners.extend(granted_in(tx, KIND_PROJECT, project).await?);
    }
    owners.sort_unstable();
    owners.dedup();
    // **The guard, not an optimisation**: `in ()` is refused by some engines and matches every row on others.
    if owners.is_empty() {
        return Ok(Vec::new());
    }
    Ok(within!(&mut *tx, |connection, _engine| {
        let mut query = QueryBuilder::new("select team_id from t_team_webhook where team_id in (");
        let mut list = query.separated(", ");
        for owner in &owners {
            list.push_bind(*owner);
        }
        query.push(") order by team_id");
        query
            .build_query_scalar()
            .fetch_all(&mut *connection)
            .await?
    }))
}

async fn granted_in(
    tx: &mut InTransaction<'_, '_>,
    kind: &str,
    target_id: i64,
) -> Result<Vec<i64>> {
    Ok(within!(tx, |connection, engine| {
        sqlx::query_scalar(
            &engine
                .sql("select team_id from t_team_target where target_kind = ? and target_id = ?"),
        )
        .bind(kind)
        .bind(target_id)
        .fetch_all(&mut *connection)
        .await?
    }))
}

/// Java's `TargetNaming`: the operator's name for a repository or its URL's short form, `image:tag` for an
/// image, `deleted target` once it is gone.
async fn target_name_in(tx: &mut InTransaction<'_, '_>, target: ScanTarget) -> Result<String> {
    let name = match target.kind() {
        TargetKind::Repository => {
            let row: Option<(Option<String>, String)> = within!(tx, |connection, engine| {
                sqlx::query_as(&engine.sql("select name, url from t_repository where id = ?"))
                    .bind(target.id())
                    .fetch_optional(&mut *connection)
                    .await?
            });
            row.map(|(name, url)| repository_display_name(name.as_deref(), &url))
        }
        TargetKind::Container => {
            let row: Option<(String, String)> = within!(tx, |connection, engine| {
                sqlx::query_as(&engine.sql("select image_name, tag from t_container where id = ?"))
                    .bind(target.id())
                    .fetch_optional(&mut *connection)
                    .await?
            });
            row.map(|(image, tag)| image_display_name(&image, &tag))
        }
    };
    Ok(name.unwrap_or_else(|| DELETED.to_owned()))
}

/// What a fold changed, as a notification reads it — Java's `ScanDelta`, built where the backlog announced
/// it: the issues themselves, not only their counts, since a message has to say what appeared.
#[must_use]
pub fn delta(scan_id: i64, fold: &crate::backlog::Fold) -> ScanDelta {
    ScanDelta {
        scan_id,
        new_issues: fold.new_issues.iter().map(NotifiableIssue::from).collect(),
        reopened_issues: fold
            .reopened_issues
            .iter()
            .map(NotifiableIssue::from)
            .collect(),
        resolved: fold.reconciliation.resolved,
    }
}
