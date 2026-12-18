//! The settings screen's reads and writes — Java's `SettingsService` as `SettingsAdministrationService`
//! uses it, `TriageApprovers`' counts and the integrations' switches (`t_integration`).
//!
//! **A save is one transaction**: the notification channels it starts sending to are read `for share`
//! first and held until the commit — refused when off — so a governor's switch arriving meanwhile waits
//! for the write and then sees the channel in use, and a save arriving after the switch reads it off
//! and writes nothing (decision 0040, lot I6). The same discipline as the SIEM's transport
//! (`siem::save`).

use crate::{Database, Engine, InTransaction, Result, flag, on, within};
use std::collections::BTreeMap;
use vectispire_domain::notification_channel::ChannelKind;
use vectispire_domain::role::Role;
use vectispire_domain::settings::{
    Setting, Snapshot, TOKEN_CHECKED_AT, TOKEN_REFUSED, TOKEN_REPORTED_EXPIRY, TokenRows,
};

/// Everything a catalogue or a save is decided on, read at once.
pub async fn snapshot(db: &Database) -> Result<Snapshot> {
    let stored = stored(db).await?;
    let approvers = active_with(db, |role| role.can_approve_triage()).await?;
    // The approvers no scope holds back, read off the rule itself rather than a second list of roles.
    let senior_approvers = active_with(db, |role| {
        role.can_approve_triage()
            && vectispire_domain::triage::ChampionScope::DevelopersOnly.admits(role, None)
    })
    .await?;
    let publishers = active_with(db, |role| role.can_write_governance()).await?;
    let enabled_integrations: Vec<String> = on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql(&format!(
            "select integration_key from t_integration where {} = 1",
            engine.flag("enabled")
        )))
        .fetch_all(pool)
        .await?
    });
    Ok(Snapshot {
        stored,
        approvers,
        senior_approvers,
        publishers,
        enabled_integrations: enabled_integrations.into_iter().collect(),
    })
}

/// Every row as stored, a `NULL` value read as `""` — what is on disk, not what applies.
async fn stored(db: &Database) -> Result<BTreeMap<String, String>> {
    let rows: Vec<(String, Option<String>)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql("select `key`, value from t_setting"))
            .fetch_all(pool)
            .await?
    });
    Ok(rows
        .into_iter()
        .map(|(key, value)| (key, value.unwrap_or_default()))
        .collect())
}

/// Active accounts whose role passes `admits` — `countActiveAdministratorsExcluding(roles, -1)`.
async fn active_with(db: &Database, admits: impl Fn(Role) -> bool) -> Result<u64> {
    let roles: Vec<&str> = Role::ALL
        .iter()
        .copied()
        .filter(|role| admits(*role))
        .map(Role::wire_name)
        .collect();
    // Never empty — the roles are a constant table — but guarded as every `in` list is.
    if roles.is_empty() {
        return Ok(0);
    }
    let marks = crate::marks(roles.len());
    let count: i64 = on!(db, |pool, engine| {
        let text = format!(
            "select count(*) from t_user where {} = 1 and role in ({marks})",
            engine.flag("is_active")
        );
        let sql = engine.sql(&text);
        let mut query = sqlx::query_scalar(&sql);
        for role in &roles {
            query = query.bind(*role);
        }
        query.fetch_one(pool).await?
    });
    Ok(u64::try_from(count).unwrap_or(0))
}

/// A save the registry refused: a channel it would send to is switched off. Nothing was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelOff(pub ChannelKind);

/// Writes a decided save: the channels held, then every value, in one transaction.
pub async fn save(
    db: &Database,
    channels: &[ChannelKind],
    writes: &[(Setting, String)],
) -> Result<Result<(), ChannelOff>> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let saved = save_in(&mut (&mut transaction).into(), channels, writes).await?;
        if saved.is_ok() {
            transaction.commit().await?;
        }
        Ok(saved)
    })
}

async fn save_in(
    tx: &mut InTransaction<'_, '_>,
    channels: &[ChannelKind],
    writes: &[(Setting, String)],
) -> Result<Result<(), ChannelOff>> {
    for &channel in channels {
        let enabled: Option<i64> = within!(tx, |connection, engine| {
            sqlx::query_scalar(&engine.sql(&format!(
                "select {} from t_integration where integration_key = ? for share",
                engine.flag("enabled")
            )))
            .bind(channel.integration_key())
            .fetch_optional(&mut *connection)
            .await?
        });
        if !enabled.is_some_and(flag) {
            return Ok(Err(ChannelOff(channel)));
        }
    }
    for (setting, value) in writes {
        put_in(tx, setting.key(), value).await?;
    }
    Ok(Ok(()))
}

/// The upsert, once per engine: the statement differs, the effect does not.
async fn put_in(tx: &mut InTransaction<'_, '_>, key: &str, value: &str) -> Result<()> {
    within!(tx, |connection, engine| {
        let upsert = match engine {
            Engine::MySql => {
                "insert into t_setting (`key`, value) values (?, ?) on duplicate key update value = values(value)"
            }
            Engine::Postgres => {
                "insert into t_setting (\"key\", value) values ($1, $2) on conflict (\"key\") do update set value = excluded.value"
            }
        };
        sqlx::query(upsert)
            .bind(key)
            .bind(value)
            .execute(&mut *connection)
            .await?;
        Ok(())
    })
}

/// A credential written by its own route — `""` to clear it — and, for the tracker token, what was
/// known of the previous one forgotten in the same transaction (`TrackerTokenState.reset`): its expiry
/// and a refusal describe a credential that is gone. What was announced is kept.
pub async fn put_credential(
    db: &Database,
    setting: Setting,
    stored: &str,
    forget_token_state: bool,
) -> Result<()> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        {
            let mut tx: InTransaction<'_, '_> = (&mut transaction).into();
            put_in(&mut tx, setting.key(), stored).await?;
            if forget_token_state {
                within!(&mut tx, |connection, engine| {
                    sqlx::query(
                        &engine.sql("update t_setting set value = '' where `key` in (?, ?, ?)"),
                    )
                    .bind(TOKEN_REPORTED_EXPIRY)
                    .bind(TOKEN_REFUSED)
                    .bind(TOKEN_CHECKED_AT)
                    .execute(&mut *connection)
                    .await?;
                });
            }
        }
        transaction.commit().await?;
        Ok(())
    })
}

/// The tracker token's internal rows; an absent one reads `""`.
pub async fn token_rows(db: &Database) -> Result<TokenRows> {
    let rows: Vec<(String, Option<String>)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql("select `key`, value from t_setting where `key` in (?, ?, ?)"))
            .bind(TOKEN_REPORTED_EXPIRY)
            .bind(TOKEN_REFUSED)
            .bind(TOKEN_CHECKED_AT)
            .fetch_all(pool)
            .await?
    });
    let mut read: BTreeMap<String, String> = rows
        .into_iter()
        .map(|(key, value)| (key, value.unwrap_or_default()))
        .collect();
    let mut take = |key: &str| read.remove(key).unwrap_or_default();
    Ok(TokenRows {
        reported_expiry: take(TOKEN_REPORTED_EXPIRY),
        refused: take(TOKEN_REFUSED),
        checked_at: take(TOKEN_CHECKED_AT),
    })
}
