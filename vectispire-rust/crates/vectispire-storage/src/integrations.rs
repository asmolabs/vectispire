//! The integrations' registry (`t_integration`, decision 0040) — Java's `Integrations` and
//! `IntegrationRepository`: the rows as the list reads them, whether one is on, and the governor's switch.
//!
//! **What is in use is not switched off, and the answer holds when the switch commits.** The row is locked
//! `for update` first — the transaction's first statement, so that on MySQL's repeatable read the snapshot the
//! configurations are read from is taken after it — then the SIEM export's transport and the notification
//! channels' destinations are asked. A configuration that starts using an integration holds the same row `for
//! share` in its own transaction (`siem::save`, `settings_admin::save`): it waits for the switch and then reads
//! "off", or commits first and is then seen here.

use crate::{Database, InTransaction, Result, flag, on, within};
use std::collections::BTreeMap;
use vectispire_domain::instant::Instant;
use vectispire_domain::integrations::{
    Integration, IntegrationInUse, IntegrationRow, IntegrationView, Uses,
};
use vectispire_domain::settings::Snapshot;
use vectispire_domain::siem::{SINGLETON_ID, SiemProtocol};

#[derive(sqlx::FromRow)]
struct Row {
    integration_key: String,
    enabled: i64,
    updated_at: Option<time::OffsetDateTime>,
    updated_by: Option<String>,
}

impl From<Row> for IntegrationRow {
    fn from(row: Row) -> Self {
        Self {
            key: row.integration_key,
            enabled: flag(row.enabled),
            updated_at: row.updated_at.map(Instant::from),
            updated_by: row.updated_by,
        }
    }
}

/// Every row, by key.
pub async fn rows(db: &Database) -> Result<Vec<IntegrationRow>> {
    let rows: Vec<Row> = on!(db, |pool, engine| {
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "select integration_key, {} as enabled, updated_at, updated_by from t_integration order by integration_key",
            engine.flag("enabled")
        )))
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(IntegrationRow::from).collect())
}

/// Whether the installation may talk to it: a key without a row is off.
pub async fn is_enabled(db: &Database, integration: Integration) -> Result<bool> {
    let enabled: Option<i64> = on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql(&format!(
            "select {} from t_integration where integration_key = ?",
            engine.flag("enabled")
        )))
        .bind(integration.key())
        .fetch_optional(pool)
        .await?
    });
    Ok(enabled.is_some_and(flag))
}

/// What a switch did: the integration as it now stands, and whether this call changed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Switched {
    pub view: IntegrationView,
    pub changed: bool,
}

/// Switches an integration on or off as `by`; the same state again changes and writes nothing. Switching
/// off what a configuration uses is refused and changes nothing. A key with no row gets one when enabled.
pub async fn switch(
    db: &Database,
    integration: Integration,
    enabled: bool,
    by: &str,
    now: Instant,
) -> Result<Result<Switched, IntegrationInUse>> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let switched = switch_in(
            &mut (&mut transaction).into(),
            integration,
            enabled,
            by,
            now,
        )
        .await?;
        if switched.is_ok() {
            transaction.commit().await?;
        }
        Ok(switched)
    })
}

async fn switch_in(
    tx: &mut InTransaction<'_, '_>,
    integration: Integration,
    enabled: bool,
    by: &str,
    now: Instant,
) -> Result<Result<Switched, IntegrationInUse>> {
    let locked: Option<i64> = within!(tx, |connection, engine| {
        sqlx::query_scalar(&engine.sql(&format!(
            "select {} from t_integration where integration_key = ? for update",
            engine.flag("enabled")
        )))
        .bind(integration.key())
        .fetch_optional(&mut *connection)
        .await?
    });
    let changed = match locked {
        Some(was) => {
            if !enabled && flag(was) {
                let settings = settings_in(tx).await?;
                let uses = Uses {
                    siem_transport: siem_transport_in(tx).await?,
                    settings: &settings,
                    teams_with_webhook: teams_with_webhook_in(tx).await?,
                };
                if let Some(refusal) = uses.refusal(integration) {
                    return Ok(Err(refusal));
                }
            }
            let updated = within!(tx, |connection, engine| {
                sqlx::query(&engine.sql(
                    "update t_integration set enabled = ?, updated_at = ?, updated_by = ?
                      where integration_key = ? and enabled <> ?",
                ))
                .bind(enabled)
                .bind(now.offset_date_time())
                .bind(by)
                .bind(integration.key())
                .bind(enabled)
                .execute(&mut *connection)
                .await?
                .rows_affected()
            });
            updated == 1
        }
        None if enabled => {
            within!(tx, |connection, engine| {
                sqlx::query(&engine.sql(
                    "insert into t_integration (integration_key, enabled, updated_at, updated_by) values (?, ?, ?, ?)",
                ))
                .bind(integration.key())
                .bind(true)
                .bind(now.offset_date_time())
                .bind(by)
                .execute(&mut *connection)
                .await?;
            });
            true
        }
        // Absent reads disabled: switching it off is the same state again, and writes nothing.
        None => {
            return Ok(Ok(Switched {
                view: IntegrationView::of(integration, None),
                changed: false,
            }));
        }
    };
    let row: Row = within!(tx, |connection, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "select integration_key, {} as enabled, updated_at, updated_by from t_integration where integration_key = ?",
            engine.flag("enabled")
        )))
        .bind(integration.key())
        .fetch_one(&mut *connection)
        .await?
    });
    Ok(Ok(Switched {
        view: IntegrationView::of(integration, Some(&row.into())),
        changed,
    }))
}

/// The settings as stored, read inside the switch.
async fn settings_in(tx: &mut InTransaction<'_, '_>) -> Result<Snapshot> {
    let rows: Vec<(String, Option<String>)> = within!(tx, |connection, engine| {
        sqlx::query_as(&engine.sql("select `key`, value from t_setting"))
            .fetch_all(&mut *connection)
            .await?
    });
    Ok(Snapshot {
        stored: rows
            .into_iter()
            .map(|(key, value)| (key, value.unwrap_or_default()))
            .collect::<BTreeMap<_, _>>(),
        ..Snapshot::default()
    })
}

/// The SIEM export's transport while the export is on — `SiemConfigRepository.readLocked`. An unknown
/// protocol is no transport of this registry's.
async fn siem_transport_in(tx: &mut InTransaction<'_, '_>) -> Result<Option<SiemProtocol>> {
    let row: Option<(i64, Option<String>)> = within!(tx, |connection, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "select {} as enabled, protocol from t_siem_config where id = ? for share",
            engine.flag("enabled")
        )))
        .bind(SINGLETON_ID)
        .fetch_optional(&mut *connection)
        .await?
    });
    Ok(row
        .filter(|(enabled, _)| flag(*enabled))
        .and_then(|(_, protocol)| protocol.as_deref().and_then(SiemProtocol::from_wire)))
}

/// `TeamChannels.countWithChannel`: the teams' own webhooks.
async fn teams_with_webhook_in(tx: &mut InTransaction<'_, '_>) -> Result<i64> {
    let count: i64 = within!(tx, |connection, engine| {
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "select {} from t_team_webhook",
            engine.as_bigint("count(*)")
        )))
        .fetch_one(&mut *connection)
        .await?
    });
    Ok(count)
}
