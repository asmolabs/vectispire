//! `t_siem_config` and the SIEM events' way into the outbox — Java's `SiemConfigRepository`,
//! `SiemEvents.queue`, `SiemTransportInUse` and the part of `Integrations` the export asks
//! (`isEnabled`, `holdEnabled`).
//!
//! **An event is queued in the transaction of what it describes** ([`queue_in`]): it commits with its
//! cause or not at all, and the relay sends it after the commit. [`queue`] is the fallback for a caller
//! whose state has already committed — a transaction of its own.
//!
//! **The save and the governor's switch meet on `t_integration`'s row** (decision 0040 §3): the save
//! reads it `for share` before it writes the configuration ([`save`]), the switch takes it `for update`
//! before it asks [`transport_in_use_in`], which reads the configuration `for share` — so neither can
//! slip between the other's check and commit.
//!
//! **`created_at` and `updated_at` are `timestamp` without a zone on PostgreSQL** (V10, the one table
//! left so): read `at time zone 'UTC'`, written as UTC by the session's zone.

use crate::SqlText;
use crate::text;
use crate::{Database, Engine, InTransaction, Result, flag, on, outbox, within};
use vectispire_domain::siem::{CefEvent, CheckedConfig, QueuedEvent, SINGLETON_ID, StoredConfig};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::secret::Secret;

#[derive(sqlx::FromRow)]
struct Row {
    enabled: i64,
    protocol: String,
    endpoint: Option<String>,
    auth_header: Option<String>,
    tls_ca_pem: Option<String>,
    min_severity: String,
    #[sqlx(try_from = "time::OffsetDateTime")]
    created_at: Instant,
    #[sqlx(try_from = "time::OffsetDateTime")]
    updated_at: Instant,
}

impl From<Row> for StoredConfig {
    fn from(row: Row) -> Self {
        Self {
            enabled: flag(row.enabled),
            protocol: row.protocol,
            endpoint: row.endpoint,
            auth_header: row.auth_header.map(Secret::new),
            tls_ca_pem: row.tls_ca_pem,
            min_severity: row.min_severity,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

/// How the configuration is read: plainly, under a shared lock (the switch's question), or under an
/// exclusive one (the save's).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lock {
    None,
    Share,
    Update,
}

fn select(engine: Engine, lock: Lock) -> SqlText {
    let at = |column: &'static str| match engine {
        Engine::MySql => SqlText::from(column),
        Engine::Postgres => text!("({column} at time zone 'UTC') as {column}", column),
    };
    let suffix = match lock {
        Lock::None => "",
        Lock::Share => " for share",
        Lock::Update => " for update",
    };
    text!(
        "select {} as enabled, protocol, endpoint, auth_header, tls_ca_pem, min_severity, {}, {} from t_siem_config where id = ?{suffix}",
        engine.flag("enabled"),
        at("created_at"),
        at("updated_at"),
        suffix
    )
}

/// The configuration, `None` before the first save.
pub async fn config(db: &Database) -> Result<Option<StoredConfig>> {
    on!(db, |pool, engine| {
        let row: Option<Row> = sqlx::query_as(&engine.sql(&select(engine, Lock::None)))
            .bind(SINGLETON_ID)
            .fetch_optional(pool)
            .await?;
        Ok(row.map(StoredConfig::from))
    })
}

async fn config_in(tx: &mut InTransaction<'_, '_>, lock: Lock) -> Result<Option<StoredConfig>> {
    let row: Option<Row> = within!(tx, |connection, engine| {
        sqlx::query_as(&engine.sql(&select(engine, lock)))
            .bind(SINGLETON_ID)
            .fetch_optional(&mut *connection)
            .await?
    });
    Ok(row.map(StoredConfig::from))
}

/// Queues `event` in **the caller's open transaction** when the configuration says it is exported —
/// switched on, an endpoint, at or above the minimum ([`StoredConfig::queues`]); `None` otherwise. Read
/// in the transaction, so an event and the configuration it was queued under belong to one moment.
pub async fn queue_in<'t, 'c: 't>(
    transaction: impl Into<InTransaction<'t, 'c>>,
    event: &CefEvent,
    now: Instant,
) -> Result<Option<uuid::Uuid>> {
    let mut tx = transaction.into();
    let exported = config_in(&mut tx, Lock::None)
        .await?
        .is_some_and(|config| config.queues(event));
    if !exported {
        return Ok(None);
    }
    let message = QueuedEvent::outgoing(event).map_err(|error| {
        crate::StorageError::Corrupt(format!("a SIEM event did not serialize: {error}"))
    })?;
    outbox::enqueue_in(reborrow(&mut tx), &message, None, now)
        .await
        .map(Some)
}

/// The caller's transaction again, for a callee that takes it by value.
fn reborrow<'a, 'c>(tx: &'a mut InTransaction<'_, 'c>) -> InTransaction<'a, 'c> {
    match tx {
        InTransaction::MySql(transaction) => InTransaction::MySql(transaction),
        InTransaction::Postgres(transaction) => InTransaction::Postgres(transaction),
    }
}

/// [`queue_in`] in a transaction of its own — for a caller whose state has already committed, or that
/// has none (Java's `publish`). The caller logs a failure rather than failing the action it reports on.
pub async fn queue(db: &Database, event: &CefEvent, now: Instant) -> Result<Option<uuid::Uuid>> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let queued = queue_in(&mut transaction, event, now).await?;
        transaction.commit().await?;
        Ok(queued)
    })
}

/// Whether the integration is on. **A key without a row is off** (decision 0040 §5).
pub async fn integration_enabled(db: &Database, key: &str) -> Result<bool> {
    on!(db, |pool, engine| {
        let enabled: Option<i64> = sqlx::query_scalar(&engine.sql(&text!(
            "select {} from t_integration where integration_key = ?",
            engine.flag("enabled")
        )))
        .bind(key)
        .fetch_optional(pool)
        .await?;
        Ok(enabled.is_some_and(flag))
    })
}

/// What [`save`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saved {
    pub saved: StoredConfig,
    /// The row as it stood before, read under the save's lock: the collector being left is this one's.
    pub previous: Option<StoredConfig>,
}

/// A save the registry refused: the enabled export's transport is switched off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportDisabled;

/// Writes a checked configuration in one transaction. An **enabled** export first reads its transport's
/// row in `t_integration` `for share` and holds it until the commit — refused when it is off — so a
/// governor's switch arriving meanwhile waits and then sees it in use, and a save arriving after an open
/// switch waits and then reads it off. A disabled export is saved over any transport: switching the
/// export off must never be what a disabled transport prevents.
///
/// `sealed_header` is the header typed with this save, already encrypted.
pub async fn save(
    db: &Database,
    checked: &CheckedConfig,
    sealed_header: Option<String>,
    now: Instant,
) -> Result<Result<Saved, TransportDisabled>> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let saved = save_in(&mut (&mut transaction).into(), checked, sealed_header, now).await?;
        // A refusal changed nothing; dropping the transaction rolls the shared lock back with it.
        if saved.is_ok() {
            transaction.commit().await?;
        }
        Ok(saved)
    })
}

async fn save_in(
    tx: &mut InTransaction<'_, '_>,
    checked: &CheckedConfig,
    sealed_header: Option<String>,
    now: Instant,
) -> Result<Result<Saved, TransportDisabled>> {
    if checked.enabled {
        let key = checked.protocol.integration_key();
        let enabled: Option<i64> = within!(tx, |connection, engine| {
            sqlx::query_scalar(&engine.sql(&text!(
                "select {} from t_integration where integration_key = ? for share",
                engine.flag("enabled")
            )))
            .bind(key)
            .fetch_optional(&mut *connection)
            .await?
        });
        if !enabled.is_some_and(flag) {
            return Ok(Err(TransportDisabled));
        }
    }
    let previous = config_in(tx, Lock::Update).await?;
    let saved = StoredConfig::next(previous.as_ref(), checked, sealed_header, now);
    let exists = previous.is_some();
    within!(tx, |connection, engine| {
        let sql = if exists {
            "update t_siem_config set enabled = ?, protocol = ?, endpoint = ?, auth_header = ?, tls_ca_pem = ?,
                    min_severity = ?, created_at = ?, updated_at = ? where id = ?"
        } else {
            "insert into t_siem_config (enabled, protocol, endpoint, auth_header, tls_ca_pem, min_severity, created_at,
                                        updated_at, id)
             values (?, ?, ?, ?, ?, ?, ?, ?, ?)"
        };
        sqlx::query(&engine.sql(sql))
            .bind(saved.enabled)
            .bind(&saved.protocol)
            .bind(&saved.endpoint)
            .bind(saved.auth_header.as_ref().map(Secret::expose))
            .bind(&saved.tls_ca_pem)
            .bind(&saved.min_severity)
            .bind(saved.created_at.offset_date_time())
            .bind(saved.updated_at.offset_date_time())
            .bind(SINGLETON_ID)
            .execute(&mut *connection)
            .await?;
    });
    Ok(Ok(Saved { saved, previous }))
}

/// Why the governor may not switch `integration_key` off, or `None` — Java's `SiemTransportInUse`, for
/// the switch's transaction **once it holds the integration's row `for update`**. The configuration is
/// read `for share`, so a save still open is waited for and read as it committed, whatever snapshot the
/// engine's isolation would otherwise answer.
pub async fn transport_in_use_in<'t, 'c: 't>(
    transaction: impl Into<InTransaction<'t, 'c>>,
    integration_key: &str,
) -> Result<Option<&'static str>> {
    if !integration_key.starts_with("siem.") {
        return Ok(None);
    }
    let mut tx = transaction.into();
    Ok(config_in(&mut tx, Lock::Share)
        .await?
        .filter(|config| config.uses_transport(integration_key))
        .map(|_| vectispire_domain::siem::TRANSPORT_IN_USE))
}

/// Against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL): what only a transaction shows —
/// an event that rolls back with its cause, and the two interleavings the registry's lock exists for
/// (Java's `SiemTransportsIntegrationTest`), each forced by holding one transaction open while the other
/// arrives: raced from threads, they pass with either lock removed most of the time.
#[cfg(all(test, feature = "db-tests"))]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::{Pool, fixtures};
    use std::time::Duration;
    use vectispire_domain::siem::SiemConfigRequestExt;
    use vectispire_domain::siem::{SecurityEventType, SiemConfigRequest};

    fn now() -> Instant {
        Instant::utc(2026, 9, 26, 10, 0, 0).expect("instant")
    }

    async fn migrated(name: &str) -> Database {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL").expect(
            "VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one",
        );

        fixtures::migrated_database(&url, &format!("vectispire_rust_siem_{name}"))
            .await
            .expect("a fresh database")
    }

    fn checked(enabled: bool, protocol: &str, endpoint: &str, minimum: &str) -> CheckedConfig {
        let request = SiemConfigRequest {
            enabled,
            protocol: Some(protocol.to_owned()),
            endpoint: Some(endpoint.to_owned()),
            min_severity: Some(minimum.to_owned()),
            ..SiemConfigRequest::default()
        };
        request
            .check(request.protocol().expect("protocol"), Instant::EPOCH)
            .expect("checked")
    }

    async fn saved(db: &Database, enabled: bool, protocol: &str, endpoint: &str) -> Saved {
        save(
            db,
            &checked(enabled, protocol, endpoint, "LOW"),
            None,
            now(),
        )
        .await
        .expect("saved")
        .expect("transport on")
    }

    async fn siem_rows(db: &Database) -> i64 {
        fixtures::scalar(
            db,
            text!(
                "select {} from t_outbox_message where message_type = 'siem_event'",
                db.engine().as_bigint("count(*)")
            )
            .as_str(),
        )
        .await
        .expect("count")
    }

    fn kev() -> CefEvent {
        CefEvent::builder(SecurityEventType::CriticalKevDetected, now())
            .identifier(Some("CVE-2026-0001"))
            .build()
    }

    #[tokio::test]
    async fn the_row_reads_back_as_written() {
        let db = migrated("row").await;
        assert_eq!(config(&db).await.expect("read"), None);
        let first = saved(&db, true, "SYSLOG_TCP", " 127.0.0.1:9 ").await;
        assert_eq!(first.previous, None);
        let read = config(&db).await.expect("read").expect("a row");
        assert_eq!(read, first.saved);
        assert_eq!(read.endpoint.as_deref(), Some("127.0.0.1:9"));
        assert_eq!((read.created_at, read.updated_at), (now(), now()));
        let second = saved(&db, false, "SYSLOG_UDP", "127.0.0.1:9").await;
        assert_eq!(second.previous, Some(read));
        assert!(!config(&db).await.expect("read").expect("a row").enabled);
    }

    #[tokio::test]
    async fn an_event_queued_in_a_transaction_that_rolls_back_is_never_queued() {
        let db = migrated("rollback").await;
        saved(&db, true, "SYSLOG_UDP", "127.0.0.1:9").await;
        on!(&db, |pool, _engine| {
            let mut transaction = pool.begin().await.expect("begin");
            let id = queue_in(&mut transaction, &kev(), now())
                .await
                .expect("queued");
            assert!(id.is_some());
            transaction.rollback().await.expect("rollback");
        });
        assert_eq!(siem_rows(&db).await, 0);
        // The same event, committed, is: the difference is the transaction and nothing else.
        assert!(queue(&db, &kev(), now()).await.expect("queued").is_some());
        assert_eq!(siem_rows(&db).await, 1);
    }

    #[tokio::test]
    async fn the_minimum_and_the_switch_decide_what_is_queued_at_all() {
        let db = migrated("filter").await;
        assert_eq!(queue(&db, &kev(), now()).await.expect("no row"), None);
        save(
            &db,
            &checked(true, "SYSLOG_UDP", "127.0.0.1:9", "CRITICAL"),
            None,
            now(),
        )
        .await
        .expect("saved")
        .expect("on");
        let issued = CefEvent::builder(SecurityEventType::ApiKeyIssued, now()).build();
        assert_eq!(queue(&db, &issued, now()).await.expect("below"), None);
        assert!(queue(&db, &kev(), now()).await.expect("at").is_some());
        saved(&db, false, "SYSLOG_UDP", "127.0.0.1:9").await;
        assert_eq!(queue(&db, &kev(), now()).await.expect("off"), None);
        assert_eq!(siem_rows(&db).await, 1);
    }

    /// Java's `aSaveWaitsForTheSwitch`: the governor's switch is done and not yet committed when the save
    /// arrives; the save waits for it, then reads the transport off and writes nothing.
    #[tokio::test]
    async fn a_save_arriving_while_a_switch_is_open_waits_and_reads_the_transport_off() {
        let db = migrated("save_waits").await;
        saved(&db, true, "SYSLOG_TCP", "127.0.0.1:9").await;
        let before = config(&db).await.expect("read");
        let switching = db.clone();
        on!(&db, |pool, _engine| {
            let mut switch = pool.begin().await.expect("begin");
            sqlx::query("update t_integration set enabled = false where integration_key = 'siem.syslog_udp'")
                .execute(&mut *switch)
                .await
                .expect("switched");
            let saving = tokio::spawn(async move {
                save(
                    &switching,
                    &checked(true, "SYSLOG_UDP", "127.0.0.1:9", "LOW"),
                    None,
                    now(),
                )
                .await
            });
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(!saving.is_finished(), "the save waits for the switch");
            switch.commit().await.expect("commit");
            let outcome = saving.await.expect("joined").expect("no storage failure");
            assert_eq!(outcome, Err(TransportDisabled));
        });
        assert_eq!(config(&db).await.expect("read"), before, "nothing written");
    }

    /// Java's `aSwitchWaitsForTheSave`, on the configuration's side: a save has written the row and not
    /// committed when the switch asks; the question waits for it, then sees the transport in use.
    #[tokio::test]
    async fn a_switch_asking_while_a_save_is_open_waits_and_sees_the_transport_in_use() {
        let db = migrated("switch_waits").await;
        saved(&db, true, "SYSLOG_TCP", "127.0.0.1:9").await;
        let asking = db.clone();
        on!(&db, |pool, _engine| {
            let mut saving = pool.begin().await.expect("begin");
            sqlx::query("update t_siem_config set protocol = 'SYSLOG_UDP' where id = 1")
                .execute(&mut *saving)
                .await
                .expect("written");
            let switch = tokio::spawn(async move {
                match asking.pool() {
                    Pool::MySql(pool) => {
                        let mut tx = pool.begin().await.expect("begin");
                        transport_in_use_in(&mut tx, "siem.syslog_udp").await
                    }
                    Pool::Postgres(pool) => {
                        let mut tx = pool.begin().await.expect("begin");
                        transport_in_use_in(&mut tx, "siem.syslog_udp").await
                    }
                }
            });
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(!switch.is_finished(), "the question waits for the save");
            saving.commit().await.expect("commit");
            assert_eq!(
                switch.await.expect("joined").expect("read"),
                Some(vectispire_domain::siem::TRANSPORT_IN_USE)
            );
        });
    }

    #[tokio::test]
    async fn only_the_transport_an_enabled_export_uses_is_in_use() {
        let db = migrated("in_use").await;
        saved(&db, true, "SYSLOG_TCP", "127.0.0.1:9").await;
        let ask = |key: &'static str| {
            let db = db.clone();
            async move {
                on!(&db, |pool, _engine| {
                    let mut tx = pool.begin().await.expect("begin");
                    transport_in_use_in(&mut tx, key).await.expect("read")
                })
            }
        };
        assert!(ask("siem.syslog_tcp").await.is_some());
        assert_eq!(ask("siem.syslog_udp").await, None);
        assert_eq!(ask("notification.webhook").await, None);
        saved(&db, false, "SYSLOG_TCP", "127.0.0.1:9").await;
        assert_eq!(
            ask("siem.syslog_tcp").await,
            None,
            "a disabled export uses none"
        );
    }
}
