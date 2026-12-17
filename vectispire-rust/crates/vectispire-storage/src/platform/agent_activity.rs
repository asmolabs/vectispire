//! What the agents screen's activity reads — the fleet, the queue, the last day's work, the waiting scans by
//! label and the repositories carrying a credential (Java's `AgentAdministrationService.activity`,
//! `unroutable` and `CredentialedBacklog` over `t_agent`, `t_scan` and `t_repository`).

use crate::{Database, Result, on};
use vectispire_domain::agent_activity::{ActiveScan, LastDay, WaitingScans};
use vectispire_domain::scan::ScanStatus;
use vectispire_domain::target_names::TargetNames;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

/// An agent's row, its key still to be judged by whoever holds the key reader.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AgentRow {
    pub id: String,
    pub name: String,
    pub enabled: i64,
    pub labels: Option<String>,
    pub executors: Option<String>,
    pub last_seen_at: Option<time::OffsetDateTime>,
    pub credentials_mode: String,
    pub sealing_public_key: Option<String>,
}

/// Every agent, by name — the id trimmed: a `char(36)` comes back blank-padded on PostgreSQL.
pub async fn agents(db: &Database) -> Result<Vec<AgentRow>> {
    let rows: Vec<AgentRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "select id, name, {} as enabled, labels, executors, last_seen_at, credentials_mode, sealing_public_key
               from t_agent order by name, id",
            engine.flag("enabled")
        )))
        .fetch_all(pool)
        .await?
    });
    Ok(rows
        .into_iter()
        .map(|row| AgentRow {
            id: row.id.trim_end().to_owned(),
            ..row
        })
        .collect())
}

#[derive(sqlx::FromRow)]
struct ScanRow {
    id: i64,
    #[sqlx(try_from = "String")]
    status: Lenient<ScanStatus>,
    repo_id: Option<i64>,
    container_id: Option<i64>,
    branch: Option<String>,
    required_agent_label: Option<String>,
    claimed_by: Option<String>,
    claimed_at: Option<time::OffsetDateTime>,
    created_at: time::OffsetDateTime,
}

/// The scans running or queued, oldest first, named.
pub async fn active_scans(db: &Database, names: &TargetNames) -> Result<Vec<ActiveScan>> {
    let rows: Vec<ScanRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(
            "select id, status, repo_id, container_id, branch, required_agent_label, claimed_by, claimed_at, created_at
               from t_scan where status in ('scanning', 'pending') order by created_at asc, id asc",
        ))
        .fetch_all(pool)
        .await?
    });
    Ok(rows
        .into_iter()
        .map(|row| ActiveScan {
            id: row.id,
            scanning: row.status.is(ScanStatus::Scanning),
            target_name: match (row.repo_id, row.container_id) {
                (Some(id), _) => names.repositories.get(&id).cloned(),
                (None, Some(id)) => names.containers.get(&id).cloned(),
                (None, None) => None,
            },
            repository_id: row.repo_id,
            container_id: row.container_id,
            branch: row.branch,
            required_label: row.required_agent_label,
            claimed_by: row.claimed_by.map(|c| c.trim_end().to_owned()),
            claimed_at: row.claimed_at.map(Instant::from),
            created_at: Instant::from(row.created_at),
        })
        .collect())
}

/// The scans completed since `since`, and their mean duration.
pub async fn last_day(db: &Database, since: Instant) -> Result<LastDay> {
    let (completed, average): (i64, Option<f64>) = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "select {}, {} from t_scan where status = 'completed' and created_at >= ?",
            engine.as_bigint("count(*)"),
            match engine {
                crate::Engine::MySql => "cast(avg(duration_ms) as double)",
                crate::Engine::Postgres => "cast(avg(duration_ms) as double precision)",
            }
        )))
        .bind(since.offset_date_time())
        .fetch_one(pool)
        .await?
    });
    Ok(LastDay {
        completed,
        average_duration_ms: average,
    })
}

/// The pending scans requiring a label, counted by label.
pub async fn pending_by_label(db: &Database) -> Result<Vec<(String, i64)>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_as(&engine.sql(&format!(
            "select required_agent_label, {} from t_scan
              where status = 'pending' and required_agent_label is not null and required_agent_label <> ''
              group by required_agent_label order by required_agent_label",
            engine.as_bigint("count(*)")
        )))
        .fetch_all(pool)
        .await?)
    })
}

/// The waiting repository scans, by label and repository, each with whether its repository carries a
/// credential.
pub async fn waiting_repositories(db: &Database) -> Result<Vec<WaitingScans>> {
    let rows: Vec<(Option<String>, i64, i64, i64)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "select s.required_agent_label, s.repo_id, {},
                    {} as carries
               from t_scan s join t_repository r on r.id = s.repo_id
              where s.status = 'pending'
              group by s.required_agent_label, s.repo_id, r.ssh_key_id, r.https_token_id",
            engine.as_bigint("count(*)"),
            engine.as_bigint("case when r.ssh_key_id is not null or r.https_token_id is not null then 1 else 0 end")
        )))
        .fetch_all(pool)
        .await?
    });
    Ok(rows
        .into_iter()
        .map(|(label, repository, scans, carries)| WaitingScans {
            required_label: label.filter(|l| !vectispire_kernel::text::java_strip(l).is_empty()),
            repository_id: repository,
            scans,
            carries_credentials: carries == 1,
        })
        .collect())
}
