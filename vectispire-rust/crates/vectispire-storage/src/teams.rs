//! Teams (`t_team`), their members (`t_team_member`), their grants (`t_team_target`) and their channel
//! (`t_team_webhook`) — Java's `TeamAdministrationService`'s writes, one transaction each.
//!
//! **A team's rows go explicitly, not by the cascade.** The schema declares cascading keys, and a
//! cascade an engine does not honour is decoration: revocation may not depend on which engine is
//! underneath, nor on a migration nobody has re-read.

use crate::accounts::grants_of;
use crate::{Database, Engine, Result, on};
use std::collections::BTreeSet;
use vectispire_domain::grants::Grant;
use vectispire_domain::team::{TeamName, TeamSummary};
use vectispire_kernel::instant::Instant;

#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    name: String,
    description: Option<String>,
    #[sqlx(try_from = "time::OffsetDateTime")]
    created_at: Instant,
    member_count: i64,
    target_count: i64,
    notified: i64,
}

impl From<Row> for TeamSummary {
    fn from(row: Row) -> Self {
        Self {
            id: row.id,
            name: row.name,
            description: row.description,
            created_at: row.created_at,
            member_count: row.member_count,
            target_count: row.target_count,
            notified: row.notified > 0,
        }
    }
}

fn select(engine: Engine, tail: &str) -> crate::Sql<'static> {
    let sql = format!(
        "select t.id, t.name, t.description, t.created_at,
                {} as member_count, {} as target_count, {} as notified
           from t_team t {tail}",
        engine.as_bigint("(select count(*) from t_team_member m where m.team_id = t.id)"),
        engine.as_bigint("(select count(*) from t_team_target g where g.team_id = t.id)"),
        engine.as_bigint("(select count(*) from t_team_webhook w where w.team_id = t.id)"),
    );
    engine.sql(&sql).into_owned()
}

/// Every team by name whatever its casing, then id — the order a page is cut from; the counts in the
/// statement, not one query per team.
pub async fn list(db: &Database) -> Result<Vec<TeamSummary>> {
    let rows: Vec<Row> = on!(db, |pool, engine| {
        sqlx::query_as::<_, Row>(&select(engine, ""))
            .fetch_all(pool)
            .await?
    });
    let mut teams: Vec<TeamSummary> = rows.into_iter().map(TeamSummary::from).collect();
    teams.sort_by_key(|a| (a.name.to_lowercase(), a.id));
    Ok(teams)
}

pub async fn find(db: &Database, id: i64) -> Result<Option<TeamSummary>> {
    let row: Option<Row> = on!(db, |pool, engine| {
        sqlx::query_as::<_, Row>(&select(engine, "where t.id = ?"))
            .bind(id)
            .fetch_optional(pool)
            .await?
    });
    Ok(row.map(TeamSummary::from))
}

/// Whether another team holds this name whatever its casing — caught before the unique key, whose
/// violation is a 500 with a driver's message in it.
pub async fn name_taken(db: &Database, name: &TeamName, except: Option<i64>) -> Result<bool> {
    on!(db, |pool, engine| {
        let text = format!(
            "select {} from t_team where lower(name) = lower(?) and id <> ?",
            engine.as_bigint("count(*)")
        );
        let count: i64 = sqlx::query_scalar(&engine.sql(&text))
            .bind(name.as_str())
            .bind(except.unwrap_or(-1))
            .fetch_one(pool)
            .await?;
        Ok(count > 0)
    })
}

const INSERT: &str = "insert into t_team (name, description, created_at) values (?, ?, ?)";

/// A new team; its id.
pub async fn create(
    db: &Database,
    name: &TeamName,
    description: Option<&str>,
    now: Instant,
) -> Result<i64> {
    crate::eviction::rerun_on_eviction(|| create_once(db, name, description, now)).await
}

async fn create_once(
    db: &Database,
    name: &TeamName,
    description: Option<&str>,
    now: Instant,
) -> Result<i64> {
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        let id: i64 = match engine {
            Engine::MySql => {
                sqlx::query(INSERT)
                    .bind(name.as_str())
                    .bind(description)
                    .bind(now.offset_date_time())
                    .execute(&mut *transaction)
                    .await?;
                sqlx::query_scalar("select cast(last_insert_id() as signed)")
                    .fetch_one(&mut *transaction)
                    .await?
            }
            Engine::Postgres => {
                let text = format!("{} returning id", engine.sql(INSERT));
                sqlx::query_scalar(sqlx::AssertSqlSafe(text))
                    .bind(name.as_str())
                    .bind(description)
                    .bind(now.offset_date_time())
                    .fetch_one(&mut *transaction)
                    .await?
            }
        };
        transaction.commit().await?;
        Ok(id)
    })
}

/// Renames and redescribes: `None` keeps the stored value.
pub async fn update(
    db: &Database,
    id: i64,
    name: Option<&TeamName>,
    description: Option<Option<&str>>,
) -> Result<()> {
    crate::eviction::rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            let mut transaction = pool.begin().await?;
            if let Some(name) = name {
                sqlx::query(&engine.sql("update t_team set name = ? where id = ?"))
                    .bind(name.as_str())
                    .bind(id)
                    .execute(&mut *transaction)
                    .await?;
            }
            if let Some(description) = description {
                sqlx::query(&engine.sql("update t_team set description = ? where id = ?"))
                    .bind(description)
                    .bind(id)
                    .execute(&mut *transaction)
                    .await?;
            }
            transaction.commit().await?;
            Ok(())
        })
    })
    .await
}

/// Deletes a team with its memberships, its grants and **its channel** — a bearer capability that would
/// otherwise outlive its owner in a table no screen shows — in one transaction.
pub async fn delete(db: &Database, id: i64) -> Result<()> {
    crate::eviction::rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            let mut transaction = pool.begin().await?;
            for table in ["t_team_member", "t_team_target", "t_team_webhook"] {
                sqlx::query(&engine.sql(&format!("delete from {table} where team_id = ?")))
                    .bind(id)
                    .execute(&mut *transaction)
                    .await?;
            }
            sqlx::query(&engine.sql("delete from t_team where id = ?"))
                .bind(id)
                .execute(&mut *transaction)
                .await?;
            transaction.commit().await?;
            Ok(())
        })
    })
    .await
}

/// The members' account ids, ascending.
pub async fn members(db: &Database, id: i64) -> Result<Vec<i64>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_scalar(
            &engine.sql("select user_id from t_team_member where team_id = ? order by user_id"),
        )
        .bind(id)
        .fetch_all(pool)
        .await?)
    })
}

/// The accounts among `ids` that exist.
pub async fn existing_accounts(db: &Database, ids: &[i64]) -> Result<BTreeSet<i64>> {
    let mut found = BTreeSet::new();
    // `chunks` yields no empty batch: no `in ()`, which some engines read as every row.
    for batch in ids.chunks(1_000) {
        let rows: Vec<i64> = on!(db, |pool, _engine| {
            let mut query = sqlx::QueryBuilder::new("select id from t_user where id in (");
            let mut list = query.separated(", ");
            for id in batch {
                list.push_bind(*id);
            }
            query.push(")");
            query.build_query_scalar().fetch_all(pool).await?
        });
        found.extend(rows);
    }
    Ok(found)
}

/// Replaces the membership wholesale, in one transaction: a failure between the delete and the inserts
/// would leave a team with none of its members.
pub async fn replace_members(db: &Database, id: i64, members: &[i64]) -> Result<()> {
    crate::eviction::rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            let mut transaction = pool.begin().await?;
            sqlx::query(&engine.sql("delete from t_team_member where team_id = ?"))
                .bind(id)
                .execute(&mut *transaction)
                .await?;
            for member in members {
                sqlx::query(
                    &engine.sql("insert into t_team_member (team_id, user_id) values (?, ?)"),
                )
                .bind(id)
                .bind(member)
                .execute(&mut *transaction)
                .await?;
            }
            transaction.commit().await?;
            Ok(())
        })
    })
    .await
}

/// What the team owns, by the grant table's key order.
pub async fn grants(db: &Database, id: i64) -> Result<Vec<Grant>> {
    let rows: Vec<(String, i64)> = on!(db, |pool, engine| {
        sqlx::query_as(
            &engine.sql("select target_kind, target_id from t_team_target where team_id = ?"),
        )
        .bind(id)
        .fetch_all(pool)
        .await?
    });
    Ok(grants_of(rows))
}

/// Replaces the team's grants wholesale, in one transaction.
pub async fn replace_grants(db: &Database, id: i64, grants: &[Grant]) -> Result<()> {
    crate::eviction::rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            let mut transaction = pool.begin().await?;
            sqlx::query(&engine.sql("delete from t_team_target where team_id = ?"))
                .bind(id)
                .execute(&mut *transaction)
                .await?;
            for grant in grants {
                sqlx::query(&engine.sql(
                    "insert into t_team_target (team_id, target_kind, target_id) values (?, ?, ?)",
                ))
                .bind(id)
                .bind(grant.kind.wire_name())
                .bind(grant.id)
                .execute(&mut *transaction)
                .await?;
            }
            transaction.commit().await?;
            Ok(())
        })
    })
    .await
}

/// How a channel's write ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelWrite {
    Done,
    /// The team went meanwhile.
    NoTeam,
    /// `notification.webhook` is off — switched off since it was asked, or never on.
    ChannelOff,
}

/// Sets the team's own channel, **holding `notification.webhook`'s switch for the write** (decision 0040,
/// lot I6): its row read `for share`, so a governor switching the channel off meanwhile waits for this
/// write and then finds the channel in use. The team's row is locked first, so a deletion racing it is
/// answered as one rather than as a foreign key's 500.
pub async fn set_webhook(db: &Database, id: i64, url: &str) -> Result<ChannelWrite> {
    use vectispire_domain::notification_channel::ChannelKind;
    crate::eviction::rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            let mut transaction = pool.begin().await?;
            let team: Option<i64> =
                sqlx::query_scalar(&engine.sql("select id from t_team where id = ? for update"))
                    .bind(id)
                    .fetch_optional(&mut *transaction)
                    .await?;
            if team.is_none() {
                return Ok(ChannelWrite::NoTeam);
            }
            let enabled: Option<i64> = sqlx::query_scalar(&engine.sql(&format!(
                "select {} from t_integration where integration_key = ? for share",
                engine.flag("enabled")
            )))
            .bind(ChannelKind::Webhook.integration_key())
            .fetch_optional(&mut *transaction)
            .await?;
            if !enabled.is_some_and(crate::flag) {
                return Ok(ChannelWrite::ChannelOff);
            }
            let upsert = match engine {
                Engine::MySql => {
                    "insert into t_team_webhook (team_id, url) values (?, ?) on duplicate key update url = values(url)"
                }
                Engine::Postgres => {
                    "insert into t_team_webhook (team_id, url) values ($1, $2) on conflict (team_id) do update set url = excluded.url"
                }
            };
            sqlx::query(upsert)
                .bind(id)
                .bind(url)
                .execute(&mut *transaction)
                .await?;
            transaction.commit().await?;
            Ok(ChannelWrite::Done)
        })
    })
    .await
}

/// Removes the team's own channel: it falls back to the global webhook. Always accepted, the channel on
/// or off.
pub async fn clear_webhook(db: &Database, id: i64) -> Result<()> {
    crate::eviction::rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            sqlx::query(&engine.sql("delete from t_team_webhook where team_id = ?"))
                .bind(id)
                .execute(pool)
                .await?;
            Ok(())
        })
    })
    .await
}
