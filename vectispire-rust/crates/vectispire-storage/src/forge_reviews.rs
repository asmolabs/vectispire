//! The change-review readings (decision 0037, lot G3), `t_forge_review_reading` — Java's
//! `ForgeReviewReadingRepository`, `ChangeReviewDemand`'s query and the forge links the reading follows. One row
//! per repository and branch; **claimed by a conditional update** before an instance calls the forge, so every
//! instance runs the hourly turn and one of them reads each row.
//!
//! The rule reads the table through `checklist_facts`; the target's deletion and the connection's take their rows
//! (`target_admin`, `forges::delete_connection`).

use crate::{Database, Result, StorageError, on};
use std::collections::{BTreeMap, HashMap};
use uuid::Uuid;
use vectispire_domain::forges::reviews::{KIND_TOKEN, REASON_LENGTH, ReviewState};
use vectispire_domain::instant::Instant;
use vectispire_domain::text::truncate_utf16;

/// How many ids one statement carries, far under every engine's bind limit.
const BATCH: usize = 1_000;

/// `ChecklistItemRepository.boundInUse`: each project checklist not superseded, with a `change_review` rule bound
/// to a line of the version it answers — a project once per line. Matched on the canonical form's writing of the
/// kind, and read back as a rule by the caller. No `distinct`: MySQL compares a long text by its first kilobyte.
pub async fn bound_rules(db: &Database) -> Result<Vec<(i64, String)>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_as::<_, (i64, String)>(&engine.sql(
            "select c.project_id, i.bound_rule from t_checklist c, t_checklist_item i
              where i.version_id = c.template_version_id and c.status <> ? and i.bound_rule like ?",
        ))
        .bind("superseded")
        .bind(KIND_TOKEN)
        .fetch_all(pool)
        .await?)
    })
}

/// The repositories filed in each of these projects now.
pub async fn project_repositories(
    db: &Database,
    projects: &[i64],
) -> Result<HashMap<i64, Vec<i64>>> {
    let mut members: HashMap<i64, Vec<i64>> = HashMap::new();
    for batch in projects.chunks(BATCH) {
        // Guarded: an empty `in ()` is a syntax error on some engines and every row on others.
        if batch.is_empty() {
            continue;
        }
        let text = format!(
            "select project_id, id from t_repository where project_id in ({}) order by id",
            marks(batch.len())
        );
        let rows: Vec<(i64, i64)> = on!(db, |pool, engine| {
            let sql = engine.sql(&text);
            let mut query = sqlx::query_as::<_, (i64, i64)>(&sql);
            for id in batch {
                query = query.bind(id);
            }
            query.fetch_all(pool).await?
        });
        for (project, repository) in rows {
            members.entry(project).or_default().push(repository);
        }
    }
    Ok(members)
}

/// `window_days` is an `integer`: bound as one, so PostgreSQL compares and stores it without a cast.
fn column_int(days: i64) -> i32 {
    i32::try_from(days).unwrap_or(i32::MAX)
}

fn marks(count: usize) -> String {
    vec!["?"; count].join(", ")
}

/// Every repository read, for the turn's sweep of the readings no line asks for any more.
pub async fn repositories_read(db: &Database) -> Result<Vec<i64>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_scalar::<_, i64>(
            &engine.sql("select distinct repository_id from t_forge_review_reading"),
        )
        .fetch_all(pool)
        .await?)
    })
}

/// The readings of repositories no line asks about any more — unbound, filed out of the project, or deleted.
pub async fn delete_for(db: &Database, repositories: &[i64]) -> Result<u64> {
    let mut deleted = 0;
    for batch in repositories.chunks(BATCH) {
        if batch.is_empty() {
            continue;
        }
        let text = format!(
            "delete from t_forge_review_reading where repository_id in ({})",
            marks(batch.len())
        );
        deleted += on!(db, |pool, engine| {
            let sql = engine.sql(&text);
            let mut query = sqlx::query(&sql);
            for id in batch {
                query = query.bind(id);
            }
            query.execute(pool).await?.rows_affected()
        });
    }
    Ok(deleted)
}

/// Where a target's forge project is: the connection, and the forge's own id of it, which a rename keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub connection: Uuid,
    pub forge_id: String,
}

fn link(connection: &str, forge_id: String) -> Option<Link> {
    // `char(36)` comes back blank-padded on PostgreSQL.
    Uuid::parse_str(connection.trim())
        .ok()
        .map(|connection| Link {
            connection,
            forge_id,
        })
}

/// The provenance links of these repositories: the connection that imported each.
pub async fn import_links(db: &Database, repositories: &[i64]) -> Result<HashMap<i64, Link>> {
    let mut linked = HashMap::new();
    for batch in repositories.chunks(BATCH) {
        if batch.is_empty() {
            continue;
        }
        let text = format!(
            "select repository_id, connection_id, forge_id from t_forge_import_link where repository_id in ({})",
            marks(batch.len())
        );
        let rows: Vec<(i64, String, String)> = on!(db, |pool, engine| {
            let sql = engine.sql(&text);
            let mut query = sqlx::query_as::<_, (i64, String, String)>(&sql);
            for id in batch {
                query = query.bind(id);
            }
            query.fetch_all(pool).await?
        });
        for (repository, connection, forge_id) in rows {
            if let Some(link) = link(&connection, forge_id) {
                linked.insert(repository, link);
            }
        }
    }
    Ok(linked)
}

/// A snapshot row's clone URLs, for matching a target no import linked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotUrls {
    pub link: Link,
    pub http_url: Option<String>,
    pub ssh_url: Option<String>,
}

/// Every repository of every snapshot no completed run marked gone, by its clone URLs alone, the lowest
/// connection id first then the forge's id — so that two connections listing one repository always give the
/// same answer.
pub async fn current_snapshot_urls(db: &Database) -> Result<Vec<SnapshotUrls>> {
    let rows: Vec<(String, String, Option<String>, Option<String>)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(
            "select connection_id, forge_id, http_url, ssh_url from t_forge_repository where gone_by is null",
        ))
        .fetch_all(pool)
        .await?
    });
    let mut urls: Vec<SnapshotUrls> = rows
        .into_iter()
        .filter_map(|(connection, forge_id, http_url, ssh_url)| {
            link(&connection, forge_id).map(|link| SnapshotUrls {
                link,
                http_url,
                ssh_url,
            })
        })
        .collect();
    urls.sort_by(|a, b| {
        a.link
            .connection
            .to_string()
            .cmp(&b.link.connection.to_string())
            .then_with(|| a.link.forge_id.cmp(&b.link.forge_id))
    });
    Ok(urls)
}

/// The URLs of these repositories, by id.
pub async fn repository_urls(db: &Database, repositories: &[i64]) -> Result<BTreeMap<i64, String>> {
    let mut urls = BTreeMap::new();
    for batch in repositories.chunks(BATCH) {
        if batch.is_empty() {
            continue;
        }
        let text = format!(
            "select id, url from t_repository where id in ({})",
            marks(batch.len())
        );
        let rows: Vec<(i64, String)> = on!(db, |pool, engine| {
            let sql = engine.sql(&text);
            let mut query = sqlx::query_as::<_, (i64, String)>(&sql);
            for id in batch {
                query = query.bind(id);
            }
            query.fetch_all(pool).await?
        });
        urls.extend(rows);
    }
    Ok(urls)
}

/// The row of a repository and branch, created pending if it is not there. **An insert refused for any reason**
/// — another instance's row, a lock, a dropped connection — is not a claim lost: the committed row is read
/// after it. `None` only when there is still no row.
pub async fn row(
    db: &Database,
    repository: i64,
    branch: &str,
    window_days: i64,
) -> Result<Option<i64>> {
    if let Some(id) = find(db, repository, branch).await? {
        return Ok(Some(id));
    }
    let created = on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "insert into t_forge_review_reading (repository_id, wanted_branch, state, window_days) values (?, ?, ?, ?)",
        ))
        .bind(repository)
        .bind(branch)
        .bind(ReviewState::Pending.wire_name())
        .bind(column_int(window_days))
        .execute(pool)
        .await
        .map(drop)
    });
    if let Err(refused) = created {
        tracing::debug!(
            repository,
            %refused,
            "change-review reading not created here; the committed row is read"
        );
    }
    find(db, repository, branch).await
}

async fn find(db: &Database, repository: i64, branch: &str) -> Result<Option<i64>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_scalar::<_, i64>(&engine.sql(
            "select id from t_forge_review_reading where repository_id = ? and wanted_branch = ?",
        ))
        .bind(repository)
        .bind(branch)
        .fetch_optional(pool)
        .await?)
    })
}

/// Claims a reading for this instance until `until`: only when no other holds it and it is due — never read, read
/// before `stale_before`, or over a window narrower than the one now asked. `true` for the one instance whose
/// update changed the row.
pub async fn claim(
    db: &Database,
    id: i64,
    now: Instant,
    until: Instant,
    stale_before: Instant,
    window_days: i64,
) -> Result<bool> {
    on!(db, |pool, engine| {
        let done = sqlx::query(&engine.sql(
            "update t_forge_review_reading set claimed_until = ?
              where id = ? and (claimed_until is null or claimed_until < ?)
                and (read_at is null or read_at < ? or window_days < ?)",
        ))
        .bind(until.offset_date_time())
        .bind(id)
        .bind(now.offset_date_time())
        .bind(stale_before.offset_date_time())
        .bind(column_int(window_days))
        .execute(pool)
        .await?;
        Ok(done.rows_affected() == 1)
    })
}

/// Lets go of a claim whose reading did not happen: the previous reading stands.
pub async fn release(db: &Database, id: i64) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(
            &engine.sql("update t_forge_review_reading set claimed_until = null where id = ?"),
        )
        .bind(id)
        .execute(pool)
        .await?;
        Ok(())
    })
}

/// Lets go of the claim of a reading whose forge is switched off, the link noted and everything else kept: the
/// checklists say the line has no data because its forge is off, and the reading kept is judged again once the
/// forge is back, by its own date.
pub async fn suspend(db: &Database, id: i64, link: &Link) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_forge_review_reading set connection_id = ?, forge_id = ?, claimed_until = null where id = ?",
        ))
        .bind(link.connection.to_string())
        .bind(&link.forge_id)
        .bind(id)
        .execute(pool)
        .await?;
        Ok(())
    })
}

/// What a reading found, as the row keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written<'a> {
    pub state: ReviewState,
    pub link: Option<&'a Link>,
    pub window_days: i64,
    pub read_at: Instant,
    /// Cut to the column's thousand characters.
    pub reason: Option<&'a str>,
    /// The evidence as stored, and its SHA-256.
    pub evidence: Option<(&'a str, &'a str)>,
}

/// Writes a reading and lets go of its claim.
pub async fn write(db: &Database, id: i64, written: &Written<'_>) -> Result<()> {
    let reason = written
        .reason
        .map(|reason| truncate_utf16(reason, REASON_LENGTH));
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_forge_review_reading set state = ?, connection_id = ?, forge_id = ?, window_days = ?, read_at = ?,
                    reason = ?, evidence = ?, evidence_sha256 = ?, claimed_until = null
              where id = ?",
        ))
        .bind(written.state.wire_name())
        .bind(written.link.map(|l| l.connection.to_string()))
        .bind(written.link.map(|l| l.forge_id.as_str()))
        .bind(column_int(written.window_days))
        .bind(written.read_at.offset_date_time())
        .bind(reason)
        .bind(written.evidence.map(|(json, _)| json))
        .bind(written.evidence.map(|(_, digest)| digest))
        .bind(id)
        .execute(pool)
        .await?;
        Ok::<_, StorageError>(())
    })
}

/// A reading as stored, for the turn's tests and the checklists' port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    pub id: i64,
    pub repository_id: i64,
    pub wanted_branch: String,
    pub state: String,
    pub connection_id: Option<String>,
    pub forge_id: Option<String>,
    pub window_days: i64,
    pub read_at: Option<Instant>,
    pub reason: Option<String>,
    pub evidence: Option<String>,
    pub evidence_sha256: Option<String>,
    pub claimed_until: Option<Instant>,
}

/// Every reading, by id.
pub async fn all(db: &Database) -> Result<Vec<Stored>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: i64,
        repository_id: i64,
        wanted_branch: String,
        state: String,
        connection_id: Option<String>,
        forge_id: Option<String>,
        window_days: i64,
        read_at: Option<time::OffsetDateTime>,
        reason: Option<String>,
        evidence: Option<String>,
        evidence_sha256: Option<String>,
        claimed_until: Option<time::OffsetDateTime>,
    }
    let rows: Vec<Row> = on!(db, |pool, engine| {
        sqlx::query_as::<_, Row>(&engine.sql(&format!(
            "select id, repository_id, wanted_branch, state, connection_id, forge_id, {} as window_days, read_at,
                    reason, evidence, evidence_sha256, claimed_until
               from t_forge_review_reading order by id",
            engine.as_bigint("window_days")
        )))
        .fetch_all(pool)
        .await?
    });
    Ok(rows
        .into_iter()
        .map(|r| Stored {
            id: r.id,
            repository_id: r.repository_id,
            wanted_branch: r.wanted_branch,
            state: r.state,
            connection_id: r.connection_id.map(|c| c.trim().to_owned()),
            forge_id: r.forge_id,
            window_days: r.window_days,
            read_at: r.read_at.map(Instant::from),
            reason: r.reason,
            evidence: r.evidence,
            evidence_sha256: r.evidence_sha256,
            claimed_until: r.claimed_until.map(Instant::from),
        })
        .collect())
}
