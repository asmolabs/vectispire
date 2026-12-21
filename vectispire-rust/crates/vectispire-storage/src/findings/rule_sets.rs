//! Uploaded Semgrep rule sets (`t_semgrep_rule_set`) — Java's `SemgrepRuleSetRepository`, and the
//! counts their impact is read from (`IssueRepository.countOpenByIdentifier`, the inventory's package
//! types).
//!
//! **At most one set is active, and an inactive one is `NULL`, not `false`**: the column is unique, so
//! that exactly one row can be `true`. An activation clears the active row and sets the new one in one
//! transaction — half-applied, it would leave none active and scans silently back on the bundled rule.
//! The impact a change is refused on is read again **in that transaction**, after the chosen row is
//! locked, so the loss accepted is the loss carried out.

use crate::text;
use crate::{Database, InTransaction, Result, on, within};
use std::collections::BTreeMap;
use vectispire_domain::rule_set::{AcceptedSet, ActiveSet, RuleSetSummary};
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_kernel::instant::Instant;

/// The columns a listing shows.
const SUMMARY: &str = "id, name, content_hash, rule_count, file_count, size_bytes, uploaded_by, uploaded_at, activation_note";

#[derive(sqlx::FromRow)]
struct SummaryRow {
    id: i64,
    name: String,
    content_hash: String,
    rule_count: i32,
    file_count: i32,
    size_bytes: i64,
    active: Option<i64>,
    uploaded_by: Option<String>,
    #[sqlx(try_from = "time::OffsetDateTime")]
    uploaded_at: Instant,
    activation_note: Option<String>,
}

impl From<SummaryRow> for RuleSetSummary {
    fn from(row: SummaryRow) -> Self {
        Self {
            id: row.id,
            name: row.name,
            content_hash: row.content_hash,
            rule_count: row.rule_count,
            file_count: row.file_count,
            size_bytes: row.size_bytes,
            active: row.active == Some(1),
            uploaded_by: row.uploaded_by,
            uploaded_at: row.uploaded_at,
            activation_note: row.activation_note,
        }
    }
}

/// A stored set with its rules, as the impact and the activation read it.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct StoredSet {
    pub id: i64,
    pub name: String,
    pub content_hash: String,
    /// The JSON array `files` holds; read by the domain, which says when it does not parse.
    pub files: String,
    pub activation_note: Option<String>,
}

const STORED: &str = "id, name, content_hash, files, activation_note";

/// Every set, newest first, without its rules.
pub async fn list(db: &Database) -> Result<Vec<RuleSetSummary>> {
    let rows: Vec<SummaryRow> = on!(db, |pool, engine| {
        let text = text!(
            "select {SUMMARY}, {} as active from t_semgrep_rule_set order by uploaded_at desc, id desc",
            engine.flag("is_active"),
            SUMMARY
        );
        sqlx::query_as(&engine.sql(&text)).fetch_all(pool).await?
    });
    Ok(rows.into_iter().map(Into::into).collect())
}

/// Stores an accepted upload, inactive (`NULL`): uploading never activates.
pub async fn store(
    db: &Database,
    set: &AcceptedSet,
    files_json: &str,
    uploaded_by: &str,
    now: Instant,
) -> Result<i64> {
    const INSERT: &str = "insert into t_semgrep_rule_set (name, files, content_hash, rule_count, file_count, size_bytes, is_active, uploaded_by, uploaded_at, activation_note)
         values (?, ?, ?, ?, ?, ?, null, ?, ?, null)";
    let at = now.offset_date_time();
    // The inserted id is the one statement that differs: `last_insert_id` on MySQL, `returning` on
    // PostgreSQL.
    match db.pool() {
        crate::Pool::MySql(pool) => {
            let done = sqlx::query(INSERT)
                .bind(&set.name)
                .bind(files_json)
                .bind(&set.content_hash)
                .bind(set.rule_count)
                .bind(set.file_count)
                .bind(set.size_bytes)
                .bind(uploaded_by)
                .bind(at)
                .execute(pool)
                .await?;
            i64::try_from(done.last_insert_id())
                .map_err(|_| crate::StorageError::Corrupt("a rule set id past i64".to_owned()))
        }
        crate::Pool::Postgres(pool) => {
            let sql = text!("{} returning id", crate::Engine::Postgres.sql(INSERT));
            Ok(
                sqlx::query_scalar::<_, i64>(&crate::Engine::Postgres.sql(&sql))
                    .bind(&set.name)
                    .bind(files_json)
                    .bind(&set.content_hash)
                    .bind(set.rule_count)
                    .bind(set.file_count)
                    .bind(set.size_bytes)
                    .bind(uploaded_by)
                    .bind(at)
                    .fetch_one(pool)
                    .await?,
            )
        }
    }
}

/// One set with its rules; `None` when there is no such set.
pub async fn find(db: &Database, id: i64) -> Result<Option<StoredSet>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_as(&engine.sql(&text!(
            "select {STORED} from t_semgrep_rule_set where id = ?",
            STORED
        )))
        .bind(id)
        .fetch_optional(pool)
        .await?)
    })
}

/// The active set with its rules; `None` when only the bundled rules apply.
pub async fn active(db: &Database) -> Result<Option<StoredSet>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_as(&engine.sql(&text!(
            "select {STORED} from t_semgrep_rule_set where {} = 1",
            engine.flag("is_active"),
            STORED
        )))
        .fetch_optional(pool)
        .await?)
    })
}

/// Open SAST issues counted by the rule id that produced them — the issue's identifier **is** Semgrep's
/// `check_id` (`--no-rewrite-rule-ids`).
pub async fn open_sast_by_rule(db: &Database) -> Result<BTreeMap<String, i64>> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let counted = open_sast_in(&mut (&mut transaction).into()).await?;
        transaction.commit().await?;
        Ok(counted)
    })
}

async fn open_sast_in(tx: &mut InTransaction<'_, '_>) -> Result<BTreeMap<String, i64>> {
    let rows: Vec<(String, i64)> = within!(tx, |connection, engine| {
        sqlx::query_as(&engine.sql(&text!(
            "select identifier, {} from t_issue where state = 'open' and type = 'sast' and identifier is not null
              group by identifier", engine.as_bigint("count(id)"))))
        .fetch_all(&mut *connection)
        .await?
    });
    Ok(rows.into_iter().collect())
}

/// Every package type the inventory holds (`pkg:maven/`…), whatever its target.
pub async fn purl_types(db: &Database) -> Result<Vec<String>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_scalar(
            &engine.sql("select distinct purl_type from t_component where purl_type is not null"),
        )
        .fetch_all(pool)
        .await?)
    })
}

/// The package types of one target's inventory — `ComponentRepository.distinctPurlTypesOfRepository` and
/// `…OfContainer`, the gate's coverage question, asked of that target's rows alone (the estate's answer
/// read every component row at every verdict: 1.8 s a call on Java's load-test estate). An image's are
/// the rows naming it and no repository, as [`purl_types_by_target`] keys them.
pub async fn purl_types_of(db: &Database, target: ScanTarget) -> Result<Vec<String>> {
    let sql = match target {
        ScanTarget::Repository(_) => {
            "select distinct purl_type from t_component where repo_id = ? and purl_type is not null"
        }
        ScanTarget::Container(_) => {
            "select distinct purl_type from t_component
              where repo_id is null and container_id = ? and purl_type is not null"
        }
    };
    on!(db, |pool, engine| {
        Ok(sqlx::query_scalar(&engine.sql(sql))
            .bind(target.id())
            .fetch_all(pool)
            .await?)
    })
}

/// Every package type of the inventory with its target — `ComponentRepository.distinctPurlTypesByTarget`,
/// one query for the whole estate rather than one per target. A row's repository wins over its image; a
/// row naming neither is nobody's.
pub async fn purl_types_by_target(db: &Database) -> Result<Vec<(ScanTarget, String)>> {
    let rows: Vec<(Option<i64>, Option<i64>, String)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(
            "select distinct repo_id, container_id, purl_type from t_component where purl_type is not null",
        ))
        .fetch_all(pool)
        .await?
    });
    Ok(rows
        .into_iter()
        .filter_map(|(repository, container, purl_type)| {
            let target = match (repository, container) {
                (Some(id), _) => ScanTarget::Repository(RepositoryId(id)),
                (None, Some(id)) => ScanTarget::Container(ContainerId(id)),
                (None, None) => return None,
            };
            Some((target, purl_type))
        })
        .collect())
}

/// The active set as the security overview is handed it.
pub async fn active_set(db: &Database) -> Result<Option<ActiveSet>> {
    Ok(active(db).await?.map(|set| ActiveSet {
        id: set.id,
        files: set.files,
    }))
}

/// What a change of the active set is decided on, read in its transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Standing {
    pub active: Option<StoredSet>,
    pub open_sast_by_rule: BTreeMap<String, i64>,
}

/// Activates set `id` if `decide` — handed the set, the active one and the open issues, read after the
/// set's row is locked — agrees; `None` when there is no such set. The set as activated, re-read.
pub async fn activate<T, E>(
    db: &Database,
    id: i64,
    note: Option<&str>,
    decide: impl FnOnce(&StoredSet, &Standing) -> Result<T, E>,
) -> Result<Option<Result<(StoredSet, T), E>>> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let decided = {
            let mut tx: InTransaction<'_, '_> = (&mut transaction).into();
            activate_in(&mut tx, id, note, decide).await?
        };
        if matches!(decided, Some(Ok(_))) {
            transaction.commit().await?;
        }
        Ok(decided)
    })
}

async fn activate_in<T, E>(
    tx: &mut InTransaction<'_, '_>,
    id: i64,
    note: Option<&str>,
    decide: impl FnOnce(&StoredSet, &Standing) -> Result<T, E>,
) -> Result<Option<Result<(StoredSet, T), E>>> {
    let target: Option<StoredSet> = within!(tx, |connection, engine| {
        sqlx::query_as(&engine.sql(&text!(
            "select {STORED} from t_semgrep_rule_set where id = ? for update",
            STORED
        )))
        .bind(id)
        .fetch_optional(&mut *connection)
        .await?
    });
    let Some(target) = target else {
        return Ok(None);
    };
    let standing = standing_in(tx).await?;
    let decision = match decide(&target, &standing) {
        Ok(decision) => decision,
        Err(refusal) => return Ok(Some(Err(refusal))),
    };
    deactivate_all_in(tx).await?;
    within!(tx, |connection, engine| {
        sqlx::query(&engine.sql(
            "update t_semgrep_rule_set set is_active = true, activation_note = ? where id = ?",
        ))
        .bind(note)
        .bind(id)
        .execute(&mut *connection)
        .await?;
    });
    let activated = StoredSet {
        activation_note: note.map(str::to_owned),
        ..target
    };
    Ok(Some(Ok((activated, decision))))
}

/// Returns to the bundled rules alone if `decide`, handed the active set and the open issues, agrees.
pub async fn deactivate<T, E>(
    db: &Database,
    decide: impl FnOnce(&Standing) -> Result<T, E>,
) -> Result<Result<T, E>> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let decided = {
            let mut tx: InTransaction<'_, '_> = (&mut transaction).into();
            let standing = standing_in(&mut tx).await?;
            match decide(&standing) {
                Ok(decision) => {
                    deactivate_all_in(&mut tx).await?;
                    Ok(decision)
                }
                Err(refusal) => Err(refusal),
            }
        };
        if decided.is_ok() {
            transaction.commit().await?;
        }
        Ok(decided)
    })
}

/// The active set, locked, and the open issues.
async fn standing_in(tx: &mut InTransaction<'_, '_>) -> Result<Standing> {
    let active: Option<StoredSet> = within!(tx, |connection, engine| {
        sqlx::query_as(&engine.sql(&text!(
            "select {STORED} from t_semgrep_rule_set where {} = 1 for update",
            engine.flag("is_active"),
            STORED
        )))
        .fetch_optional(&mut *connection)
        .await?
    });
    Ok(Standing {
        active,
        open_sast_by_rule: open_sast_in(tx).await?,
    })
}

async fn deactivate_all_in(tx: &mut InTransaction<'_, '_>) -> Result<()> {
    within!(tx, |connection, engine| {
        sqlx::query(
            &engine.sql("update t_semgrep_rule_set set is_active = null where is_active = true"),
        )
        .execute(&mut *connection)
        .await?;
    });
    Ok(())
}
