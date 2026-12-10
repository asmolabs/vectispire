//! The declared sources as the platform governor administers them (`t_sarif_source`) — Java's
//! `SarifSourceService`'s writes. The imports read the same rows through [`crate::imports::source_for_key`].

use crate::{Database, Engine, Result, StorageError, flag, on};
use vectispire_domain::imports::source::{DeclaredSource, SourceKind, SourceScope};
use vectispire_domain::instant::Instant;
use vectispire_domain::sarif_sources::{Declaration, SarifSourceView};

#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    slug: String,
    name: String,
    api_key_id: String,
    api_key_name: Option<String>,
    project_id: Option<i64>,
    repository_id: Option<i64>,
    tools: String,
    kinds: String,
    enabled: i64,
    created_at: time::OffsetDateTime,
    created_by: String,
}

impl TryFrom<Row> for SarifSourceView {
    type Error = StorageError;

    fn try_from(row: Row) -> Result<Self> {
        Ok(Self {
            // `char(36)`: blank-padded on PostgreSQL.
            api_key_id: uuid::Uuid::parse_str(row.api_key_id.trim()).map_err(|_| {
                StorageError::Corrupt(format!(
                    "source {} names the key {:?}",
                    row.id, row.api_key_id
                ))
            })?,
            id: row.id,
            slug: row.slug,
            name: row.name,
            api_key_name: row.api_key_name,
            project_id: row.project_id,
            repository_id: row.repository_id,
            tools: DeclaredSource::tools_of(&row.tools),
            kinds: SourceKind::from_stored(&row.kinds),
            enabled: flag(row.enabled),
            created_at: row.created_at.into(),
            created_by: row.created_by,
        })
    }
}

fn select(engine: Engine, tail: &str) -> crate::Sql<'static> {
    let sql = format!(
        "select s.id, s.slug, s.name, s.api_key_id, k.name as api_key_name, s.project_id, s.repository_id,
                s.tools, s.kinds, {} as enabled, s.created_at, s.created_by
           from t_sarif_source s left join t_api_key k on k.id = s.api_key_id {tail}",
        engine.flag("s.enabled"),
    );
    engine.sql(&sql).into_owned()
}

/// Every source by slug, each with its key's name — `None` once the key is revoked.
pub async fn list(db: &Database) -> Result<Vec<SarifSourceView>> {
    let rows: Vec<Row> = on!(db, |pool, engine| {
        sqlx::query_as::<_, Row>(&select(engine, "order by s.slug asc"))
            .fetch_all(pool)
            .await?
    });
    rows.into_iter().map(SarifSourceView::try_from).collect()
}

pub async fn find(db: &Database, id: i64) -> Result<Option<SarifSourceView>> {
    let row: Option<Row> = on!(db, |pool, engine| {
        sqlx::query_as::<_, Row>(&select(engine, "where s.id = ?"))
            .bind(id)
            .fetch_optional(pool)
            .await?
    });
    row.map(SarifSourceView::try_from).transpose()
}

/// Why a declaration was not written: what it names is taken — 409, nothing malformed in the request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Taken {
    #[error("A SARIF source \"{0}\" is already declared.")]
    Slug(String),
    #[error("This key is already declared for another source: one key, one source.")]
    Key,
}

const INSERT: &str = "insert into t_sarif_source (slug, name, api_key_id, project_id, repository_id, tools, kinds, enabled, created_at, created_by)
     values (?, ?, ?, ?, ?, ?, ?, true, ?, ?)";

/// Declares a source, enabled; its id — or what is taken. The two checks and the insert share a
/// transaction; the unique keys hold in a race.
pub async fn declare(
    db: &Database,
    declaration: &Declaration,
    created_by: &str,
    now: Instant,
) -> Result<Result<i64, Taken>> {
    let (project, repository) = match declaration.scope {
        SourceScope::Project(project) => (Some(project), None),
        SourceScope::Repository(repository) => (None, Some(repository.0)),
        SourceScope::Nowhere => (None, None),
    };
    let tools = declaration.tools.join(",");
    let kinds = declaration.stored_kinds();
    let key = declaration.api_key_id.to_string();
    macro_rules! bound {
        ($query:expr) => {
            $query
                .bind(&declaration.slug)
                .bind(&declaration.name)
                .bind(&key)
                .bind(project)
                .bind(repository)
                .bind(&tools)
                .bind(&kinds)
                .bind(now.offset_date_time())
                .bind(created_by)
        };
    }
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        let count = |column: &str| {
            format!(
                "select {} from t_sarif_source where {column} = ?",
                engine.as_bigint("count(*)")
            )
        };
        let slugs: i64 = sqlx::query_scalar(&engine.sql(&count("slug")))
            .bind(&declaration.slug)
            .fetch_one(&mut *transaction)
            .await?;
        if slugs > 0 {
            return Ok(Err(Taken::Slug(declaration.slug.clone())));
        }
        let keys: i64 = sqlx::query_scalar(&engine.sql(&count("api_key_id")))
            .bind(&key)
            .fetch_one(&mut *transaction)
            .await?;
        if keys > 0 {
            return Ok(Err(Taken::Key));
        }
        let id: i64 = match engine {
            Engine::MySql => {
                bound!(sqlx::query(INSERT))
                    .execute(&mut *transaction)
                    .await?;
                sqlx::query_scalar("select cast(last_insert_id() as signed)")
                    .fetch_one(&mut *transaction)
                    .await?
            }
            Engine::Postgres => {
                let text = format!("{} returning id", engine.sql(INSERT));
                bound!(sqlx::query_scalar(sqlx::AssertSqlSafe(text)))
                    .fetch_one(&mut *transaction)
                    .await?
            }
        };
        transaction.commit().await?;
        Ok(Ok(id))
    })
}

/// Suspends or resumes a source under its row's lock; `Some(changed)` when it exists.
pub async fn set_enabled(db: &Database, id: i64, enabled: bool) -> Result<Option<bool>> {
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        let text = format!(
            "select {} from t_sarif_source where id = ? for update",
            engine.flag("enabled")
        );
        let held: Option<i64> = sqlx::query_scalar(&engine.sql(&text))
            .bind(id)
            .fetch_optional(&mut *transaction)
            .await?;
        let Some(held) = held else {
            return Ok(None);
        };
        let changed = flag(held) != enabled;
        if changed {
            sqlx::query(&engine.sql("update t_sarif_source set enabled = ? where id = ?"))
                .bind(enabled)
                .bind(id)
                .execute(&mut *transaction)
                .await?;
        }
        transaction.commit().await?;
        Ok(Some(changed))
    })
}

/// Removes a declaration: its key imports nothing any more. The issues it imported stay, and keep its
/// slug as their provenance.
pub async fn delete(db: &Database, id: i64) -> Result<bool> {
    on!(db, |pool, engine| {
        let done = sqlx::query(&engine.sql("delete from t_sarif_source where id = ?"))
            .bind(id)
            .execute(pool)
            .await?;
        Ok(done.rows_affected() > 0)
    })
}

/// A project's own name, for the declaration's audit entry; `None` when there is no such project.
pub async fn project_name(db: &Database, id: i64) -> Result<Option<String>> {
    on!(db, |pool, engine| {
        Ok(
            sqlx::query_scalar(&engine.sql("select name from t_project where id = ?"))
                .bind(id)
                .fetch_optional(pool)
                .await?,
        )
    })
}
