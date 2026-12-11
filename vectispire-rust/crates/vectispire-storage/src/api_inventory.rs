//! A repository's discovered API surface as its screen reads it, and its purge — Java's
//! `ApiEndpointRepository` and `ApiContractRepository` as `ApiInventoryService` asks them. What a scan writes
//! there is `inventory::apis_in`'s.

use crate::{Database, Result, on};
use vectispire_domain::api_inventory::{ContractView, StoredEndpoint};
use vectispire_kernel::ids::RepositoryId;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

#[derive(sqlx::FromRow)]
struct EndpointRow {
    id: i64,
    scan_id: i64,
    repository_id: Option<i64>,
    http_method: String,
    path: String,
    auth_required: i64,
    auth_type: Option<String>,
    visibility: String,
    file_path: Option<String>,
    line_number: Option<i32>,
    framework: Option<String>,
    operation_id: Option<String>,
    summary: Option<String>,
    tags: Option<String>,
    created_at: time::OffsetDateTime,
}

#[derive(sqlx::FromRow)]
struct ContractRow {
    id: i64,
    repository_id: i64,
    scan_id: Option<i64>,
    contract_path: String,
    format: Option<String>,
    title: Option<String>,
    version: Option<String>,
    endpoints_count: i32,
    created_at: time::OffsetDateTime,
}

/// Whether the repository is filed — a purge or a read of an absent one is a 404, not an empty answer.
pub async fn repository_exists(db: &Database, repository: RepositoryId) -> Result<bool> {
    let found: Option<i64> = on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql("select id from t_repository where id = ?"))
            .bind(repository.0)
            .fetch_optional(pool)
            .await?
    });
    Ok(found.is_some())
}

/// The repository's endpoints, every scan's rows that are left, by path then id — the order
/// `findByRepositoryIdOrderByPathAsc` reads them in, the id making ties stable.
pub async fn endpoints(db: &Database, repository: RepositoryId) -> Result<Vec<StoredEndpoint>> {
    let rows: Vec<EndpointRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "select id, scan_id, repository_id, http_method, path, {} as auth_required, auth_type, visibility,
                    file_path, line_number, framework, operation_id, summary, tags, created_at
               from t_api_endpoint where repository_id = ? order by path, id",
            engine.flag("auth_required")
        )))
        .bind(repository.0)
        .fetch_all(pool)
        .await?
    });
    Ok(rows
        .into_iter()
        .map(|row| StoredEndpoint {
            id: row.id,
            scan_id: row.scan_id,
            repository_id: row.repository_id,
            http_method: row.http_method,
            path: row.path,
            auth_required: crate::flag(row.auth_required),
            auth_type: row.auth_type,
            visibility: Lenient::read(row.visibility),
            file_path: row.file_path,
            line_number: row.line_number,
            framework: row.framework,
            operation_id: row.operation_id,
            summary: row.summary,
            tags: row.tags,
            created_at: Instant::from(row.created_at),
        })
        .collect())
}

/// The repository's declared contracts, newest first.
pub async fn contracts(db: &Database, repository: RepositoryId) -> Result<Vec<ContractView>> {
    let rows: Vec<ContractRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(
            "select id, repository_id, scan_id, contract_path, format, title, version, endpoints_count, created_at
               from t_api_contract where repository_id = ? order by created_at desc, id desc",
        ))
        .bind(repository.0)
        .fetch_all(pool)
        .await?
    });
    Ok(rows
        .into_iter()
        .map(|row| ContractView {
            id: row.id,
            repository_id: row.repository_id,
            scan_id: row.scan_id,
            contract_path: row.contract_path,
            format: row.format,
            title: row.title,
            version: row.version,
            endpoints_count: row.endpoints_count,
            created_at: Instant::from(row.created_at),
        })
        .collect())
}

/// Deletes the repository's endpoints and contracts, in one transaction — `clearForRepository`. The next
/// scan whose discovery runs writes them again.
pub async fn clear(db: &Database, repository: RepositoryId) -> Result<()> {
    on!(db, |pool, engine| {
        let mut tx = pool.begin().await?;
        for table in ["t_api_endpoint", "t_api_contract"] {
            sqlx::query(&engine.sql(&format!("delete from {table} where repository_id = ?")))
                .bind(repository.0)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
    });
    Ok(())
}
