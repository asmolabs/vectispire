//! The repositories' filings as the duplicates' grouping reads them — every row's URL as stored, its
//! branch and its sub-path. The grouping and the visibility are the caller's.

use crate::{Database, Result, on};
use vectispire_domain::duplicates::Filing;

#[derive(sqlx::FromRow)]
struct FilingRow {
    id: i64,
    url: String,
    branch: String,
    sub_path: Option<String>,
}

/// Every repository's filing, by id.
pub async fn filings(db: &Database) -> Result<Vec<Filing>> {
    let rows: Vec<FilingRow> = on!(db, |pool, _engine| {
        sqlx::query_as("select id, url, branch, sub_path from t_repository order by id")
            .fetch_all(pool)
            .await?
    });
    Ok(rows
        .into_iter()
        .map(|row| Filing {
            id: row.id,
            url: row.url,
            branch: row.branch,
            sub_path: row.sub_path,
        })
        .collect())
}
