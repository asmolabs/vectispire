//! `t_audit_anchor` (V11): the audit chain's heads a time-stamping authority stamped, oldest first — written by
//! the anchoring job once the token is verified, read by the anchors route and the evidence bundle.

use crate::text;
use crate::{Database, Result, on};
use vectispire_kernel::instant::Instant;

/// One stored anchor; `heads` one per line, `token` the DER the TSA returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAnchor {
    pub id: i64,
    pub anchored_at: Instant,
    pub chained_entries: i64,
    pub heads: String,
    pub statement: String,
    pub imprint: String,
    pub tsa_url: String,
    pub gen_time: String,
    pub token: Vec<u8>,
}

#[derive(sqlx::FromRow)]
struct RawStoredAnchor {
    id: i64,
    #[sqlx(try_from = "time::OffsetDateTime")]
    anchored_at: Instant,
    chained_entries: i64,
    heads: String,
    statement: String,
    imprint: String,
    tsa_url: String,
    gen_time: String,
    token: Vec<u8>,
}

impl<'r, R: sqlx::Row> sqlx::FromRow<'r, R> for StoredAnchor
where
    for<'a> RawStoredAnchor: sqlx::FromRow<'a, R>,
{
    fn from_row(row: &'r R) -> std::result::Result<Self, sqlx::Error> {
        let raw = RawStoredAnchor::from_row(row)?;
        Ok(Self {
            id: raw.id,
            anchored_at: raw.anchored_at,
            chained_entries: raw.chained_entries,
            heads: raw.heads,
            statement: raw.statement,
            // `t_audit_anchor.imprint` is `char(64)`, blank-padded on PostgreSQL if shorter than 64 chars.
            imprint: raw.imprint.trim().to_owned(),
            tsa_url: raw.tsa_url,
            gen_time: raw.gen_time,
            token: raw.token,
        })
    }
}

/// What an anchor is written with.
#[derive(Debug, Clone)]
pub struct NewAnchor<'a> {
    pub anchored_at: Instant,
    pub chained_entries: u64,
    pub heads: &'a [String],
    pub statement: &'a str,
    pub imprint: &'a str,
    pub tsa_url: &'a str,
    pub gen_time: &'a str,
    pub token: &'a [u8],
}

const COLUMNS: &str =
    "id, anchored_at, chained_entries, heads, statement, imprint, tsa_url, gen_time, token";

pub async fn record(db: &Database, anchor: &NewAnchor<'_>) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "insert into t_audit_anchor (anchored_at, chained_entries, heads, statement, imprint, tsa_url, gen_time, token)
             values (?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(anchor.anchored_at.offset_date_time())
        .bind(i64::try_from(anchor.chained_entries).unwrap_or(i64::MAX))
        .bind(anchor.heads.join("\n"))
        .bind(anchor.statement)
        .bind(anchor.imprint)
        .bind(anchor.tsa_url)
        .bind(anchor.gen_time)
        .bind(anchor.token)
        .execute(pool)
        .await?;
        Ok(())
    })
}

/// Every anchor, oldest first.
pub async fn all(db: &Database) -> Result<Vec<StoredAnchor>> {
    on!(db, |pool, engine| {
        let sql = text!(
            "select {COLUMNS} from t_audit_anchor order by id asc",
            COLUMNS
        );
        Ok(sqlx::query_as::<_, StoredAnchor>(&engine.sql(&sql))
            .fetch_all(pool)
            .await?)
    })
}

/// The statement stamped last — a pass whose head has not moved since asks for nothing.
pub async fn latest_statement(db: &Database) -> Result<Option<String>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_scalar::<_, String>(
            &engine.sql("select statement from t_audit_anchor order by id desc limit 1"),
        )
        .fetch_optional(pool)
        .await?)
    })
}
