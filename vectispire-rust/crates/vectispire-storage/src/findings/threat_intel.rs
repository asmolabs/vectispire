//! What a scan's vulnerabilities are enriched with, read from the stored feeds — Java's
//! `EnrichmentService` over `t_epss_score` (FIRST's EPSS file, by generation) and `t_threat_intel_feed`
//! (CISA's KEV catalogue). **Read before the scan's transaction opens**, as Java's `prepare` reads it.
//!
//! A feed never synchronised gives nothing — never a zero: a missing score must not read as "not
//! likely exploited", and a missing catalogue must not read as "exploited by nobody".

use crate::text;
use crate::{Database, Result, on};
use std::collections::{BTreeMap, BTreeSet};
use vectispire_kernel::text::java_trim;

const BATCH: usize = 500;

/// The scores and the exploited identifiers, **keyed as the scan spelled each identifier**: the
/// ingestion matches on its own spelling, and the feeds are stored upper case.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Found {
    pub epss_scores: BTreeMap<String, f64>,
    pub exploited: BTreeSet<String>,
}

fn normalised(identifier: &str) -> String {
    java_trim(identifier).to_uppercase()
}

/// The stored scores and the KEV flags for these identifiers.
pub async fn enrichment(db: &Database, identifiers: &[String]) -> Result<Found> {
    let mut spellings: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for identifier in identifiers {
        spellings
            .entry(normalised(identifier))
            .or_default()
            .push(identifier);
    }
    let mut found = Found::default();

    match epss_generation(db).await? {
        Some(generation) => {
            // Only what can be a CVE: a secret's rule id would be asked for no answer.
            let wanted: Vec<&String> = spellings
                .keys()
                .filter(|id| id.starts_with("CVE-"))
                .collect();
            for batch in wanted.chunks(BATCH) {
                for (cve, score) in epss_scores(db, generation, batch).await? {
                    for spelling in spellings.get(&cve).into_iter().flatten() {
                        found.epss_scores.insert((*spelling).to_owned(), score);
                    }
                }
            }
        }
        None => tracing::warn!(
            "EPSS scores never synchronised: no finding of this scan gets a score, and none reads as zero."
        ),
    }

    if kev_synchronised(db).await? {
        let lower: Vec<String> = spellings.keys().map(|id| id.to_lowercase()).collect();
        for batch in lower.chunks(BATCH) {
            for stored in exploited_among(db, batch).await? {
                for spelling in spellings.get(&stored.to_uppercase()).into_iter().flatten() {
                    found.exploited.insert((*spelling).to_owned());
                }
            }
        }
    } else {
        tracing::warn!(
            "KEV catalogue never synchronised: no finding of this scan can be marked as actively exploited."
        );
    }
    Ok(found)
}

async fn epss_generation(db: &Database) -> Result<Option<i64>> {
    on!(db, |pool, engine| {
        let generation: Option<Option<i64>> = sqlx::query_scalar(
            &engine.sql("select epss_generation from t_threat_intel_sync where id = 1"),
        )
        .fetch_optional(pool)
        .await?;
        Ok(generation.flatten())
    })
}

async fn kev_synchronised(db: &Database) -> Result<bool> {
    on!(db, |pool, engine| {
        let synced: Option<i64> = sqlx::query_scalar(&engine.sql(
            "select count(*) from t_threat_intel_sync where id = 1 and last_synced_at is not null",
        ))
        .fetch_optional(pool)
        .await?;
        Ok(synced.unwrap_or(0) > 0)
    })
}

async fn epss_scores(
    db: &Database,
    generation: i64,
    ids: &[&String],
) -> Result<Vec<(String, f64)>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let text = text!(
        "select cve_id, score from t_epss_score where generation = ? and cve_id in ({})",
        crate::marks(ids.len())
    );
    on!(db, |pool, engine| {
        let sql = engine.sql(&text);
        let mut query = sqlx::query_as::<_, (String, f64)>(&sql).bind(generation);
        for id in ids {
            query = query.bind(id.as_str());
        }
        Ok(query.fetch_all(pool).await?)
    })
}

async fn exploited_among(db: &Database, lower_case_ids: &[String]) -> Result<Vec<String>> {
    if lower_case_ids.is_empty() {
        return Ok(Vec::new());
    }
    let placeholders = crate::marks(lower_case_ids.len());
    on!(db, |pool, engine| {
        let text = text!(
            "select cve_id from t_threat_intel_feed where {} = 1 and lower(cve_id) in ({placeholders})",
            engine.flag("is_kev"),
            placeholders
        );
        let sql = engine.sql(&text);
        let mut query = sqlx::query_scalar::<_, String>(&sql);
        for id in lower_case_ids {
            query = query.bind(id.as_str());
        }
        Ok(query.fetch_all(pool).await?)
    })
}
