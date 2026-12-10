//! What a result's ingestion needs from outside the result, fetched **before** its transaction opens —
//! Java's `ScanIngestor.prepare`.
//!
//! End of life consults a public catalogue, one request per product on a cold cache, ten seconds each at
//! worst; made inside the transaction, those requests would hold the scan's row — the lock that fences a
//! concurrent reclaim — for as long as the catalogue took. The licence list is a setting, read here so the
//! ingestion itself ([`vectispire_domain::ingest::observe_with`]) stays a pure function.
//!
//! **Absent is not empty** (decision 0007): [`Prepared::end_of_life`] is `None` whenever the step did not
//! run — no catalogue, detection off, or any lookup that failed — and then the type is not declared
//! examined, so its issues are left as they are rather than resolved by an outage.

pub mod end_of_life;

use crate::pinned::OutboundJson;
use crate::state::AppState;
use end_of_life::EndOfLifeLookup;
use std::sync::Arc;
use vectispire_domain::catalogue::Catalogue;
use vectispire_domain::end_of_life::{
    Detection, ENABLED_SETTING, EndOfLifeFinding, WARN_DAYS_SETTING,
};
use vectispire_domain::ingest::Extra;
use vectispire_domain::instant::Instant;
use vectispire_domain::licenses::{BLOCKLIST_SETTING, Blocklist};
use vectispire_domain::scan_artifacts::ScanArtifacts;
use vectispire_storage::settings;

/// The licence list and the end-of-life findings, ready for [`vectispire_domain::ingest::observe_with`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Prepared {
    /// `None`: the step did not run, and the type is not declared.
    pub end_of_life: Option<Vec<EndOfLifeFinding>>,
    /// The configured list — empty when none is, which still examines the catalogue. Java's licence source
    /// is always wired, so ingestion always holds one.
    pub licenses: Blocklist,
}

impl Prepared {
    /// What `observe_with` reads.
    #[must_use]
    pub fn extra(&self) -> Extra<'_> {
        Extra {
            licenses: Some(&self.licenses),
            end_of_life: self.end_of_life.as_deref(),
        }
    }
}

/// Reads the three settings and looks the SBOM up on the end-of-life catalogue, through the guard
/// (`PublicOnly`) and the pinned sender. Nothing is read when the result carries no catalogue: neither type
/// would be declared.
///
/// # Errors
/// A setting that could not be read: the result is not ingested, as in Java, where reading
/// `eol_detection_enabled` is outside the step's failure handling. A failed lookup is **not** an error —
/// it is `end_of_life: None`.
pub async fn prepare(
    state: &AppState,
    lookup: &EndOfLifeLookup,
    artifacts: &ScanArtifacts,
) -> vectispire_storage::Result<Prepared> {
    if artifacts.sbom.as_ref().and_then(Catalogue::of).is_none() {
        return Ok(Prepared::default());
    }
    let read = |key| settings::get(&state.db, key);
    let licenses = Blocklist::parse(read(BLOCKLIST_SETTING).await?.as_deref().unwrap_or(""));
    let detection = Detection::from_settings(
        read(ENABLED_SETTING).await?.as_deref(),
        read(WARN_DAYS_SETTING).await?.as_deref(),
    );
    let http = OutboundJson::new(Arc::clone(&state.egress.guard));
    Ok(Prepared {
        end_of_life: end_of_life_step(detection, lookup, &http, artifacts, state.clock.now()).await,
        licenses,
    })
}

/// The end-of-life step: `Some` only when the SBOM is a catalogue, detection is on **and** every lookup
/// answered. Without any of the three nothing was observed; the third was the one Java missed — the type
/// declared before the call, and a catalogue outage returning an empty list.
pub async fn end_of_life_step(
    detection: Detection,
    lookup: &EndOfLifeLookup,
    http: &OutboundJson,
    artifacts: &ScanArtifacts,
    now: Instant,
) -> Option<Vec<EndOfLifeFinding>> {
    let catalogue = artifacts.sbom.as_ref().and_then(Catalogue::of)?;
    let Detection::On(window) = detection else {
        return None;
    };
    match lookup.findings(http, &catalogue, window, now).await {
        Ok(found) => {
            if !found.is_empty() {
                tracing::info!(cycles = found.len(), "end of life: cycles reported");
            }
            Some(found)
        }
        Err(failed) => {
            tracing::warn!(reason = %failed, "end-of-life detection failed: step skipped, backlog left as it was");
            None
        }
    }
}
