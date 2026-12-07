//! The threat feeds synchronised — CISA's KEV catalogue, then FIRST's EPSS file — on a lead's demand, each
//! audited once it has committed (Java's `ThreatIntelFeedService.syncThreatIntel` and `EpssFeed.sync`).
//!
//! **Fetched through the outbound door**: the guard asks before every hop whether the deployment's policy
//! lets the URL reach where it resolves, the connection is pinned to what it checked, a redirect is followed
//! once and only to the same origin (the EPSS file's), and the answer is bounded — 32 MiB for the catalogue,
//! 64 MiB for the archive. **No transaction is open while a feed is fetched.**
//!
//! **The one way in.** Both screens' routes come through [`sync`], so the same outbound call and the same
//! re-evaluation of the backlog leave the same two audit entries whichever screen asked.
//!
//! **A property of the deployment, not a setting of the screen**: the URLs and whether each may reach the
//! private network are the operator's environment (`VECTISPIRE_KEV_URL`, `VECTISPIRE_KEV_ALLOW_PRIVATE`,
//! `VECTISPIRE_EPSS_URL`, `VECTISPIRE_EPSS_ALLOW_PRIVATE`, Java's names) — from the settings screen they
//! would let an administrator's session point an outbound call at the database host.

use crate::pinned::{OutboundDownload, OutboundJson};
use crate::send::SendError;
use crate::state::AppState;
use std::time::Duration;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::outbound::Policy;
use vectispire_domain::threat_intel::{
    Against, EPSS_DEFAULT_URL, EpssFeedStatus, EpssFile, EpssOutcome, KevCatalog, Origin,
    ThreatIntelStatus, UnreadableFeed, against, describe_epss, describe_kev, require_comparable,
    truncated,
};
use vectispire_storage::audit::Record;
use vectispire_storage::threat_feeds as store;

/// CISA's own catalogue.
pub const KEV_DEFAULT_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
/// The catalogue's ceiling: a decade of growth, not an open door.
pub const KEV_MAX_BYTES: u64 = 32 * 1024 * 1024;
/// The archive's ceiling: twenty times today's.
pub const EPSS_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// Each read's timeout for the archive: a few megabytes over a slow link to a mirror, once a day.
pub const EPSS_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a synchronisation holds the EPSS feed.
const LEASE: vectispire_domain::instant::Duration =
    vectispire_domain::instant::Duration::minutes(30);

/// Where each feed is read from, and how far it may reach.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedSources {
    pub kev_url: String,
    pub kev_policy: Policy,
    pub epss_url: String,
    pub epss_policy: Policy,
}

impl Default for FeedSources {
    fn default() -> Self {
        Self {
            kev_url: KEV_DEFAULT_URL.to_owned(),
            kev_policy: Policy::PublicOnly,
            epss_url: EPSS_DEFAULT_URL.to_owned(),
            epss_policy: Policy::PublicOnly,
        }
    }
}

/// A switch that is neither `true` nor `false`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0} must be true or false.")]
pub struct UnreadableSwitch(pub &'static str);

impl FeedSources {
    /// From the environment through `lookup`: a blank URL reads the publisher's own; a mirror may reach the
    /// private network only when its switch says so — link-local stays refused whatever it says.
    ///
    /// # Errors
    /// A switch that is neither `true` nor `false`: the start stops rather than guess.
    pub fn from_lookup(lookup: &dyn Fn(&str) -> Option<String>) -> Result<Self, UnreadableSwitch> {
        let url = |name: &str, default: &str| {
            lookup(name)
                .map(|v| vectispire_domain::text::java_trim(&v).to_owned())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| default.to_owned())
        };
        let policy = |name: &'static str| -> Result<Policy, UnreadableSwitch> {
            match lookup(name)
                .map(|v| vectispire_domain::text::java_trim(&v).to_lowercase())
                .as_deref()
            {
                None | Some("" | "false") => Ok(Policy::PublicOnly),
                Some("true") => Ok(Policy::InternalAllowed),
                Some(_) => Err(UnreadableSwitch(name)),
            }
        };
        Ok(Self {
            kev_url: url("VECTISPIRE_KEV_URL", KEV_DEFAULT_URL),
            kev_policy: policy("VECTISPIRE_KEV_ALLOW_PRIVATE")?,
            epss_url: url("VECTISPIRE_EPSS_URL", EPSS_DEFAULT_URL),
            epss_policy: policy("VECTISPIRE_EPSS_ALLOW_PRIVATE")?,
        })
    }

    /// [`Self::from_lookup`] over the process's environment.
    ///
    /// # Errors
    /// As [`Self::from_lookup`].
    pub fn from_env() -> Result<Self, UnreadableSwitch> {
        Self::from_lookup(&|name| std::env::var(name).ok())
    }
}

/// A failure as its reason reads in the status and the audit entry.
fn reason(error: &SendError) -> String {
    error.to_string()
}

/// The catalogue fetched whole, or why not.
async fn fetch_kev(state: &AppState) -> Result<KevCatalog, String> {
    let sources = &state.threat_feeds;
    let json = OutboundJson::new(std::sync::Arc::clone(&state.outbound));
    let document = json
        .get_bounded(
            &sources.kev_url,
            sources.kev_policy,
            "KEV catalogue",
            KEV_MAX_BYTES,
        )
        .await
        .map_err(|e| reason(&e))?
        // A mirror that lost the file has not published an empty catalogue.
        .ok_or_else(|| "the catalogue was not found at the configured address".to_owned())?;
    let tree = vectispire_domain::json_tree::JsonNode::read(&document.to_string())
        .map_err(|_| "the answer is not JSON".to_owned())?;
    KevCatalog::parse(&tree).map_err(|UnreadableFeed(reason)| reason)
}

/// The catalogue synchronised: fetched outside any transaction, stored in one, then the backlog
/// re-evaluated a page per transaction — a page that fails is logged and the next synchronisation walks
/// the backlog again: the flags are compared, not toggled.
async fn synchronize_kev(state: &AppState) -> ThreatIntelStatus {
    let attempted = state.clock.now();
    let outcome = match fetch_kev(state).await {
        Err(why) => {
            tracing::warn!(url = %state.threat_feeds.kev_url, reason = %why, "KEV catalogue not synchronised");
            store::kev_failed(&state.db, attempted, &truncated(&why), state.clock.now()).await
        }
        Ok(catalog) => store::kev_apply(&state.db, &catalog, attempted, state.clock.now()).await,
    };
    let mut status = match outcome {
        Ok(status) => status,
        Err(error) => {
            tracing::error!(%error, "the KEV catalogue's state could not be written");
            let mut failed = ThreatIntelStatus::never();
            failed.status = vectispire_domain::threat_intel::FeedState::Failed;
            failed.last_error = Some("the catalogue's state could not be written".to_owned());
            return failed;
        }
    };
    if status.status != vectispire_domain::threat_intel::FeedState::Synced {
        return status;
    }
    let mut after = 0;
    let mut updated = 0;
    loop {
        match store::kev_reevaluate_page(&state.db, after, state.clock.now()).await {
            Ok(page) => {
                updated += page.updated;
                if page.read < store::BACKLOG_PAGE {
                    break;
                }
                after = page.last;
            }
            Err(error) => {
                tracing::warn!(%error, "KEV catalogue applied, but the open issues were not all re-evaluated");
                break;
            }
        }
    }
    status.backlog_updated_count = updated;
    status
}

/// The EPSS file synchronised under a claim: fetched whole before anything is written, read, judged
/// against the file in use, written a batch at a time under a new generation, counted back, then put in
/// use — or the attempt recorded as failed and its rows discarded.
async fn synchronize_epss(state: &AppState) -> (EpssOutcome, EpssFeedStatus) {
    let generation = loop {
        let candidate: i64 = rand_generation();
        if candidate > 0 {
            break candidate;
        }
    };
    let now = state.clock.now();
    let claimed = match store::epss_claim(&state.db, generation, now, now + LEASE).await {
        Ok(claimed) => claimed,
        Err(error) => {
            tracing::error!(%error, "the EPSS feed could not be claimed");
            return (
                EpssOutcome::Failed("the feed could not be claimed".to_owned()),
                epss_status(state).await,
            );
        }
    };
    let Some(in_use) = claimed else {
        return (EpssOutcome::Busy, epss_status(state).await);
    };
    match run_epss(state, generation, &in_use).await {
        Ok(EpssApplied::Unchanged) => (EpssOutcome::Unchanged, epss_status(state).await),
        Ok(EpssApplied::Applied(rescored)) => {
            // N-2, not the generation just replaced: a reader that read the row before the switch is still
            // reading that one.
            if let Some(previous) = in_use.previous.filter(|p| Some(*p) != in_use.generation)
                && let Err(error) = store::epss_discard(&state.db, previous).await
            {
                tracing::warn!(%error, generation = previous, "EPSS generation not discarded");
            }
            let mut status = epss_status(state).await;
            status.backlog_updated_count = rescored;
            (EpssOutcome::Applied, status)
        }
        Err(why) => {
            let why = truncated(&why);
            tracing::warn!(url = %state.threat_feeds.epss_url, reason = %why, "EPSS file not synchronised");
            match store::epss_fail(&state.db, generation, &why).await {
                Ok(false) => tracing::warn!(
                    "EPSS synchronisation had lost its claim; the failure is left to the one that holds it."
                ),
                Err(error) => tracing::warn!(%error, "the EPSS failure could not be recorded"),
                Ok(true) => {}
            }
            if let Err(error) = store::epss_discard(&state.db, generation).await {
                tracing::warn!(%error, generation, "EPSS generation not discarded");
            }
            (EpssOutcome::Failed(why), epss_status(state).await)
        }
    }
}

enum EpssApplied {
    Unchanged,
    Applied(i64),
}

async fn run_epss(
    state: &AppState,
    generation: i64,
    in_use: &store::InUse,
) -> Result<EpssApplied, String> {
    let storage = |e: vectispire_storage::StorageError| e.to_string();
    let keep: Vec<i64> = [Some(generation), in_use.generation, in_use.previous]
        .into_iter()
        .flatten()
        .collect();
    store::epss_discard_all_but(&state.db, &keep)
        .await
        .map_err(storage)?;
    let sources = &state.threat_feeds;
    let download = OutboundDownload::new(std::sync::Arc::clone(&state.outbound), EPSS_TIMEOUT);
    let bytes = download
        .get(
            &sources.epss_url,
            sources.epss_policy,
            "EPSS file",
            EPSS_MAX_BYTES,
        )
        .await
        .map_err(|e| reason(&e))?
        .ok_or_else(|| "the file was not found at the configured address".to_owned())?;
    let file = tokio::task::spawn_blocking(move || EpssFile::read(&bytes))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|UnreadableFeed(reason)| reason)?;
    let used = in_use
        .generation
        .and(in_use.model_version.as_deref().zip(in_use.score_date));
    if against(&file.header, used).map_err(|UnreadableFeed(reason)| reason)? == Against::Same {
        if !store::epss_confirm(&state.db, generation, state.clock.now())
            .await
            .map_err(storage)?
        {
            return Err(
                "the claim on the EPSS feed ran out before the file was confirmed".to_owned(),
            );
        }
        return Ok(EpssApplied::Unchanged);
    }
    if in_use.generation.is_some() {
        require_comparable(in_use.count, file.scores.len())
            .map_err(|UnreadableFeed(reason)| reason)?;
    }
    for batch in file.scores.chunks(store::WRITE_BATCH) {
        store::epss_insert(&state.db, generation, batch)
            .await
            .map_err(storage)?;
    }
    let rows = i64::try_from(file.scores.len()).unwrap_or(i64::MAX);
    let written = store::epss_count(&state.db, generation)
        .await
        .map_err(storage)?;
    if written != rows {
        return Err(format!(
            "the file carries {rows} scores and {written} were stored: its rows were removed while it was written, \
             by a synchronisation that took over an expired claim"
        ));
    }
    let applied = store::epss_apply(
        &state.db,
        generation,
        in_use.generation,
        state.clock.now(),
        &file.header.model_version,
        file.header.score_date,
        rows,
    )
    .await
    .map_err(storage)?;
    if !applied {
        return Err("the claim on the EPSS feed ran out before the file was applied".to_owned());
    }
    // Applied: what follows cannot un-apply it, and a failure is left to the next synchronisation.
    let rescored = match store::epss_rescore(&state.db, generation).await {
        Ok(count) => count,
        Err(error) => {
            tracing::warn!(%error, "EPSS file applied, but the open issues were not all re-scored");
            0
        }
    };
    tracing::info!(
        model = %file.header.model_version,
        date = %file.header.score_date.java_string(),
        scored = rows,
        rescored,
        "EPSS file synchronised"
    );
    Ok(EpssApplied::Applied(rescored))
}

/// A generation: random and positive, so two instances never write under the same one.
fn rand_generation() -> i64 {
    let bytes = uuid::Uuid::new_v4().into_bytes();
    let mut half = [0_u8; 8];
    half.copy_from_slice(&bytes[..8]);
    i64::from_le_bytes(half) & i64::MAX
}

async fn epss_status(state: &AppState) -> EpssFeedStatus {
    match store::status(&state.db, state.clock.now()).await {
        Ok(status) => status.epss,
        Err(error) => {
            tracing::error!(%error, "the EPSS feed's state could not be read");
            EpssFeedStatus::never()
        }
    }
}

/// Both feeds synchronised on a lead's demand, one audit entry each, written after each has committed —
/// the outbound call was made either way, so a failed attempt is audited as one.
pub async fn sync(
    state: &AppState,
    record: impl Fn(String) -> Record,
    origin: Origin,
) -> ThreatIntelStatus {
    let kev = synchronize_kev(state).await;
    state.audit(record(describe_kev(&kev, origin))).await;
    let (outcome, epss) = synchronize_epss(state).await;
    state
        .audit(record(describe_epss(&outcome, &epss, origin)))
        .await;
    ThreatIntelStatus { epss, ..kev }
}

/// The audit record of a synchronisation, for a caller with no account.
#[must_use]
pub fn scheduled_record(description: String) -> Record {
    Record::new(
        AuditOperation::ThreatIntelSynced,
        "threat_intel",
        description,
    )
    .by("system")
}
