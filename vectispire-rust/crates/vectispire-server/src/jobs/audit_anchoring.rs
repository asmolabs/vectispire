//! The audit chain's head, stamped by an RFC 3161 time-stamping authority (TSA) on a schedule — so that even
//! someone holding the database cannot rewrite the chain, or drop its newest entries, without the stamps
//! showing it (`vectispire_domain::audit_anchor`, ARCHITECTURE.md "Anchoring the audit chain").
//!
//! **Why a TSA rather than the SIEM.** The SIEM already receives every audit event, and a SOC could in
//! principle compare. But what an auditor can check is what they hold: a SIEM's retention and its search are
//! not something the offline verifier can read, nor something the installation can hand over signed. A TSA's
//! token is — a third party's signature over the head's digest, verified against the TSA's certificate the
//! auditor pins themselves. The SIEM stays what it is for: the alarm when the chain is found broken
//! (`AUDIT_CHAIN_BROKEN`, raised by the verification route).
//!
//! **Through the pinned door** ([`crate::pinned::OutboundBinary`]): the guard asked at each request, the
//! connection pinned to the addresses it checked, no redirect, no proxy, bounded. **Verified before it is
//! stored**: the nonce sent must come back, and the token must verify against the pinned certificate
//! (`VECTISPIRE_AUDIT_TSA_CERT_FILE`) for the statement's imprint — a misconfigured or impersonated TSA is a
//! failure in the log, never a row an auditor would later find worthless.
//!
//! **A pass whose head has not moved asks for nothing**, and the anchoring writes no audit entry of its own:
//! an entry per anchor would move the head it had just stamped. Two instances may stamp the same head in the
//! same minute; the second row is a duplicate, harmless to every reader.

use crate::pinned::OutboundBinary;
use crate::state::AppState;
use std::time::Duration;
use vectispire_crypto::timestamp::{self, Stamp};
use vectispire_domain::audit_anchor;
use vectispire_domain::outbound::Policy;
use vectispire_storage::audit::{self, StoredEntry};
use vectispire_storage::audit_anchor::{self as store, NewAnchor};

/// What the refusals and the log name the destination.
pub(crate) const LABEL: &str = "Time-stamping authority";
/// A reply is a token of a few kilobytes; a TSA answering more is not answering a time-stamp request.
const MAX_REPLY_BYTES: u64 = 256 * 1024;
const TIMEOUT: Duration = Duration::from_secs(20);
/// Unset, hourly.
pub(crate) const DEFAULT_INTERVAL: Duration = Duration::from_secs(3600);
/// Below this, a TSA would be asked more often than any head could matter.
pub(crate) const MIN_INTERVAL: Duration = Duration::from_secs(60);

/// `VECTISPIRE_AUDIT_TSA_*`.
#[derive(Clone, PartialEq, Eq)]
pub struct AnchorSettings {
    /// `VECTISPIRE_AUDIT_TSA_URL`.
    pub url: String,
    /// `VECTISPIRE_AUDIT_TSA_CERT_FILE`: the TSA's certificate or its CA's, DER — what a token must chain to.
    pub trusted: Vec<Vec<u8>>,
    /// `VECTISPIRE_AUDIT_TSA_ALLOW_PRIVATE`: an internal TSA.
    pub policy: Policy,
    /// `VECTISPIRE_AUDIT_ANCHOR_INTERVAL`.
    pub interval: Duration,
}

impl std::fmt::Debug for AnchorSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnchorSettings")
            .field("url", &vectispire_domain::target::redact_url(&self.url))
            .field("pinned_certificates", &self.trusted.len())
            .field("policy", &self.policy)
            .field("interval", &self.interval)
            .finish()
    }
}

/// What one pass did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// No chained entry yet.
    Empty,
    /// The head is the one stamped last.
    Unchanged,
    Anchored(Stamp),
}

/// Why a pass stored nothing, in a sentence for the log.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Failure(pub String);

impl From<vectispire_storage::StorageError> for Failure {
    fn from(error: vectispire_storage::StorageError) -> Self {
        Self(format!(
            "the audit log could not be read or the anchor written: {error}"
        ))
    }
}

/// The job: idle without a TSA; otherwise a pass at each interval, a failure said at error level — a chain
/// that stops being anchored is a control that stopped, and the log is where an operator looks.
pub(crate) fn spawn(
    state: AppState,
    pulse: crate::maintenance::Pulse,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Some(settings) = state.egress.audit_anchoring.clone() else {
            pulse.idle();
            return;
        };
        let mut tick = tokio::time::interval(settings.interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            pulse.beat(settings.interval + TIMEOUT * 2);
            match anchor_once(&state, &settings).await {
                Ok(Outcome::Anchored(stamp)) => {
                    tracing::info!(gen_time = %stamp.gen_time, serial = %stamp.serial, "the audit chain's head was time-stamped");
                }
                Ok(_) => {}
                Err(failure) => {
                    tracing::error!(%failure, "the audit chain's head could not be time-stamped");
                }
            }
        }
    })
}

/// One pass: the chain's heads read, stamped unless already stamped, the token verified, the anchor stored.
///
/// # Errors
/// The database, the TSA (refused, unreachable, refusing), a nonce not returned, a token that does not
/// verify against the pinned certificate.
pub async fn anchor_once(state: &AppState, settings: &AnchorSettings) -> Result<Outcome, Failure> {
    let entries: Vec<_> = audit::all_in_chain_order(&state.db)
        .await?
        .iter()
        .map(StoredEntry::verifiable)
        .collect();
    let chained_entries = audit_anchor::chained(&entries);
    if chained_entries == 0 {
        return Ok(Outcome::Empty);
    }
    let heads = audit_anchor::heads(&entries);
    let statement = audit_anchor::statement(&heads, chained_entries);
    if store::latest_statement(&state.db).await?.as_deref() == Some(statement.as_str()) {
        return Ok(Outcome::Unchanged);
    }
    let imprint = audit_anchor::imprint(&statement);
    let nonce = vectispire_crypto::random_bytes(8)
        .map_err(|e| Failure(format!("no nonce could be drawn: {e}")))?;
    let reply = OutboundBinary::new(std::sync::Arc::clone(&state.egress.guard), TIMEOUT)
        .post(
            &settings.url,
            settings.policy,
            LABEL,
            (timestamp::QUERY_MEDIA_TYPE, timestamp::REPLY_MEDIA_TYPE),
            &timestamp::request(&imprint, &nonce),
            MAX_REPLY_BYTES,
        )
        .await
        .map_err(|e| Failure(e.to_string()))?;
    let token = timestamp::token_of_reply(&reply).map_err(|e| Failure(format!("{LABEL}: {e}")))?;
    let returned = timestamp::nonce_of(&token).map_err(|e| Failure(format!("{LABEL}: {e}")))?;
    if returned.as_deref() != Some(vectispire_crypto::timestamp::der::magnitude(&nonce)) {
        return Err(Failure(format!(
            "{LABEL}: the token does not carry the nonce sent — a replayed or misrouted answer, not stored."
        )));
    }
    let stamp = timestamp::verify(&token, &imprint, &settings.trusted).map_err(|e| {
        Failure(format!(
            "{LABEL}: the token does not verify against the pinned certificate: {e}"
        ))
    })?;
    store::record(
        &state.db,
        &NewAnchor {
            anchored_at: state.clock.now(),
            chained_entries,
            heads: &heads,
            statement: &statement,
            imprint: &hex::encode(imprint),
            tsa_url: &settings.url,
            gen_time: &stamp.gen_time,
            token: &token,
        },
    )
    .await?;
    Ok(Outcome::Anchored(stamp))
}

/// The stored anchors as exported — the route's and the evidence bundle's document.
///
/// # Errors
/// The database.
pub async fn document(
    db: &vectispire_storage::Database,
) -> Result<audit_anchor::AnchorsDocument, vectispire_storage::StorageError> {
    use base64::Engine as _;
    let anchors = store::all(db)
        .await?
        .into_iter()
        .map(|stored| audit_anchor::Anchor {
            id: stored.id,
            anchored_at: stored.anchored_at,
            chained_entries: u64::try_from(stored.chained_entries).unwrap_or_default(),
            heads: stored
                .heads
                .lines()
                .filter(|h| !h.is_empty())
                .map(str::to_owned)
                .collect(),
            statement: stored.statement,
            imprint: stored.imprint,
            tsa_url: vectispire_domain::target::redact_url(&stored.tsa_url).into_owned(),
            gen_time: stored.gen_time,
            token: base64::engine::general_purpose::STANDARD.encode(stored.token),
        })
        .collect();
    Ok(audit_anchor::AnchorsDocument::of(anchors))
}
