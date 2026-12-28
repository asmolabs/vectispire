//! Fetching the upstream rule catalogue, on an operator's instruction — Java's `RuleCatalogueFetcher`.
//!
//! **Through the outbound door, as an archive.** Java cloned with JGit, which opens its own connections; here
//! every outbound request goes through the guard and the pinned sender ([`crate::pinned::OutboundDownload`]):
//! the destination checked against the deployment's policy and Vectispire's own endpoints, the connection
//! pinned to the addresses checked, no redirect, bounded in time and size. The host serves the head of `main`
//! as `git archive` writes it, and the commit it was cut from is read from the archive itself
//! ([`vectispire_domain::rule_catalogue::archive`]).
//!
//! **The URL is a constant, not a setting.** An operator-supplied URL would be a request this server makes
//! to an address a caller chose — the hole the guard exists to close — and decision 0006 names exactly one
//! source anyway. Only a test hands the state another one ([`crate::state::Builder::rule_catalogue`]).
//!
//! **The head of `main`, and the commit it resolved to.** The upstream publishes no tags; two fetches can
//! bring different rules. What keeps a scan explainable is the resolved commit, recorded in the set's name
//! and the audit entry.
//!
//! **The preview is kept ten minutes, one fetch at a time**: a screen refresh, or a reader asking in a loop,
//! would otherwise cost a download and an inflation each. The import does not use it: it fetches again and
//! compares the licence's digest, so the terms accepted are always the ones fetched at that moment.

use crate::pinned::OutboundDownload;
use crate::state::AppState;
use std::time::Duration;
use vectispire_domain::outbound::Policy;
use vectispire_domain::rule_catalogue::CataloguePreviewExt;
use vectispire_domain::rule_catalogue::{
    self as catalogue, CataloguePreview, Contents, FetchFailure, UPSTREAM,
};
use vectispire_kernel::instant::Instant;

/// The head of `main`, as the host's archive service cuts it. Not `github.com/…/archive/…`: that answers with
/// a redirect to this host, another origin, which the door refuses rather than follows.
pub(crate) const UPSTREAM_ARCHIVE: &str =
    "https://codeload.github.com/opengrep/opengrep-rules/tar.gz/refs/heads/main";

/// The archive's ceiling: a few megabytes today, an open door never.
pub(crate) const MAX_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;

/// Each read's timeout; the whole download gets twice it. Java's clone had five minutes.
pub(crate) const TIMEOUT: Duration = Duration::from_secs(60);

/// How long a preview answers for itself before the upstream is asked again.
const PREVIEW_LIFETIME: vectispire_kernel::instant::Duration =
    vectispire_kernel::instant::Duration::minutes(10);

/// What a refusal or a log line calls the destination.
const LABEL: &str = "The rule catalogue";

/// Where the archive is read from and how far it may reach.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogueSource {
    pub url: String,
    pub policy: Policy,
}

impl Default for CatalogueSource {
    fn default() -> Self {
        Self {
            url: UPSTREAM_ARCHIVE.to_owned(),
            policy: Policy::PublicOnly,
        }
    }
}

/// What one fetch brought.
#[derive(Debug, Clone)]
pub(crate) struct Fetched {
    pub commit: String,
    pub contents: Contents,
    /// What the operator's acceptance is bound to.
    pub licence_sha256: String,
}

/// The source, and the preview it last answered.
#[derive(Debug, Default)]
pub struct RuleCatalogue {
    source: CatalogueSource,
    /// Held across the fetch it guards: one preview fetch at a time, the others wait for its answer.
    preview: tokio::sync::Mutex<Option<(Instant, CataloguePreview)>>,
}

impl RuleCatalogue {
    #[must_use]
    pub(crate) fn new(source: CatalogueSource) -> Self {
        Self {
            source,
            preview: tokio::sync::Mutex::default(),
        }
    }

    /// The catalogue's terms and counts, fetched at most once every ten minutes.
    ///
    /// # Errors
    /// [`FetchFailure`]: the upstream could not be reached or its archive not read. Not kept: the next call
    /// asks again.
    pub(crate) async fn preview(&self, state: &AppState) -> Result<CataloguePreview, FetchFailure> {
        let mut kept = self.preview.lock().await;
        let now = state.clock.now();
        if let Some((at, preview)) = kept.as_ref()
            && *at + PREVIEW_LIFETIME >= now
        {
            return Ok(preview.clone());
        }
        let fetched = self.fetch(state).await?;
        let preview = CataloguePreview::of(&fetched.commit, &fetched.contents);
        *kept = Some((now, preview.clone()));
        Ok(preview)
    }

    /// Downloads the archive and reads it.
    ///
    /// # Errors
    /// [`FetchFailure`], always with its reason: the guard's refusal, a status, a transport failure, an
    /// archive that is not one, one past a ceiling, one naming no commit, one without a licence.
    pub(crate) async fn fetch(&self, state: &AppState) -> Result<Fetched, FetchFailure> {
        catalogue::require_allowed(UPSTREAM).map_err(|refused| FetchFailure(refused.0))?;
        let unreachable =
            |reason: String| FetchFailure(format!("Could not reach {UPSTREAM}. ({reason})"));
        let bytes = OutboundDownload::new(state.egress.guard.clone(), TIMEOUT)
            .get(
                &self.source.url,
                self.source.policy,
                LABEL,
                MAX_ARCHIVE_BYTES,
            )
            .await
            .map_err(|failure| unreachable(failure.to_string()))?
            .ok_or_else(|| unreachable(format!("{LABEL}: HTTP 404.")))?;
        // Inflating tens of megabytes and cutting the files at their rules is CPU work: off the runtime.
        tokio::task::spawn_blocking(move || {
            let archive = catalogue::archive::read(&bytes)?;
            let licence = catalogue::licence_of(&archive.entries)?;
            let licence_sha256 = catalogue::licence_sha256(&licence);
            Ok(Fetched {
                commit: archive.commit,
                contents: catalogue::describe(archive.entries, licence),
                licence_sha256,
            })
        })
        .await
        .map_err(|e| FetchFailure(format!("The fetched catalogue could not be read ({e}).")))?
    }
}
