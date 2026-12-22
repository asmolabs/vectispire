//! The configured tracker, spoken to — Java's `TicketService`, `TrackerTokenState` and `TicketSweepService`:
//! tickets opened for what would fail a build, closed once their issue is resolved, and the token's life
//! watched. Every call goes through [`crate::pinned::OutboundHttp`]: the guard asked at each one under the
//! policy the settings give (`ticket_allow_private_url`), the connection pinned, no redirect.
//!
//! **Never fails the tick.** Every entry here logs what went wrong and carries on: an unreachable tracker must
//! not stop the purge and the triage expiry that share the maintenance turn, and the sweep is idempotent — the
//! reference stored on the issue is its deduplication key — so a tracker under maintenance is simply tried
//! again at the next pass.
//!
//! **A suspended tracker is not called at all** (decision 0040 §3): no ticket opened or closed, no token
//! checked, nothing announced — its token, its settings and the issues' references are kept, and everything
//! resumes when a governor switches it back on. The sweep says so once when the suspension begins and once
//! when it ends.
//!
//! **A pinned tracker CA replaces the public CAs** for every call to the tracker (`TicketService.trust`): read
//! and checked current at every use — a CA that no longer reads, or has lapsed, stops the gesture with its
//! reason, never falls back on the public roots, which would be the opposite of what was pinned.

use crate::pinned::{Call, Method, Response};
use crate::send::SendError;
use crate::state::AppState;
use vectispire_crypto::{Context, is_ciphertext};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::pinned_ca::{PinnedCa, Refused};
use vectispire_domain::settings::TicketTokenStateExt;
use vectispire_domain::settings::{
    Setting, Snapshot, TOKEN_CHECKED_AT, TOKEN_REFUSED, TOKEN_REPORTED_EXPIRY, TicketTokenState,
};
use vectispire_domain::target::ScanTarget;
use vectispire_domain::ticket_provider::TicketProvider;
use vectispire_domain::tickets::sweep::{ActivePolicies, closed_description};
use vectispire_domain::tickets::token::{self, Notice, TokenAlert};
use vectispire_domain::tickets::tracker::{
    self, Closing, MAX_TICKETS_PER_SWEEP, RESOLVED_BY_SCAN, Ticket, TicketableIssue, TrackerConfig,
    TrackerFailure, TrackerMethod, TrackerRequest,
};
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::secret::Secret;
use vectispire_storage::audit::Record;
use vectispire_storage::{issue_tickets, settings_admin, tracker_token};

/// How long a sweep's claim holds: far longer than a tracker call, so it is only ever waited out when its
/// instance died between the claim and the reference.
const CLAIM: Duration = Duration::minutes(10);

/// How often the sweep and the token check run: hourly, as Java's maintenance tasks.
pub(crate) const SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(3600);

/// The tracker as the settings describe it now, with its token opened.
#[derive(Debug)]
pub(crate) struct Tracker {
    pub config: TrackerConfig,
    /// `None` when none is set, or no configured key opens it.
    token: Option<Secret>,
    /// The pinned CA as read at load, or why it cannot be used.
    trust: Result<Option<PinnedCa>, Refused>,
}

impl Tracker {
    /// The settings read now. **Never fails on the token**: one no configured key opens is no token — it must
    /// disable the tracker, not break the tick that calls this.
    ///
    /// # Errors
    /// The settings could not be read.
    pub(crate) async fn load(state: &AppState) -> vectispire_storage::Result<(Self, Snapshot)> {
        let snapshot = settings_admin::snapshot(&state.db).await?;
        let config = TrackerConfig::of(&snapshot);
        let token = readable_token(state, snapshot.value(Setting::TicketToken)).await;
        let trust = config.trust(state.clock.now());
        Ok((
            Self {
                config,
                token,
                trust,
            },
            snapshot,
        ))
    }

    #[must_use]
    pub(crate) fn has_token(&self) -> bool {
        self.token.is_some()
    }

    /// Tickets are opened and closed now: configured, and not suspended.
    #[must_use]
    pub(crate) fn enabled(&self) -> bool {
        self.config.enabled(self.has_token())
    }

    /// Why no call may be made — the base URL refused by the guard is the guard's at the call; a pinned CA
    /// that no longer reads or has lapsed is refused here, in its own words.
    fn unusable(&self) -> Option<&Refused> {
        self.trust.as_ref().err()
    }

    async fn send(
        &self,
        state: &AppState,
        request: &TrackerRequest,
    ) -> Result<Response, SendError> {
        // No token, no credential header — rather than one carrying an empty value.
        let headers = self
            .token
            .as_ref()
            .map(|token| self.config.headers(token.expose()))
            .unwrap_or_default();
        state
            .egress
            .calls
            .call(Call {
                method: match request.method {
                    TrackerMethod::Get => Method::Get,
                    TrackerMethod::Post => Method::Post,
                    TrackerMethod::Put => Method::Put,
                    TrackerMethod::Patch => Method::Patch,
                },
                url: &request.url,
                policy: self.config.policy,
                label: self.config.label(),
                headers: &headers,
                body: request.body.as_deref(),
                trust: self.trust.as_ref().ok().and_then(Option::as_ref),
            })
            .await
    }

    /// A call whose answer must be a success — Java's `OutboundPost.send`: anything else is a failure that
    /// names its status, and a refusal of the token is recorded.
    async fn succeed(&self, state: &AppState, request: &TrackerRequest) -> Result<String, Failure> {
        let response = self.send(state, request).await.map_err(Failure::Send)?;
        if (200..300).contains(&response.status) {
            Ok(response.body)
        } else {
            Err(Failure::Status(response.status, rate_limited(&response)))
        }
    }

    /// `OutboundJson.get`: a document, `None` for a 404.
    async fn lookup(
        &self,
        state: &AppState,
        request: &TrackerRequest,
    ) -> Result<Option<serde_json::Value>, Failure> {
        let response = self.send(state, request).await.map_err(Failure::Send)?;
        match response.status {
            404 => Ok(None),
            200..=299 => serde_json::from_str(&response.body).map(Some).map_err(|_| {
                Failure::Tracker(TrackerFailure::Unreadable(format!(
                    "{}: the answer is not JSON.",
                    self.config.label()
                )))
            }),
            status => Err(Failure::Status(status, rate_limited(&response))),
        }
    }

    /// Opens a ticket; `None` on any failure, after logging it — the issue is tried again at the next pass.
    pub(crate) async fn open(
        &self,
        state: &AppState,
        issue: &TicketableIssue,
        target_name: &str,
    ) -> Option<Ticket> {
        if !self.enabled() {
            return None;
        }
        if let Some(reason) = self.unusable() {
            tracing::error!("Ticket not created: {reason}");
            return None;
        }
        let opened = async {
            let request = self
                .config
                .create(
                    &tracker::title(issue, target_name),
                    &tracker::body(issue, target_name),
                )
                .map_err(Failure::Tracker)?;
            let answer = self.succeed(state, &request).await?;
            self.config.created(&answer).map_err(Failure::Tracker)
        }
        .await;
        match opened {
            Ok(ticket) => {
                note_accepted(state).await;
                Some(ticket)
            }
            Err(failure) => {
                note_failure(state, &failure).await;
                tracing::warn!(
                    issue = issue.id,
                    "Ticket creation failed — will be retried: {failure}"
                );
                None
            }
        }
    }

    /// Closes a ticket Vectispire opened, once its issue is resolved; whether it did.
    pub(crate) async fn close(&self, state: &AppState, reference: &str, reason: &str) -> bool {
        if !self.enabled() || reference.trim().is_empty() {
            return false;
        }
        if let Some(why) = self.unusable() {
            tracing::error!("Ticket closure failed: {why}");
            return false;
        }
        let closed = async {
            match self
                .config
                .closing(reference, reason)
                .map_err(Failure::Tracker)?
            {
                Closing::Direct(request) => self.succeed(state, &request).await.map(drop),
                Closing::JiraTransitions(listing) => {
                    let listed = self.lookup(state, &listing).await?.ok_or_else(|| {
                        Failure::Tracker(TrackerFailure::Refused(format!(
                            "Jira lists no transitions for {reference}."
                        )))
                    })?;
                    let take = self
                        .config
                        .jira_transition(reference, &listing.url, &listed)
                        .map_err(Failure::Tracker)?;
                    self.succeed(state, &take).await.map(drop)
                }
                Closing::ServiceNowLookup(lookup) => {
                    let number = tracker::reference_path(
                        self.config.provider,
                        reference,
                        &self.config.project,
                    )
                    .unwrap_or_default();
                    let found = self.lookup(state, &lookup).await?.ok_or_else(|| {
                        Failure::Tracker(TrackerFailure::Refused(format!(
                            "ServiceNow does not know incident {number}."
                        )))
                    })?;
                    let sys_id =
                        TrackerConfig::sys_id_of(&found, &number).map_err(Failure::Tracker)?;
                    self.succeed(state, &self.config.close_incident(&sys_id, reason))
                        .await
                        .map(drop)
                }
            }
        }
        .await;
        match closed {
            Ok(()) => {
                tracing::info!(provider = %self.config.provider, "Successfully closed ticket {reference}");
                note_accepted(state).await;
                true
            }
            Err(failure) => {
                note_failure(state, &failure).await;
                tracing::warn!(provider = %self.config.provider, "Failed to close ticket {reference}: {failure}");
                false
            }
        }
    }
}

/// The token as stored, opened: `None` when none is set, no configured key opens it, or it is stored in the
/// clear — Java's tolerant read took that for a token written before encryption, and so sent the tracker
/// whatever a hand on the database had put there (`tickets::webhook_secret`).
async fn readable_token(state: &AppState, stored: &str) -> Option<Secret> {
    let stored = stored.trim();
    if stored.is_empty() {
        return None;
    }
    if !is_ciphertext(stored) {
        tracing::error!(
            "The tracker access token is stored in the clear, not sealed under ENCRYPTION_KEY: no ticket is opened or closed until it is set again."
        );
        return None;
    }
    let opened = state.keys.open(stored, &Context::ticket_token()).await;
    let Some(token) = opened.into_plain() else {
        tracing::error!(
            "The tracker access token cannot be decrypted by any configured key: no ticket is opened or closed until it is set again."
        );
        return None;
    };
    // A sealed `""` is no token, as an empty setting is not.
    Some(token).filter(|token| !token.is_empty())
}

/// Why a call to the tracker did nothing.
#[derive(Debug)]
enum Failure {
    Send(SendError),
    /// The tracker answered outside 2xx: the status, and whether it was a rate limit.
    Status(u16, bool),
    Tracker(TrackerFailure),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Send(error) => write!(f, "{error}"),
            Self::Status(status, limited) => write!(
                f,
                "HTTP {status}{}",
                if *limited { ", rate-limited." } else { "." }
            ),
            Self::Tracker(failure) => write!(f, "{failure}"),
        }
    }
}

/// A `403` that is GitHub's rate limit is not a refusal of the token: recording it would tell the
/// administrator to replace a token that works.
fn rate_limited(response: &Response) -> bool {
    response.status == 429
        || (response.status == 403
            && (response.header("retry-after").is_some()
                || response.header("x-ratelimit-remaining").map(str::trim) == Some("0")))
}

// ------------------------------------------------------------------------------- the token's life

/// A call made with the token succeeded: a refusal recorded before is over. Recorded apart, so that a
/// failure to record never costs the ticket.
async fn note_accepted(state: &AppState) {
    if let Err(error) = record_accepted(state).await {
        tracing::warn!(%error, "The tracker token's state could not be recorded");
    }
}

/// A call failed: when the tracker refused the token — 401, or a 403 that is not a rate limit — that is
/// recorded, and announced once. The status is read from the failure's type, never its words.
async fn note_failure(state: &AppState, failure: &Failure) {
    if let Failure::Status(status @ (401 | 403), false) = failure
        && let Err(error) = record_refused(state, *status).await
    {
        tracing::warn!(%error, "The tracker token's state could not be recorded");
    }
}

async fn internal(state: &AppState, key: &str) -> vectispire_storage::Result<String> {
    Ok(tracker_token::internal(&state.db, key)
        .await?
        .map(|value| value.trim().to_owned())
        .unwrap_or_default())
}

async fn record_refused(state: &AppState, status: u16) -> vectispire_storage::Result<()> {
    let now = state.clock.now();
    if internal(state, TOKEN_REFUSED).await?.is_empty() {
        tracker_token::set_internal(
            &state.db,
            TOKEN_REFUSED,
            &format!("{status} {}", now.java_string()),
        )
        .await?;
    }
    announce(state, now).await.map(drop)
}

async fn record_accepted(state: &AppState) -> vectispire_storage::Result<()> {
    if !internal(state, TOKEN_REFUSED).await?.is_empty() {
        tracker_token::set_internal(&state.db, TOKEN_REFUSED, "").await?;
    }
    announce(state, state.clock.now()).await.map(drop)
}

/// What is known of the token now.
async fn health(state: &AppState) -> vectispire_storage::Result<(TicketTokenState, Snapshot)> {
    let snapshot = settings_admin::snapshot(&state.db).await?;
    let rows = settings_admin::token_rows(&state.db).await?;
    let configured = readable_token(state, snapshot.value(Setting::TicketToken))
        .await
        .is_some();
    Ok((
        TicketTokenState::read(configured, &rows, &snapshot),
        snapshot,
    ))
}

/// Announces what there is to say when it changed since it was last said; the notice, or `None` when it had
/// been already — here or by another instance. Nothing is said while no token is configured: a removed token
/// neither expires nor works again.
pub(crate) async fn announce(
    state: &AppState,
    now: Instant,
) -> vectispire_storage::Result<Option<Notice>> {
    let (health, snapshot) = health(state).await?;
    if snapshot.value(Setting::TicketToken).trim().is_empty() {
        return Ok(None);
    }
    let current = Notice::of_state(&health, now);
    let expected = tracker_token::announced(&state.db).await?;
    let previous = Notice::read(Some(&expected));
    if previous == current {
        return Ok(None);
    }
    let alert = TokenAlert::tracker(
        TrackerConfig::of(&snapshot).label(),
        current,
        previous,
        &health,
        now,
    );
    let messages = crate::notify::token_alert_messages(state, &alert).await?;
    if !tracker_token::announce(&state.db, &expected, current.wire_name(), &messages, now).await? {
        return Ok(None);
    }
    match current {
        Notice::None => {
            tracing::info!("The tracker token is no longer refused nor about to expire.")
        }
        _ => tracing::warn!("{}", alert.sentence()),
    }
    Ok(Some(current))
}

/// Asks GitLab or GitHub what they know of the token: its expiry, and whether it is refused. A 403 here says
/// the token may not describe itself, not that it stopped working — nothing learned from it.
async fn ask_the_tracker(
    state: &AppState,
    tracker: &Tracker,
    now: Instant,
) -> vectispire_storage::Result<()> {
    if let Some(reason) = tracker.unusable() {
        tracing::warn!("The tracker token could not be checked: {reason}");
        return Ok(());
    }
    let request = match tracker.config.token_check() {
        Ok(Some(request)) => request,
        Ok(None) => return Ok(()),
        Err(refused) => {
            tracing::warn!("The tracker token could not be checked: {refused}");
            return Ok(());
        }
    };
    let response = match tracker.send(state, &request).await {
        Ok(response) => response,
        Err(error) => {
            tracing::warn!("The tracker token could not be checked: {error}");
            return Ok(());
        }
    };
    match response.status {
        200 => {
            let expiry = if tracker.config.provider == TicketProvider::Gitlab {
                serde_json::from_str::<serde_json::Value>(&response.body)
                    .ok()
                    .and_then(|body| {
                        body.get("expires_at")
                            .and_then(|v| v.as_str())
                            .map(str::to_owned)
                    })
                    .and_then(|date| vectispire_domain::settings::token_expiry(&date))
            } else {
                response
                    .header("github-authentication-token-expiration")
                    .and_then(token::github_expiry)
            };
            let value = expiry.map(Instant::java_string).unwrap_or_default();
            if value != internal(state, TOKEN_REPORTED_EXPIRY).await? {
                tracker_token::set_internal(&state.db, TOKEN_REPORTED_EXPIRY, &value).await?;
            }
            tracker_token::set_internal(&state.db, TOKEN_CHECKED_AT, &now.java_string()).await?;
            // Accepted again — unless what refused it was a 403 on a ticket: describing itself proves nothing
            // about that permission, and clearing it would have the refusal announced again every day.
            let refused = internal(state, TOKEN_REFUSED).await?;
            if !refused.starts_with("403 ") && !refused.is_empty() {
                tracker_token::set_internal(&state.db, TOKEN_REFUSED, "").await?;
            }
        }
        401 => {
            if internal(state, TOKEN_REFUSED).await?.is_empty() {
                tracker_token::set_internal(
                    &state.db,
                    TOKEN_REFUSED,
                    &format!("401 {}", now.java_string()),
                )
                .await?;
            }
        }
        status => tracing::warn!(
            "The tracker answered HTTP {status} when asked about its token; nothing learned."
        ),
    }
    Ok(())
}

/// `checkTokenNow`: when the token is saved — asked at once, and announced. Never fails.
pub(crate) async fn check_token_now(state: &AppState) {
    let now = state.clock.now();
    let checked = async {
        let (tracker, _) = Tracker::load(state).await?;
        if tracker.config.suspended {
            return Ok(());
        }
        if tracker.enabled() {
            ask_the_tracker(state, &tracker, now).await?;
        }
        announce(state, now).await.map(drop)
    }
    .await;
    if let Err(error) = checked {
        tracing::warn!(%error, "The tracker token could not be checked");
    }
}

/// `checkTokenIfDue`: from the hourly turn, the tracker asked when it last answered a day ago or more, and
/// what there is to say announced whatever it answered — an expiry entering its fourteen days changes no
/// stored value, only the date. Skipped whole while the tracker is suspended.
pub async fn check_token_if_due(state: &AppState) {
    let now = state.clock.now();
    let checked = async {
        let (tracker, _) = Tracker::load(state).await?;
        if tracker.config.suspended {
            return Ok(());
        }
        let checked_at = Instant::parse(&internal(state, TOKEN_CHECKED_AT).await?).ok();
        let due = checked_at.is_none_or(|at| now >= at + Duration::days(tracker::TOKEN_CHECK_DAYS));
        if tracker.enabled() && due {
            ask_the_tracker(state, &tracker, now).await?;
        }
        announce(state, now).await.map(drop)
    }
    .await;
    if let Err(error) = checked {
        tracing::warn!(%error, "The tracker token could not be checked");
    }
}

// ------------------------------------------------------------------------------------------ the sweep

/// The process as the holder of the claims it takes: every instance runs the sweep.
fn instance() -> &'static str {
    static INSTANCE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    INSTANCE.get_or_init(|| uuid::Uuid::new_v4().simple().to_string())
}

fn suspension_changed(state: &AppState, now: &str) {
    let mut before = state
        .work
        .tracker_suspension
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if *before == now {
        return;
    }
    if !now.is_empty() {
        tracing::info!(
            "Ticket sweep: the {now} integration is disabled. No ticket is opened or closed, and nothing is sent to the tracker; its token, its settings and the issues' tickets are kept, and the sweep resumes when a platform governor re-enables it."
        );
    } else if !before.is_empty() {
        tracing::info!(
            "Ticket sweep: the {before} integration is enabled again; tickets are opened and closed again."
        );
    }
    now.clone_into(&mut before);
}

/// What one pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Swept {
    pub opened: usize,
    pub closed: usize,
}

/// One pass: the actionable issues with no ticket ticketed — at most [`MAX_TICKETS_PER_SWEEP`] — then the
/// resolved ones' tickets closed. Each issue is settled on its own: a tracker refusing at the twelfth does
/// not undo the eleven opened, which a tracker would not deduplicate if they were tried again.
pub async fn sweep(state: &AppState) -> Swept {
    match sweep_once(state).await {
        Ok(swept) => swept,
        Err(error) => {
            tracing::error!(%error, "The ticket sweep failed");
            Swept::default()
        }
    }
}

async fn sweep_once(state: &AppState) -> vectispire_storage::Result<Swept> {
    let (tracker, _) = Tracker::load(state).await?;
    let suspended = if tracker.config.suspended {
        tracker
            .config
            .provider
            .integration_key()
            .unwrap_or_default()
    } else {
        String::new()
    };
    suspension_changed(state, &suspended);
    if !suspended.is_empty() || !tracker.enabled() {
        return Ok(Swept::default());
    }
    let opened = open_actionable(state, &tracker).await?;
    let closed = close_resolved(state, &tracker).await?;
    Ok(Swept { opened, closed })
}

async fn open_actionable(state: &AppState, tracker: &Tracker) -> vectispire_storage::Result<usize> {
    let candidates =
        issue_tickets::actionable_without_ticket(&state.db, MAX_TICKETS_PER_SWEEP).await?;
    if candidates.is_empty() {
        return Ok(0);
    }
    let policies = ActivePolicies::of(&vectispire_storage::gate::active_policies(&state.db).await?);
    let names = vectispire_storage::targets::names(&state.db).await?;
    let mut opened = 0;
    for candidate in candidates {
        let Some(resolved) = candidate.breaches(&policies) else {
            continue;
        };
        let now = state.clock.now();
        // Claimed before the tracker is asked: lost, another instance is asking for it now.
        if !issue_tickets::claim(&state.db, candidate.gate.id, instance(), now, now + CLAIM).await?
        {
            continue;
        }
        let ticket = match &candidate.ticketable {
            Some(issue) => {
                let name = match candidate.target {
                    Some(ScanTarget::Repository(id)) => names.of(Some(id.0), None),
                    Some(ScanTarget::Container(id)) => names.of(None, Some(id.0)),
                    None => names.of(None, None),
                };
                tracker.open(state, issue, &name).await
            }
            None => {
                tracing::warn!(
                    issue = candidate.gate.id,
                    "Ticket creation failed — will be retried: the issue's type is not one this version knows"
                );
                None
            }
        };
        let Some(ticket) = ticket else {
            issue_tickets::release(&state.db, candidate.gate.id, instance()).await?;
            continue;
        };
        opened += 1;
        // Only onto an issue that still carries no reference: one a person attached meanwhile is kept.
        let recorded = issue_tickets::attach_opened(
            &state.db,
            candidate.gate.id,
            &ticket.reference,
            &ticket.url,
        )
        .await?;
        if !recorded {
            issue_tickets::release(&state.db, candidate.gate.id, instance()).await?;
            tracing::warn!(
                issue = candidate.gate.id,
                "Ticket {} was opened on the tracker for an issue which carries another reference attached meanwhile: the new ticket is not recorded on the issue and may need closing by hand.",
                ticket.reference
            );
        }
        state
            .audit(Record::new(
                AuditOperation::TicketCreated,
                candidate.gate.id.to_string(),
                candidate.opened_description(&ticket.reference, &resolved, recorded),
            ))
            .await;
    }
    if opened > 0 {
        tracing::info!("{opened} ticket(s) opened.");
    }
    Ok(opened)
}

async fn close_resolved(state: &AppState, tracker: &Tracker) -> vectispire_storage::Result<usize> {
    let resolved =
        issue_tickets::resolved_with_open_ticket(&state.db, MAX_TICKETS_PER_SWEEP).await?;
    let mut closed = 0;
    for (id, reference) in resolved {
        if !tracker.close(state, &reference, RESOLVED_BY_SCAN).await {
            continue;
        }
        if !issue_tickets::mark_closed(&state.db, id, &reference).await? {
            tracing::warn!(
                issue = id,
                "Ticket {reference} was closed on the tracker, but the issue now carries another reference: left as it is."
            );
        }
        closed += 1;
        state
            .audit(Record::new(
                AuditOperation::TicketClosed,
                id.to_string(),
                closed_description(&reference),
            ))
            .await;
    }
    if closed > 0 {
        tracing::info!("{closed} resolved ticket(s) automatically closed on tracker.");
    }
    Ok(closed)
}

/// The sweep and the token check, hourly, for the life of the process — on every instance: the claims keep
/// two of them off one issue, and the announcement's conditional update off one change.
pub(crate) fn spawn(
    state: AppState,
    pulse: crate::maintenance::Pulse,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(SWEEP_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            pulse.beat(tick.period());
            sweep(&state).await;
            check_token_if_due(&state).await;
        }
    })
}
