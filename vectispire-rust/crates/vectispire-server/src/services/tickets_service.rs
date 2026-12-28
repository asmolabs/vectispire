//! A tracker calling back — what `routes::tickets` does with a delivery (Java's `TicketingWebhookService`).
//! **Anonymous by necessity** (the caller is the tracker: Jira holds no session), so the secret is the whole of
//! its authentication.
//!
//! The order, Java's: a flood is refused before any work ([`admit`]: 429, per address); the route then reads
//! the body under its ceiling (413), refuses an empty one and an unknown provider (400); here again
//! ([`deliver`]) no secret is 403, a wrong one 401 — each audited sparingly; a body already seen answers 200
//! and does nothing; a suspended tracker's delivery is remembered, answered 200 and ignored; only then is the
//! body read as JSON.

use crate::auth::Client;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::http::StatusCode;
use vectispire_crypto::{Context, is_ciphertext};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::json_tree::JsonNode;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::ticket_provider::TicketProvider;
use vectispire_domain::tickets::{
    self, PROJECT_SETTING, PROVIDER_SETTING, Presented, REPLAY_DAYS, Sync, TicketEvent, Tracker,
    WEBHOOK_SECRET_SETTING, WebhookRefusal, WebhookSecret, WebhookSyncResult, client_bucket,
};
use vectispire_domain::triage::{Decision, Refusal};
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::text::{java_strip, java_trim};
use vectispire_storage::audit::Record;
use vectispire_storage::settings;
use vectispire_storage::tickets::{self as store, Remembered};
use vectispire_storage::triage::{self as triage_store, TriageFailure};

impl From<WebhookRefusal> for ApiError {
    fn from(refusal: WebhookRefusal) -> Self {
        let detail = refusal.to_string();
        match refusal {
            WebhookRefusal::UnsupportedProvider(_) | WebhookRefusal::Malformed => {
                Self::bad_request(detail)
            }
            WebhookRefusal::Rejected => Self::unauthorized(detail),
            WebhookRefusal::NotConfigured => Self::forbidden(detail),
        }
    }
}

/// The flood's refusal, before the body is read: 429 with the seconds to wait.
pub(crate) async fn admit(state: &AppState, client: &Client, now: Instant) -> ApiResult<()> {
    // Before any secret is decrypted, any HMAC computed or any refusal audited. This instance's budget
    // first, so that a flood it already refuses costs no statement; then the deployment's.
    let bucket = client_bucket(&client.address);
    let spent = match state.access.inbound.spend(&bucket, now) {
        Ok(()) => {
            state
                .access
                .inbound
                .count_shared(&state.db, &bucket, now)
                .await
        }
        refused => refused,
    };
    if let Err(seconds) = spent {
        return Err(ApiError {
            retry_after_seconds: Some(seconds),
            ..ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                ProblemCode::RateLimited,
                format!(
                    "Too many webhook deliveries from this address. Try again in {seconds} seconds."
                ),
            )
        });
    }
    Ok(())
}

/// A delivery whose body was read and whose provider is known: authenticated, remembered, and applied to the
/// issues that carry its ticket. `now` is the instant the request was admitted at ([`admit`]).
pub(crate) async fn deliver(
    state: &AppState,
    client: &Client,
    provider: TicketProvider,
    presented: &Presented,
    body: &str,
    now: Instant,
) -> ApiResult<WebhookSyncResult> {
    // The only anonymous door that writes: shut until a secret is set, and a secret no key opens
    // refuses like a wrong signature rather than reopening it.
    let secret = webhook_secret(state).await?;
    let accepted = match &secret {
        WebhookSecret::Present(value) => {
            tickets::authentic(provider, value.expose(), presented, body)
        }
        WebhookSecret::Absent | WebhookSecret::Unreadable => false,
    };
    if !accepted {
        let description = tickets::refusal_description(provider, &secret, &client.address);
        if let Some(note) = state.access.inbound.refused(&client.address, now) {
            state
                .audit(
                    Record::new(
                        AuditOperation::LoginBlocked,
                        "ticket_webhook",
                        format!("{description}{note}"),
                    )
                    .by("anonymous"),
                )
                .await;
        }
        return Err(match secret {
            WebhookSecret::Absent => WebhookRefusal::NotConfigured,
            _ => WebhookRefusal::Rejected,
        }
        .into());
    }

    // Once per body: a signed delivery captured on the wire stays valid for ever otherwise.
    store::forget_deliveries_before(&state.db, now - Duration::days(REPLAY_DAYS)).await?;
    let hash = tickets::delivery_hash(provider, body);
    if store::remember_delivery(&state.db, &hash, provider, now).await? == Remembered::Seen {
        tracing::info!(
            provider = provider.constant(),
            "webhook body already processed; ignored"
        );
        return Ok(WebhookSyncResult::already_processed());
    }

    let tracker = Tracker {
        provider: TicketProvider::configured(
            settings::get(&state.db, PROVIDER_SETTING).await?.as_deref(),
        ),
        project: java_trim(
            &settings::get(&state.db, PROJECT_SETTING)
                .await?
                .unwrap_or_default(),
        )
        .to_owned(),
    };
    // Java builds the path's integration whether or not it uses it (`orElse`), and `none` names no
    // integration: that throws, after the body was remembered — a 500, kept so that the two control
    // planes answer a `/webhook/none` delivery alike.
    let Some(path_integration) = provider.integration_key() else {
        return Err(ApiError::internal(&"No tracker is not an integration."));
    };
    // The configured tracker's suspension holds whatever path the delivery came by: one secret opens
    // every provider's path, and a Jira-shaped body may name a GitLab ticket.
    let integration = match tracker.provider.integration_key() {
        Some(configured) if !store::integration_enabled(&state.db, &configured).await? => {
            configured
        }
        _ => path_integration,
    };
    if !store::integration_enabled(&state.db, &integration).await? {
        if state.access.inbound.begins_ignoring(&integration) {
            tracing::info!(
                integration = %integration,
                "Ticket webhook: the {integration} integration is disabled. Its deliveries are authenticated, answered 200 and ignored — no triage and no ticket state is changed — until a platform governor re-enables it with PUT /api/v1/integrations/{integration}/enabled."
            );
        }
        return Ok(WebhookSyncResult::ignored(&integration));
    }
    if state.access.inbound.stops_ignoring(&integration) {
        tracing::info!(
            integration = %integration,
            "Ticket webhook: the {integration} integration is enabled again; its deliveries are applied again."
        );
    }

    let root = JsonNode::read(body).map_err(|_| WebhookRefusal::Malformed)?;
    let Some(event) = TicketEvent::extract(provider, &root)
        .filter(|event| !java_strip(&event.ticket_ref).is_empty())
    else {
        return Ok(WebhookSyncResult::no_reference());
    };

    let matching: Vec<_> = store::issues_with_ticket(&state.db, &event.ticket_ref)
        .await?
        .into_iter()
        .filter(|issue| tickets::same_ticket(issue, &event, provider, &tracker))
        .collect();
    if matching.is_empty() {
        // `{:?}`: the key is the tracker's, and a line break in it would forge a second log entry.
        tracing::info!(
            provider = provider.constant(),
            "Received webhook for ticket {:?} from {} but no corresponding Vectispire issue found.",
            event.ticket_ref,
            provider.constant()
        );
        return Ok(WebhookSyncResult::no_matching_issue(&event.ticket_ref));
    }

    let mut actions = Vec::with_capacity(matching.len());
    for issue in &matching {
        let action = sync(state, client, provider, &event, issue).await?;
        actions.push((issue.id, action));
    }
    Ok(WebhookSyncResult::synced(&event.ticket_ref, &actions))
}

/// What one issue becomes, recorded under the integration's name; answers what was done.
async fn sync(
    state: &AppState,
    client: &Client,
    provider: TicketProvider,
    event: &TicketEvent,
    issue: &tickets::TicketedIssue,
) -> ApiResult<String> {
    let record = |operation: AuditOperation, description: String| {
        Record::new(operation, issue.id.to_string(), description)
            .by(provider.actor())
            .from_client(Some(client.address.clone()), client.user_agent.clone())
    };
    match tickets::plan(event, provider, issue.triage_status.as_deref()) {
        Sync::Settled {
            action,
            operation,
            description,
        } => {
            state.audit(record(operation, description)).await;
            Ok(action)
        }
        Sync::Update {
            action,
            description,
        } => {
            state
                .audit(record(AuditOperation::TicketSynced, description))
                .await;
            Ok(action)
        }
        Sync::Queue { request } => {
            let decision = Decision::decide(&request, &provider.actor(), state.clock.now())?;
            // A tracker is not an approver: its word waits for a person, whatever four-eyes says.
            let triaged = triage_store::request(&state.db, issue.id, &decision)
                .await
                .map_err(|failure| match failure {
                    // `IssueTriageService.triage` refuses a vanished issue as invalid input.
                    TriageFailure::Refused(Refusal::NotFound) => {
                        ApiError::bad_request(Refusal::NotFound.to_string())
                    }
                    other => other.into(),
                })?;
            let (action, description) =
                tickets::queued(provider, &event.ticket_ref, triaged.status, &request);
            state
                .audit(record(AuditOperation::TicketSynced, description))
                .await;
            Ok(action)
        }
    }
}

/// `TicketService.webhookSecret`: absent, unreadable, or the secret. **A value in the clear is unreadable**,
/// where Java took it for a secret written before encryption: it is also what a hand on the database writes
/// without the key, and the secret is all that stands between an anonymous caller and the triage statuses —
/// sealed, replacing it takes `ENCRYPTION_KEY` as well.
async fn webhook_secret(state: &AppState) -> ApiResult<WebhookSecret> {
    let stored = settings::get(&state.db, WEBHOOK_SECRET_SETTING)
        .await?
        .unwrap_or_default();
    let stored = java_trim(&stored);
    if stored.is_empty() {
        return Ok(WebhookSecret::Absent);
    }
    if !is_ciphertext(stored) {
        tracing::error!(
            "The inbound webhook secret is stored in the clear, not sealed under ENCRYPTION_KEY — the ticket webhook refuses every call until it is set again from the settings screen."
        );
        return Ok(WebhookSecret::Unreadable);
    }
    let opened = state
        .keys
        .open(stored, &Context::ticket_webhook_secret())
        .await;
    let Some(secret) = opened.into_plain() else {
        tracing::error!(
            "The inbound webhook secret cannot be decrypted by any configured key — the ticket webhook refuses every call until it is set again."
        );
        return Ok(WebhookSecret::Unreadable);
    };
    Ok(WebhookSecret::Present(secret))
}
