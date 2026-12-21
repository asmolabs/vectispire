//! The settings' administration — what `routes::settings` calls. The rules, the refusals, the stored values
//! and the audit sentences are Java's (`SettingsAdministrationService`).
//!
//! **Who may change what is the domain's** ([`settings::plan`]): the governor's rules, the
//! administrator's destinations, the security lead's parameters. A credential is written only by its
//! own function, sealed, and its value is never returned — nor audited.
//!
//! **Failed closed where a check is not ported**: a new tracker CA (`PinnedCa`) and the CA's own reading
//! answer 503 rather than store or claim what this build cannot check. The model endpoint's test asks the
//! endpoint through the model client ([`crate::ai`]).

use crate::auth::Actor;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::http::StatusCode;
use std::sync::Arc;
use vectispire_crypto::{Context, SecretState, is_ciphertext};
use vectispire_domain::ai::EndpointCheckExt;
use vectispire_domain::ai::{EndpointCheck, Reader};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::outbound::Policy;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::role::Role;
use vectispire_domain::settings::TicketTokenStateExt;
use vectispire_domain::settings::{
    self, AiProvider, Catalogue, Credential, CredentialState, NewCredential, OversizedCredential,
    SaveRefusal, Setting, Snapshot, TicketCaState, TicketTokenState, Updated, acknowledgement_rows,
};
use vectispire_domain::siem::SecurityEventType;
use vectispire_kernel::text::java_trim;
use vectispire_storage::settings_admin::{self as store, ChannelOff};

/// The problem a disabled integration is refused with: its key as a member, so a screen names it in
/// its own language.
pub(crate) fn integration_disabled(key: &str) -> ApiError {
    let mut error = ApiError {
        code: "integration-disabled".to_owned(),
        ..ApiError::new(
            StatusCode::CONFLICT,
            ProblemCode::Conflict,
            SaveRefusal::IntegrationDisabled(key.to_owned()).to_string(),
        )
    };
    error
        .members
        .insert("integration".to_owned(), key.to_owned().into());
    error
}

impl From<SaveRefusal> for ApiError {
    fn from(refusal: SaveRefusal) -> Self {
        match refusal {
            SaveRefusal::Invalid(detail) => Self::bad_request(detail),
            SaveRefusal::Forbidden(detail) => Self::forbidden(detail),
            SaveRefusal::IntegrationDisabled(key) => integration_disabled(&key),
        }
    }
}

impl From<OversizedCredential> for ApiError {
    fn from(error: OversizedCredential) -> Self {
        Self::bad_request(error.to_string())
    }
}

/// The catalogue and the values a reader of this role may see.
pub(crate) async fn catalogue(state: &AppState, reader: Role) -> ApiResult<Catalogue> {
    let snapshot = store::snapshot(&state.db).await?;
    Ok(Catalogue::for_reader(&snapshot, reader))
}

/// Every change validated, then all written in one transaction, then audited — forwarded to the SIEM when
/// one of them decides what the deployment protects. `body` is each key with its value, or `None` to clear
/// it.
pub(crate) async fn update(
    state: &AppState,
    actor: &Actor,
    body: &[(String, Option<String>)],
) -> ApiResult<Updated> {
    let snapshot = store::snapshot(&state.db).await?;
    let plan = match settings::plan(body, actor.role, &snapshot, state.clock.now()) {
        Ok(plan) => plan,
        Err(refusal) => return Err(refused(state, actor, body, refusal).await),
    };
    if let Some((provider, url)) = &plan.internal_destination {
        hold_internal(state, *provider, url).await?;
    }
    let mut writes = plan.changes.clone();
    if let Some(acknowledgement) = &plan.acknowledgement {
        writes.extend(acknowledgement_rows(
            acknowledgement,
            &actor.username,
            state.clock.now(),
        ));
    }
    if let Err(ChannelOff(channel)) = store::save(&state.db, &plan.channels, &writes).await? {
        let refusal = SaveRefusal::IntegrationDisabled(channel.integration_key().to_owned());
        return Err(refused(state, actor, body, refusal).await);
    }
    let record = actor.record(
        AuditOperation::SettingUpdated,
        plan.keys(),
        plan.description(),
    );
    state
        .audit(if plan.governs_security() {
            record.signalling(SecurityEventType::SecuritySettingChanged)
        } else {
            record
        })
        .await;
    Ok(Updated {
        updated: plan.changes.len(),
    })
}

/// A refused save, audited before it is answered: an attempt to change what the deployment does — to switch
/// Semgrep off, to lift a governor's rule from a lesser role — is on the trail even though nothing changed.
/// The keys named and the refusal's sentence, never a value: none of the sentences quotes one.
async fn refused(
    state: &AppState,
    actor: &Actor,
    body: &[(String, Option<String>)],
    refusal: SaveRefusal,
) -> ApiError {
    let keys = body
        .iter()
        .map(|(key, _)| key.chars().take(64).collect::<String>())
        .collect::<Vec<_>>()
        .join(",");
    state
        .audit(actor.record(
            AuditOperation::SettingRefused,
            keys,
            format!("Settings change refused: {refusal}"),
        ))
        .await;
    refusal.into()
}

/// `AiReviewService.requireLocalUnlessAcknowledged`: the review's own guard, run early — the name is
/// resolved and a public address refused, so "looks internal" is never the test.
async fn hold_internal(state: &AppState, provider: AiProvider, url: &str) -> ApiResult<()> {
    let guard = Arc::clone(&state.egress.guard);
    let owned = url.to_owned();
    let checked = tokio::task::spawn_blocking(move || {
        guard.validate(&owned, Policy::InternalRequired, provider.url_label())
    })
    .await
    .map_err(|failure| ApiError::internal(&failure))?;
    checked.map(|_| ()).map_err(|refused| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            ProblemCode::UnsafeUrl,
            refused.to_string(),
        )
    })
}

/// Whether a stored credential is one this installation can use: a sealed one a configured key opens. A value
/// in the clear is not — its readers refuse it (`tickets::webhook_secret`) — so the screen says "not
/// configured" and the administrator sets it again.
async fn opens(state: &AppState, stored: &str, context: &Context) -> bool {
    let stored = java_trim(stored);
    if stored.is_empty() {
        return false;
    }
    is_ciphertext(stored)
        && state.keys.open(stored, context).await.state() != SecretState::Unreadable
}

const fn context(credential: Credential) -> fn() -> Context {
    match credential {
        Credential::TicketToken => Context::ticket_token,
        Credential::WebhookSigningSecret => Context::notification_webhook_secret,
        Credential::OpenaiKey => Context::openai_key,
        Credential::TicketWebhookSecret => Context::ticket_webhook_secret,
    }
}

/// Seals and stores a credential, or clears it, and records that it changed — never with its value.
async fn store_credential(
    state: &AppState,
    actor: &Actor,
    credential: NewCredential,
) -> ApiResult<bool> {
    let kind = credential.credential;
    let stored = match &credential.value {
        // Sealed under the deployment's custody ([`crate::kms`]): a missing key is Java's 412, a Vault that
        // does not answer a 503 — and nothing is stored either way.
        Some(plain) => state.keys.seal(plain, &context(kind)()).await?,
        None => String::new(),
    };
    store::put_credential(
        &state.db,
        kind.setting(),
        &stored,
        kind == Credential::TicketToken,
    )
    .await?;
    let cleared = credential.value.is_none();
    state
        .audit(
            actor
                .record(
                    AuditOperation::SettingUpdated,
                    kind.setting().key(),
                    kind.audit_description(cleared),
                )
                .signalling(SecurityEventType::SecuritySettingChanged),
        )
        .await;
    Ok(!cleared)
}

async fn token_state(state: &AppState, configured: bool) -> ApiResult<TicketTokenState> {
    let rows = store::token_rows(&state.db).await?;
    let snapshot = store::snapshot(&state.db).await?;
    Ok(TicketTokenState::read(configured, &rows, &snapshot))
}

/// Stores or clears the tracker's token: what is known of the previous token is forgotten with it, then the
/// tracker is asked at once what it knows of the new one — GitLab and GitHub report its expiry — and any
/// change announced (`TicketService.checkTokenNow`). A tracker that does not answer leaves the answer
/// saying what is stored; a suspended one is not asked.
pub(crate) async fn set_ticket_token(
    state: &AppState,
    actor: &Actor,
    credential: NewCredential,
) -> ApiResult<TicketTokenState> {
    let configured = store_credential(state, actor, credential).await?;
    crate::tracker::check_token_now(state).await;
    token_state(state, configured).await
}

/// The token's state, never the token.
pub(crate) async fn ticket_token(state: &AppState) -> ApiResult<TicketTokenState> {
    let snapshot = store::snapshot(&state.db).await?;
    let configured = opens(
        state,
        snapshot.value(Setting::TicketToken),
        &Context::ticket_token(),
    )
    .await;
    token_state(state, configured).await
}

/// Stores or clears one of the three secrets written by a route of their own — the outbound webhooks'
/// signing secret, the model provider's key, what the tracker presents when it calls us.
pub(crate) async fn set_secret(
    state: &AppState,
    actor: &Actor,
    credential: NewCredential,
) -> ApiResult<CredentialState> {
    let configured = store_credential(state, actor, credential).await?;
    Ok(CredentialState { configured })
}

async fn stored(state: &AppState, setting: Setting) -> ApiResult<String> {
    let snapshot: Snapshot = store::snapshot(&state.db).await?;
    Ok(snapshot.value(setting).to_owned())
}

/// Whether the webhooks' signing secret is stored: read from the row, not decrypted — an undecryptable
/// secret is still a configured one, and "not configured" would send an operator to replace what receivers
/// still hold.
pub(crate) async fn webhook_secret(state: &AppState) -> ApiResult<CredentialState> {
    let stored = stored(state, Setting::NotificationWebhookSecret).await?;
    Ok(CredentialState {
        configured: !java_trim(&stored).is_empty(),
    })
}

/// Whether a model provider's key is stored, read without decrypting it.
pub(crate) async fn openai_key(state: &AppState) -> ApiResult<CredentialState> {
    let stored = stored(state, Setting::AiReviewOpenaiKey).await?;
    Ok(CredentialState {
        configured: !java_trim(&stored).is_empty(),
    })
}

/// The tracker's webhook secret: configured when it is a secret the webhook can use.
pub(crate) async fn ticket_webhook_secret(state: &AppState) -> ApiResult<CredentialState> {
    let stored = stored(state, Setting::TicketWebhookSecret).await?;
    Ok(CredentialState {
        configured: opens(state, &stored, &Context::ticket_webhook_secret()).await,
    })
}

/// Whether a CA is pinned, its first certificate's subject and the bundle's
/// earliest expiry — read without the dates, so a lapsed CA is shown to be replaced; a stored text that no
/// longer reads as a CA (a row edited by hand) is pinned with neither. An administrator's: the CA's name maps
/// the internal PKI the tracker's URL, withheld from other roles, sits behind.
pub(crate) async fn ticket_ca(state: &AppState) -> ApiResult<TicketCaState> {
    let stored = stored(state, Setting::TicketCaPem).await?;
    let stored = java_trim(&stored);
    if stored.is_empty() {
        return Ok(TicketCaState {
            pinned: false,
            subject: None,
            not_after: None,
        });
    }
    let read = vectispire_domain::pinned_ca::PinnedCa::read(
        stored,
        vectispire_domain::pinned_ca::Subject::TRACKER,
    )
    .ok();
    Ok(TicketCaState {
        pinned: true,
        subject: read.as_ref().map(|ca| ca.subject().to_owned()),
        not_after: read
            .as_ref()
            .map(vectispire_domain::pinned_ca::PinnedCa::not_after),
    })
}

/// What the configured model endpoint answers, asked as a real call asks it
/// — the same guard, the same URL validation, so a refusal here is the refusal a report would get. A
/// provider switched off is refused as every feature refuses it, not reported "unreachable". It reports
/// rather than throws: "unreachable" answers the question the button asks. **The URL is an
/// administrator's to read**: a security lead gets `null` and sentences naming no host.
pub(crate) async fn test_model_endpoint(
    state: &AppState,
    asking: Role,
) -> ApiResult<EndpointCheck> {
    let model = crate::ai::settings(state).await?;
    if !model.provider_enabled {
        return Err(crate::ai::unavailable(model.integration()));
    }
    let reader = if asking.is_administrative() {
        Reader::Administrator
    } else {
        Reader::SecurityLead
    };
    let url = match crate::ai::validated_url(state, &model).await {
        Ok(url) => url,
        Err(refused) => {
            return Ok(EndpointCheck::refused(&model, reader, &refused.to_string()));
        }
    };
    if model.provider == AiProvider::Openai && !model.has_openai_key() {
        return Ok(EndpointCheck::no_key(&model, reader, &url));
    }
    let models = crate::ai::available_models(state, &model).await;
    Ok(EndpointCheck::listed(&model, reader, &url, models))
}
