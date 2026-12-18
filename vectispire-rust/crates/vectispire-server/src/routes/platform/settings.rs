//! `/api/v1/settings` — the catalogue, read by every account and written by the governance writers,
//! and the four credentials written by routes of their own (Java's `SettingsController`). **A screen's
//! routes**: camelCase, and the words — labels, help — are the interface's; the rules, the refusals, the
//! stored values and the audit sentences are Java's (`SettingsAdministrationService`).
//!
//! **Who may change what is the domain's** ([`settings::plan`]): the governor's rules, the
//! administrator's destinations, the security lead's parameters. A credential is written only by its
//! own route, sealed, and its value is never returned — nor audited.
//!
//! **Failed closed where a check is not ported**: a new tracker CA (`PinnedCa`) and the CA's own reading
//! answer 503 rather than store or claim what this build cannot check. The model endpoint's test asks the
//! endpoint through the model client ([`crate::ai`]).

use crate::auth::{Administrator, AnyAccount, Caller, SecurityLead};
use crate::error::{ApiError, ApiResult};
use crate::extract::Body;
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use std::sync::Arc;
use vectispire_crypto::{Context, SecretState, is_ciphertext};
use vectispire_domain::ai::EndpointCheckExt;
use vectispire_domain::ai::{EndpointCheck, Reader};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::outbound::Policy;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::settings::TicketTokenStateExt;
use vectispire_domain::settings::{
    self, AiProvider, Catalogue, Credential, CredentialState, NewCredential, OversizedCredential,
    SaveRefusal, SecretRequest, Setting, Snapshot, TicketCaState, TicketTokenState, TokenRequest,
    Updated, acknowledgement_rows,
};
use vectispire_domain::siem::SecurityEventType;
use vectispire_kernel::secret::Secret;
use vectispire_kernel::text::java_trim;
use vectispire_storage::settings_admin::{self as store, ChannelOff};

/// The problem a disabled integration is refused with: its key as a member, so a screen names it in
/// its own language.
pub(in crate::routes) fn integration_disabled(key: &str) -> ApiError {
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

/// `GET /api/v1/settings`: the catalogue and the values this reader may see.
pub(in crate::routes) async fn catalogue(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
) -> ApiResult<Json<Catalogue>> {
    let snapshot = store::snapshot(&state.db).await?;
    Ok(Json(Catalogue::for_reader(&snapshot, caller.account.role)))
}

/// A member's value: a string, or `null` for empty. Anything else is a client bug.
fn members(
    body: serde_json::Map<String, serde_json::Value>,
) -> ApiResult<Vec<(String, Option<String>)>> {
    body.into_iter()
        .map(|(key, value)| match value {
            serde_json::Value::String(text) => Ok((key, Some(text))),
            serde_json::Value::Null => Ok((key, None)),
            _ => Err(ApiError::bad_request(format!(
                "The value of \"{}\" is a string, or null to clear it.",
                key.chars().take(64).collect::<String>()
            ))),
        })
        .collect()
}

/// `PUT /api/v1/settings`: every change validated, then all written in one transaction, then audited
/// — forwarded to the SIEM when one of them decides what the deployment protects.
pub(in crate::routes) async fn update(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Body(body): Body<serde_json::Map<String, serde_json::Value>>,
) -> ApiResult<Json<Updated>> {
    let body = members(body)?;
    let snapshot = store::snapshot(&state.db).await?;
    let plan = match settings::plan(&body, caller.account.role, &snapshot, state.clock.now()) {
        Ok(plan) => plan,
        Err(refusal) => return Err(refused(&state, &caller, &body, refusal).await),
    };
    if let Some((provider, url)) = &plan.internal_destination {
        hold_internal(&state, *provider, url).await?;
    }
    let mut writes = plan.changes.clone();
    if let Some(acknowledgement) = &plan.acknowledgement {
        writes.extend(acknowledgement_rows(
            acknowledgement,
            &caller.account.username,
            state.clock.now(),
        ));
    }
    if let Err(ChannelOff(channel)) = store::save(&state.db, &plan.channels, &writes).await? {
        let refusal = SaveRefusal::IntegrationDisabled(channel.integration_key().to_owned());
        return Err(refused(&state, &caller, &body, refusal).await);
    }
    let record = caller.record(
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
    Ok(Json(Updated {
        updated: plan.changes.len(),
    }))
}

/// A refused save, audited before it is answered: an attempt to change what the deployment does — to switch
/// Semgrep off, to lift a governor's rule from a lesser role — is on the trail even though nothing changed.
/// The keys named and the refusal's sentence, never a value: none of the sentences quotes one.
async fn refused(
    state: &AppState,
    caller: &Caller<SecurityLead>,
    body: &[(String, Option<String>)],
    refusal: SaveRefusal,
) -> ApiError {
    let keys = body
        .iter()
        .map(|(key, _)| key.chars().take(64).collect::<String>())
        .collect::<Vec<_>>()
        .join(",");
    state
        .audit(caller.record(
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
    caller: &Caller<Administrator>,
    credential: NewCredential,
) -> ApiResult<bool> {
    let kind = credential.credential;
    let stored = match &credential.value {
        Some(plain) => crate::routes::credentials::sealed(state, plain, &context(kind)()).await?,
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
            caller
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

/// `PUT /api/v1/settings/ticket-token`: what is known of the previous token is forgotten with it, then the
/// tracker is asked at once what it knows of the new one — GitLab and GitHub report its expiry — and any
/// change announced (`TicketService.checkTokenNow`). A tracker that does not answer leaves the answer
/// saying what is stored; a suspended one is not asked.
pub(in crate::routes) async fn set_ticket_token(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Body(body): Body<TokenRequest>,
) -> ApiResult<Json<TicketTokenState>> {
    let credential = NewCredential::parse(
        Credential::TicketToken,
        body.token.as_ref().map(Secret::expose),
    )?;
    let configured = store_credential(&state, &caller, credential).await?;
    crate::tracker::check_token_now(&state).await;
    Ok(Json(token_state(&state, configured).await?))
}

/// `GET /api/v1/settings/ticket-token`: the token's state, never the token.
pub(in crate::routes) async fn ticket_token(
    State(state): State<AppState>,
    _caller: Caller<AnyAccount>,
) -> ApiResult<Json<TicketTokenState>> {
    let snapshot = store::snapshot(&state.db).await?;
    let configured = opens(
        &state,
        snapshot.value(Setting::TicketToken),
        &Context::ticket_token(),
    )
    .await;
    Ok(Json(token_state(&state, configured).await?))
}

async fn set_secret(
    state: &AppState,
    caller: &Caller<Administrator>,
    credential: Credential,
    body: &SecretRequest,
) -> ApiResult<Json<CredentialState>> {
    let credential = NewCredential::parse(credential, body.secret.as_ref().map(Secret::expose))?;
    let configured = store_credential(state, caller, credential).await?;
    Ok(Json(CredentialState { configured }))
}

/// `PUT /api/v1/settings/webhook-secret`: the signing secret of every outbound webhook message.
pub(in crate::routes) async fn set_webhook_secret(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Body(body): Body<SecretRequest>,
) -> ApiResult<Json<CredentialState>> {
    set_secret(&state, &caller, Credential::WebhookSigningSecret, &body).await
}

/// `PUT /api/v1/settings/ai-openai-key`.
pub(in crate::routes) async fn set_openai_key(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Body(body): Body<SecretRequest>,
) -> ApiResult<Json<CredentialState>> {
    set_secret(&state, &caller, Credential::OpenaiKey, &body).await
}

/// `PUT /api/v1/settings/ticket-webhook-secret`: what the tracker presents when it calls us.
pub(in crate::routes) async fn set_ticket_webhook_secret(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Body(body): Body<SecretRequest>,
) -> ApiResult<Json<CredentialState>> {
    set_secret(&state, &caller, Credential::TicketWebhookSecret, &body).await
}

async fn stored(state: &AppState, setting: Setting) -> ApiResult<String> {
    let snapshot: Snapshot = store::snapshot(&state.db).await?;
    Ok(snapshot.value(setting).to_owned())
}

/// `GET /api/v1/settings/webhook-secret`: read from the row, not decrypted — an undecryptable secret
/// is still a configured one, and "not configured" would send an operator to replace what receivers
/// still hold.
pub(in crate::routes) async fn webhook_secret(
    State(state): State<AppState>,
    _caller: Caller<AnyAccount>,
) -> ApiResult<Json<CredentialState>> {
    let stored = stored(&state, Setting::NotificationWebhookSecret).await?;
    Ok(Json(CredentialState {
        configured: !java_trim(&stored).is_empty(),
    }))
}

/// `GET /api/v1/settings/ai-openai-key`: whether a key is stored, read without decrypting it.
pub(in crate::routes) async fn openai_key(
    State(state): State<AppState>,
    _caller: Caller<AnyAccount>,
) -> ApiResult<Json<CredentialState>> {
    let stored = stored(&state, Setting::AiReviewOpenaiKey).await?;
    Ok(Json(CredentialState {
        configured: !java_trim(&stored).is_empty(),
    }))
}

/// `GET /api/v1/settings/ticket-webhook-secret`: configured when it is a secret the webhook can use.
pub(in crate::routes) async fn ticket_webhook_secret(
    State(state): State<AppState>,
    _caller: Caller<AnyAccount>,
) -> ApiResult<Json<CredentialState>> {
    let stored = stored(&state, Setting::TicketWebhookSecret).await?;
    Ok(Json(CredentialState {
        configured: opens(&state, &stored, &Context::ticket_webhook_secret()).await,
    }))
}

/// `GET /api/v1/settings/ticket-ca`: whether a CA is pinned, its first certificate's subject and the bundle's
/// earliest expiry — read without the dates, so a lapsed CA is shown to be replaced; a stored text that no
/// longer reads as a CA (a row edited by hand) is pinned with neither. An administrator's: the CA's name maps
/// the internal PKI the tracker's URL, withheld from other roles, sits behind.
pub(in crate::routes) async fn ticket_ca(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
) -> ApiResult<Json<TicketCaState>> {
    let stored = stored(&state, Setting::TicketCaPem).await?;
    let stored = java_trim(&stored);
    if stored.is_empty() {
        return Ok(Json(TicketCaState {
            pinned: false,
            subject: None,
            not_after: None,
        }));
    }
    let read = vectispire_domain::pinned_ca::PinnedCa::read(
        stored,
        vectispire_domain::pinned_ca::Subject::TRACKER,
    )
    .ok();
    Ok(Json(TicketCaState {
        pinned: true,
        subject: read.as_ref().map(|ca| ca.subject().to_owned()),
        not_after: read
            .as_ref()
            .map(vectispire_domain::pinned_ca::PinnedCa::not_after),
    }))
}

/// `POST /api/v1/settings/ollama-test`: what the configured endpoint answers, asked as a real call asks it
/// — the same guard, the same URL validation, so a refusal here is the refusal a report would get. A
/// provider switched off is refused as every feature refuses it, not reported "unreachable". It reports
/// rather than throws: "unreachable" answers the question the button asks. **The URL is an
/// administrator's to read**: a security lead gets `null` and sentences naming no host.
pub(in crate::routes) async fn test_model_endpoint(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
) -> ApiResult<Json<EndpointCheck>> {
    let model = crate::ai::settings(&state).await?;
    if !model.provider_enabled {
        return Err(crate::ai::unavailable(model.integration()));
    }
    let reader = if caller.account.role.is_administrative() {
        Reader::Administrator
    } else {
        Reader::SecurityLead
    };
    let url = match crate::ai::validated_url(&state, &model).await {
        Ok(url) => url,
        Err(refused) => {
            return Ok(Json(EndpointCheck::refused(
                &model,
                reader,
                &refused.to_string(),
            )));
        }
    };
    if model.provider == AiProvider::Openai && !model.has_openai_key() {
        return Ok(Json(EndpointCheck::no_key(&model, reader, &url)));
    }
    let models = crate::ai::available_models(&state, &model).await;
    Ok(Json(EndpointCheck::listed(&model, reader, &url, models)))
}
