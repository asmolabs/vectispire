//! `/api/v1/settings` — the catalogue, read by every account and written by the governance writers,
//! and the four credentials written by routes of their own (Java's `SettingsController`). **A screen's
//! routes**: camelCase, and the words — labels, help — are the interface's; the rules, the refusals, the
//! stored values and the audit sentences are Java's (`SettingsAdministrationService`).
//!
//! **Who may change what is the domain's** (`settings::plan`): the governor's rules, the
//! administrator's destinations, the security lead's parameters. A credential is written only by its
//! own route, sealed, and its value is never returned — nor audited.
//!
//! **Failed closed where a check is not ported**: a new tracker CA (`PinnedCa`) and the CA's own reading
//! answer 503 rather than store or claim what this build cannot check. The model endpoint's test asks the
//! endpoint through the model client ([`crate::ai`]).
//!
//! The reads, the sealing, the writes and their audit entries are [`crate::settings_service`]'s; a handler
//! reads its body into what the domain names (a member's value, a [`NewCredential`]) and answers.

use crate::auth::{Actor, Administrator, AnyAccount, Caller, SecurityLead};
use crate::error::{ApiError, ApiResult};
use crate::extract::Body;
use crate::settings_service as service;
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use vectispire_domain::ai::EndpointCheck;
use vectispire_domain::settings::{
    Catalogue, Credential, CredentialState, NewCredential, SecretRequest, TicketCaState,
    TicketTokenState, TokenRequest, Updated,
};
use vectispire_kernel::secret::Secret;

/// `GET /api/v1/settings`: the catalogue and the values this reader may see.
pub(in crate::routes) async fn catalogue(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
) -> ApiResult<Json<Catalogue>> {
    Ok(Json(service::catalogue(&state, caller.account.role).await?))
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
    Ok(Json(
        service::update(&state, &Actor::from(&caller), &body).await?,
    ))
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
    Ok(Json(
        service::set_ticket_token(&state, &Actor::from(&caller), credential).await?,
    ))
}

/// `GET /api/v1/settings/ticket-token`: the token's state, never the token.
pub(in crate::routes) async fn ticket_token(
    State(state): State<AppState>,
    _caller: Caller<AnyAccount>,
) -> ApiResult<Json<TicketTokenState>> {
    Ok(Json(service::ticket_token(&state).await?))
}

async fn set_secret(
    state: &AppState,
    caller: &Caller<Administrator>,
    credential: Credential,
    body: &SecretRequest,
) -> ApiResult<Json<CredentialState>> {
    let credential = NewCredential::parse(credential, body.secret.as_ref().map(Secret::expose))?;
    Ok(Json(
        service::set_secret(state, &Actor::from(caller), credential).await?,
    ))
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

/// `GET /api/v1/settings/webhook-secret`: read from the row, not decrypted — an undecryptable secret
/// is still a configured one, and "not configured" would send an operator to replace what receivers
/// still hold.
pub(in crate::routes) async fn webhook_secret(
    State(state): State<AppState>,
    _caller: Caller<AnyAccount>,
) -> ApiResult<Json<CredentialState>> {
    Ok(Json(service::webhook_secret(&state).await?))
}

/// `GET /api/v1/settings/ai-openai-key`: whether a key is stored, read without decrypting it.
pub(in crate::routes) async fn openai_key(
    State(state): State<AppState>,
    _caller: Caller<AnyAccount>,
) -> ApiResult<Json<CredentialState>> {
    Ok(Json(service::openai_key(&state).await?))
}

/// `GET /api/v1/settings/ticket-webhook-secret`: configured when it is a secret the webhook can use.
pub(in crate::routes) async fn ticket_webhook_secret(
    State(state): State<AppState>,
    _caller: Caller<AnyAccount>,
) -> ApiResult<Json<CredentialState>> {
    Ok(Json(service::ticket_webhook_secret(&state).await?))
}

/// `GET /api/v1/settings/ticket-ca`: whether a CA is pinned, its first certificate's subject and the bundle's
/// earliest expiry — read without the dates, so a lapsed CA is shown to be replaced; a stored text that no
/// longer reads as a CA (a row edited by hand) is pinned with neither. An administrator's: the CA's name maps
/// the internal PKI the tracker's URL, withheld from other roles, sits behind.
pub(in crate::routes) async fn ticket_ca(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
) -> ApiResult<Json<TicketCaState>> {
    Ok(Json(service::ticket_ca(&state).await?))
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
    Ok(Json(
        service::test_model_endpoint(&state, caller.account.role).await?,
    ))
}
