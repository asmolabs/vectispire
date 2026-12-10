//! The model client — Java's `AiReviewService`, its I/O half: Ollama or an OpenAI-compatible API, reached
//! **only through the outbound guard and the pinned sender** ([`crate::pinned::OutboundHttp`]), the
//! guard asked again at every call, the connection pinned to the addresses it checked, no redirect.
//!
//! **The endpoint must stay internal**: what is sent is the estate's findings, and a well-formed public URL
//! is what an exfiltration channel looks like. `InternalRequired` unless a person acknowledged a public
//! endpoint (`ai_review_allow_remote_url`) — the rule governs the URL, not the provider.
//!
//! **Read once per call**: the provider, its URL, its key and the request are that one's; a provider the
//! governor switched off is refused (409, opened by [`ai::UNAVAILABLE`]), never swapped for the other.

use crate::error::{ApiError, ApiResult};
use crate::pinned::{Call, Method, OutboundHttp};
use crate::state::AppState;
use std::sync::Arc;
use std::time::Duration;
use vectispire_crypto::{Context, SecretState};
use vectispire_domain::ai::{self, Message, ModelSettings};
use vectispire_domain::integrations::{Integration, IntegrationDisabled};
use vectispire_domain::settings::AiProvider;

/// Why a call to the model did not answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ModelError {
    /// The configured provider's integration is off: refused, never the other provider.
    #[error("{}", ai::UNAVAILABLE)]
    Disabled(Integration),
    /// The endpoint is not an API root, or the guard refused it.
    #[error("{0}")]
    Refused(String),
    /// No answer, an answer outside 2xx, or not JSON.
    #[error("{0}")]
    Failed(String),
}

/// A disabled provider's refusal: the integration's own 409, opened by `AI unavailable — provider disabled.`
#[must_use]
pub fn unavailable(integration: Integration) -> ApiError {
    let mut error = ApiError::from(IntegrationDisabled(integration));
    error.detail = format!("{} {}", ai::UNAVAILABLE, error.detail);
    error
}

impl From<ModelError> for ApiError {
    fn from(error: ModelError) -> Self {
        match error {
            ModelError::Disabled(integration) => unavailable(integration),
            ModelError::Refused(reason) | ModelError::Failed(reason) => Self::new(
                axum::http::StatusCode::BAD_GATEWAY,
                vectispire_domain::problem::ProblemCode::Unavailable,
                reason,
            ),
        }
    }
}

/// The configuration as this call reads it.
///
/// # Errors
/// The settings cannot be read.
pub async fn settings(state: &AppState) -> ApiResult<ModelSettings> {
    let snapshot = vectispire_storage::settings_admin::snapshot(&state.db).await?;
    Ok(ModelSettings::of(&snapshot))
}

/// The guard's label as Java's `validatedUrl` writes it: the provider's wire name.
const fn guard_label(provider: AiProvider) -> &'static str {
    match provider {
        AiProvider::Ollama => "ollama URL",
        AiProvider::Openai => "openai URL",
    }
}

/// The validated endpoint, trailing slashes dropped — **revalidated at every call**: the setting may have
/// been written straight into the database, or predate the guard.
///
/// # Errors
/// [`ModelError::Refused`].
pub async fn validated_url(state: &AppState, model: &ModelSettings) -> Result<String, ModelError> {
    let root = model
        .api_root()
        .map_err(|e| ModelError::Refused(e.to_string()))?
        .to_owned();
    let guard = Arc::clone(&state.egress.guard);
    let policy = model.policy();
    let label = guard_label(model.provider);
    let checked = tokio::task::spawn_blocking(move || {
        guard
            .validate(&root, policy, label)
            .map(|_| root)
            .map_err(|refused| refused.to_string())
    })
    .await
    .map_err(|e| ModelError::Failed(format!("the endpoint could not be checked ({e}).")))?;
    checked
        .map(|url| ai::without_trailing_slashes(&url).to_owned())
        .map_err(ModelError::Refused)
}

/// The provider's authentication: OpenAI's key, opened. **An unreadable key sends nothing** rather than
/// the ciphertext — "missing" is diagnosable; an encrypted blob refused as "invalid key" is not.
async fn authentication(state: &AppState, model: &ModelSettings) -> Vec<(String, String)> {
    let mut headers = vec![("Accept".to_owned(), "application/json".to_owned())];
    if model.provider != AiProvider::Openai || !model.has_openai_key() {
        return headers;
    }
    let key = state
        .keys
        .open(&model.sealed_openai_key, &Context::openai_key())
        .await;
    if key.state == SecretState::Unreadable {
        tracing::error!(
            "The stored OpenAI key cannot be decrypted by any configured key — the request would go out unauthenticated and be refused. Set the API key again."
        );
        return headers;
    }
    headers.push((
        "Authorization".to_owned(),
        format!("Bearer {}", key.plain.expose()),
    ));
    headers
}

fn door(state: &AppState, model: &ModelSettings) -> OutboundHttp {
    let seconds = u64::try_from(model.timeout_seconds).unwrap_or(300);
    OutboundHttp::with_timeout(
        Arc::clone(&state.egress.guard),
        Duration::from_secs(seconds),
    )
}

/// The models the host holds — **never fails**: unreachable, or a provider switched off (which is not
/// asked at all), answers the suggestions, never presented as installed.
pub async fn available_models(state: &AppState, model: &ModelSettings) -> Vec<String> {
    if !model.provider_enabled {
        return model.suggestions();
    }
    let listed = async {
        let url = validated_url(state, model).await?;
        let headers = authentication(state, model).await;
        let label = model.provider.wire_name();
        let response = door(state, model)
            .call(Call {
                method: Method::Get,
                url: &format!("{url}{}", ai::models_path(model.provider)),
                policy: model.policy(),
                label,
                headers: &headers,
                body: None,
                trust: None,
            })
            .await
            .map_err(|e| ModelError::Failed(e.to_string()))?;
        match response.status {
            404 => Ok(Vec::new()),
            200..=299 => serde_json::from_str::<serde_json::Value>(&response.body)
                .map(|payload| ai::read_models(model.provider, &payload))
                .map_err(|_| ModelError::Failed(format!("{label}: the answer is not JSON."))),
            status => Err(ModelError::Failed(format!("{label}: HTTP {status}."))),
        }
    };
    match listed.await {
        Ok(models) if !models.is_empty() => models,
        Ok(_) => model.suggestions(),
        Err(error) => {
            tracing::warn!(
                provider = model.provider.wire_name(),
                %error,
                "the model host is unreachable while listing models — suggestions returned"
            );
            model.suggestions()
        }
    }
}

/// One exchange with the configured provider, returning the assistant's text. The registry is asked here,
/// on every call: a provider switched off is refused, never swapped.
///
/// # Errors
/// [`ModelError`].
pub async fn chat(
    state: &AppState,
    model: &ModelSettings,
    messages: &[Message],
) -> Result<String, ModelError> {
    if !model.provider_enabled {
        return Err(ModelError::Disabled(model.integration()));
    }
    let url = validated_url(state, model).await?;
    let headers = authentication(state, model).await;
    let body = ai::chat_body(model.provider, &model.model, messages).to_string();
    let label = model.provider.wire_name();
    let response = door(state, model)
        .call(Call {
            method: Method::Post,
            url: &format!("{url}{}", ai::chat_path(model.provider)),
            policy: model.policy(),
            label,
            headers: &headers,
            body: Some(&body),
            trust: None,
        })
        .await
        .map_err(|e| ModelError::Failed(e.to_string()))?;
    if !(200..300).contains(&response.status) {
        return Err(ModelError::Failed(format!(
            "{label}: HTTP {}.",
            response.status
        )));
    }
    ai::read_chat(model.provider, &response.body).map_err(|e| ModelError::Failed(e.to_string()))
}
