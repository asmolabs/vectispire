//! The wire side of the domain's `ai`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::ai`.

use crate::settings::AiProvider;
use serde::Deserialize;
use serde::Serialize;

/// `POST /api/v1/settings/ollama-test`: what the configured endpoint answers. **The URL is an
/// administrator's to read**: a security lead gets `null` and sentences naming no host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct EndpointCheck {
    /// The host answered at all.
    pub reachable: bool,
    /// The configured model is among those it holds — apart from `reachable`: a reachable Ollama
    /// without the model is the commonest misconfiguration.
    pub model_installed: bool,
    pub model: String,
    pub url: Option<String>,
    pub models: Vec<String>,
    pub detail: String,
    pub provider: AiProvider,
    /// A destination outside is permitted — not "the code left".
    pub remote_allowed: bool,
}
