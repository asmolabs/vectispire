//! The wire side of the domain's `problem`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::problem`.

use serde::Deserialize;
use serde::Serialize;

/// RFC 9457 problem document, the members Vectispire sends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Problem {
    #[serde(rename = "type", default = "about_blank")]
    pub kind: String,
    pub title: String,
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    /// A [`ProblemCode`], or a module's own (`issue-changed-meanwhile`…), or `http-<status>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
    /// Quoted by a 500 so the operator can find the failure in the log, which the client never sees.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    /// Beside `target-already-registered`, when the caller sees the target already filed: the screen
    /// leads to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_repository_id: Option<i64>,
    /// The facts a refusal's sentence states, as members a screen reads without parsing it — Java's
    /// extension members (`affectedIssues`, `integration`…).
    #[serde(flatten, default, skip_serializing_if = "serde_json::Map::is_empty")]
    pub members: serde_json::Map<String, serde_json::Value>,
}

pub fn about_blank() -> String {
    "about:blank".to_owned()
}
