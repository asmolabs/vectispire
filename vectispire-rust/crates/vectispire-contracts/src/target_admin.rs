//! The wire side of the domain's `target_admin`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::target_admin`.

use crate::repository_url;

use serde::Deserialize;
use serde::Serialize;
use uuid::Uuid;

/// `POST` and `PATCH /api/v1/repositories…`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RepositoryRequest {
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub sub_path: Option<String>,
    /// Minutes; `0` clears the interval, back to the installation's default.
    #[serde(default)]
    pub scan_interval_minutes: Option<i32>,
    /// Empty clears it.
    #[serde(default)]
    pub scan_cron: Option<String>,
    #[serde(default)]
    pub scan_manual_only: Option<bool>,
    #[serde(default)]
    pub required_agent_label: Option<String>,
    /// Empty detaches the key.
    #[serde(default)]
    pub ssh_key_id: Option<String>,
    /// Empty detaches the token.
    #[serde(default)]
    pub https_token_id: Option<String>,
    #[serde(default)]
    pub tier: Option<String>,
}

/// `POST` and `PATCH /api/v1/containers…`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerRequest {
    #[serde(default)]
    pub registry: Option<String>,
    #[serde(default)]
    pub image_name: Option<String>,
    /// Empty is `latest`.
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub scan_interval_minutes: Option<i32>,
    #[serde(default)]
    pub scan_cron: Option<String>,
    #[serde(default)]
    pub scan_manual_only: Option<bool>,
    #[serde(default)]
    pub required_agent_label: Option<String>,
    #[serde(default)]
    pub tier: Option<String>,
}

/// The SSH keys and HTTPS tokens a repository may be attached to — **never their secrets**: a name to
/// choose by, and a token's host, which decides where it may be sent. The form's choices, and what a
/// submitted identifier is checked against.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct CredentialChoices {
    pub ssh_keys: Vec<SshKeyChoice>,
    pub https_tokens: Vec<HttpsTokenChoice>,
}

/// A project a target may be filed into, as the targets screen offers it: its id and `Solution / Project`
/// — a project's name is unique only within its solution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ProjectChoice {
    pub id: i64,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SshKeyChoice {
    pub id: Uuid,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct HttpsTokenChoice {
    pub id: Uuid,
    pub name: String,
    /// The one host the token is sent to.
    pub host: String,
}

impl CredentialChoices {
    /// The tokens a URL may carry: those bound to its host. The form offers no other, so the server's
    /// refusal never has to name a mismatch the screen could have prevented.
    #[must_use]
    pub fn tokens_for(&self, url: &str) -> Vec<&HttpsTokenChoice> {
        self.https_tokens
            .iter()
            .filter(|token| repository_url::has_host(url, &token.host))
            .collect()
    }
}
