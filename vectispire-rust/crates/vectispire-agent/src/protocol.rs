//! The agent protocol, client side — Java's `AgentProtocol`.

use crate::config::AgentConfig;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    #[error("the control plane refused the agent's token (401): check VECTISPIRE_AGENT_TOKEN")]
    Unauthorized,
    #[error("the control plane does not serve this agent's contract: {0}")]
    ContractMismatch(String),
    #[error("the control plane answered {status}: {detail}")]
    Refused { status: u16, detail: String },
    #[error("the control plane could not be reached: {0}")]
    Transport(#[from] reqwest::Error),
}

#[derive(Debug, Serialize)]
pub struct Hello<'a> {
    pub contract_version: String,
    pub hostname: &'a str,
    pub platform: &'a str,
    pub scanner_engine: &'a str,
    /// Unsigned, for a control plane older than decision 0031; a current one believes only the
    /// signed announcement. Empty: this agent holds no sealing key yet.
    pub sealing_public_key: &'a str,
    pub version: &'a str,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Identity {
    pub id: Option<String>,
    pub name: Option<String>,
    pub contract_version: Option<String>,
    pub credentials_mode: Option<String>,
    pub max_concurrent: u32,
}

#[derive(Debug)]
pub struct Client {
    http: reqwest::Client,
    base: String,
    token: String,
}

impl Client {
    pub fn new(config: &AgentConfig) -> Result<Self, ProtocolError> {
        let http = reqwest::Client::builder()
            // No redirect: a token is sent to the host it was issued for, and nowhere a 302 points.
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .build()?;
        Ok(Self {
            http,
            base: config.url.clone(),
            token: config.token.clone(),
        })
    }

    /// Announces the agent and checks the contract; the identity the control plane gave it.
    pub async fn hello(&self, hello: &Hello<'_>) -> Result<Identity, ProtocolError> {
        let response = self
            .http
            .post(format!("{}/api/v1/agent/hello", self.base))
            .bearer_auth(&self.token)
            .timeout(Duration::from_secs(30))
            .json(hello)
            .send()
            .await?;
        match response.status() {
            StatusCode::CONFLICT => Err(ProtocolError::ContractMismatch(detail(response).await)),
            StatusCode::UNAUTHORIZED => Err(ProtocolError::Unauthorized),
            status if status.is_success() => Ok(response.json().await?),
            status => Err(ProtocolError::Refused {
                status: status.as_u16(),
                detail: detail(response).await,
            }),
        }
    }
}

async fn detail(response: reqwest::Response) -> String {
    let text = response.text().await.unwrap_or_default();
    serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|v| v.get("detail").and_then(|d| d.as_str()).map(str::to_owned))
        // Cut: an answer from a misconfigured proxy can be a whole HTML page.
        .unwrap_or_else(|| text.chars().take(200).collect())
}
