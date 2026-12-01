//! `vectispire-agent`.

use vectispire_agent::config::AgentConfig;
use vectispire_agent::protocol::{Client, Hello};
use vectispire_domain::agent;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .json()
        .init();
    let config = AgentConfig::from_env()?;
    if config.is_cleartext() {
        tracing::warn!(url = %config.url, "the control plane is reached over plain HTTP: the agent's token travels in clear");
    }
    let client = Client::new(&config)?;
    let hostname = std::env::var("HOSTNAME").unwrap_or_default();
    let identity = client
        .hello(&Hello {
            contract_version: agent::CURRENT.to_string(),
            hostname: &hostname,
            platform: std::env::consts::OS,
            scanner_engine: "none",
            sealing_public_key: "",
            version: env!("CARGO_PKG_VERSION"),
        })
        .await?;
    tracing::info!(?identity, "announced to the control plane");

    // Said, never skipped: claiming a scan this build cannot run would take it from an agent that can.
    Err("this build of the agent runs no scanner yet (the clone, the container runner and the scanners are the next \
         step of the port): it announced itself and claims nothing — run the Java agent to scan"
        .into())
}
