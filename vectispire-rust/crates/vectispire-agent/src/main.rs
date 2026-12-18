//! `vectispire-agent`.
//!
//! **The executor is chosen once, at start** (`VECTISPIRE_AGENT_EXECUTOR`: `docker`, the default, or
//! `kubernetes`, decision 0045), and a misconfigured one stops the start — the same rule as the
//! durations. A daemon that is down is not a misconfiguration: the agent announces itself, reports its
//! executor unavailable with the reason, and the control plane hands it nothing until it answers.

use vectispire_agent::agent::Agent;
use vectispire_agent::config::AgentConfig;
use vectispire_scanning::Chosen;

const SETTLE_GRACE: std::time::Duration = std::time::Duration::from_secs(15);

#[tokio::main]
async fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .json()
        .init();
    // A refusal is logged in its own words: returned from `main`, the runtime would print its `Debug` —
    // `Invalid { name: …, reason: "…" }`, quotes escaped — to standard error, beside the JSON log.
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!("the agent stops: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let config = AgentConfig::from_env()?;
    if config.is_cleartext() {
        tracing::warn!(url = %config.url, "the control plane is reached over plain HTTP on this machine's loopback");
    }
    // The sealing pair's generation: the control plane keeps the newest it accepted, so a restarted
    // agent's key replaces the last one and a replayed older one does not.
    let generation = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))?;
    let executor = Chosen::from_config(&config.executor, &|name| std::env::var(name).ok()).await?;
    tracing::info!(executor = %vectispire_scanning::executor::Executor::kind(&executor), "executor chosen");
    let agent = Agent::new(&config, executor, generation)?;
    let hostname = hostname();
    agent
        .announce(&hostname, &platform(), env!("CARGO_PKG_VERSION"))
        .await?;
    let served = agent.serve(shutdown()).await?;
    agent.executor().settle(SETTLE_GRACE).await;
    tracing::info!(?served, "agent stopped");
    Ok(())
}

/// `linux/arm64`: the system and the architecture, spelled as an image's platform is (`amd64`, `arm64`).
/// The architecture is what the control plane needs: with no platform set for image scans, the daemon
/// beside this agent pulls this machine's variant, and a fleet of two architectures fingerprints one
/// image's packages twice (`agent_admin::unpinned_architectures`). The system alone could not say so.
fn platform() -> String {
    let architecture = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    format!("{}/{architecture}", std::env::consts::OS)
}

/// What the agents screen names the host by — Java's `LocalHost.name()`. A container's `HOSTNAME`, a
/// Windows `COMPUTERNAME`, else `/etc/hostname`; empty when none says, which the control plane records
/// as no hostname.
fn hostname() -> String {
    ["HOSTNAME", "COMPUTERNAME"]
        .into_iter()
        .find_map(|name| std::env::var(name).ok())
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|name| name.trim().to_owned())
        .unwrap_or_default()
}

/// SIGTERM — what an orchestrator sends — or Ctrl-C. The running scans are then handed back before the
/// process exits; the orchestrator's grace period is where an operator decides how long that may take.
async fn shutdown() {
    #[cfg(unix)]
    {
        let terminate = async {
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(mut signal) => {
                    signal.recv().await;
                }
                Err(error) => {
                    tracing::warn!(
                        "SIGTERM cannot be listened for ({error}); Ctrl-C still stops the agent"
                    );
                    std::future::pending::<()>().await;
                }
            }
        };
        tokio::select! {
            () = terminate => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    tracing::info!(
        "shutdown requested: no new scans; waiting for the running ones to be handed back"
    );
}
