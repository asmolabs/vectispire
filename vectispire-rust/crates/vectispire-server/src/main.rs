//! `vectispire` — the control plane.

use std::net::SocketAddr;
use std::sync::Arc;
use vectispire_domain::account::Username;
use vectispire_server::clock::Clock;
use vectispire_server::config::Config;
use vectispire_server::outbound::{Outbound, SystemResolver};
use vectispire_server::{AppState, router};
use vectispire_storage::{Database, migrate, users};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .json()
        .init();

    let config = Config::from_env().inspect_err(|error| {
        tracing::error!(%error, "the configuration stops the start");
    })?;
    tracing::info!(?config, "starting");
    if config.keys.is_empty() {
        tracing::warn!("ENCRYPTION_KEY is not set: no secret can be stored or read");
    }

    let db = Database::connect(&config.database_url, config.database_connections).await?;
    // Flyway's rules: a changed, failed or out-of-order migration stops the start here.
    let report = migrate::migrate(&db).await?;
    tracing::info!(applied = report.applied.len(), "schema up to date");

    let clock = Clock::System;
    let outbound = Outbound::new(config.outbound, Arc::new(SystemResolver));
    tracing::info!(
        reserved = outbound.guard.reserved().len(),
        restricted = outbound.git_hosts.restricts(),
        "outbound guard ready"
    );
    let state = AppState::configured(
        db.clone(),
        clock.clone(),
        config.keys,
        config.scanning,
        outbound,
    )?
    .with_access(
        config.scim,
        vectispire_domain::bearer_ceiling::FailureCeiling::new(
            config.bearer_failures.0,
            config.bearer_failures.1,
        ),
    )?
    .with_signing(config.signing)?
    .with_threat_feeds(vectispire_server::threat_feeds::FeedSources::from_env()?)?;
    // Java's `SigningKeyService` constructor: a revoked generated key stops the start; the record of
    // published keys is re-sealed under the current ENCRYPTION_KEY and the vouched-for keys adopted.
    state
        .signing
        .start(vectispire_server::signing::Store::from(&state))
        .await?;
    if let Some((username, password)) = &config.bootstrap {
        bootstrap(&state, username, password).await?;
    }

    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    for job in vectispire_server::maintenance::spawn(&state) {
        tracing::debug!(job = job.name, "background task started");
    }
    tracing::info!(address = %config.listen, "listening");
    axum::serve(
        listener,
        router(state, config.ui_dir.as_deref()).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown())
    .await?;
    Ok(())
}

/// The first account, from `VECTISPIRE_BOOTSTRAP_USERNAME`/`_PASSWORD`, when there is none: a
/// SUPERUSER that must change its password at first sign-in.
async fn bootstrap(
    state: &AppState,
    username: &str,
    password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let username =
        Username::try_from(username).map_err(|e| format!("VECTISPIRE_BOOTSTRAP_USERNAME: {e}"))?;
    let hash = vectispire_crypto::hash_password(password)?;
    if users::create_first(&state.db, &username, &hash, state.clock.now()).await? {
        tracing::info!(%username, "SUPERUSER account created — password change required at first login");
    }
    Ok(())
}

async fn shutdown() {
    let interrupt = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            signal.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! { () = interrupt => {}, () = terminate => {} }
    tracing::info!("shutting down");
}
