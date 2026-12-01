//! `vectispire` — the control plane.

use std::net::SocketAddr;
use vectispire_server::clock::Clock;
use vectispire_server::config::Config;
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

    let config = Config::from_env()?;
    tracing::info!(?config, "starting");
    if config.keys.is_empty() {
        tracing::warn!("ENCRYPTION_KEY is not set: no secret can be stored or read");
    }

    let db = Database::connect(&config.database_url, config.database_connections).await?;
    // Flyway's rules: a changed, failed or out-of-order migration stops the start here.
    let report = migrate::migrate(&db).await?;
    tracing::info!(applied = report.applied.len(), "schema up to date");

    let clock = Clock::System;
    let state = AppState::new(db.clone(), clock.clone(), config.keys)?;
    if let Some((username, password)) = &config.bootstrap {
        bootstrap(&state, username, password).await?;
    }

    let listener = tokio::net::TcpListener::bind(config.listen).await?;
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
    let well_formed = (2..=64).contains(&username.len())
        && username
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if !well_formed {
        return Err(
            "VECTISPIRE_BOOTSTRAP_USERNAME: 2 to 64 characters, letters, digits, \". _ -\"".into(),
        );
    }
    let hash = vectispire_crypto::hash_password(password)?;
    if users::create_first(&state.db, username, &hash, state.clock.now()).await? {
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
