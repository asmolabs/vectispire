//! `vectispire` — the control plane; `vectispire migrate --from … --to …` converts a Java database
//! into a Rust one (`vectispire_server::migration`).

use std::net::SocketAddr;
use std::sync::Arc;
use vectispire_server::clock::Clock;
use vectispire_server::config::Config;
use vectispire_server::outbound::{Outbound, SystemResolver};
use vectispire_server::{AppState, router};
use vectispire_storage::{Database, migrate};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().nth(1).as_deref() == Some("migrate") {
        let code = migrate_command(std::env::args().skip(2)).await;
        std::process::exit(i32::from(code));
    }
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
    } else if config.keys.current().is_none() {
        tracing::warn!(
            "ENCRYPTION_KEY is not set: the previous keys open what they sealed, but no secret can be stored until it is"
        );
    }

    // Flyway's rules: a changed, failed or out-of-order migration stops the start here. On a connection of
    // its own, with no statement timeout: a schema change cut half-way is worse than a slow start. Two
    // connections: one holds the migration lock while the other applies the scripts.
    {
        let schema = Database::connect(&config.database_url, 2).await?;
        let report = migrate::migrate(&schema).await?;
        tracing::info!(applied = report.applied.len(), "schema up to date");
    }
    let db = Database::connect_with(
        &config.database_url,
        vectispire_storage::PoolSettings {
            statement_timeout: config.database_statement_timeout,
            ..vectispire_storage::PoolSettings::unbounded(config.database_connections)
        },
    )
    .await?;

    let clock = Clock::System;
    let outbound = Outbound::new(config.outbound, Arc::new(SystemResolver));
    tracing::info!(
        reserved = outbound.guard.reserved().len(),
        restricted = outbound.git_hosts.restricts(),
        "outbound guard ready"
    );
    let keys = custody(config.keys, config.vault, &outbound.guard).await?;
    let sign_on = config.sign_on;
    single_sign_on_warnings(&sign_on);
    let state = AppState::configured(db.clone(), clock.clone(), keys, config.scanning, outbound)?
        .with_access(
            config.scim,
            vectispire_domain::bearer_ceiling::FailureCeiling::new(
                config.bearer_failures.0,
                config.bearer_failures.1,
            ),
        )?
        .with_signing(config.signing)?
        .with_sign_on(sign_on)?
        .with_sign_in_bucket(vectispire_server::sign_in_bucket::SignInBucket::new(
            config.sign_in_attempts.0,
            config.sign_in_attempts.1,
        ))?
        .with_brand(config.brand)?
        .with_controls(config.controls)?
        .with_threat_feeds(vectispire_server::threat_feeds::FeedSources::from_env()?)?
        .with_mail(vectispire_server::mail::Relay::from_env(clock.now())?)?
        .with_reports(report_executor(&config.reports)?)?
        .with_worker(built_in_worker(&config.worker)?)?
        .with_pipeline(config.pipeline)?;
    if let Some(relay) = &state.mail {
        tracing::info!(relay = ?relay, "mail relay configured");
    }
    // A rotation left half-way is said at every start, store by store, while a previous key is still needed.
    vectispire_server::encryption_census::warn_at_start(&state).await;
    if state.trusted_proxies.none() {
        tracing::info!(
            "No trusted proxies configured — X-Forwarded-For is ignored. Set VECTISPIRE_TRUSTED_PROXIES when running behind a reverse proxy or a load balancer."
        );
    }
    match &state.audit_mirror {
        Some(mirror) => tracing::info!(path = %mirror.path().display(), "audit mirror configured"),
        None => tracing::info!(
            "No audit mirror configured (VECTISPIRE_AUDIT_MIRROR): the deletion of the newest audit entries is invisible to the chain."
        ),
    }
    // Java's `SigningKeyService` constructor: a revoked generated key stops the start; the record of
    // published keys is re-sealed under the current ENCRYPTION_KEY and the vouched-for keys adopted.
    state
        .signing
        .start(vectispire_server::signing::Store::from(&state))
        .await?;
    if let Some((username, password)) = &config.bootstrap {
        vectispire_server::bootstrap::first_account(&state, username, password.clone())
            .await
            .inspect_err(
                |error| tracing::error!(%error, "the bootstrap account stops the start"),
            )?;
    }

    // The provider's description read now, so a misconfigured issuer is said at start — without stopping it:
    // the password is the way in while the realm is unreachable, and the first sign-on reads it again.
    if state.sign_on.configured() {
        let warming = state.clone();
        tokio::spawn(async move {
            match warming.sign_on.warm_up(&warming).await {
                Ok(()) => tracing::info!("single sign-on provider discovered"),
                Err(failure) => {
                    tracing::warn!(%failure, "single sign-on provider not discovered yet");
                }
            }
        });
    }
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    // Supervised: a panic is logged, the job started again, and the probe says DOWN while it keeps failing.
    let jobs = vectispire_server::maintenance::spawn(&state);
    tracing::info!(jobs = jobs.len(), "background jobs started");
    tracing::info!(address = %config.listen, "listening");
    let stopping = state.shutdown.clone();
    let server = axum::serve(
        listener,
        router(state.clone(), config.ui_dir.as_deref())
            .into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(stopping.clone().cancelled_owned());
    // On SIGTERM or ctrl-c: the token stops the listener and the jobs together; the requests in flight get the
    // grace to finish — an agent's long poll is 30 s — and are dropped past it, with the process.
    tokio::select! {
        served = server => served?,
        () = async {
            shutdown().await;
            stopping.cancel();
            tokio::time::sleep(SHUTDOWN_GRACE).await;
        } => tracing::warn!("requests still open at the end of the shutdown's grace: dropped"),
    }
    stopping.cancel();
    vectispire_server::maintenance::stop(jobs, JOBS_GRACE).await;
    tracing::info!("stopped");
    Ok(())
}

/// How long the requests in flight are given once the process is told to stop.
const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(35);
/// How long the background jobs' supervisors are waited for after that.
const JOBS_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

/// `vectispire migrate`: its log on standard output, a line per step, timestamped; the libraries' own
/// warnings on standard error. Exits 0 when the target is converted, 2 when nothing was written (a
/// refusal), 1 when the target was written and is left marked unfinished.
async fn migrate_command(arguments: impl Iterator<Item = String>) -> u8 {
    use std::io::Write as _;
    use vectispire_server::config::{encryption_keys, read_secret, vault_settings};
    use vectispire_server::migration::{self, Arguments, Endpoint, Side};

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let mut log = |line: &str| {
        let at = vectispire_domain::instant::Instant::now().truncated_to_seconds();
        let _ = writeln!(
            std::io::stdout().lock(),
            "{} migrate: {line}",
            at.java_string()
        );
    };
    let env = |name: &str| std::env::var(name).ok();
    let files = |path: &str| std::fs::read_to_string(path).ok();
    let secret = |name: &str| read_secret(name, &env, &files);
    let outcome = async {
        let arguments = Arguments::parse(arguments)?;
        let from = Endpoint::parse(&arguments.from, Side::From, &secret)?;
        let to = Endpoint::parse(&arguments.to, Side::To, &secret)?;
        let keys = encryption_keys(&secret)?;
        let vault = vault_settings(&env, &secret, &files)?;
        let guard = Outbound::unrestricted().guard;
        let keys = custody(keys, vault, &guard)
            .await
            .map_err(|refused| migration::MigrationError::Refused(refused.to_string()))?;
        migration::run(&from, &to, keys, &mut log).await
    }
    .await;
    match outcome {
        Ok(_) => 0,
        Err(error) => {
            log(&error.to_string());
            error.exit_code()
        }
    }
}

/// The deployment's key custody: the local keys, or Vault Transit beside them — its key read now, and the start
/// stopped when Vault does not answer: never a quiet fallback to the local key.
async fn custody(
    keys: vectispire_crypto::Keyring,
    vault: Option<vectispire_server::kms::VaultSettings>,
    guard: &vectispire_server::outbound::OutboundGuard,
) -> Result<vectispire_server::kms::Kms, vectispire_server::kms::VaultError> {
    use vectispire_server::kms::{Kms, Transit};
    let Some(settings) = vault else {
        return Ok(Kms::Local(keys));
    };
    if settings.endpoint.starts_with("http:") {
        tracing::warn!(
            endpoint = settings.endpoint,
            "Vault is reached over plain HTTP: its token and every secret sealed or opened cross the network in the clear. Use https:// (and VECTISPIRE_ENCRYPTION_VAULT_CA for a private CA)."
        );
    }
    let transit = Transit::start(settings, Arc::clone(guard))
        .await
        .inspect_err(|refused| tracing::error!(%refused, "Vault Transit stops the start"))?;
    tracing::info!(transit = ?transit, "key custody: HashiCorp Vault Transit");
    Ok(Kms::Vault {
        transit: Arc::new(transit),
        local: keys,
    })
}

/// The report plugins' executor on this control plane's container endpoint — none when the built-in worker's
/// switch is off, and requests are then refused rather than queued for nobody.
fn report_executor(
    settings: &vectispire_server::reports::ReportSettings,
) -> Result<vectispire_server::reports::Reports, Box<dyn std::error::Error>> {
    use vectispire_server::reports::{DockerExecutor, ReportExecutor, Reports};
    if !settings.executor {
        tracing::info!(
            "VECTISPIRE_EMBEDDED_WORKER is off: no report plugin runs on this control plane"
        );
        return Ok(Reports::new(None, settings));
    }
    let docker =
        DockerExecutor::from_env(&|name| std::env::var(name).ok(), settings.mirror.clone())
            .map_err(|refused| format!("the report plugins' container endpoint: {refused}"))?;
    let executor: std::sync::Arc<dyn ReportExecutor> = std::sync::Arc::new(docker);
    Ok(Reports::new(Some(executor), settings))
}

/// The built-in worker on this control plane's container endpoint — off when its switch is, and this control
/// plane then scans nothing itself: every scan is an agent's.
fn built_in_worker(
    settings: &vectispire_server::worker::WorkerSettings,
) -> Result<vectispire_server::worker::BuiltInWorker, Box<dyn std::error::Error>> {
    use vectispire_server::worker::{BuiltInWorker, docker_executor};
    if !settings.enabled {
        tracing::info!("VECTISPIRE_EMBEDDED_WORKER is off: no scan runs on this control plane");
        return Ok(BuiltInWorker::off());
    }
    let executor = docker_executor(&|name| std::env::var(name).ok())?;
    let worker = BuiltInWorker::on(executor, settings.clone());
    tracing::info!(
        identity = worker.identity().unwrap_or_default(),
        max_concurrent = settings.max_concurrent,
        labels = ?settings.labels,
        "built-in worker on"
    );
    Ok(worker)
}

/// What Java says at every start about single sign-on's switches: the two linking switches together, and the
/// password door asked closed with no provider behind it — refused, at error level.
fn single_sign_on_warnings(settings: &vectispire_server::single_sign_on::SignOnSettings) {
    if settings.link.warrant_a_warning() {
        tracing::warn!(
            "vectispire.oidc.link-privileged-accounts and vectispire.oidc.link-by-claim are both on: a privileged account without a second factor is linked to the first identity that signs on under its username. Keep it only for a realm where nobody chooses or edits their own username."
        );
    }
    if settings
        .methods()
        .refused_to_close_the_only_door(settings.password_requested)
    {
        tracing::error!(
            "VECTISPIRE_PASSWORD_LOGIN is false and no identity provider is configured, so password sign-in stays enabled: honouring it would leave no way to sign in at all. Set VECTISPIRE_OIDC_ISSUER, or leave password sign-in on."
        );
    }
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
