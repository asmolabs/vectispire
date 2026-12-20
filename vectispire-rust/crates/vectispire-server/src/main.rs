//! `vectispire` — the control plane; `vectispire migrate --from … --to …` converts a Java database
//! into a Rust one (`vectispire_server::migration`); `vectispire upgrade-schema` applies this version's
//! migrations to its own database and exits, serving nothing; `vectispire reset-second-factor` clears an
//! account's second factor when no administrator can from the screen, audited, and exits; `vectispire
//! reseal-secrets` seals every value still under a previous key again under the current one, audited, and exits —
//! the end of a key rotation; `vectispire probe` asks the running instance's health and exits 0 when it is up.

use std::net::SocketAddr;
use std::sync::Arc;
use vectispire_server::clock::Clock;
use vectispire_server::config::Config;
use vectispire_server::outbound::{Outbound, SystemResolver};
use vectispire_server::{AppState, router};
use vectispire_storage::{Database, migrate};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    match std::env::args().nth(1).as_deref() {
        Some("migrate") => {
            let code = migrate_command(std::env::args().skip(2)).await;
            std::process::exit(i32::from(code));
        }
        Some(UPGRADE_SCHEMA) => {
            let code = upgrade_schema_command(std::env::args().skip(2)).await;
            std::process::exit(i32::from(code));
        }
        Some(RESET_SECOND_FACTOR) => {
            let code = reset_second_factor_command(std::env::args().skip(2)).await;
            std::process::exit(i32::from(code));
        }
        Some(RESEAL_SECRETS) => {
            let code = reseal_secrets_command(std::env::args().skip(2)).await;
            std::process::exit(i32::from(code));
        }
        Some("verify") => {
            // The offline verifier, as `vectispire-verify` runs it: no configuration read, no database opened.
            let args: Vec<String> = std::env::args().skip(2).collect();
            let code =
                vectispire_verify::cli::run(&args, &mut std::io::stdout(), &mut std::io::stderr());
            std::process::exit(i32::from(code));
        }
        Some(PROBE) => {
            // The port the instance listens on, read as a start reads it; nothing else of the configuration, which
            // the probe's environment — the container's — holds whole, secrets included.
            let port = std::env::var("VECTISPIRE_PORT")
                .ok()
                .and_then(|p| p.parse().ok())
                .unwrap_or(3180);
            let up = vectispire_server::probe::healthy(port).await;
            std::process::exit(if up { 0 } else { 1 });
        }
        _ => {}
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
    // The configuration refused a start with no key that seals (`config::sealing_custody`): without
    // `ENCRYPTION_KEY` here, Vault Transit seals — said, since it is the one start without the key.
    if config.keys.current().is_none() {
        tracing::info!(
            local_keys_that_open = config.keys.readers().count(),
            "ENCRYPTION_KEY is not set: Vault Transit seals every new secret; the local keys, if any, only open what they sealed before"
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
    let antivirus = antivirus(config.antivirus, &outbound.guard).await?;
    let breached_passwords = breached_passwords(config.breached_passwords).await?;
    let sign_on = config.sign_on;
    single_sign_on_warnings(&sign_on);
    let instance = config.instance.clone();
    let state = AppState::builder(db.clone(), clock.clone(), keys)
        .scanning(config.scanning)
        .outbound(outbound)
        .access(
            config.scim,
            vectispire_domain::bearer_ceiling::FailureCeiling::new(
                config.bearer_failures.0,
                config.bearer_failures.1,
            ),
        )
        .signing(config.signing)
        .sign_on(sign_on)
        .metrics_token(config.metrics_token)
        .sign_in_bucket(vectispire_server::sign_in_bucket::SignInBucket::new(
            config.sign_in_attempts.0,
            config.sign_in_attempts.1,
        ))
        .brand(config.brand)
        .vex_author(config.vex_author)
        .own_sbom(config.sbom_dir)
        .tracked_branches(config.tracked_branches)
        .evidence_raw_cap(config.evidence_raw_cap)
        .controls(config.controls)
        .threat_feeds(config.threat_feeds)
        .audit_anchoring(config.audit_anchoring)
        .mail(config.mail)
        .reports(report_executor(
            &config.reports,
            &config.executor_env,
            &instance,
        )?)
        .worker(built_in_worker(
            &config.worker,
            &config.executor_env,
            &instance,
        )?)
        .pipeline(config.pipeline)
        .antivirus(antivirus)
        .breached_passwords(breached_passwords)
        .instance(instance)
        .build()?;
    if let Some(relay) = &state.egress.mail {
        tracing::info!(relay = ?relay, "mail relay configured");
    }
    // A rotation left half-way is said at every start, store by store, while a previous key is still needed.
    vectispire_server::encryption_census::warn_at_start(&state).await;
    if state.access.trusted_proxies.none() {
        tracing::info!(
            "No trusted proxies configured — X-Forwarded-For is ignored. Set VECTISPIRE_TRUSTED_PROXIES when running behind a reverse proxy or a load balancer."
        );
    }
    // Said, since the endpoint itself says nothing: it refuses everybody alike, configured or not.
    if state.access.metrics_token.is_some() {
        tracing::info!(
            path = vectispire_server::metrics::PATH,
            "metrics endpoint enabled"
        );
    } else {
        tracing::info!(
            "No metrics token configured (VECTISPIRE_METRICS_SCRAPE_TOKEN): the metrics endpoint refuses every request."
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
        .documents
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
    if state.access.sign_on.configured() {
        let warming = state.clone();
        tokio::spawn(async move {
            match warming.access.sign_on.warm_up(&warming).await {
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
    let stopping = state.work.shutdown.clone();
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
    // The changes whose clients went away, and every audit entry still being written — the jobs' just
    // aborted included: they run on tasks the runtime would drop with the process, the entry with them.
    vectispire_server::pipeline::drain(&state.work.tasks, TASKS_GRACE).await;
    // The scanner and report plugin containers a stopped run left being removed, so none outlives the process unswept.
    let _ = tokio::join!(
        state.work.worker.settle(REMOVALS_GRACE),
        state.work.reports.settle(REMOVALS_GRACE),
    );
    tracing::info!("stopped");
    Ok(())
}

/// How long the requests in flight are given once the process is told to stop.
const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(35);
/// How long the background jobs' supervisors are waited for after that.
const JOBS_GRACE: std::time::Duration = std::time::Duration::from_secs(10);
/// How long the detached changes and the audit appends are waited for after that.
const TASKS_GRACE: std::time::Duration = std::time::Duration::from_secs(15);
/// How long the built-in worker's and report plugins' container removals are waited for after that.
const REMOVALS_GRACE: std::time::Duration = std::time::Duration::from_secs(15);

/// `vectispire migrate`: its log on standard output, a line per step, timestamped; the libraries' own
/// warnings on standard error. Exits 0 when the target is converted, 2 when nothing was written (a
/// refusal), 1 when the target was written and is left marked unfinished.
async fn migrate_command(arguments: impl Iterator<Item = String>) -> u8 {
    use std::io::Write as _;
    use vectispire_server::config::{
        encryption_keys, outbound_settings_for, read_secret, vault_settings,
    };
    use vectispire_server::migration::{self, Arguments, Endpoint, Side};

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let mut log = |line: &str| {
        let at = vectispire_kernel::instant::Instant::now().truncated_to_seconds();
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
        let mut databases = vec![arguments.from.as_str(), arguments.to.as_str()];
        let configured = env("VECTISPIRE_DB_URL")
            .filter(|url| !url.chars().all(vectispire_kernel::text::is_java_whitespace));
        if let Some(configured) = configured.as_deref() {
            databases.push(configured);
        }
        let outbound = outbound_settings_for(&env, &databases)?;
        let keys = encryption_keys(&secret)?;
        let vault = vault_settings(&env, &secret, &files)?;
        let guard = Outbound::new(outbound, Arc::new(SystemResolver)).guard;
        let keys = custody(keys, vault, &guard)
            .await
            .map_err(|refused| migration::MigrationError::Refused(refused.to_string()))?;
        migration::run(&from, &to, keys, arguments.options, &mut log).await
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

/// The subcommand that brings the database to this version's schema and exits.
///
/// **Not `migrate-…`**: `vectispire migrate` is the one-shot conversion of a Java database into a new one, run
/// once in an installation's life with a reader on Java's side; this runs at every upgrade, on Vectispire 2's
/// own database, in place. A name sharing that prefix would read as a variant of the conversion, and a
/// mistyped one would run the other. "Upgrade" and "schema" are the words the operator's guide uses for the
/// step, and the log line it waits for is the start's own: `schema up to date`.
const UPGRADE_SCHEMA: &str = "upgrade-schema";

/// `vectispire probe`: the image's `HEALTHCHECK` ([`vectispire_server::probe`]).
const PROBE: &str = "probe";

/// `vectispire upgrade-schema`: the start's migration step alone, under the schema owner's account, so that
/// the account allowed to change the schema never serves a request (`docs/en/SWITCH_TO_RUST.md`, "Database
/// accounts and their privileges"). Reads the database settings and nothing else; its log on standard output,
/// a line per outcome, as `vectispire migrate`'s. Exits 0 with the schema current, 1 when the migration or the
/// connection failed, 2 when it refused before connecting (an argument, the settings).
async fn upgrade_schema_command(mut arguments: impl Iterator<Item = String>) -> u8 {
    use std::io::Write as _;
    use vectispire_storage::migrate;

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let log = |line: &str| {
        let at = vectispire_kernel::instant::Instant::now().truncated_to_seconds();
        let _ = writeln!(
            std::io::stdout().lock(),
            "{} {UPGRADE_SCHEMA}: {line}",
            at.java_string()
        );
    };
    if let Some(argument) = arguments.next() {
        log(&format!(
            "{argument:?} is not understood: `vectispire {UPGRADE_SCHEMA}` takes no argument, the database is VECTISPIRE_DB_URL with VECTISPIRE_DB_USER and VECTISPIRE_DB_PASSWORD (or VECTISPIRE_DB_PASSWORD_FILE)"
        ));
        return 2;
    }
    let url =
        match vectispire_server::config::database_url(&|name| std::env::var(name).ok(), &|path| {
            std::fs::read_to_string(path).ok()
        }) {
            Ok(url) => url,
            Err(refused) => {
                log(&format!("{refused}: nothing was done"));
                return 2;
            }
        };
    // As a start migrates: two connections, one holding the migration lock while the other applies the scripts,
    // and no statement timeout — a schema change cut half-way is worse than a slow one.
    let upgraded = async {
        let db = Database::connect(&url, 2).await?;
        let known = migrate::migrations(db.engine())?
            .iter()
            .map(|m| m.version)
            .max();
        let report = migrate::migrate(&db).await?;
        Ok::<_, vectispire_storage::StorageError>((known, report))
    }
    .await;
    match upgraded {
        Ok((known, report)) => {
            let applied = if report.applied.is_empty() {
                "nothing to apply".to_owned()
            } else {
                format!("applied {:?}", report.applied)
            };
            let version = report.future.iter().copied().max().or(known);
            let version = version.map_or_else(|| "none".to_owned(), |v| v.to_string());
            log(&format!(
                "schema up to date at version {version}: {applied}"
            ));
            if !report.future.is_empty() {
                log(&format!(
                    "the database also holds {:?}, newer than this build: a newer version migrated it, and this one starts on it as it is",
                    report.future
                ));
            }
            0
        }
        Err(failed) => {
            log(&format!("the schema was not brought up to date: {failed}"));
            1
        }
    }
}

const RESET_SECOND_FACTOR: &str = "reset-second-factor";

/// `vectispire reset-second-factor <username> --confirm <username> [--force]` ([`vectispire_server::second_factor_reset`]):
/// the name twice, so a slip of the keyboard or of the shell's history resets nobody else's. Reads the database
/// settings and the audit mirror's path, nothing else — no `ENCRYPTION_KEY`, no listener. Its log on standard
/// output, a line per outcome. Exits 0 when the factor was reset or there was none, 1 when the database failed or
/// the entry could not be written, 2 when it refused and changed nothing.
async fn reset_second_factor_command(arguments: impl Iterator<Item = String>) -> u8 {
    use std::io::Write as _;
    use vectispire_server::second_factor_reset::{self, Outcome, Refused};

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let log = |line: &str| {
        let at = vectispire_kernel::instant::Instant::now().truncated_to_seconds();
        let _ = writeln!(
            std::io::stdout().lock(),
            "{} {RESET_SECOND_FACTOR}: {line}",
            at.java_string()
        );
    };
    let usage = format!(
        "usage: vectispire {RESET_SECOND_FACTOR} <username> --confirm <username> [--force] — the database is VECTISPIRE_DB_URL with VECTISPIRE_DB_USER and VECTISPIRE_DB_PASSWORD (or VECTISPIRE_DB_PASSWORD_FILE)"
    );
    let arguments: Vec<String> = arguments.collect();
    let second_factor_reset::Arguments { username, force } =
        match second_factor_reset::arguments(&arguments) {
            Ok(read) => read,
            Err(refused) => {
                log(&format!("{refused}: nothing was done — {usage}"));
                return 2;
            }
        };
    let env = |name: &str| std::env::var(name).ok();
    let url = match vectispire_server::config::database_url(&env, &|path| {
        std::fs::read_to_string(path).ok()
    }) {
        Ok(url) => url,
        Err(refused) => {
            log(&format!("{refused}: nothing was done"));
            return 2;
        }
    };
    let db = match Database::connect(&url, 2).await {
        Ok(db) => db,
        Err(failed) => {
            log(&format!("the database cannot be reached: {failed}"));
            return 1;
        }
    };
    // The entry is mirrored where the control plane mirrors its own, or the verification would report it
    // as missing from the mirror.
    let mirror = vectispire_server::audit_mirror::FileMirror::configured(
        env("VECTISPIRE_AUDIT_MIRROR").as_deref(),
    );
    let audit = match mirror {
        Some(file) => vectispire_storage::audit::AuditWriter::mirrored(Arc::new(file)),
        None => vectispire_storage::audit::AuditWriter::new(),
    };
    let operator = second_factor_reset::operator(
        env("USER").or_else(|| env("LOGNAME")).as_deref(),
        env("HOSTNAME").as_deref(),
    );
    let outcome = second_factor_reset::reset(
        &db,
        &audit,
        &username,
        &operator,
        force,
        Clock::System.now(),
    )
    .await;
    audit.tasks().close();
    audit.tasks().wait().await;
    match outcome {
        Ok(Outcome::Reset { .. }) => {
            log(&format!(
                "the second factor of {username} is reset and its sessions are closed; audited as {operator}. Its next sign-in with the password goes to the enrolment"
            ));
            0
        }
        Ok(Outcome::NoFactor) => {
            log(&format!(
                "{username} holds no second factor: nothing was done"
            ));
            0
        }
        Err(refused @ (Refused::Storage(_) | Refused::Unaudited { .. })) => {
            log(&refused.to_string());
            1
        }
        Err(refused) => {
            log(&format!("{refused}: nothing was done"));
            2
        }
    }
}

const RESEAL_SECRETS: &str = "reseal-secrets";

/// `vectispire reseal-secrets [--check | --bind-git-token-hosts]` ([`vectispire_server::reseal`]): every value a
/// previous key still opens sealed again under `ENCRYPTION_KEY` — or into Vault, under its custody — then the
/// census read back: how many values remain under a previous key, and how many no key opens. `--check` writes
/// nothing and only counts. `--bind-git-token-hosts` also seals again, for its row and its host, each HTTPS
/// token still sealed for its row alone ([`reseal::GitTokenHosts`]): once, after a conversion from Vectispire 1.
///
/// Reads the settings a start reads for its keys — the database, `ENCRYPTION_KEY`,
/// `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS`, Vault's — and the audit mirror's path; serves nothing. Safe beside a
/// serving instance: every write is conditional on the value read. Its log on standard output, a line per outcome.
/// Exits 0 when no value depends on a previous key and every value opens, 1 when values remain under a previous
/// key or the pass failed, 2 when it refused and wrote nothing, 3 when nothing depends on a previous key but values
/// no configured key opens remain.
async fn reseal_secrets_command(arguments: impl Iterator<Item = String>) -> u8 {
    use std::io::Write as _;
    use vectispire_server::config::{
        database_url, encryption_keys, outbound_settings, read_secret, vault_settings,
    };
    use vectispire_server::reseal;

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let mut log = |line: &str| {
        let at = vectispire_kernel::instant::Instant::now().truncated_to_seconds();
        let _ = writeln!(
            std::io::stdout().lock(),
            "{} {RESEAL_SECRETS}: {line}",
            at.java_string()
        );
    };
    let arguments: Vec<String> = arguments.collect();
    let (check, hosts) = match arguments.as_slice() {
        [] => (false, reseal::GitTokenHosts::Leave),
        [flag] if flag == "--check" => (true, reseal::GitTokenHosts::Leave),
        [flag] if flag == "--bind-git-token-hosts" => (false, reseal::GitTokenHosts::Bind),
        _ => {
            log(&format!(
                "{arguments:?} is not understood: nothing was done — usage: vectispire {RESEAL_SECRETS} [--check | --bind-git-token-hosts]"
            ));
            return 2;
        }
    };
    let env = |name: &str| std::env::var(name).ok();
    let files = |path: &str| std::fs::read_to_string(path).ok();
    let secret = |name: &str| read_secret(name, &env, &files);
    let settings = database_url(&env, &files).and_then(|url| {
        Ok((
            url,
            outbound_settings(&env)?,
            encryption_keys(&secret)?,
            vault_settings(&env, &secret, &files)?,
        ))
    });
    let (url, outbound, keys, vault) = match settings {
        Ok(read) => read,
        Err(refused) => {
            log(&format!("{refused}: nothing was done"));
            return 2;
        }
    };
    let guard = Outbound::new(outbound, Arc::new(SystemResolver)).guard;
    let keys = match custody(keys, vault, &guard).await {
        Ok(keys) => keys,
        Err(refused) => {
            log(&format!("{refused}: nothing was done"));
            return 1;
        }
    };
    let under_vault = keys.transit().is_some();
    if !check && !keys.can_seal() {
        log(&format!(
            "{}: nothing was done",
            if under_vault {
                "the Vault Transit key is not derived, so nothing can be sealed into it"
            } else {
                "ENCRYPTION_KEY is not set, so there is no key to seal under — set it to the new key, and the old one in VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS"
            }
        ));
        return 2;
    }
    let db = match Database::connect(&url, 2).await {
        Ok(db) => db,
        Err(failed) => {
            log(&format!("the database cannot be reached: {failed}"));
            return 1;
        }
    };
    if !check {
        let now = Clock::System.now();
        let moved = match reseal::reseal(&db, &keys, hosts, now, &mut log).await {
            Ok(done) => done.iter().map(|tally| tally.resealed).sum::<u64>(),
            Err(stopped) => {
                log(&stopped.to_string());
                return 1;
            }
        };
        if moved > 0 && !audited(&db, &env, moved, under_vault, now).await {
            log(&format!(
                "{moved} value(s) were re-sealed, but the audit entry could not be written: record who ran this, and when"
            ));
            return 1;
        }
    }
    let verdict = match vectispire_server::encryption_census::census(&db, &keys).await {
        Ok(census) => reseal::verdict(&census, under_vault),
        Err(failed) => {
            log(&format!("the census could not be read back: {failed}"));
            return 1;
        }
    };
    for line in &verdict.lines {
        log(line);
    }
    verdict.exit
}

/// One audit entry for a pass that moved values, under the operating system's user and host — mirrored where the
/// control plane mirrors its own, or the chain's verification would miss it there.
async fn audited(
    db: &Database,
    env: &dyn Fn(&str) -> Option<String>,
    moved: u64,
    under_vault: bool,
    now: vectispire_kernel::instant::Instant,
) -> bool {
    use vectispire_domain::audit::AuditOperation;
    use vectispire_storage::audit::{AuditWriter, Record};
    let mirror = vectispire_server::audit_mirror::FileMirror::configured(
        env("VECTISPIRE_AUDIT_MIRROR").as_deref(),
    );
    let audit = match mirror {
        Some(file) => AuditWriter::mirrored(Arc::new(file)),
        None => AuditWriter::new(),
    };
    let operator = vectispire_server::second_factor_reset::operator(
        env("USER").or_else(|| env("LOGNAME")).as_deref(),
        env("HOSTNAME").as_deref(),
    );
    let record = Record {
        user_id: Some(operator),
        ..Record::new(
            AuditOperation::SettingUpdated,
            "encryption",
            format!(
                "{moved} sealed value(s) re-sealed {} from the command line (vectispire {RESEAL_SECRETS})",
                if under_vault {
                    "into Vault"
                } else {
                    "under the current ENCRYPTION_KEY"
                }
            ),
        )
    };
    let written = audit.append(db, &record, now).await.is_ok();
    audit.tasks().close();
    audit.tasks().wait().await;
    written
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

/// The antivirus every upload is scanned by: clamd checked now — `PING`, then a stream as long as the largest upload —
/// and the start stopped when it is configured and would not scan one; without `VECTISPIRE_CLAMAV_ADDRESS`, said
/// once in the log.
async fn antivirus(
    settings: Option<vectispire_server::antivirus::clamd::ClamdSettings>,
    guard: &vectispire_server::outbound::OutboundGuard,
) -> Result<vectispire_server::antivirus::Antivirus, vectispire_server::antivirus::StartRefused> {
    let Some(settings) = settings else {
        tracing::warn!(
            "No antivirus configured (VECTISPIRE_CLAMAV_ADDRESS): uploaded files — checklist proofs, workbooks, imports — are stored and read without a malware scan (ASVS V5.4.3 not active)."
        );
        return Ok(vectispire_server::antivirus::Antivirus::Off);
    };
    let address = settings.address();
    let antivirus = vectispire_server::antivirus::start(Some(settings), Arc::clone(guard))
        .await
        .inspect_err(|refused| tracing::error!(%refused, "the antivirus stops the start"))?;
    tracing::info!(
        clamd = address,
        verified_bytes = vectispire_server::antivirus::UploadKind::largest().ceiling(),
        "antivirus: ClamAV scans every upload"
    );
    Ok(antivirus)
}

/// The breached-password list, opened and checked now — a file that is not Have I Been Pwned's SHA-1 list
/// ordered by hash stops the start; without `VECTISPIRE_BREACHED_PASSWORDS_FILE`, said once in the log.
async fn breached_passwords(
    path: Option<std::path::PathBuf>,
) -> Result<
    Option<Arc<vectispire_server::breached_passwords::BreachedPasswords>>,
    Box<dyn std::error::Error>,
> {
    let Some(path) = path else {
        tracing::warn!(
            "No breached-password list (VECTISPIRE_BREACHED_PASSWORDS_FILE): new passwords are not checked against known breaches (ASVS V6.2.12 not active)."
        );
        return Ok(None);
    };
    let list = tokio::task::spawn_blocking(move || {
        vectispire_server::breached_passwords::BreachedPasswords::open(&path)
    })
    .await?
    .inspect_err(|refused| {
        tracing::error!(%refused, "VECTISPIRE_BREACHED_PASSWORDS_FILE stops the start");
    })?;
    tracing::info!(
        file = %list.path().display(),
        "breached passwords: every new password is checked against the list, offline"
    );
    Ok(Some(Arc::new(list)))
}

/// The report plugins' executor on this control plane's container endpoint — none when the built-in worker's
/// switch is off, and requests are then refused rather than queued for nobody.
fn report_executor(
    settings: &vectispire_server::reports::ReportSettings,
    executor_env: &vectispire_server::config::ExecutorEnv,
    instance: &vectispire_server::state::Instance,
) -> Result<vectispire_server::reports::Reports, Box<dyn std::error::Error>> {
    use vectispire_server::reports::{DockerExecutor, ReportExecutor, Reports};
    if !settings.executor {
        tracing::info!(
            "VECTISPIRE_EMBEDDED_WORKER is off: no report plugin runs on this control plane"
        );
        return Ok(Reports::of_instance(None, settings, instance));
    }
    let docker =
        DockerExecutor::from_env(&|name| executor_env.lookup(name), settings.mirror.clone())
            .map_err(|refused| format!("the report plugins' container endpoint: {refused}"))?;
    let executor: std::sync::Arc<dyn ReportExecutor> = std::sync::Arc::new(docker);
    Ok(Reports::of_instance(Some(executor), settings, instance))
}

/// The built-in worker on this control plane's container endpoint — off when its switch is, and this control
/// plane then scans nothing itself: every scan is an agent's.
fn built_in_worker(
    settings: &vectispire_server::worker::WorkerSettings,
    executor_env: &vectispire_server::config::ExecutorEnv,
    instance: &vectispire_server::state::Instance,
) -> Result<vectispire_server::worker::BuiltInWorker, Box<dyn std::error::Error>> {
    use vectispire_server::worker::{BuiltInWorker, docker_executor};
    if !settings.enabled {
        tracing::info!("VECTISPIRE_EMBEDDED_WORKER is off: no scan runs on this control plane");
        return Ok(BuiltInWorker::off());
    }
    let executor = docker_executor(&|name| executor_env.lookup(name))?;
    let worker = BuiltInWorker::on_instance(executor, settings.clone(), instance);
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
