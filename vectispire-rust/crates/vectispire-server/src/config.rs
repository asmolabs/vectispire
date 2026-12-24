//! Configuration, from the environment — the variables the Java control plane reads, so one
//! deployment file starts either.
//!
//! **Secrets as files.** `/run/secrets/<NAME>` answers `<NAME>` as the variable would (Java's
//! `configtree:` import), and `<NAME>_FILE` names a file explicitly. A variable, when set, wins.
//! The environment is the wrong place for a secret — any client of the Docker socket proxy reads
//! it through `inspect` — so the shipped compose hands them over as files.

use crate::database_url::{Credentials, DatabaseUrl, TlsSettings};
use crate::outbound::OutboundSettings;
use std::net::SocketAddr;
use std::path::PathBuf;
use vectispire_crypto::{EncryptionKey, Keyring};
use vectispire_domain::git_hosts::GitHostAllowlist;
use vectispire_domain::outbound::{self, Unreadable};
use vectispire_kernel::secret::Secret;
use vectispire_kernel::text::is_java_whitespace;

#[derive(thiserror::Error)]
pub enum ConfigError {
    #[error("{name}: {reason}")]
    Invalid { name: &'static str, reason: String },
    /// Where the daemon, the database or the cluster's API is cannot be read: Java's sentence, which
    /// names the variable itself (and never repeats a datasource URL, which may carry a password).
    #[error(transparent)]
    Reserved(#[from] Unreadable),
}

/// The sentence, not the structure: `main` returns this error, and Rust prints a returned error with
/// `Debug` — the operator would read `Reserved(DockerHostForm { value: … })` where Java's reason is due.
impl std::fmt::Debug for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

/// What the process needs to start.
pub struct Config {
    pub listen: SocketAddr,
    pub database_url: String,
    /// `VECTISPIRE_DB_POOL_SIZE`: the serving pool's connections, 16 by default ([`pool_size`]).
    pub database_connections: u32,
    /// `VECTISPIRE_DB_STATEMENT_TIMEOUT`: the longest one statement of the serving pool may run (the request
    /// deadline, `VECTISPIRE_REQUEST_TIMEOUT`, by default; `0` none). Never applied to the migrations, which run on
    /// a connection of their own before it.
    pub database_statement_timeout: Option<std::time::Duration>,
    /// The request pipeline's deadlines and load bound (`VECTISPIRE_REQUEST_TIMEOUT`,
    /// `VECTISPIRE_LONG_REQUEST_TIMEOUT`, `VECTISPIRE_MAX_CONCURRENT_REQUESTS`, [`crate::pipeline`]).
    pub pipeline: crate::pipeline::PipelineSettings,
    /// `ENCRYPTION_KEY`, the only key that seals, and the previous ones a rotation still reads. Without the
    /// current one no secret can be stored, and the routes that need one answer `encryption-key-missing`.
    pub keys: Keyring,
    /// `VECTISPIRE_ENCRYPTION_KMS_TYPE=vault` and its settings: Vault Transit seals, the keys above only open
    /// what they sealed before ([`crate::kms`]). `None`: the local keys hold custody.
    pub vault: Option<crate::kms::VaultSettings>,
    /// `VECTISPIRE_BOOTSTRAP_USERNAME` and `VECTISPIRE_BOOTSTRAP_PASSWORD`, the password a [`Secret`].
    pub bootstrap: Option<(String, Secret)>,
    /// The built interface (`dx build`), served with the API on one origin.
    pub ui_dir: Option<PathBuf>,
    pub scanning: crate::state::Scanning,
    /// Vectispire's own endpoints, refused to every outbound door, and the hosts repositories may be
    /// cloned from.
    pub outbound: OutboundSettings,
    /// SCIM provisioning: its token (`VECTISPIRE_SCIM_ENABLED`, `VECTISPIRE_SCIM_TOKEN[_FILE]`) and whether
    /// the directory may bind a privileged account (`VECTISPIRE_OIDC_LINK_PRIVILEGED_ACCOUNTS`).
    pub scim: crate::scim_auth::ScimSettings,
    /// `VECTISPIRE_METRICS_SCRAPE_TOKEN[_FILE]`: the bearer token the metrics endpoint is read with
    /// ([`crate::metrics`]), at least 32 characters or the start stops; unset, nobody reads it. `Debug` never shows
    /// it.
    pub metrics_token: Option<crate::metrics::MetricsToken>,
    /// Single sign-on (`VECTISPIRE_OIDC_*`, `VECTISPIRE_PASSWORD_LOGIN`): the provider when an issuer is set,
    /// the linking switches, the federated second factor. `Debug` never shows the client's secret.
    pub sign_on: crate::single_sign_on::SignOnSettings,
    /// Sign-in attempts per address and the window they refill over
    /// (`VECTISPIRE_SECURITY_LOGIN_ATTEMPTS_PER_WINDOW`, `VECTISPIRE_SECURITY_LOGIN_ATTEMPT_WINDOW`).
    pub sign_in_attempts: (u32, vectispire_kernel::instant::Duration),
    /// Refused bearer tokens a client may present per window (`VECTISPIRE_BEARER_FAILURES_PER_WINDOW`,
    /// `VECTISPIRE_BEARER_FAILURE_WINDOW`).
    pub bearer_failures: (u32, vectispire_kernel::instant::Duration),
    /// The document signing key (`VECTISPIRE_SIGNING_KEY[_FILE]`, a P-256 PKCS#8 PEM, read and checked here)
    /// and the ids `VECTISPIRE_SIGNING_REVOKED_KEYS` and `VECTISPIRE_SIGNING_ADOPT_UNSEALED_KEYS` list.
    /// `Debug` names the key by its id.
    pub signing: crate::signing::SigningSettings,
    /// The name the exported documents state (`VECTISPIRE_BRAND_NAME`, else `VECTISPIRE_BRANDING_NAME`, else
    /// `VECTISPIRE_INSTANCE_NAME`): the first one set wins, even empty, as Spring's nested placeholders read
    /// them; trimmed, and `Vectispire` when blank.
    pub brand: vectispire_domain::brand::Brand,
    /// The report plugins' executor: `VECTISPIRE_EMBEDDED_WORKER` (the built-in worker's switch, which Java puts
    /// it under), `VECTISPIRE_REPORT_CONCURRENCY`, `VECTISPIRE_REPORT_INTERVAL`, `VECTISPIRE_PLUGIN_REGISTRY`.
    pub reports: crate::reports::ReportSettings,
    /// The built-in worker: `VECTISPIRE_EMBEDDED_WORKER`, `VECTISPIRE_SCAN_MAX_CONCURRENT`,
    /// `VECTISPIRE_WORKER_LABELS`, `VECTISPIRE_WORKER_INTERVAL`.
    pub worker: crate::worker::WorkerSettings,
    /// The trusted proxies, each integration key's budget, the password throttle's ceilings and the audit
    /// mirror ([`crate::controls`]).
    pub controls: crate::controls::Controls,
    /// ClamAV's clamd, which scans every upload (`VECTISPIRE_CLAMAV_ADDRESS` and its timeouts,
    /// [`crate::antivirus`]); `None`: uploads are not scanned.
    pub antivirus: Option<crate::antivirus::clamd::ClamdSettings>,
    /// `HOSTNAME`: the host this process's claims are taken under, and the syslog header's HOSTNAME. Read here
    /// once — four modules read it each on its own before.
    pub instance: crate::state::Instance,
    /// Where CISA's KEV catalogue and FIRST's EPSS file are read from (`VECTISPIRE_KEV_*`, `VECTISPIRE_EPSS_*`).
    pub threat_feeds: crate::threat_feeds::FeedSources,
    /// The time-stamping authority the audit chain's head is anchored with (`VECTISPIRE_AUDIT_TSA_URL`,
    /// `…_CERT_FILE`, `…_ALLOW_PRIVATE`, `VECTISPIRE_AUDIT_ANCHOR_INTERVAL`); `None`: no URL, no anchoring.
    pub audit_anchoring: Option<crate::audit_anchoring::AnchorSettings>,
    /// The mail relay (`VECTISPIRE_MAIL_*`); `None`: no host, no relay. `Debug` never shows its password.
    pub mail: Option<crate::mail::Relay>,
    /// `VECTISPIRE_VEX_AUTHOR`: the author a VEX document names when the caller names none; unset, the brand.
    pub vex_author: Option<String>,
    /// `VECTISPIRE_SBOM_DIR`: where the image keeps Vectispire's own SBOMs.
    pub sbom_dir: Option<PathBuf>,
    /// `VECTISPIRE_FORGES_DISCOVERY_TRACKED_BRANCHES` (Java's `vectispire.forges.discovery.tracked-branches`): the
    /// branch names a forge discovery asks every repository about, comma-separated — `main,master,develop` unset.
    /// A name no branch could carry, or more than ten, stops the start.
    pub tracked_branches: vectispire_domain::forges::branches::TrackedBranches,
    /// `VECTISPIRE_EVIDENCE_RAW_MAX_BYTES` (Java's `vectispire.evidence.raw-max-bytes`): the most a scanner's
    /// output is kept compressed beside its scan — 16 MiB unset, at most 48 MiB. A larger output keeps its digest
    /// and size, never a part of it.
    pub evidence_raw_cap: u64,
    /// `VECTISPIRE_BREACHED_PASSWORDS_FILE`: Have I Been Pwned's SHA-1 list, opened and checked by `main`
    /// ([`crate::breached_passwords`]); `None`: no breached-password check.
    pub breached_passwords: Option<std::path::PathBuf>,
    /// Environment variables for the built-in worker and report plugins' container executors (`VECTISPIRE_DOCKER_HOST`,
    /// `DOCKER_HOST`, `VECTISPIRE_IMAGE_*`, `VECTISPIRE_PLUGIN_*`, `VECTISPIRE_VULNERABILITY_DB_DIR`, `HOME`,
    /// `VECTISPIRE_HOST_SSH`, `VECTISPIRE_EVIDENCE_RAW_MAX_BYTES`), captured once at start.
    pub executor_env: ExecutorEnv,
}

/// Container executor settings captured once from `Config`'s environment lookup so `main` never reads
/// `std::env::var` directly.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecutorEnv(std::collections::BTreeMap<String, String>);

impl ExecutorEnv {
    const KEYS: &[&str] = &[
        "VECTISPIRE_DOCKER_HOST",
        "DOCKER_HOST",
        "VECTISPIRE_IMAGE_SYFT",
        "VECTISPIRE_IMAGE_GRYPE",
        "VECTISPIRE_IMAGE_GITLEAKS",
        "VECTISPIRE_IMAGE_CHECKOV",
        "VECTISPIRE_IMAGE_SEMGREP",
        "VECTISPIRE_PLUGIN_REGISTRY",
        "VECTISPIRE_VULNERABILITY_DB_DIR",
        "HOME",
        "VECTISPIRE_PLUGIN_SIGNATURE_REQUIRED",
        "VECTISPIRE_HOST_SSH",
        vectispire_domain::scan_evidence::RAW_CAP_VARIABLE,
    ];

    fn from_lookup(env: &dyn Fn(&str) -> Option<String>) -> Self {
        let mut map = std::collections::BTreeMap::new();
        for &key in Self::KEYS {
            if let Some(value) = env(key) {
                map.insert(key.to_owned(), value);
            }
        }
        Self(map)
    }

    /// Look up a captured executor setting by variable name.
    #[must_use]
    pub fn lookup(&self, name: &str) -> Option<String> {
        self.0.get(name).cloned()
    }
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("listen", &self.listen)
            .field("database_connections", &self.database_connections)
            .field(
                "database_statement_timeout",
                &self.database_statement_timeout,
            )
            .field("pipeline", &self.pipeline)
            .field("keys", &self.keys)
            .field("vault", &self.vault)
            .field("bootstrap", &self.bootstrap)
            .field("ui_dir", &self.ui_dir)
            .field("outbound", &self.outbound)
            .field("scim", &self.scim)
            .field("metrics_token", &self.metrics_token)
            .field("sign_on", &self.sign_on)
            .field("sign_in_attempts", &self.sign_in_attempts)
            .field("bearer_failures", &self.bearer_failures)
            .field("signing", &self.signing)
            .field("reports", &self.reports)
            .field("worker", &self.worker)
            .field("controls", &self.controls)
            .field("antivirus", &self.antivirus)
            .field("instance", &self.instance)
            .field("threat_feeds", &self.threat_feeds)
            .field("audit_anchoring", &self.audit_anchoring)
            .field("mail", &self.mail)
            .field("vex_author", &self.vex_author)
            .field("sbom_dir", &self.sbom_dir)
            .field("tracked_branches", &self.tracked_branches)
            .field("evidence_raw_cap", &self.evidence_raw_cap)
            .field("breached_passwords", &self.breached_passwords)
            .field("executor_env", &self.executor_env)
            .finish_non_exhaustive()
    }
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(&|name| std::env::var(name).ok(), &|path| {
            std::fs::read_to_string(path).ok()
        })
    }

    /// From any source — the tests hand in maps.
    pub fn from_lookup(
        env: &dyn Fn(&str) -> Option<String>,
        read_file: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self, ConfigError> {
        let secret = |name: &str| read_secret(name, env, read_file);

        let port: u16 = env("VECTISPIRE_PORT")
            .map(|p| {
                p.parse().map_err(|_| ConfigError::Invalid {
                    name: "VECTISPIRE_PORT",
                    reason: format!("{p:?} is not a port"),
                })
            })
            .transpose()?
            .unwrap_or(3180);

        let database_url = database_url(env, read_file)?;
        let outbound = outbound_settings(env)?;

        let keys = encryption_keys(&secret)?;
        let vault = vault_settings(env, &secret, read_file)?;
        sealing_custody(env, &keys, vault.as_ref())?;

        let bootstrap = match (
            env("VECTISPIRE_BOOTSTRAP_USERNAME").map(|u| u.trim().to_owned()),
            secret("VECTISPIRE_BOOTSTRAP_PASSWORD"),
        ) {
            (Some(user), Some(password)) if !user.is_empty() && !password.is_empty() => {
                Some((user, Secret::new(password)))
            }
            _ => None,
        };

        let database_connections = pool_size(env)?;
        let pipeline = pipeline_settings(env, database_connections)?;
        Ok(Self {
            listen: SocketAddr::from(([0, 0, 0, 0], port)),
            database_url,
            database_connections,
            database_statement_timeout: statement_timeout(env, pipeline.deadline)?,
            pipeline,
            keys,
            vault,
            bootstrap,
            ui_dir: env("VECTISPIRE_UI_DIR")
                .filter(|d| !d.is_empty())
                .map(PathBuf::from),
            scanning: crate::state::Scanning {
                image_platform: env("VECTISPIRE_IMAGE_SCAN_PLATFORM")
                    .map(|p| p.trim().to_owned())
                    .filter(|p| !p.is_empty()),
                public_url: env("VECTISPIRE_PUBLIC_URL")
                    .map(|u| u.trim().to_owned())
                    .filter(|u| !u.is_empty()),
            },
            outbound,
            scim: scim_settings(env, read_file)?,
            metrics_token: metrics_token(env, read_file)?,
            sign_on: sign_on_settings(env, &secret, read_file)?,
            sign_in_attempts: sign_in_attempts(env)?,
            bearer_failures: bearer_failures(env)?,
            signing: crate::signing::SigningSettings::new(
                signing_key(&secret, read_file).as_deref(),
                &env("VECTISPIRE_SIGNING_REVOKED_KEYS").unwrap_or_default(),
                &env("VECTISPIRE_SIGNING_ADOPT_UNSEALED_KEYS").unwrap_or_default(),
            )
            .map_err(|refused| ConfigError::Invalid {
                name: "VECTISPIRE_SIGNING_KEY",
                reason: refused.to_string(),
            })?,
            brand: vectispire_domain::brand::Brand::new(
                [
                    "VECTISPIRE_BRAND_NAME",
                    "VECTISPIRE_BRANDING_NAME",
                    "VECTISPIRE_INSTANCE_NAME",
                ]
                .iter()
                .find_map(|name| env(name))
                .as_deref(),
            ),
            reports: report_settings(env)?,
            worker: worker_settings(env)?,
            controls: crate::controls::Controls::from_lookup(env)?,
            antivirus: crate::antivirus::settings(env)?,
            instance: crate::state::Instance::on(env("HOSTNAME").as_deref()),
            threat_feeds: crate::threat_feeds::FeedSources::from_lookup(env).map_err(
                |refused| ConfigError::Invalid {
                    name: refused.0,
                    reason: "must be true or false".to_owned(),
                },
            )?,
            audit_anchoring: audit_anchoring(env, read_file)?,
            // The relay's pinned CA is checked current at the start: the configuration is read at the start.
            mail: crate::mail::Relay::from_lookup(
                env,
                read_file,
                vectispire_kernel::instant::Instant::now(),
            )?,
            vex_author: env("VECTISPIRE_VEX_AUTHOR"),
            sbom_dir: env("VECTISPIRE_SBOM_DIR")
                .filter(|d| !d.is_empty())
                .map(PathBuf::from),
            tracked_branches: tracked_branches(env)?,
            evidence_raw_cap: vectispire_domain::scan_evidence::raw_cap(
                env(vectispire_domain::scan_evidence::RAW_CAP_VARIABLE).as_deref(),
            )
            .map_err(|reason| ConfigError::Invalid {
                name: vectispire_domain::scan_evidence::RAW_CAP_VARIABLE,
                reason,
            })?,
            breached_passwords: env("VECTISPIRE_BREACHED_PASSWORDS_FILE")
                .map(|path| path.trim().to_owned())
                .filter(|path| !path.is_empty())
                .map(std::path::PathBuf::from),
            executor_env: ExecutorEnv::from_lookup(env),
        })
    }
}

/// `VECTISPIRE_FORGES_DISCOVERY_TRACKED_BRANCHES`, checked whole: a list silently narrowed would read as "no
/// repository has trunk".
fn tracked_branches(
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<vectispire_domain::forges::branches::TrackedBranches, ConfigError> {
    const NAME: &str = "VECTISPIRE_FORGES_DISCOVERY_TRACKED_BRANCHES";
    vectispire_domain::forges::branches::TrackedBranches::parse(env(NAME).as_deref()).map_err(
        |reason| ConfigError::Invalid {
            name: NAME,
            reason: reason.to_string(),
        },
    )
}

/// `VECTISPIRE_DB_URL` as written. **Required**: Java fell back on `jdbc:mysql://localhost:3306/vectispire`, and
/// so did this port — a container started without the variable then spent its start retrying a database that
/// is never on its own loopback, and the log said "connection refused" where the cause was a missing setting.
/// Every shipped deployment names it (the compose, the chart, the image test, the drills).
///
/// # Errors
/// [`ConfigError::Invalid`] naming the variable, when it is unset or blank.
fn configured_database(env: &dyn Fn(&str) -> Option<String>) -> Result<String, ConfigError> {
    env(DB_URL)
        .filter(|url| !url.chars().all(is_java_whitespace))
        .ok_or_else(|| ConfigError::Invalid {
            name: DB_URL,
            reason: "is not set: name the database, e.g. jdbc:mysql://db:3306/vectispire, with VECTISPIRE_DB_USER and VECTISPIRE_DB_PASSWORD (or VECTISPIRE_DB_PASSWORD_FILE)".to_owned(),
        })
}

const DB_URL: &str = "VECTISPIRE_DB_URL";

/// The serving pool's default size — what it was before the variable existed.
pub(crate) const DEFAULT_POOL_SIZE: u32 = 16;
/// The largest pool accepted. A server's own ceiling is far below it (MySQL's `max_connections` is 151 by default,
/// PostgreSQL's 100) and every instance takes its pool *plus* the migrations' two: a value above this is a typo
/// (a missing separator, a byte count), not a sizing.
pub(crate) const MAX_POOL_SIZE: u32 = 1000;

/// `VECTISPIRE_DB_POOL_SIZE`: how many connections the serving pool holds at most; [`DEFAULT_POOL_SIZE`] unset.
/// The pool was fixed at sixteen, so an estate whose requests and nineteen jobs queued on it (503 after ten
/// seconds without a free connection) could only be helped by a rebuild, and one sharing a small server could not
/// shrink it. **0 and anything above [`MAX_POOL_SIZE`] stop the start**: a pool of none answers every request 503,
/// and a size the server refuses fails at the first busy hour, not at the start where the operator is watching.
///
/// # Errors
/// [`ConfigError::Invalid`] naming the variable.
pub(crate) fn pool_size(env: &dyn Fn(&str) -> Option<String>) -> Result<u32, ConfigError> {
    const NAME: &str = "VECTISPIRE_DB_POOL_SIZE";
    let Some(written) = env(NAME) else {
        return Ok(DEFAULT_POOL_SIZE);
    };
    written
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|size| (1..=MAX_POOL_SIZE).contains(size))
        .ok_or_else(|| ConfigError::Invalid {
            name: NAME,
            reason: format!(
                "{written:?} is not a number of connections from 1 to {MAX_POOL_SIZE} (unset: {DEFAULT_POOL_SIZE})"
            ),
        })
}

/// The URL sqlx connects with: `VECTISPIRE_DB_URL`, `VECTISPIRE_DB_USER` and `VECTISPIRE_DB_PASSWORD`, the TLS
/// settings. **All that `vectispire upgrade-schema` reads**: the schema owner's job is handed no
/// `ENCRYPTION_KEY`, no bootstrap password, nothing else a start needs.
///
/// # Errors
/// The URL, its options or its TLS settings refused ([`crate::database_url`]).
pub fn database_url(
    env: &dyn Fn(&str) -> Option<String>,
    read_file: &dyn Fn(&str) -> Option<String>,
) -> Result<String, ConfigError> {
    let configured_database = configured_database(env)?;
    let user = env("VECTISPIRE_DB_USER").unwrap_or_else(|| "vectispire".to_owned());
    let password = read_secret("VECTISPIRE_DB_PASSWORD", env, read_file).unwrap_or_default();
    let ssl_mode = env("VECTISPIRE_DB_SSL_MODE");
    let root_certificate = env("VECTISPIRE_DB_SSL_ROOT_CERT");
    // A JDBC URL carries no credentials: they are the two variables, as Java's datasource read them. sqlx's
    // own form keeps its own.
    DatabaseUrl {
        setting: "VECTISPIRE_DB_URL",
        url: &configured_database,
        credentials: configured_database
            .starts_with("jdbc:")
            .then_some(Credentials {
                user: Some(&user),
                password: Some(&password),
            }),
        tls: TlsSettings {
            mode: ssl_mode.as_deref(),
            root_certificate: root_certificate.as_deref(),
        },
    }
    .to_sqlx()
}

/// `VECTISPIRE_DB_STATEMENT_TIMEOUT`: a duration, `0` for none; **unset, the request deadline** (`deadline`,
/// `VECTISPIRE_REQUEST_TIMEOUT`, a minute by default).
///
/// Tied to the deadline because a statement outliving its request is work nobody waits for: at five minutes — five
/// deadlines — a `GET` answered 503 at sixty seconds left its query running four minutes more, holding a connection
/// of a pool of sixteen, and a client retrying stacked them. At the deadline, a statement ends no later than the
/// answer it was for would. The documents of the long routes (ten minutes) are many statements, none of which
/// should take a minute; the jobs' purges go a thousand rows a statement. A deployment whose estate makes one
/// statement legitimately longer sets the variable — up to `VECTISPIRE_LONG_REQUEST_TIMEOUT` is the sensible
/// ceiling. **On MySQL it bounds read-only `select`s only** (`max_execution_time`): a write is bounded by
/// `innodb_lock_wait_timeout` for its waits, and by nothing for its work.
fn statement_timeout(
    env: &dyn Fn(&str) -> Option<String>,
    deadline: std::time::Duration,
) -> Result<Option<std::time::Duration>, ConfigError> {
    const NAME: &str = "VECTISPIRE_DB_STATEMENT_TIMEOUT";
    match spring_duration(env, NAME)? {
        None => Ok(Some(deadline)),
        Some(zero) if zero.whole_milliseconds() == 0 => Ok(None),
        Some(timeout) => positive(NAME, timeout).map(Some),
    }
}

fn positive(
    name: &'static str,
    duration: vectispire_kernel::instant::Duration,
) -> Result<std::time::Duration, ConfigError> {
    u64::try_from(duration.whole_milliseconds())
        .ok()
        .filter(|&ms| ms > 0)
        .map(std::time::Duration::from_millis)
        .ok_or_else(|| ConfigError::Invalid {
            name,
            reason: "must be a positive duration".to_owned(),
        })
}

/// The request pipeline's bounds: the deadline must exceed the agent's long poll, or every idle agent's claim
/// would be answered 503; the long deadline is at least the standard one. The load bound follows the serving
/// pool of `connections` unless `VECTISPIRE_MAX_CONCURRENT_REQUESTS` sets it
/// ([`crate::pipeline::REQUESTS_PER_CONNECTION`]): a pool raised without the bound would otherwise be held to
/// the old one, and a bound left far above the pool queues requests for a connection instead of refusing them.
fn pipeline_settings(
    env: &dyn Fn(&str) -> Option<String>,
    connections: u32,
) -> Result<crate::pipeline::PipelineSettings, ConfigError> {
    const DEADLINE: &str = "VECTISPIRE_REQUEST_TIMEOUT";
    const LONG: &str = "VECTISPIRE_LONG_REQUEST_TIMEOUT";
    const IN_FLIGHT: &str = "VECTISPIRE_MAX_CONCURRENT_REQUESTS";
    let defaults = crate::pipeline::PipelineSettings::for_pool(connections);
    let deadline = spring_duration(env, DEADLINE)?
        .map(|d| positive(DEADLINE, d))
        .transpose()?
        .unwrap_or(defaults.deadline);
    let long_poll = std::time::Duration::from_secs(
        crate::routes::AGENT_LONG_POLL_SECONDS.unsigned_abs().into(),
    );
    if deadline <= long_poll {
        return Err(ConfigError::Invalid {
            name: DEADLINE,
            reason: format!(
                "must exceed the agents' {}-second long poll",
                long_poll.as_secs()
            ),
        });
    }
    let long_deadline = spring_duration(env, LONG)?
        .map(|d| positive(LONG, d))
        .transpose()?
        .unwrap_or(defaults.long_deadline);
    if long_deadline < deadline {
        return Err(ConfigError::Invalid {
            name: LONG,
            reason: format!("must be at least {DEADLINE}"),
        });
    }
    let max_in_flight = match env(IN_FLIGHT).filter(|v| !v.trim().is_empty()) {
        None => defaults.max_in_flight,
        Some(raw) => raw
            .trim()
            .parse::<usize>()
            .ok()
            .filter(|&n| n > 0)
            .ok_or_else(|| ConfigError::Invalid {
                name: IN_FLIGHT,
                reason: format!("{raw:?} is not a positive number of requests"),
            })?,
    };
    Ok(crate::pipeline::PipelineSettings {
        deadline,
        long_deadline,
        max_in_flight,
    })
}

/// `vectispire.worker.enabled` and `vectispire.reports.*`: the executor under the built-in worker's switch (on
/// by default), the pool's size (at least one), the worker's interval, and the plugins' mirror — refused at the
/// start when it is not a registry host, as the agent refuses it.
fn report_settings(
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<crate::reports::ReportSettings, ConfigError> {
    let defaults = crate::reports::ReportSettings::default();
    let concurrency = match env("VECTISPIRE_REPORT_CONCURRENCY").filter(|v| !v.trim().is_empty()) {
        None => defaults.concurrency,
        Some(raw) => raw
            .trim()
            .parse::<i64>()
            .map_err(|_| ConfigError::Invalid {
                name: "VECTISPIRE_REPORT_CONCURRENCY",
                reason: format!("{raw:?} is not a number"),
            })?
            .clamp(1, 64)
            .try_into()
            .unwrap_or(1),
    };
    let interval = spring_duration(env, "VECTISPIRE_REPORT_INTERVAL")?
        .map_or(defaults.interval, |d| {
            std::time::Duration::from_millis(u64::try_from(d.whole_milliseconds()).unwrap_or(0))
        });
    if interval.is_zero() {
        return Err(ConfigError::Invalid {
            name: "VECTISPIRE_REPORT_INTERVAL",
            reason: "the report worker's interval is positive".to_owned(),
        });
    }
    let mirror = env("VECTISPIRE_PLUGIN_REGISTRY")
        .filter(|m| !m.trim().is_empty())
        .map(|m| vectispire_scanning::plugins::require_mirror(&m))
        .transpose()
        .map_err(|refused| ConfigError::Invalid {
            name: "VECTISPIRE_PLUGIN_REGISTRY",
            reason: refused.to_string(),
        })?;
    Ok(crate::reports::ReportSettings {
        executor: boolean(env, "VECTISPIRE_EMBEDDED_WORKER", true)?,
        concurrency,
        interval,
        mirror,
    })
}

/// `vectispire.worker.*` — Java's `WorkerProperties`: on by default; the concurrency **refused at start below
/// one**, never read as another number — the switch for a host that does not scan is
/// `VECTISPIRE_EMBEDDED_WORKER`; the labels read as an agent's are; the interval positive.
fn worker_settings(
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<crate::worker::WorkerSettings, ConfigError> {
    const CONCURRENCY: &str = "VECTISPIRE_SCAN_MAX_CONCURRENT";
    let defaults = crate::worker::WorkerSettings::default();
    let max_concurrent = match env(CONCURRENCY).filter(|v| !v.trim().is_empty()) {
        None => defaults.max_concurrent,
        Some(raw) => {
            let count = raw
                .trim()
                .parse::<i64>()
                .map_err(|_| ConfigError::Invalid {
                    name: CONCURRENCY,
                    reason: format!("{raw:?} is not a number"),
                })?;
            u32::try_from(count)
                .ok()
                .filter(|&n| n >= 1)
                .ok_or_else(|| ConfigError::Invalid {
                    name: CONCURRENCY,
                    reason: "must be at least 1; to stop the built-in worker, set VECTISPIRE_EMBEDDED_WORKER=false (vectispire.worker.enabled)".to_owned(),
                })?
        }
    };
    let interval =
        spring_duration(env, "VECTISPIRE_WORKER_INTERVAL")?.map_or(Ok(defaults.interval), |d| {
            u64::try_from(d.whole_milliseconds())
                .ok()
                .filter(|&ms| ms > 0)
                .map(std::time::Duration::from_millis)
                .ok_or_else(|| ConfigError::Invalid {
                    name: "VECTISPIRE_WORKER_INTERVAL",
                    reason: "the built-in worker's interval is positive".to_owned(),
                })
        })?;
    Ok(crate::worker::WorkerSettings {
        enabled: boolean(env, "VECTISPIRE_EMBEDDED_WORKER", true)?,
        max_concurrent,
        labels: vectispire_domain::agent::labels(env("VECTISPIRE_WORKER_LABELS").as_deref()),
        interval,
    })
}

/// `VECTISPIRE_AUDIT_TSA_*`: unset URL, no anchoring. A URL without a pinned certificate stops the start — a
/// token nobody can verify is no anchor — and so does a certificate file that holds none.
fn audit_anchoring(
    env: &dyn Fn(&str) -> Option<String>,
    read_file: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<crate::audit_anchoring::AnchorSettings>, ConfigError> {
    use crate::audit_anchoring::{DEFAULT_INTERVAL, MIN_INTERVAL};
    let Some(url) = env("VECTISPIRE_AUDIT_TSA_URL")
        .map(|u| u.trim().to_owned())
        .filter(|u| !u.is_empty())
    else {
        return Ok(None);
    };
    const CERT: &str = "VECTISPIRE_AUDIT_TSA_CERT_FILE";
    let path = env(CERT)
        .map(|p| p.trim().to_owned())
        .filter(|p| !p.is_empty())
        .ok_or_else(|| ConfigError::Invalid {
            name: CERT,
            reason:
                "the TSA's certificate, or its CA's, is pinned when VECTISPIRE_AUDIT_TSA_URL is set"
                    .to_owned(),
        })?;
    let trusted = read_file(&path)
        .map(|pem| vectispire_crypto::timestamp::certificates_from_pem(&pem))
        .filter(|found| !found.is_empty())
        .ok_or_else(|| ConfigError::Invalid {
            name: CERT,
            reason: format!("{path} cannot be read or holds no PEM certificate"),
        })?;
    let policy = if boolean(env, "VECTISPIRE_AUDIT_TSA_ALLOW_PRIVATE", false)? {
        vectispire_domain::outbound::Policy::InternalAllowed
    } else {
        vectispire_domain::outbound::Policy::PublicOnly
    };
    let interval = match spring_duration(env, "VECTISPIRE_AUDIT_ANCHOR_INTERVAL")? {
        None => DEFAULT_INTERVAL,
        Some(d) => u64::try_from(d.whole_milliseconds())
            .ok()
            .map(std::time::Duration::from_millis)
            .filter(|d| *d >= MIN_INTERVAL)
            .ok_or_else(|| ConfigError::Invalid {
                name: "VECTISPIRE_AUDIT_ANCHOR_INTERVAL",
                reason: "at least one minute".to_owned(),
            })?,
    };
    Ok(Some(crate::audit_anchoring::AnchorSettings {
        url,
        trusted,
        policy,
        interval,
    }))
}

/// Spring's reading of a boolean setting (`StringToBooleanConverter`): `true`, `on`, `yes`, `1` and their
/// opposites, case aside; unset or blank is `default`; anything else stops the start, naming the setting.
pub(crate) fn boolean(
    env: &dyn Fn(&str) -> Option<String>,
    name: &'static str,
    default: bool,
) -> Result<bool, ConfigError> {
    let Some(value) = env(name).filter(|v| !v.trim().is_empty()) else {
        return Ok(default);
    };
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "on" | "yes" | "1" => Ok(true),
        "false" | "off" | "no" | "0" => Ok(false),
        _ => Err(ConfigError::Invalid {
            name,
            reason: format!("{value:?} is not a boolean"),
        }),
    }
}

/// `ScimProperties`: the token file wins over the variable (`SecretFile.read`, trimmed), and while SCIM is
/// enabled a token shorter than 32 characters stops the start. Switched off, nothing is checked and nothing
/// is accepted — a token left behind authenticates nobody.
fn scim_settings(
    env: &dyn Fn(&str) -> Option<String>,
    read_file: &dyn Fn(&str) -> Option<String>,
) -> Result<crate::scim_auth::ScimSettings, ConfigError> {
    const FILE: &str = "VECTISPIRE_SCIM_TOKEN_FILE";
    let link_privileged_accounts = boolean(env, "VECTISPIRE_OIDC_LINK_PRIVILEGED_ACCOUNTS", false)?;
    if !boolean(env, "VECTISPIRE_SCIM_ENABLED", false)? {
        return Ok(crate::scim_auth::ScimSettings {
            token: None,
            link_privileged_accounts,
        });
    }
    let token = match env(FILE)
        .map(|p| p.trim().to_owned())
        .filter(|p| !p.is_empty())
    {
        Some(path) => {
            let content = read_file(&path).ok_or_else(|| ConfigError::Invalid {
                name: FILE,
                reason: format!("{path} cannot be read"),
            })?;
            let secret = vectispire_kernel::text::java_trim(&content).to_owned();
            if secret.is_empty() {
                return Err(ConfigError::Invalid {
                    name: FILE,
                    reason: format!("{path} is empty"),
                });
            }
            Some(secret)
        }
        None => env("VECTISPIRE_SCIM_TOKEN").or_else(|| {
            read_file("/run/secrets/VECTISPIRE_SCIM_TOKEN")
                .map(|v| v.trim_end_matches(['\r', '\n']).to_owned())
        }),
    };
    let token = token
        .map(crate::scim_auth::ScimToken::new)
        .transpose()
        .map_err(|short| ConfigError::Invalid {
            name: "VECTISPIRE_SCIM_TOKEN",
            reason: short.to_string(),
        })?;
    Ok(crate::scim_auth::ScimSettings {
        token,
        link_privileged_accounts,
    })
}

/// `VECTISPIRE_METRICS_SCRAPE_TOKEN`, under Java 1.0's names so that a switch keeps its configuration: the file
/// `VECTISPIRE_METRICS_SCRAPE_TOKEN_FILE` names wins over the variable and stops the start when it cannot be read or
/// is empty — a token the operator meant to set, silently missing, is a monitoring that never authenticates —; then
/// the variable, `/run/secrets/VECTISPIRE_METRICS_SCRAPE_TOKEN`, and the file the Helm chart mounts, named after
/// Java's property (`/run/secrets/vectispire.metrics.scrape-token`). Trimmed; blank is unset; one too short to be
/// left in a deployment stops the start rather than being accepted until somebody guesses it.
fn metrics_token(
    env: &dyn Fn(&str) -> Option<String>,
    read_file: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<crate::metrics::MetricsToken>, ConfigError> {
    const NAME: &str = "VECTISPIRE_METRICS_SCRAPE_TOKEN";
    const FILE: &str = "VECTISPIRE_METRICS_SCRAPE_TOKEN_FILE";
    let token = match env(FILE)
        .map(|p| p.trim().to_owned())
        .filter(|p| !p.is_empty())
    {
        Some(path) => {
            let content = read_file(&path).ok_or_else(|| ConfigError::Invalid {
                name: FILE,
                reason: format!("{path} cannot be read"),
            })?;
            let token = vectispire_kernel::text::java_trim(&content).to_owned();
            if token.is_empty() {
                return Err(ConfigError::Invalid {
                    name: FILE,
                    reason: format!("{path} is empty"),
                });
            }
            Some(token)
        }
        None => env(NAME)
            .or_else(|| read_file(&format!("/run/secrets/{NAME}")))
            .or_else(|| read_file("/run/secrets/vectispire.metrics.scrape-token"))
            .map(|token| vectispire_kernel::text::java_trim(&token).to_owned())
            .filter(|token| !token.is_empty()),
    };
    token
        .map(crate::metrics::MetricsToken::new)
        .transpose()
        .map_err(|short| ConfigError::Invalid {
            name: NAME,
            reason: short.to_string(),
        })
}

/// `OidcProperties`, from the variables Spring's relaxed binding reads them from. **Present only with an
/// issuer**: without `VECTISPIRE_OIDC_ISSUER` — or with a blank one, which Java's start failed on — there is
/// no provider, and the other variables only say how a provider would be used. With one, the client id is
/// required, and an issuer that is no http(s) URL stops the start, naming the variable. The client's secret
/// is a credential: a variable, `VECTISPIRE_OIDC_CLIENT_SECRET_FILE`, `/run/secrets/VECTISPIRE_OIDC_CLIENT_SECRET`,
/// The document signing key: `VECTISPIRE_SIGNING_KEY[_FILE]` or `/run/secrets/VECTISPIRE_SIGNING_KEY`,
/// then the file the shipped compose mounts, named after Java's property
/// (`/run/secrets/vectispire.signing.key`). Without that last place an installation started from the
/// compose generates a new key and signs with it: every document the previous key signed stops
/// verifying against the one published.
fn signing_key(
    secret: &dyn Fn(&str) -> Option<String>,
    read_file: &dyn Fn(&str) -> Option<String>,
) -> Option<String> {
    secret("VECTISPIRE_SIGNING_KEY").or_else(|| {
        read_file("/run/secrets/vectispire.signing.key").filter(|pem| !pem.trim().is_empty())
    })
}

fn is_loopback_url(url: &reqwest::Url) -> bool {
    url.host_str().is_some_and(|host| {
        host == "localhost"
            || host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .is_ok_and(|address| address.is_loopback())
    })
}

/// or the file the shipped compose mounts, named after the property (`/run/secrets/vectispire.oidc.client-secret`).
fn sign_on_settings(
    env: &dyn Fn(&str) -> Option<String>,
    secret: &dyn Fn(&str) -> Option<String>,
    read_file: &dyn Fn(&str) -> Option<String>,
) -> Result<crate::single_sign_on::SignOnSettings, ConfigError> {
    use crate::single_sign_on::{
        ClientSecret, ProviderSettings, PublicOrigin, SignOnSettings, UnusableOrigin,
    };
    use vectispire_domain::oidc::{DEFAULT_MFA_AMR, LinkClaim, LinkRules, SecondFactorPolicy};
    let issuer = env("VECTISPIRE_OIDC_ISSUER").filter(|i| !i.trim().is_empty());
    let provider = match issuer {
        None => None,
        Some(issuer) => {
            let parsed = reqwest::Url::parse(&issuer)
                .ok()
                .filter(|url| matches!(url.scheme(), "http" | "https") && url.has_host())
                .ok_or_else(|| ConfigError::Invalid {
                    name: "VECTISPIRE_OIDC_ISSUER",
                    reason: format!("{issuer:?} is not an http(s) URL"),
                })?;
            // Plain HTTP only to this machine, matching Vault and PublicOrigin: client_secret,
            // authorization codes, tokens and JWKS cross the issuer connection (RC 1 security audit).
            if parsed.scheme() == "http" && !is_loopback_url(&parsed) {
                return Err(ConfigError::Invalid {
                    name: "VECTISPIRE_OIDC_ISSUER",
                    reason: format!(
                        "{issuer:?} is plain HTTP to a host that is not this machine: client credentials, authorization codes, tokens and JWKS would cross the network in clear. Give the issuer's https:// address, and VECTISPIRE_OIDC_CA for a private CA. Plain HTTP is accepted only to localhost, 127.0.0.0/8 or [::1]"
                    ),
                });
            }
            let client_id = env("VECTISPIRE_OIDC_CLIENT_ID")
                .filter(|c| !c.trim().is_empty())
                .ok_or(ConfigError::Invalid {
                    name: "VECTISPIRE_OIDC_CLIENT_ID",
                    reason: "VECTISPIRE_OIDC_ISSUER is set but VECTISPIRE_OIDC_CLIENT_ID is not; single sign-on needs both.".to_owned(),
                })?;
            let client_secret = secret("VECTISPIRE_OIDC_CLIENT_SECRET")
                .or_else(|| {
                    read_file("/run/secrets/vectispire.oidc.client-secret")
                        .map(|v| v.trim_end_matches(['\r', '\n']).to_owned())
                })
                .and_then(|s| ClientSecret::new(&s));
            Some(ProviderSettings {
                issuer,
                client_id,
                client_secret,
                name: env("VECTISPIRE_OIDC_NAME")
                    .filter(|n| !n.trim().is_empty())
                    .unwrap_or_else(|| "Single sign-on".to_owned()),
                // Required with a provider: the redirect URI is built on it and its scheme decides `Secure`;
                // Java followed the request's `Host` over plain HTTP.
                public_url: env("VECTISPIRE_PUBLIC_URL")
                    .filter(|u| !u.trim().is_empty())
                    .ok_or(UnusableOrigin::Missing)
                    .and_then(|u| PublicOrigin::parse(&u))
                    .map_err(|unusable| ConfigError::Invalid {
                        name: "VECTISPIRE_PUBLIC_URL",
                        reason: unusable.to_string(),
                    })?,
                // A realm behind a private CA, trusted for the provider alone and in place of the public
                // roots; a bundle that is not one, or has lapsed, stops the start in `PinnedCa`'s words.
                ca: secret("VECTISPIRE_OIDC_CA")
                    .filter(|pem| !pem.trim().is_empty())
                    .map(|pem| {
                        vectispire_domain::pinned_ca::PinnedCa::parse(
                            &pem,
                            vectispire_kernel::instant::Instant::now(),
                            vectispire_domain::pinned_ca::Subject::IDENTITY_PROVIDER,
                        )
                    })
                    .transpose()
                    .map_err(|refused| ConfigError::Invalid {
                        name: "VECTISPIRE_OIDC_CA",
                        reason: refused.0,
                    })?,
            })
        }
    };
    Ok(SignOnSettings {
        provider,
        password_requested: boolean(env, "VECTISPIRE_PASSWORD_LOGIN", true)?,
        link: LinkRules {
            by_claim: boolean(env, "VECTISPIRE_OIDC_LINK_BY_CLAIM", true)?,
            // Off unless the operator states it: a username is whatever the realm lets a person choose.
            claim: if boolean(env, "VECTISPIRE_OIDC_REALM_CONTROLS_USERNAMES", false)? {
                LinkClaim::Username
            } else {
                LinkClaim::VerifiedEmail
            },
            privileged: boolean(env, "VECTISPIRE_OIDC_LINK_PRIVILEGED_ACCOUNTS", false)?,
        },
        second_factor: SecondFactorPolicy::new(
            boolean(env, "VECTISPIRE_OIDC_REQUIRE_MFA", false)?,
            &env("VECTISPIRE_OIDC_MFA_AMR").unwrap_or_else(|| DEFAULT_MFA_AMR.to_owned()),
            &env("VECTISPIRE_OIDC_MFA_ACR").unwrap_or_default(),
        ),
    })
}

/// `SecurityLimits.bearerFailuresPerWindow` and `bearerFailureWindow`: sixty in five minutes unless set. A
/// window is written as Spring Boot reads a `Duration` — ISO-8601 (`PT5M`) or a number with a unit (`300s`,
/// `5m`; milliseconds without one).
fn bearer_failures(
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<(u32, vectispire_kernel::instant::Duration), ConfigError> {
    use vectispire_domain::bearer_ceiling::{DEFAULT_CAPACITY, DEFAULT_WINDOW};
    let capacity =
        match env("VECTISPIRE_BEARER_FAILURES_PER_WINDOW").filter(|v| !v.trim().is_empty()) {
            None => DEFAULT_CAPACITY,
            Some(value) => value
                .trim()
                .parse::<u32>()
                .map_err(|_| ConfigError::Invalid {
                    name: "VECTISPIRE_BEARER_FAILURES_PER_WINDOW",
                    reason: format!("{value:?} is not a number of failures"),
                })?,
        };
    let window =
        spring_duration(env, "VECTISPIRE_BEARER_FAILURE_WINDOW")?.unwrap_or(DEFAULT_WINDOW);
    Ok((capacity, window))
}

/// A `Duration` setting as Spring Boot reads one — ISO-8601 (`PT5M`) or a number with a unit (`300s`, `5m`;
/// milliseconds without one); unset or blank is `None`, anything else stops the start, naming the setting.
pub(crate) fn spring_duration(
    env: &dyn Fn(&str) -> Option<String>,
    name: &'static str,
) -> Result<Option<vectispire_kernel::instant::Duration>, ConfigError> {
    let Some(value) = env(name).filter(|v| !v.trim().is_empty()) else {
        return Ok(None);
    };
    let text = value.trim();
    let millis = if text.starts_with(['P', 'p', '-', '+']) {
        vectispire_domain::scan_artifacts::ScanDuration::from_iso8601(text).map(|d| d.millis())
    } else {
        let digits = text.trim_end_matches(|c: char| c.is_ascii_alphabetic());
        let amount = digits.parse::<i64>().ok();
        match (&text[digits.len()..], amount) {
            ("" | "ms", Some(n)) => Some(n),
            ("s", Some(n)) => n.checked_mul(1_000),
            ("m", Some(n)) => n.checked_mul(60_000),
            ("h", Some(n)) => n.checked_mul(3_600_000),
            ("d", Some(n)) => n.checked_mul(86_400_000),
            _ => None,
        }
    };
    millis
        .map(vectispire_kernel::instant::Duration::milliseconds)
        .map(Some)
        .ok_or_else(|| ConfigError::Invalid {
            name,
            reason: format!("{value:?} is not a duration"),
        })
}

/// `SecurityLimits.loginAttemptsPerWindow` and `loginAttemptWindow`, which no line of `application.yaml`
/// names: Spring's relaxed binding reads them from `VECTISPIRE_SECURITY_LOGIN_ATTEMPTS_PER_WINDOW` and
/// `…_LOGIN_ATTEMPT_WINDOW`. Unset, zero or negative falls back to ten a minute
/// ([`crate::sign_in_bucket::SignInBucket::new`]) — a ceiling of zero would lock everybody out.
fn sign_in_attempts(
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<(u32, vectispire_kernel::instant::Duration), ConfigError> {
    use crate::sign_in_bucket::{DEFAULT_ATTEMPTS, DEFAULT_WINDOW};
    const NAME: &str = "VECTISPIRE_SECURITY_LOGIN_ATTEMPTS_PER_WINDOW";
    let attempts = match env(NAME).filter(|v| !v.trim().is_empty()) {
        None => DEFAULT_ATTEMPTS,
        Some(value) => value
            .trim()
            .parse::<i64>()
            // Java's `int`: zero or below is the shipped ceiling, past `u32` the largest one.
            .map(|n| u32::try_from(n.max(0)).unwrap_or(u32::MAX))
            .map_err(|_| ConfigError::Invalid {
                name: NAME,
                reason: format!("{value:?} is not a number of attempts"),
            })?,
    };
    let window =
        spring_duration(env, "VECTISPIRE_SECURITY_LOGIN_ATTEMPT_WINDOW")?.unwrap_or(DEFAULT_WINDOW);
    Ok((attempts, window))
}

/// Java's `OutboundGuardConfiguration`: the daemon (`VECTISPIRE_DOCKER_HOST`, else `DOCKER_HOST`, as
/// `ContainerRunner.resolveDockerHost` reads it — a socket found on disk reserves nothing, so the search
/// for one is not repeated), the configured database (`VECTISPIRE_DB_URL`), then the cluster's API service,
/// in that order; and the host list. **An address that cannot be read stops the start**: a reservation that
/// can vanish in silence is not one.
///
/// # Errors
/// [`ConfigError`] when `VECTISPIRE_DB_URL`, a reserved infrastructure address, or `VECTISPIRE_GIT_ALLOWED_HOSTS`
/// cannot be read.
pub fn outbound_settings(
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<OutboundSettings, ConfigError> {
    outbound_settings_for(env, &[&configured_database(env)?])
}

/// [`outbound_settings`] for the database URL(s) a subcommand connects to (`vectispire migrate`'s `--from` and
/// `--to`, alongside `VECTISPIRE_DB_URL` when set), so every command speaking to Vault Transit resolves names and
/// refuses Vectispire's own infrastructure endpoints under the same rules as a start.
///
/// # Errors
/// [`ConfigError`] when any database URL, reserved infrastructure address, or `VECTISPIRE_GIT_ALLOWED_HOSTS`
/// cannot be read.
pub fn outbound_settings_for(
    env: &dyn Fn(&str) -> Option<String>,
    databases: &[&str],
) -> Result<OutboundSettings, ConfigError> {
    let set = |name: &str| env(name).filter(|v| !v.chars().all(is_java_whitespace));
    let docker = set("VECTISPIRE_DOCKER_HOST")
        .or_else(|| set("DOCKER_HOST"))
        .unwrap_or_default();
    let mut reserved = outbound::of_docker_host(&docker)?;
    for database in databases {
        for endpoint in outbound::of_datasource(&jdbc_form(database))? {
            if !reserved.contains(&endpoint) {
                reserved.push(endpoint);
            }
        }
    }
    reserved.extend(outbound::of_kubernetes_service(
        env("KUBERNETES_SERVICE_HOST").as_deref(),
        env("KUBERNETES_SERVICE_PORT").as_deref(),
    )?);
    // The antivirus too: clamd is reached by a socket of its own, never through the guard, so reserving
    // its address refuses nothing Vectispire sends. The identity provider and Vault are not reserved —
    // they are reached *through* the guard, which would then refuse Vectispire's own calls to them.
    if let Some(clamd) = crate::antivirus::settings(env)? {
        let endpoint = outbound::of_antivirus(&clamd.host, clamd.port);
        if !reserved.contains(&endpoint) {
            reserved.push(endpoint);
        }
    }
    let git_hosts = GitHostAllowlist::parse(
        env("VECTISPIRE_GIT_ALLOWED_HOSTS")
            .as_deref()
            .unwrap_or_default(),
    )
    .map_err(|e| ConfigError::Invalid {
        name: "VECTISPIRE_GIT_ALLOWED_HOSTS",
        reason: e.to_string(),
    })?;
    Ok(OutboundSettings {
        reserved,
        git_hosts,
    })
}

/// The database URL as a JDBC one, for its reservations: this control plane also takes sqlx's
/// `mysql://` and `postgres://` forms, which Java's datasource never sees and would refuse.
fn jdbc_form(url: &str) -> String {
    let trimmed = url.trim_start();
    if let Some(rest) = trimmed.strip_prefix("mysql://") {
        format!("jdbc:mysql://{rest}")
    } else if let Some(rest) = trimmed
        .strip_prefix("postgres://")
        .or_else(|| trimmed.strip_prefix("postgresql://"))
    {
        format!("jdbc:postgresql://{rest}")
    } else {
        url.to_owned()
    }
}

/// A secret: the variable, else the file `<NAME>_FILE` names, else `/run/secrets/<NAME>` — its trailing
/// line break dropped.
pub fn read_secret(
    name: &str,
    env: &dyn Fn(&str) -> Option<String>,
    read_file: &dyn Fn(&str) -> Option<String>,
) -> Option<String> {
    env(name)
        .filter(|v| !v.is_empty())
        .or_else(|| {
            env(&format!("{name}_FILE"))
                .filter(|p| !p.is_empty())
                .and_then(|p| read_file(&p))
        })
        .or_else(|| read_file(&format!("/run/secrets/{name}")))
        .map(|v| v.trim_end_matches(['\r', '\n']).to_owned())
}

/// `ENCRYPTION_KEY` and `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS`, as a start reads them — also what
/// `vectispire migrate` opens the converted database's sealed values with. **Only `ENCRYPTION_KEY` seals**:
/// previous keys set without it open what they sealed and seal nothing — a previous key promoted to the
/// sealing one would put new values under the very key the rotation is retiring.
pub fn encryption_keys(secret: &dyn Fn(&str) -> Option<String>) -> Result<Keyring, ConfigError> {
    let current = match secret("ENCRYPTION_KEY").filter(|k| !k.trim().is_empty()) {
        Some(current) => {
            // **A value that is surely a mistake stops the start**, naming the setting: a
            // placeholder from a template, a password-length passphrase.
            if let Some(reason) = EncryptionKey::refusal_as_current_key(&current) {
                return Err(ConfigError::Invalid {
                    name: "ENCRYPTION_KEY",
                    reason,
                });
            }
            Some(derive("ENCRYPTION_KEY", &current)?)
        }
        None => None,
    };
    let previous = secret("VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .map(|key| derive("VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS", key))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Keyring::new(current, previous))
}

/// **A start that serves needs a key that seals**: `ENCRYPTION_KEY`, or Vault Transit
/// (`VECTISPIRE_ENCRYPTION_KMS_TYPE=vault`), which seals in its place.
///
/// Without either the start went on with a warning, and every route that stores a secret — a deployment key, a
/// forge token, a second factor, the document signing key — answered `encryption-key-missing` for as long as
/// nobody read the log; the shipped compose already refused to start without the key, so the binary was the
/// one place the omission passed. An empty value (`ENCRYPTION_KEY=`, an empty file) is the same omission, and a
/// `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` alone opens the old values but seals none: refused too.
///
/// **The one start without `ENCRYPTION_KEY` is under Vault**, legitimate and said in the log by `main`: Transit
/// seals, and the local keys, when set, only open what they sealed before the move. The subcommands are not held
/// to this: `vectispire migrate` opens with whatever keys it is given and seals nothing new under a key it lacks,
/// `upgrade-schema` and `reset-second-factor` read the database settings only, `probe` the port.
///
/// # Errors
/// [`ConfigError::Invalid`] naming `ENCRYPTION_KEY`, with the command that generates one.
pub(crate) fn sealing_custody(
    env: &dyn Fn(&str) -> Option<String>,
    keys: &Keyring,
    vault: Option<&crate::kms::VaultSettings>,
) -> Result<(), ConfigError> {
    if keys.current().is_some() || vault.is_some() {
        return Ok(());
    }
    const HOW: &str = "generate one with `openssl rand -base64 32` and set it (or ENCRYPTION_KEY_FILE, or the file \
        /run/secrets/ENCRYPTION_KEY), or seal with Vault Transit (VECTISPIRE_ENCRYPTION_KMS_TYPE=vault). Without a \
        key that seals, no secret can be stored";
    let named_file = env("ENCRYPTION_KEY_FILE").filter(|path| !path.is_empty());
    let why = if env("ENCRYPTION_KEY").is_some() {
        "is empty".to_owned()
    } else if let Some(path) = named_file {
        format!("ENCRYPTION_KEY_FILE names {path:?}, which cannot be read or is empty")
    } else if !keys.is_empty() {
        "is not set: VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS only open what they sealed, they seal nothing".to_owned()
    } else {
        "is not set".to_owned()
    };
    Err(ConfigError::Invalid {
        name: "ENCRYPTION_KEY",
        reason: format!("{why}: {HOW}"),
    })
}

/// `vectispire.encryption.kms-type` and `vault-*` (Java's `EncryptionProperties`, under the names Spring's
/// relaxed binding reads them from). Unset, blank or `local`: no Vault. `vault`: the endpoint and the token are
/// required — **the start stops without them**, never falling back to the local key (Java's refusal) — and the
/// key name and mount default to `vectispire` and `transit`.
///
/// Refused here where Java was silent: a custody that is neither `local` nor `vault` (Java read a misspelt
/// `vualt` as local), an endpoint that is no http(s) URL, a key name or a mount that would bend the URL they are
/// written into, a CA with a plain-HTTP endpoint.
///
/// # Errors
/// [`ConfigError::Invalid`] naming the variable.
pub fn vault_settings(
    env: &dyn Fn(&str) -> Option<String>,
    secret: &dyn Fn(&str) -> Option<String>,
    read_file: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<crate::kms::VaultSettings>, ConfigError> {
    use crate::kms::{VaultSettings, VaultToken};
    const TYPE: &str = "VECTISPIRE_ENCRYPTION_KMS_TYPE";
    const ENDPOINT: &str = "VECTISPIRE_ENCRYPTION_VAULT_ENDPOINT";
    const TOKEN: &str = "VECTISPIRE_ENCRYPTION_VAULT_TOKEN";
    const TOKEN_FILE: &str = "VECTISPIRE_ENCRYPTION_VAULT_TOKEN_FILE";
    const KEY_NAME: &str = "VECTISPIRE_ENCRYPTION_VAULT_KEY_NAME";
    const MOUNT_PATH: &str = "VECTISPIRE_ENCRYPTION_VAULT_MOUNT_PATH";
    const CA: &str = "VECTISPIRE_ENCRYPTION_VAULT_CA";
    let set = |name: &str| {
        env(name)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let invalid = |name: &'static str, reason: String| ConfigError::Invalid { name, reason };
    match set(TYPE).map(|t| t.to_ascii_lowercase()).as_deref() {
        None | Some("local") => return Ok(None),
        Some("vault") => {}
        Some(other) => {
            return Err(invalid(
                TYPE,
                format!("{other:?} is not a key custody: local or vault"),
            ));
        }
    }
    let missing = |what: &str| {
        format!(
            "Vault KMS is configured ({TYPE}=vault) but no {what} was provided. Refusing to start rather than falling back to local encryption: secrets written under a local key are not in Vault and a later start that reaches Transit cannot read them. Set {ENDPOINT} and {TOKEN} (or {TOKEN_FILE}), or set {TYPE}=local deliberately."
        )
    };
    let endpoint = set(ENDPOINT).ok_or_else(|| invalid(ENDPOINT, missing("endpoint")))?;
    let url = reqwest::Url::parse(&endpoint)
        .ok()
        .filter(|url| {
            matches!(url.scheme(), "http" | "https")
                && url.has_host()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
        })
        .ok_or_else(|| {
            invalid(
                ENDPOINT,
                format!(
                    "{endpoint:?} is not an http(s) URL with a host and nothing after its path"
                ),
            )
        })?;
    // Plain HTTP only to this machine, as the agent's rule for its control plane: the token and every secret
    // sealed or opened cross the connection, and a warning in a log nobody reads protected none of them (RC 1
    // review, S-13). `localhost` by its exact name, an address by its literal: nothing here resolves a name.
    if url.scheme() == "http" {
        let loopback = url.host_str().is_some_and(|host| {
            host == "localhost"
                || host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|address| address.is_loopback())
        });
        if !loopback {
            return Err(invalid(
                ENDPOINT,
                format!(
                    "{endpoint:?} is plain HTTP to a host that is not this machine: the Vault token and every secret sealed or opened would cross the network in clear. Give Vault's https:// address, and {CA} for a private CA. Plain HTTP is accepted only to localhost, 127.0.0.0/8 or [::1]"
                ),
            ));
        }
    }
    if set(TOKEN).is_some() && set(TOKEN_FILE).is_some() {
        return Err(invalid(
            TOKEN,
            format!(
                "{TOKEN} and {TOKEN_FILE} are both set. Nothing here can say which secret is in force without choosing one you did not, so it refuses rather than picking. Unset {TOKEN} once the file is in place."
            ),
        ));
    }
    if let Some(path) = set(TOKEN_FILE)
        && read_file(&path).is_none()
    {
        return Err(invalid(TOKEN_FILE, format!("{path} cannot be read")));
    }
    let token = secret(TOKEN)
        .as_deref()
        .and_then(VaultToken::new)
        .ok_or_else(|| invalid(TOKEN, missing("token")))?;
    // Where `read_secret` found it, when not in the variable: the file the `vault-token` job reads again, so a
    // token rewritten there (Vault Agent's sink, a rotated Kubernetes secret) is taken without a restart.
    let token_file = env(TOKEN).filter(|v| !v.is_empty()).is_none().then(|| {
        env(TOKEN_FILE)
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| format!("/run/secrets/{TOKEN}"))
    });
    let name = |variable: &'static str, default: &str, path: bool| {
        let value = set(variable).unwrap_or_else(|| default.to_owned());
        let value = if path {
            value.trim_matches('/').to_owned()
        } else {
            value
        };
        let segment = |s: &str| {
            !s.is_empty()
                && s != "."
                && s != ".."
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        };
        let readable = if path {
            value.split('/').all(segment)
        } else {
            segment(&value)
        };
        if readable {
            Ok(value)
        } else {
            Err(invalid(
                variable,
                format!(
                    "{value:?}: letters, digits, '-', '_' and '.' only{}",
                    if path {
                        ", in segments separated by '/'"
                    } else {
                        ""
                    }
                ),
            ))
        }
    };
    let key_name = name(KEY_NAME, "vectispire", false)?;
    let mount_path = name(MOUNT_PATH, "transit", true)?;
    let ca = secret(CA)
        .filter(|pem| !pem.trim().is_empty())
        .map(|pem| {
            vectispire_domain::pinned_ca::PinnedCa::parse(
                &pem,
                vectispire_kernel::instant::Instant::now(),
                vectispire_domain::pinned_ca::Subject::KEY_MANAGEMENT,
            )
        })
        .transpose()
        .map_err(|refused| invalid(CA, refused.0))?;
    if ca.is_some() && url.scheme() == "http" {
        return Err(invalid(
            CA,
            format!(
                "a CA is pinned for Vault and {ENDPOINT} is plain HTTP: nothing would be verified against it"
            ),
        ));
    }
    Ok(Some(VaultSettings {
        endpoint: endpoint.trim_end_matches('/').to_owned(),
        token,
        token_file,
        key_name,
        mount_path,
        ca,
    }))
}

fn derive(name: &'static str, secret: &str) -> Result<EncryptionKey, ConfigError> {
    EncryptionKey::derive(secret).map_err(|e| ConfigError::Invalid {
        name,
        reason: e.to_string(),
    })
}

#[cfg(test)]
mod tests {
    /// Java 1.0's names and order — its file, which wins, then the variable, then the chart's mount —, blank is none,
    /// and a short token, an unreadable or an empty file stop the start.
    #[test]
    fn the_metrics_token_is_read_under_java_names_and_32_characters_at_least() {
        let long = "t".repeat(crate::metrics::MIN_TOKEN_LENGTH);
        let other = "o".repeat(crate::metrics::MIN_TOKEN_LENGTH);
        let token_of = |vars: &[(&'static str, &str)], files: &[(&'static str, &str)]| {
            let vars: Vec<(&str, String)> =
                vars.iter().map(|(n, v)| (*n, (*v).to_owned())).collect();
            let files: Vec<(&str, String)> =
                files.iter().map(|(n, v)| (*n, (*v).to_owned())).collect();
            let env = move |name: &str| {
                vars.iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, v)| v.clone())
            };
            let read_file = move |path: &str| {
                files
                    .iter()
                    .find(|(p, _)| *p == path)
                    .map(|(_, v)| v.clone())
            };
            super::metrics_token(&env, &read_file)
        };
        let reads = |result: Result<Option<crate::metrics::MetricsToken>, super::ConfigError>,
                     expected: &str| {
            result
                .ok()
                .flatten()
                .is_some_and(|token| token.matches(expected))
        };
        const VAR: &str = "VECTISPIRE_METRICS_SCRAPE_TOKEN";
        const FILE: &str = "VECTISPIRE_METRICS_SCRAPE_TOKEN_FILE";
        assert!(matches!(token_of(&[], &[]), Ok(None)));
        assert!(matches!(token_of(&[(VAR, "  ")], &[]), Ok(None)));
        assert!(reads(token_of(&[(VAR, &long)], &[]), &long));
        let with_line_break = format!("{long}\n");
        // The file wins over the variable, as Java's did.
        assert!(reads(
            token_of(
                &[(VAR, &other), (FILE, "/run/m")],
                &[("/run/m", &with_line_break)]
            ),
            &long
        ));
        // The chart's mount, named after Java's property.
        assert!(reads(
            token_of(
                &[],
                &[(
                    "/run/secrets/vectispire.metrics.scrape-token",
                    &with_line_break
                )]
            ),
            &long
        ));
        assert!(matches!(
            token_of(&[(FILE, "/run/missing")], &[]),
            Err(super::ConfigError::Invalid { name: FILE, .. })
        ));
        assert!(matches!(
            token_of(&[(FILE, "/run/m")], &[("/run/m", "\n")]),
            Err(super::ConfigError::Invalid { name: FILE, .. })
        ));
        let short = token_of(&[(VAR, &"t".repeat(31))], &[]);
        assert!(
            matches!(&short, Err(super::ConfigError::Invalid { name: VAR, reason }) if reason.contains("31 characters")),
            "{:?}",
            short.err()
        );
    }

    #[test]
    fn the_pipeline_and_the_statement_timeout_are_bounded_sanely() {
        use std::time::Duration;
        let read = |vars: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                vars.iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        let defaults = super::pipeline_settings(&read(&[]), super::DEFAULT_POOL_SIZE).ok();
        assert_eq!(defaults, Some(crate::pipeline::PipelineSettings::default()));
        // Unset, the request deadline: a statement does not outlive the answer it was for.
        let minute = Duration::from_secs(60);
        assert_eq!(
            super::statement_timeout(&read(&[]), minute).ok(),
            Some(Some(minute))
        );
        assert_eq!(
            super::statement_timeout(&read(&[]), Duration::from_secs(45)).ok(),
            Some(Some(Duration::from_secs(45)))
        );
        assert_eq!(
            super::statement_timeout(&read(&[("VECTISPIRE_DB_STATEMENT_TIMEOUT", "0")]), minute)
                .ok(),
            Some(None)
        );
        assert_eq!(
            super::statement_timeout(&read(&[("VECTISPIRE_DB_STATEMENT_TIMEOUT", "90s")]), minute)
                .ok(),
            Some(Some(Duration::from_secs(90)))
        );
        // A deadline the agents' long poll would exceed stops the start.
        assert!(
            super::pipeline_settings(
                &read(&[("VECTISPIRE_REQUEST_TIMEOUT", "30s")]),
                super::DEFAULT_POOL_SIZE
            )
            .is_err()
        );
        assert!(
            super::pipeline_settings(
                &read(&[("VECTISPIRE_REQUEST_TIMEOUT", "31s")]),
                super::DEFAULT_POOL_SIZE
            )
            .is_ok()
        );
        assert!(
            super::pipeline_settings(
                &read(&[
                    ("VECTISPIRE_REQUEST_TIMEOUT", "2m"),
                    ("VECTISPIRE_LONG_REQUEST_TIMEOUT", "1m")
                ]),
                super::DEFAULT_POOL_SIZE
            )
            .is_err()
        );
        assert!(
            super::pipeline_settings(
                &read(&[("VECTISPIRE_MAX_CONCURRENT_REQUESTS", "0")]),
                super::DEFAULT_POOL_SIZE
            )
            .is_err()
        );
        assert_eq!(
            super::pipeline_settings(
                &read(&[("VECTISPIRE_MAX_CONCURRENT_REQUESTS", "64")]),
                super::DEFAULT_POOL_SIZE
            )
            .map(|s| s.max_in_flight)
            .ok(),
            Some(64)
        );
        // Unset, the bound follows the pool: four requests a connection, so that a pool raised is used and a
        // bound far above the pool cannot queue requests for a connection instead of refusing them.
        let bound = |vars: &'static [(&'static str, &'static str)], pool| {
            super::pipeline_settings(&read(vars), pool)
                .map(|s| s.max_in_flight)
                .ok()
        };
        assert_eq!(bound(&[], super::DEFAULT_POOL_SIZE), Some(64));
        assert_eq!(bound(&[], 40), Some(160));
        assert_eq!(bound(&[], 1), Some(4));
        // Set, it is the operator's, whatever the pool.
        assert_eq!(
            bound(&[("VECTISPIRE_MAX_CONCURRENT_REQUESTS", "300")], 16),
            Some(300)
        );
    }

    #[test]
    fn the_signing_key_is_read_where_the_shipped_compose_mounts_it() {
        let files = |path: &str| {
            (path == "/run/secrets/vectispire.signing.key")
                .then(|| "-----BEGIN PRIVATE KEY-----\n".to_owned())
        };
        let none = |_: &str| None;
        assert_eq!(
            super::signing_key(&none, &files).as_deref(),
            Some("-----BEGIN PRIVATE KEY-----\n")
        );
        // The variable wins over the compose's file.
        let variable =
            |name: &str| (name == "VECTISPIRE_SIGNING_KEY").then(|| "from-env".to_owned());
        assert_eq!(
            super::signing_key(&variable, &files).as_deref(),
            Some("from-env")
        );
        assert_eq!(super::signing_key(&none, &none), None);
    }

    use super::*;
    use std::collections::HashMap;

    /// A key in the recommended form: 32 bytes, base64.
    const KEY: &str = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=";
    const LOCAL_DB: &str = "jdbc:mysql://localhost:3306/vectispire";

    /// The configuration with what every start requires — a database and a key — unless the test names its own.
    fn config(vars: &[(&str, &str)], files: &[(&str, &str)]) -> Result<Config, ConfigError> {
        let mut with_required = vec![("VECTISPIRE_DB_URL", LOCAL_DB), ("ENCRYPTION_KEY", KEY)];
        with_required.retain(|(name, _)| !vars.iter().any(|(n, _)| n == name));
        with_required.extend_from_slice(vars);
        bare_config(&with_required, files)
    }

    /// The configuration from exactly these variables and files.
    fn bare_config(vars: &[(&str, &str)], files: &[(&str, &str)]) -> Result<Config, ConfigError> {
        let vars: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let files: HashMap<String, String> = files
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        Config::from_lookup(&|n| vars.get(n).cloned(), &|p| files.get(p).cloned())
    }

    /// What four modules read from the environment each on its own — `HOSTNAME`, the threat feeds, the mail
    /// relay, the VEX author — is read here, once, and refused here when it cannot be what it names.
    #[test]
    fn the_scattered_variables_are_read_once_by_the_configuration() {
        let read = config(
            &[
                ("HOSTNAME", "  node-7 "),
                ("VECTISPIRE_KEV_URL", "https://mirror.internal/kev.json"),
                ("VECTISPIRE_MAIL_HOST", "smtp.internal"),
                ("VECTISPIRE_VEX_AUTHOR", "Product Security"),
            ],
            &[],
        )
        .expect("configured");
        assert_eq!(read.instance.host(), Some("node-7"));
        assert!(
            read.instance
                .claimant("report")
                .starts_with("node-7/report-")
        );
        assert_eq!(
            read.threat_feeds.kev_url,
            "https://mirror.internal/kev.json"
        );
        assert!(read.mail.is_some());
        assert_eq!(read.vex_author.as_deref(), Some("Product Security"));
        let unset = config(&[], &[]).expect("configured");
        assert_eq!(unset.instance.host(), None);
        assert!(unset.mail.is_none());
        assert_eq!(unset.vex_author, None);
        assert_eq!(unset.breached_passwords, None);
        assert_eq!(
            unset.tracked_branches.names(),
            ["main", "master", "develop"]
        );
        let tracked = config(
            &[(
                "VECTISPIRE_FORGES_DISCOVERY_TRACKED_BRANCHES",
                "trunk, release",
            )],
            &[],
        )
        .expect("configured");
        assert_eq!(tracked.tracked_branches.names(), ["trunk", "release"]);
        assert_eq!(
            unset.evidence_raw_cap,
            vectispire_domain::scan_evidence::DEFAULT_RAW_CAP_BYTES
        );
        let capped =
            config(&[("VECTISPIRE_EVIDENCE_RAW_MAX_BYTES", "2MiB")], &[]).expect("configured");
        assert_eq!(capped.evidence_raw_cap, 2 * 1024 * 1024);
        assert!(config(&[("VECTISPIRE_EVIDENCE_RAW_MAX_BYTES", "1GiB")], &[]).is_err());
        let untrackable = config(
            &[(
                "VECTISPIRE_FORGES_DISCOVERY_TRACKED_BRANCHES",
                "main,default",
            )],
            &[],
        )
        .map(drop)
        .map_err(|e| e.to_string())
        .expect_err("refused");
        assert!(
            untrackable.contains("VECTISPIRE_FORGES_DISCOVERY_TRACKED_BRANCHES"),
            "{untrackable}"
        );
        let refused = config(&[("VECTISPIRE_KEV_ALLOW_PRIVATE", "perhaps")], &[])
            .map(drop)
            .map_err(|e| e.to_string());
        assert_eq!(
            refused,
            Err("VECTISPIRE_KEV_ALLOW_PRIVATE: must be true or false".to_owned())
        );
    }

    /// `EncryptionServiceTest`'s Vault cases and `EncryptionPropertiesTest`'s token file, under the names the
    /// operator sets — and the refusals Java did not make.
    #[test]
    fn vaults_settings_are_read_and_refused_at_start() {
        let vault = |vars: &[(&str, &str)], files: &[(&str, &str)]| {
            config(vars, files)
                .map(|c| {
                    c.vault.map(|v| {
                        format!(
                            "{} {} {} {:?} {:?}",
                            v.endpoint, v.mount_path, v.key_name, v.token, v.token_file
                        )
                    })
                })
                .map_err(|e| e.to_string())
        };
        let endpoint = (
            "VECTISPIRE_ENCRYPTION_VAULT_ENDPOINT",
            "https://vault.internal:8200//",
        );
        let token = ("VECTISPIRE_ENCRYPTION_VAULT_TOKEN", "hvs.secret");
        assert_eq!(
            vault(&[endpoint, token], &[]),
            Ok(None),
            "not asked for, not used"
        );
        assert_eq!(
            vault(
                &[
                    ("VECTISPIRE_ENCRYPTION_KMS_TYPE", " Vault "),
                    endpoint,
                    token
                ],
                &[]
            ),
            Ok(Some(
                "https://vault.internal:8200 transit vectispire VaultToken(<redacted>) None"
                    .to_owned()
            ))
        );
        assert_eq!(
            vault(
                &[
                    ("VECTISPIRE_ENCRYPTION_KMS_TYPE", "vault"),
                    endpoint,
                    ("VECTISPIRE_ENCRYPTION_VAULT_TOKEN_FILE", "/run/token"),
                    ("VECTISPIRE_ENCRYPTION_VAULT_MOUNT_PATH", "/kms/transit/"),
                    ("VECTISPIRE_ENCRYPTION_VAULT_KEY_NAME", "estate-key"),
                ],
                &[("/run/token", "hvs.from-file\n")]
            ),
            Ok(Some(
                "https://vault.internal:8200 kms/transit estate-key VaultToken(<redacted>) Some(\"/run/token\")"
                    .to_owned()
            ))
        );

        let refused = |vars: &[(&str, &str)], files: &[(&str, &str)]| {
            vault(vars, files).err().unwrap_or_default()
        };
        let asked = ("VECTISPIRE_ENCRYPTION_KMS_TYPE", "vault");
        // A token mounted as a secret is read again from where it was found.
        assert_eq!(
            vault(
                &[asked, endpoint],
                &[(
                    "/run/secrets/VECTISPIRE_ENCRYPTION_VAULT_TOKEN",
                    "hvs.mounted"
                )]
            )
            .ok()
            .flatten()
            .map(|v| v.ends_with("Some(\"/run/secrets/VECTISPIRE_ENCRYPTION_VAULT_TOKEN\")")),
            Some(true)
        );
        // Java's refusal, never a fallback to the local key.
        assert!(refused(&[asked, token], &[]).starts_with("VECTISPIRE_ENCRYPTION_VAULT_ENDPOINT: Vault KMS is configured (VECTISPIRE_ENCRYPTION_KMS_TYPE=vault) but no endpoint was provided. Refusing to start rather than falling back to local encryption"));
        assert!(refused(&[asked, endpoint], &[]).starts_with("VECTISPIRE_ENCRYPTION_VAULT_TOKEN: Vault KMS is configured (VECTISPIRE_ENCRYPTION_KMS_TYPE=vault) but no token was provided."));
        assert!(
            refused(
                &[asked, endpoint, ("VECTISPIRE_ENCRYPTION_VAULT_TOKEN", "  ")],
                &[]
            )
            .contains("no token was provided")
        );
        assert!(
            refused(&[asked, endpoint, token, ("VECTISPIRE_ENCRYPTION_VAULT_TOKEN_FILE", "/run/token")], &[("/run/token", "x")])
                .contains("VECTISPIRE_ENCRYPTION_VAULT_TOKEN and VECTISPIRE_ENCRYPTION_VAULT_TOKEN_FILE are both set")
        );
        assert_eq!(
            refused(
                &[
                    asked,
                    endpoint,
                    ("VECTISPIRE_ENCRYPTION_VAULT_TOKEN_FILE", "/run/absent")
                ],
                &[]
            ),
            "VECTISPIRE_ENCRYPTION_VAULT_TOKEN_FILE: /run/absent cannot be read"
        );
        // Where Java was silent.
        // S-13: plain HTTP to another host is refused, as the agent refuses it; to this machine it is not.
        for (address, accepted) in [
            ("http://vault.internal:8200", false),
            ("http://10.0.0.7:8200", false),
            ("http://localhost.evil.example:8200", false),
            ("http://localhost:8200", true),
            ("http://127.0.0.1:8200", true),
            ("http://[::1]:8200", true),
        ] {
            let said = vault(
                &[
                    asked,
                    ("VECTISPIRE_ENCRYPTION_VAULT_ENDPOINT", address),
                    token,
                ],
                &[],
            );
            if accepted {
                assert!(said.is_ok(), "{address}: {said:?}");
            } else {
                assert!(
                    said.as_ref().is_err_and(|e| e.contains("plain HTTP to a host that is not this machine")),
                    "{address}: {said:?}"
                );
            }
        }
        assert_eq!(
            refused(
                &[("VECTISPIRE_ENCRYPTION_KMS_TYPE", "vualt"), endpoint, token],
                &[]
            ),
            "VECTISPIRE_ENCRYPTION_KMS_TYPE: \"vualt\" is not a key custody: local or vault"
        );
        assert!(
            refused(
                &[
                    asked,
                    (
                        "VECTISPIRE_ENCRYPTION_VAULT_ENDPOINT",
                        "vault.internal:8200"
                    ),
                    token
                ],
                &[]
            )
            .contains("is not an http(s) URL")
        );
        assert!(
            refused(
                &[
                    asked,
                    (
                        "VECTISPIRE_ENCRYPTION_VAULT_ENDPOINT",
                        "https://vault.internal/?x=1"
                    ),
                    token
                ],
                &[]
            )
            .contains("is not an http(s) URL")
        );
        assert!(
            refused(
                &[
                    asked,
                    endpoint,
                    token,
                    ("VECTISPIRE_ENCRYPTION_VAULT_KEY_NAME", "key?x=../")
                ],
                &[]
            )
            .starts_with("VECTISPIRE_ENCRYPTION_VAULT_KEY_NAME: ")
        );
        assert!(
            refused(
                &[
                    asked,
                    endpoint,
                    token,
                    ("VECTISPIRE_ENCRYPTION_VAULT_MOUNT_PATH", "transit/../sys")
                ],
                &[]
            )
            .starts_with("VECTISPIRE_ENCRYPTION_VAULT_MOUNT_PATH: ")
        );
        assert!(
            refused(
                &[
                    asked,
                    endpoint,
                    token,
                    ("VECTISPIRE_ENCRYPTION_VAULT_CA", "not a pem")
                ],
                &[]
            )
            .starts_with("VECTISPIRE_ENCRYPTION_VAULT_CA: ")
        );
        // The token appears in no refusal.
        for vars in [
            &[asked, token][..],
            &[
                asked,
                ("VECTISPIRE_ENCRYPTION_VAULT_ENDPOINT", "nope"),
                token,
            ][..],
        ] {
            assert!(!refused(vars, &[]).contains("hvs.secret"));
        }
    }

    /// `ScimPropertiesTest`, and the switch: off, a token left behind is not even checked.
    #[test]
    fn the_scim_token_is_read_as_scim_properties_reads_it() {
        let long = "x".repeat(32);
        let short = "x".repeat(31);
        let scim =
            |vars: &[(&str, &str)], files: &[(&str, &str)]| config(vars, files).map(|c| c.scim);
        assert!(
            scim(&[("VECTISPIRE_SCIM_TOKEN", &long)], &[])
                .expect("off")
                .token
                .is_none()
        );
        assert!(
            scim(
                &[
                    ("VECTISPIRE_SCIM_ENABLED", "false"),
                    ("VECTISPIRE_SCIM_TOKEN", &short)
                ],
                &[]
            )
            .is_ok()
        );
        let on = scim(
            &[
                ("VECTISPIRE_SCIM_ENABLED", "TRUE"),
                ("VECTISPIRE_SCIM_TOKEN", &long),
            ],
            &[],
        )
        .expect("on");
        assert!(on.token.is_some_and(|t| t.matches(&long)));
        assert!(!on.link_privileged_accounts);
        assert!(
            scim(
                &[
                    ("VECTISPIRE_SCIM_ENABLED", "true"),
                    ("VECTISPIRE_SCIM_TOKEN", &short)
                ],
                &[]
            )
            .err()
            .is_some_and(|e| e.to_string().contains("at least 32 are required"))
        );
        // Enabled with no token: nobody is authenticated, and the start goes on.
        assert!(
            scim(&[("VECTISPIRE_SCIM_ENABLED", "true")], &[])
                .expect("on")
                .token
                .is_none()
        );
        // The file wins over the variable, trimmed; a short one is refused too; an empty one stops the start.
        let file = scim(
            &[
                ("VECTISPIRE_SCIM_ENABLED", "on"),
                ("VECTISPIRE_SCIM_TOKEN", "ignored"),
                ("VECTISPIRE_SCIM_TOKEN_FILE", "/s/scim"),
            ],
            &[("/s/scim", &format!("  {long}\n"))],
        )
        .expect("file");
        assert!(file.token.is_some_and(|t| t.matches(&long)));
        assert!(
            scim(
                &[
                    ("VECTISPIRE_SCIM_ENABLED", "1"),
                    ("VECTISPIRE_SCIM_TOKEN_FILE", "/s/scim")
                ],
                &[("/s/scim", &short)]
            )
            .is_err()
        );
        assert!(
            scim(
                &[
                    ("VECTISPIRE_SCIM_ENABLED", "1"),
                    ("VECTISPIRE_SCIM_TOKEN_FILE", "/s/scim")
                ],
                &[("/s/scim", " \n")]
            )
            .is_err()
        );
        assert!(
            scim(
                &[
                    ("VECTISPIRE_SCIM_ENABLED", "1"),
                    ("VECTISPIRE_SCIM_TOKEN_FILE", "/s/none")
                ],
                &[]
            )
            .is_err()
        );
        assert!(scim(&[("VECTISPIRE_SCIM_ENABLED", "maybe")], &[]).is_err());
        assert!(
            scim(&[("VECTISPIRE_OIDC_LINK_PRIVILEGED_ACCOUNTS", "yes")], &[])
                .expect("on")
                .link_privileged_accounts
        );
    }

    #[test]
    fn the_bearer_ceiling_is_read_as_spring_boot_reads_it() {
        let ceiling = |vars: &[(&str, &str)]| config(vars, &[]).map(|c| c.bearer_failures);
        let minutes = vectispire_kernel::instant::Duration::minutes;
        assert_eq!(ceiling(&[]).ok(), Some((60, minutes(5))));
        assert_eq!(
            ceiling(&[
                ("VECTISPIRE_BEARER_FAILURES_PER_WINDOW", "10"),
                ("VECTISPIRE_BEARER_FAILURE_WINDOW", "PT1M")
            ])
            .ok(),
            Some((10, minutes(1)))
        );
        for (written, expected) in [
            ("90s", 90_000),
            ("2m", 120_000),
            ("1h", 3_600_000),
            ("1500", 1_500),
            ("750ms", 750),
        ] {
            assert_eq!(
                ceiling(&[("VECTISPIRE_BEARER_FAILURE_WINDOW", written)])
                    .ok()
                    .map(|c| c.1.whole_milliseconds()),
                Some(expected),
                "{written}"
            );
        }
        assert!(ceiling(&[("VECTISPIRE_BEARER_FAILURE_WINDOW", "soon")]).is_err());
        assert!(ceiling(&[("VECTISPIRE_BEARER_FAILURES_PER_WINDOW", "-1")]).is_err());
    }

    #[test]
    fn jdbc_urls_and_secret_files() {
        let c = config(
            &[
                (
                    "VECTISPIRE_DB_URL",
                    "jdbc:mysql://db:3306/vectispire?useSSL=false",
                ),
                ("VECTISPIRE_DB_USER", "v"),
            ],
            &[("/run/secrets/VECTISPIRE_DB_PASSWORD", "p@ss:w/rd\n")],
        )
        .expect("valid");
        assert_eq!(
            c.database_url,
            "mysql://v:p%40ss%3Aw%2Frd@db:3306/vectispire?ssl-mode=DISABLED"
        );
        assert_eq!(c.listen.port(), 3180);
        assert_eq!(c.database_connections, super::DEFAULT_POOL_SIZE);
    }

    /// `VECTISPIRE_DB_URL` is required: no `localhost:3306` the container never has.
    #[test]
    fn the_database_url_is_required() {
        for absent in [
            &[][..],
            &[("VECTISPIRE_DB_URL", "")][..],
            &[("VECTISPIRE_DB_URL", " \t")][..],
        ] {
            let mut vars = vec![("ENCRYPTION_KEY", KEY)];
            vars.extend_from_slice(absent);
            match bare_config(&vars, &[]) {
                Err(ConfigError::Invalid {
                    name: "VECTISPIRE_DB_URL",
                    reason,
                }) => assert!(
                    reason.starts_with("is not set: name the database"),
                    "{reason}"
                ),
                other => panic!("{absent:?}: {other:?}"),
            }
            // What `vectispire upgrade-schema` and `reset-second-factor` read refuses it the same way.
            let only = |name: &str| {
                absent
                    .iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, v)| (*v).to_owned())
            };
            assert!(matches!(
                database_url(&only, &|_| None),
                Err(ConfigError::Invalid {
                    name: "VECTISPIRE_DB_URL",
                    ..
                })
            ));
        }
        // Malformed: refused by the URL's own reading, naming the variable.
        assert!(matches!(
            bare_config(
                &[("ENCRYPTION_KEY", KEY), ("VECTISPIRE_DB_URL", "localhost")],
                &[]
            ),
            Err(ConfigError::Invalid {
                name: "VECTISPIRE_DB_URL",
                ..
            })
        ));
        let named = bare_config(
            &[
                ("ENCRYPTION_KEY", KEY),
                ("VECTISPIRE_DB_URL", "jdbc:mysql://db:3306/v"),
            ],
            &[],
        )
        .expect("valid");
        assert!(
            named
                .database_url
                .starts_with("mysql://vectispire:@db:3306/v"),
            "{}",
            named.database_url
        );
    }

    /// `VECTISPIRE_DB_POOL_SIZE`: 16 unset, refused at 0, above the ceiling and when it is no number.
    #[test]
    fn the_pool_size_is_read_and_bounded() {
        let size = |value: &str| {
            config(&[("VECTISPIRE_DB_POOL_SIZE", value)], &[]).map(|c| c.database_connections)
        };
        assert_eq!(config(&[], &[]).expect("valid").database_connections, 16);
        assert_eq!(size("1").ok(), Some(1));
        assert_eq!(size(" 48 ").ok(), Some(48));
        assert_eq!(size("1000").ok(), Some(1000));
        for refused in ["", "  ", "0", "1001", "-4", "16k", "4294967296", "sixteen"] {
            match size(refused) {
                Err(ConfigError::Invalid {
                    name: "VECTISPIRE_DB_POOL_SIZE",
                    reason,
                }) => assert!(reason.contains("from 1 to 1000"), "{reason}"),
                other => panic!("{refused:?}: {other:?}"),
            }
        }
    }

    /// A start that serves needs a key that seals: `ENCRYPTION_KEY`, or Vault in its place.
    #[test]
    fn a_start_without_a_key_that_seals_is_refused() {
        let db = ("VECTISPIRE_DB_URL", LOCAL_DB);
        let refusal = |vars: &[(&str, &str)], files: &[(&str, &str)]| {
            let mut with_db = vec![db];
            with_db.extend_from_slice(vars);
            match bare_config(&with_db, files) {
                Err(ConfigError::Invalid {
                    name: "ENCRYPTION_KEY",
                    reason,
                }) => reason,
                other => panic!("{vars:?}: {other:?}"),
            }
        };
        let how = "generate one with `openssl rand -base64 32`";
        let absent = refusal(&[], &[]);
        assert!(absent.starts_with("is not set: generate one"), "{absent}");
        for empty in ["", "   "] {
            let reason = refusal(&[("ENCRYPTION_KEY", empty)], &[]);
            assert!(
                reason.starts_with("is empty: ") && reason.contains(how),
                "{reason}"
            );
        }
        let unreadable = refusal(&[("ENCRYPTION_KEY_FILE", "/run/keys/absent")], &[]);
        assert!(
            unreadable.starts_with("ENCRYPTION_KEY_FILE names \"/run/keys/absent\"")
                && unreadable.contains(how),
            "{unreadable}"
        );
        let empty_file = refusal(
            &[("ENCRYPTION_KEY_FILE", "/run/keys/k")],
            &[("/run/keys/k", "\n")],
        );
        assert!(
            empty_file.starts_with("ENCRYPTION_KEY_FILE names"),
            "{empty_file}"
        );
        let only_previous = refusal(&[("VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS", KEY)], &[]);
        assert!(
            only_previous.contains("they seal nothing") && only_previous.contains(how),
            "{only_previous}"
        );
        // Malformed: a placeholder or a short passphrase, refused for what it is.
        for malformed in ["CHANGE_ME_generate_with_openssl_rand", "hunter2"] {
            let reason = refusal(&[("ENCRYPTION_KEY", malformed)], &[]);
            assert!(!reason.contains(malformed), "never quoted: {reason}");
            assert!(!reason.starts_with("is "), "{reason}");
        }

        // Valid: the variable, its file, the compose's secret.
        let current = |vars: &[(&str, &str)], files: &[(&str, &str)]| {
            let mut with_db = vec![db];
            with_db.extend_from_slice(vars);
            bare_config(&with_db, files).map(|c| c.keys.current().is_some())
        };
        assert_eq!(current(&[("ENCRYPTION_KEY", KEY)], &[]).ok(), Some(true));
        assert_eq!(
            current(
                &[("ENCRYPTION_KEY_FILE", "/run/keys/k")],
                &[("/run/keys/k", &format!("{KEY}\n"))]
            )
            .ok(),
            Some(true)
        );
        assert_eq!(
            current(&[], &[("/run/secrets/ENCRYPTION_KEY", KEY)]).ok(),
            Some(true)
        );

        // The one start without it: Vault seals, the previous local keys only open.
        let vault = [
            ("VECTISPIRE_ENCRYPTION_KMS_TYPE", "vault"),
            (
                "VECTISPIRE_ENCRYPTION_VAULT_ENDPOINT",
                "https://vault.internal:8200",
            ),
            ("VECTISPIRE_ENCRYPTION_VAULT_TOKEN", "hvs.secret"),
        ];
        assert_eq!(current(&vault, &[]).ok(), Some(false));
        let mut with_previous = vault.to_vec();
        with_previous.push(("VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS", KEY));
        let keys = bare_config(&[&[db][..], &with_previous].concat(), &[])
            .expect("valid")
            .keys;
        assert!(keys.current().is_none());
        assert_eq!(keys.readers().count(), 1);
    }

    /// The database's TLS beside its URL: `VECTISPIRE_DB_SSL_MODE` and `VECTISPIRE_DB_SSL_ROOT_CERT` reach the
    /// URL sqlx connects with ([`crate::database_url`] holds the translation itself).
    #[test]
    fn the_database_tls_settings_reach_the_connection() {
        let c = config(
            &[
                ("VECTISPIRE_DB_URL", "jdbc:postgresql://pg.example.org/v"),
                ("VECTISPIRE_DB_SSL_MODE", "verify-identity"),
                ("VECTISPIRE_DB_SSL_ROOT_CERT", "/run/secrets/db-ca.pem"),
            ],
            &[],
        )
        .expect("valid");
        assert_eq!(
            c.database_url,
            "postgres://vectispire:@pg.example.org/v?sslmode=verify-full&sslrootcert=%2Frun%2Fsecrets%2Fdb-ca.pem"
        );
        assert!(
            config(
                &[("VECTISPIRE_DB_URL", "jdbc:mysql://db.example.org/v")],
                &[]
            )
            .expect("valid")
            .database_url
            .ends_with("?ssl-mode=REQUIRED"),
            "a database on another host requires TLS unless told otherwise"
        );
        assert!(matches!(
            config(
                &[("VECTISPIRE_DB_URL", "jdbc:mysql://db/v?connectTimeout=5")],
                &[]
            ),
            Err(ConfigError::Invalid {
                name: "VECTISPIRE_DB_URL",
                ..
            })
        ));
    }

    /// Only `ENCRYPTION_KEY` seals: previous keys set alone open what they sealed and seal nothing.
    #[test]
    fn a_previous_key_is_never_the_sealing_one() {
        let current = "Q".repeat(43) + "=";
        let previous = "P".repeat(43) + "=";
        // Under Vault, the one custody that starts without `ENCRYPTION_KEY`.
        let only_previous = bare_config(
            &[
                ("VECTISPIRE_DB_URL", LOCAL_DB),
                ("VECTISPIRE_ENCRYPTION_KMS_TYPE", "vault"),
                (
                    "VECTISPIRE_ENCRYPTION_VAULT_ENDPOINT",
                    "https://vault.internal:8200",
                ),
                ("VECTISPIRE_ENCRYPTION_VAULT_TOKEN", "hvs.secret"),
                (
                    "VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS",
                    &format!(" {previous} ,"),
                ),
            ],
            &[],
        )
        .expect("valid")
        .keys;
        assert!(only_previous.current().is_none(), "{only_previous:?}");
        assert_eq!(only_previous.readers().count(), 1);

        let both = config(
            &[
                ("ENCRYPTION_KEY", &current),
                (
                    "VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS",
                    &format!("{previous},{current}"),
                ),
            ],
            &[],
        )
        .expect("valid")
        .keys;
        let derived = |k: &str| EncryptionKey::derive(k).expect("key");
        assert_eq!(both.current(), Some(&derived(&current)));
        assert_eq!(
            both.readers().cloned().collect::<Vec<_>>(),
            [derived(&current), derived(&previous)]
        );
    }

    #[test]
    fn a_placeholder_key_stops_the_start() {
        let refused = config(
            &[("ENCRYPTION_KEY", "CHANGE_ME_generate_with_openssl_rand")],
            &[],
        );
        assert!(matches!(
            refused,
            Err(ConfigError::Invalid {
                name: "ENCRYPTION_KEY",
                ..
            })
        ));
        assert!(config(&[("VECTISPIRE_DB_URL", "jdbc:sqlite:/var/lib/v.db")], &[]).is_err());
    }

    fn reserved(c: &Config) -> Vec<String> {
        c.outbound
            .reserved
            .iter()
            .map(|e| match &e.host {
                outbound::ReservedHost::Named(host) => format!("{host}:{} {}", e.port, e.what),
                outbound::ReservedHost::Every => format!("*:{} {}", e.port, e.what),
            })
            .collect()
    }

    /// `OutboundGuardConfiguration.outboundUrlGuard`: the daemon, the database, the cluster, in order — then
    /// the antivirus, which Java did not reserve.
    #[test]
    fn the_reserved_endpoints_are_read_from_the_deployment() {
        let c = config(
            &[
                (
                    "VECTISPIRE_DB_URL",
                    "jdbc:mysql://db-a,db-b:3307/vectispire",
                ),
                ("DOCKER_HOST", "tcp://docker-proxy:2375"),
                ("KUBERNETES_SERVICE_HOST", "10.96.0.1"),
                ("KUBERNETES_SERVICE_PORT", "443"),
                ("VECTISPIRE_CLAMAV_ADDRESS", "clamav"),
                (
                    "VECTISPIRE_GIT_ALLOWED_HOSTS",
                    "gitlab.corp.example, *.forge.example",
                ),
            ],
            &[],
        )
        .expect("valid");
        assert_eq!(
            reserved(&c),
            [
                "docker-proxy:2375 the Docker daemon",
                "db-a:3306 the database",
                "db-a:33060 the database",
                "db-b:3307 the database",
                "db-b:33060 the database",
                "10.96.0.1:443 the Kubernetes API",
                "*:6443 the Kubernetes API server",
                "*:10250 the kubelet",
                "clamav:3310 the antivirus",
            ]
        );
        assert!(c.outbound.git_hosts.restricts());

        let defaults = config(&[], &[]).expect("valid");
        assert_eq!(
            reserved(&defaults),
            [
                "localhost:3306 the database",
                "localhost:33060 the database"
            ],
            "the database alone, no daemon over the network, no cluster"
        );
        assert!(!defaults.outbound.git_hosts.restricts());
    }

    #[test]
    fn the_daemon_vectispire_is_told_of_wins() {
        let c = config(
            &[
                ("VECTISPIRE_DOCKER_HOST", "tcp://socket-proxy:2375"),
                ("DOCKER_HOST", "ssh://ignored"),
                ("VECTISPIRE_DB_URL", "postgres://u:p@pg:5433/v"),
            ],
            &[],
        )
        .expect("valid");
        assert_eq!(
            reserved(&c),
            [
                "socket-proxy:2375 the Docker daemon",
                "pg:5433 the database"
            ],
            "sqlx's form is read as its JDBC one"
        );
    }

    /// `OutboundGuardWiringTest.anUnreadableAddressIsRefused` and the Kubernetes port: Java's sentence,
    /// and no start. (`jdbc:mysql+srv` is refused before, as a URL this control plane cannot connect to;
    /// the domain's tests hold its sentence.)
    #[test]
    fn an_unreadable_address_stops_the_start() {
        for (vars, sentence) in [
            (
                &[("DOCKER_HOST", "ssh://admin@docker-host")][..],
                "DOCKER_HOST \"ssh://admin@docker-host\" is not a form Vectispire can read the daemon's address from (unix://, npipe://, tcp://, http:// or https://), so it cannot keep settings from sending requests to the daemon. Correct it, or unset it to use the socket.",
            ),
            (
                &[("VECTISPIRE_DB_URL", "jdbc:mysql://user:secret@db:0/v")],
                "The datasource URL cannot be read for the hosts it connects to — \"0\" is not a port. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
            ),
            (
                &[
                    ("KUBERNETES_SERVICE_HOST", "127.0.0.9"),
                    ("KUBERNETES_SERVICE_PORT", "https"),
                ],
                "KUBERNETES_SERVICE_HOST 127.0.0.9 cannot be read for the hosts it connects to — \"https\" is not a port. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
            ),
        ] {
            match config(vars, &[]) {
                Err(error @ ConfigError::Reserved(_)) => assert_eq!(error.to_string(), sentence),
                other => panic!("{vars:?}: {other:?}"),
            }
        }
        assert!(matches!(
            config(
                &[(
                    "VECTISPIRE_GIT_ALLOWED_HOSTS",
                    "ok.example, 169.254.169.254"
                )],
                &[]
            ),
            Err(ConfigError::Invalid {
                name: "VECTISPIRE_GIT_ALLOWED_HOSTS",
                ..
            })
        ));
    }

    /// `OidcProperties` and `SecretFilesTest`: absent without an issuer, the client id required with one, the
    /// secret from a variable or from the file the shipped compose mounts, never printed.
    #[test]
    fn single_sign_on_is_read_as_oidc_properties_reads_it() {
        let sign_on =
            |vars: &[(&str, &str)], files: &[(&str, &str)]| config(vars, files).map(|c| c.sign_on);
        let off = sign_on(&[("VECTISPIRE_PASSWORD_LOGIN", "false")], &[]).expect("off");
        assert!(off.provider.is_none());
        assert!(off.methods().password_allowed(), "the only door stays open");
        assert!(off.link.by_claim && !off.link.privileged);
        assert!(
            sign_on(&[("VECTISPIRE_OIDC_ISSUER", " ")], &[])
                .expect("blank")
                .provider
                .is_none()
        );

        let issuer = (
            "VECTISPIRE_OIDC_ISSUER",
            "https://keycloak.example/realms/vectispire",
        );
        let public = ("VECTISPIRE_PUBLIC_URL", "https://vectispire.example");
        assert!(matches!(
            sign_on(
                &[
                    (
                        "VECTISPIRE_OIDC_ISSUER",
                        "http://keycloak:8080/realms/vectispire"
                    ),
                    ("VECTISPIRE_OIDC_CLIENT_ID", "v"),
                    public
                ],
                &[]
            ),
            Err(ConfigError::Invalid {
                name: "VECTISPIRE_OIDC_ISSUER",
                ..
            })
        ));
        assert!(matches!(
            sign_on(&[issuer, public], &[]),
            Err(ConfigError::Invalid {
                name: "VECTISPIRE_OIDC_CLIENT_ID",
                ..
            })
        ));
        assert!(matches!(
            sign_on(
                &[
                    ("VECTISPIRE_OIDC_ISSUER", "keycloak/realms/v"),
                    ("VECTISPIRE_OIDC_CLIENT_ID", "v"),
                    public
                ],
                &[]
            ),
            Err(ConfigError::Invalid {
                name: "VECTISPIRE_OIDC_ISSUER",
                ..
            })
        ));
        let on = sign_on(
            &[
                issuer,
                ("VECTISPIRE_OIDC_CLIENT_ID", "vectispire"),
                ("VECTISPIRE_OIDC_NAME", "Keycloak"),
                ("VECTISPIRE_PASSWORD_LOGIN", "false"),
                ("VECTISPIRE_OIDC_LINK_PRIVILEGED_ACCOUNTS", "true"),
                ("VECTISPIRE_OIDC_REQUIRE_MFA", "yes"),
                ("VECTISPIRE_PUBLIC_URL", " https://vectispire.example "),
            ],
            &[(
                "/run/secrets/vectispire.oidc.client-secret",
                "from-the-file\n",
            )],
        )
        .expect("on");
        let provider = on.provider.clone().expect("a provider");
        assert_eq!(provider.name, "Keycloak");
        assert_eq!(provider.public_url.as_str(), "https://vectispire.example");
        assert!(provider.public_url.secure());
        assert_eq!(
            provider.client_secret,
            crate::single_sign_on::ClientSecret::new("from-the-file")
        );
        assert!(
            !format!("{on:?}").contains("from-the-file"),
            "the secret never prints"
        );
        assert!(!on.methods().password_allowed());
        assert!(on.link.warrant_a_warning());
        assert_eq!(
            on.second_factor
                .require(Some(&["pwd".to_owned()]), None)
                .err(),
            Some(vectispire_domain::oidc::SignOnRefused::MfaRequired)
        );
        // The variable wins over the file, and a blank secret is a public client.
        let variable = sign_on(
            &[
                issuer,
                public,
                ("VECTISPIRE_OIDC_CLIENT_ID", "v"),
                ("VECTISPIRE_OIDC_CLIENT_SECRET", "from-env"),
            ],
            &[(
                "/run/secrets/vectispire.oidc.client-secret",
                "from-the-file",
            )],
        )
        .expect("on");
        assert_eq!(
            variable.provider.and_then(|p| p.client_secret),
            crate::single_sign_on::ClientSecret::new("from-env")
        );
        let public_client =
            sign_on(&[issuer, public, ("VECTISPIRE_OIDC_CLIENT_ID", "v")], &[]).expect("public");
        let provider = public_client.provider.expect("a provider");
        assert_eq!(
            (provider.client_secret, provider.name.as_str()),
            (None, "Single sign-on")
        );
        assert!(sign_on(&[("VECTISPIRE_OIDC_LINK_BY_CLAIM", "perhaps")], &[]).is_err());
    }

    /// With a provider, `VECTISPIRE_PUBLIC_URL` is required — https, or plain HTTP on this machine — and a
    /// username links an account only where the operator states that the realm controls usernames.
    #[test]
    fn single_sign_on_needs_its_public_origin_and_trusts_usernames_only_when_told() {
        use vectispire_domain::oidc::LinkClaim;
        let sign_on = |vars: &[(&str, &str)]| config(vars, &[]).map(|c| c.sign_on);
        let provider = [
            ("VECTISPIRE_OIDC_ISSUER", "https://idp.example/realms/v"),
            ("VECTISPIRE_OIDC_CLIENT_ID", "vectispire"),
        ];
        for (public, reason) in [
            (None, "single sign-on needs it"),
            (Some("http://vectispire.example"), "plain HTTP"),
            (Some("vectispire.example"), "not an http(s) URL"),
        ] {
            let mut vars = provider.to_vec();
            vars.extend(public.map(|p| ("VECTISPIRE_PUBLIC_URL", p)));
            match sign_on(&vars) {
                Err(ConfigError::Invalid {
                    name: "VECTISPIRE_PUBLIC_URL",
                    reason: said,
                }) => assert!(said.contains(reason), "{said}"),
                other => panic!("{public:?}: {other:?}"),
            }
        }
        let mut local = provider.to_vec();
        local.push(("VECTISPIRE_PUBLIC_URL", "http://localhost:3180"));
        let local = sign_on(&local).expect("a developer's machine");
        assert_eq!(local.link.claim, LinkClaim::VerifiedEmail, "the default");
        assert!(local.provider.is_some_and(|p| !p.public_url.secure()));
        // Without a provider nothing is required.
        assert!(sign_on(&[]).is_ok());
        assert_eq!(
            sign_on(&[("VECTISPIRE_OIDC_REALM_CONTROLS_USERNAMES", "true")])
                .expect("read")
                .link
                .claim,
            LinkClaim::Username
        );
        assert!(sign_on(&[("VECTISPIRE_OIDC_REALM_CONTROLS_USERNAMES", "perhaps")]).is_err());
    }

    /// `WorkerProperties` and its `ConfigurationPropertiesValidationTest`: on by default, two at once, no label,
    /// fifteen seconds; a concurrency below one stops the start naming the switch instead.
    #[test]
    fn the_built_in_worker_is_read_as_worker_properties_reads_it() {
        let worker = |vars: &[(&str, &str)]| config(vars, &[]).map(|c| c.worker);
        assert_eq!(
            worker(&[]).expect("defaults"),
            crate::worker::WorkerSettings::default()
        );
        let read = worker(&[
            ("VECTISPIRE_EMBEDDED_WORKER", "off"),
            ("VECTISPIRE_SCAN_MAX_CONCURRENT", "5"),
            ("VECTISPIRE_WORKER_LABELS", " DMZ, gpu ,"),
            ("VECTISPIRE_WORKER_INTERVAL", "2s"),
        ])
        .expect("read");
        assert_eq!(
            read,
            crate::worker::WorkerSettings {
                enabled: false,
                max_concurrent: 5,
                labels: vec!["dmz".into(), "gpu".into()],
                interval: std::time::Duration::from_secs(2),
            }
        );
        for (name, value) in [
            ("VECTISPIRE_SCAN_MAX_CONCURRENT", "0"),
            ("VECTISPIRE_SCAN_MAX_CONCURRENT", "-1"),
            ("VECTISPIRE_SCAN_MAX_CONCURRENT", "two"),
            ("VECTISPIRE_WORKER_INTERVAL", "0s"),
            ("VECTISPIRE_EMBEDDED_WORKER", "perhaps"),
        ] {
            match worker(&[(name, value)]) {
                Err(ConfigError::Invalid { name: named, .. }) => assert_eq!(named, name),
                other => panic!("{name}={value} not refused: {other:?}"),
            }
        }
        let Err(ConfigError::Invalid { reason, .. }) =
            worker(&[("VECTISPIRE_SCAN_MAX_CONCURRENT", "0")])
        else {
            panic!("refused");
        };
        assert!(
            reason.contains("set VECTISPIRE_EMBEDDED_WORKER=false"),
            "{reason}"
        );
    }
}
