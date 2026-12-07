//! Configuration, from the environment — the variables the Java control plane reads, so one
//! deployment file starts either.
//!
//! **Secrets as files.** `/run/secrets/<NAME>` answers `<NAME>` as the variable would (Java's
//! `configtree:` import), and `<NAME>_FILE` names a file explicitly. A variable, when set, wins.
//! The environment is the wrong place for a secret — any client of the Docker socket proxy reads
//! it through `inspect` — so the shipped compose hands them over as files.

use crate::outbound::OutboundSettings;
use std::net::SocketAddr;
use std::path::PathBuf;
use vectispire_crypto::EncryptionKey;
use vectispire_domain::git_hosts::GitHostAllowlist;
use vectispire_domain::outbound::{self, Unreadable};
use vectispire_domain::text::is_java_whitespace;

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
    pub database_connections: u32,
    /// Current first, then the previous ones a rotation still reads. Empty: no secret can be
    /// stored or read, and the routes that need one answer `encryption-key-missing`.
    pub keys: Vec<EncryptionKey>,
    pub bootstrap: Option<(String, String)>,
    /// The built interface (`dx build`), served with the API on one origin.
    pub ui_dir: Option<PathBuf>,
    pub scanning: crate::state::Scanning,
    /// Vectispire's own endpoints, refused to every outbound door, and the hosts repositories may be
    /// cloned from.
    pub outbound: OutboundSettings,
    /// SCIM provisioning: its token (`VECTISPIRE_SCIM_ENABLED`, `VECTISPIRE_SCIM_TOKEN[_FILE]`) and whether
    /// the directory may bind a privileged account (`VECTISPIRE_OIDC_LINK_PRIVILEGED_ACCOUNTS`).
    pub scim: crate::scim_auth::ScimSettings,
    /// Refused bearer tokens a client may present per window (`VECTISPIRE_BEARER_FAILURES_PER_WINDOW`,
    /// `VECTISPIRE_BEARER_FAILURE_WINDOW`).
    pub bearer_failures: (u32, vectispire_domain::instant::Duration),
    /// The document signing key (`VECTISPIRE_SIGNING_KEY[_FILE]`, a P-256 PKCS#8 PEM, read and checked here)
    /// and the ids `VECTISPIRE_SIGNING_REVOKED_KEYS` and `VECTISPIRE_SIGNING_ADOPT_UNSEALED_KEYS` list.
    /// `Debug` names the key by its id.
    pub signing: crate::signing::SigningSettings,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("listen", &self.listen)
            .field("database_connections", &self.database_connections)
            .field("keys", &self.keys.len())
            .field("bootstrap", &self.bootstrap.as_ref().map(|(user, _)| user))
            .field("ui_dir", &self.ui_dir)
            .field("outbound", &self.outbound)
            .field("scim", &self.scim)
            .field("bearer_failures", &self.bearer_failures)
            .field("signing", &self.signing)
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
        let secret = |name: &str| -> Option<String> {
            env(name)
                .filter(|v| !v.is_empty())
                .or_else(|| {
                    env(&format!("{name}_FILE"))
                        .filter(|p| !p.is_empty())
                        .and_then(|p| read_file(&p))
                })
                .or_else(|| read_file(&format!("/run/secrets/{name}")))
                .map(|v| v.trim_end_matches(['\r', '\n']).to_owned())
        };

        let port: u16 = env("VECTISPIRE_PORT")
            .map(|p| {
                p.parse().map_err(|_| ConfigError::Invalid {
                    name: "VECTISPIRE_PORT",
                    reason: format!("{p:?} is not a port"),
                })
            })
            .transpose()?
            .unwrap_or(3180);

        let configured_database = env("VECTISPIRE_DB_URL")
            .unwrap_or_else(|| "jdbc:mysql://localhost:3306/vectispire".to_owned());
        let database_url = database_url(
            &configured_database,
            env("VECTISPIRE_DB_USER").as_deref().unwrap_or("vectispire"),
            secret("VECTISPIRE_DB_PASSWORD")
                .as_deref()
                .unwrap_or_default(),
        )?;
        let outbound = outbound_settings(env, &configured_database)?;

        let mut keys = Vec::new();
        if let Some(current) = secret("ENCRYPTION_KEY").filter(|k| !k.trim().is_empty()) {
            // **A value that is surely a mistake stops the start**, naming the setting: a
            // placeholder from a template, a password-length passphrase.
            if let Some(reason) = EncryptionKey::refusal_as_current_key(&current) {
                return Err(ConfigError::Invalid {
                    name: "ENCRYPTION_KEY",
                    reason,
                });
            }
            keys.push(derive("ENCRYPTION_KEY", &current)?);
        }
        if let Some(previous) = secret("VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS") {
            for key in previous.split(',').map(str::trim).filter(|k| !k.is_empty()) {
                let key = derive("VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS", key)?;
                // A key listed as current and again as previous is tried once.
                if !keys.contains(&key) {
                    keys.push(key);
                }
            }
        }

        let bootstrap = match (
            env("VECTISPIRE_BOOTSTRAP_USERNAME").map(|u| u.trim().to_owned()),
            secret("VECTISPIRE_BOOTSTRAP_PASSWORD"),
        ) {
            (Some(user), Some(password)) if !user.is_empty() && !password.is_empty() => {
                Some((user, password))
            }
            _ => None,
        };

        Ok(Self {
            listen: SocketAddr::from(([0, 0, 0, 0], port)),
            database_url,
            database_connections: 16,
            keys,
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
            bearer_failures: bearer_failures(env)?,
            signing: crate::signing::SigningSettings::new(
                secret("VECTISPIRE_SIGNING_KEY").as_deref(),
                &env("VECTISPIRE_SIGNING_REVOKED_KEYS").unwrap_or_default(),
                &env("VECTISPIRE_SIGNING_ADOPT_UNSEALED_KEYS").unwrap_or_default(),
            )
            .map_err(|refused| ConfigError::Invalid {
                name: "VECTISPIRE_SIGNING_KEY",
                reason: refused.to_string(),
            })?,
        })
    }
}

/// Spring's reading of a boolean setting (`StringToBooleanConverter`): `true`, `on`, `yes`, `1` and their
/// opposites, case aside; unset or blank is `default`; anything else stops the start, naming the setting.
fn boolean(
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
            let secret = vectispire_domain::text::java_trim(&content).to_owned();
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

/// `SecurityLimits.bearerFailuresPerWindow` and `bearerFailureWindow`: sixty in five minutes unless set. A
/// window is written as Spring Boot reads a `Duration` — ISO-8601 (`PT5M`) or a number with a unit (`300s`,
/// `5m`; milliseconds without one).
fn bearer_failures(
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<(u32, vectispire_domain::instant::Duration), ConfigError> {
    use vectispire_domain::bearer_ceiling::{DEFAULT_CAPACITY, DEFAULT_WINDOW};
    use vectispire_domain::instant::Duration;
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
    let window = match env("VECTISPIRE_BEARER_FAILURE_WINDOW").filter(|v| !v.trim().is_empty()) {
        None => DEFAULT_WINDOW,
        Some(value) => {
            let text = value.trim();
            let millis = if text.starts_with(['P', 'p', '-', '+']) {
                vectispire_domain::scan_artifacts::ScanDuration::from_iso8601(text)
                    .map(|d| d.millis())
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
            Duration::milliseconds(millis.ok_or_else(|| ConfigError::Invalid {
                name: "VECTISPIRE_BEARER_FAILURE_WINDOW",
                reason: format!("{value:?} is not a duration"),
            })?)
        }
    };
    Ok((capacity, window))
}

/// Java's `OutboundGuardConfiguration`: the daemon (`VECTISPIRE_DOCKER_HOST`, else `DOCKER_HOST`, as
/// `ContainerRunner.resolveDockerHost` reads it — a socket found on disk reserves nothing, so the search
/// for one is not repeated), the database, then the cluster's API service, in that order; and the host
/// list. **An address that cannot be read stops the start**: a reservation that can vanish in silence
/// is not one.
fn outbound_settings(
    env: &dyn Fn(&str) -> Option<String>,
    database: &str,
) -> Result<OutboundSettings, ConfigError> {
    let set = |name: &str| env(name).filter(|v| !v.chars().all(is_java_whitespace));
    let docker = set("VECTISPIRE_DOCKER_HOST")
        .or_else(|| set("DOCKER_HOST"))
        .unwrap_or_default();
    let mut reserved = outbound::of_docker_host(&docker)?;
    reserved.extend(outbound::of_datasource(&jdbc_form(database))?);
    reserved.extend(outbound::of_kubernetes_service(
        env("KUBERNETES_SERVICE_HOST").as_deref(),
        env("KUBERNETES_SERVICE_PORT").as_deref(),
    )?);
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

fn derive(name: &'static str, secret: &str) -> Result<EncryptionKey, ConfigError> {
    EncryptionKey::derive(secret).map_err(|e| ConfigError::Invalid {
        name,
        reason: e.to_string(),
    })
}

/// Java's `jdbc:mysql://host:port/db?…` or `jdbc:postgresql://host:port/db?…`, with its user and
/// password, as sqlx's `mysql://` or `postgres://` URL. A URL already in that form is taken as
/// given. The JDBC query string is dropped: its options are the JDBC driver's.
fn database_url(url: &str, user: &str, password: &str) -> Result<String, ConfigError> {
    if ["mysql://", "postgres://", "postgresql://"]
        .iter()
        .any(|scheme| url.starts_with(scheme))
    {
        return Ok(url.to_owned());
    }
    let (scheme, rest) = if let Some(rest) = url.strip_prefix("jdbc:mysql://") {
        ("mysql", rest)
    } else if let Some(rest) = url.strip_prefix("jdbc:postgresql://") {
        ("postgres", rest)
    } else {
        return Err(ConfigError::Invalid {
            name: "VECTISPIRE_DB_URL",
            reason: "jdbc:mysql://host:port/database or jdbc:postgresql://host:port/database"
                .to_owned(),
        });
    };
    let rest = rest.split_once('?').map_or(rest, |(address, _)| address);
    Ok(format!(
        "{scheme}://{}:{}@{rest}",
        encode(user),
        encode(password)
    ))
}

fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn config(vars: &[(&str, &str)], files: &[(&str, &str)]) -> Result<Config, ConfigError> {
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
        let minutes = vectispire_domain::instant::Duration::minutes;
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
            "mysql://v:p%40ss%3Aw%2Frd@db:3306/vectispire"
        );
        assert_eq!(c.listen.port(), 3180);
        assert!(c.keys.is_empty());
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

    /// `OutboundGuardConfiguration.outboundUrlGuard`: the daemon, the database, the cluster, in order.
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
            "the default database, no daemon over the network, no cluster"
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
}
