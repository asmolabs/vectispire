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
        })
    }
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
