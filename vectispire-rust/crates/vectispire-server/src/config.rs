//! Configuration, from the environment — the variables the Java control plane reads, so one
//! deployment file starts either.
//!
//! **Secrets as files.** `/run/secrets/<NAME>` answers `<NAME>` as the variable would (Java's
//! `configtree:` import), and `<NAME>_FILE` names a file explicitly. A variable, when set, wins.
//! The environment is the wrong place for a secret — any client of the Docker socket proxy reads
//! it through `inspect` — so the shipped compose hands them over as files.

use std::net::SocketAddr;
use std::path::PathBuf;
use vectispire_crypto::EncryptionKey;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{name}: {reason}")]
    Invalid { name: &'static str, reason: String },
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
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("listen", &self.listen)
            .field("database_connections", &self.database_connections)
            .field("keys", &self.keys.len())
            .field("bootstrap", &self.bootstrap.as_ref().map(|(user, _)| user))
            .field("ui_dir", &self.ui_dir)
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

        let database_url = database_url(
            &env("VECTISPIRE_DB_URL")
                .unwrap_or_else(|| "jdbc:mysql://localhost:3306/vectispire".to_owned()),
            env("VECTISPIRE_DB_USER").as_deref().unwrap_or("vectispire"),
            secret("VECTISPIRE_DB_PASSWORD")
                .as_deref()
                .unwrap_or_default(),
        )?;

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
            },
        })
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
}
