//! The credentials this executor's pulls use, and the one way they leave this module: a Docker
//! configuration file that lives as long as one container — Java's `PullCredentials`.
//!
//! **Vectispire stores no registry credential.** An image is pulled with what the executor's own Docker
//! configuration holds (`DOCKER_CONFIG`, `~/.docker/config.json`): nothing reaches the control plane,
//! the database or the protocol. A configuration whose secrets live in a helper (`credsStore`, as Docker
//! Desktop writes it) leaves an empty entry per registry; the pull sends nothing for it, and so does
//! this.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE};
use std::path::{Path, PathBuf};
use vectispire_domain::secret::Secret;

/// Docker Hub's key in a configuration, as the pulls key it.
pub const DOCKER_HUB: &str = "https://index.docker.io/v1/";

/// One registry's credentials. `Debug` shows none of the secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credentials {
    pub username: Option<String>,
    pub password: Option<Secret>,
    pub identity_token: Option<Secret>,
    pub registry_token: Option<Secret>,
}

impl Credentials {
    /// An entry the client can answer a challenge with.
    #[must_use]
    pub const fn usable(&self) -> bool {
        (self.username.is_some() && self.password.is_some())
            || self.identity_token.is_some()
            || self.registry_token.is_some()
    }

    /// `X-Registry-Auth` for a pull: the entry as JSON, URL-safe base64.
    #[must_use]
    pub fn header(&self, registry: &str) -> String {
        let mut entry = serde_json::Map::new();
        if let (Some(user), Some(password)) = (&self.username, &self.password) {
            entry.insert("username".into(), user.clone().into());
            entry.insert("password".into(), password.expose().into());
        }
        if let Some(token) = &self.identity_token {
            entry.insert("identitytoken".into(), token.expose().into());
        }
        if let Some(token) = &self.registry_token {
            entry.insert("registrytoken".into(), token.expose().into());
        }
        entry.insert("serveraddress".into(), registry.into());
        URL_SAFE.encode(serde_json::Value::Object(entry).to_string())
    }

    /// The configuration's bytes: one entry, keyed as the pull keys the registry.
    #[must_use]
    pub fn configuration(&self, registry: &str) -> Vec<u8> {
        let mut entry = serde_json::Map::new();
        if let (Some(user), Some(password)) = (&self.username, &self.password) {
            entry.insert(
                "auth".into(),
                STANDARD
                    .encode(format!("{user}:{}", password.expose()))
                    .into(),
            );
        }
        if let Some(token) = &self.identity_token {
            entry.insert("identitytoken".into(), token.expose().into());
        }
        if let Some(token) = &self.registry_token {
            entry.insert("registrytoken".into(), token.expose().into());
        }
        serde_json::json!({"auths": {registry: entry}})
            .to_string()
            .into_bytes()
    }

    /// `text` with every secret replaced — the password, the tokens, and the base64 form the file holds.
    /// A tool's words reach the scan's failures and the screen.
    #[must_use]
    pub fn redact(&self, text: &str) -> String {
        let mut secrets: Vec<Secret> = Vec::new();
        if let (Some(user), Some(password)) = (&self.username, &self.password) {
            secrets.push(Secret::new(
                STANDARD.encode(format!("{user}:{}", password.expose())),
            ));
        }
        secrets.extend(self.password.iter().cloned());
        secrets.extend(self.identity_token.iter().cloned());
        secrets.extend(self.registry_token.iter().cloned());
        secrets
            .iter()
            .filter(|secret| !secret.is_empty())
            .fold(text.to_owned(), |text, secret| {
                text.replace(secret.expose(), "[redacted]")
            })
    }
}

/// The registry `reference` is pulled from, as the pulls key it: its first component when that names a
/// host (a `.`, a `:`, or `localhost`), Docker Hub's address otherwise.
#[must_use]
pub fn registry_of(reference: &str) -> String {
    let repository = reference.split('@').next().unwrap_or(reference);
    match repository.split_once('/') {
        Some((first, _)) if first.contains('.') || first.contains(':') || first == "localhost" => {
            if first == "docker.io" || first == "index.docker.io" {
                DOCKER_HUB.to_owned()
            } else {
                first.to_owned()
            }
        }
        _ => DOCKER_HUB.to_owned(),
    }
}

/// The configuration file the pulls read.
#[must_use]
pub fn configuration_file(env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    env("DOCKER_CONFIG")
        .filter(|d| !d.trim().is_empty())
        .map(|directory| Path::new(&directory).join("config.json"))
        .or_else(|| env("HOME").map(|home| Path::new(&home).join(".docker/config.json")))
}

/// What a pull of `reference` would send, read from `configuration`; `None` when it would go anonymous.
#[must_use]
pub fn of(configuration: Option<&Path>, reference: &str) -> Option<Credentials> {
    let text = std::fs::read_to_string(configuration?).ok()?;
    let document: serde_json::Value = serde_json::from_str(&text).ok()?;
    let auths = document.get("auths")?.as_object()?;
    let registry = registry_of(reference);
    let wanted = host_of(&registry);
    let entry = auths.get(&registry).or_else(|| {
        auths
            .iter()
            .find(|(key, _)| host_of(key) == wanted)
            .map(|(_, v)| v)
    })?;
    let text = |name: &str| {
        entry
            .get(name)
            .and_then(|value| value.as_str())
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
    };
    let (username, password) = match text("auth").and_then(|auth| STANDARD.decode(auth).ok()) {
        Some(decoded) => {
            let decoded = String::from_utf8_lossy(&decoded).into_owned();
            match decoded.split_once(':') {
                Some((user, password)) => (Some(user.to_owned()), Some(Secret::new(password))),
                None => (None, None),
            }
        }
        None => (text("username"), text("password").map(Secret::new)),
    };
    let credentials = Credentials {
        username,
        password,
        identity_token: text("identitytoken").map(Secret::new),
        registry_token: text("registrytoken").map(Secret::new),
    };
    credentials.usable().then_some(credentials)
}

/// A configuration key's host: its scheme and path removed — `https://index.docker.io/v1/` is
/// `index.docker.io`.
fn host_of(key: &str) -> String {
    let without_scheme = key.split_once("://").map_or(key, |(_, rest)| rest);
    without_scheme
        .split('/')
        .next()
        .unwrap_or_default()
        .to_lowercase()
}

/// Writes a configuration holding `credentials` for `registry` alone, in a directory of its own under
/// `parent`, readable by this process's user only — created with its mode, never chmod'ed after.
///
/// # Errors
/// The directory or the file could not be written.
pub fn write(credentials: &Credentials, registry: &str, parent: &Path) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(parent)?;
    let directory = crate::scanning::workspace::private_directory(parent, "registry-login")?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    use std::io::Write;
    options
        .open(directory.join("config.json"))?
        .write_all(&credentials.configuration(registry))?;
    Ok(directory)
}

/// Removes what [`write`] wrote; never fails — it runs as cleanup.
pub fn erase(directory: &Path) {
    crate::scanning::workspace::remove_tree(directory);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_registry_is_keyed_as_the_pulls_key_it() {
        assert_eq!(registry_of("busybox@sha256:x"), DOCKER_HUB);
        assert_eq!(registry_of("acme/scan@sha256:x"), DOCKER_HUB);
        assert_eq!(registry_of("ghcr.io/acme/scan@sha256:x"), "ghcr.io");
        assert_eq!(registry_of("localhost/scan:1"), "localhost");
        assert_eq!(registry_of("registry:5000/scan:1"), "registry:5000");
    }

    #[test]
    fn credentials_are_read_written_alone_and_redacted() {
        let dir = crate::scanning::workspace::private_directory(
            &std::env::temp_dir(),
            "vectispire-creds-",
        )
        .expect("dir");
        let config = dir.join("config.json");
        // Encoded here, so that this file holds no credential for the repository's own secret scan.
        let auth = STANDARD.encode("user:s3cret");
        std::fs::write(
            &config,
            format!(r#"{{"auths":{{"https://ghcr.io":{{"auth":"{auth}"}},"quay.io":{{}}}},"credsStore":"desktop"}}"#),
        )
        .expect("config");
        let found = of(Some(&config), "ghcr.io/acme/scan@sha256:x").expect("held");
        assert_eq!(found.username.as_deref(), Some("user"));
        assert_eq!(
            of(Some(&config), "quay.io/acme/scan@sha256:x"),
            None,
            "a helper's empty entry"
        );
        assert_eq!(of(Some(&config), "busybox@sha256:x"), None);
        assert_eq!(
            found.redact(&format!("denied: {auth} and s3cret")),
            "denied: [redacted] and [redacted]"
        );
        assert!(!format!("{found:?}").contains("s3cret"));
        let written = write(&found, "ghcr.io", &dir).expect("written");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(written.join("config.json"))
                .expect("file")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        erase(&written);
        assert!(!written.exists());
        crate::scanning::workspace::remove_tree(&dir);
    }
}
