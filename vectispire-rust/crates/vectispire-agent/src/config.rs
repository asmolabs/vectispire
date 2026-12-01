//! The agent's configuration — the variables the Java agent reads (`vectispire.agent.*`).

use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{0} is required")]
    Missing(&'static str),
    #[error("{name}: {reason}")]
    Invalid { name: &'static str, reason: String },
}

/// `Debug` never prints the token.
pub struct AgentConfig {
    pub url: String,
    pub token: String,
    /// How long the control plane may hold a claim open.
    pub claim_wait: Duration,
    pub retry_delay: Duration,
}

impl std::fmt::Debug for AgentConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentConfig")
            .field("url", &self.url)
            .field("token", &"<redacted>")
            .field("claim_wait", &self.claim_wait)
            .field("retry_delay", &self.retry_delay)
            .finish()
    }
}

/// A duration under its floor is refused, naming the variable — a bare number would otherwise be
/// read as milliseconds and the agent would poll in a tight loop.
const FLOOR: Duration = Duration::from_secs(1);
/// The control plane bounds the wait; asking for more only delays the agent noticing a dead link.
const CLAIM_WAIT_CEILING: Duration = Duration::from_secs(60);

impl AgentConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(&|name| std::env::var(name).ok(), &|path| {
            std::fs::read_to_string(path).ok()
        })
    }

    pub fn from_lookup(
        env: &dyn Fn(&str) -> Option<String>,
        read_file: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self, ConfigError> {
        let url = env("VECTISPIRE_AGENT_URL")
            .filter(|u| !u.trim().is_empty())
            .ok_or(ConfigError::Missing("VECTISPIRE_AGENT_URL"))?;
        let url = url.trim().trim_end_matches('/').to_owned();
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err(ConfigError::Invalid {
                name: "VECTISPIRE_AGENT_URL",
                reason: "an http:// or https:// URL".to_owned(),
            });
        }
        let token = env("VECTISPIRE_AGENT_TOKEN")
            .filter(|t| !t.is_empty())
            .or_else(|| env("VECTISPIRE_AGENT_TOKEN_FILE").and_then(|p| read_file(&p)))
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty())
            .ok_or(ConfigError::Missing("VECTISPIRE_AGENT_TOKEN"))?;
        let seconds = |name: &'static str, default: u64| -> Result<Duration, ConfigError> {
            let value = env(name).map_or(Ok(default), |v| {
                v.trim()
                    .trim_end_matches('s')
                    .parse::<u64>()
                    .map_err(|_| ConfigError::Invalid {
                        name,
                        reason: format!("{v:?} is not a number of seconds"),
                    })
            })?;
            let duration = Duration::from_secs(value);
            if duration < FLOOR {
                return Err(ConfigError::Invalid {
                    name,
                    reason: "at least one second".to_owned(),
                });
            }
            Ok(duration)
        };
        Ok(Self {
            url,
            token,
            claim_wait: seconds("VECTISPIRE_AGENT_CLAIM_WAIT", 30)?.min(CLAIM_WAIT_CEILING),
            retry_delay: seconds("VECTISPIRE_AGENT_RETRY_DELAY", 10)?,
        })
    }

    /// Plain HTTP carries the agent's token in clear. Allowed — a lab, a loopback — but said.
    #[must_use]
    pub fn is_cleartext(&self) -> bool {
        self.url.starts_with("http://")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn config(vars: &[(&str, &str)]) -> Result<AgentConfig, ConfigError> {
        let vars: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        AgentConfig::from_lookup(&|n| vars.get(n).cloned(), &|_| None)
    }

    #[test]
    fn the_token_is_required_and_never_printed() {
        assert!(matches!(
            config(&[("VECTISPIRE_AGENT_URL", "https://cp")]),
            Err(ConfigError::Missing("VECTISPIRE_AGENT_TOKEN"))
        ));
        let c = config(&[
            ("VECTISPIRE_AGENT_URL", "https://cp/"),
            ("VECTISPIRE_AGENT_TOKEN", "s3cret"),
        ])
        .expect("valid");
        assert_eq!(c.url, "https://cp");
        assert!(!format!("{c:?}").contains("s3cret"));
    }

    #[test]
    fn durations_under_a_second_are_refused_and_the_wait_is_capped() {
        let base = [
            ("VECTISPIRE_AGENT_URL", "https://cp"),
            ("VECTISPIRE_AGENT_TOKEN", "t"),
        ];
        assert!(config(&[base[0], base[1], ("VECTISPIRE_AGENT_RETRY_DELAY", "0")]).is_err());
        let c =
            config(&[base[0], base[1], ("VECTISPIRE_AGENT_CLAIM_WAIT", "300s")]).expect("valid");
        assert_eq!(c.claim_wait, CLAIM_WAIT_CEILING);
    }
}
