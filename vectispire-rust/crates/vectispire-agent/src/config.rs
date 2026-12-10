//! The agent's configuration — what the Java agent reads as `vectispire.agent.*`.
//!
//! **Java's variable names are read too** (`VECTISPIRE_URL`, `VECTISPIRE_AGENT_WAIT`,
//! `VECTISPIRE_AGENT_RETRY`), so the deployment of a Java agent starts this one unchanged; the Rust
//! names come first when both are set.

mod control_plane;
mod executor;

pub use control_plane::{ControlPlaneUrl, UnusableControlPlane};
pub use executor::{ExecutorConfig, ExecutorKind};

use crate::secret::Secret;
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{0} is required")]
    Missing(&'static str),
    #[error("{name}: {reason}")]
    Invalid { name: &'static str, reason: String },
}

/// `Debug` prints neither the token nor the signing key (`Secret`).
#[derive(Debug)]
pub struct AgentConfig {
    /// `https://`, or `http://` to this machine only: anything else stops the start.
    pub url: ControlPlaneUrl,
    pub token: Secret,
    /// The base64 Ed25519 seed whose public half an administrator pinned on this agent's row: its
    /// results, failure reports and sealing key are signed with it. **Configuration, never an
    /// announcement** — a key the agent published over the protocol would prove nothing its API key
    /// does not. `None`: results are accepted on the API key alone, and no delegated credential is
    /// handed to this agent by a current control plane.
    pub signing_key: Option<Secret>,
    pub timing: Timing,
    /// What runs the scanners, and with what.
    pub executor: ExecutorConfig,
    /// `VECTISPIRE_TLS_CA_BUNDLE`: the PEM file of the CA the control plane's certificate comes from, trusted
    /// for the agent's link **in place of** the public roots — Java's agent read the JVM's trust store, which
    /// `-Djavax.net.ssl.trustStore` replaces as a whole. Checked at the start and current at every call; the
    /// control plane's name is verified either way. `None`: the webpki roots.
    pub trust: Option<vectispire_domain::pinned_ca::PinnedCa>,
}

/// The loop's three durations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// How long the control plane is asked to hold a claim open.
    pub claim_wait: Duration,
    /// The first wait after a claim that failed — the network, a 5xx — before the next; each further
    /// failure in a row doubles it, up to [`RETRY_BACKOFF_CEILING`] (or this, when longer), with jitter.
    pub retry_delay: Duration,
    /// The interval between two signs of life of a running scan: well under the lease (twenty
    /// minutes by default), so one missed beat cannot expire a scan that progresses.
    pub heartbeat: Duration,
    /// How stale the executor's answer may be before a claim asks it again — Java's fixed fifteen
    /// seconds, not a setting: the claim's own wait is longer.
    pub executor_probe: Duration,
    /// `VECTISPIRE_AGENT_DRAIN_TIMEOUT`: how long a stop waits for the running scans before it interrupts
    /// them and reports each a transient failure, which puts it back in the queue at once. Java waited
    /// with no bound, a step being fifteen minutes: the orchestrator's kill came first, and the scans
    /// lay under their leases for twenty minutes more, reported by nobody.
    pub drain: Duration,
}

/// How far the wait after failed claims grows: an outage of an hour is retried every two minutes, not
/// hammered every ten seconds by every agent at once, nor left unnoticed for a quarter of an hour.
pub const RETRY_BACKOFF_CEILING: Duration = Duration::from_secs(120);

impl Default for Timing {
    fn default() -> Self {
        Self {
            claim_wait: Duration::from_secs(30),
            retry_delay: Duration::from_secs(10),
            heartbeat: Duration::from_secs(60),
            executor_probe: Duration::from_secs(15),
            // A minute for a scan near its end; the orchestrator's grace must exceed it and the reports'
            // fifteen seconds (Kubernetes kills after thirty by default), or the kill comes first.
            drain: Duration::from_secs(60),
        }
    }
}

/// A duration's bounds, Java's: under the floor the start is refused — the value is almost always a
/// unit forgotten — and over the ceiling it is lowered, as the control plane bounds it anyway.
struct Bounds {
    floor: Duration,
    ceiling: Duration,
}

const CLAIM_WAIT: Bounds = Bounds {
    floor: Duration::from_secs(1),
    // The control plane holds a claim thirty seconds at most; asking for more only delays the agent
    // noticing a dead link.
    ceiling: Duration::from_secs(60),
};
const RETRY_DELAY: Bounds = Bounds {
    floor: Duration::from_secs(1),
    ceiling: Duration::from_secs(300),
};
const HEARTBEAT: Bounds = Bounds {
    floor: Duration::from_secs(5),
    ceiling: Duration::from_secs(600),
};
const DRAIN: Bounds = Bounds {
    floor: Duration::from_secs(1),
    // Two scanner timeouts: a stop is not to wait longer than a step can.
    ceiling: Duration::from_secs(30 * 60),
};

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
        // The refusal names the variable that was read: a Java deployment sets `VECTISPIRE_URL`.
        let (url_name, url) = ["VECTISPIRE_AGENT_URL", "VECTISPIRE_URL"]
            .into_iter()
            .find_map(|name| env(name).map(|value| (name, value)))
            .filter(|(_, u)| !u.trim().is_empty())
            .ok_or(ConfigError::Missing("VECTISPIRE_AGENT_URL"))?;
        let url = ControlPlaneUrl::parse(&url).map_err(|refused| ConfigError::Invalid {
            name: url_name,
            reason: refused.to_string(),
        })?;
        // A secret from the variable, or from the file it names (a mounted secret).
        let secret = |name: &str, file: &str| {
            env(name)
                .filter(|t| !t.is_empty())
                .or_else(|| env(file).and_then(|p| read_file(&p)))
                .map(|t| Secret::new(t.trim().to_owned()))
                .filter(|t| !t.expose().is_empty())
        };
        let token = secret("VECTISPIRE_AGENT_TOKEN", "VECTISPIRE_AGENT_TOKEN_FILE")
            .ok_or(ConfigError::Missing("VECTISPIRE_AGENT_TOKEN"))?;
        let signing_key = secret(
            "VECTISPIRE_AGENT_SIGNING_KEY",
            "VECTISPIRE_AGENT_SIGNING_KEY_FILE",
        );
        // Refused at start and not at the first result: a key one character short would otherwise
        // be found after the first scan, by a 403 whose text points at the control plane.
        if signing_key
            .as_ref()
            .is_some_and(|k| vectispire_crypto::attestation::public_key(k.expose()).is_none())
        {
            return Err(ConfigError::Invalid {
                name: "VECTISPIRE_AGENT_SIGNING_KEY",
                reason: "not 32 bytes of base64. Leave it unset for an agent whose results are not attested."
                    .to_owned(),
            });
        }
        let duration = |names: [&'static str; 2],
                        default: Duration,
                        bounds: &Bounds|
         -> Result<Duration, ConfigError> {
            let [name, java_name] = names;
            let value = match env(name).or_else(|| env(java_name)) {
                None => default,
                Some(text) => parse_duration(&text).ok_or_else(|| ConfigError::Invalid {
                    name,
                    reason: format!("{text:?} is not a duration: write 30s, 5m or 500ms"),
                })?,
            };
            if value < bounds.floor {
                return Err(ConfigError::Invalid {
                    name,
                    reason: format!(
                        "{} is under its floor of {}: the agent does not start",
                        spoken(value),
                        spoken(bounds.floor)
                    ),
                });
            }
            if value > bounds.ceiling {
                tracing::warn!(
                    variable = name,
                    "{} is over its ceiling of {}: the agent uses {}",
                    spoken(value),
                    spoken(bounds.ceiling),
                    spoken(bounds.ceiling)
                );
            }
            Ok(value.min(bounds.ceiling))
        };
        let defaults = Timing::default();
        let executor = ExecutorConfig::from_lookup(env)?;
        let trust = trust(env, read_file, &url)?;
        Ok(Self {
            url,
            token,
            signing_key,
            executor,
            trust,
            timing: Timing {
                claim_wait: duration(
                    ["VECTISPIRE_AGENT_CLAIM_WAIT", "VECTISPIRE_AGENT_WAIT"],
                    defaults.claim_wait,
                    &CLAIM_WAIT,
                )?,
                retry_delay: duration(
                    ["VECTISPIRE_AGENT_RETRY_DELAY", "VECTISPIRE_AGENT_RETRY"],
                    defaults.retry_delay,
                    &RETRY_DELAY,
                )?,
                heartbeat: duration(
                    ["VECTISPIRE_AGENT_HEARTBEAT", "VECTISPIRE_AGENT_HEARTBEAT"],
                    defaults.heartbeat,
                    &HEARTBEAT,
                )?,
                executor_probe: defaults.executor_probe,
                drain: duration(
                    [
                        "VECTISPIRE_AGENT_DRAIN_TIMEOUT",
                        "VECTISPIRE_AGENT_DRAIN_TIMEOUT",
                    ],
                    defaults.drain,
                    &DRAIN,
                )?,
            },
        })
    }

    /// Plain HTTP — accepted to this machine only, and said at start.
    #[must_use]
    pub fn is_cleartext(&self) -> bool {
        self.url.is_cleartext()
    }
}

/// `30s`, `5m`, `1h`, `500ms`, or a bare number of seconds.
///
/// **A bare number is seconds here**, where Spring read it as milliseconds: `30` was the Java agent's
/// commonest misconfiguration — thirty milliseconds, refused by the floor — and it means what its
/// author meant here. A unit is still the way to write it for both.
pub(crate) fn parse_duration(text: &str) -> Option<Duration> {
    let text = text.trim();
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let number: u64 = number.parse().ok()?;
    match unit.trim() {
        "" | "s" => Some(Duration::from_secs(number)),
        "ms" => Some(Duration::from_millis(number)),
        "m" => number.checked_mul(60).map(Duration::from_secs),
        "h" => number.checked_mul(3600).map(Duration::from_secs),
        _ => None,
    }
}

/// `30ms`, `30s`, `5m`: the units an operator writes.
fn spoken(value: Duration) -> String {
    let millis = value.as_millis();
    if !millis.is_multiple_of(1000) {
        return format!("{millis}ms");
    }
    let seconds = millis / 1000;
    if seconds != 0 && seconds.is_multiple_of(60) {
        format!("{}m", seconds / 60)
    } else {
        format!("{seconds}s")
    }
}

/// `VECTISPIRE_TLS_CA_BUNDLE`, read: a file that cannot be read, a bundle that is not one of CA certificates or
/// has lapsed, and a CA pinned for a plain-HTTP control plane — nothing would be verified against it — each stop
/// the start, naming the variable.
fn trust(
    env: &dyn Fn(&str) -> Option<String>,
    read_file: &dyn Fn(&str) -> Option<String>,
    url: &ControlPlaneUrl,
) -> Result<Option<vectispire_domain::pinned_ca::PinnedCa>, ConfigError> {
    use vectispire_domain::pinned_ca::{PinnedCa, Subject};
    const NAME: &str = "VECTISPIRE_TLS_CA_BUNDLE";
    let Some(path) = env(NAME)
        .map(|p| p.trim().to_owned())
        .filter(|p| !p.is_empty())
    else {
        return Ok(None);
    };
    let pem = read_file(&path).ok_or_else(|| ConfigError::Invalid {
        name: NAME,
        reason: format!("{path:?} cannot be read"),
    })?;
    if url.is_cleartext() {
        return Err(ConfigError::Invalid {
            name: NAME,
            reason: "a CA is pinned for the control plane and VECTISPIRE_AGENT_URL is plain HTTP: nothing would be verified against it".to_owned(),
        });
    }
    PinnedCa::parse(
        &pem,
        vectispire_domain::instant::Instant::now(),
        Subject::CONTROL_PLANE,
    )
    .map(Some)
    .map_err(|refused| ConfigError::Invalid {
        name: NAME,
        reason: refused.0,
    })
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

    const SEED: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";

    #[test]
    fn the_token_is_required_and_never_printed() {
        assert!(matches!(
            config(&[("VECTISPIRE_AGENT_URL", "https://cp")]),
            Err(ConfigError::Missing("VECTISPIRE_AGENT_TOKEN"))
        ));
        let c = config(&[
            ("VECTISPIRE_AGENT_URL", "https://cp/"),
            ("VECTISPIRE_AGENT_TOKEN", "s3cret-token"),
            ("VECTISPIRE_AGENT_SIGNING_KEY", SEED),
        ])
        .expect("valid");
        assert_eq!(c.url.as_str(), "https://cp");
        let shown = format!("{c:?}");
        assert!(
            !shown.contains("s3cret") && !shown.contains("BwcH"),
            "{shown}"
        );
    }

    #[test]
    fn java_s_variable_names_are_read() {
        let c = config(&[
            ("VECTISPIRE_URL", "https://java-cp"),
            ("VECTISPIRE_AGENT_TOKEN", "t"),
            ("VECTISPIRE_AGENT_WAIT", "20s"),
            ("VECTISPIRE_AGENT_RETRY", "2m"),
        ])
        .expect("valid");
        assert_eq!(c.url.as_str(), "https://java-cp");
        assert_eq!(c.timing.claim_wait, Duration::from_secs(20));
        assert_eq!(c.timing.retry_delay, Duration::from_secs(120));
        assert_eq!(c.timing.heartbeat, Duration::from_secs(60));
    }

    #[test]
    fn durations_under_their_floor_are_refused_and_over_their_ceiling_lowered() {
        let base = [
            ("VECTISPIRE_AGENT_URL", "https://cp"),
            ("VECTISPIRE_AGENT_TOKEN", "t"),
        ];
        assert!(config(&[base[0], base[1], ("VECTISPIRE_AGENT_RETRY_DELAY", "0")]).is_err());
        assert!(config(&[base[0], base[1], ("VECTISPIRE_AGENT_HEARTBEAT", "4s")]).is_err());
        assert!(config(&[base[0], base[1], ("VECTISPIRE_AGENT_HEARTBEAT", "500ms")]).is_err());
        assert!(config(&[base[0], base[1], ("VECTISPIRE_AGENT_HEARTBEAT", "soon")]).is_err());
        assert!(
            config(&[
                base[0],
                base[1],
                ("VECTISPIRE_AGENT_DRAIN_TIMEOUT", "500ms")
            ])
            .is_err()
        );
        assert_eq!(
            config(&[base[0], base[1]]).expect("valid").timing.drain,
            Duration::from_secs(60)
        );
        assert_eq!(
            config(&[base[0], base[1], ("VECTISPIRE_AGENT_DRAIN_TIMEOUT", "2m")])
                .expect("valid")
                .timing
                .drain,
            Duration::from_secs(120)
        );
        assert_eq!(
            config(&[base[0], base[1], ("VECTISPIRE_AGENT_DRAIN_TIMEOUT", "3h")])
                .expect("valid")
                .timing
                .drain,
            DRAIN.ceiling
        );
        let c = config(&[
            base[0],
            base[1],
            ("VECTISPIRE_AGENT_CLAIM_WAIT", "300s"),
            ("VECTISPIRE_AGENT_HEARTBEAT", "1h"),
        ])
        .expect("valid");
        assert_eq!(c.timing.claim_wait, CLAIM_WAIT.ceiling);
        assert_eq!(c.timing.heartbeat, HEARTBEAT.ceiling);
    }

    #[test]
    fn plain_http_to_another_host_stops_the_start_naming_the_variable_read() {
        for name in ["VECTISPIRE_AGENT_URL", "VECTISPIRE_URL"] {
            let refused = config(&[
                (name, "http://control-plane:3180"),
                ("VECTISPIRE_AGENT_TOKEN", "t"),
            ])
            .map(|c| c.url.to_string());
            match refused {
                Err(error) => assert_eq!(
                    error.to_string(),
                    format!(
                        "{name}: plain HTTP to control-plane, which is not this machine: the agent's key and its results would cross the network in clear. Give the control plane's https:// address, and set VECTISPIRE_TLS_CA_BUNDLE to the CA's PEM file if its certificate comes from a private CA. Plain HTTP is accepted only to localhost, 127.0.0.0/8 or [::1]"
                    )
                ),
                Ok(url) => panic!("{url} was accepted"),
            }
        }
        let local = config(&[
            ("VECTISPIRE_AGENT_URL", "http://127.0.0.1:3180/"),
            ("VECTISPIRE_AGENT_TOKEN", "t"),
        ])
        .expect("loopback");
        assert!(local.is_cleartext());
        assert_eq!(local.url.as_str(), "http://127.0.0.1:3180");
    }

    #[test]
    fn a_signing_key_that_is_not_a_seed_stops_the_start() {
        let refused = config(&[
            ("VECTISPIRE_AGENT_URL", "https://cp"),
            ("VECTISPIRE_AGENT_TOKEN", "t"),
            ("VECTISPIRE_AGENT_SIGNING_KEY", &SEED[1..]),
        ]);
        assert!(
            matches!(
                refused,
                Err(ConfigError::Invalid {
                    name: "VECTISPIRE_AGENT_SIGNING_KEY",
                    ..
                })
            ),
            "{refused:?}"
        );
    }
}
