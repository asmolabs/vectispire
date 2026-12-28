//! What a deployment sets for the request chain and the audit trail beside the shipped defaults — the
//! proxies whose `X-Forwarded-For` is believed, each integration key's budget, the tracker webhook's
//! ceiling, the password throttle's ceilings and the audit mirror — read from the variables Java reads, and
//! refused at start where Java's start is refused (and where a ceiling would not be one).

use crate::audit_mirror::FileMirror;
use crate::config::{ConfigError, spring_duration};
use vectispire_domain::client_address::TrustedProxies;
use vectispire_domain::login_throttle::SignInLimits;
use vectispire_domain::rate_window::Ceiling;

/// `CredentialConfinement`'s shipped budget: six hundred requests a minute per integration key.
pub(crate) const API_KEY_REQUESTS_PER_MINUTE: u32 = 600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Controls {
    /// `VECTISPIRE_TRUSTED_PROXIES`: empty trusts nobody, and the peer is the client.
    pub trusted_proxies: TrustedProxies,
    /// `VECTISPIRE_API_KEY_REQUESTS_PER_MINUTE`: zero, negative or unset is the shipped 600.
    pub api_key_requests_per_minute: u32,
    /// `VECTISPIRE_WEBHOOK_REQUESTS_PER_WINDOW` in `VECTISPIRE_WEBHOOK_REQUEST_WINDOW` (300 in `PT1M` unset):
    /// the tracker webhook's deliveries per address, the same figure for this instance's budget and for the
    /// count every instance shares in `t_rate_window` ([`crate::inbound`]). Out of bounds stops the start
    /// ([`Ceiling::webhook`]).
    pub webhook: Ceiling,
    /// `VECTISPIRE_SIGN_IN_FAILURES_PER_ACCOUNT_FROM_CLIENT`, `…_PER_ACCOUNT`, `…_PER_CLIENT`,
    /// `VECTISPIRE_SIGN_IN_KNOWN_CLIENT_RETENTION`.
    pub sign_in: SignInLimits,
    /// `VECTISPIRE_AUDIT_MIRROR`: where each audit entry is appended as a JSON line; blank is no mirror.
    pub audit_mirror: Option<FileMirror>,
}

impl Default for Controls {
    fn default() -> Self {
        Self {
            trusted_proxies: TrustedProxies::default(),
            api_key_requests_per_minute: API_KEY_REQUESTS_PER_MINUTE,
            webhook: Ceiling::WEBHOOK,
            sign_in: SignInLimits::default(),
            audit_mirror: None,
        }
    }
}

impl Controls {
    pub(crate) fn from_lookup(env: &dyn Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let trusted_proxies = TrustedProxies::parse(
            &env("VECTISPIRE_TRUSTED_PROXIES").unwrap_or_default(),
        )
        .map_err(|malformed| ConfigError::Invalid {
            name: "VECTISPIRE_TRUSTED_PROXIES",
            reason: malformed.to_string(),
        })?;
        let requests = whole_number(env, "VECTISPIRE_API_KEY_REQUESTS_PER_MINUTE")?;
        Ok(Self {
            webhook: webhook_ceiling(env)?,
            trusted_proxies,
            api_key_requests_per_minute: requests
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| *n > 0)
                .unwrap_or(API_KEY_REQUESTS_PER_MINUTE),
            sign_in: SignInLimits::new(
                whole_number(env, "VECTISPIRE_SIGN_IN_FAILURES_PER_ACCOUNT_FROM_CLIENT")?
                    .unwrap_or(0),
                whole_number(env, "VECTISPIRE_SIGN_IN_FAILURES_PER_ACCOUNT")?.unwrap_or(0),
                whole_number(env, "VECTISPIRE_SIGN_IN_FAILURES_PER_CLIENT")?.unwrap_or(0),
                spring_duration(env, "VECTISPIRE_SIGN_IN_KNOWN_CLIENT_RETENTION")?,
            ),
            audit_mirror: FileMirror::configured(env("VECTISPIRE_AUDIT_MIRROR").as_deref()),
        })
    }
}

/// The tracker webhook's ceiling: each variable unset is its shipped half, and the pair is bounded together
/// ([`Ceiling::webhook`]) — a refusal names the variable that put it out of bounds.
fn webhook_ceiling(env: &dyn Fn(&str) -> Option<String>) -> Result<Ceiling, ConfigError> {
    use vectispire_domain::rate_window::OutOfBounds;
    const HITS: &str = "VECTISPIRE_WEBHOOK_REQUESTS_PER_WINDOW";
    const WINDOW: &str = "VECTISPIRE_WEBHOOK_REQUEST_WINDOW";
    let hits = whole_number(env, HITS)?.unwrap_or_else(|| i64::from(Ceiling::WEBHOOK.hits()));
    let window = spring_duration(env, WINDOW)?.unwrap_or_else(|| Ceiling::WEBHOOK.length());
    Ceiling::webhook(hits, window).map_err(|refused| ConfigError::Invalid {
        name: match refused {
            OutOfBounds::TooFewHits(_) | OutOfBounds::TooManyHits(_) => HITS,
            OutOfBounds::Window(_) => WINDOW,
        },
        reason: refused.to_string(),
    })
}

/// An `int` setting as Spring binds one: blank is unset; a text that is no number stops the start, naming
/// the setting. A zero or a negative value is the caller's to replace with the shipped one.
fn whole_number(
    env: &dyn Fn(&str) -> Option<String>,
    name: &'static str,
) -> Result<Option<i64>, ConfigError> {
    let Some(value) = env(name).filter(|v| !v.trim().is_empty()) else {
        return Ok(None);
    };
    value
        .trim()
        .parse::<i32>()
        .map(|n| Some(i64::from(n)))
        .map_err(|_| ConfigError::Invalid {
            name,
            reason: format!("{value:?} is not a whole number"),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use vectispire_kernel::instant::Duration;

    fn read(vars: &[(&str, &str)]) -> Result<Controls, ConfigError> {
        let vars: HashMap<&str, &str> = vars.iter().copied().collect();
        Controls::from_lookup(&|name| vars.get(name).map(|v| (*v).to_owned()))
    }

    #[test]
    fn nothing_set_is_the_shipped_defaults() {
        assert_eq!(
            read(&[]).map_err(|e| e.to_string()),
            Ok(Controls::default())
        );
    }

    #[test]
    fn each_setting_is_read() {
        let controls = read(&[
            ("VECTISPIRE_TRUSTED_PROXIES", "10.0.0.0/8, fd00::/8"),
            ("VECTISPIRE_API_KEY_REQUESTS_PER_MINUTE", " 120 "),
            ("VECTISPIRE_SIGN_IN_FAILURES_PER_ACCOUNT_FROM_CLIENT", "3"),
            ("VECTISPIRE_SIGN_IN_FAILURES_PER_ACCOUNT", "30"),
            ("VECTISPIRE_SIGN_IN_FAILURES_PER_CLIENT", "10"),
            ("VECTISPIRE_SIGN_IN_KNOWN_CLIENT_RETENTION", "P7D"),
            (
                "VECTISPIRE_AUDIT_MIRROR",
                " /var/log/vectispire/audit.ndjson ",
            ),
        ])
        .map_err(|e| e.to_string());
        let Ok(controls) = controls else {
            panic!("refused: {controls:?}");
        };
        assert!(controls.trusted_proxies.is_trusted("10.1.2.3"));
        assert_eq!(controls.api_key_requests_per_minute, 120);
        assert_eq!(
            controls.sign_in,
            SignInLimits::new(3, 30, 10, Some(Duration::days(7)))
        );
        assert_eq!(
            controls
                .audit_mirror
                .as_ref()
                .map(|m| m.path().display().to_string()),
            Some("/var/log/vectispire/audit.ndjson".to_owned())
        );
    }

    #[test]
    fn a_zero_or_negative_budget_is_the_shipped_one() {
        for value in ["0", "-5"] {
            let controls = read(&[("VECTISPIRE_API_KEY_REQUESTS_PER_MINUTE", value)]);
            assert_eq!(
                controls.map(|c| c.api_key_requests_per_minute).ok(),
                Some(API_KEY_REQUESTS_PER_MINUTE)
            );
        }
    }

    #[test]
    fn the_webhook_ceiling_is_read_and_bounded() {
        let ceiling = |vars: &[(&str, &str)]| {
            read(vars)
                .map(|c| (c.webhook.hits(), c.webhook.length()))
                .map_err(|e| e.to_string())
        };
        assert_eq!(ceiling(&[]), Ok((300, Duration::minutes(1))));
        assert_eq!(
            ceiling(&[
                ("VECTISPIRE_WEBHOOK_REQUESTS_PER_WINDOW", " 1200 "),
                ("VECTISPIRE_WEBHOOK_REQUEST_WINDOW", "PT2M"),
            ]),
            Ok((1200, Duration::minutes(2)))
        );
        assert_eq!(
            ceiling(&[("VECTISPIRE_WEBHOOK_REQUEST_WINDOW", "30s")]),
            Ok((300, Duration::seconds(30)))
        );
        // Java read zero or a negative count as its shipped 300; here the start stops, naming the variable.
        for value in ["0", "-1"] {
            let refused = ceiling(&[("VECTISPIRE_WEBHOOK_REQUESTS_PER_WINDOW", value)]);
            assert!(
                refused.as_ref().is_err_and(|e| e.starts_with(&format!(
                    "VECTISPIRE_WEBHOOK_REQUESTS_PER_WINDOW: {value} deliveries per window: at least 1"
                ))),
                "{refused:?}"
            );
        }
        assert_eq!(
            ceiling(&[("VECTISPIRE_WEBHOOK_REQUESTS_PER_WINDOW", "100001")]),
            Err("VECTISPIRE_WEBHOOK_REQUESTS_PER_WINDOW: 100001 deliveries per window: at most 100000 — past that the ceiling stops no flood".to_owned())
        );
        assert_eq!(
            ceiling(&[("VECTISPIRE_WEBHOOK_REQUEST_WINDOW", "P1D")]),
            Err("VECTISPIRE_WEBHOOK_REQUEST_WINDOW: the window lasts between one second and one hour — 86400000 ms is outside".to_owned())
        );
        assert!(ceiling(&[("VECTISPIRE_WEBHOOK_REQUESTS_PER_WINDOW", "many")]).is_err());
    }

    #[test]
    fn a_malformed_setting_stops_the_start_naming_it() {
        let refused = |vars: &[(&str, &str)]| read(vars).err().map(|e| e.to_string());
        assert_eq!(
            refused(&[("VECTISPIRE_TRUSTED_PROXIES", "10.0.0.0/8, proxy.internal")]),
            Some("VECTISPIRE_TRUSTED_PROXIES: \"proxy.internal\" is not an IP address or a CIDR range (a host name is not accepted)".to_owned())
        );
        assert_eq!(
            refused(&[("VECTISPIRE_TRUSTED_PROXIES", "10.0.0.0/40")]),
            Some("VECTISPIRE_TRUSTED_PROXIES: \"10.0.0.0/40\": a prefix of 40 bits is longer than the address".to_owned())
        );
        assert_eq!(
            refused(&[("VECTISPIRE_API_KEY_REQUESTS_PER_MINUTE", "lots")]),
            Some(
                "VECTISPIRE_API_KEY_REQUESTS_PER_MINUTE: \"lots\" is not a whole number".to_owned()
            )
        );
        assert!(refused(&[("VECTISPIRE_SIGN_IN_KNOWN_CLIENT_RETENTION", "a month")]).is_some());
    }
}
