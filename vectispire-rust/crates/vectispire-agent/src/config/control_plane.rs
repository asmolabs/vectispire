//! `VECTISPIRE_AGENT_URL`, parsed: the control plane the agent polls.
//!
//! **Plain HTTP only to this machine** (ASVS V12.3.1, decided 2026-12-09). The agent sends its API key on
//! every call and the results that resolve a target's backlog; over plain HTTP to another host both cross
//! a network anyone on it can read and rewrite. The Java agent accepted any `http://` with a warning; this
//! one stops at start, and there is no flag to bring the warning back — a TLS proxy in front of the control
//! plane, with `VECTISPIRE_TLS_CA_BUNDLE` for a private CA, is the remedy.
//!
//! The host is the one the URL parser reads, the parser `reqwest` itself uses to connect: a text check on
//! the prefix would take `http://localhost.evil.example` or `http://127.0.0.1@evil.example` for this
//! machine.

use std::net::IpAddr;
use vectispire_domain::net::is_loopback;

/// The control plane's base URL: `https://` anywhere, `http://` to a loopback host only, with no
/// credentials, query or fragment. Held only once parsed, so the client cannot be handed anything else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlPlaneUrl {
    /// The parser's serialization, without a trailing `/`: the paths are appended to it.
    base: String,
    cleartext: bool,
    named_localhost: bool,
}

/// Why a URL cannot be the control plane's. **None echoes the URL**: one refused for its credentials
/// would print them into the log.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UnusableControlPlane {
    #[error("not an http:// or https:// URL with a host")]
    NotAUrl,
    #[error(
        "carries a user name or a password: the agent authenticates with VECTISPIRE_AGENT_TOKEN, and a credential written in the URL would be sent beside it and logged with the URL; remove it"
    )]
    Credentials,
    #[error(
        "carries a query or a fragment: give the control plane's address, with a path if it is served under one"
    )]
    Extra,
    #[error(
        "plain HTTP to {host}, which is not this machine: the agent's key and its results would cross the network in clear. Give the control plane's https:// address, and set VECTISPIRE_TLS_CA_BUNDLE to the CA's PEM file if its certificate comes from a private CA. Plain HTTP is accepted only to localhost, 127.0.0.0/8 or [::1]"
    )]
    PlainHttp { host: String },
}

impl ControlPlaneUrl {
    /// # Errors
    /// Not an http(s) URL with a host, credentials in it, a query or a fragment, or plain HTTP to a host
    /// that is not loopback.
    pub fn parse(text: &str) -> Result<Self, UnusableControlPlane> {
        let url = reqwest::Url::parse(text.trim()).map_err(|_| UnusableControlPlane::NotAUrl)?;
        let cleartext = match url.scheme() {
            "https" => false,
            "http" => true,
            _ => return Err(UnusableControlPlane::NotAUrl),
        };
        // The parser's own spelling: an IPv4 in any of its forms (`127.1`, `0x7f.1`) written out, an IPv6
        // in brackets, a name in lower case.
        let host = url
            .host_str()
            .filter(|host| !host.is_empty())
            .ok_or(UnusableControlPlane::NotAUrl)?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err(UnusableControlPlane::Credentials);
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(UnusableControlPlane::Extra);
        }
        // `localhost` is accepted **by its name, not by resolving it**: a resolution at start proves nothing
        // about the one made at each connection (an `/etc/hosts`, a search domain, a resolver that changed
        // since), and an address checked is not the address dialled. Instead the client never asks a
        // resolver for it — `Client::new` pins the name to 127.0.0.1 and ::1 — so the name accepted here and
        // the address connected to are the same decision. Only the exact name: `localhost.evil.example`
        // is somebody's domain, and `x.localhost` (RFC 6761) is left to the resolver, so it is refused.
        let named_localhost = host == "localhost";
        let loopback = named_localhost
            || host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .is_ok_and(is_loopback);
        if cleartext && !loopback {
            return Err(UnusableControlPlane::PlainHttp {
                host: host.to_owned(),
            });
        }
        Ok(Self {
            base: url.as_str().trim_end_matches('/').to_owned(),
            cleartext,
            named_localhost,
        })
    }

    /// What every call's path is appended to.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.base
    }

    /// Plain HTTP — to this machine, the only place it is accepted.
    #[must_use]
    pub fn is_cleartext(&self) -> bool {
        self.cleartext
    }

    /// The host is the name `localhost`, which the client must resolve to loopback itself.
    #[must_use]
    pub fn is_named_localhost(&self) -> bool {
        self.named_localhost
    }
}

impl std::fmt::Display for ControlPlaneUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.base)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accepted(text: &str) -> ControlPlaneUrl {
        ControlPlaneUrl::parse(text).unwrap_or_else(|refused| panic!("{text}: {refused}"))
    }

    fn refused(text: &str) -> UnusableControlPlane {
        match ControlPlaneUrl::parse(text) {
            Err(refused) => refused,
            Ok(url) => panic!("{text} was accepted as {url}"),
        }
    }

    #[test]
    fn plain_http_is_accepted_to_this_machine() {
        for (text, base) in [
            ("http://127.0.0.1:3180", "http://127.0.0.1:3180"),
            ("http://127.1.2.3:3180/", "http://127.1.2.3:3180"),
            ("http://[::1]:3180", "http://[::1]:3180"),
            ("http://[::ffff:127.0.0.1]", "http://[::ffff:7f00:1]"),
            (
                "http://localhost:3180/vectispire/",
                "http://localhost:3180/vectispire",
            ),
            ("HTTP://LOCALHOST:3180", "http://localhost:3180"),
        ] {
            let url = accepted(text);
            assert_eq!(url.as_str(), base, "{text}");
            assert!(url.is_cleartext(), "{text}");
        }
        assert!(accepted("http://localhost").is_named_localhost());
        assert!(!accepted("http://127.0.0.1").is_named_localhost());
    }

    #[test]
    fn plain_http_to_any_other_host_is_refused_naming_it() {
        for (text, host) in [
            ("http://localhost.evil.example", "localhost.evil.example"),
            ("http://localhost.", "localhost."),
            ("http://api.localhost", "api.localhost"),
            ("http://0.0.0.0:3180", "0.0.0.0"),
            ("http://10.1.2.3:3180", "10.1.2.3"),
            ("http://128.0.0.1", "128.0.0.1"),
            ("http://[::2]", "[::2]"),
            ("http://control-plane:3180", "control-plane"),
            ("http://vectispire.internal", "vectispire.internal"),
            ("HTTP://Vectispire.Internal", "vectispire.internal"),
        ] {
            assert_eq!(
                refused(text),
                UnusableControlPlane::PlainHttp {
                    host: host.to_owned()
                },
                "{text}"
            );
        }
    }

    #[test]
    fn https_is_accepted_to_any_host() {
        for text in [
            "https://vectispire.internal",
            "https://10.1.2.3:8443/",
            "https://0.0.0.0",
            "https://localhost.evil.example",
            "HTTPS://Vectispire.Internal/base/",
        ] {
            assert!(!accepted(text).is_cleartext(), "{text}");
        }
        assert_eq!(
            accepted("HTTPS://Vectispire.Internal/base/").as_str(),
            "https://vectispire.internal/base"
        );
    }

    #[test]
    fn the_host_is_the_parser_s_not_a_prefix() {
        // The text starts with a loopback name; the host is the one after the `@`.
        assert_eq!(
            refused("http://127.0.0.1@evil.example"),
            UnusableControlPlane::Credentials
        );
        assert_eq!(
            refused("http://localhost:3180@evil.example"),
            UnusableControlPlane::Credentials
        );
        // `\` ends the authority in a special scheme: the host is evil.example.
        assert_eq!(
            refused("http://evil.example\\@127.0.0.1"),
            UnusableControlPlane::PlainHttp {
                host: "evil.example".to_owned()
            }
        );
    }

    #[test]
    fn credentials_are_refused_on_any_scheme_and_never_echoed() {
        for text in [
            "https://agent:s3cret@vectispire.internal",
            "https://agent@vectispire.internal",
            "http://agent:s3cret@127.0.0.1:3180",
        ] {
            let refusal = refused(text);
            assert_eq!(refusal, UnusableControlPlane::Credentials, "{text}");
            assert!(!refusal.to_string().contains("s3cret"));
        }
    }

    #[test]
    fn what_is_not_a_base_url_is_refused() {
        for text in [
            "",
            "vectispire.internal",
            "ftp://vectispire.internal",
            "file:///etc/passwd",
            "https://",
        ] {
            assert_eq!(refused(text), UnusableControlPlane::NotAUrl, "{text:?}");
        }
        for text in ["https://cp/?x=1", "https://cp/#top"] {
            assert_eq!(refused(text), UnusableControlPlane::Extra, "{text}");
        }
    }
}
