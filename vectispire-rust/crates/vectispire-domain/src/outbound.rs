//! The destinations Vectispire will send a request to — Java's `OutboundUrlGuard`, `OutboundPolicy`
//! and `ReservedEndpoints`.
//!
//! Settings become server-side requests (the notification channels, the SIEM export, the tracker, the
//! model endpoints), and a repository URL becomes a clone: each is a string somebody typed, then
//! reached by a Vectispire process — a server-side request forgery primitive whose classic target is
//! the metadata endpoint `169.254.169.254`, which hands out the instance's credentials to whoever
//! asks. Who may set the value is a mitigation, not an answer.
//!
//! **Blocking private addresses outright would break the internal integrations by construction** — an
//! Ollama server and a self-hosted forge are *meant* to sit on the internal network. The rule is per
//! use, named by [`Policy`]; the metadata ranges and the unspecified address are refused under every
//! policy, and so are **Vectispire's own endpoints** ([`ReservedEndpoint`]): the Docker daemon, the
//! database, the cluster's API — reached on the internal network, so no policy on private addresses
//! stops them.
//!
//! **Pure, as the rest of this crate.** Resolution is I/O: the guard asks a [`Resolver`], which the
//! server implements on the system's resolver (on a blocking thread) and the tests with fixed answers.
//! An address literal is read here, as the JDK reads it ([`net::parse_literal`]), and never handed to
//! the resolver: a system resolver reads `0x7f.1` or `2130706433` as an address where the JDK refuses
//! the literal, and the reading must not depend on the machine.
//!
//! **The refusals are Java's sentences.** The repository one ends up in a scan's error, which the CI/CD
//! API serves; a setting's reaches an administrator, who must be told which field to correct.
//!
//! Two limits, Java's too: a caller that resolves the name again when it connects reopens a window
//! the guard closed (DNS rebinding) — [`Destination::addresses`] is what to connect to — and a
//! redirect from a validated host defeats the whole guard, so every sender must refuse redirects.

mod reserved;

pub use reserved::{
    KUBELET_PORT, KUBERNETES_API_SERVER_PORT, Subject, Unreadable, Why, of_datasource,
    of_docker_host, of_kubernetes_service,
};

use crate::net::{self, HostAddress};
use crate::repository_url::java_uri;
use std::cell::OnceCell;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

/// What kind of destination a given use may name. Three named policies rather than two booleans: the
/// fourth state the booleans spelled — must be internal, may not be private — refused every URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Policy {
    /// Public destinations only — the notification webhook.
    PublicOnly,
    /// Private and loopback accepted — the local scan side-car. Never link-local.
    InternalAllowed,
    /// Internal destinations only — the Ollama server, which receives the scanned source code: the
    /// risk is a URL pointing *outward*, which is what an exfiltration channel looks like.
    InternalRequired,
}

/// Every address a name resolves to — **every one, not the first**: a name can answer with a public
/// address and a private one, and checking a single answer lets the other through. A name that does
/// not resolve answers nothing; refusing it is the caller's decision, by policy.
pub trait Resolver {
    fn resolve(&self, host: &str) -> Vec<IpAddr>;
}

impl<R: Resolver + ?Sized> Resolver for Arc<R> {
    fn resolve(&self, host: &str) -> Vec<IpAddr> {
        (**self).resolve(host)
    }
}

impl<R: Resolver + ?Sized> Resolver for &R {
    fn resolve(&self, host: &str) -> Vec<IpAddr> {
        (**self).resolve(host)
    }
}

/// Resolves nothing: a guard that only reads literals and compares names. What a control plane with
/// no reserved endpoint and no restriction needs, and what tests that must not touch DNS use.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoResolution;

impl Resolver for NoResolution {
    fn resolve(&self, _: &str) -> Vec<IpAddr> {
        Vec::new()
    }
}

/// Fixed answers from a function, for a test or a one-off check.
#[derive(Clone, Copy)]
pub struct ResolveWith<F>(pub F);

impl<F: Fn(&str) -> Vec<IpAddr>> Resolver for ResolveWith<F> {
    fn resolve(&self, host: &str) -> Vec<IpAddr> {
        (self.0)(host)
    }
}

impl<F> fmt::Debug for ResolveWith<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ResolveWith(…)")
    }
}

/// Which part of Vectispire's infrastructure an endpoint is, as the refusal names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Infrastructure {
    DockerDaemon,
    Database,
    KubernetesApi,
    KubernetesApiServer,
    Kubelet,
}

impl fmt::Display for Infrastructure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DockerDaemon => "the Docker daemon",
            Self::Database => "the database",
            Self::KubernetesApi => "the Kubernetes API",
            Self::KubernetesApiServer => "the Kubernetes API server",
            Self::Kubelet => "the kubelet",
        })
    }
}

/// The host of a reserved endpoint: a name or an address, or every host — Java's `"*"` sentinel, a
/// variant here so that no host can be mistaken for it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ReservedHost {
    Named(String),
    Every,
}

/// An endpoint of Vectispire's own infrastructure, refused as a destination under every policy. The
/// port is part of the match, so the same loopback address can still serve an Ollama on another one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReservedEndpoint {
    pub host: ReservedHost,
    pub port: u16,
    pub what: Infrastructure,
}

/// Why a destination is refused — `UnsafeUrlException`'s message: the label naming the setting, then
/// the reason.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{label}: {reason}")]
pub struct Refused {
    pub label: &'static str,
    pub reason: Unsafe,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unsafe {
    #[error("empty value.")]
    Empty,
    #[error("unreadable URL.")]
    Unreadable,
    #[error("scheme \"{}\" is not allowed (expected: https, http).", if .scheme.is_empty() { "(none)" } else { .scheme.as_str() })]
    Scheme { scheme: String },
    #[error("missing host.")]
    MissingHost,
    #[error("the port must be between 1 and 65535.")]
    Port,
    /// Failing open is defensible for "is this private?" — the request would fail anyway — and not for
    /// "this *must* be private": an unresolvable name proves nothing.
    #[error(
        "the host could not be resolved, so it cannot be verified as internal — and this endpoint receives source code."
    )]
    Unresolved,
    #[error(
        "the host resolves to a link-local address ({address}), used by instance metadata services."
    )]
    LinkLocal { address: HostAddress },
    #[error("the host resolves to {address}, a cloud provider's instance metadata address.")]
    Metadata { address: HostAddress },
    #[error(
        "the host resolves to the unspecified address ({address}), which reaches this machine. Name the destination itself."
    )]
    Unspecified { address: HostAddress },
    #[error(
        "the host resolves to a private or local address ({address}). A public destination is expected here."
    )]
    NotPublic { address: HostAddress },
    #[error(
        "the host resolves to a public address ({address}). A local or internal destination is expected here — this endpoint receives source code."
    )]
    Public { address: HostAddress },
    #[error("{host}:{port} is {what}, which no setting may send requests to.")]
    Reserved {
        host: String,
        port: u32,
        what: Infrastructure,
    },
    #[error(
        "{host}:{port} is refused — in a Kubernetes cluster, port {port} is {what}'s, which no setting may send requests to."
    )]
    ReservedOnEveryHost {
        host: String,
        port: u32,
        what: Infrastructure,
    },
}

/// A destination that passed, and the addresses it was checked at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    /// The URL as checked (trimmed), or `host:port` for a bare endpoint, an IPv6 bracketed. The host
    /// name still travels to the server: virtual hosting, SNI and certificate checks keep working.
    pub url: String,
    /// The host as written, without brackets — what a TLS certificate is verified against.
    pub host: String,
    /// Every address the name resolved to, all accepted by the policy. **Connect to these and resolve
    /// nothing again.** Empty only when the name did not resolve and the policy tolerated it.
    pub addresses: Vec<IpAddr>,
}

/// The guard: a resolver and the endpoints refused whatever the policy.
#[derive(Clone)]
pub struct Guard<R> {
    resolver: R,
    reserved: Vec<ReservedEndpoint>,
}

impl<R> fmt::Debug for Guard<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Guard")
            .field("reserved", &self.reserved)
            .finish_non_exhaustive()
    }
}

impl<R: Resolver> Guard<R> {
    #[must_use]
    pub const fn new(resolver: R, reserved: Vec<ReservedEndpoint>) -> Self {
        Self { resolver, reserved }
    }

    #[must_use]
    pub fn reserved(&self) -> &[ReservedEndpoint] {
        &self.reserved
    }

    /// `OutboundUrlGuard.validateAndResolve`: the URL's shape, every address its host resolves to
    /// under `policy`, and the reserved endpoints.
    ///
    /// # Errors
    /// The first rule the URL breaks, in Java's order: empty, unreadable, scheme, no host, then
    /// resolution, each address, the reserved endpoints.
    pub fn validate(
        &self,
        url: &str,
        policy: Policy,
        label: &'static str,
    ) -> Result<Destination, Refused> {
        let refuse = |reason| Refused { label, reason };
        let candidate = crate::text::java_trim(url);
        if candidate.is_empty() {
            return Err(refuse(Unsafe::Empty));
        }
        let parsed = java_uri::parse(candidate).map_err(|_| refuse(Unsafe::Unreadable))?;
        let scheme = parsed.scheme.as_deref().unwrap_or_default().to_lowercase();
        if !matches!(scheme.as_str(), "http" | "https") {
            return Err(refuse(Unsafe::Scheme { scheme }));
        }
        // `URI` answers no host for one it considers malformed — a registry-based authority such as
        // `docker_proxy:2375`: the authority stands in, so the URL is not let through as hostless.
        let host = parsed
            .host
            .clone()
            .or_else(|| parsed.authority())
            .unwrap_or_default();
        let host = unbracketed(&host);
        if host.is_empty() {
            return Err(refuse(Unsafe::MissingHost));
        }
        let port = match parsed.port.filter(|&port| port > 0) {
            Some(port) => port,
            None if scheme == "https" => 443,
            None => 80,
        };
        self.check_host(candidate.to_owned(), host, port, policy, label)
    }

    /// `OutboundUrlGuard.validateAndResolveEndpoint`: a bare host and port — a syslog collector — by
    /// the same rules as a URL. A TCP frame sent to `docker-proxy:2375` is a request the daemon tries
    /// to parse, so the reservation holds for sockets exactly as for URLs.
    ///
    /// # Errors
    /// No host, a port outside 1–65535, or what [`Self::validate`] refuses.
    pub fn validate_endpoint(
        &self,
        host: &str,
        port: u32,
        policy: Policy,
        label: &'static str,
    ) -> Result<Destination, Refused> {
        let refuse = |reason| Refused { label, reason };
        let host = unbracketed(crate::text::java_trim(host));
        if host.is_empty() {
            return Err(refuse(Unsafe::MissingHost));
        }
        if !(1..=65_535).contains(&port) {
            return Err(refuse(Unsafe::Port));
        }
        let written = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        self.check_host(written, host, port, policy, label)
    }

    /// `OutboundUrlGuard.unsafeReason`: the refusal's sentence, or `None` when the URL is acceptable.
    #[must_use]
    pub fn unsafe_reason(&self, url: &str, policy: Policy, label: &'static str) -> Option<String> {
        self.validate(url, policy, label)
            .err()
            .map(|refused| refused.to_string())
    }

    /// `OutboundUrlGuard.reservedReason`: whether a host and port are one of Vectispire's own
    /// endpoints, and nothing else — no policy on private addresses. For a repository clone, which is
    /// meant to reach an internal forge but never the infrastructure every other door refuses.
    #[must_use]
    pub fn reserved_reason(&self, host: &str, port: u32, label: &'static str) -> Option<Refused> {
        let host = unbracketed(crate::text::java_trim(host));
        if host.is_empty() {
            return None;
        }
        let addresses = OnceCell::new();
        self.refuse_reserved(host, port, || {
            addresses.get_or_init(|| self.addresses(host)).as_slice()
        })
        .err()
        .map(|reason| Refused { label, reason })
    }

    /// Resolution, the policy on every address, and the reserved endpoints.
    fn check_host(
        &self,
        written: String,
        host: &str,
        port: u32,
        policy: Policy,
        label: &'static str,
    ) -> Result<Destination, Refused> {
        let refuse = |reason| Refused { label, reason };
        let addresses = self.addresses(host);
        if policy == Policy::InternalRequired && addresses.is_empty() {
            return Err(refuse(Unsafe::Unresolved));
        }
        if let Some(reason) = addresses
            .iter()
            .find_map(|&address| refusal(address, policy))
        {
            return Err(refuse(reason));
        }
        self.refuse_reserved(host, port, || addresses.as_slice())
            .map_err(refuse)?;
        Ok(Destination {
            url: written,
            host: host.to_owned(),
            addresses,
        })
    }

    /// By name and by address: the name alone lets `172.18.0.3:2375` through, and the address alone
    /// misses a name that no longer resolves from here. A reserved host is resolved at each check,
    /// because a container's address changes when it is recreated. **Loopback is one machine** whatever
    /// address of it is written: a database reserved as `localhost` resolves to `127.0.0.1`, and
    /// `127.0.0.2` or `::1` reach the same server on the same port.
    fn refuse_reserved<'a>(
        &self,
        host: &str,
        port: u32,
        addresses: impl Fn() -> &'a [IpAddr],
    ) -> Result<(), Unsafe> {
        for endpoint in self.reserved.iter().filter(|e| u32::from(e.port) == port) {
            let what = endpoint.what;
            let reserved = match &endpoint.host {
                ReservedHost::Every => {
                    return Err(Unsafe::ReservedOnEveryHost {
                        host: host.to_owned(),
                        port,
                        what,
                    });
                }
                ReservedHost::Named(name) => name,
            };
            let same_host = java_equals_ignore_case(reserved, host) || {
                let own = self.addresses(reserved);
                addresses().iter().any(|&address| {
                    own.iter().any(|&o| {
                        o == address || (net::is_loopback(o) && net::is_loopback(address))
                    })
                })
            };
            if same_host {
                return Err(Unsafe::Reserved {
                    host: host.to_owned(),
                    port,
                    what,
                });
            }
        }
        Ok(())
    }

    /// A literal is its own address, read as the JDK reads it; a name is the resolver's.
    fn addresses(&self, host: &str) -> Vec<IpAddr> {
        net::parse_literal(host)
            .map_or_else(|| self.resolver.resolve(host), |address| vec![address])
    }
}

/// What the policy says of one address, in Java's order: link-local, metadata, unspecified, then the
/// policy's own rule.
fn refusal(address: IpAddr, policy: Policy) -> Option<Unsafe> {
    let text = HostAddress(address);
    if net::is_link_local(address) {
        return Some(Unsafe::LinkLocal { address: text });
    }
    if net::is_metadata(address) {
        return Some(Unsafe::Metadata { address: text });
    }
    if net::is_unspecified(address) {
        return Some(Unsafe::Unspecified { address: text });
    }
    match (policy, net::is_global(address)) {
        (Policy::PublicOnly, false) => Some(Unsafe::NotPublic { address: text }),
        (Policy::InternalRequired, true) => Some(Unsafe::Public { address: text }),
        _ => None,
    }
}

/// `replaceAll("^\\[|]$", "")`: a leading `[` and a trailing `]`, each removed alone.
fn unbracketed(host: &str) -> &str {
    let host = host.strip_prefix('[').unwrap_or(host);
    host.strip_suffix(']').unwrap_or(host)
}

/// `String.equalsIgnoreCase`: the same length in UTF-16 units, and each character equal, or equal
/// upper-cased, or equal lower-cased after that — Java's simple (one-to-one) case mappings, so `ß`
/// is not `SS` and the Kelvin sign is `k`. Approximated by the full mappings where they are one
/// character: the characters whose full upper case is longer and whose simple one is another
/// character (Greek with a subscript iota) compare as themselves here.
fn java_equals_ignore_case(a: &str, b: &str) -> bool {
    fn simple(mut mapped: impl Iterator<Item = char>, c: char) -> char {
        match (mapped.next(), mapped.next()) {
            (Some(single), None) => single,
            _ => c,
        }
    }
    let upper = |c: char| simple(c.to_uppercase(), c);
    // `İ` is the one character whose full lower-case mapping is longer than its simple one (`i`).
    let lower = |c: char| match c {
        '\u{130}' => 'i',
        c => simple(c.to_lowercase(), c),
    };
    a.encode_utf16().count() == b.encode_utf16().count()
        && a.chars().count() == b.chars().count()
        && a.chars()
            .zip(b.chars())
            .all(|(x, y)| x == y || upper(x) == upper(y) || lower(upper(x)) == lower(upper(y)))
}

/// The guard's reserved endpoints as the repository host list asks for them — the refusal Java's
/// `OutboundGuardConfiguration.gitHostAllowlist` wires, labelled `Repository URL`.
pub struct CloneDestinations<R> {
    guard: Arc<Guard<R>>,
}

impl<R> Clone for CloneDestinations<R> {
    fn clone(&self) -> Self {
        Self {
            guard: Arc::clone(&self.guard),
        }
    }
}

impl<R> fmt::Debug for CloneDestinations<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CloneDestinations")
            .field(&self.guard)
            .finish()
    }
}

impl<R> CloneDestinations<R> {
    pub const LABEL: &'static str = "Repository URL";

    #[must_use]
    pub const fn new(guard: Arc<Guard<R>>) -> Self {
        Self { guard }
    }
}

impl<R: Resolver> crate::git_hosts::ReservedEndpoints for CloneDestinations<R> {
    fn reason(&self, host: &str, port: u32) -> Option<String> {
        self.guard
            .reserved_reason(host, port, Self::LABEL)
            .map(|refused| refused.to_string())
    }
}

#[cfg(test)]
mod tests;
