//! The hosts repositories may be cloned from — Java's `GitHostAllowlist`.
//!
//! **Empty means every host** but the link-local ones, which [`crate::repository_url::validate`]
//! refuses in every case: a self-hosted forge on the internal network is the ordinary deployment.
//! Listed, only those hosts are cloned from — checked when the URL is entered and again before a
//! scan's task is handed out, so a list tightened later also stops the repositories already
//! registered. An entry is a host (`gitlab.corp.example`) or a suffix (`*.corp.example`, any
//! subdomain but not `corp.example` itself), compared as [`HostName`] writes hosts: case, trailing
//! dot and port do not matter.
//!
//! **And never Vectispire's own endpoints, listed or not.** The Docker daemon, the database and the
//! cluster's API are refused to every other outbound door; a repository URL naming one would have
//! the scanning machine send a request there on a URL's say-so. Which endpoints those are is read
//! from the deployment, outside this pure crate, so the list asks a [`ReservedEndpoints`] — a trait
//! rather than a stored closure, so that the allowlist stays `Clone`, `Debug` and comparable, and so
//! that "no reservation" is a named value ([`NoReservedEndpoints`]) a reader can see at the call
//! site, not a default nobody chose.

use crate::repository_url::{self, HostError, HostName};
use std::fmt;

/// Why a host and port are one of Vectispire's own endpoints, or `None`. The port is the one the
/// clone connects to, as [`repository_url::port`] answers it.
pub trait ReservedEndpoints {
    fn reason(&self, host: &str, port: u32) -> Option<String>;
}

/// No endpoint reserved: what a list parsed from the setting refuses until [`GitHostAllowlist::refusing`]
/// is given the deployment's endpoints.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoReservedEndpoints;

impl ReservedEndpoints for NoReservedEndpoints {
    fn reason(&self, _: &str, _: u32) -> Option<String> {
        None
    }
}

/// A function is a reservation, which is what a test or a one-off check wants.
impl<F: Fn(&str, u32) -> Option<String>> ReservedEndpoints for F {
    fn reason(&self, host: &str, port: u32) -> Option<String> {
        self(host, port)
    }
}

/// One entry of the list.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HostPattern {
    /// Exactly this host.
    Host(HostName),
    /// `*.base`: any host ending in `.base`, not `base` itself.
    Subdomains(HostName),
}

impl HostPattern {
    fn matches(&self, host: &HostName) -> bool {
        match self {
            Self::Host(exact) => exact == host,
            Self::Subdomains(base) => host
                .as_str()
                .strip_suffix(base.as_str())
                .is_some_and(|prefix| prefix.ends_with('.')),
        }
    }
}

/// As the setting spells it, and as the refusal lists it.
impl fmt::Display for HostPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host(host) => write!(f, "{host}"),
            Self::Subdomains(base) => write!(f, "*.{base}"),
        }
    }
}

/// The operator's list, and the endpoints refused whatever it says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHostAllowlist<R = NoReservedEndpoints> {
    entries: Vec<HostPattern>,
    reserved: R,
}

/// The empty list — the setting left blank: every host but the reserved endpoints, once
/// [`GitHostAllowlist::refusing`] names them.
impl Default for GitHostAllowlist {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            reserved: NoReservedEndpoints,
        }
    }
}

impl GitHostAllowlist {
    /// The comma-separated setting; blank is the empty list, which restricts nothing. Each entry is
    /// trimmed, lower-cased and read as [`HostName::parse`] reads a host, `*.` kept as a suffix
    /// entry; a repeated entry is kept once, in its first place.
    ///
    /// # Errors
    /// The first entry that is not a host name, or that names a link-local or metadata address —
    /// Java's `InvalidInputException` sentence.
    pub fn parse(configured: &str) -> Result<Self, HostError> {
        let mut entries: Vec<HostPattern> = Vec::new();
        for raw in configured.split(',') {
            let entry = vectispire_kernel::text::java_trim(raw).to_lowercase();
            if entry.is_empty() {
                continue;
            }
            let pattern = match entry.strip_prefix("*.") {
                Some(base) => HostPattern::Subdomains(HostName::parse(base)?),
                None => HostPattern::Host(HostName::parse(&entry)?),
            };
            if !entries.contains(&pattern) {
                entries.push(pattern);
            }
        }
        Ok(Self {
            entries,
            reserved: NoReservedEndpoints,
        })
    }
}

impl<R: ReservedEndpoints> GitHostAllowlist<R> {
    /// The same list, refusing the endpoints `reserved` names as well.
    #[must_use]
    pub fn refusing<S: ReservedEndpoints>(self, reserved: S) -> GitHostAllowlist<S> {
        GitHostAllowlist {
            entries: self.entries,
            reserved,
        }
    }

    /// Whether the operator listed any host.
    #[must_use]
    pub fn restricts(&self) -> bool {
        !self.entries.is_empty()
    }

    #[must_use]
    pub fn entries(&self) -> &[HostPattern] {
        &self.entries
    }

    /// Whether a repository URL may be cloned: never from a reserved endpoint; otherwise always
    /// when unrestricted, else by its host. A URL whose host cannot be read — or is read two ways,
    /// or is not a host name — is refused by a restricted list.
    #[must_use]
    pub fn permits(&self, url: &str) -> bool {
        if self.reserved_reason(url).is_some() {
            return false;
        }
        if !self.restricts() {
            return true;
        }
        repository_url::host(url)
            .and_then(|host| HostName::parse(&host).ok())
            .is_some_and(|host| self.entries.iter().any(|entry| entry.matches(&host)))
    }

    /// The refusal, naming the endpoint or the list, for the form and the scan's error.
    #[must_use]
    pub fn refusal(&self, url: &str) -> String {
        if let Some(endpoint) = self.reserved_reason(url) {
            return endpoint;
        }
        let host = repository_url::host(url);
        let allowed = self
            .entries
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "Cloning from {} is not allowed on this instance; allowed hosts: {allowed}.",
            host.as_deref().unwrap_or("this host")
        )
    }

    fn reserved_reason(&self, url: &str) -> Option<String> {
        let host = repository_url::host(url)?;
        let port = repository_url::port(url)?;
        self.reserved.reason(&host, port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(configured: &str) -> GitHostAllowlist {
        GitHostAllowlist::parse(configured).unwrap_or_else(|error| panic!("{configured}: {error}"))
    }

    /// `GitHostAllowlistTest.emptyAllowsEverything`.
    #[test]
    fn empty_allows_every_host() {
        let none = list("  ");
        assert!(!none.restricts());
        assert!(none.permits("https://anywhere.example/x.git"));
    }

    /// `GitHostAllowlistTest.listedHostsOnly`.
    #[test]
    fn listed_hosts_only() {
        let list = list("GitLab.Corp.Example, *.forge.example");
        for permitted in [
            "https://gitlab.corp.example/team/a.git",
            "git@gitlab.corp.example:team/a.git",
            "ssh://git@gitlab.corp.example:2222/team/a.git",
            "https://eu.forge.example/a.git",
        ] {
            assert!(list.permits(permitted), "{permitted}");
        }
        for refused in [
            "https://forge.example/a.git",
            "https://gitlab.corp.example.evil.net/a.git",
            "https://evilforge.example/a.git",
            "https://github.com/a/b.git",
        ] {
            assert!(!list.permits(refused), "{refused}");
        }
        let refusal = list.refusal("https://github.com/a/b.git");
        assert!(
            refusal.contains("github.com") && refusal.contains("gitlab.corp.example"),
            "{refusal}"
        );
    }

    /// `GitHostAllowlistTest.anAmbiguousHostIsNotPermitted`.
    #[test]
    fn an_ambiguous_host_is_not_permitted() {
        let list = list("gitlab.corp.example");
        assert!(!list.permits("https://gitlab.corp.example#@evil.example/a.git"));
        assert!(!list.permits("https://gitlab.corp.example?@evil.example/a.git"));
    }

    /// `GitHostAllowlistTest.aMalformedEntryIsRefused`.
    #[test]
    fn a_malformed_entry_is_refused() {
        assert_eq!(
            GitHostAllowlist::parse("https://gitlab.corp.example"),
            Err(HostError::NotAHostName)
        );
        assert_eq!(GitHostAllowlist::parse("*."), Err(HostError::NotAHostName));
        assert_eq!(
            GitHostAllowlist::parse("ok.example, 169.254.169.254"),
            Err(HostError::LinkLocal)
        );
    }

    /// `GitHostAllowlistTest.aReservedEndpointIsNeverCloned`.
    #[test]
    fn a_reserved_endpoint_is_never_cloned() {
        let database = |host: &str, port: u32| {
            (host == "db.internal" && port == 3306)
                .then(|| "db.internal:3306 is the database".to_owned())
        };
        for hosts in [
            list("").refusing(database),
            list("db.internal").refusing(database),
        ] {
            assert!(!hosts.permits("http://db.internal:3306/x.git"));
            assert_eq!(
                hosts.refusal("http://db.internal:3306/x.git"),
                "db.internal:3306 is the database"
            );
        }
        assert!(
            list("")
                .refusing(database)
                .permits("https://db.internal/x.git")
        );
    }

    #[test]
    fn entries_are_kept_once_and_printed_as_written() {
        let list = list("github.com.,GITHUB.com, *.Example.org");
        assert_eq!(
            list.entries()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["github.com", "*.example.org"]
        );
        assert_eq!(
            list.refusal("not a url"),
            "Cloning from this host is not allowed on this instance; allowed hosts: github.com, *.example.org."
        );
    }
}
