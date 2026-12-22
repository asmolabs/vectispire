//! The outbound guard, wired to this deployment — Java's `OutboundGuardConfiguration`.
//!
//! The rule is the domain's ([`vectispire_domain::outbound`]); what this adds is the two things the
//! domain may not do: read where the daemon, the database and the cluster's API are (from
//! [`crate::config`], where an address that cannot be read stops the start), and ask the system's
//! resolver — I/O, on a blocking thread.
//!
//! **One guard for every door.** The repository host list asks the same guard, with the same reserved
//! endpoints, as the webhooks and the forges will: a repository URL naming the daemon or the database
//! was cloned from in Java until the list was given the guard's question, and a list built apart from
//! the guard is how that comes back.

use crate::error::ApiError;
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::Arc;
use vectispire_domain::git_hosts::GitHostAllowlist;
use vectispire_domain::outbound::{
    CloneDestinations, Guard, NoResolution, ReservedEndpoint, Resolver,
};
use vectispire_domain::target::redact_url;

/// The resolver the guard holds, shared by every request.
pub type SharedResolver = Arc<dyn Resolver + Send + Sync>;

/// The guard every outbound request and every clone is checked by.
pub type OutboundGuard = Arc<Guard<SharedResolver>>;

/// The system's resolver (`getaddrinfo`), **blocking**: called only from a blocking thread. Every
/// address a name has, an IPv4-mapped answer read as the IPv4 (as the JDK reads it); a name that does
/// not resolve answers nothing, which only the policy requiring an internal address refuses.
///
/// One difference with `InetAddress.getAllByName`: a name the C resolver reads as an address in a form
/// the JDK refuses (`0x7f.0.0.1`, `0x7f000001`) is that address here, and resolves to nothing in Java.
/// It can only add a refusal — the address it names is checked like any other — and the clone, which
/// runs `git` on the same kind of resolver, reaches exactly that address.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve(&self, host: &str) -> Vec<IpAddr> {
        (host, 0_u16)
            .to_socket_addrs()
            .map(|addresses| {
                addresses
                    .map(|address| address.ip().to_canonical())
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// What the configuration reads: the endpoints refused whatever the policy, and the operator's host
/// list (`VECTISPIRE_GIT_ALLOWED_HOSTS`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OutboundSettings {
    pub reserved: Vec<ReservedEndpoint>,
    pub git_hosts: GitHostAllowlist,
}

/// The guard and the host list, built once from the settings and a resolver.
#[derive(Debug, Clone)]
pub struct Outbound {
    pub guard: OutboundGuard,
    pub git_hosts: GitHosts,
}

impl Outbound {
    #[must_use]
    pub fn new(settings: OutboundSettings, resolver: SharedResolver) -> Self {
        let guard = Arc::new(Guard::new(resolver, settings.reserved));
        let git_hosts = GitHosts {
            list: Arc::new(
                settings
                    .git_hosts
                    .refusing(CloneDestinations::new(Arc::clone(&guard))),
            ),
        };
        Self { guard, git_hosts }
    }

    /// No reserved endpoint, no host list, no resolution: what a state built for a test holds unless it
    /// asks for more. A deployment always goes through [`crate::config::Config`].
    #[must_use]
    pub fn unrestricted() -> Self {
        Self::new(OutboundSettings::default(), Arc::new(NoResolution))
    }
}

/// The hosts repositories may be cloned from, refusing Vectispire's own endpoints whatever it lists.
#[derive(Debug, Clone)]
pub struct GitHosts {
    list: Arc<GitHostAllowlist<CloneDestinations<SharedResolver>>>,
}

impl GitHosts {
    /// Why a clone of `url` is refused, `None` when it may go ahead — Java's `ScanDispatcher.buildTask`:
    /// `permits(url)` on the URL as stored, and the refusal written from the **redacted** URL, so a
    /// token in an old row never reaches the scan's error. The sentence is Java's: `Repository URL:
    /// db:3306 is the database, which no setting may send requests to.` for a reserved endpoint, or
    /// `Cloning from … is not allowed on this instance; allowed hosts: ….` for the list.
    ///
    /// Names are resolved — the URL's host and each reserved host on the same port — on a blocking
    /// thread.
    ///
    /// # Errors
    /// The blocking task did not complete (a panic, or the runtime shutting down): a 500, never a
    /// permission.
    pub(crate) async fn refusal(&self, url: &str) -> Result<Option<String>, ApiError> {
        let list = Arc::clone(&self.list);
        let url = url.to_owned();
        tokio::task::spawn_blocking(move || {
            (!list.permits(&url)).then(|| list.refusal(&redact_url(&url)))
        })
        .await
        .map_err(|e| ApiError::internal(&e))
    }

    /// Whether the operator listed any host.
    #[must_use]
    pub fn restricts(&self) -> bool {
        self.list.restricts()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vectispire_domain::outbound::{of_datasource, of_docker_host, of_kubernetes_service};

    fn outbound(allowed: &str) -> Outbound {
        let mut reserved = of_docker_host("tcp://127.0.0.3:2375").expect("docker");
        reserved
            .extend(of_datasource("jdbc:mysql://127.0.0.1:3306/vectispire").expect("datasource"));
        reserved.extend(of_kubernetes_service(Some("10.96.0.1"), Some("443")).expect("kubernetes"));
        Outbound::new(
            OutboundSettings {
                reserved,
                git_hosts: GitHostAllowlist::parse(allowed).expect("allowlist"),
            },
            Arc::new(NoResolution),
        )
    }

    /// `OutboundGuardWiringTest.aCloneIsRefusedTheReservedEndpoints`, through the server's door.
    #[tokio::test]
    async fn a_clone_is_refused_the_reserved_endpoints() {
        let hosts = outbound("").git_hosts;
        for (url, what) in [
            ("http://127.0.0.1:3306/group/project.git", "the database"),
            (
                "ssh://git@127.0.0.1:33060/group/project.git",
                "the database",
            ),
            (
                "https://127.0.0.3:2375/group/project.git",
                "the Docker daemon",
            ),
            ("https://10.96.0.1/group/project.git", "the Kubernetes API"),
            (
                "https://10.0.0.5:6443/group/project.git",
                "the Kubernetes API server",
            ),
        ] {
            let refusal = hosts.refusal(url).await.expect("checked");
            assert!(
                refusal
                    .as_deref()
                    .is_some_and(|r| r.starts_with("Repository URL: ") && r.contains(what)),
                "{url}: {refusal:?}"
            );
        }
        assert_eq!(
            hosts
                .refusal("https://127.0.0.1/group/project.git")
                .await
                .expect("checked"),
            None
        );
        assert_eq!(
            outbound("127.0.0.1")
                .git_hosts
                .refusal("http://127.0.0.1:3306/x.git")
                .await
                .expect("checked")
                .as_deref(),
            Some(
                "Repository URL: 127.0.0.1:3306 is the database, which no setting may send requests to."
            ),
            "listing the host does not open the database's port"
        );
    }

    #[tokio::test]
    async fn the_list_refuses_with_the_url_redacted() {
        let hosts = outbound("gitlab.corp.example").git_hosts;
        assert!(hosts.restricts());
        assert_eq!(
            hosts
                .refusal("https://oauth2:secret@github.com/a/b.git")
                .await
                .expect("checked")
                .as_deref(),
            Some(
                "Cloning from github.com is not allowed on this instance; allowed hosts: gitlab.corp.example."
            )
        );
        // Two `@`: no host can be read from the URL as stored, so it is refused; the redacted one has a
        // single user part, and the refusal names its host — what Java's `refusal(redact(url))` writes.
        assert_eq!(
            hosts
                .refusal("https://a@b@github.com/a/b.git")
                .await
                .expect("checked")
                .as_deref(),
            Some(
                "Cloning from github.com is not allowed on this instance; allowed hosts: gitlab.corp.example."
            )
        );
        assert_eq!(
            hosts
                .refusal("git@gitlab.corp.example:team/a.git")
                .await
                .expect("checked"),
            None
        );
    }

    #[tokio::test]
    async fn unrestricted_refuses_nothing() {
        let hosts = Outbound::unrestricted().git_hosts;
        assert!(!hosts.restricts());
        assert_eq!(
            hosts
                .refusal("http://127.0.0.1:3306/x.git")
                .await
                .expect("checked"),
            None
        );
    }

    #[test]
    fn the_system_resolver_reads_literals_and_loopback() {
        assert_eq!(
            SystemResolver.resolve("127.0.0.1"),
            [IpAddr::from([127, 0, 0, 1])]
        );
        assert!(
            SystemResolver
                .resolve("localhost")
                .iter()
                .all(|address| address.is_loopback()),
            "localhost is loopback, in whatever family the system answers"
        );
        assert_eq!(
            SystemResolver.resolve("docker_proxy:2375"),
            Vec::<IpAddr>::new()
        );
    }
}
