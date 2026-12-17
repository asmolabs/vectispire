//! The endpoints of Vectispire's own infrastructure, read from the Docker host, the datasource URL
//! and, in a Kubernetes pod, the cluster's API service — Java's `ReservedEndpoints`.
//!
//! **Fail closed: a host that cannot be read stops the application.** Java first read these through
//! `java.net.URI`, and an address `URI` could not parse yielded no reservation, in silence — a Docker
//! proxy named `docker_proxy` (an underscore is legal in a container name and not in a URI host), a
//! JDBC URL naming several hosts, `jdbc:mysql:replication://…`, or MySQL's `address=(host=…)` form.
//! Each was an ordinary deployment in which the guard then let a webhook reach the daemon or the
//! database. So the authorities are read by hand, per vendor, with every host a URL names, and
//! anything this does not know how to read is an [`Unreadable`] the server turns into a start-up
//! failure. A form whose hosts come from DNS (`mysql+srv`) is refused for the same reason: the hosts
//! reached are not in the string.
//!
//! The refusals are Java's sentences, word for word: an operator moving a deployment from one control
//! plane to the other reads the same reason on the first boot. Java's string rules are kept where
//! they decide what is read — `String.trim` (every character at or below U+0020), `isBlank`
//! (`Character.isWhitespace`), `split(",")` dropping trailing empty parts.

use super::{Infrastructure, ReservedEndpoint, ReservedHost};
use std::fmt;
use vectispire_kernel::text::{is_java_whitespace, java_trim};

/// The API server's secure port where the cluster's installer chose the default.
pub const KUBERNETES_API_SERVER_PORT: u16 = 6443;

/// The kubelet's authenticated API, on every node.
pub const KUBELET_PORT: u16 = 10250;

/// Why an address of Vectispire's infrastructure cannot be read — Java's `IllegalArgumentException`
/// sentences, which stop the start.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unreadable {
    #[error(
        "DOCKER_HOST \"{value}\" is not a form Vectispire can read the daemon's address from (unix://, npipe://, tcp://, http:// or https://), so it cannot keep settings from sending requests to the daemon. Correct it, or unset it to use the socket."
    )]
    DockerHostForm { value: String },
    #[error(
        "{subject} cannot be read for the hosts it connects to — {why}. Vectispire refuses to start rather than let settings send requests to its own infrastructure."
    )]
    Hosts { subject: Subject, why: Why },
}

/// What the refusal names. A datasource URL is never repeated — it may carry a password — unless it
/// does not start with `jdbc:`, where Java names the value as written (`unreadable(value, …)` tests the
/// prefix of what it is handed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    Datasource,
    NotJdbc(String),
    DockerHost(String),
    KubernetesHost(String),
}

impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Datasource => f.write_str("The datasource URL"),
            Self::NotJdbc(value) => f.write_str(value),
            Self::DockerHost(value) => write!(f, "DOCKER_HOST {value}"),
            // The port's refusal names the host variable too: Java's source for both.
            Self::KubernetesHost(value) => write!(f, "KUBERNETES_SERVICE_HOST {value}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Why {
    #[error("it does not start with jdbc:")]
    NotJdbc,
    #[error("it names no host")]
    NoHost,
    #[error(
        "its hosts are looked up in DNS SRV records and are not in the URL; name the hosts instead"
    )]
    Srv,
    #[error("it is not a PostgreSQL, MySQL or MariaDB URL")]
    Vendor,
    #[error("\"{0}\" is not a host")]
    NotAHost(String),
    #[error("\"{0}\" is not a port")]
    NotAPort(String),
}

/// The cluster's API service, from the `KUBERNETES_SERVICE_HOST` and `KUBERNETES_SERVICE_PORT` every
/// pod is given (even with `enableServiceLinks: false`): nothing outside a cluster.
///
/// **The service address is not the only way in.** kube-proxy translates it to the API server's real
/// endpoints — a control-plane node's address, on 6443 under kubeadm, k3s and most clusters — and a
/// node's kubelet listens on 10250. Neither address is in any variable a pod is given, so both
/// *ports* are refused on every host. A managed cluster publishing its API server on 443 cannot be
/// refused by port without refusing every HTTPS destination: that one is the NetworkPolicy's.
///
/// # Errors
/// The host or the port is set and cannot be read.
pub fn of_kubernetes_service(
    host: Option<&str>,
    port: Option<&str>,
) -> Result<Vec<ReservedEndpoint>, Unreadable> {
    let Some(host) = host.filter(|h| !is_java_blank(h)) else {
        return Ok(Vec::new());
    };
    let host = java_trim(host);
    let subject = || Subject::KubernetesHost(host.to_owned());
    let spec = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let endpoint = host_port(&spec, Some(443), &subject)?;
    let service_port = match port.filter(|p| !is_java_blank(p)) {
        Some(port) => parse_port(port, &subject)?,
        None => endpoint.port.unwrap_or(443),
    };
    Ok(vec![
        ReservedEndpoint::named(endpoint.host, service_port, Infrastructure::KubernetesApi),
        ReservedEndpoint::on_every_host(
            KUBERNETES_API_SERVER_PORT,
            Infrastructure::KubernetesApiServer,
        ),
        ReservedEndpoint::on_every_host(KUBELET_PORT, Infrastructure::Kubelet),
    ])
}

/// clamd's address, as the deployment names it (`VECTISPIRE_CLAMAV_ADDRESS`, already read as a host and a
/// port). **Reserved like the daemon and the database**: once private destinations are allowed, a webhook
/// or a SIEM endpoint set by a security lead could otherwise be pointed at it — a service that
/// authenticates nobody, on the control plane's own network.
#[must_use]
pub fn of_antivirus(host: &str, port: u16) -> ReservedEndpoint {
    ReservedEndpoint::named(host.to_owned(), port, Infrastructure::Antivirus)
}

/// What a `DOCKER_HOST` names over the network: nothing for a Unix socket or a named pipe. Without a
/// port both daemon ports are reserved: which one a TLS setup listens on is not in the string, and
/// reserving one too many costs nothing.
///
/// # Errors
/// The value names a network daemon whose host cannot be read, or is in no form this reads.
pub fn of_docker_host(docker_host: &str) -> Result<Vec<ReservedEndpoint>, Unreadable> {
    if is_java_blank(docker_host) {
        return Ok(Vec::new());
    }
    let value = java_trim(docker_host);
    let (scheme, rest) = value
        .split_once("://")
        .map_or((String::new(), ""), |(scheme, rest)| {
            (scheme.to_lowercase(), rest)
        });
    match scheme.as_str() {
        "unix" | "npipe" => Ok(Vec::new()),
        "tcp" | "http" | "https" => {
            let authority = rest
                .split_once('/')
                .map_or(rest, |(authority, _)| authority);
            let subject = || Subject::DockerHost(value.to_owned());
            let endpoint = host_port(without_user_info(authority), None, &subject)?;
            Ok(match endpoint.port {
                Some(port) => vec![ReservedEndpoint::named(
                    endpoint.host,
                    port,
                    Infrastructure::DockerDaemon,
                )],
                None => [2375, 2376]
                    .into_iter()
                    .map(|port| {
                        ReservedEndpoint::named(
                            endpoint.host.clone(),
                            port,
                            Infrastructure::DockerDaemon,
                        )
                    })
                    .collect(),
            })
        }
        _ => Err(Unreadable::DockerHostForm {
            value: value.to_owned(),
        }),
    }
}

/// Every host and port a JDBC URL connects to: nothing for a file or in-memory database. For MySQL
/// the X protocol port is reserved beside the classic one on each host: a server started with its
/// defaults listens on 33060 as well, and a request sent there reaches the same data.
///
/// # Errors
/// The URL connects over the network and its hosts cannot be read, or it is not a JDBC URL.
pub fn of_datasource(jdbc_url: &str) -> Result<Vec<ReservedEndpoint>, Unreadable> {
    if is_java_blank(jdbc_url) {
        return Ok(Vec::new());
    }
    let value = java_trim(jdbc_url);
    let datasource = || Subject::Datasource;
    let refuse = |why| Unreadable::Hosts {
        subject: Subject::Datasource,
        why,
    };
    let rest = match value.get(..5) {
        Some(prefix) if prefix.to_lowercase() == "jdbc:" => &value[5..],
        _ => {
            return Err(Unreadable::Hosts {
                subject: Subject::NotJdbc(value.to_owned()),
                why: Why::NotJdbc,
            });
        }
    };
    let (vendor, after_vendor) = rest
        .split_once(':')
        .map_or((String::new(), ""), |(vendor, after)| {
            (vendor.to_lowercase(), after)
        });
    match vendor.as_str() {
        "sqlite" => Ok(Vec::new()),
        "h2" => {
            // Embedded, in memory or in a file, unless it names a server.
            let server = after_vendor
                .get(..4)
                .map(str::to_lowercase)
                .filter(|mode| mode == "tcp:" || mode == "ssl:");
            match server {
                Some(_) => host_list(
                    after_slashes(&after_vendor[4..], &datasource)?,
                    9092,
                    &[],
                    &datasource,
                ),
                None => Ok(Vec::new()),
            }
        }
        "postgresql" => {
            // `jdbc:postgresql:database` is the driver's short form for localhost.
            if after_vendor.starts_with("//") {
                host_list(
                    after_slashes(after_vendor, &datasource)?,
                    5432,
                    &[],
                    &datasource,
                )
            } else {
                Ok(vec![ReservedEndpoint::named(
                    "localhost".to_owned(),
                    5432,
                    Infrastructure::Database,
                )])
            }
        }
        "mysql" | "mariadb" | "mysqlx" => {
            // `mysql:replication:`, `mysql:loadbalance:`, `mariadb:sequential:`… change how the hosts
            // are used, not where they are.
            let slashes = rest.find("//").ok_or_else(|| refuse(Why::NoHost))?;
            let (port, also): (u16, &[u16]) = match vendor.as_str() {
                "mysqlx" => (33060, &[]),
                "mysql" => (3306, &[33060]),
                _ => (3306, &[]),
            };
            host_list(
                after_slashes(&rest[slashes..], &datasource)?,
                port,
                also,
                &datasource,
            )
        }
        "mysql+srv" | "mysqlx+srv" => Err(refuse(Why::Srv)),
        _ => Err(refuse(Why::Vendor)),
    }
}

/// The authority of a JDBC URL: what follows `//`, up to the path or the parameters, a `/` or `?`
/// inside parentheses (`address=(…)`) not ending it.
fn after_slashes<'a>(
    from_slashes: &'a str,
    subject: &dyn Fn() -> Subject,
) -> Result<&'a str, Unreadable> {
    let authority = from_slashes
        .strip_prefix("//")
        .ok_or_else(|| Unreadable::Hosts {
            subject: subject(),
            why: Why::NoHost,
        })?;
    let mut depth = 0_i32;
    for (index, c) in authority.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            '/' | '?' if depth == 0 => return Ok(&authority[..index]),
            _ => {}
        }
    }
    Ok(authority)
}

fn host_list(
    authority: &str,
    default_port: u16,
    also_reserved: &[u16],
    subject: &dyn Fn() -> Subject,
) -> Result<Vec<ReservedEndpoint>, Unreadable> {
    let mut endpoints = Vec::new();
    for spec in top_level(without_user_info(authority)) {
        let (host, port) = host_spec(java_trim(spec), default_port, subject)?;
        for port in std::iter::once(port).chain(also_reserved.iter().copied()) {
            endpoints.push(ReservedEndpoint::named(
                host.clone(),
                port,
                Infrastructure::Database,
            ));
        }
    }
    Ok(endpoints)
}

/// One host of a list: `host`, `host:port`, `[v6]:port`, or MySQL's `address=(host=h)(port=p)` and
/// `(host=h,port=p)`. An empty one is the driver's default, the local machine.
fn host_spec(
    spec: &str,
    default_port: u16,
    subject: &dyn Fn() -> Subject,
) -> Result<(String, u16), Unreadable> {
    if spec.is_empty() {
        return Ok(("localhost".to_owned(), default_port));
    }
    let keyed = spec
        .get(..8)
        .is_some_and(|prefix| prefix.to_lowercase() == "address=");
    if !keyed && !spec.starts_with('(') {
        let endpoint = host_port(spec, Some(default_port), subject)?;
        return Ok((endpoint.host, endpoint.port.unwrap_or(default_port)));
    }
    let pairs = if keyed { &spec[8..] } else { spec }
        .replace(")(", ",")
        .replace(['(', ')'], "");
    let mut host = None;
    let mut port = None;
    for pair in java_split_commas(&pairs) {
        let (key, value) = pair.split_once('=').ok_or_else(|| Unreadable::Hosts {
            subject: subject(),
            why: Why::NotAHost(spec.to_owned()),
        })?;
        match java_trim(key).to_lowercase().as_str() {
            "host" => host = Some(java_trim(value).to_owned()),
            "port" => port = Some(java_trim(value).to_owned()),
            _ => {}
        }
    }
    let name = match host.filter(|h| !h.is_empty()) {
        // `replaceAll("^\\[|]$", "")`: either bracket alone is removed.
        Some(host) => {
            let host = host.strip_prefix('[').unwrap_or(&host);
            host.strip_suffix(']').unwrap_or(host).to_owned()
        }
        None => "localhost".to_owned(),
    };
    let port = match port {
        Some(port) => parse_port(&port, subject)?,
        None => default_port,
    };
    Ok((name, port))
}

struct HostPort {
    host: String,
    /// `None`: none written and no default — `DOCKER_HOST`'s case, where both daemon ports are reserved.
    port: Option<u16>,
}

fn host_port(
    spec: &str,
    default_port: Option<u16>,
    subject: &dyn Fn() -> Subject,
) -> Result<HostPort, Unreadable> {
    let not_a_host = || Unreadable::Hosts {
        subject: subject(),
        why: Why::NotAHost(spec.to_owned()),
    };
    let (host, port) = if let Some(bracketed) = spec.strip_prefix('[') {
        let (host, tail) = bracketed.split_once(']').ok_or_else(not_a_host)?;
        match tail.strip_prefix(':') {
            Some(port) => (host, Some(port)),
            None if tail.is_empty() => (host, None),
            None => return Err(not_a_host()),
        }
    } else {
        match spec.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (spec, None),
        }
    };
    if host.is_empty()
        || host
            .chars()
            .any(|c| c <= ' ' || matches!(c, '/' | '@' | '(' | ')'))
    {
        return Err(not_a_host());
    }
    let port = match port.filter(|p| !p.is_empty()) {
        Some(port) => Some(parse_port(port, subject)?),
        None => default_port,
    };
    Ok(HostPort {
        host: host.to_owned(),
        port,
    })
}

/// `Integer.parseInt(port.trim())` between 1 and 65535 — a leading `+` or `-` read by both. A digit
/// outside ASCII is not read here (Java's `Character.digit` takes any decimal digit): such a port is
/// refused, which stops the start rather than reserving a port Java would have read.
fn parse_port(port: &str, subject: &dyn Fn() -> Subject) -> Result<u16, Unreadable> {
    java_trim(port)
        .parse::<i32>()
        .ok()
        .and_then(|value| u16::try_from(value).ok())
        .filter(|&value| value >= 1)
        .ok_or_else(|| Unreadable::Hosts {
            subject: subject(),
            why: Why::NotAPort(port.to_owned()),
        })
}

/// Splits on the commas that separate hosts, not on those inside `(host=…,port=…)`.
fn top_level(authority: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0_i32;
    let mut start = 0;
    for (index, c) in authority.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(&authority[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    parts.push(&authority[start..]);
    parts
}

/// `user:password@` dropped: the last `@` outside parentheses ends it.
fn without_user_info(authority: &str) -> &str {
    let mut depth = 0_i32;
    let mut at = None;
    for (index, c) in authority.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            '@' if depth == 0 => at = Some(index),
            _ => {}
        }
    }
    at.map_or(authority, |at| &authority[at + 1..])
}

/// `String.split(",")`: no comma is the whole text (`""` included); otherwise the parts, trailing
/// empty ones dropped.
fn java_split_commas(text: &str) -> Vec<&str> {
    if !text.contains(',') {
        return vec![text];
    }
    let mut parts: Vec<&str> = text.split(',').collect();
    while parts.last().is_some_and(|part| part.is_empty()) {
        parts.pop();
    }
    parts
}

/// `String.isBlank()`.
fn is_java_blank(value: &str) -> bool {
    value.chars().all(is_java_whitespace)
}

impl ReservedEndpoint {
    pub(crate) fn named(host: String, port: u16, what: Infrastructure) -> Self {
        Self {
            host: ReservedHost::Named(host),
            port,
            what,
        }
    }

    /// A port refused on every host: for a service whose addresses cannot be known from here.
    #[must_use]
    pub const fn on_every_host(port: u16, what: Infrastructure) -> Self {
        Self {
            host: ReservedHost::Every,
            port,
            what,
        }
    }
}

#[cfg(test)]
mod tests;
