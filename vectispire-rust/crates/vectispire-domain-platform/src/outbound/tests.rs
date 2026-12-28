//! `OutboundUrlGuardTest` and the pure half of `OutboundGuardWiringTest`, case for case. The sentences
//! themselves are proven against the JVM in `tests/java_parity.rs`.

use super::*;
use crate::git_hosts::GitHostAllowlist;

const POLICIES: [Policy; 3] = [
    Policy::PublicOnly,
    Policy::InternalAllowed,
    Policy::InternalRequired,
];

fn ip(text: &str) -> IpAddr {
    net::parse_literal(text).unwrap_or_else(|| panic!("test fixture is not an address: {text}"))
}

/// A resolver answering fixed literals for every name, so no test depends on DNS.
fn resolving(
    addresses: &'static [&'static str],
) -> Guard<ResolveWith<impl Fn(&str) -> Vec<IpAddr>>> {
    Guard::new(
        ResolveWith(move |_: &str| addresses.iter().map(|a| ip(a)).collect()),
        Vec::new(),
    )
}

const NO_DNS: Guard<NoResolution> = Guard::new(NoResolution, Vec::new());

fn refused<R: Resolver>(
    guard: &Guard<R>,
    url: &str,
    policy: Policy,
    label: &'static str,
) -> String {
    match guard.validate(url, policy, label) {
        Err(refused) => refused.to_string(),
        Ok(destination) => panic!("{url} under {policy:?} passed: {destination:?}"),
    }
}

fn passes<R: Resolver>(guard: &Guard<R>, url: &str, policy: Policy) -> String {
    guard
        .validate(url, policy, "Setting")
        .unwrap_or_else(|refused| panic!("{url} under {policy:?}: {refused}"))
        .url
}

fn endpoints(list: &[ReservedEndpoint]) -> Vec<String> {
    list.iter()
        .map(|endpoint| match &endpoint.host {
            ReservedHost::Named(host) => format!("{host}:{}", endpoint.port),
            ReservedHost::Every => format!("*:{}", endpoint.port),
        })
        .collect()
}

fn reserve(docker: &str, datasource: &str) -> Vec<ReservedEndpoint> {
    let mut all = of_docker_host(docker).unwrap_or_else(|e| panic!("{docker}: {e}"));
    all.extend(of_datasource(datasource).unwrap_or_else(|e| panic!("{datasource}: {e}")));
    all
}

// ---- Shape

#[test]
fn refuses_foreign_schemes() {
    for url in ["file:///etc/passwd", "gopher://host/", "ftp://host/"] {
        let refusal = refused(&NO_DNS, url, Policy::InternalAllowed, "Scan API");
        assert!(refusal.contains("is not allowed"), "{refusal}");
    }
    assert_eq!(
        refused(&NO_DNS, "localhost", Policy::PublicOnly, "Webhook"),
        "Webhook: scheme \"(none)\" is not allowed (expected: https, http)."
    );
}

#[test]
fn refuses_empty_with_a_message_naming_the_setting() {
    assert_eq!(
        refused(&NO_DNS, "   ", Policy::PublicOnly, "Webhook"),
        "Webhook: empty value."
    );
    assert_eq!(
        refused(&NO_DNS, "http://a b/", Policy::PublicOnly, "Webhook"),
        "Webhook: unreadable URL."
    );
    assert_eq!(
        refused(&NO_DNS, "http:///x", Policy::PublicOnly, "Webhook"),
        "Webhook: missing host."
    );
}

// ---- The metadata endpoint, refused under every policy

#[test]
fn refuses_link_local_every_spelling() {
    for address in [
        "169.254.169.254",
        "::ffff:169.254.169.254",
        "::ffff:a9fe:a9fe",
        "64:ff9b::169.254.169.254",
        "::169.254.169.254",
        "fe80::1",
    ] {
        let guard = Guard::new(ResolveWith(move |_: &str| vec![ip(address)]), Vec::new());
        for policy in POLICIES {
            let refusal = refused(&guard, "http://host/", policy, "Setting");
            assert!(
                refusal.contains("link-local"),
                "{address} {policy:?}: {refusal}"
            );
        }
    }
}

// ---- Addresses no policy accepts

#[test]
fn refuses_metadata_outside_link_local() {
    for address in [
        "100.100.100.200",
        "::ffff:100.100.100.200",
        "fd00:ec2::254",
        "192.0.0.192",
        "168.63.129.16",
    ] {
        let guard = Guard::new(ResolveWith(move |_: &str| vec![ip(address)]), Vec::new());
        for policy in POLICIES {
            let refusal = refused(&guard, "http://host/", policy, "Setting");
            assert!(
                refusal.contains("metadata"),
                "{address} {policy:?}: {refusal}"
            );
        }
    }
}

#[test]
fn refuses_the_unspecified_address() {
    for address in ["0.0.0.0", "0.1.2.3", "::", "::ffff:0.0.0.0"] {
        let guard = Guard::new(ResolveWith(move |_: &str| vec![ip(address)]), Vec::new());
        for policy in POLICIES {
            let refusal = refused(&guard, "http://host/", policy, "Setting");
            assert!(
                refusal.contains("unspecified"),
                "{address} {policy:?}: {refusal}"
            );
        }
    }
}

#[test]
fn loopback_is_one_machine_for_a_reservation() {
    let guard = Guard::new(
        ResolveWith(|host: &str| match host {
            "localhost" => vec![ip("127.0.0.1")],
            _ => Vec::new(),
        }),
        reserve("", "jdbc:mysql://localhost/vectispire"),
    );
    for host in ["127.0.0.2", "127.255.0.1", "[::1]", "[::ffff:127.0.0.9]"] {
        let refusal = refused(
            &guard,
            &format!("http://{host}:3306/"),
            Policy::InternalAllowed,
            "Scan API",
        );
        assert!(
            refusal.contains("no setting may send requests to"),
            "{host}: {refusal}"
        );
        let other = format!("http://{host}:11434/");
        assert_eq!(
            passes(&guard, &other, Policy::InternalAllowed),
            other,
            "another port of the same machine"
        );
    }
}

// ---- A public destination is expected

#[test]
fn public_only_refuses_internal_addresses() {
    for address in [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "198.18.0.1",
        "::1",
        "fc00::1",
        "::ffff:127.0.0.1",
    ] {
        let guard = Guard::new(ResolveWith(move |_: &str| vec![ip(address)]), Vec::new());
        assert!(
            guard
                .validate("https://host/", Policy::PublicOnly, "Webhook")
                .is_err(),
            "{address}"
        );
    }
}

#[test]
fn public_only_accepts_a_public_address() {
    let guard = resolving(&["93.184.216.34"]);
    assert_eq!(
        passes(&guard, "https://example.com/hook", Policy::PublicOnly),
        "https://example.com/hook"
    );
}

#[test]
fn every_resolved_address_is_checked() {
    let guard = resolving(&["93.184.216.34", "10.0.0.1"]);
    assert_eq!(
        refused(&guard, "https://host/", Policy::PublicOnly, "Webhook"),
        "Webhook: the host resolves to a private or local address (10.0.0.1). A public destination is expected here."
    );
}

// ---- An internal destination is expected

#[test]
fn internal_required_refuses_a_public_url() {
    let refusal = refused(
        &resolving(&["93.184.216.34"]),
        "https://evil.example.com/",
        Policy::InternalRequired,
        "Ollama",
    );
    assert!(refusal.contains("receives source code"), "{refusal}");
}

#[test]
fn internal_required_accepts_loopback() {
    assert_eq!(
        passes(
            &resolving(&["127.0.0.1"]),
            "http://localhost:11434",
            Policy::InternalRequired
        ),
        "http://localhost:11434"
    );
}

#[test]
fn internal_required_refuses_an_unresolvable_host() {
    let refusal = refused(
        &NO_DNS,
        "http://ollama.internal",
        Policy::InternalRequired,
        "Ollama",
    );
    assert!(refusal.contains("could not be resolved"), "{refusal}");
    assert!(
        NO_DNS
            .validate("http://ollama.internal", Policy::InternalAllowed, "Ollama")
            .is_ok(),
        "failing open is the other policies' rule"
    );
}

// ---- The non-throwing variant

#[test]
fn unsafe_reason_gives_the_reason_or_nothing() {
    assert_eq!(
        resolving(&["93.184.216.34"]).unsafe_reason(
            "https://example.com",
            Policy::PublicOnly,
            "Webhook"
        ),
        None
    );
    assert!(
        resolving(&["10.0.0.1"])
            .unsafe_reason("https://host", Policy::PublicOnly, "Webhook")
            .is_some()
    );
}

// ---- Vectispire's own infrastructure, refused under every policy

/// docker-proxy resolves to 172.18.0.3, the database to 172.18.0.4; every other name to 172.18.0.9.
fn infrastructure() -> Guard<ResolveWith<impl Fn(&str) -> Vec<IpAddr>>> {
    Guard::new(
        ResolveWith(|host: &str| {
            vec![ip(match host {
                "docker-proxy" => "172.18.0.3",
                "db" => "172.18.0.4",
                "collector.rebind.example" => "127.0.0.1",
                "collector.example.com" => "93.184.216.34",
                _ => "172.18.0.9",
            })]
        }),
        reserve("tcp://docker-proxy:2375", "jdbc:mysql://db/vectispire"),
    )
}

#[test]
fn refuses_the_daemon_and_the_database() {
    let guard = infrastructure();
    for url in [
        "http://docker-proxy:2375/containers/create",
        "http://DOCKER-PROXY:2375/v1.43/containers/create",
        "http://172.18.0.3:2375/containers/create",
        "http://db:3306/",
        "http://172.18.0.4:3306/",
    ] {
        // PUBLIC_ONLY refuses them already for being private, which is not what is under test.
        for policy in [Policy::InternalAllowed, Policy::InternalRequired] {
            let refusal = refused(&guard, url, policy, "Ollama");
            assert!(
                refusal.contains("no setting may send requests to"),
                "{url}: {refusal}"
            );
        }
    }
}

#[test]
fn another_port_is_not_reserved() {
    let guard = infrastructure();
    for url in ["http://172.18.0.3:11434/api", "http://ollama:11434/api"] {
        assert_eq!(passes(&guard, url, Policy::InternalRequired), url);
    }
}

#[test]
fn sockets_reserve_nothing() {
    for docker in [
        "unix:///var/run/docker.sock",
        "npipe:////./pipe/docker_engine",
        "",
        "  ",
    ] {
        assert_eq!(of_docker_host(docker), Ok(Vec::new()), "{docker}");
    }
    for datasource in ["jdbc:sqlite:/tmp/v.db", "jdbc:h2:mem:vectispire", ""] {
        assert_eq!(of_datasource(datasource), Ok(Vec::new()), "{datasource}");
    }
}

#[test]
fn the_daemon_is_read_whatever_its_name() {
    for (docker, expected) in [
        ("tcp://docker_proxy:2375", &["docker_proxy:2375"][..]),
        (
            "tcp://docker-proxy",
            &["docker-proxy:2375", "docker-proxy:2376"],
        ),
        ("https://daemon.internal:2376/", &["daemon.internal:2376"]),
        ("tcp://[fd00::5]:2375", &["fd00::5:2375"]),
    ] {
        let reserved = of_docker_host(docker).unwrap_or_else(|e| panic!("{docker}: {e}"));
        assert_eq!(endpoints(&reserved), expected, "{docker}");
        assert!(
            reserved
                .iter()
                .all(|e| e.what == Infrastructure::DockerDaemon)
        );
    }
}

#[test]
fn every_database_host_is_read() {
    for (datasource, expected) in [
        ("jdbc:postgresql://pg:6543/v", &["pg:6543"][..]),
        (
            "jdbc:postgresql://pg_primary,pg_standby:5433/v?targetServerType=primary",
            &["pg_primary:5432", "pg_standby:5433"],
        ),
        ("jdbc:postgresql://[fd00::7]/v", &["fd00::7:5432"]),
        ("jdbc:postgresql:vectispire", &["localhost:5432"]),
        ("jdbc:mysql://db/vectispire", &["db:3306", "db:33060"]),
        (
            "jdbc:mysql://user:secret@db_1:3307/vectispire",
            &["db_1:3307", "db_1:33060"],
        ),
        (
            "jdbc:mysql://db-a:3306,db-b:3307/vectispire",
            &["db-a:3306", "db-a:33060", "db-b:3307", "db-b:33060"],
        ),
        (
            "jdbc:mysql:replication://primary,replica/vectispire",
            &[
                "primary:3306",
                "primary:33060",
                "replica:3306",
                "replica:33060",
            ],
        ),
        (
            "jdbc:mysql:loadbalance://lb-a,lb-b/vectispire",
            &["lb-a:3306", "lb-a:33060", "lb-b:3306", "lb-b:33060"],
        ),
        (
            "jdbc:mysql://address=(host=db_x)(port=3310)(type=source)/vectispire",
            &["db_x:3310", "db_x:33060"],
        ),
        (
            "jdbc:mysql://(host=db-kv,port=3311,user=v)/vectispire",
            &["db-kv:3311", "db-kv:33060"],
        ),
        (
            "jdbc:mysql:///vectispire",
            &["localhost:3306", "localhost:33060"],
        ),
        (
            "jdbc:mariadb:sequential://maria-a,maria-b:3307/vectispire",
            &["maria-a:3306", "maria-b:3307"],
        ),
        ("jdbc:mysqlx://x/v", &["x:33060"]),
        ("jdbc:h2:tcp://h2host:9093/~/v", &["h2host:9093"]),
        ("jdbc:h2:ssl://h2host/~/v", &["h2host:9092"]),
    ] {
        let reserved = of_datasource(datasource).unwrap_or_else(|e| panic!("{datasource}: {e}"));
        assert_eq!(endpoints(&reserved), expected, "{datasource}");
        assert!(reserved.iter().all(|e| e.what == Infrastructure::Database));
    }
}

#[test]
fn a_datasource_whose_hosts_cannot_be_read_is_refused() {
    for datasource in [
        "jdbc:mysql+srv://_mysql._tcp.example.com/vectispire",
        "jdbc:oracle:thin:@db:1521/v",
        "jdbc:mysql:vectispire",
        "jdbc:postgresql://pg:notaport/v",
        "postgresql://pg/v",
        "jdbc:mysql://user:secret@db:0/v",
        "jdbc:mysql://user:secret@[fd00::1/v",
    ] {
        let refusal = of_datasource(datasource)
            .err()
            .unwrap_or_else(|| panic!("{datasource} was read"))
            .to_string();
        assert!(refusal.contains("refuses to start"), "{refusal}");
        assert!(!refusal.contains("secret"), "{refusal}");
    }
}

#[test]
fn a_daemon_whose_host_cannot_be_read_is_refused() {
    for docker in [
        "ssh://admin@docker-host",
        "tcp://",
        "tcp://:2375",
        "docker-proxy:2375",
    ] {
        assert!(of_docker_host(docker).is_err(), "{docker}");
    }
}

// ---- IPv6 forms that carry an IPv4, or are not public

#[test]
fn tunnelled_forms_of_the_metadata_endpoint() {
    for address in [
        "2002:a9fe:a9fe::1",
        "64:ff9b:1::a9fe:a9fe",
        "2001:0:1:2::5601:5601",
    ] {
        let guard = Guard::new(ResolveWith(move |_: &str| vec![ip(address)]), Vec::new());
        let refusal = refused(&guard, "http://h/", Policy::InternalAllowed, "Webhook");
        assert!(refusal.contains("link-local"), "{address}: {refusal}");
    }
}

#[test]
fn tunnelled_forms_that_are_not_public() {
    for address in [
        "2002:7f00:1::",
        "2002:a00:1::",
        "fec0::1",
        "2001:db8::1",
        "2001:0:1:2::80ff:fffe",
    ] {
        let guard = Guard::new(ResolveWith(move |_: &str| vec![ip(address)]), Vec::new());
        assert!(
            guard
                .validate("http://h/", Policy::PublicOnly, "Webhook")
                .is_err(),
            "{address}"
        );
    }
    assert_eq!(
        passes(
            &resolving(&["2002:0808:0808::1"]),
            "http://h/",
            Policy::PublicOnly
        ),
        "http://h/",
        "a 6to4 address of a public IPv4 stays public"
    );
}

// ---- A bare host and port, judged by the same rules as a URL

#[test]
fn a_public_collector_passes_with_the_address_it_was_checked_at() {
    let destination = infrastructure()
        .validate_endpoint("collector.example.com", 6514, Policy::PublicOnly, "SIEM")
        .unwrap_or_else(|refused| panic!("{refused}"));
    assert_eq!(destination.host, "collector.example.com");
    assert_eq!(destination.url, "collector.example.com:6514");
    assert_eq!(destination.addresses, [ip("93.184.216.34")]);
}

#[test]
fn an_endpoint_refuses_private_under_public_only() {
    let guard = infrastructure();
    for host in ["127.0.0.1", "10.0.0.5", "::1", "collector.rebind.example"] {
        let refusal = guard
            .validate_endpoint(host, 514, Policy::PublicOnly, "SIEM")
            .err()
            .map(|r| r.to_string())
            .unwrap_or_default();
        assert!(refusal.contains("private or local"), "{host}: {refusal}");
    }
}

#[test]
fn an_endpoint_refuses_link_local_under_every_policy() {
    for host in ["169.254.169.254", "fe80::1"] {
        let refusal = infrastructure()
            .validate_endpoint(host, 514, Policy::InternalAllowed, "SIEM")
            .err()
            .map(|r| r.to_string())
            .unwrap_or_default();
        assert!(refusal.contains("link-local"), "{host}: {refusal}");
    }
}

#[test]
fn an_endpoint_refuses_the_daemon_and_the_database() {
    let guard = infrastructure();
    for (host, port) in [
        ("docker-proxy", 2375),
        ("172.18.0.3", 2375),
        ("db", 3306),
        ("172.18.0.4", 3306),
    ] {
        let refusal = guard
            .validate_endpoint(host, port, Policy::InternalAllowed, "SIEM")
            .err()
            .map(|r| r.to_string())
            .unwrap_or_default();
        assert!(
            refusal.contains("no setting may send requests to"),
            "{host}: {refusal}"
        );
    }
}

#[test]
fn an_endpoint_on_loopback_follows_the_policy() {
    let destination = infrastructure()
        .validate_endpoint("127.0.0.1", 5514, Policy::InternalAllowed, "SIEM")
        .unwrap_or_else(|refused| panic!("{refused}"));
    assert_eq!(destination.addresses, [ip("127.0.0.1")]);
}

#[test]
fn an_endpoint_shape() {
    let destination = resolving(&["2606:4700::1111"])
        .validate_endpoint("[2606:4700::1111]", 6514, Policy::PublicOnly, "SIEM")
        .unwrap_or_else(|refused| panic!("{refused}"));
    assert_eq!(destination.url, "[2606:4700::1111]:6514");
    let guard = infrastructure();
    assert_eq!(
        guard
            .validate_endpoint("collector.example.com", 0, Policy::PublicOnly, "SIEM")
            .map_err(|r| r.reason),
        Err(Unsafe::Port)
    );
    assert_eq!(
        guard
            .validate_endpoint(" ", 514, Policy::PublicOnly, "SIEM")
            .map_err(|r| r.reason),
        Err(Unsafe::MissingHost)
    );
}

// ---- `OutboundGuardWiringTest`, the pure half: the reservations Java's configuration builds.

/// Java's wiring test resolves with the system's resolver; every host there is a literal, so a guard
/// that resolves nothing reads the same addresses.
fn wired(docker: &str, datasource: &str, kubernetes: (&str, &str)) -> Guard<NoResolution> {
    let mut reserved = reserve(docker, datasource);
    reserved.extend(
        of_kubernetes_service(Some(kubernetes.0), Some(kubernetes.1))
            .unwrap_or_else(|e| panic!("{kubernetes:?}: {e}")),
    );
    Guard::new(NoResolution, reserved)
}

#[test]
fn reserves_the_database() {
    let guard = wired("", "jdbc:mysql://127.0.0.1:3306/vectispire", ("", ""));
    let refusal = refused(
        &guard,
        "http://127.0.0.1:3306/",
        Policy::InternalAllowed,
        "Webhook",
    );
    assert!(refusal.contains("the database"), "{refusal}");
}

#[test]
fn a_clone_is_refused_the_reserved_endpoints() {
    let guard = Arc::new(wired(
        "tcp://127.0.0.3:2375",
        "jdbc:mysql://127.0.0.1:3306/vectispire",
        ("", ""),
    ));
    let hosts = |configured: &str| {
        GitHostAllowlist::parse(configured)
            .unwrap_or_else(|e| panic!("{e}"))
            .refusing(CloneDestinations::new(Arc::clone(&guard)))
    };
    for url in [
        "http://127.0.0.1:3306/group/project.git",
        "ssh://git@127.0.0.1:33060/group/project.git",
        "https://127.0.0.3:2375/group/project.git",
    ] {
        assert!(!hosts("").permits(url), "{url}");
        let refusal = hosts("").refusal(url);
        assert!(
            refusal.contains("the database") || refusal.contains("the Docker daemon"),
            "{url}: {refusal}"
        );
        assert!(refusal.starts_with("Repository URL: "), "{refusal}");
    }
    assert!(hosts("").permits("https://127.0.0.1/group/project.git"));
    assert!(
        !hosts("127.0.0.1").permits("http://127.0.0.1:3306/x.git"),
        "listing the host does not open the database's port"
    );
}

#[test]
fn reserves_every_database_host() {
    let guard = wired(
        "unix:///var/run/docker.sock",
        "jdbc:mysql:replication://127.0.0.2:3306,127.0.0.1:3307/vectispire",
        ("", ""),
    );
    for url in [
        "http://127.0.0.1:3307/",
        "http://127.0.0.2:3306/",
        "http://127.0.0.1:33060/",
    ] {
        let refusal = refused(&guard, url, Policy::InternalAllowed, "Webhook");
        assert!(refusal.contains("the database"), "{url}: {refusal}");
    }
}

#[test]
fn reserves_the_kubernetes_api() {
    let guard = wired("", "", ("127.0.0.9", "443"));
    let refusal = refused(
        &guard,
        "https://127.0.0.9/",
        Policy::InternalAllowed,
        "Forge connection",
    );
    assert!(refusal.contains("the Kubernetes API"), "{refusal}");
    passes(&guard, "https://127.0.0.9:8443/", Policy::InternalAllowed);
    assert!(
        of_kubernetes_service(Some("127.0.0.9"), Some("https")).is_err(),
        "a port that is not one stops the application rather than reserving nothing"
    );
}

#[test]
fn reserves_the_api_server_behind_the_service() {
    let in_a_pod = wired("", "", ("127.0.0.9", "443"));
    for url in [
        "https://10.0.0.5:6443/api",
        "https://node-1.cluster.example:6443/",
        "https://10.0.0.7:10250/pods",
    ] {
        let refusal = refused(&in_a_pod, url, Policy::InternalAllowed, "Forge connection");
        assert!(
            refusal.contains("in a Kubernetes cluster"),
            "{url}: {refusal}"
        );
    }
    passes(&in_a_pod, "https://10.0.0.5:8443/", Policy::InternalAllowed);
    let outside = wired("", "", ("", ""));
    passes(&outside, "https://10.0.0.5:6443/", Policy::InternalAllowed);
    passes(&outside, "https://10.0.0.7:10250/", Policy::InternalAllowed);
}

#[test]
fn an_unreadable_address_is_refused() {
    assert!(of_datasource("jdbc:mysql+srv://_mysql._tcp.example.com/v").is_err());
    assert!(of_docker_host("ssh://admin@docker-host").is_err());
}

// ---- Beyond Java's tests: the reserved-only question a clone asks.

#[test]
fn reserved_reason_asks_only_about_the_infrastructure() {
    let guard = infrastructure();
    assert_eq!(
        guard.reserved_reason("10.0.0.5", 3306, "Repository URL"),
        None,
        "private is not reserved"
    );
    assert_eq!(guard.reserved_reason(" ", 3306, "Repository URL"), None);
    assert_eq!(
        guard
            .reserved_reason("[172.18.0.4]", 3306, "Repository URL")
            .map(|r| r.to_string())
            .as_deref(),
        Some(
            "Repository URL: 172.18.0.4:3306 is the database, which no setting may send requests to."
        )
    );
    assert_eq!(
        guard
            .reserved_reason("DB", 33060, "Repository URL")
            .map(|r| r.reason),
        Some(Unsafe::Reserved {
            host: "DB".to_owned(),
            port: 33060,
            what: Infrastructure::Database
        }),
        "the name, whatever its case"
    );
}

#[test]
fn a_reserved_name_is_compared_as_java_compares_it() {
    assert!(java_equals_ignore_case("Docker-Proxy", "docker-PROXY"));
    assert!(
        java_equals_ignore_case("\u{212A}ube", "kube"),
        "the Kelvin sign"
    );
    assert!(java_equals_ignore_case("\u{130}x", "ix"));
    assert!(!java_equals_ignore_case("stra\u{df}e", "STRASSE"));
    assert!(!java_equals_ignore_case("db", "db1"));
}
