//! The infrastructure's addresses read one rule at a time, at the bounds of each: a port at 1 and 65535 and
//! just outside, each vendor's default ports, every bracket and separator — and the refusals' sentences,
//! which stop the start and must name the variable to correct without repeating a datasource's password.

use super::*;

fn named(host: &str, port: u16, what: Infrastructure) -> ReservedEndpoint {
    ReservedEndpoint::named(host.to_owned(), port, what)
}

fn database(hosts: &[(&str, u16)]) -> Vec<ReservedEndpoint> {
    hosts
        .iter()
        .map(|(host, port)| named(host, *port, Infrastructure::Database))
        .collect()
}

fn refusal<T: fmt::Debug>(read: Result<T, Unreadable>) -> String {
    match read {
        Ok(value) => panic!("read as {value:?}"),
        Err(error) => error.to_string(),
    }
}

#[test]
fn a_port_is_one_to_65535_as_java_reads_it() {
    for (written, read) in [("1", 1), ("65535", 65535), ("+80", 80), (" 80 ", 80)] {
        assert_eq!(
            of_docker_host(&format!("tcp://daemon:{written}")),
            Ok(vec![named("daemon", read, Infrastructure::DockerDaemon)]),
            "{written:?}"
        );
    }
    for written in ["0", "65536", "-1", "80a", "2147483648"] {
        assert_eq!(
            refusal(of_datasource(&format!("jdbc:postgresql://db:{written}/v"))),
            format!(
                "The datasource URL cannot be read for the hosts it connects to — \"{written}\" is not a port. Vectispire refuses to start rather than let settings send requests to its own infrastructure."
            ),
            "{written:?}"
        );
    }
}

#[test]
fn the_kubernetes_service_reserves_its_address_and_two_ports_on_every_host() {
    assert_eq!(of_kubernetes_service(None, Some("443")), Ok(Vec::new()));
    assert_eq!(of_kubernetes_service(Some("  "), None), Ok(Vec::new()));
    let every_host = [
        ReservedEndpoint::on_every_host(6443, Infrastructure::KubernetesApiServer),
        ReservedEndpoint::on_every_host(10250, Infrastructure::Kubelet),
    ];
    // An IPv6 is given without brackets in the variable; no port means 443.
    let mut expected = vec![named("fd00::1", 443, Infrastructure::KubernetesApi)];
    expected.extend(every_host.clone());
    assert_eq!(of_kubernetes_service(Some(" fd00::1 "), None), Ok(expected));
    let mut expected = vec![named("10.43.0.1", 8443, Infrastructure::KubernetesApi)];
    expected.extend(every_host);
    assert_eq!(
        of_kubernetes_service(Some("10.43.0.1"), Some("8443")),
        Ok(expected)
    );
    assert_eq!(
        refusal(of_kubernetes_service(Some("10.43.0.1"), Some("65536"))),
        "KUBERNETES_SERVICE_HOST 10.43.0.1 cannot be read for the hosts it connects to — \"65536\" is not a port. Vectispire refuses to start rather than let settings send requests to its own infrastructure."
    );
}

#[test]
fn a_network_daemon_is_read_from_every_scheme_and_a_socket_reserves_nothing() {
    let both = |host: &str| {
        vec![
            named(host, 2375, Infrastructure::DockerDaemon),
            named(host, 2376, Infrastructure::DockerDaemon),
        ]
    };
    for docker in [
        "tcp://daemon",
        "TCP://daemon/",
        "http://user:pw@daemon/v1.47",
        "https://daemon:",
    ] {
        assert_eq!(of_docker_host(docker), Ok(both("daemon")), "{docker}");
    }
    assert_eq!(
        of_docker_host("tcp://[::1]:2376"),
        Ok(vec![named("::1", 2376, Infrastructure::DockerDaemon)])
    );
    for socket in [
        "",
        "  ",
        "unix:///var/run/docker.sock",
        "NPIPE:////./pipe/docker_engine",
    ] {
        assert_eq!(of_docker_host(socket), Ok(Vec::new()), "{socket:?}");
    }
    for unreadable in [
        "tcp://[::1",
        "tcp://[::1]x",
        "tcp://",
        "tcp://da emon",
        "tcp://(daemon)",
    ] {
        assert!(of_docker_host(unreadable).is_err(), "{unreadable}");
    }
    assert_eq!(
        refusal(of_docker_host(" ssh://admin@host ")),
        "DOCKER_HOST \"ssh://admin@host\" is not a form Vectispire can read the daemon's address from (unix://, npipe://, tcp://, http:// or https://), so it cannot keep settings from sending requests to the daemon. Correct it, or unset it to use the socket."
    );
}

#[test]
fn each_vendor_reserves_its_own_default_ports() {
    assert_eq!(
        of_datasource("jdbc:postgresql://db/v"),
        Ok(database(&[("db", 5432)]))
    );
    // The short form is the local machine.
    assert_eq!(
        of_datasource("jdbc:postgresql:vectispire"),
        Ok(database(&[("localhost", 5432)]))
    );
    // MySQL's server listens on the X protocol's port too; MariaDB's does not; the X protocol alone is 33060.
    assert_eq!(
        of_datasource("JDBC:MySQL://db/v"),
        Ok(database(&[("db", 3306), ("db", 33060)]))
    );
    assert_eq!(
        of_datasource("jdbc:mariadb://db:3307/v"),
        Ok(database(&[("db", 3307)]))
    );
    assert_eq!(
        of_datasource("jdbc:mysqlx://db/v"),
        Ok(database(&[("db", 33060)]))
    );
    assert_eq!(
        of_datasource("jdbc:h2:tcp://db/~/v"),
        Ok(database(&[("db", 9092)]))
    );
    for local in [
        "jdbc:h2:mem:v",
        "jdbc:h2:file:/data/v",
        "jdbc:sqlite:/data/v.db",
        " ",
    ] {
        assert_eq!(of_datasource(local), Ok(Vec::new()), "{local:?}");
    }
}

#[test]
fn every_host_of_a_list_is_read_in_each_form_the_drivers_accept() {
    assert_eq!(
        of_datasource(
            "jdbc:mariadb:replication://user:p@ss@primary:3310,[fd00::2]:3311,,address=(host=third)(port=3312),(host=[fd00::4],port=3313)/v?ssl=true"
        ),
        Ok(database(&[
            ("primary", 3310),
            ("fd00::2", 3311),
            // An empty host is the driver's default, the local machine.
            ("localhost", 3306),
            ("third", 3312),
            ("fd00::4", 3313),
        ]))
    );
    // Parameters without a path end the authority as a path does.
    assert_eq!(
        of_datasource("jdbc:mariadb://db:3307?sslMode=verify-full"),
        Ok(database(&[("db", 3307)]))
    );
    // A `/` or `?` inside parentheses does not end the authority.
    assert_eq!(
        of_datasource("jdbc:mariadb://address=(host=db)(port=3306)(path=/x?y)/v"),
        Ok(database(&[("db", 3306)]))
    );
}

#[test]
fn a_datasource_refusal_never_repeats_the_url_unless_it_is_not_jdbc() {
    let secret = "jdbc:oracle:thin:scott/tiger@db:1521:v";
    let refused = refusal(of_datasource(secret));
    assert!(!refused.contains("tiger"), "{refused}");
    assert_eq!(
        refused,
        "The datasource URL cannot be read for the hosts it connects to — it is not a PostgreSQL, MySQL or MariaDB URL. Vectispire refuses to start rather than let settings send requests to its own infrastructure."
    );
    assert!(
        refusal(of_datasource("jdbc:mysql+srv://_mysql._tcp.example.com/v"))
            .contains("looked up in DNS SRV records")
    );
    assert!(refusal(of_datasource("jdbc:mysql:db/v")).contains("it names no host"));
    assert_eq!(
        refusal(of_datasource("postgres://db/v")),
        "postgres://db/v cannot be read for the hosts it connects to — it does not start with jdbc:. Vectispire refuses to start rather than let settings send requests to its own infrastructure."
    );
}
