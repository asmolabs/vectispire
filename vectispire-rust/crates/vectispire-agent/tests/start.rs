//! The agent's binary, started: a configuration it refuses stops it before anything is reached, with a
//! message an operator reads in the log — the variable, the reason and the remedy, not a `Debug` dump.

#![expect(clippy::expect_used)]

use std::process::{Command, Output};

/// The binary with only the variables given — nothing of the test's environment (a `VECTISPIRE_*` of the
/// machine running it) reaches the agent.
fn start(vars: &[(&str, &str)]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vectispire-agent"))
        .env_clear()
        .envs(vars.iter().copied())
        .env("RUST_LOG", "info")
        .output()
        .expect("the agent's binary runs")
}

/// The messages the agent logged, one JSON object per line.
fn messages(output: &Output) -> Vec<(String, String)> {
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .map(|line| {
            (
                line["level"].as_str().unwrap_or_default().to_owned(),
                line["fields"]["message"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            )
        })
        .collect()
}

#[test]
fn plain_http_to_another_host_stops_the_agent_with_the_remedy() {
    for (name, url, host) in [
        (
            "VECTISPIRE_AGENT_URL",
            "http://control-plane:3180",
            "control-plane",
        ),
        // Java's name, as a Java agent's deployment sets it: the message names what was set.
        ("VECTISPIRE_URL", "http://10.0.0.7:3180", "10.0.0.7"),
        (
            "VECTISPIRE_AGENT_URL",
            "http://localhost.evil.example",
            "localhost.evil.example",
        ),
    ] {
        let output = start(&[(name, url), ("VECTISPIRE_AGENT_TOKEN", "zsk_agent-token")]);
        assert!(!output.status.success(), "{url}: {output:?}");
        assert_eq!(
            messages(&output),
            vec![(
                "ERROR".to_owned(),
                format!(
                    "the agent stops: {name}: plain HTTP to {host}, which is not this machine: the agent's key and its results would cross the network in clear. Give the control plane's https:// address, and set VECTISPIRE_TLS_CA_BUNDLE to the CA's PEM file if its certificate comes from a private CA. Plain HTTP is accepted only to localhost, 127.0.0.0/8 or [::1]"
                )
            )],
            "{url}: {output:?}"
        );
        assert!(
            output.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn credentials_in_the_url_are_refused_and_not_logged() {
    let output = start(&[
        (
            "VECTISPIRE_AGENT_URL",
            "https://agent:s3cret@vectispire.internal",
        ),
        ("VECTISPIRE_AGENT_TOKEN", "zsk_agent-token"),
    ]);
    assert!(!output.status.success());
    let logged = String::from_utf8_lossy(&output.stdout);
    assert!(
        logged.contains("VECTISPIRE_AGENT_URL: carries a user name or a password"),
        "{logged}"
    );
    assert!(!logged.contains("s3cret"), "{logged}");
}

/// The first request line a listener receives, or `None` when nothing connects within the wait.
fn first_request(listener: &std::net::TcpListener, wait: std::time::Duration) -> Option<String> {
    use std::io::{BufRead, BufReader};
    listener.set_nonblocking(true).expect("non-blocking");
    let deadline = std::time::Instant::now() + wait;
    while std::time::Instant::now() < deadline {
        if let Ok((stream, _)) = listener.accept() {
            stream.set_nonblocking(false).expect("blocking");
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .expect("timeout");
            let mut line = String::new();
            BufReader::new(stream).read_line(&mut line).ok()?;
            return Some(line.trim_end().to_owned());
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    None
}

/// Plain HTTP to `localhost` reaches this machine, and never through a proxy the environment names: a
/// proxy on another host would carry the key, in clear, off the machine.
#[test]
fn plain_http_to_localhost_goes_straight_to_this_machine() {
    let plane = std::net::TcpListener::bind("127.0.0.1:0").expect("plane");
    let proxy = std::net::TcpListener::bind("127.0.0.1:0").expect("proxy");
    let url = format!(
        "http://localhost:{}",
        plane.local_addr().expect("address").port()
    );
    let proxied = format!(
        "http://127.0.0.1:{}",
        proxy.local_addr().expect("address").port()
    );
    let mut agent = Command::new(env!("CARGO_BIN_EXE_vectispire-agent"))
        .env_clear()
        .env("VECTISPIRE_AGENT_URL", &url)
        .env("VECTISPIRE_AGENT_TOKEN", "zsk_agent-token")
        .env("HTTP_PROXY", &proxied)
        .env("http_proxy", &proxied)
        .env("ALL_PROXY", &proxied)
        // No daemon: the agent announces itself with its executor unavailable.
        .env("DOCKER_HOST", "tcp://127.0.0.1:9")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("the agent's binary runs");
    let reached = first_request(&plane, std::time::Duration::from_secs(30));
    let through_proxy = first_request(&proxy, std::time::Duration::from_millis(200));
    let _ = agent.kill();
    let _ = agent.wait();
    assert_eq!(through_proxy, None, "the proxy was asked");
    assert!(
        reached
            .as_deref()
            .is_some_and(|line| line.starts_with("POST /api/v1/agent/")),
        "{reached:?}"
    );
}
