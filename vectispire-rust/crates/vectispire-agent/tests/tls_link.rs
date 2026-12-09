//! The agent's link to a control plane behind a private CA (`VECTISPIRE_TLS_CA_BUNDLE`): its calls go out
//! through that CA alone — never through the public roots, nor through another CA pinned in its place, which
//! leave the handshake failed before a byte of HTTP is sent. And the variable's refusals at the start.
//!
//! The TLS server is the server crate's test one (its leaf for 127.0.0.1, issued by its test authority), taken
//! as it is rather than copied: one set of throwaway keys for the whole workspace.

#![allow(clippy::expect_used)]

#[path = "../../vectispire-server/tests/common/mod.rs"]
mod common;

use common::{Answer, FakeServer};
use serde_json::json;
use vectispire_agent::config::{AgentConfig, ConfigError};
use vectispire_agent::protocol::{Client, Description, ProtocolError};

fn config(url: &str, bundle: Option<&'static str>) -> Result<AgentConfig, ConfigError> {
    let vars = [
        ("VECTISPIRE_AGENT_URL", url.to_owned()),
        ("VECTISPIRE_AGENT_TOKEN", "zsk_agent-token".to_owned()),
        (
            "VECTISPIRE_TLS_CA_BUNDLE",
            if bundle.is_some() {
                "/etc/vectispire/ca.pem"
            } else {
                ""
            }
            .to_owned(),
        ),
    ];
    AgentConfig::from_lookup(
        &|name| {
            vars.iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| v.clone())
        },
        &|path| {
            bundle
                .filter(|_| path == "/etc/vectispire/ca.pem")
                .map(str::to_owned)
        },
    )
}

fn description() -> Description {
    Description {
        hostname: "agent-1".to_owned(),
        platform: "linux/amd64".to_owned(),
        version: "1.0.0".to_owned(),
        scanner_engine: "docker".to_owned(),
        executors: None,
    }
}

#[tokio::test]
async fn the_control_plane_is_reached_through_its_pinned_ca_alone() {
    let plane = FakeServer::start_tls(|_| Answer::json(503, json!({"detail": "warming up"}))).await;
    let url = plane.secure_origin();
    for bundle in [None, Some(common::OTHER_CA)] {
        let client = Client::new(&config(&url, bundle).expect("config")).expect("client");
        let failed = client.hello(&description(), "key").await;
        assert!(
            matches!(failed, Err(ProtocolError::Transport(_))),
            "{failed:?}"
        );
        assert!(
            plane.requests().is_empty(),
            "the handshake failed, nothing was sent"
        );
    }
    let client = Client::new(&config(&url, Some(common::CA)).expect("config")).expect("client");
    let answered = client.hello(&description(), "key").await;
    assert!(
        matches!(answered, Err(ProtocolError::Refused { status: 503, .. })),
        "{answered:?}"
    );
    let seen = plane.requests();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].target.ends_with("/api/v1/agent/hello"));
}

#[test]
fn the_bundle_is_read_at_the_start_and_refused_in_its_words() {
    let pinned = config("https://vectispire.internal", Some(common::CA)).expect("a CA");
    assert_eq!(
        pinned
            .trust
            .as_ref()
            .map(|ca| ca.subject().to_owned())
            .as_deref(),
        Some("CN=Vectispire test collector CA")
    );
    assert!(
        config("https://vectispire.internal", None)
            .expect("none")
            .trust
            .is_none()
    );
    let refused = |url: &str, bundle: &'static str| match config(url, Some(bundle)) {
        Err(error) => error.to_string(),
        Ok(_) => String::new(),
    };
    assert_eq!(
        refused("https://vectispire.internal", common::LEAF),
        "VECTISPIRE_TLS_CA_BUNDLE: \"CN=localhost\" is not a certificate authority (its basic constraints do not say CA): pin the CA that issued the control plane's certificate, not the control plane's own."
    );
    // Plain HTTP is accepted to this machine only, and a CA pinned for it is still a mistake.
    assert_eq!(
        refused("http://127.0.0.1:3180", common::CA),
        "VECTISPIRE_TLS_CA_BUNDLE: a CA is pinned for the control plane and VECTISPIRE_AGENT_URL is plain HTTP: nothing would be verified against it"
    );
    // To another host, the URL is refused first, and the refusal names the remedy.
    assert!(
        refused("http://vectispire.internal", common::CA).starts_with(
            "VECTISPIRE_AGENT_URL: plain HTTP to vectispire.internal, which is not this machine"
        )
    );
    let unreadable = AgentConfig::from_lookup(
        &|name| match name {
            "VECTISPIRE_AGENT_URL" => Some("https://vectispire.internal".to_owned()),
            "VECTISPIRE_AGENT_TOKEN" => Some("zsk_agent-token".to_owned()),
            "VECTISPIRE_TLS_CA_BUNDLE" => Some("/nowhere.pem".to_owned()),
            _ => None,
        },
        &|_| None,
    );
    assert!(matches!(
        unreadable,
        Err(ConfigError::Invalid {
            name: "VECTISPIRE_TLS_CA_BUNDLE",
            ..
        })
    ));
}
