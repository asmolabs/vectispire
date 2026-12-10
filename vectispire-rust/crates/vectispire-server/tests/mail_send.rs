//! The mail relay against a relay on 127.0.0.1 ([`fake_smtp`]) — no database, no real mail: what crossed the
//! socket. STARTTLS required and verified against the pinned CA alone, the password never sent in clear, the
//! subject on one line whatever it was given, and every failure a failure.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;
mod fake_smtp;

use fake_smtp::{FakeSmtp, Options};
use std::collections::HashMap;
use std::time::Duration;
use vectispire_domain::notifications::mail::MailContent;
use vectispire_kernel::instant::Instant;
use vectispire_server::mail::{MailError, Relay};

fn now() -> Instant {
    Instant::utc(2026, 12, 8, 10, 0, 0).expect("instant")
}

fn relay(variables: &[(&str, &str)]) -> Relay {
    let env: HashMap<String, String> = variables
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    Relay::from_lookup(&|name| env.get(name).cloned(), &|_| None, now())
        .expect("a configuration")
        .expect("a relay")
        .with_timeout(Duration::from_secs(2))
}

fn content(subject: &str) -> MailContent {
    MailContent {
        subject: subject.to_owned(),
        body: "Vectispire — api: 1 new issue(s)\n\nTarget:    api\n.hidden line\n".to_owned(),
    }
}

#[tokio::test]
async fn a_message_goes_over_starttls_verified_against_the_pinned_ca_and_authenticated() {
    let smtp = FakeSmtp::start(Options::default()).await;
    let port = smtp.port.to_string();
    let relay = relay(&[
        ("VECTISPIRE_MAIL_HOST", "127.0.0.1"),
        ("VECTISPIRE_MAIL_PORT", &port),
        ("VECTISPIRE_MAIL_USERNAME", "vectispire"),
        ("VECTISPIRE_MAIL_PASSWORD", "relay-secret"),
        ("VECTISPIRE_MAIL_FROM", "alerts@vectispire.example.org"),
        ("VECTISPIRE_MAIL_CA", common::CA),
    ]);
    relay
        .send(
            &[
                "soc@example.org".to_owned(),
                " ciso@example.org ".to_owned(),
            ],
            &content("Vectispire · web\r\nBcc: evil@example.org · 1 new"),
            now(),
        )
        .await
        .expect("sent");

    let sessions = smtp.messages();
    assert_eq!(sessions.len(), 1, "{:?}", smtp.sessions());
    let session = &sessions[0];
    assert!(session.tls, "the conversation went on over TLS");
    // The password only after the upgrade: every command before it is in clear.
    let before_upgrade: Vec<&String> = session
        .commands
        .iter()
        .take_while(|command| !command.eq_ignore_ascii_case("STARTTLS"))
        .collect();
    assert!(
        before_upgrade
            .iter()
            .all(|command| !command.starts_with("AUTH")),
        "{before_upgrade:?}"
    );
    assert_eq!(
        session.credential.as_deref(),
        Some("vectispire\0relay-secret")
    );
    assert_eq!(
        session.mail_from.as_deref(),
        Some("<alerts@vectispire.example.org>")
    );
    assert_eq!(
        session.recipients,
        vec![
            "<soc@example.org>".to_owned(),
            "<ciso@example.org>".to_owned()
        ]
    );
    // ASVS V12: the line break in the subject is a space, and no header was injected.
    assert!(
        !session
            .header_names()
            .iter()
            .any(|name| name.eq_ignore_ascii_case("bcc")),
        "{:?}",
        session.header_names()
    );
    // What a mail client shows: one line, the break a space.
    assert_eq!(
        session.decoded_header("Subject").as_deref(),
        Some("Vectispire · web  Bcc: evil@example.org · 1 new")
    );
    assert!(
        session
            .header("Content-Type")
            .expect("type")
            .starts_with("text/plain")
    );
    assert!(
        session
            .header("Message-ID")
            .is_some_and(|id| id.starts_with('<') && id.ends_with('>'))
    );
    assert!(
        session
            .header("From")
            .expect("from")
            .contains("alerts@vectispire.example.org")
    );
}

#[tokio::test]
async fn the_public_roots_do_not_vouch_for_a_private_relay_and_no_password_is_sent() {
    let smtp = FakeSmtp::start(Options::default()).await;
    let port = smtp.port.to_string();
    for pinned in [None, Some(common::OTHER_CA)] {
        let mut variables = vec![
            ("VECTISPIRE_MAIL_HOST", "127.0.0.1"),
            ("VECTISPIRE_MAIL_PORT", port.as_str()),
            ("VECTISPIRE_MAIL_USERNAME", "vectispire"),
            ("VECTISPIRE_MAIL_PASSWORD", "relay-secret"),
        ];
        if let Some(ca) = pinned {
            variables.push(("VECTISPIRE_MAIL_CA", ca));
        }
        let refused = relay(&variables)
            .send(&["soc@example.org".to_owned()], &content("s"), now())
            .await;
        assert!(matches!(refused, Err(MailError::Relay(_))), "{refused:?}");
    }
    assert!(smtp.messages().is_empty());
    assert!(
        smtp.sessions()
            .iter()
            .all(|session| session.credential.is_none())
    );
}

#[tokio::test]
async fn a_relay_that_does_not_offer_starttls_is_refused_rather_than_written_to_in_clear() {
    let smtp = FakeSmtp::start(Options {
        starttls: false,
        ..Options::default()
    })
    .await;
    let refused = relay(&[
        ("VECTISPIRE_MAIL_HOST", "127.0.0.1"),
        ("VECTISPIRE_MAIL_PORT", &smtp.port.to_string()),
        ("VECTISPIRE_MAIL_CA", common::CA),
    ])
    .send(&["soc@example.org".to_owned()], &content("s"), now())
    .await;
    assert!(matches!(refused, Err(MailError::Relay(_))), "{refused:?}");
    let sessions = smtp.sessions();
    assert!(
        sessions
            .iter()
            .all(|session| session.mail_from.is_none() && session.data.is_none()),
        "{sessions:?}"
    );
}

#[tokio::test]
async fn an_anonymous_internal_relay_without_tls_is_written_to_when_starttls_is_switched_off() {
    let smtp = FakeSmtp::start(Options {
        starttls: false,
        ..Options::default()
    })
    .await;
    relay(&[
        ("VECTISPIRE_MAIL_HOST", "127.0.0.1"),
        ("VECTISPIRE_MAIL_PORT", &smtp.port.to_string()),
        ("VECTISPIRE_MAIL_STARTTLS", "false"),
    ])
    .send(&["soc@example.org".to_owned()], &content("Plain"), now())
    .await
    .expect("sent");
    let sessions = smtp.messages();
    assert_eq!(sessions.len(), 1);
    assert!(!sessions[0].tls);
    // Not asked to authenticate: an anonymous relay refuses AUTH outright.
    assert!(sessions[0].credential.is_none());
    assert_eq!(
        sessions[0].header("From").as_deref(),
        Some("vectispire@localhost")
    );
    // The line opening with a dot reaches the reader as written.
    assert!(
        sessions[0].body().contains(".hidden line"),
        "{}",
        sessions[0].body()
    );
}

#[tokio::test]
async fn a_refusal_a_silence_and_an_address_that_is_none_are_failures() {
    let refusing = FakeSmtp::start(Options {
        reject_recipients: true,
        ..Options::default()
    })
    .await;
    let pinned = |port: u16| {
        relay(&[
            ("VECTISPIRE_MAIL_HOST", "127.0.0.1"),
            ("VECTISPIRE_MAIL_PORT", &port.to_string()),
            ("VECTISPIRE_MAIL_CA", common::CA),
        ])
    };
    let refused = pinned(refusing.port)
        .send(&["nobody@example.org".to_owned()], &content("s"), now())
        .await;
    assert!(matches!(refused, Err(MailError::Relay(_))), "{refused:?}");
    assert!(refusing.messages().is_empty());

    // A relay that accepts and never answers is abandoned within twice the bound.
    let silent = FakeSmtp::start(Options {
        silent: true,
        ..Options::default()
    })
    .await;
    let started = std::time::Instant::now();
    let abandoned = pinned(silent.port)
        .send(&["soc@example.org".to_owned()], &content("s"), now())
        .await;
    assert!(
        matches!(abandoned, Err(MailError::Relay(_))),
        "{abandoned:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));

    // An address that is none is refused before anything is connected to.
    let unused = FakeSmtp::start(Options::default()).await;
    assert_eq!(
        pinned(unused.port)
            .send(&["not an address".to_owned()], &content("s"), now())
            .await,
        Err(MailError::Address("not an address".to_owned()))
    );
    assert_eq!(
        pinned(unused.port).send(&[], &content("s"), now()).await,
        Err(MailError::NoAddressee)
    );
    assert!(unused.sessions().is_empty());
}

#[test]
fn the_configuration_is_read_as_java_names_it_and_refuses_what_would_leak() {
    let read = |variables: &[(&str, &str)]| {
        let env: HashMap<String, String> = variables
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        Relay::from_lookup(&|name| env.get(name).cloned(), &|_| None, now())
    };
    // No host, or a blank one: no relay, no channel.
    assert!(read(&[]).expect("read").is_none());
    assert!(
        read(&[("VECTISPIRE_MAIL_HOST", "  ")])
            .expect("read")
            .is_none()
    );
    let refusal = |variables: &[(&str, &str)]| read(variables).expect_err("refused").to_string();
    assert_eq!(
        refusal(&[
            ("VECTISPIRE_MAIL_HOST", "smtp.example.org"),
            ("VECTISPIRE_MAIL_PORT", "70000")
        ]),
        "VECTISPIRE_MAIL_PORT: \"70000\" is not a port"
    );
    assert_eq!(
        refusal(&[
            ("VECTISPIRE_MAIL_HOST", "smtp.example.org"),
            ("VECTISPIRE_MAIL_FROM", "not an address")
        ]),
        "VECTISPIRE_MAIL_FROM: \"not an address\" is not an e-mail address"
    );
    // A password is never sent over a connection without TLS.
    assert!(
        refusal(&[
            ("VECTISPIRE_MAIL_HOST", "smtp.example.org"),
            ("VECTISPIRE_MAIL_USERNAME", "vectispire"),
            ("VECTISPIRE_MAIL_STARTTLS", "false"),
        ])
        .starts_with("VECTISPIRE_MAIL_STARTTLS: a relay password is never sent")
    );
    assert_eq!(
        refusal(&[
            ("VECTISPIRE_MAIL_HOST", "smtp.example.org"),
            ("VECTISPIRE_MAIL_CA", common::EXPIRED_CA)
        ]),
        "VECTISPIRE_MAIL_CA: The mail relay's CA \"CN=Expired CA\" expired on 2026-12-08T10:00:00Z."
    );
    assert_eq!(
        refusal(&[
            ("VECTISPIRE_MAIL_HOST", "smtp.example.org"),
            ("VECTISPIRE_MAIL_STARTTLS", "maybe")
        ]),
        "VECTISPIRE_MAIL_STARTTLS: \"maybe\" is not a boolean"
    );
    // The password is never in a log line.
    let configured = read(&[
        ("VECTISPIRE_MAIL_HOST", "smtp.example.org"),
        ("VECTISPIRE_MAIL_USERNAME", "vectispire"),
        ("VECTISPIRE_MAIL_PASSWORD", "relay-secret"),
    ])
    .expect("read")
    .expect("a relay");
    assert!(!format!("{configured:?}").contains("relay-secret"));
}
