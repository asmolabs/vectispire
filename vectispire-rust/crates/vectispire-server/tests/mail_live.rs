//! The mail relay end to end against a real Mailpit SMTP server (`VECTISPIRE_TEST_MAIL_*`; `scripts/test-mail.sh`
//! starts the pinned `axllent/mailpit` image with a throwaway CA, STARTTLS required and SMTP auth enabled).
//! Fails without them: a suite that skips itself reports green having checked nothing.
//!
//! `tests/mail_send.rs` checks the wire protocol against an in-process fake SMTP; this suite proves a real SMTP
//! server accepts Vectispire's STARTTLS handshake (verified against the pinned CA alone), credentials, headers,
//! multi-recipient Unicode messages and body, rejects bad CA/credentials without delivering anything, and lets us
//! read delivered messages back through Mailpit's REST API.

#![expect(clippy::expect_used)]

use serde_json::Value;
use std::collections::HashMap;
use std::time::Duration;
use vectispire_domain::notifications::mail::MailContent;
use vectispire_kernel::instant::Instant;
use vectispire_server::mail::Relay;

fn env(name: &str) -> String {
    std::env::var(name).expect(
        "missing required env var: this suite runs against a real Mailpit (scripts/test-mail.sh) and fails without one",
    )
}

fn real_now() -> Instant {
    Instant::from_unix_millis(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_millis()
            .try_into()
            .expect("millis fit in i64"),
    )
    .expect("valid instant")
}

fn make_relay(overrides: &[(&str, String)], now: Instant) -> Relay {
    let mut settings: HashMap<String, String> = [
        ("VECTISPIRE_MAIL_HOST", env("VECTISPIRE_TEST_MAIL_HOST")),
        ("VECTISPIRE_MAIL_PORT", env("VECTISPIRE_TEST_MAIL_PORT")),
        ("VECTISPIRE_MAIL_USERNAME", env("VECTISPIRE_TEST_MAIL_USER")),
        (
            "VECTISPIRE_MAIL_PASSWORD",
            env("VECTISPIRE_TEST_MAIL_PASSWORD"),
        ),
        (
            "VECTISPIRE_MAIL_FROM",
            "alerts@vectispire.example.org".to_owned(),
        ),
        (
            "VECTISPIRE_MAIL_CA_FILE",
            env("VECTISPIRE_TEST_MAIL_CA_FILE"),
        ),
        ("VECTISPIRE_MAIL_STARTTLS", "true".to_owned()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect();
    for (k, v) in overrides {
        if v.is_empty() {
            settings.remove(*k);
        } else {
            settings.insert((*k).to_owned(), v.clone());
        }
    }
    Relay::from_lookup(
        &|name| settings.get(name).cloned(),
        &|path| std::fs::read_to_string(path).ok(),
        now,
    )
    .expect("valid relay configuration")
    .expect("relay configured")
    .with_timeout(Duration::from_secs(5))
}

async fn search_messages(api: &str, query: &str) -> Vec<Value> {
    let client = reqwest::Client::new();
    let url = format!("{}/api/v1/search?query={query}", api.trim_end_matches('/'));
    let resp = client.get(&url).send().await.expect("Mailpit search");
    assert!(resp.status().is_success(), "GET {url}");
    let json: Value = resp.json().await.expect("search JSON");
    json["messages"]
        .as_array()
        .expect("messages array")
        .to_vec()
}

#[tokio::test]
async fn mail_goes_over_starttls_with_pinned_ca_multi_recipient_and_unicode() {
    let api = env("VECTISPIRE_TEST_MAIL_API");
    let run = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let from = "alerts@vectispire.example.org";
    let soc = format!("soc-{run}@example.org");
    let ciso = format!("ciso-{run}@example.org");
    let raw_subject =
        format!("Vectispire · api-{run} — Vulnérabilité critique\r\nBcc: evil@example.org");
    let expected_subject =
        format!("Vectispire · api-{run} — Vulnérabilité critique  Bcc: evil@example.org");
    let body = format!(
        "Vectispire — api-{run}: 1 alerte critique (éàü ç€)\n\nTarget:    api-{run}\n.dot-stuffed line\n"
    );

    let now = real_now();
    let relay = make_relay(&[], now);
    relay
        .send(
            &[soc.clone(), ciso.clone()],
            &MailContent {
                subject: raw_subject,
                body,
            },
            now,
        )
        .await
        .expect("Mailpit accepts STARTTLS + auth message");

    let messages = search_messages(&api, &format!("to:{soc}")).await;
    assert_eq!(messages.len(), 1, "expected 1 message for {soc}");
    let id = messages[0]["ID"].as_str().expect("message ID");

    let client = reqwest::Client::new();
    let detail_url = format!("{}/api/v1/message/{id}", api.trim_end_matches('/'));
    let detail: Value = client
        .get(&detail_url)
        .send()
        .await
        .expect("Mailpit message detail")
        .json()
        .await
        .expect("detail JSON");

    assert_eq!(
        detail["Subject"].as_str(),
        Some(expected_subject.as_str()),
        "CRLF must be collapsed to single line while preserving Unicode: {detail}"
    );
    assert_eq!(detail["From"]["Address"].as_str(), Some(from));
    let mut to_addrs: Vec<&str> = detail["To"]
        .as_array()
        .expect("To array")
        .iter()
        .filter_map(|t| t["Address"].as_str())
        .collect();
    to_addrs.sort_unstable();
    let mut expected_to = vec![soc.as_str(), ciso.as_str()];
    expected_to.sort_unstable();
    assert_eq!(to_addrs, expected_to);
    assert!(
        detail["Bcc"].as_array().is_none_or(Vec::is_empty),
        "injected Bcc header must never create a recipient: {detail}"
    );
    let text = detail["Text"].as_str().expect("plain text body");
    assert!(
        text.contains(&format!("api-{run}: 1 alerte critique (éàü ç€)")),
        "{text}"
    );
    assert!(text.contains(".dot-stuffed line"), "{text}");
}

#[tokio::test]
async fn mail_refuses_untrusted_certificate_and_bad_credentials_without_delivering() {
    let api = env("VECTISPIRE_TEST_MAIL_API");
    let run = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let now = real_now();

    // Without the pinned CA, Mailpit's private certificate is rejected before credentials leave.
    let untrusted_to = format!("untrusted-{run}@example.org");
    let untrusted = make_relay(&[("VECTISPIRE_MAIL_CA_FILE", String::new())], now);
    let err = untrusted
        .send(
            std::slice::from_ref(&untrusted_to),
            &MailContent {
                subject: format!("untrusted-{run}"),
                body: "must not arrive".to_owned(),
            },
            now,
        )
        .await;
    assert!(err.is_err(), "untrusted certificate must fail: {err:?}");
    assert!(
        search_messages(&api, &format!("to:{untrusted_to}"))
            .await
            .is_empty()
    );

    // With the pinned CA but wrong SMTP password, Mailpit rejects auth and delivers nothing.
    let bad_auth_to = format!("badauth-{run}@example.org");
    let bad_auth = make_relay(
        &[("VECTISPIRE_MAIL_PASSWORD", "wrong-secret".to_owned())],
        now,
    );
    let err = bad_auth
        .send(
            std::slice::from_ref(&bad_auth_to),
            &MailContent {
                subject: format!("badauth-{run}"),
                body: "must not arrive".to_owned(),
            },
            now,
        )
        .await;
    assert!(err.is_err(), "wrong SMTP password must fail: {err:?}");
    assert!(
        search_messages(&api, &format!("to:{bad_auth_to}"))
            .await
            .is_empty()
    );
}
