//! The mail relay end to end against a real Mailpit SMTP server (`VECTISPIRE_TEST_MAIL_*`; `scripts/test-mail.sh`
//! starts the pinned `axllent/mailpit` image with a throwaway CA, STARTTLS required and SMTP auth enabled).
//! Fails without them: a suite that skips itself reports green having checked nothing.
//!
//! `tests/mail_send.rs` checks the wire protocol against an in-process fake SMTP; this suite proves a real SMTP
//! server accepts Vectispire's STARTTLS handshake (verified against the pinned CA alone), credentials, headers and
//! body, and lets us read the delivered message back through Mailpit's REST API.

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

fn now() -> Instant {
    Instant::utc(2026, 12, 29, 12, 0, 0).expect("instant")
}

#[tokio::test]
async fn mail_goes_over_starttls_with_pinned_ca_and_arrives_in_mailpit() {
    let host = env("VECTISPIRE_TEST_MAIL_HOST");
    let port = env("VECTISPIRE_TEST_MAIL_PORT");
    let api = env("VECTISPIRE_TEST_MAIL_API");
    let ca_file = env("VECTISPIRE_TEST_MAIL_CA_FILE");
    let username = env("VECTISPIRE_TEST_MAIL_USER");
    let password = env("VECTISPIRE_TEST_MAIL_PASSWORD");

    let run = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let from = "alerts@vectispire.example.org";
    let recipient = format!("soc-{run}@example.org");
    let raw_subject = format!("Vectispire · api-{run}\r\nBcc: evil@example.org · 1 critical");
    let expected_subject = format!("Vectispire · api-{run}  Bcc: evil@example.org · 1 critical");
    let body = format!(
        "Vectispire — api-{run}: 1 critical issue(s)\n\nTarget:    api-{run}\n.dot-stuffed line\n"
    );

    let settings: HashMap<String, String> = [
        ("VECTISPIRE_MAIL_HOST", host),
        ("VECTISPIRE_MAIL_PORT", port),
        ("VECTISPIRE_MAIL_USERNAME", username),
        ("VECTISPIRE_MAIL_PASSWORD", password),
        ("VECTISPIRE_MAIL_FROM", from.to_owned()),
        ("VECTISPIRE_MAIL_CA_FILE", ca_file),
        ("VECTISPIRE_MAIL_STARTTLS", "true".to_owned()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect();

    let real_now = Instant::from_unix_millis(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_millis()
            .try_into()
            .expect("millis fit in i64"),
    )
    .expect("valid instant");
    let relay = Relay::from_lookup(
        &|name| settings.get(name).cloned(),
        &|path| std::fs::read_to_string(path).ok(),
        real_now,
    )
    .expect("valid relay configuration")
    .expect("relay configured")
    .with_timeout(Duration::from_secs(5));

    relay
        .send(
            std::slice::from_ref(&recipient),
            &MailContent {
                subject: raw_subject,
                body,
            },
            real_now.max(now()),
        )
        .await
        .expect("Mailpit accepts STARTTLS + auth message");

    let client = reqwest::Client::new();
    let list_url = format!(
        "{}/api/v1/search?query=to:{recipient}",
        api.trim_end_matches('/')
    );
    let list_resp = client.get(&list_url).send().await.expect("Mailpit search");
    assert!(list_resp.status().is_success(), "GET {list_url}");
    let list: Value = list_resp.json().await.expect("search JSON");
    let messages = list["messages"].as_array().expect("messages array");
    assert_eq!(
        messages.len(),
        1,
        "expected exactly 1 message for {recipient}: {list}"
    );
    let id = messages[0]["ID"].as_str().expect("message ID");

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
        "CRLF must be collapsed to single line: {detail}"
    );
    assert_eq!(detail["From"]["Address"].as_str(), Some(from));
    let to_addrs: Vec<&str> = detail["To"]
        .as_array()
        .expect("To array")
        .iter()
        .filter_map(|t| t["Address"].as_str())
        .collect();
    assert_eq!(to_addrs, vec![recipient.as_str()]);
    assert!(
        detail["Bcc"].as_array().is_none_or(Vec::is_empty),
        "injected Bcc header must never create a recipient: {detail}"
    );
    let text = detail["Text"].as_str().expect("plain text body");
    assert!(
        text.contains(&format!("api-{run}: 1 critical issue(s)")),
        "{text}"
    );
    assert!(text.contains(".dot-stuffed line"), "{text}");
}
