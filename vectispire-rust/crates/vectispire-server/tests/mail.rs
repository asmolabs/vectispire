//! Mail against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL) and a relay on 127.0.0.1
//! (`fake_smtp`): a scan's delta mailed by the outbox's relay, a token's change of state queued for every
//! configured channel and delivered by each, the notification test, and the weekly posture report — sent once a
//! week, signed to the webhook and by mail, started by the composition the binary starts. Java's
//! `MailNotificationChannel`, `TokenAlertChannelsTest`, `NotificationTestService` and `PostureDigestServiceTest`,
//! carried. No real mail is sent. Fails without the URL.

#![expect(clippy::expect_used, clippy::unwrap_used, clippy::too_many_lines)]

mod common;
mod fake_smtp;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use common::{Answer, FakeServer};
use fake_smtp::{FakeSmtp, Options};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use tower::ServiceExt as _;
use vectispire_crypto::{Context, EncryptionKey};
use vectispire_domain::notifications::{Detail, Payload, mail};
use vectispire_domain::outbox::Outgoing;
use vectispire_domain::role::Role;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_server::clock::Clock;
use vectispire_server::mail::Relay;
use vectispire_server::send::{JsonPost, JsonRequest, Sent};
use vectispire_server::state::Scanning;
use vectispire_server::{AppState, router};
use vectispire_storage::{Database, fixtures, settings, users};

const PASSWORD: &str = "a long enough passphrase";
const PUBLIC_URL: &str = "https://vectispire.example.org/";

/// A Wednesday: its week began on Monday 2026-12-07, after the test authority's first valid day.
fn now() -> Instant {
    Instant::utc(2026, 12, 9, 10, 0, 0).expect("instant")
}

fn key() -> EncryptionKey {
    EncryptionKey::derive("AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=").expect("key")
}

/// One post a webhook or a chat was sent.
#[derive(Debug, Clone)]
struct Posted {
    url: String,
    label: String,
    body: String,
    headers: Vec<(String, String)>,
}

/// What the webhooks and chats were posted.
#[derive(Debug, Default)]
struct Recorder {
    posted: Mutex<Vec<Posted>>,
}

impl Recorder {
    fn posted(&self) -> Vec<Posted> {
        self.posted.lock().unwrap().clone()
    }
}

impl JsonPost for Recorder {
    fn post_json<'a>(
        &'a self,
        request: JsonRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Sent> + Send + 'a>> {
        self.posted.lock().unwrap().push(Posted {
            url: request.url.to_owned(),
            label: request.label.to_owned(),
            body: request.body.to_owned(),
            headers: request.headers.to_vec(),
        });
        Box::pin(std::future::ready(Ok(String::new())))
    }
}

struct App {
    router: Router,
    db: Database,
    state: AppState,
    smtp: FakeSmtp,
    http: Arc<Recorder>,
}

impl App {
    /// A deployment with a relay — STARTTLS verified against the test authority, authenticated — or without.
    async fn new(name: &str, relay: bool, smtp: Options) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_mail_{name}"))
            .await
            .expect("a fresh database");
        let smtp = FakeSmtp::start(smtp).await;
        let port = smtp.port.to_string();
        let env: HashMap<&str, &str> = [
            ("VECTISPIRE_MAIL_HOST", "127.0.0.1"),
            ("VECTISPIRE_MAIL_PORT", port.as_str()),
            ("VECTISPIRE_MAIL_USERNAME", "vectispire"),
            ("VECTISPIRE_MAIL_PASSWORD", "relay-secret"),
            ("VECTISPIRE_MAIL_FROM", "alerts@vectispire.example.org"),
            ("VECTISPIRE_MAIL_CA", common::CA),
        ]
        .into_iter()
        .collect();
        let relay = relay.then(|| {
            Relay::from_lookup(
                &|name| env.get(name).map(|v| (*v).to_owned()),
                &|_| None,
                now(),
            )
            .expect("configuration")
            .expect("relay")
        });
        let http = Arc::new(Recorder::default());
        let state = AppState::builder(db.clone(), Clock::fixed(now()), vec![key()])
            .scanning(Scanning {
                public_url: Some(PUBLIC_URL.to_owned()),
                ..Scanning::default()
            })
            .http(Arc::clone(&http) as Arc<dyn JsonPost>)
            .mail(relay)
            .build()
            .expect("state");
        let router = router(state.clone(), None)
            .layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        Self {
            router,
            db,
            state,
            smtp,
            http,
        }
    }

    async fn token(&self, name: &str, role: Role) -> String {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        users::insert(&self.db, name, None, role, &hash, false, now())
            .await
            .expect("account");
        let (status, body) = self
            .call(
                Method::POST,
                "/api/v1/auth/login",
                None,
                Some(json!({"username": name, "password": PASSWORD})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        // An administrator administers only on a session that proved a second factor (ASVS V6.3.3).
        vectispire_storage::fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        body["token"].as_str().expect("token").to_owned()
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = match body {
            Some(body) => request
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string())),
            None => request.body(Body::empty()),
        }
        .expect("request");
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("response");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn set(&self, key: &str, value: &str) {
        settings::put(&self.db, key, value).await.expect("setting");
    }

    async fn switch(&self, integration: &str, on: bool) {
        fixtures::execute(
            &self.db,
            &format!(
                "update t_integration set enabled = {on} where integration_key = '{integration}'"
            ),
        )
        .await
        .expect("switch");
    }

    async fn count(&self, sql: &str) -> i64 {
        fixtures::scalar(&self.db, sql).await.expect("count")
    }

    async fn audited(&self, operation: &str) -> Vec<(String, String)> {
        fixtures::pairs(
            &self.db,
            &format!(
                "select coalesce(resource_id, ''), description from t_audit_log where operation_type = '{operation}'
                  order by `timestamp`, id"
            ),
        )
        .await
        .expect("audit")
    }

    /// (status, attempts, last error) of every row of `message_type`.
    async fn rows(&self, message_type: &str) -> Vec<(String, String)> {
        fixtures::pairs(
            &self.db,
            &format!(
                "select status, coalesce(last_error, '') from t_outbox_message where message_type = '{message_type}' order by created_at, id"
            ),
        )
        .await
        .expect("rows")
    }
}

fn payload() -> Payload {
    Payload {
        text: "Vectispire — api: 1 new issue(s), 1 actively exploited".to_owned(),
        target: "api".to_owned(),
        scan_id: 42,
        new_count: 1,
        reopened_count: 0,
        resolved_count: 2,
        kev_count: 1,
        min_severity: "high".to_owned(),
        issues: vec![Detail {
            id: 1,
            identifier: Some("CVE-2021-44228".to_owned()),
            kind: Some("vulnerability".to_owned()),
            severity: Some("critical".to_owned()),
            kev: true,
            epss_score: Some(0.97),
            package_name: Some("log4j-core".to_owned()),
            file_path: Some("pom.xml".to_owned()),
            fix_versions: Some("2.17.1".to_owned()),
            link: None,
        }],
        truncated: 0,
        message_id: None,
    }
}

#[tokio::test]
async fn a_scan_delta_is_mailed_to_the_recipients_by_the_relay_and_held_while_mail_is_off() {
    let app = App::new("delta", true, Options::default()).await;
    app.set(
        "notification_mail_to",
        " soc@example.org, ,ciso@example.org",
    )
    .await;
    let queued = Outgoing::new("scan_delta_mail", &payload()).expect("payload");
    let id = fixtures::enqueue(&app.db, &queued, None, now())
        .await
        .expect("queued");

    // Switched off: held, its attempts untouched, nothing sent.
    app.switch("notification.mail", false).await;
    let held = vectispire_server::relay::relay(&app.state, 20).await;
    assert_eq!(held.held, 1);
    assert!(app.smtp.messages().is_empty());

    app.switch("notification.mail", true).await;
    app.state.clock.advance(Duration::minutes(10));
    let relayed = vectispire_server::relay::relay(&app.state, 20).await;
    assert_eq!(
        relayed.sent,
        1,
        "{relayed:?} {:?}",
        app.rows("scan_delta_mail").await
    );
    let messages = app.smtp.messages();
    assert_eq!(messages.len(), 1);
    let sent = &messages[0];
    assert!(sent.tls);
    assert_eq!(
        sent.recipients,
        vec![
            "<soc@example.org>".to_owned(),
            "<ciso@example.org>".to_owned()
        ]
    );
    // The message is Java's `MailMessage`, the outbox's id in it.
    let mut stamped = payload();
    stamped.message_id = Some(id.to_string());
    let expected = mail::scan_delta(&stamped, Some(PUBLIC_URL));
    assert_eq!(
        sent.decoded_header("Subject").as_deref(),
        Some("[exploited] Vectispire · api · 1 new")
    );
    assert_eq!(expected.subject, "[exploited] Vectispire · api · 1 new");
    let body = sent.body();
    assert!(
        body.contains("CRITICAL  CVE-2021-44228  log4j-core  pom.xml  (fixed in 2.17.1)")
            && body.contains("https://vectispire.example.org/issues")
            && body.contains(&format!("Message {id}")),
        "{body}"
    );
    assert_eq!(app.rows("scan_delta_mail").await[0].0, "sent");
}

#[tokio::test]
async fn without_a_relay_mail_is_no_channel_and_a_queued_row_fails_with_javas_sentence() {
    let app = App::new("no_relay", false, Options::default()).await;
    app.set("notification_mail_to", "soc@example.org").await;
    let token = app.token("lead", Role::Ciso).await;
    let (_, channels) = app
        .call(
            Method::GET,
            "/api/v1/notifications/channels",
            Some(&token),
            None,
        )
        .await;
    let mail = channels
        .as_array()
        .expect("channels")
        .iter()
        .find(|c| c["kind"] == "mail")
        .cloned()
        .expect("listed");
    assert_eq!(mail["configured"], false);
    let (status, tested) = app
        .call(
            Method::POST,
            "/api/v1/notifications/test/mail",
            Some(&token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        (tested["success"].as_bool(), tested["message"].as_str()),
        (
            Some(false),
            Some("Channel is not configured with a destination URL/recipient.")
        )
    );

    let queued = Outgoing::new("scan_delta_mail", &payload()).expect("payload");
    fixtures::enqueue(&app.db, &queued, None, now())
        .await
        .expect("queued");
    let relayed = vectispire_server::relay::relay(&app.state, 20).await;
    assert_eq!(relayed.failed, 1);
    assert_eq!(
        app.rows("scan_delta_mail").await,
        vec![(
            "pending".to_owned(),
            "IllegalStateException: No mail relay is configured on this deployment.".to_owned()
        )]
    );
}

#[tokio::test]
async fn the_notification_test_mails_the_recipients_and_says_only_whether_it_was_delivered() {
    let app = App::new("test_button", true, Options::default()).await;
    let lead = app.token("lead", Role::Ciso).await;
    let user = app.token("user", Role::User).await;
    let (status, _) = app
        .call(
            Method::POST,
            "/api/v1/notifications/test/mail",
            Some(&user),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A relay and no recipient: half set up, said so.
    let (_, tested) = app
        .call(
            Method::POST,
            "/api/v1/notifications/test/mail",
            Some(&lead),
            None,
        )
        .await;
    assert_eq!(tested["success"], false);

    app.set("notification_mail_to", "soc@example.org").await;
    let admin = app.token("admin", Role::Admin).await;
    let (_, channels) = app
        .call(
            Method::GET,
            "/api/v1/notifications/channels",
            Some(&lead),
            None,
        )
        .await;
    assert!(
        channels
            .as_array()
            .expect("channels")
            .iter()
            .any(|c| c["kind"] == "mail" && c["configured"] == true && c["destination"] == ""),
        "{channels}"
    );
    let (_, channels) = app
        .call(
            Method::GET,
            "/api/v1/notifications/channels",
            Some(&admin),
            None,
        )
        .await;
    assert!(
        channels
            .as_array()
            .expect("channels")
            .iter()
            .any(|c| c["kind"] == "mail" && c["configured"] == true && c["destination"] == "***"),
        "{channels}"
    );
    let (status, tested) = app
        .call(
            Method::POST,
            "/api/v1/notifications/test/mail",
            Some(&lead),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(tested["success"], true, "{tested}");
    assert_eq!(
        tested["message"],
        "Test payload successfully dispatched to scan_delta_mail"
    );
    let messages = app.smtp.messages();
    assert_eq!(messages.len(), 1);
    assert!(messages[0].body().contains("CVE-2021-44228"));

    // A relay refusing: not delivered, and nothing of why.
    app.set("notification_mail_to", "soc@example.org, not an address")
        .await;
    let (_, tested) = app
        .call(
            Method::POST,
            "/api/v1/notifications/test/mail",
            Some(&lead),
            None,
        )
        .await;
    assert_eq!(tested["success"], false);
    assert_eq!(
        tested["message"],
        vectispire_domain::notification_center::NOT_DELIVERED
    );

    // Switched off: the integration's refusal, before anything is built.
    app.switch("notification.mail", false).await;
    let (status, refused) = app
        .call(
            Method::POST,
            "/api/v1/notifications/test/mail",
            Some(&lead),
            None,
        )
        .await;
    assert_eq!(
        (status, refused["code"].as_str()),
        (StatusCode::CONFLICT, Some("integration-disabled"))
    );
}

#[tokio::test]
async fn a_tokens_change_of_state_is_queued_for_each_configured_channel_and_delivered_by_each() {
    let app = App::new("token_alert", true, Options::default()).await;
    let tracker =
        FakeServer::start(|_| Answer::json(401, json!({"message": "401 Unauthorized"}))).await;
    for (key, value) in [
        ("ticket_provider", "gitlab".to_owned()),
        ("ticket_base_url", tracker.origin()),
        ("ticket_project", "group/proj".to_owned()),
        (
            "ticket_token",
            vectispire_crypto::Keyring::from(key())
                .seal("glpat-x", &Context::ticket_token())
                .expect("seal"),
        ),
        (
            "notification_webhook_url",
            "https://hooks.example.org/v".to_owned(),
        ),
        (
            "notification_slack_url",
            "https://hooks.slack.example/s".to_owned(),
        ),
        ("notification_mail_to", "soc@example.org".to_owned()),
    ] {
        app.set(key, &value).await;
    }
    // Discord switched off: queued nothing.
    app.set("notification_discord_url", "https://discord.example/d")
        .await;
    app.switch("notification.discord", false).await;
    let repository = fixtures::repository(&app.db, "https://git.example.com/a.git", "")
        .await
        .expect("repository");
    fixtures::backlog_issue(
        &app.db,
        &fixtures::BacklogIssue {
            repository: Some(repository),
            container: None,
            fingerprint: &"a".repeat(64),
            kind: "vulnerability",
            severity: Some("high"),
            identifier: "CVE-2026-1",
            package_name: Some("openssl"),
            file_path: None,
            owasp_category: None,
            kev: false,
            direct: None,
            epss: Some(0.0625),
            triage_status: "under_review",
            state: "open",
            first_seen_at: now() - Duration::days(3),
            last_seen_at: now(),
            resolved_at: None,
        },
    )
    .await
    .expect("issue");

    vectispire_server::tracker::sweep(&app.state).await;
    let channels: Vec<String> = fixtures::texts(
        &app.db,
        "select payload from t_outbox_message where message_type = 'token_alert' order by created_at, id",
    )
    .await
    .expect("rows")
    .iter()
    .map(|payload| {
        serde_json::from_str::<Value>(payload).expect("json")["channel"]
            .as_str()
            .expect("channel")
            .to_owned()
    })
    .collect();
    let mut channels = channels;
    channels.sort();
    assert_eq!(channels, vec!["mail", "slack", "webhook"]);
    assert_eq!(
        app.count("select count(*) from t_outbox_message where message_type = 'token_alert_audit'")
            .await,
        1
    );

    // Slack cleared meanwhile: gone, abandoned at once with its reason.
    app.set("notification_slack_url", "").await;
    let relayed = vectispire_server::relay::relay(&app.state, 20).await;
    assert_eq!((relayed.sent, relayed.abandoned), (3, 1), "{relayed:?}");
    assert!(
        app.rows("token_alert").await.contains(&(
            "failed".to_owned(),
            "the slack channel is no longer configured".to_owned()
        )),
        "{:?}",
        app.rows("token_alert").await
    );
    let posted = app.http.posted();
    assert_eq!(posted.len(), 1, "{posted:?}");
    let Posted {
        url, label, body, ..
    } = &posted[0];
    assert_eq!(
        (url.as_str(), label.as_str()),
        ("https://hooks.example.org/v", "webhook URL")
    );
    let body: Value = serde_json::from_str(body).expect("json");
    assert_eq!(body["event"], "token_state_changed");
    assert_eq!(body["state"], "refused");
    assert_eq!(body["refused_status"], 401);
    let mailed = app.smtp.messages();
    assert_eq!(mailed.len(), 1);
    assert_eq!(
        mailed[0].decoded_header("Subject").as_deref(),
        Some("Vectispire · tracker token · token refused")
    );
    assert!(mailed[0].body().contains("State:     refused (was none)"));
    assert!(
        mailed[0]
            .body()
            .contains("https://vectispire.example.org/settings")
    );
}

#[tokio::test]
async fn the_weekly_report_goes_once_a_week_signed_to_the_webhook_and_by_mail() {
    let app = App::new("digest", true, Options::default()).await;
    // Off by default: nothing sent.
    assert!(!vectispire_server::posture_digest::run_once(&app.state).await);
    app.set("notification_digest_enabled", "true").await;
    // On, and nowhere to send: not a failure to retry hourly.
    assert!(!vectispire_server::posture_digest::run_once(&app.state).await);

    app.set("notification_webhook_url", "https://hooks.example.org/v")
        .await;
    app.set(
        "notification_webhook_secret",
        &vectispire_crypto::Keyring::from(key())
            .seal("signing-secret", &Context::notification_webhook_secret())
            .expect("seal"),
    )
    .await;
    app.set("notification_mail_to", "soc@example.org").await;
    assert!(vectispire_server::posture_digest::run_once(&app.state).await);
    let posted = app.http.posted();
    assert_eq!(posted.len(), 1);
    let Posted {
        label,
        body,
        headers,
        ..
    } = &posted[0];
    assert_eq!(label, "weekly report webhook URL");
    assert!(
        body.starts_with(r#"{"text":"Vectispire — week of 2026-12-07: 0 open. 0 appeared, 0 resolved. 0 of 0 targets failing.","week_of":"2026-12-07","open_total":0,"backlog_by_severity":{}"#),
        "{body}"
    );
    assert!(!body.contains("mean_days_to_resolve"));
    // Signed like every webhook message: a report saying "nothing is late" is the one somebody would forge.
    assert!(
        headers
            .iter()
            .any(|(name, value)| name == "X-Vectispire-Signature" && value.starts_with("sha256=")),
        "{headers:?}"
    );
    let mailed = app.smtp.messages();
    assert_eq!(mailed.len(), 1);
    assert_eq!(
        mailed[0].decoded_header("Subject").as_deref(),
        Some("Vectispire — week of 2026-12-07: 0 open")
    );
    assert!(
        mailed[0]
            .body()
            .contains("Mean days to resolve: no issue was resolved this week")
    );
    assert_eq!(
        app.audited("POSTURE_DIGEST_SENT").await,
        vec![(
            "2026-12-07".to_owned(),
            "Weekly posture report sent to the webhook and by e-mail: 0 open, 0 late.".to_owned()
        )]
    );

    // Once a week: the log says it went.
    assert!(!vectispire_server::posture_digest::run_once(&app.state).await);
    assert_eq!(app.http.posted().len(), 1);
}

#[tokio::test]
async fn a_report_the_relay_refused_is_not_recorded_and_is_sent_at_the_next_turn() {
    let app = App::new(
        "digest_refused",
        true,
        Options {
            reject_recipients: true,
            ..Options::default()
        },
    )
    .await;
    app.set("notification_digest_enabled", "true").await;
    app.set("notification_mail_to", "soc@example.org").await;
    assert!(!vectispire_server::posture_digest::run_once(&app.state).await);
    assert!(app.audited("POSTURE_DIGEST_SENT").await.is_empty());
    // Mail switched off by a row written by hand: not a destination, so nothing sent and nothing recorded.
    app.switch("notification.mail", false).await;
    assert!(!vectispire_server::posture_digest::run_once(&app.state).await);
    assert!(app.audited("POSTURE_DIGEST_SENT").await.is_empty());
}

#[tokio::test]
async fn the_maintenance_the_binary_starts_sends_the_weekly_report() {
    let app = App::new("digest_composition", true, Options::default()).await;
    app.set("notification_digest_enabled", "true").await;
    app.set("notification_mail_to", "soc@example.org").await;
    let jobs = vectispire_server::maintenance::spawn(&app.state);
    let names: Vec<&str> = jobs.iter().map(|job| job.name).collect();
    assert!(
        names.contains(&"posture-digest") && names.contains(&"checklist-reminders"),
        "{names:?}"
    );
    let mut sent = false;
    for _ in 0..100 {
        if !app.audited("POSTURE_DIGEST_SENT").await.is_empty() {
            sent = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    for job in jobs {
        job.handle.abort();
    }
    assert!(sent, "the started tasks never sent the weekly report");
    assert_eq!(app.smtp.messages().len(), 1);
}
