//! The SIEM export against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL — the same tests on
//! either), through the router and the outbox, to real sockets on 127.0.0.1. Carries Java's
//! `SiemRoutesTest`, `SiemExportRoutesTest` and `SiemTransportsRoutesTest`, but the cases that need a route
//! not ported yet (the API keys', the integrations' switch, the settings'): their events are queued here by
//! the same functions those routes will call.
//!
//! **The relay is driven by hand** ([`relay`]): the outbox rows of type `siem_event` read as the relay reads
//! them, handed to `siem::deliver`, settled — the relay's own wiring of this handler is the caller's change.
//! Fails without the URL: a suite that skips itself reports green having checked nothing.

#![expect(clippy::expect_used, clippy::unwrap_used)]

mod common;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt as _;
use tokio::net::{TcpListener, UdpSocket};
use tower::ServiceExt as _;
use vectispire_crypto::{Context, EncryptionKey, open};
use vectispire_domain::role::Role;
use vectispire_domain::siem::{
    CefEvent, NOT_DELIVERED, QueuedEvent, REFUSED_BY_POLICY, SecurityEventType, secret_leak,
};
use vectispire_kernel::instant::Instant;
use vectispire_server::clock::Clock;
use vectispire_server::notify::Undelivered;
use vectispire_server::siem::{self, Exporter, HANDLED, SyslogSender};
use vectispire_server::{AppState, router};
use vectispire_storage::outbox::{self, Message};
use vectispire_storage::{Database, fixtures, settings, siem as store, users};

const PASSWORD: &str = "a long enough passphrase";
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn key(seed: u8) -> EncryptionKey {
    use base64::Engine as _;
    EncryptionKey::derive(&base64::engine::general_purpose::STANDARD.encode([seed; 32]))
        .expect("key")
}

struct App {
    router: Router,
    db: Database,
    state: AppState,
}

impl App {
    async fn new(name: &str) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_siem_http_{name}"))
            .await
            .expect("a fresh database");
        let clock = Clock::fixed(Instant::utc(2026, 9, 26, 10, 0, 0).expect("instant"));
        let state = AppState::builder(db.clone(), clock, vec![key(3)])
            .build()
            .expect("state");
        let router = router(state.clone(), None)
            .layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        Self { router, db, state }
    }

    async fn token(&self, name: &str, role: Role) -> String {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        users::insert(
            &self.db,
            name,
            None,
            role,
            &hash,
            false,
            self.state.clock.now(),
        )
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
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::USER_AGENT, "siem-test");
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
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value)
    }

    async fn save(&self, token: &str, body: Value) -> (StatusCode, Value) {
        self.call(Method::PUT, "/api/v1/siem/config", Some(token), Some(body))
            .await
    }

    async fn configure(&self, token: &str, protocol: &str, endpoint: &str, minimum: &str) {
        self.allow_private(true).await;
        let (status, body) = self
            .save(
                token,
                json!({"enabled": true, "protocol": protocol, "endpoint": endpoint, "minSeverity": minimum}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    async fn test(&self, token: &str, body: Value) -> (StatusCode, Value) {
        self.call(Method::POST, "/api/v1/siem/test", Some(token), Some(body))
            .await
    }

    async fn allow_private(&self, allowed: bool) {
        settings::put(
            &self.db,
            "siem_allow_private_destination",
            if allowed { "true" } else { "false" },
        )
        .await
        .expect("setting");
    }

    async fn switch(&self, key: &str, on: bool) {
        fixtures::execute(
            &self.db,
            &format!("update t_integration set enabled = {on} where integration_key = '{key}'"),
        )
        .await
        .expect("switch");
    }

    async fn stored_header(&self) -> Option<String> {
        fixtures::texts(
            &self.db,
            "select auth_header from t_siem_config where auth_header is not null",
        )
        .await
        .expect("header")
        .pop()
    }

    async fn siem_rows(&self) -> Vec<Message> {
        outbox::due(&self.db, HANDLED, far_future(), 100)
            .await
            .expect("due")
    }

    async fn row_status(&self, id: &str) -> (String, i64) {
        let pairs = fixtures::pairs(
            &self.db,
            &format!(
                "select status, {} from t_outbox_message where id = '{id}'",
                if self.db.engine() == vectispire_storage::Engine::MySql {
                    "cast(attempts as char)"
                } else {
                    "cast(attempts as varchar)"
                }
            ),
        )
        .await
        .expect("row");
        let (status, attempts) = pairs.into_iter().next().expect("a row");
        (status, attempts.parse().expect("attempts"))
    }

    async fn last_siem_audit(&self) -> String {
        fixtures::texts(
            &self.db,
            "select description from t_audit_log where description like 'SIEM configuration updated%' order by `timestamp` desc",
        )
        .await
        .expect("audit")
        .into_iter()
        .next()
        .expect("an entry")
    }

    /// One pass of the relay over the SIEM rows: delivered and marked sent, or the outcome kept.
    async fn relay(&self, syslog: &SyslogSender) -> Vec<(String, Result<(), Undelivered>)> {
        let mut outcomes = Vec::new();
        for message in self.siem_rows().await {
            let exporter = Exporter::of(&self.state, syslog);
            let outcome = siem::deliver(
                &exporter,
                &message.message_type,
                &message.payload,
                &message.id,
            )
            .await;
            if outcome.is_ok() {
                outbox::mark_sent(
                    &self.db,
                    &message.id,
                    message.attempts + 1,
                    self.state.clock.now(),
                )
                .await
                .expect("settled");
            }
            outcomes.push((message.id, outcome));
        }
        outcomes
    }
}

fn far_future() -> Instant {
    Instant::utc(2100, 1, 1, 0, 0, 0).expect("instant")
}

async fn udp() -> (UdpSocket, u16) {
    let socket = UdpSocket::bind((LOOPBACK, 0)).await.expect("bind");
    let port = socket.local_addr().expect("address").port();
    (socket, port)
}

/// Every datagram arriving within `wait` of the previous one.
async fn received(collector: &UdpSocket, wait: Duration) -> Vec<String> {
    let mut messages = Vec::new();
    let mut packet = vec![0_u8; 70_000];
    let mut window = wait;
    while let Ok(Ok(length)) = tokio::time::timeout(window, collector.recv(&mut packet)).await {
        messages.push(String::from_utf8_lossy(&packet[..length]).into_owned());
        window = Duration::from_millis(300);
    }
    messages
}

fn kev(cve: &str) -> CefEvent {
    CefEvent::builder(
        SecurityEventType::CriticalKevDetected,
        Instant::utc(2026, 9, 26, 10, 0, 0).expect("instant"),
    )
    .identifier(Some(cve))
    .build()
}

async fn closed_port() -> u16 {
    let listener = TcpListener::bind((LOOPBACK, 0)).await.expect("bind");
    listener.local_addr().expect("address").port()
}

// ---- SiemRoutesTest ----

#[tokio::test]
async fn reads_updates_and_tests_the_configuration() {
    let app = App::new("manage").await;
    let admin = app.token("admin", Role::Admin).await;

    let (status, initial) = app
        .call(Method::GET, "/api/v1/siem/config", Some(&admin), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        initial,
        json!({"enabled": false, "protocol": "WEBHOOK", "endpoint": null, "hasAuthHeader": false,
               "minSeverity": "HIGH", "tlsCaPem": null, "tlsCaSubject": null, "tlsCaNotAfter": null,
               "updatedAt": null})
    );

    let (status, saved) = app
        .save(
            &admin,
            json!({"enabled": true, "protocol": "WEBHOOK", "endpoint": "https://siem.example.com/api/v1/events",
                   "authHeader": "Bearer secret-siem-token-123", "minSeverity": "HIGH"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["enabled"], true);
    assert_eq!(saved["endpoint"], "https://siem.example.com/api/v1/events");
    assert_eq!(saved["hasAuthHeader"], true);
    assert_eq!(saved["updatedAt"], "2026-09-26T10:00:00Z");
    assert!(!saved.to_string().contains("secret-siem-token"));

    let (status, tested) = app
        .test(
            &admin,
            json!({"endpoint": "https://localhost:59999/invalid", "authHeader": "Bearer test"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(tested["success"], false);
}

#[tokio::test]
async fn the_routes_admit_a_governance_reader_and_a_security_lead() {
    let app = App::new("roles").await;
    let auditor = app.token("auditor", Role::Auditor).await;
    let champion = app.token("champion", Role::SecurityChampion).await;
    let ciso = app.token("ciso", Role::Ciso).await;
    let get = |token: Option<String>| {
        let app = &app;
        async move {
            app.call(Method::GET, "/api/v1/siem/config", token.as_deref(), None)
                .await
                .0
        }
    };
    assert_eq!(get(None).await, StatusCode::UNAUTHORIZED);
    assert_eq!(get(Some(auditor.clone())).await, StatusCode::OK);
    assert_eq!(get(Some(champion.clone())).await, StatusCode::FORBIDDEN);
    let off = json!({"enabled": false, "protocol": "WEBHOOK"});
    assert_eq!(
        app.save(&auditor, off.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.test(&auditor, json!({"endpoint": "x"})).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(app.save(&ciso, off).await.0, StatusCode::OK);
}

#[tokio::test]
async fn the_authorization_header_is_stored_encrypted_and_a_blank_one_keeps_it() {
    let app = App::new("header").await;
    let admin = app.token("admin", Role::Admin).await;
    let save = |header: Option<&str>| {
        let mut body = json!({"enabled": true, "protocol": "WEBHOOK", "endpoint": "https://siem.example.com/e",
                              "minSeverity": "HIGH"});
        if let Some(header) = header {
            body["authHeader"] = json!(header);
        }
        body
    };
    assert_eq!(
        app.save(&admin, save(Some("Bearer secret-siem-token-123")))
            .await
            .0,
        StatusCode::OK
    );
    let stored = app.stored_header().await.expect("stored");
    assert!(
        stored.starts_with("v2:") && !stored.contains("secret-siem-token-123"),
        "{stored}"
    );
    assert_eq!(
        open(&key(3), &stored, &Context::siem_auth_header())
            .as_ref()
            .map(vectispire_kernel::secret::Secret::expose),
        Some("Bearer secret-siem-token-123"),
        "sealed for its own column"
    );

    // The screen says "leave empty to keep current", and the answer never carries the header back.
    assert_eq!(app.save(&admin, save(None)).await.0, StatusCode::OK);
    assert_eq!(app.stored_header().await, Some(stored));
    let (_, view) = app
        .call(Method::GET, "/api/v1/siem/config", Some(&admin), None)
        .await;
    assert_eq!(view["hasAuthHeader"], true);
}

#[tokio::test]
async fn a_new_endpoint_does_not_inherit_the_stored_header() {
    let app = App::new("moved").await;
    let admin = app.token("admin", Role::Admin).await;
    let ciso = app.token("ciso", Role::Ciso).await;
    let body = |endpoint: &str, header: Option<&str>| {
        json!({"enabled": true, "protocol": "WEBHOOK", "endpoint": endpoint, "minSeverity": "HIGH",
               "authHeader": header})
    };
    app.save(
        &admin,
        body(
            "https://siem.example.com/e",
            Some("Bearer secret-siem-token-123"),
        ),
    )
    .await;

    // A security lead points the collector at their own host: the header does not follow.
    assert_eq!(
        app.save(&ciso, body("https://collector.attacker.example/e", None))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(app.stored_header().await, None);
    let (_, view) = app
        .call(Method::GET, "/api/v1/siem/config", Some(&admin), None)
        .await;
    assert_eq!(view["hasAuthHeader"], false);

    app.save(
        &admin,
        body(
            "https://siem2.example.com/e",
            Some("Bearer for-the-new-collector"),
        ),
    )
    .await;
    assert!(
        app.stored_header()
            .await
            .expect("stored")
            .starts_with("v2:")
    );
}

#[tokio::test]
async fn an_endpoint_is_read_for_its_protocol_and_stored_trimmed() {
    let app = App::new("endpoint").await;
    let admin = app.token("admin", Role::Admin).await;
    let status = |protocol: &str, endpoint: &str| {
        let app = &app;
        let admin = admin.clone();
        let body = json!({"enabled": true, "protocol": protocol, "endpoint": endpoint, "minSeverity": "HIGH"});
        async move { app.save(&admin, body).await.0 }
    };
    for (protocol, endpoint) in [
        ("SYSLOG_TLS", "https://collector.example.com/cef"),
        ("SYSLOG_TCP", "syslog+tls://collector.example.com:6514"),
        ("SYSLOG_UDP", "collector.example.com"),
        ("WEBHOOK", "collector.example.com:514"),
        ("SYSLOG_TLS", ""),
        ("SYSLOG", "collector.example.com:514"),
    ] {
        assert_eq!(
            status(protocol, endpoint).await,
            StatusCode::BAD_REQUEST,
            "{protocol} {endpoint}"
        );
    }
    assert_eq!(
        status("SYSLOG_TLS", "collector.example.com:6514").await,
        StatusCode::OK
    );
    assert_eq!(
        status("SYSLOG_UDP", "[2001:db8::1]:514").await,
        StatusCode::OK
    );

    let base = "https://siem.example.com/";
    let fits = format!("{base}{}", "a".repeat(1_024 - base.len()));
    let (code, view) = app
        .save(
            &admin,
            json!({"enabled": true, "protocol": "WEBHOOK", "endpoint": format!(" {fits} "),
                             "minSeverity": "HIGH"}),
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{view}");
    assert_eq!(view["endpoint"], json!(fits));
    assert_eq!(
        store::config(&app.db)
            .await
            .expect("read")
            .expect("row")
            .endpoint
            .as_deref(),
        Some(&*fits)
    );
}

#[tokio::test]
async fn the_header_is_refused_for_syslog_and_nothing_is_stored() {
    let app = App::new("header_syslog").await;
    let admin = app.token("admin", Role::Admin).await;
    let (status, problem) = app
        .save(&admin, json!({"enabled": true, "protocol": "SYSLOG_TCP", "endpoint": "collector.example.com:514",
                             "authHeader": "Bearer never-sent", "minSeverity": "HIGH"}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        problem["detail"]
            .as_str()
            .unwrap()
            .contains("webhook protocol only")
    );
    assert_eq!(store::config(&app.db).await.expect("read"), None);
}

/// A syslog collector over TLS on 127.0.0.1, presenting the leaf `common::CA` issued: what it received on its
/// next connection, read to the end — empty when the handshake was refused.
async fn tls_collector() -> (u16, tokio::task::JoinHandle<Vec<u8>>) {
    let (port, mut connections) = tls_collector_of_every_connection().await;
    (
        port,
        tokio::spawn(async move { connections.recv().await.unwrap_or_default() }),
    )
}

/// The same collector for every connection it is offered, each one's bytes sent on as it ends.
async fn tls_collector_of_every_connection() -> (u16, tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>)
{
    let listener = TcpListener::bind((LOOPBACK, 0)).await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    let (sent, received) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mut bytes = Vec::new();
            if let Ok(mut secured) = common::acceptor().accept(stream).await {
                let _ = secured.read_to_end(&mut bytes).await;
            }
            if sent.send(bytes).is_err() {
                return;
            }
        }
    });
    (port, received)
}

/// Java's `SiemCollectorCaRoutesTest`, after the test CA's first valid day.
async fn pki_app(name: &str) -> App {
    let app = App::new(name).await;
    app.state
        .clock
        .advance(vectispire_kernel::instant::Duration::days(73));
    app.allow_private(true).await;
    app
}

#[tokio::test]
async fn the_connection_test_reaches_a_collector_its_pinned_ca_vouches_for_and_only_then() {
    let app = pki_app("ca_test").await;
    let admin = app.token("admin", Role::Admin).await;
    let test = |ca: &'static str| {
        let app = &app;
        let admin = admin.clone();
        async move {
            let (port, received) = tls_collector().await;
            let (status, result) = app
                .test(
                    &admin,
                    json!({"protocol": "SYSLOG_TLS", "endpoint": format!("127.0.0.1:{port}"), "tlsCaPem": ca}),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{result}");
            let received = tokio::time::timeout(Duration::from_secs(10), received)
                .await
                .expect("the collector saw a connection")
                .expect("collector");
            (result, String::from_utf8_lossy(&received).into_owned())
        }
    };
    // The webpki roots do not hold the private CA: refused, whatever else holds.
    let (result, received) = test("").await;
    assert_eq!(
        (result["success"].as_bool(), received.as_str()),
        (Some(false), "")
    );
    assert_eq!(result["message"], NOT_DELIVERED);
    // Another CA pinned: refused too — pinning replaces the store, it does not add to it.
    let (result, received) = test(common::OTHER_CA).await;
    assert_eq!(
        (result["success"].as_bool(), received.as_str()),
        (Some(false), "")
    );
    // The collector's own CA.
    let (result, received) = test(common::CA).await;
    assert_eq!(result["success"], true, "{result}");
    assert!(
        received.contains(" VECTI-SEC-999 - CEF:0|Vectispire|"),
        "{received}"
    );
    // A paste that is not a CA is answered in its words, nothing sent.
    let (status, result) = app
        .test(
            &admin,
            json!({"protocol": "SYSLOG_TLS", "endpoint": "127.0.0.1:1", "tlsCaPem": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        (result["success"].as_bool(), result["message"].as_str()),
        (
            Some(false),
            Some("The collector CA is not a readable PEM certificate.")
        )
    );
}

#[tokio::test]
async fn a_queued_event_is_delivered_over_tls_to_the_collector_the_stored_ca_vouches_for() {
    let app = pki_app("ca_delivery").await;
    let admin = app.token("admin", Role::Admin).await;
    let (port, mut received) = tls_collector_of_every_connection().await;
    let (status, body) = app
        .save(
            &admin,
            json!({"enabled": true, "protocol": "SYSLOG_TLS", "endpoint": format!("127.0.0.1:{port}"),
                   "minSeverity": "LOW", "tlsCaPem": common::CA}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let event = CefEvent::builder(
        SecurityEventType::SecuritySettingChanged,
        app.state.clock.now(),
    )
    .message(Some("probe"))
    .build();
    siem::publish(&app.db, &event, app.state.clock.now()).await;
    // The save's own signal and the probe: both leave through the pinned CA.
    let outcomes = app.relay(&SyslogSender::new()).await;
    assert_eq!(outcomes.len(), 2, "{outcomes:?}");
    assert!(
        outcomes.iter().all(|(_, outcome)| outcome.is_ok()),
        "{outcomes:?}"
    );
    let mut frames = String::new();
    for _ in 0..2 {
        let bytes = tokio::time::timeout(Duration::from_secs(10), received.recv())
            .await
            .expect("delivered")
            .expect("collector");
        frames.push_str(&String::from_utf8_lossy(&bytes));
    }
    assert!(frames.contains("probe"), "{frames}");
    assert_eq!(
        frames.matches(" VECTI-SEC-019 - CEF:0|Vectispire|").count(),
        2,
        "{frames}"
    );
}

#[tokio::test]
async fn a_stored_ca_that_has_expired_since_its_save_is_not_trusted_and_the_event_is_abandoned() {
    let app = pki_app("ca_lapsed").await;
    let admin = app.token("admin", Role::Admin).await;
    app.configure(&admin, "SYSLOG_TLS", "127.0.0.1:6514", "LOW")
        .await;
    // Written past the save, as a CA current when saved and lapsed since would be.
    fixtures::execute(
        &app.db,
        &format!(
            "update t_siem_config set tls_ca_pem = '{}'",
            common::EXPIRED_CA
        ),
    )
    .await
    .expect("lapsed");
    let event = CefEvent::builder(
        SecurityEventType::SecuritySettingChanged,
        app.state.clock.now(),
    )
    .message(Some("probe"))
    .build();
    siem::publish(&app.db, &event, app.state.clock.now()).await;
    let outcomes = app.relay(&SyslogSender::new()).await;
    assert!(!outcomes.is_empty());
    for (_, outcome) in outcomes {
        assert_eq!(
            outcome,
            Err(Undelivered::Gone(
                "the pinned SIEM collector CA is unusable: The collector CA \"CN=Expired CA\" expired on 2026-12-08T10:00:00Z."
                    .to_owned()
            ))
        );
    }
    // Still shown, to be replaced.
    let (_, view) = app
        .call(Method::GET, "/api/v1/siem/config", Some(&admin), None)
        .await;
    assert_eq!(view["tlsCaSubject"], "CN=Expired CA");
}

#[tokio::test]
async fn the_save_reads_the_ca_and_refuses_in_words_what_is_not_a_current_ca() {
    let app = pki_app("ca_save").await;
    let admin = app.token("admin", Role::Admin).await;
    let refused = |protocol: &'static str, endpoint: &'static str, ca: String| {
        let app = &app;
        let admin = admin.clone();
        async move {
            let (status, problem) = app
                .save(
                    &admin,
                    json!({"enabled": true, "protocol": protocol, "endpoint": endpoint, "tlsCaPem": ca}),
                )
                .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
            problem["detail"].as_str().unwrap().to_owned()
        }
    };
    assert!(
        refused(
            "SYSLOG_TLS",
            "c.example.com:6514",
            common::EXPIRED_CA.to_owned()
        )
        .await
        .contains("expired on")
    );
    assert!(
        refused(
            "SYSLOG_TLS",
            "c.example.com:6514",
            "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg\n-----END PRIVATE KEY-----".to_owned()
        )
        .await
        .contains("PEM")
    );
    assert!(
        refused("SYSLOG_TCP", "c.example.com:514", common::CA.to_owned())
            .await
            .contains("syslog over TLS only")
    );
    // A second certificate whose marker lost its dashes: the reader stops there and would pin the first alone.
    let damaged = format!(
        "{}\n{}",
        common::CA,
        common::OTHER_CA.replacen("-----BEGIN CERTIFICATE-----", "-----BEGIN CERTIFICATE", 1)
    );
    assert!(
        refused("SYSLOG_TLS", "c.example.com:6514", damaged)
            .await
            .contains("-----BEGIN line that cannot be read")
    );
    assert_eq!(store::config(&app.db).await.expect("read"), None);
}

#[tokio::test]
async fn a_pinned_ca_is_shown_kept_by_a_save_that_omits_it_removed_by_a_blank_one_and_by_leaving_tls()
 {
    let app = pki_app("ca_lifecycle").await;
    let admin = app.token("admin", Role::Admin).await;
    let save = |body: Value| {
        let app = &app;
        let admin = admin.clone();
        async move {
            let (status, view) = app.save(&admin, body).await;
            assert_eq!(status, StatusCode::OK, "{view}");
            view
        }
    };
    let view = save(
        json!({"enabled": true, "protocol": "SYSLOG_TLS", "endpoint": "c.example.com:6514",
                           "tlsCaPem": format!("{}\n\n", common::CA)}),
    )
    .await;
    assert_eq!(view["tlsCaSubject"], "CN=Vectispire test collector CA");
    assert_eq!(view["tlsCaNotAfter"], "2126-11-10T16:09:41Z");
    assert_eq!(view["tlsCaPem"], common::CA);
    assert!(
        app.last_siem_audit()
            .await
            .contains(", collector CA pinned")
    );

    // A client written before the field existed does not unpin it.
    let view = save(
        json!({"enabled": true, "protocol": "SYSLOG_TLS", "endpoint": "c.example.com:6514",
                           "minSeverity": "LOW"}),
    )
    .await;
    assert_eq!(view["tlsCaSubject"], "CN=Vectispire test collector CA");

    let view = save(
        json!({"enabled": true, "protocol": "SYSLOG_TLS", "endpoint": "c.example.com:6514",
                           "tlsCaPem": ""}),
    )
    .await;
    assert_eq!(view["tlsCaPem"], Value::Null);

    save(
        json!({"enabled": true, "protocol": "SYSLOG_TLS", "endpoint": "c.example.com:6514",
                "tlsCaPem": common::CA}),
    )
    .await;
    let view =
        save(json!({"enabled": true, "protocol": "SYSLOG_TCP", "endpoint": "c.example.com:514"}))
            .await;
    assert_eq!(view["tlsCaPem"], Value::Null);
    assert_eq!(view["tlsCaSubject"], Value::Null);
}

#[tokio::test]
async fn a_private_address_is_refused_unless_an_administrator_allowed_it() {
    let app = App::new("private").await;
    let admin = app.token("admin", Role::Admin).await;
    let message = |body: Value| {
        let app = &app;
        let admin = admin.clone();
        async move {
            let (status, result) = app.test(&admin, body).await;
            assert_eq!(status, StatusCode::OK, "{result}");
            assert_eq!(result["success"], false);
            result["message"].as_str().unwrap().to_owned()
        }
    };
    let refused = message(json!({"endpoint": "http://127.0.0.1:59999/events"})).await;
    assert_eq!(refused, REFUSED_BY_POLICY);
    assert!(!refused.to_lowercase().contains("connection refused"));
    // The notifications' switch, which a security lead may set, does not open the SIEM's way.
    settings::put(&app.db, "notification_allow_private_url", "true")
        .await
        .expect("setting");
    assert_eq!(
        message(json!({"endpoint": "http://127.0.0.1:59999/events"})).await,
        REFUSED_BY_POLICY
    );
    assert_eq!(
        message(json!({"protocol": "SYSLOG_TCP", "endpoint": "127.0.0.1:59998"})).await,
        REFUSED_BY_POLICY,
        "the guard asks the syslog destination too"
    );

    app.allow_private(true).await;
    // Allowed, the request is made — and fails on the closed port, not on the policy.
    assert_eq!(
        message(json!({"endpoint": "http://127.0.0.1:59999/events"})).await,
        NOT_DELIVERED
    );
}

#[tokio::test]
async fn the_test_answers_an_outcome_never_the_sockets_own_words() {
    let app = App::new("outcome").await;
    let admin = app.token("admin", Role::Admin).await;
    app.allow_private(true).await;
    // A server answering 404 to everything.
    let listening = TcpListener::bind((LOOPBACK, 0)).await.expect("bind");
    let port = listening.local_addr().expect("address").port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listening.accept().await {
            tokio::spawn(async move {
                let mut buffer = [0_u8; 4096];
                let _ = stream.read(&mut buffer).await;
                let _ = tokio::io::AsyncWriteExt::write_all(
                    &mut stream,
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            });
        }
    });
    let closed = closed_port().await;
    let (_, at_closed) = app
        .test(
            &admin,
            json!({"endpoint": format!("http://127.0.0.1:{closed}/events")}),
        )
        .await;
    let (_, at_404) = app
        .test(
            &admin,
            json!({"endpoint": format!("http://127.0.0.1:{port}/events")}),
        )
        .await;
    assert_eq!(at_closed, at_404);
    assert_eq!(at_404["message"], NOT_DELIVERED);
}

#[tokio::test]
async fn the_connection_test_speaks_the_protocol_it_is_given() {
    let app = App::new("test_udp").await;
    let admin = app.token("admin", Role::Admin).await;
    app.allow_private(true).await;
    let (collector, port) = udp().await;
    let (status, result) = app
        .test(
            &admin,
            json!({"protocol": "SYSLOG_UDP", "endpoint": format!("127.0.0.1:{port}")}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        result,
        json!({"success": true, "message": "Event delivered over SYSLOG_UDP.", "statusCode": 0})
    );
    let got = received(&collector, Duration::from_secs(3)).await;
    assert_eq!(got.len(), 1);
    assert!(
        got[0].contains(" VECTI-SEC-999 - CEF:0|Vectispire|ASPM|"),
        "{}",
        got[0]
    );
    assert!(
        app.siem_rows().await.is_empty(),
        "the test is sent at once, never queued"
    );
}

// ---- SiemExportRoutesTest ----

#[tokio::test]
async fn a_saved_configuration_reaches_the_collector_after_the_relay_runs() {
    let app = App::new("export").await;
    let admin = app.token("admin", Role::Admin).await;
    let (collector, port) = udp().await;
    app.configure(&admin, "SYSLOG_UDP", &format!("127.0.0.1:{port}"), "LOW")
        .await;

    // Queued, not sent: nothing leaves on the request path.
    let rows = app.siem_rows().await;
    assert_eq!(rows.len(), 1);
    assert!(
        received(&collector, Duration::from_millis(300))
            .await
            .is_empty()
    );

    let syslog = SyslogSender::new();
    assert!(
        app.relay(&syslog)
            .await
            .iter()
            .all(|(_, outcome)| outcome.is_ok())
    );
    let got = received(&collector, Duration::from_secs(3)).await;
    assert_eq!(got.len(), 1);
    let message = &got[0];
    for part in [
        " vectispire - VECTI-SEC-019 - CEF:0|Vectispire|ASPM|",
        "|VECTI-SEC-019|Security-relevant setting changed|6|",
        "suser=admin",
        "act=SETTING_UPDATED",
        "cs1Label=Target cs1=1",
        "cs2Label=UserAgent cs2=siem-test",
        &format!("externalId={}", rows[0].id),
        "msg=SIEM configuration updated (enabled\\=true, protocol\\=SYSLOG_UDP, minimum severity\\=LOW)",
    ] {
        assert!(message.contains(part), "{part}: {message}");
    }
    // Dated as its audit entry is: the audit writer issues strictly increasing milliseconds, so a
    // second entry within the fixed clock's millisecond is one later.
    assert!(
        message.starts_with("<84>1 2026-09-26T10:00:00.00"),
        "{message}"
    );
    assert_eq!(app.row_status(&rows[0].id).await, ("sent".to_owned(), 1));
}

#[tokio::test]
async fn a_row_java_queued_is_relayed_here_as_java_would_send_it() {
    let app = App::new("java_row").await;
    let admin = app.token("admin", Role::Admin).await;
    let (collector, port) = udp().await;
    app.configure(&admin, "SYSLOG_UDP", &format!("127.0.0.1:{port}"), "LOW")
        .await;
    fixtures::execute(&app.db, "delete from t_outbox_message")
        .await
        .expect("emptied");
    // `parity/Siem.java`'s row for the KEV case, as `OutboxService.enqueue` stores it.
    let payload = r#"{"eventType":"CRITICAL_KEV_DETECTED","timestamp":1790416800000,"message":null,"extensions":{"cs3Label":"Identifier","cs3":"CVE-2026-0001"},"cefSeverity":10,"message_id":"7d5f3c1e-0000-4000-8000-000000000001"}"#;
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_outbox_message (id, message_type, payload, team_id, status, attempts, created_at)
             values ('7d5f3c1e-0000-4000-8000-000000000001', 'siem_event', '{payload}', null, 'pending', 0, '2026-09-26 09:00:00')"
        ),
    )
    .await
    .expect("Java's row");

    let syslog = SyslogSender::new();
    assert!(
        app.relay(&syslog)
            .await
            .iter()
            .all(|(_, outcome)| outcome.is_ok())
    );
    let got = received(&collector, Duration::from_secs(3)).await;
    assert_eq!(
        got,
        [format!(
            "<82>1 2026-09-26T10:00:00.000Z {} vectispire - VECTI-SEC-002 - CEF:0|Vectispire|ASPM|{}|VECTI-SEC-002|Actively exploited vulnerability (KEV) detected|10|rt=1790416800000 outcome=detected cs3Label=Identifier cs3=CVE-2026-0001 externalId=7d5f3c1e-0000-4000-8000-000000000001",
            std::env::var("HOSTNAME")
                .ok()
                .filter(|h| !h.trim().is_empty())
                .map_or_else(
                    || "-".to_owned(),
                    |h| h.chars().filter(|c| ('!'..='~').contains(c)).collect()
                ),
            env!("CARGO_PKG_VERSION")
        )]
    );
}

#[tokio::test]
async fn a_queued_row_is_the_record_java_reads() {
    let app = App::new("rust_row").await;
    let admin = app.token("admin", Role::Admin).await;
    app.configure(&admin, "SYSLOG_UDP", "127.0.0.1:9", "LOW")
        .await;
    fixtures::execute(&app.db, "delete from t_outbox_message")
        .await
        .expect("emptied");
    let id = store::queue(&app.db, &kev("CVE-2026-0002"), app.state.clock.now())
        .await
        .expect("queued")
        .expect("exported");
    let row = &app.siem_rows().await[0];
    assert_eq!(
        row.payload,
        format!(
            r#"{{"eventType":"CRITICAL_KEV_DETECTED","timestamp":1790416800000,"message":null,"extensions":{{"cs3Label":"Identifier","cs3":"CVE-2026-0002"}},"cefSeverity":10,"message_id":"{id}"}}"#
        )
    );
    assert_eq!(
        serde_json::from_str::<QueuedEvent>(&row.payload)
            .expect("read")
            .cef_severity,
        Some(10)
    );
}

#[tokio::test]
async fn a_collector_that_is_down_gets_the_event_later() {
    let app = App::new("retry").await;
    let admin = app.token("admin", Role::Admin).await;
    let port = closed_port().await;
    app.configure(&admin, "SYSLOG_TCP", &format!("127.0.0.1:{port}"), "LOW")
        .await;
    fixtures::execute(&app.db, "delete from t_outbox_message")
        .await
        .expect("emptied");
    store::queue(&app.db, &kev("CVE-2026-0004"), app.state.clock.now())
        .await
        .expect("queued");
    let syslog = SyslogSender::new();

    let outcomes = app.relay(&syslog).await;
    let (id, failed) = &outcomes[0];
    match failed {
        Err(Undelivered::Failed { kind, message }) => {
            assert_eq!(*kind, "OutboundFailureException");
            assert!(message.contains("unreachable"), "{message}");
        }
        other => panic!("a failure to retry was expected, not {other:?}"),
    }

    let collector = TcpListener::bind((LOOPBACK, port))
        .await
        .expect("the collector is back");
    let frame = tokio::spawn(async move {
        let (mut stream, _) = collector.accept().await.expect("accept");
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.expect("read");
        String::from_utf8(bytes).expect("UTF-8")
    });
    assert!(
        app.relay(&syslog)
            .await
            .iter()
            .all(|(_, outcome)| outcome.is_ok())
    );
    let frame = frame.await.expect("joined");
    let (length, message) = frame.split_once(' ').expect("octet-counted");
    assert_eq!(length.parse::<usize>().expect("a length"), message.len());
    assert!(message.starts_with("<82>1 "), "{message}");
    assert!(message.contains(&format!("externalId={id}")) && message.contains("cs3=CVE-2026-0004"));
}

#[tokio::test]
async fn an_export_switched_off_after_an_event_was_queued_abandons_it_saying_why() {
    let app = App::new("gone").await;
    let admin = app.token("admin", Role::Admin).await;
    app.configure(&admin, "SYSLOG_UDP", "127.0.0.1:9", "LOW")
        .await;
    fixtures::execute(&app.db, "delete from t_outbox_message")
        .await
        .expect("emptied");
    store::queue(&app.db, &kev("CVE-2026-0006"), app.state.clock.now())
        .await
        .expect("queued");
    let (status, _) = app
        .save(&admin, json!({"enabled": false, "protocol": "SYSLOG_UDP", "endpoint": "127.0.0.1:9", "minSeverity": "LOW"}))
        .await;
    assert_eq!(status, StatusCode::OK);

    let outcomes = app.relay(&SyslogSender::new()).await;
    assert_eq!(outcomes.len(), 1);
    match &outcomes[0].1 {
        Err(Undelivered::Gone(reason)) => assert!(reason.contains("switched off"), "{reason}"),
        other => panic!("gone was expected, not {other:?}"),
    }
}

#[tokio::test]
async fn switching_off_tells_the_collector_at_once_whatever_the_threshold() {
    let app = App::new("stop").await;
    let admin = app.token("admin", Role::Admin).await;
    let (collector, port) = udp().await;
    let endpoint = format!("127.0.0.1:{port}");
    // CRITICAL: the notice is 7, and a threshold must not swallow the message explaining the silence.
    app.configure(&admin, "SYSLOG_UDP", &endpoint, "CRITICAL")
        .await;
    assert!(
        received(&collector, Duration::from_millis(300))
            .await
            .is_empty()
    );
    fixtures::execute(&app.db, "delete from t_outbox_message")
        .await
        .expect("emptied");

    let (status, _) = app
        .save(&admin, json!({"enabled": false, "protocol": "SYSLOG_UDP", "endpoint": endpoint, "minSeverity": "CRITICAL"}))
        .await;
    assert_eq!(status, StatusCode::OK);

    // Synchronous: no relay turn, and nothing left in the outbox to deliver it later.
    let got = received(&collector, Duration::from_secs(3)).await;
    assert_eq!(got.len(), 1, "{got:?}");
    for part in [
        " VECTI-SEC-028 - CEF:0|Vectispire|ASPM|",
        "SIEM export switched off or redirected",
        "suser=admin",
        "switched off: no further events",
    ] {
        assert!(got[0].contains(part), "{part}: {}", got[0]);
    }
    assert!(app.siem_rows().await.is_empty());
    let entry = app.last_siem_audit().await;
    assert!(
        entry.contains("enabled=false") && entry.contains("stop notice delivered"),
        "{entry}"
    );
}

#[tokio::test]
async fn pointing_the_export_elsewhere_tells_the_collector_left_behind_without_naming_the_new_one()
{
    let app = App::new("redirect").await;
    let admin = app.token("admin", Role::Admin).await;
    let (left, left_port) = udp().await;
    let (next, next_port) = udp().await;
    app.configure(
        &admin,
        "SYSLOG_UDP",
        &format!("127.0.0.1:{left_port}"),
        "CRITICAL",
    )
    .await;

    let (status, _) = app
        .save(&admin, json!({"enabled": true, "protocol": "SYSLOG_UDP", "endpoint": format!("127.0.0.1:{next_port}"),
                             "minSeverity": "CRITICAL"}))
        .await;
    assert_eq!(status, StatusCode::OK);
    let got = received(&left, Duration::from_secs(3)).await;
    assert_eq!(got.len(), 1);
    assert!(
        got[0].contains(" VECTI-SEC-028 - ") && got[0].contains("pointed at another collector")
    );
    assert!(!got[0].contains(&next_port.to_string()), "{}", got[0]);
    assert!(received(&next, Duration::from_millis(300)).await.is_empty());

    // A save that keeps the destination — a new threshold — leaves nobody.
    app.save(&admin, json!({"enabled": true, "protocol": "SYSLOG_UDP", "endpoint": format!("127.0.0.1:{next_port}"),
                            "minSeverity": "HIGH"}))
        .await;
    assert!(
        received(&next, Duration::from_millis(500))
            .await
            .iter()
            .all(|m| !m.contains("VECTI-SEC-028"))
    );
}

#[tokio::test]
async fn a_collector_that_cannot_be_told_does_not_keep_the_export_on() {
    let app = App::new("stop_unreachable").await;
    let admin = app.token("admin", Role::Admin).await;
    let port = closed_port().await;
    app.configure(&admin, "SYSLOG_TCP", &format!("127.0.0.1:{port}"), "HIGH")
        .await;
    let (status, _) = app
        .save(&admin, json!({"enabled": false, "protocol": "SYSLOG_TCP", "endpoint": format!("127.0.0.1:{port}"),
                             "minSeverity": "HIGH"}))
        .await;
    assert_eq!(status, StatusCode::OK);
    let entry = app.last_siem_audit().await;
    assert!(
        entry.contains("enabled=false") && entry.contains("stop notice NOT delivered"),
        "{entry}"
    );
}

// ---- SiemTransportsRoutesTest ----

#[tokio::test]
async fn a_disabled_transport_is_neither_configured_nor_tested_and_nothing_is_sent() {
    let app = App::new("disabled").await;
    let admin = app.token("admin", Role::Admin).await;
    app.configure(&admin, "SYSLOG_TCP", "127.0.0.1:9", "LOW")
        .await;
    let before = store::config(&app.db).await.expect("read");
    app.switch("siem.syslog_udp", false).await;
    let (collector, port) = udp().await;
    let endpoint = format!("127.0.0.1:{port}");

    let (status, problem) = app
        .save(&admin, json!({"enabled": true, "protocol": "SYSLOG_UDP", "endpoint": endpoint, "minSeverity": "LOW"}))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(problem["code"], "conflict");
    assert!(
        problem["detail"]
            .as_str()
            .unwrap()
            .contains("\"siem.syslog_udp\" is disabled"),
        "{problem}"
    );
    // Before the form's other words: the endpoint would be refused too, and correcting it would not help.
    let (status, _) = app
        .save(&admin, json!({"enabled": true, "protocol": "SYSLOG_UDP", "endpoint": "https://collector.example.com/e"}))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        store::config(&app.db).await.expect("read"),
        before,
        "nothing written"
    );

    let (status, _) = app
        .test(
            &admin,
            json!({"protocol": "SYSLOG_UDP", "endpoint": endpoint}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(
        received(&collector, Duration::from_millis(500))
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn a_disabled_export_is_saved_over_a_disabled_transport() {
    let app = App::new("disabled_export").await;
    let admin = app.token("admin", Role::Admin).await;
    app.switch("siem.syslog_udp", false).await;
    let body = |enabled: bool| json!({"enabled": enabled, "protocol": "SYSLOG_UDP", "endpoint": "127.0.0.1:9", "minSeverity": "LOW"});

    let (status, view) = app.save(&admin, body(false)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        (view["enabled"].clone(), view["protocol"].clone()),
        (json!(false), json!("SYSLOG_UDP"))
    );
    // No protocol on the form: the stored one is tested, and it is off.
    assert_eq!(
        app.test(&admin, json!({"endpoint": "127.0.0.1:9"})).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(app.save(&admin, body(true)).await.0, StatusCode::CONFLICT);
    app.switch("siem.syslog_udp", true).await;
    assert_eq!(app.save(&admin, body(true)).await.0, StatusCode::OK);
}

#[tokio::test]
async fn an_event_over_a_transport_switched_off_by_hand_is_held_and_leaves_once_it_is_on() {
    let app = App::new("held").await;
    let admin = app.token("admin", Role::Admin).await;
    let (collector, port) = udp().await;
    app.configure(&admin, "SYSLOG_UDP", &format!("127.0.0.1:{port}"), "LOW")
        .await;
    fixtures::execute(&app.db, "delete from t_outbox_message")
        .await
        .expect("emptied");
    store::queue(&app.db, &kev("CVE-2026-0101"), app.state.clock.now())
        .await
        .expect("queued");
    // Past the registry, as a row written by SQL would be.
    app.switch("siem.syslog_udp", false).await;
    let syslog = SyslogSender::new();

    let outcomes = app.relay(&syslog).await;
    match &outcomes[0].1 {
        Err(Undelivered::Held(reason)) => {
            assert!(
                reason.contains("siem.syslog_udp")
                    && reason.contains("is disabled")
                    && reason.contains("waits"),
                "{reason}"
            );
        }
        other => panic!("held was expected, not {other:?}"),
    }
    assert!(
        received(&collector, Duration::from_millis(500))
            .await
            .is_empty()
    );

    app.switch("siem.syslog_udp", true).await;
    assert!(
        app.relay(&syslog)
            .await
            .iter()
            .all(|(_, outcome)| outcome.is_ok())
    );
    let got = received(&collector, Duration::from_secs(3)).await;
    assert_eq!(got.len(), 1);
    assert!(got[0].contains("cs3=CVE-2026-0101"));
}

#[tokio::test]
async fn the_stop_notice_is_not_sent_over_a_transport_switched_off_by_hand() {
    let app = App::new("stop_disabled").await;
    let admin = app.token("admin", Role::Admin).await;
    let (collector, port) = udp().await;
    let endpoint = format!("127.0.0.1:{port}");
    app.configure(&admin, "SYSLOG_UDP", &endpoint, "LOW").await;
    app.switch("siem.syslog_udp", false).await;

    let (status, _) = app
        .save(&admin, json!({"enabled": false, "protocol": "SYSLOG_UDP", "endpoint": endpoint, "minSeverity": "LOW"}))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        received(&collector, Duration::from_millis(500))
            .await
            .is_empty()
    );
    let entry = app.last_siem_audit().await;
    assert!(
        entry.contains("enabled=false")
            && entry.contains("stop notice NOT sent to the previous collector: its transport siem.syslog_udp is disabled"),
        "{entry}"
    );
}

// ---- the authorization header at delivery ----

/// A webhook collector on loopback recording the requests it is sent.
async fn webhook_collector() -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = TcpListener::bind((LOOPBACK, 0)).await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorded = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let recorded = Arc::clone(&recorded);
            tokio::spawn(async move {
                let mut bytes = Vec::new();
                let mut chunk = [0_u8; 4096];
                while let Ok(read) = stream.read(&mut chunk).await {
                    if read == 0 {
                        break;
                    }
                    bytes.extend_from_slice(&chunk[..read]);
                    let text = String::from_utf8_lossy(&bytes);
                    if text.contains("\r\n\r\n") && text.ends_with('}') {
                        break;
                    }
                }
                recorded
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&bytes).into_owned());
                let _ = tokio::io::AsyncWriteExt::write_all(
                    &mut stream,
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            });
        }
    });
    (port, seen)
}

#[tokio::test]
async fn the_header_goes_with_a_webhook_and_an_unreadable_one_holds_the_event() {
    let app = App::new("webhook_header").await;
    let admin = app.token("admin", Role::Admin).await;
    let (port, seen) = webhook_collector().await;
    app.allow_private(true).await;
    let (status, _) = app
        .save(&admin, json!({"enabled": true, "protocol": "WEBHOOK", "endpoint": format!("http://127.0.0.1:{port}/cef"),
                             "authHeader": "Bearer collector-token", "minSeverity": "LOW"}))
        .await;
    assert_eq!(status, StatusCode::OK);
    let syslog = SyslogSender::new();
    assert!(
        app.relay(&syslog)
            .await
            .iter()
            .all(|(_, outcome)| outcome.is_ok())
    );
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 1);
    assert!(
        requests[0]
            .to_lowercase()
            .contains("authorization: bearer collector-token"),
        "{}",
        requests[0]
    );
    assert!(
        requests[0].contains(r#"{"cef":"CEF:0|Vectispire|ASPM|"#),
        "{}",
        requests[0]
    );

    // Sealed under a key this installation no longer holds: neither the ciphertext nor the event leaves.
    let foreign = vectispire_crypto::Keyring::from(key(9))
        .seal("Bearer collector-token", &Context::siem_auth_header())
        .expect("sealed");
    fixtures::execute(
        &app.db,
        &format!("update t_siem_config set auth_header = '{foreign}'"),
    )
    .await
    .expect("rewritten");
    store::queue(&app.db, &kev("CVE-2026-0201"), app.state.clock.now())
        .await
        .expect("queued");
    let outcomes = app.relay(&syslog).await;
    assert!(
        outcomes.iter().all(|(_, outcome)| matches!(outcome, Err(Undelivered::Held(reason)) if reason.contains("cannot be decrypted"))),
        "{outcomes:?}"
    );
    assert_eq!(seen.lock().unwrap().len(), 1, "nothing more was posted");

    // Stored in the clear — as Java left a header from before V32, and as a hand on the database writes one
    // without the key: held like a ciphertext no key opens, never sent to the collector.
    fixtures::execute(
        &app.db,
        "update t_siem_config set auth_header = 'Bearer planted'",
    )
    .await
    .expect("rewritten");
    let outcomes = app.relay(&syslog).await;
    assert!(
        !outcomes.is_empty()
            && outcomes
                .iter()
                .all(|(_, outcome)| matches!(outcome, Err(Undelivered::Held(_)))),
        "{outcomes:?}"
    );
    let requests = seen.lock().unwrap().clone();
    assert_eq!(requests.len(), 1, "nothing more was posted");
    assert!(
        requests
            .iter()
            .all(|request| !request.to_lowercase().contains("bearer planted"))
    );
}

// ---- the backlog's own event ----

#[tokio::test]
async fn a_new_high_secret_is_announced_once_with_its_rule_and_never_its_description() {
    use std::collections::{BTreeMap, BTreeSet};
    use vectispire_domain::issue::{FindingType, Severity};
    use vectispire_domain::observation::{Observation, ObservedFinding};
    use vectispire_domain::target::ScanTarget;
    use vectispire_kernel::ids::RepositoryId;
    use vectispire_storage::backlog;
    use vectispire_storage::fixtures::PendingScan;

    let app = App::new("leak").await;
    let admin = app.token("admin", Role::Admin).await;
    app.configure(&admin, "SYSLOG_UDP", "127.0.0.1:9", "HIGH")
        .await;
    fixtures::execute(&app.db, "delete from t_outbox_message")
        .await
        .expect("emptied");
    let repository = fixtures::repository(&app.db, "https://example.invalid/leak.git", "leak")
        .await
        .expect("repository");
    let target = ScanTarget::Repository(RepositoryId(repository));
    let scan_id = fixtures::pending_scan(
        &app.db,
        &PendingScan {
            repository: Some(repository),
            container: None,
            required_label: None,
            created_at: app.state.clock.now(),
            not_before: None,
        },
    )
    .await
    .expect("scan");
    let finding = ObservedFinding {
        kind: FindingType::Secret,
        source: "gitleaks".to_owned(),
        identifier: Some("aws-access-key".to_owned()),
        severity: Severity::High,
        package_name: None,
        package_version: None,
        purl: None,
        file_path: Some("config/prod.env".to_owned()),
        line: Some(3),
        direct_dependency: None,
        owasp_category: None,
        cwes: None,
        asvs_refs: None,
        epss_score: None,
        cvss_score: None,
        cvss_vector: None,
        fix_state: None,
        fix_versions: None,
        link: None,
        kev: false,
        description: Some("AKIA… the matched value".to_owned()),
        tool: None,
        tool_name: None,
        tool_version: None,
        suppressed_in_source: None,
    };
    let observation = Observation {
        scan_id,
        target,
        findings: vec![finding],
        scanned_types: BTreeSet::from([FindingType::Secret]),
        scanned_tools: BTreeSet::new(),
        descriptions: BTreeMap::new(),
    };
    let fold = backlog::fold(&app.db, &observation, app.state.clock.now())
        .await
        .expect("fold");
    let leaks: Vec<_> = fold.leaks().collect();
    assert_eq!(leaks.len(), 1);
    let event = secret_leak(leaks[0]);
    store::queue(&app.db, &event, app.state.clock.now())
        .await
        .expect("queued")
        .expect("at HIGH");
    let cef = event.to_cef_string(None);
    assert!(
        cef.contains(&format!(
            "msg=Secret matching rule aws-access-key found in config/prod.env (issue {})",
            leaks[0].id
        )),
        "{cef}"
    );
    assert!(
        cef.contains(&format!("cs1=repository {repository}")) && cef.contains("cs3=aws-access-key"),
        "{cef}"
    );
    assert!(!cef.contains("AKIA"), "{cef}");
    assert_eq!(
        cef.split("|8|").count(),
        2,
        "at its type's severity, 8: {cef}"
    );
}
