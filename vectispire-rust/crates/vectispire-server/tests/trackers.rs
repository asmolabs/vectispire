//! The integrations' registry and the tracker's outbound side against a real server (`VECTISPIRE_TEST_DB_URL`,
//! MySQL or PostgreSQL) and a tracker on a socket of 127.0.0.1 — Java's `IntegrationsControllerTest`,
//! `TicketingControllerTest`, `IssueTicketAttachTest`, `TicketSweepServiceTest`, `TrackerTokenStateTest` and
//! `MaintenanceJobsTest`'s sweep, carried: each refusal on the guard it names, the requests a tracker gets,
//! the claim, the reference written once, the close of what Vectispire opened only, the suspension, the token's
//! refusal announced once, and the composition the binary starts. Fails without the URL.

#![expect(clippy::expect_used, clippy::too_many_lines)]

mod common;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use common::{Answer, FakeServer};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::SocketAddr;
use tower::ServiceExt as _;
use vectispire_crypto::{Context, EncryptionKey};
use vectispire_domain::role::Role;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_server::clock::Clock;
use vectispire_server::{AppState, router};
use vectispire_storage::fixtures::{self, BacklogIssue};
use vectispire_storage::{Database, settings, users};

const PASSWORD: &str = "a long enough passphrase";
const TOKEN: &str = "glpat-sweep-token";

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

fn key() -> EncryptionKey {
    EncryptionKey::derive("AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=").expect("key")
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
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_trackers_{name}"))
            .await
            .expect("a fresh database");
        settings::put(&db, "target_visibility", "assigned")
            .await
            .expect("visibility");
        let state = AppState::new(db.clone(), Clock::fixed(now()), vec![key()]).expect("state");
        let router = router(state.clone(), None)
            .layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        Self { router, db, state }
    }

    async fn signed_in(&self, name: &str, role: Role) -> (i64, String) {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        let id = users::insert(&self.db, name, None, role, &hash, false, now())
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
        (id, body["token"].as_str().expect("token").to_owned())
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
            .header(header::USER_AGENT, "trackers-test");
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

    async fn repository(&self, url: &str) -> i64 {
        fixtures::repository(&self.db, url, "")
            .await
            .expect("repository")
    }

    async fn issue(&self, repository: i64, fingerprint: &str, severity: &str) -> i64 {
        fixtures::backlog_issue(
            &self.db,
            &BacklogIssue {
                repository: Some(repository),
                container: None,
                fingerprint,
                kind: "vulnerability",
                severity: Some(severity),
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
        .expect("issue")
    }

    async fn text(&self, sql: &str) -> String {
        fixtures::texts(&self.db, sql)
            .await
            .expect("query")
            .pop()
            .unwrap_or_default()
    }

    /// An internal row of `t_setting`, `""` without one.
    async fn setting(&self, key: &str) -> String {
        settings::get(&self.db, key)
            .await
            .expect("setting")
            .unwrap_or_default()
    }

    async fn count(&self, sql: &str) -> i64 {
        fixtures::scalar(&self.db, sql).await.expect("count")
    }

    async fn audited(&self, operation: &str) -> Vec<String> {
        fixtures::texts(
            &self.db,
            &format!(
                "select description from t_audit_log where operation_type = '{operation}' order by timestamp, id"
            ),
        )
        .await
        .expect("audit")
    }

    /// GitLab at `origin`, project `group/proj`, the token sealed as the settings route seals it.
    async fn gitlab(&self, origin: &str) {
        for (key, value) in [
            ("ticket_provider", "gitlab".to_owned()),
            ("ticket_base_url", format!("{origin}/")),
            ("ticket_project", "group/proj".to_owned()),
            (
                "ticket_token",
                vectispire_crypto::Keyring::from(key())
                    .seal(TOKEN, &Context::ticket_token())
                    .expect("seal"),
            ),
        ] {
            settings::put(&self.db, key, &value).await.expect("setting");
        }
    }

    async fn switch(&self, integration: &str, enabled: bool) {
        fixtures::execute(
            &self.db,
            &format!(
                "update t_integration set enabled = {} where integration_key = '{integration}'",
                if enabled { "true" } else { "false" }
            ),
        )
        .await
        .expect("switch");
    }
}

/// GitLab: a creation answered with iid 12, a close answered, the token's description with an expiry.
fn gitlab_answers(seen: &common::Seen) -> Answer {
    match (seen.method.as_str(), seen.target.as_str()) {
        ("POST", "/api/v4/projects/group%2Fproj/issues") => Answer::json(
            201,
            json!({"iid": 12, "web_url": "https://gitlab.example/group/proj/-/issues/12"}),
        ),
        ("PUT", "/api/v4/projects/group%2Fproj/issues/12") => {
            Answer::json(200, json!({"state": "closed"}))
        }
        ("GET", "/api/v4/personal_access_tokens/self") => {
            Answer::json(200, json!({"expires_at": "2026-06-10", "active": true}))
        }
        _ => Answer::json(404, json!({"message": "404 Not found"})),
    }
}

// ------------------------------------------------------------------------------------- the registry

#[tokio::test]
async fn the_registry_is_read_by_everyone_and_switched_by_the_governor_alone() {
    let app = App::new("registry").await;
    let (_, user) = app.signed_in("user", Role::User).await;
    let (_, admin) = app.signed_in("admin", Role::Admin).await;
    let (_, governor) = app.signed_in("governor", Role::Superuser).await;

    let (status, body) = app
        .call(Method::GET, "/api/v1/integrations", Some(&user), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let keys: Vec<&str> = body
        .as_array()
        .expect("list")
        .iter()
        .filter_map(|i| i["key"].as_str())
        .collect();
    assert_eq!(keys.len(), 17);
    assert_eq!(keys[0], "forge.github");
    assert_eq!(keys[16], "tracker.servicenow");

    // A role marker short of the governor's: refused, audited ACCESS_DENIED.
    let (status, _) = app
        .call(
            Method::PUT,
            "/api/v1/integrations/forge.gitlab/enabled",
            Some(&admin),
            Some(json!({"enabled": false})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = app
        .call(
            Method::PUT,
            "/api/v1/integrations/forge.bitbucket/enabled",
            Some(&governor),
            Some(json!({"enabled": false})),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["detail"], "Integration not found.");
    let (status, body) = app
        .call(
            Method::PUT,
            "/api/v1/integrations/forge.gitlab/enabled",
            Some(&governor),
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["detail"], "Say whether the integration is enabled.");

    let (status, body) = app
        .call(
            Method::PUT,
            "/api/v1/integrations/forge.gitlab/enabled",
            Some(&governor),
            Some(json!({"enabled": false})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], false);
    assert_eq!(body["updatedBy"], "governor");
    // The same state again changes and records nothing.
    let (status, _) = app
        .call(
            Method::PUT,
            "/api/v1/integrations/forge.gitlab/enabled",
            Some(&governor),
            Some(json!({"enabled": false})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        app.audited("INTEGRATION_ENABLED_CHANGED").await,
        vec!["Integration \"forge.gitlab\" disabled: the installation no longer talks to it; what uses it is kept.".to_owned()]
    );

    // Who switched it is governance's trail: an ordinary account reads what is on, not who decided.
    let (_, body) = app
        .call(Method::GET, "/api/v1/integrations", Some(&user), None)
        .await;
    let gitlab = body
        .as_array()
        .expect("list")
        .iter()
        .find(|i| i["key"] == "forge.gitlab")
        .cloned()
        .expect("gitlab");
    assert_eq!(gitlab["enabled"], false);
    assert!(gitlab["updatedAt"].is_string());
    assert!(gitlab["updatedBy"].is_null());
    let (_, body) = app
        .call(Method::GET, "/api/v1/integrations", Some(&admin), None)
        .await;
    let gitlab = body
        .as_array()
        .expect("list")
        .iter()
        .find(|i| i["key"] == "forge.gitlab")
        .cloned()
        .expect("gitlab");
    assert_eq!(gitlab["updatedBy"], "governor");
}

#[tokio::test]
async fn what_a_configuration_uses_is_not_switched_off() {
    let app = App::new("in_use").await;
    let (_, governor) = app.signed_in("governor", Role::Superuser).await;
    settings::put(
        &app.db,
        "notification_slack_url",
        "https://hooks.slack.example/T/B/x",
    )
    .await
    .expect("slack");
    let (status, body) = app
        .call(
            Method::PUT,
            "/api/v1/integrations/notification.slack/enabled",
            Some(&governor),
            Some(json!({"enabled": false})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "integration-in-use");
    assert_eq!(body["integration"], "notification.slack");
    assert!(
        body["detail"]
            .as_str()
            .expect("detail")
            .contains("the Slack URL is set")
    );
    assert!(app.audited("INTEGRATION_ENABLED_CHANGED").await.is_empty());
    assert_eq!(
        app.count("select count(*) from t_integration where integration_key = 'notification.slack' and enabled = true").await,
        1
    );

    // An emptied channel is free to go.
    settings::put(&app.db, "notification_slack_url", "")
        .await
        .expect("slack");
    let (status, _) = app
        .call(
            Method::PUT,
            "/api/v1/integrations/notification.slack/enabled",
            Some(&governor),
            Some(json!({"enabled": false})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // The SIEM export's transport while the export is on.
    fixtures::execute(&app.db, "insert into t_siem_config (id, enabled, protocol, endpoint, min_severity) values (1, true, 'SYSLOG_TCP', 'siem.example:514', 1)")
        .await
        .expect("siem");
    let (status, body) = app
        .call(
            Method::PUT,
            "/api/v1/integrations/siem.syslog_tcp/enabled",
            Some(&governor),
            Some(json!({"enabled": false})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (status, _) = app
        .call(
            Method::PUT,
            "/api/v1/integrations/siem.syslog_udp/enabled",
            Some(&governor),
            Some(json!({"enabled": false})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
}

// ------------------------------------------------------------------------------- the issue's tickets

#[tokio::test]
async fn a_link_is_refused_on_the_guard_it_names_and_recorded_otherwise() {
    let app = App::new("links").await;
    let (user_id, user) = app.signed_in("user", Role::Developer).await;
    let (_, auditor) = app.signed_in("auditor", Role::Auditor).await;
    let seen = app.repository("https://git.example.com/seen.git").await;
    let hidden = app.repository("https://git.example.com/hidden.git").await;
    fixtures::grant(&app.db, Some(user_id), None, "repository", seen)
        .await
        .expect("grant");
    let issue = app.issue(seen, &"a".repeat(64), "high").await;
    let elsewhere = app.issue(hidden, &"b".repeat(64), "high").await;
    let link = json!({"provider": "jira", "ticketKey": "SEC-1", "ticketUrl": "https://jira.example/browse/SEC-1"});

    // Hidden is absent, whatever the body holds.
    let (status, body) = app
        .call(
            Method::POST,
            &format!("/api/v1/issues/{elsewhere}/tickets"),
            Some(&user),
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["detail"], "Issue not found.");
    let (status, _) = app
        .call(
            Method::GET,
            &format!("/api/v1/issues/{elsewhere}/tickets"),
            Some(&user),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // A role that causes nothing.
    let (status, _) = app
        .call(
            Method::POST,
            &format!("/api/v1/issues/{issue}/tickets"),
            Some(&auditor),
            Some(link.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = app
        .call(
            Method::POST,
            &format!("/api/v1/issues/{issue}/tickets"),
            Some(&user),
            Some(json!({"provider": "jira"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["detail"], "Provider, ticket key and URL are required.");
    let (status, body) = app
        .call(
            Method::POST,
            &format!("/api/v1/issues/{issue}/tickets"),
            Some(&user),
            Some(json!({"provider": "bugzilla", "ticketKey": "1", "ticketUrl": "https://b/1"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body["detail"],
        "Unknown ticketing provider \"bugzilla\". Expected one of: jira, github, gitlab."
    );
    // A suspended tracker, before the key and the URL are judged.
    app.switch("tracker.jira", false).await;
    let (status, body) = app
        .call(
            Method::POST,
            &format!("/api/v1/issues/{issue}/tickets"),
            Some(&user),
            Some(json!({"provider": "jira", "ticketKey": " ", "ticketUrl": "https://jira/1"})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "integration-disabled");
    assert_eq!(body["integration"], "tracker.jira");
    app.switch("tracker.jira", true).await;
    // A URL the screen would render as a script the reader runs by clicking.
    let (status, body) = app
        .call(
            Method::POST,
            &format!("/api/v1/issues/{issue}/tickets"),
            Some(&user),
            Some(json!({"provider": "jira", "ticketKey": "SEC-1", "ticketUrl": "javascript:alert(document.cookie)"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        body["detail"],
        "The ticket URL must be an http or https address."
    );
    assert!(app.audited("TICKET_LINKED").await.is_empty());

    let (status, body) = app
        .call(
            Method::POST,
            &format!("/api/v1/issues/{issue}/tickets"),
            Some(&user),
            Some(link),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["provider"], "JIRA");
    assert_eq!(body["status"], "OPEN");
    assert_eq!(
        app.audited("TICKET_LINKED").await,
        vec!["Linked Jira Software ticket: SEC-1".to_owned()]
    );
    let (status, body) = app
        .call(
            Method::GET,
            &format!("/api/v1/issues/{issue}/tickets"),
            Some(&user),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body[0]["ticketKey"], "SEC-1");
}

#[tokio::test]
async fn a_person_attaches_a_reference_the_tracker_issues() {
    let app = App::new("attach").await;
    let (user_id, user) = app.signed_in("user", Role::Developer).await;
    let seen = app.repository("https://git.example.com/seen.git").await;
    let hidden = app.repository("https://git.example.com/hidden.git").await;
    fixtures::grant(&app.db, Some(user_id), None, "repository", seen)
        .await
        .expect("grant");
    let issue = app.issue(seen, &"a".repeat(64), "high").await;
    let elsewhere = app.issue(hidden, &"b".repeat(64), "high").await;
    app.gitlab("https://gitlab.example").await;

    let (status, _) = app
        .call(
            Method::PUT,
            &format!("/api/v1/issues/{elsewhere}/ticket"),
            Some(&user),
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = app
        .call(
            Method::PUT,
            &format!("/api/v1/issues/{issue}/ticket"),
            Some(&user),
            Some(json!({"reference": "  "})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["detail"], "A ticket reference is required.");
    let (status, body) = app
        .call(
            Method::PUT,
            &format!("/api/v1/issues/{issue}/ticket"),
            Some(&user),
            Some(json!({"reference": "SEC-1"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["detail"], "\"SEC-1\" is not a gitlab reference.");
    app.switch("tracker.gitlab", false).await;
    let (status, body) = app
        .call(
            Method::PUT,
            &format!("/api/v1/issues/{issue}/ticket"),
            Some(&user),
            Some(json!({"reference": "#5"})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["integration"], "tracker.gitlab");
    app.switch("tracker.gitlab", true).await;
    let (status, body) = app
        .call(
            Method::PUT,
            &format!("/api/v1/issues/{issue}/ticket"),
            Some(&user),
            Some(json!({"reference": "#5", "url": "javascript:alert(document.cookie)"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        body["detail"],
        "The ticket URL must be an http or https address."
    );

    let (status, body) = app
        .call(
            Method::PUT,
            &format!("/api/v1/issues/{issue}/ticket"),
            Some(&user),
            Some(
                json!({"reference": " #5 ", "url": "https://gitlab.example/group/proj/-/issues/5"}),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ticketRef"], "#5");
    assert_eq!(
        app.text(&format!(
            "select ticket_attached_by from t_issue where id = {issue}"
        ))
        .await,
        "user"
    );
    let (status, _) = app
        .call(
            Method::PUT,
            &format!("/api/v1/issues/{issue}/ticket"),
            Some(&user),
            Some(json!({"reference": "6"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        app.audited("ISSUE_TRIAGED").await,
        vec![
            "Ticket #5 attached".to_owned(),
            "Ticket reference changed from #5 to 6".to_owned()
        ]
    );
}

// ------------------------------------------------------------------------------------------ the sweep

#[tokio::test]
async fn the_sweep_opens_a_ticket_for_what_fails_the_gate_once_and_closes_it_once_resolved() {
    let app = App::new("sweep").await;
    let tracker = FakeServer::start(gitlab_answers).await;
    app.gitlab(&tracker.origin()).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    let high = app.issue(repository, &"a".repeat(64), "high").await;
    // Below the built-in policy's bar: no ticket, and no marker either.
    let low = app.issue(repository, &"b".repeat(64), "low").await;

    let swept = vectispire_server::tracker::sweep(&app.state).await;
    assert_eq!(swept.opened, 1);
    let requests = tracker.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert_eq!(requests[0].method, "POST");
    assert_eq!(requests[0].target, "/api/v4/projects/group%2Fproj/issues");
    assert_eq!(requests[0].header("private-token"), Some(TOKEN));
    let sent: Value = serde_json::from_str(&requests[0].body).expect("json");
    assert!(
        sent["title"]
            .as_str()
            .expect("title")
            .starts_with("[Vectispire][HIGH] CVE-2026-1 — openssl ("),
        "{sent}"
    );
    assert!(
        sent["description"]
            .as_str()
            .expect("body")
            .contains("- Exploitation probability (EPSS): 6.3%")
    );
    assert_eq!(sent["labels"], "vectispire,security");
    assert_eq!(
        app.text(&format!("select ticket_ref from t_issue where id = {high}"))
            .await,
        "#12"
    );
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_issue where id = {low} and ticket_ref is null"
        ))
        .await,
        1
    );
    assert_eq!(
        app.audited("TICKET_CREATED").await,
        vec!["Ticket #12 opened for CVE-2026-1 (the application's default policy)".to_owned()]
    );

    // The reference is the deduplication key: a second pass opens nothing.
    assert_eq!(
        vectispire_server::tracker::sweep(&app.state).await.opened,
        0
    );
    assert_eq!(tracker.requests().len(), 1);

    // Resolved: closed on the tracker, marked, audited.
    fixtures::execute(
        &app.db,
        &format!("update t_issue set state = 'resolved' where id = {high}"),
    )
    .await
    .expect("resolve");
    let swept = vectispire_server::tracker::sweep(&app.state).await;
    assert_eq!(swept.closed, 1);
    let close = tracker.requests().pop().expect("close");
    assert_eq!(
        (close.method.as_str(), close.target.as_str()),
        ("PUT", "/api/v4/projects/group%2Fproj/issues/12")
    );
    assert_eq!(close.body, r#"{"state_event":"close"}"#);
    assert_eq!(
        app.text(&format!("select ticket_ref from t_issue where id = {high}"))
            .await,
        "CLOSED:#12"
    );
    assert_eq!(app.audited("TICKET_CLOSED").await.len(), 1);
}

#[tokio::test]
async fn a_ticket_a_person_attached_is_not_closed_with_the_integrations_token() {
    let app = App::new("person").await;
    let tracker = FakeServer::start(gitlab_answers).await;
    app.gitlab(&tracker.origin()).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    let issue = app.issue(repository, &"a".repeat(64), "high").await;
    fixtures::execute(
        &app.db,
        &format!("update t_issue set state = 'resolved', ticket_ref = '#12', ticket_attached_by = 'alice' where id = {issue}"),
    )
    .await
    .expect("attached");
    let swept = vectispire_server::tracker::sweep(&app.state).await;
    assert_eq!(swept, vectispire_server::tracker::Swept::default());
    assert!(tracker.requests().is_empty());
}

#[tokio::test]
async fn an_issue_claimed_by_another_instance_is_left_to_it() {
    let app = App::new("claim").await;
    let tracker = FakeServer::start(gitlab_answers).await;
    app.gitlab(&tracker.origin()).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    let issue = app.issue(repository, &"a".repeat(64), "high").await;
    // Another instance's live claim: the conditional update is what holds in a race.
    assert!(
        vectispire_storage::issue_tickets::claim(
            &app.db,
            issue,
            "another",
            now(),
            now() + Duration::minutes(5)
        )
        .await
        .expect("claim")
    );
    assert_eq!(
        vectispire_server::tracker::sweep(&app.state).await.opened,
        0
    );
    assert!(tracker.requests().is_empty());
}

#[tokio::test]
async fn a_suspended_tracker_is_sent_nothing() {
    let app = App::new("suspended").await;
    let tracker = FakeServer::start(gitlab_answers).await;
    app.gitlab(&tracker.origin()).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    app.issue(repository, &"a".repeat(64), "high").await;
    app.switch("tracker.gitlab", false).await;
    assert_eq!(
        vectispire_server::tracker::sweep(&app.state).await.opened,
        0
    );
    vectispire_server::tracker::check_token_if_due(&app.state).await;
    assert!(tracker.requests().is_empty());
}

#[tokio::test]
async fn a_pinned_tracker_ca_is_the_only_authority_its_calls_trust() {
    let app = App::new("pinned").await;
    // After the test authority's first valid day: a pinned CA is checked current at every use.
    app.state.clock.advance(Duration::days(191));
    let tracker = FakeServer::start_tls(gitlab_answers).await;
    app.gitlab(&tracker.secure_origin()).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    let issue = app.issue(repository, &"a".repeat(64), "high").await;
    let state = &app;
    let released = move || async move {
        state.count(&format!(
            "select count(*) from t_issue where id = {issue} and ticket_claimed_by is null and ticket_ref is null"
        ))
        .await
    };

    // The public roots do not hold the tracker's private CA, nor does another CA pinned in its place: the
    // handshake fails, nothing reaches the tracker, and the claim is given back for the next pass.
    for pinned in [None, Some(common::OTHER_CA)] {
        if let Some(pem) = pinned {
            settings::put(&app.db, "ticket_ca_pem", pem)
                .await
                .expect("ca");
        }
        assert_eq!(
            vectispire_server::tracker::sweep(&app.state).await.opened,
            0
        );
        assert!(tracker.requests().is_empty());
        assert_eq!(released().await, 1);
    }

    // A CA that has lapsed is not trusted even for its own server: nothing sent.
    settings::put(&app.db, "ticket_ca_pem", common::EXPIRED_CA)
        .await
        .expect("ca");
    assert_eq!(
        vectispire_server::tracker::sweep(&app.state).await.opened,
        0
    );
    assert!(tracker.requests().is_empty());
    assert_eq!(released().await, 1);

    // The tracker's own CA: the ticket is opened over TLS, the name verified.
    settings::put(&app.db, "ticket_ca_pem", common::CA)
        .await
        .expect("ca");
    assert_eq!(
        vectispire_server::tracker::sweep(&app.state).await.opened,
        1
    );
    let requests = tracker.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert_eq!(requests[0].header("private-token"), Some(TOKEN));
    assert_eq!(
        app.text(&format!(
            "select ticket_ref from t_issue where id = {issue}"
        ))
        .await,
        "#12"
    );
}

#[tokio::test]
async fn a_refused_token_is_recorded_and_announced_once() {
    let app = App::new("refused").await;
    let tracker =
        FakeServer::start(|_| Answer::json(401, json!({"message": "401 Unauthorized"}))).await;
    app.gitlab(&tracker.origin()).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    let issue = app.issue(repository, &"a".repeat(64), "high").await;

    assert_eq!(
        vectispire_server::tracker::sweep(&app.state).await.opened,
        0
    );
    assert!(
        app.setting("ticket_token_refused")
            .await
            .starts_with("401 ")
    );
    assert_eq!(app.setting("ticket_token_announced").await, "refused");
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_issue where id = {issue} and ticket_claimed_by is null"
        ))
        .await,
        1
    );
    // Said once: the next pass meets the same refusal and announces nothing more.
    vectispire_server::tracker::sweep(&app.state).await;
    assert_eq!(
        app.count("select count(*) from t_outbox_message where message_type = 'token_alert_audit'")
            .await,
        1
    );

    // The relay writes the entry, whose operation the SIEM hears.
    vectispire_server::relay::relay(&app.state, 20).await;
    let entries = app.audited("INTEGRATION_TOKEN_STOPPED").await;
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert!(
        entries[0]
            .starts_with("The tracker token (GitLab) is refused by the server (HTTP 401) since "),
        "{}",
        entries[0]
    );
}

#[tokio::test]
async fn a_saved_token_is_asked_about_at_once() {
    let app = App::new("token_check").await;
    let tracker = FakeServer::start(gitlab_answers).await;
    app.gitlab(&tracker.origin()).await;
    let (_, admin) = app.signed_in("admin", Role::Admin).await;
    let (status, body) = app
        .call(
            Method::PUT,
            "/api/v1/settings/ticket-token",
            Some(&admin),
            Some(json!({"token": "glpat-new"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["expiresAt"], "2026-06-10T00:00:00Z");
    assert_eq!(body["expirySource"], "reported");
    let asked = tracker.requests();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].target, "/api/v4/personal_access_tokens/self");
    assert_eq!(asked[0].header("private-token"), Some("glpat-new"));
    // Nine days ahead: within the fourteen, announced as expiring.
    assert_eq!(app.setting("ticket_token_announced").await, "expires_soon");
}

/// The composition, not the function: what `main` starts opens the ticket.
#[tokio::test]
async fn the_maintenance_the_binary_starts_opens_tickets() {
    let app = App::new("maintenance").await;
    let tracker = FakeServer::start(gitlab_answers).await;
    app.gitlab(&tracker.origin()).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    let issue = app.issue(repository, &"a".repeat(64), "high").await;
    let jobs = vectispire_server::maintenance::spawn(&app.state);
    let mut opened = false;
    for _ in 0..100 {
        if app
            .text(&format!(
                "select coalesce(ticket_ref, '') from t_issue where id = {issue}"
            ))
            .await
            == "#12"
        {
            opened = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    for job in jobs {
        job.handle.abort();
    }
    assert!(opened, "the started tasks never opened the ticket");
}

/// Sets the tracker as `provider` at `origin`, with `project` and an optional account.
async fn tracker(app: &App, provider: &str, origin: &str, project: &str, user: Option<&str>) {
    for (key, value) in [
        ("ticket_provider", provider.to_owned()),
        ("ticket_base_url", origin.to_owned()),
        ("ticket_project", project.to_owned()),
        ("ticket_user", user.unwrap_or_default().to_owned()),
        (
            "ticket_token",
            vectispire_crypto::Keyring::from(key())
                .seal(TOKEN, &Context::ticket_token())
                .expect("seal"),
        ),
    ] {
        settings::put(&app.db, key, &value).await.expect("setting");
    }
}

async fn open_then_resolve(app: &App) -> i64 {
    let repository = app.repository("https://git.example.com/a.git").await;
    let issue = app.issue(repository, &"a".repeat(64), "critical").await;
    assert_eq!(
        vectispire_server::tracker::sweep(&app.state).await.opened,
        1
    );
    fixtures::execute(
        &app.db,
        &format!("update t_issue set state = 'resolved' where id = {issue}"),
    )
    .await
    .expect("resolve");
    assert_eq!(
        vectispire_server::tracker::sweep(&app.state).await.closed,
        1
    );
    issue
}

#[tokio::test]
async fn jira_is_closed_by_the_transition_its_workflow_offers_to_a_done_status() {
    let app = App::new("jira").await;
    let jira = FakeServer::start(|seen| match (seen.method.as_str(), seen.target.as_str()) {
        ("POST", "/rest/api/3/issue") => Answer::json(201, json!({"key": "SEC-9"})),
        ("GET", "/rest/api/3/issue/SEC-9/transitions") => Answer::json(
            200,
            json!({"transitions": [
                {"id": "11", "to": {"statusCategory": {"key": "indeterminate"}}},
                {"id": "31", "to": {"statusCategory": {"key": "done"}}}
            ]}),
        ),
        ("POST", "/rest/api/3/issue/SEC-9/transitions") => Answer::json(200, json!({})),
        _ => Answer::json(404, json!({})),
    })
    .await;
    tracker(&app, "jira", &jira.origin(), "SEC", Some("svc@corp")).await;
    let issue = open_then_resolve(&app).await;
    let requests = jira.requests();
    assert_eq!(requests.len(), 3, "{requests:?}");
    use base64::Engine as _;
    let basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("svc@corp:{TOKEN}"))
    );
    assert!(
        requests
            .iter()
            .all(|r| r.header("authorization") == Some(basic.as_str()))
    );
    let created: Value = serde_json::from_str(&requests[0].body).expect("json");
    assert_eq!(created["fields"]["project"]["key"], "SEC");
    assert_eq!(created["fields"]["issuetype"]["name"], "Bug");
    assert_eq!(created["fields"]["description"]["type"], "doc");
    assert_eq!(requests[2].body, r#"{"transition":{"id":"31"}}"#);
    assert_eq!(
        app.text(&format!(
            "select ticket_ref from t_issue where id = {issue}"
        ))
        .await,
        "CLOSED:SEC-9"
    );
}

#[tokio::test]
async fn jira_opens_critical_and_high_once_ignores_medium_and_low_and_closes_when_resolved() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let app = App::new("jira_severities").await;
    let next_id = AtomicUsize::new(10);
    let jira = FakeServer::start(
        move |seen| match (seen.method.as_str(), seen.target.as_str()) {
            ("POST", "/rest/api/3/issue") => {
                let id = next_id.fetch_add(1, Ordering::SeqCst);
                Answer::json(201, json!({"key": format!("SEC-{id}")}))
            }
            ("GET", path)
                if path.starts_with("/rest/api/3/issue/SEC-") && path.ends_with("/transitions") =>
            {
                Answer::json(
                    200,
                    json!({"transitions": [
                        {"id": "11", "to": {"statusCategory": {"key": "indeterminate"}}},
                        {"id": "31", "to": {"statusCategory": {"key": "done"}}}
                    ]}),
                )
            }
            ("POST", path)
                if path.starts_with("/rest/api/3/issue/SEC-") && path.ends_with("/transitions") =>
            {
                Answer::json(200, json!({}))
            }
            _ => Answer::json(404, json!({})),
        },
    )
    .await;
    tracker(&app, "jira", &jira.origin(), "SEC", Some("svc@corp")).await;
    let repository = app.repository("https://git.example.com/jira.git").await;
    let critical = app.issue(repository, &"1".repeat(64), "critical").await;
    let high = app.issue(repository, &"2".repeat(64), "high").await;
    let medium = app.issue(repository, &"3".repeat(64), "medium").await;
    let low = app.issue(repository, &"4".repeat(64), "low").await;

    let first = vectispire_server::tracker::sweep(&app.state).await;
    assert_eq!(first.opened, 2, "{first:?}");
    assert_eq!(first.closed, 0, "{first:?}");
    let created: Vec<Value> = jira
        .requests()
        .iter()
        .filter(|r| r.method == "POST" && r.target == "/rest/api/3/issue")
        .map(|r| serde_json::from_str(&r.body).expect("json"))
        .collect();
    assert_eq!(created.len(), 2, "{created:?}");
    assert!(created.iter().any(|c| {
        c["fields"]["summary"]
            .as_str()
            .is_some_and(|s| s.starts_with("[Vectispire][CRITICAL] CVE-2026-1 — openssl ("))
    }));
    assert!(created.iter().any(|c| {
        c["fields"]["summary"]
            .as_str()
            .is_some_and(|s| s.starts_with("[Vectispire][HIGH] CVE-2026-1 — openssl ("))
    }));
    assert!(created.iter().all(|c| {
        c["fields"]["description"]["type"] == "doc"
            && c["fields"]["labels"] == json!(["vectispire", "security"])
    }));
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_issue where id in ({medium}, {low}) and ticket_ref is null"
        ))
        .await,
        2
    );
    assert_eq!(app.audited("TICKET_CREATED").await.len(), 2);

    // Second pass: no duplicates opened.
    assert_eq!(
        vectispire_server::tracker::sweep(&app.state).await,
        vectispire_server::tracker::Swept::default()
    );
    assert_eq!(jira.requests().len(), 2);

    // Resolving both closes both Jira tickets via their workflow's "done" transition.
    fixtures::execute(
        &app.db,
        &format!("update t_issue set state = 'resolved' where id in ({critical}, {high})"),
    )
    .await
    .expect("resolve");
    let third = vectispire_server::tracker::sweep(&app.state).await;
    assert_eq!(third.opened, 0, "{third:?}");
    assert_eq!(third.closed, 2, "{third:?}");
    for issue in [critical, high] {
        assert!(
            app.text(&format!(
                "select ticket_ref from t_issue where id = {issue}"
            ))
            .await
            .starts_with("CLOSED:SEC-")
        );
    }
    assert_eq!(app.audited("TICKET_CLOSED").await.len(), 2);
}

#[tokio::test]
async fn a_servicenow_incident_number_is_resolved_to_its_sys_id_before_it_is_closed() {
    let app = App::new("servicenow").await;
    let sys_id = "0123456789abcdef0123456789abcdef";
    let now = FakeServer::start(
        move |seen| match (seen.method.as_str(), seen.target.as_str()) {
            ("POST", "/api/now/table/incident") => Answer::json(
                201,
                json!({"result": {"number": "INC0012345", "sys_id": sys_id}}),
            ),
            ("GET", t)
                if t.starts_with("/api/now/table/incident?sysparm_query=number%3DINC0012345") =>
            {
                Answer::json(200, json!({"result": [{"sys_id": sys_id}]}))
            }
            ("PATCH", t) if t == format!("/api/now/table/incident/{sys_id}") => {
                Answer::json(200, json!({}))
            }
            _ => Answer::json(404, json!({})),
        },
    )
    .await;
    tracker(&app, "servicenow", &now.origin(), "SEC", None).await;
    let issue = open_then_resolve(&app).await;
    let requests = now.requests();
    assert_eq!(requests.len(), 3, "{requests:?}");
    assert_eq!(
        requests[0].header("authorization"),
        Some(format!("Bearer {TOKEN}").as_str())
    );
    let closed: Value = serde_json::from_str(&requests[2].body).expect("json");
    assert_eq!(closed["state"], "6");
    assert_eq!(
        closed["close_notes"],
        "Resolved by Vectispire: Resolved by clean security scan"
    );
    assert_eq!(
        app.text(&format!(
            "select ticket_ref from t_issue where id = {issue}"
        ))
        .await,
        "CLOSED:INC0012345"
    );
}

#[tokio::test]
async fn github_files_into_the_one_repository_named_and_closes_by_patch() {
    let app = App::new("github").await;
    let github = FakeServer::start(|seen| match (seen.method.as_str(), seen.target.as_str()) {
        ("POST", "/repos/acme/api/issues") => Answer::json(
            201,
            json!({"number": 7, "html_url": "https://github.example/acme/api/issues/7"}),
        ),
        ("PATCH", "/repos/acme/api/issues/7") => Answer::json(200, json!({})),
        _ => Answer::json(404, json!({})),
    })
    .await;
    tracker(&app, "github", &github.origin(), "acme/api", None).await;
    let issue = open_then_resolve(&app).await;
    let requests = github.requests();
    assert_eq!(
        requests[0].header("accept"),
        Some("application/vnd.github+json")
    );
    assert_eq!(
        requests[1].body,
        r#"{"state":"closed","state_reason":"completed"}"#
    );
    assert_eq!(
        app.text(&format!(
            "select ticket_ref from t_issue where id = {issue}"
        ))
        .await,
        "CLOSED:#7"
    );
}
