//! The HTTP surface against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL — the
//! same tests on either), through the router the binary serves. Fails without the URL: a suite
//! that skips itself reports green having checked nothing.

#![allow(clippy::expect_used)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::SocketAddr;
use tower::ServiceExt as _;
use vectispire_domain::instant::{Duration, Instant};
use vectispire_domain::role::Role;
use vectispire_server::clock::Clock;
use vectispire_server::routes::ANONYMOUS;
use vectispire_server::{AppState, router};
use vectispire_storage::{Database, fixtures, migrate, settings, users};

const PASSWORD: &str = "a long enough passphrase";

struct App {
    router: Router,
    db: Database,
    clock: Clock,
}

impl App {
    async fn new(name: &str) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::fresh_database(&url, &format!("vectispire_rust_http_{name}"))
            .await
            .expect("a fresh database");
        migrate::migrate(&db).await.expect("migrate");
        let clock = Clock::fixed(Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant"));
        let state = AppState::new(db.clone(), clock.clone(), Vec::new()).expect("state");
        let router =
            router(state, None).layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        Self { router, db, clock }
    }

    async fn account(&self, name: &str, role: Role, must_change: bool) -> i64 {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        users::insert(
            &self.db,
            name,
            None,
            role,
            &hash,
            must_change,
            self.clock.now(),
        )
        .await
        .expect("account")
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::USER_AGENT, "http-test");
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
        let (status, headers) = (response.status(), response.headers().clone());
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        (status, headers, value)
    }

    async fn login(&self, name: &str, password: &str) -> (StatusCode, Value) {
        let (status, _, body) = self
            .call(
                Method::POST,
                "/api/v1/auth/login",
                None,
                Some(json!({"username": name, "password": password})),
            )
            .await;
        (status, body)
    }

    async fn token(&self, name: &str) -> String {
        let (status, body) = self.login(name, PASSWORD).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["token"].as_str().expect("token").to_owned()
    }

    async fn audited(&self, operation: &str) -> Vec<(String, String)> {
        fixtures::pairs(
            &self.db,
            &format!("select resource_id, description from t_audit_log where operation_type = '{operation}' order by `timestamp`"),
        )
        .await
        .expect("audit")
    }
}

/// Every route this router serves. A route added to the router and not here is not checked —
/// so the list is compared to the router's answers for anonymous callers below.
const ROUTES: &[(Method, &str)] = &[
    (Method::POST, "/api/v1/auth/login"),
    (Method::GET, "/api/v1/auth/methods"),
    (Method::GET, "/api/v1/auth/me"),
    (Method::DELETE, "/api/v1/auth/session"),
    (Method::POST, "/api/v1/auth/change-password"),
    (Method::GET, "/api/v1/audit-log"),
    (Method::GET, "/api/v1/audit-log/operation-types"),
    (Method::GET, "/api/v1/audit-log/verify"),
    (Method::GET, "/api/v1/repositories"),
    (Method::GET, "/actuator/health"),
    (Method::POST, "/api/v1/gate"),
    (Method::GET, "/api/v1/gate/policies"),
    (Method::PUT, "/api/v1/gate/policies/global"),
    (Method::PUT, "/api/v1/gate/policies/repository/1"),
    (Method::DELETE, "/api/v1/gate/policies/repository/1"),
];

#[tokio::test]
async fn every_route_refuses_the_anonymous_unless_listed() {
    let app = App::new("anonymous").await;
    for (method, path) in ROUTES {
        let body = (*method == Method::POST || *method == Method::PUT).then(|| json!({}));
        let (status, headers, problem) = app.call(method.clone(), path, None, body).await;
        let listed = ANONYMOUS.iter().any(|(m, p)| m == method && p == path);
        let unauthenticated = problem["detail"]
            .as_str()
            .is_some_and(|d| d.starts_with("Authentication required"));
        if listed {
            // A sign-in with no credentials is a 401 of its own ("Invalid credentials."), never the
            // refusal of a route that wanted a session.
            assert!(
                !unauthenticated,
                "{method} {path} is listed as anonymous but asked for a session"
            );
        } else {
            assert!(unauthenticated, "{method} {path}: {problem}");
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert_eq!(problem["code"], "authentication-required");
            assert_eq!(headers[header::CONTENT_TYPE], "application/problem+json");
        }
        assert!(
            headers.contains_key(header::CONTENT_SECURITY_POLICY),
            "{method} {path}: no CSP"
        );
    }
    // Deny by default: an unmapped API path is a 404 problem, not a page.
    let (status, _, problem) = app
        .call(Method::GET, "/api/v1/nothing-here", None, None)
        .await;
    assert_eq!(
        (status, problem["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("no-such-route"))
    );
    // The health probe reads the database.
    assert_eq!(
        app.call(Method::GET, "/actuator/health", None, None)
            .await
            .2["status"],
        "UP"
    );
}

#[tokio::test]
async fn sign_in_then_the_password_change_gate() {
    let app = App::new("signin").await;
    app.account("alice", Role::Admin, true).await;
    let token = app.token("alice").await;
    let second = app.token("alice").await;

    // Owing a password change: who am I, yes; anything else, no.
    let (status, _, me) = app
        .call(Method::GET, "/api/v1/auth/me", Some(&token), None)
        .await;
    assert_eq!(
        (
            status,
            me["username"].as_str(),
            me["mustChangePassword"].as_bool()
        ),
        (StatusCode::OK, Some("alice"), Some(true))
    );
    let (status, _, problem) = app
        .call(Method::GET, "/api/v1/repositories", Some(&token), None)
        .await;
    assert_eq!(
        (status, problem["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("password-change-required"))
    );

    let change =
        |current: &str, next: &str| json!({"current_password": current, "new_password": next});
    let path = "/api/v1/auth/change-password";
    let (status, _, _) = app
        .call(
            Method::POST,
            path,
            Some(&token),
            Some(change("wrong", "another long passphrase")),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, problem) = app
        .call(
            Method::POST,
            path,
            Some(&token),
            Some(change(PASSWORD, "short")),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
    let (status, _, problem) = app
        .call(
            Method::POST,
            path,
            Some(&token),
            Some(change(PASSWORD, PASSWORD)),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
    let (status, _, changed) = app
        .call(
            Method::POST,
            path,
            Some(&token),
            Some(change(PASSWORD, "another long passphrase")),
        )
        .await;
    assert_eq!(
        (status, changed["mustChangePassword"].as_bool()),
        (StatusCode::OK, Some(false))
    );

    // This session goes on; the other one is closed.
    assert_eq!(
        app.call(Method::GET, "/api/v1/repositories", Some(&token), None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        app.call(Method::GET, "/api/v1/auth/me", Some(&second), None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );

    // Signing out is real.
    assert_eq!(
        app.call(Method::DELETE, "/api/v1/auth/session", Some(&token), None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        app.call(Method::GET, "/api/v1/auth/me", Some(&token), None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );

    assert_eq!(app.audited("PASSWORD_CHANGED").await.len(), 1);
    // The session table holds no usable token.
    let stored = fixtures::texts(&app.db, "select token_hash from t_session")
        .await
        .expect("sessions");
    assert!(stored.iter().all(|hash| hash != &token && hash != &second));
}

#[tokio::test]
async fn failures_are_uniform_throttled_and_audited() {
    let app = App::new("throttle").await;
    app.account("bob", Role::User, false).await;

    let (unknown, unknown_body) = app.login("nobody", PASSWORD).await;
    let (wrong, wrong_body) = app.login("bob", "not the password").await;
    assert_eq!(
        (unknown, wrong),
        (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED)
    );
    assert_eq!(
        unknown_body["detail"], wrong_body["detail"],
        "an unknown account and a wrong password read alike"
    );
    // A name no account can hold is an unknown one, even if the collation would read past it.
    assert_eq!(
        app.login("b\u{00AD}ob", PASSWORD).await.0,
        StatusCode::UNAUTHORIZED
    );

    // One failure on `bob` so far; four more make five. The throttle folds case on every engine,
    // whatever the column's comparison, so `BOB` counts against `bob`.
    for _ in 0..4 {
        assert_eq!(
            app.login("BOB", "still wrong").await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    let (status, headers, problem) = app
        .call(
            Method::POST,
            "/api/v1/auth/login",
            None,
            Some(json!({"username": "bob", "password": PASSWORD})),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "five failures from one client, then even the right password waits"
    );
    assert!(headers.contains_key(header::RETRY_AFTER));
    assert!(problem["retryAfterSeconds"].as_u64().is_some_and(|s| s > 0));

    app.clock.advance(Duration::minutes(16));
    assert_eq!(
        app.login("bob", PASSWORD).await.0,
        StatusCode::OK,
        "the window slides"
    );
    assert!(app.audited("LOGIN_FAILURE").await.len() >= 5);
    assert_eq!(app.audited("LOGIN_BLOCKED").await.len(), 1);
}

#[tokio::test]
async fn sessions_expire_idle_and_absolute() {
    let app = App::new("expiry").await;
    app.account("carol", Role::User, false).await;
    let token = app.token("carol").await;
    app.clock.advance(Duration::minutes(59));
    assert_eq!(
        app.call(Method::GET, "/api/v1/auth/me", Some(&token), None)
            .await
            .0,
        StatusCode::OK
    );
    app.clock.advance(Duration::minutes(61));
    assert_eq!(
        app.call(Method::GET, "/api/v1/auth/me", Some(&token), None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let left = fixtures::scalar(&app.db, "select count(*) from t_session")
        .await
        .expect("count");
    assert_eq!(left, 0, "an idle session is deleted, not merely refused");
}

#[tokio::test]
async fn a_role_marker_is_not_authorization() {
    let app = App::new("visibility").await;
    let user = app.account("dave", Role::User, false).await;
    app.account("auditor", Role::Auditor, false).await;
    let mut ids = Vec::new();
    for i in 0..3 {
        ids.push(
            fixtures::repository(
                &app.db,
                &format!("https://git.example/r{i}.git"),
                &format!("r{i}"),
            )
            .await
            .expect("repository"),
        );
    }
    settings::put(&app.db, "target_visibility", "assigned")
        .await
        .expect("partition");
    fixtures::grant(&app.db, Some(user), None, "repository", ids[1])
        .await
        .expect("grant");

    let token = app.token("dave").await;
    let (status, _, listed) = app
        .call(Method::GET, "/api/v1/repositories", Some(&token), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let seen: Vec<i64> = listed
        .as_array()
        .expect("array")
        .iter()
        .map(|r| r["id"].as_i64().expect("id"))
        .collect();
    assert_eq!(seen, vec![ids[1]]);

    // A window the rule refuses is a 400.
    assert_eq!(
        app.call(
            Method::GET,
            "/api/v1/repositories?offset=2",
            Some(&token),
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.call(
            Method::GET,
            "/api/v1/repositories?limit=501",
            Some(&token),
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    // A user is not a governance reader: refused, and the refusal is audited.
    let (status, _, problem) = app
        .call(Method::GET, "/api/v1/audit-log", Some(&token), None)
        .await;
    assert_eq!(
        (status, problem["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("forbidden"))
    );
    assert_eq!(
        app.audited("ACCESS_DENIED").await,
        vec![(
            "/api/v1/audit-log".to_owned(),
            "Access denied: Access Denied".to_owned()
        )]
    );

    // An auditor reads the log, and the chain the requests above wrote holds.
    let auditor = app.token("auditor").await;
    let (status, _, page) = app
        .call(
            Method::GET,
            "/api/v1/audit-log?limit=500",
            Some(&auditor),
            None,
        )
        .await;
    assert_eq!(
        (status, page["limit"].as_u64()),
        (StatusCode::OK, Some(500))
    );
    // One paging rule for every list: past 500, or between two pages, is refused, not cut.
    assert_eq!(
        app.call(
            Method::GET,
            "/api/v1/audit-log?limit=501",
            Some(&auditor),
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.call(
            Method::GET,
            "/api/v1/audit-log?limit=10&offset=5",
            Some(&auditor),
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert!(page["total"].as_u64().is_some_and(|t| t >= 3));
    let (status, _, verification) = app
        .call(
            Method::GET,
            "/api/v1/audit-log/verify",
            Some(&auditor),
            None,
        )
        .await;
    assert_eq!(
        (status, verification["intact"].as_bool()),
        (StatusCode::OK, Some(true)),
        "{verification}"
    );
    // Everything visible to a global-scope role.
    let (_, _, all) = app
        .call(Method::GET, "/api/v1/repositories", Some(&auditor), None)
        .await;
    assert_eq!(all.as_array().map(Vec::len), Some(3));
}

/// ASVS V13.4.4 and V15.3.7: TRACE is not served, and a repeated parameter is refused rather than
/// resolved one way or the other.
#[tokio::test]
async fn trace_is_refused_and_a_repeated_parameter_too() {
    let app = App::new("methods").await;
    app.account("erin", Role::User, false).await;
    let token = app.token("erin").await;
    let (status, _, _) = app
        .call(Method::TRACE, "/api/v1/repositories", Some(&token), None)
        .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    let (status, _, problem) = app
        .call(Method::TRACE, "/api/v1/nothing-here", None, None)
        .await;
    assert_eq!(
        (status, problem["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("no-such-route"))
    );
    let (status, _, _) = app
        .call(
            Method::GET,
            "/api/v1/repositories?limit=1&limit=2",
            Some(&token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

// ---------------------------------------------------------------------------------------- gate

/// A repository scanned once, holding one open medium issue: passes the built-in policy (high).
async fn scanned_repository(app: &App) -> i64 {
    let now = app.clock.now();
    let id = fixtures::repository(&app.db, "https://git.example/org/app.git", "app")
        .await
        .expect("repository");
    fixtures::scan(&app.db, id, "completed", now)
        .await
        .expect("scan");
    let issue = fixtures::IssueFixture {
        repository: id,
        fingerprint: "f-medium",
        kind: "vulnerability",
        severity: "medium",
        identifier: "CVE-2026-1",
        kev: false,
        fix_versions: None,
        triage_status: "under_review",
        state: "open",
    };
    fixtures::issue(&app.db, &issue, now).await.expect("issue");
    id
}

fn full_policy(severity: &str) -> Value {
    json!({"failOnSeverity": severity, "failOnKev": true, "fixableOnly": false, "includeTriaged": false, "includeAiReview": false})
}

#[tokio::test]
async fn a_stored_policy_is_what_the_verdict_applies_and_the_target_s_beats_the_global() {
    let app = App::new("gate").await;
    app.account("ciso", Role::Ciso, false).await;
    let token = app.token("ciso").await;
    let target = scanned_repository(&app).await;
    let gate = json!({"repository_id": target});

    let (status, _, verdict) = app
        .call(
            Method::POST,
            "/api/v1/gate",
            Some(&token),
            Some(gate.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{verdict}");
    assert_eq!(
        (
            verdict["passed"].as_bool(),
            verdict["policy"]["source"].as_str()
        ),
        (Some(true), Some("built-in"))
    );
    assert_eq!(
        verdict["policy"]["description"],
        "the application's default policy"
    );

    let (status, _, stored) = app
        .call(
            Method::PUT,
            "/api/v1/gate/policies/global",
            Some(&token),
            Some(full_policy("medium")),
        )
        .await;
    assert_eq!(
        (status, stored["version"].as_i64(), stored["kind"].as_str()),
        (StatusCode::OK, Some(1), Some("global"))
    );
    let (_, _, verdict) = app
        .call(
            Method::POST,
            "/api/v1/gate",
            Some(&token),
            Some(gate.clone()),
        )
        .await;
    assert_eq!(
        (
            verdict["passed"].as_bool(),
            verdict["policy"]["source"].as_str(),
            verdict["policy"]["version"].as_i64()
        ),
        (Some(false), Some("global"), Some(1))
    );
    assert_eq!(verdict["violations"][0]["rule"], "severity");
    assert_eq!(
        verdict["violations"][0]["reason"],
        "severity medium >= threshold medium"
    );
    assert_eq!(verdict["counts_by_severity"]["medium"], 1);

    // The target's own policy beats the global one; removed, the target inherits again, once.
    let path = format!("/api/v1/gate/policies/repository/{target}");
    let (status, _, stored) = app
        .call(
            Method::PUT,
            &path,
            Some(&token),
            Some(full_policy("critical")),
        )
        .await;
    assert_eq!(
        (status, stored["targetName"].as_str()),
        (StatusCode::OK, Some("app"))
    );
    let (_, _, verdict) = app
        .call(
            Method::POST,
            "/api/v1/gate",
            Some(&token),
            Some(gate.clone()),
        )
        .await;
    assert_eq!(
        (
            verdict["passed"].as_bool(),
            verdict["policy"]["source"].as_str()
        ),
        (Some(true), Some("target"))
    );
    assert_eq!(
        app.call(Method::DELETE, &path, Some(&token), None).await.0,
        StatusCode::NO_CONTENT
    );
    let (_, _, verdict) = app
        .call(
            Method::POST,
            "/api/v1/gate",
            Some(&token),
            Some(gate.clone()),
        )
        .await;
    assert_eq!(verdict["policy"]["source"], "global");
    assert_eq!(
        app.call(Method::DELETE, &path, Some(&token), None).await.0,
        StatusCode::NOT_FOUND
    );

    // "none" switches the severity rule off instead of failing everything; written as null.
    app.call(
        Method::PUT,
        "/api/v1/gate/policies/global",
        Some(&token),
        Some(full_policy("none")),
    )
    .await;
    let (_, _, verdict) = app
        .call(Method::POST, "/api/v1/gate", Some(&token), Some(gate))
        .await;
    assert_eq!(verdict["passed"].as_bool(), Some(true));
    assert!(verdict["policy"]["failOnSeverity"].is_null());

    // Saving again versions the policy: one active version, the latest.
    let mut noted = full_policy("medium");
    noted["note"] = json!("Tightened.");
    app.call(
        Method::PUT,
        "/api/v1/gate/policies/global",
        Some(&token),
        Some(noted),
    )
    .await;
    let (status, _, list) = app
        .call(Method::GET, "/api/v1/gate/policies", Some(&token), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["policies"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        (
            list["policies"][0]["version"].as_i64(),
            list["policies"][0]["note"].as_str()
        ),
        (Some(3), Some("Tightened."))
    );
    assert_eq!(
        list["policies"][0]["createdAt"], "2026-06-01T12:00:00Z",
        "Java's Instant.toString()"
    );
    assert_eq!(
        (
            list["builtIn"]["kind"].as_str(),
            list["builtIn"]["failOnSeverity"].as_str()
        ),
        (Some("built_in"), Some("high"))
    );

    // Every verdict is recorded; every change of policy is audited.
    assert_eq!(
        fixtures::scalar(&app.db, "select count(*) from t_gate_verdict")
            .await
            .expect("verdicts"),
        5,
        "one per evaluation"
    );
    let changes = app.audited("GATE_POLICY_UPDATED").await;
    assert_eq!(changes[0], ("global:0".to_owned(), "Gate policy for the global policy set to version 1: fail on medium, fail on actively exploited.".to_owned()));
    assert!(
        changes
            .iter()
            .any(|(_, d)| d == "Gate policy removed; the target inherits again.")
    );
}

#[tokio::test]
async fn gate_inputs_and_refusals() {
    let app = App::new("gate_refusals").await;
    app.account("ciso", Role::Ciso, false).await;
    app.account("dev", Role::User, false).await;
    app.account("auditor", Role::Auditor, false).await;
    let (ciso, dev, auditor) = (
        app.token("ciso").await,
        app.token("dev").await,
        app.token("auditor").await,
    );
    let target = scanned_repository(&app).await;

    // An unreadable severity is refused, not stored and not read as "unknown".
    let (status, _, problem) = app
        .call(
            Method::PUT,
            "/api/v1/gate/policies/global",
            Some(&ciso),
            Some(full_policy("severe")),
        )
        .await;
    assert_eq!(
        (status, problem["detail"].as_str()),
        (
            StatusCode::BAD_REQUEST,
            Some("Unknown severity: \"severe\".")
        )
    );
    let (status, _, _) = app
        .call(
            Method::POST,
            "/api/v1/gate",
            Some(&ciso),
            Some(json!({"repository_id": target, "fail_on_severity": "severe"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, problem) = app
        .call(
            Method::PUT,
            "/api/v1/gate/policies/global",
            Some(&ciso),
            Some(json!({"failOnSeverity": "high"})),
        )
        .await;
    assert_eq!(
        (status, problem["detail"].as_str()),
        (StatusCode::BAD_REQUEST, Some("\"failOnKev\" is required."))
    );

    // A policy for a target that does not exist; a kind that is not one.
    let (status, _, problem) = app
        .call(
            Method::PUT,
            "/api/v1/gate/policies/repository/999",
            Some(&ciso),
            Some(full_policy("high")),
        )
        .await;
    assert_eq!(
        (status, problem["detail"].as_str()),
        (StatusCode::NOT_FOUND, Some("No repository with id 999."))
    );
    assert_eq!(
        app.call(
            Method::PUT,
            "/api/v1/gate/policies/project/1",
            Some(&ciso),
            Some(full_policy("high"))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    // Exactly one target; a malformed body is a 400 problem, not a 422.
    let (status, _, problem) = app
        .call(Method::POST, "/api/v1/gate", Some(&dev), Some(json!({})))
        .await;
    assert_eq!(
        (status, problem["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid-request"))
    );
    let (status, _, problem) = app
        .call(
            Method::POST,
            "/api/v1/gate",
            Some(&dev),
            Some(json!({"repository_id": "one"})),
        )
        .await;
    assert_eq!(
        (status, problem["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid-request"))
    );

    // An ordinary account may ask for a verdict and may not decide a policy; the auditor reads
    // policies and writes no verdict.
    assert_eq!(
        app.call(
            Method::POST,
            "/api/v1/gate",
            Some(&dev),
            Some(json!({"repository_id": target}))
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        app.call(
            Method::PUT,
            "/api/v1/gate/policies/global",
            Some(&dev),
            Some(full_policy("high"))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.call(
            Method::POST,
            "/api/v1/gate",
            Some(&auditor),
            Some(json!({"repository_id": target}))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.call(Method::GET, "/api/v1/gate/policies", Some(&auditor), None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        app.call(Method::GET, "/api/v1/gate/policies", Some(&dev), None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );

    // A target out of sight is "not found", never "forbidden".
    settings::put(&app.db, "target_visibility", "assigned")
        .await
        .expect("partition");
    let (status, _, problem) = app
        .call(
            Method::POST,
            "/api/v1/gate",
            Some(&dev),
            Some(json!({"repository_id": target})),
        )
        .await;
    assert_eq!(
        (status, problem["detail"].as_str()),
        (StatusCode::NOT_FOUND, Some("Target not found."))
    );

    // Never examined: an empty backlog is not a clean one.
    let unscanned = fixtures::repository(&app.db, "https://git.example/org/new.git", "new")
        .await
        .expect("repository");
    let (_, _, verdict) = app
        .call(
            Method::POST,
            "/api/v1/gate",
            Some(&ciso),
            Some(json!({"repository_id": unscanned})),
        )
        .await;
    assert_eq!(
        (
            verdict["passed"].as_bool(),
            verdict["violations"][0]["rule"].as_str()
        ),
        (Some(false), Some("observation"))
    );
    assert!(verdict["violations"][0]["issueId"].is_null());

    // A stored rule this build cannot measure fails closed.
    let mut uncovered = full_policy("high");
    uncovered["failOnUncoveredLanguages"] = json!(true);
    app.call(
        Method::PUT,
        "/api/v1/gate/policies/global",
        Some(&ciso),
        Some(uncovered),
    )
    .await;
    let (status, _, problem) = app
        .call(
            Method::POST,
            "/api/v1/gate",
            Some(&ciso),
            Some(json!({"repository_id": target})),
        )
        .await;
    assert_eq!(
        (status, problem["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("unavailable"))
    );
}
