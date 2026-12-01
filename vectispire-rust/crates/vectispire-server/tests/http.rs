//! The HTTP surface against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL — the
//! same tests on either), through the router the binary serves. Fails without the URL: a suite
//! that skips itself reports green having checked nothing.

#![allow(clippy::expect_used)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use chrono::{TimeDelta, TimeZone, Utc};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::SocketAddr;
use tower::ServiceExt as _;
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
        let clock = Clock::fixed(
            Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0)
                .single()
                .expect("instant"),
        );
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
];

#[tokio::test]
async fn every_route_refuses_the_anonymous_unless_listed() {
    let app = App::new("anonymous").await;
    for (method, path) in ROUTES {
        let body = (*method == Method::POST).then(|| json!({}));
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

    app.clock.advance(TimeDelta::minutes(16));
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
    app.clock.advance(TimeDelta::minutes(59));
    assert_eq!(
        app.call(Method::GET, "/api/v1/auth/me", Some(&token), None)
            .await
            .0,
        StatusCode::OK
    );
    app.clock.advance(TimeDelta::minutes(61));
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
        (StatusCode::OK, Some(200)),
        "the limit is clamped, as in Java"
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
