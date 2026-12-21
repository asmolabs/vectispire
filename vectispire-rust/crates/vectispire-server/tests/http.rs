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
use vectispire_domain::role::Role;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_server::clock::Clock;
use vectispire_server::routes::ANONYMOUS;
use vectispire_server::{AppState, router};
use vectispire_storage::{Database, fixtures, settings, users};

const PASSWORD: &str = "a long enough passphrase";

/// The installation's encryption key in these tests: 32 bytes of 3, in base64.
fn test_key() -> vectispire_crypto::EncryptionKey {
    vectispire_crypto::EncryptionKey::derive("AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=")
        .expect("key")
}

struct App {
    router: Router,
    db: Database,
    clock: Clock,
    state: AppState,
}

impl App {
    async fn new(name: &str) -> Self {
        Self::with_outbound(name, vectispire_server::outbound::Outbound::unrestricted()).await
    }

    async fn with_outbound(name: &str, outbound: vectispire_server::outbound::Outbound) -> Self {
        Self::configured(name, |builder| builder.outbound(outbound)).await
    }

    async fn configured(
        name: &str,
        configure: impl FnOnce(vectispire_server::state::Builder) -> vectispire_server::state::Builder,
    ) -> Self {
        // The server's own log, shown with a failing test only: a 500 says nothing of its cause to the caller.
        let _ = tracing_subscriber::fmt()
            .with_test_writer()
            .with_env_filter("warn")
            .try_init();
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_http_{name}"))
            .await
            .expect("a fresh database");
        let clock = Clock::fixed(Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant"));
        let state = configure(AppState::builder(
            db.clone(),
            clock.clone(),
            vec![test_key()],
        ))
        .build()
        .expect("state");
        let router = router(state.clone(), None)
            .layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        Self {
            router,
            db,
            clock,
            state,
        }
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

    /// The answer's bytes as they are, for a file.
    async fn download(
        &self,
        path: &str,
        token: &str,
    ) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let request = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header(header::USER_AGENT, "http-test")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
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
        (status, headers, bytes.to_vec())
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
        // An administrator administers only on a session that proved a second factor (ASVS V6.3.3).
        vectispire_storage::fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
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

/// The methods a route may serve; the router answers 405 to the others on its path.
const METHODS: [Method; 5] = [
    Method::GET,
    Method::POST,
    Method::PUT,
    Method::PATCH,
    Method::DELETE,
];

/// A path of the route `pattern`: `1` for each `{name}` segment and for a `{*rest}`.
fn concrete(pattern: &str) -> String {
    pattern
        .split('/')
        .map(|segment| {
            if segment.starts_with('{') {
                "1"
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Every `"/api/…"` literal of the interface's source, query cut off: what a screen links to or calls.
fn interface_api_paths() -> Vec<(String, String)> {
    fn walk(dir: &std::path::Path, found: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).expect("the interface's source") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                walk(&path, found);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let source = std::fs::read_to_string(&path).expect("a source file");
                for literal in source.split("\"/api/").skip(1) {
                    let rest = literal.split('"').next().unwrap_or("");
                    let path_only = rest.split('?').next().unwrap_or("");
                    // A value formatted in after a segment's text (`versions{}`) is its query string.
                    let path_only = path_only
                        .split('/')
                        .map(|segment| match segment.find('{') {
                            Some(at) if at > 0 => &segment[..at],
                            _ => segment,
                        })
                        .collect::<Vec<_>>()
                        .join("/");
                    found.push((path.display().to_string(), format!("/api/{path_only}")));
                }
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectispire-ui/src");
    let mut found = Vec::new();
    walk(&root, &mut found);
    found
}

/// Whether the interface's `path` (`{…}` where a value is formatted in) is a path of the route `pattern`.
fn served_by(pattern: &str, path: &str) -> bool {
    let (pattern, path): (Vec<&str>, Vec<&str>) =
        (pattern.split('/').collect(), path.split('/').collect());
    pattern.len() == path.len()
        && pattern
            .iter()
            .zip(&path)
            .all(|(p, s)| p == s || (p.starts_with('{') && p.ends_with('}')))
}

/// The interface reaches the API only on routes the router serves: the checklist's "verify" link once pointed
/// at a signing-key path that never existed, and nothing failed.
#[tokio::test]
async fn every_api_path_the_interface_names_is_served() {
    let app = App::new("interface_paths").await;
    let routes = vectispire_server::routes::route_paths();
    let paths = interface_api_paths();
    assert!(paths.len() > 100, "{} paths read", paths.len());
    let unserved: Vec<String> = paths
        .iter()
        .filter(|(_, path)| {
            !routes
                .iter()
                .filter(|p| **p != "/api/{*rest}")
                .any(|pattern| served_by(pattern, path))
        })
        .map(|(file, path)| format!("{path} ({file})"))
        .collect();
    assert!(unserved.is_empty(), "{unserved:#?}");
    // The signing key the checklist links to, fetched as the link fetches it: with no session.
    let (status, _, problem) = app
        .call(Method::GET, "/api/v1/crypto/public-key.pub", None, None)
        .await;
    assert_ne!(problem["code"], "no-such-route", "{status}");
    assert!(
        paths
            .iter()
            .any(|(_, p)| p == "/api/v1/crypto/public-key.pub")
    );
}

#[tokio::test]
async fn every_route_refuses_the_anonymous_unless_listed() {
    let app = App::new("anonymous").await;
    // The router's own list, recorded as `routes::router` declares each route — never a list written here, which
    // a new handler without its `Caller<R>` would simply not be on. The methods are the router's answer.
    let paths = vectispire_server::routes::route_paths();
    let mut served = Vec::new();
    for pattern in paths.iter().filter(|p| **p != "/api/{*rest}") {
        let path = concrete(pattern);
        let before = served.len();
        for method in METHODS {
            // The sign-in doors' throttle counts every request to their path, a wrong method included: an hour
            // between probes refills it, so that what answers is the route's requirement, not the bucket.
            app.clock.advance(Duration::hours(1));
            let body =
                matches!(method, Method::POST | Method::PUT | Method::PATCH).then(|| json!({}));
            let (status, headers, problem) = app.call(method.clone(), &path, None, body).await;
            if status == StatusCode::METHOD_NOT_ALLOWED {
                continue;
            }
            let listed = ANONYMOUS.iter().any(|(m, p)| *m == method && p == pattern);
            // Refused for want of a credential — a session, an API key, an agent's key or the directory's token,
            // each in its own sentence, all one code.
            let unauthenticated =
                status == StatusCode::UNAUTHORIZED && problem["code"] == "authentication-required";
            if listed {
                // A sign-in with no credentials is a 401 of its own ("Invalid credentials."), never the
                // refusal of a route that wanted a session.
                let asked_for_a_session = problem["detail"]
                    .as_str()
                    .is_some_and(|d| d.starts_with("Authentication required"));
                assert!(
                    !asked_for_a_session,
                    "{method} {pattern} is listed as anonymous but asked for a session"
                );
            } else {
                assert!(unauthenticated, "{method} {pattern}: {status} {problem}");
                assert_eq!(headers[header::CONTENT_TYPE], "application/problem+json");
            }
            assert!(
                headers.contains_key(header::CONTENT_SECURITY_POLICY),
                "{method} {pattern}: no CSP"
            );
            served.push((method, *pattern));
        }
        assert!(served.len() > before, "{pattern} serves no method");
    }
    // Every exception names a route the router serves with that method: a stale entry is a hole waiting for a
    // route to fall into it.
    for (method, pattern) in ANONYMOUS {
        assert!(
            served.iter().any(|(m, p)| m == method && p == pattern),
            "{method} {pattern} is listed as anonymous and not served"
        );
    }
    assert!(served.len() > 300, "{} routes probed", served.len());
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

/// The audit reader reaches the trail, the scan coverage report and its own account, and nothing else: every other route the router serves
/// answers its session what a path no route serves answers, byte for byte — the router's own list again, so a new
/// handler on `AnyAccount` is confined without anyone remembering to. Its own account's routes are called once,
/// after the sweep: signing out would end the session the sweep runs on.
#[tokio::test]
async fn the_audit_reader_reaches_the_trail_and_its_own_account_only() {
    let app = App::new("audit_reader").await;
    app.account("reader", Role::AuditReader, false).await;
    let token = app.token("reader").await;
    // The role owes a second factor (ASVS V6.3.3): without it the session reaches its enrolment only, and
    // this test would read every refusal as the role's confinement.
    vectispire_storage::fixtures::second_factor_proved(&app.db, "reader")
        .await
        .expect("the second factor proved");
    let open: &[(Method, &str)] = &[
        (Method::GET, "/api/v1/audit-log"),
        (Method::GET, "/api/v1/audit-log/operation-types"),
        (Method::GET, "/api/v1/audit-log/verify"),
        (Method::GET, "/api/v1/audit-log/anchors"),
        // Lot I §2: whether the perimeter is complete is the audit reader's question — dates and names, no finding.
        (Method::GET, "/api/v1/scan-coverage"),
        (Method::GET, "/api/v1/scan-coverage.csv"),
        (Method::GET, "/api/v1/scan-coverage/forges"),
        (Method::GET, "/api/v1/scan-coverage/forges.csv"),
        (Method::GET, "/api/v1/targets/{kind}/{id}/scan-coverage"),
        (Method::GET, "/api/v1/audit-log/dossier.zip"),
        (Method::GET, "/api/v1/auth/me"),
        // What the installation runs and how its scanners are isolated is the external auditor's first question.
        (Method::GET, "/api/v1/transparency"),
        (Method::GET, "/api/v1/transparency/sbom/{part}"),
        (Method::GET, "/api/v1/transparency/dossier.zip"),
        // The interface's language is the account's own choice, the audit reader's included: it reads its
        // trail in the language it picked, and the choice opens nothing else.
        (Method::PUT, "/api/v1/auth/me/language"),
        (Method::DELETE, "/api/v1/auth/session"),
        (Method::POST, "/api/v1/auth/change-password"),
        (Method::POST, "/api/v1/auth/mfa/setup"),
        (Method::POST, "/api/v1/auth/mfa/enable"),
        (Method::POST, "/api/v1/auth/mfa/disable"),
        (Method::POST, "/api/v1/auth/mfa/replace"),
        (Method::GET, "/api/v1/me/sessions"),
        (Method::DELETE, "/api/v1/me/sessions"),
        (Method::DELETE, "/api/v1/me/sessions/{id}"),
    ];
    let (_, _, nowhere) = app
        .call(Method::GET, "/api/v1/nothing-here", Some(&token), None)
        .await;
    let paths = vectispire_server::routes::route_paths();
    let mut confined = 0;
    let mut reached = Vec::new();
    for pattern in paths.iter().filter(|p| **p != "/api/{*rest}") {
        for method in METHODS {
            if ANONYMOUS.iter().any(|(m, p)| *m == method && p == pattern)
                || open.iter().any(|(m, p)| *m == method && p == pattern)
            {
                continue;
            }
            let body =
                matches!(method, Method::POST | Method::PUT | Method::PATCH).then(|| json!({}));
            let (status, _, problem) = app
                .call(method.clone(), &concrete(pattern), Some(&token), body)
                .await;
            if status == StatusCode::METHOD_NOT_ALLOWED {
                continue;
            }
            // The agents' and the directory's doors read their own credential and refuse every session alike,
            // whatever its role: they tell the audit reader nothing a plain account would not learn.
            // The metrics door reads its own token alike, and refuses every session.
            if pattern.starts_with("/api/v1/agent/")
                || pattern.starts_with("/scim/v2/")
                || *pattern == vectispire_server::metrics::PATH
            {
                assert!(
                    matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN),
                    "{method} {pattern}: {status} {problem}"
                );
                continue;
            }
            if (status, &problem) != (StatusCode::NOT_FOUND, &nowhere) {
                reached.push(format!("{method} {pattern}: {status} {problem}"));
            }
            confined += 1;
        }
    }
    assert!(reached.is_empty(), "{reached:#?}");
    assert!(confined > 250, "{confined} routes probed");

    for (method, pattern) in open.iter().filter(|(m, _)| *m != Method::DELETE) {
        let body = (*method == Method::POST).then(|| json!({}));
        let (status, _, problem) = app
            .call(method.clone(), &concrete(pattern), Some(&token), body)
            .await;
        assert_ne!(
            problem["code"], "no-such-route",
            "{method} {pattern}: {status}"
        );
        // The route is the reader's, and it answers: the role keeps its second factor (ASVS V6.3.3), which is
        // the rule's own refusal, not the role's confinement.
        if *pattern == "/api/v1/auth/mfa/disable" {
            assert_eq!(
                (status, problem["code"].as_str()),
                (StatusCode::FORBIDDEN, Some("second-factor-required")),
                "{problem}"
            );
            continue;
        }
        assert_ne!(
            status,
            StatusCode::FORBIDDEN,
            "{method} {pattern}: {problem}"
        );
    }
    let (status, _, page) = app
        .call(Method::GET, "/api/v1/audit-log", Some(&token), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert!(
        page["total"].as_u64().is_some_and(|n| n > 0),
        "the refusals are in the trail: {page}"
    );
    let (status, _, _) = app
        .call(Method::DELETE, "/api/v1/auth/session", Some(&token), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

/// ASVS V15.3.3: a body binds onto the fields its request type names and nothing else. A user changing a
/// password and slipping in a role, another account's id and the flags an administrator sets changes the
/// password, and nothing those members name.
#[tokio::test]
async fn an_extra_privileged_member_in_a_body_changes_nothing() {
    let app = App::new("mass_assignment").await;
    let root = app.account("root", Role::Admin, false).await;
    app.account("mallory", Role::User, false).await;
    let token = app.token("mallory").await;
    let (status, _, changed) = app
        .call(
            Method::POST,
            "/api/v1/auth/change-password",
            Some(&token),
            Some(json!({
                "currentPassword": PASSWORD,
                "newPassword": "another long passphrase",
                "role": "SUPERUSER",
                "id": root,
                "username": "root",
                "is_active": true,
                "mustChangePassword": true,
                "mfaEnabled": false,
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    let (_, _, me) = app
        .call(Method::GET, "/api/v1/auth/me", Some(&token), None)
        .await;
    assert_eq!(
        (
            me["username"].as_str(),
            me["role"].as_str(),
            me["mustChangePassword"].as_bool()
        ),
        (Some("mallory"), Some("USER"), Some(false)),
        "{me}"
    );
    // The other account's password is untouched, and so is its role.
    let (status, body) = app.login("root", PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["user"]["role"], "ADMIN");
}

/// `POST /auth/change-password` reads `camelCase`, as its answer does, and both members are required. Java read
/// an absent member as `""` and answered "Current password is incorrect": a body sent without the current
/// password, or with Java's `snake_case` names, or not JSON, or with an empty current password, is a 400 here —
/// not a 401, not an audited failed sign-in, not a try of the account's throttle budget (more of them than the
/// per-client ceiling, and the right password still goes through).
#[tokio::test]
async fn a_password_change_without_its_members_is_a_malformed_body_not_a_wrong_password() {
    let app = App::new("change_shape").await;
    app.account("bob", Role::User, false).await;
    let token = app.token("bob").await;
    let path = "/api/v1/auth/change-password";
    let attempts = "select count(*) from t_login_attempt";
    let before = fixtures::scalar(&app.db, attempts).await.expect("attempts");
    let malformed = [
        json!({"newPassword": "another long passphrase"}),
        json!({"currentPassword": PASSWORD}),
        json!({"current_password": PASSWORD, "new_password": "another long passphrase"}),
        json!({}),
        json!(null),
        json!({"currentPassword": 7, "newPassword": "another long passphrase"}),
    ];
    for body in malformed {
        let (status, _, problem) = app
            .call(Method::POST, path, Some(&token), Some(body.clone()))
            .await;
        assert_eq!(
            (status, problem["code"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid-request")),
            "{body}: {problem}"
        );
        assert!(
            problem["detail"]
                .as_str()
                .is_some_and(|d| d.starts_with("The request body could not be read")),
            "{body}: {problem}"
        );
    }
    let (status, _, problem) = app
        .call(
            Method::POST,
            path,
            Some(&token),
            Some(json!({"currentPassword": "", "newPassword": "another long passphrase"})),
        )
        .await;
    assert_eq!(
        (status, problem["code"].as_str(), problem["detail"].as_str()),
        (
            StatusCode::BAD_REQUEST,
            Some("invalid-request"),
            Some("The current password is required.")
        ),
        "{problem}"
    );
    assert!(app.audited("LOGIN_FAILURE").await.is_empty());
    assert_eq!(
        fixtures::scalar(&app.db, attempts).await.expect("attempts"),
        before,
        "a malformed change spent the throttle's budget"
    );
    let (status, _, changed) = app
        .call(
            Method::POST,
            path,
            Some(&token),
            Some(json!({"currentPassword": PASSWORD, "newPassword": "another long passphrase"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(changed["revokedApiKeys"], 0);
}

#[tokio::test]
async fn sign_in_then_the_password_change_gate() {
    let app = App::new("signin").await;
    app.account("alice", Role::Admin, true).await;
    let token = app.token("alice").await;
    let second = app.token("alice").await;
    // ASVS V7.2.4: each sign-in issues a token of its own, and a token nobody issued opens nothing, so a
    // client has no session it could have chosen to fix.
    assert_ne!(token, second);
    let (status, _, _) = app
        .call(
            Method::GET,
            "/api/v1/auth/me",
            Some("chosen-by-the-client"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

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
        |current: &str, next: &str| json!({"currentPassword": current, "newPassword": next});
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
    // Refused again, and again under another spelling: nothing was checked, and the trail — chained, never
    // purged — is not given a line for each attempt of a client it already knows to be refused.
    for name in ["bob", "BOB"] {
        assert_eq!(
            app.login(name, "still wrong").await.0,
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    app.clock.advance(Duration::minutes(16));
    assert_eq!(
        app.login("bob", PASSWORD).await.0,
        StatusCode::OK,
        "the window slides"
    );
    assert!(app.audited("LOGIN_FAILURE").await.len() >= 5);
    let blocked = app.audited("LOGIN_BLOCKED").await;
    assert_eq!(blocked.len(), 1, "three refusals, one entry: {blocked:?}");
    assert!(
        blocked[0].1.ends_with(
            "s to wait) (first in 10 min from this client; more are counted, not recorded)"
        ),
        "{blocked:?}"
    );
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

/// What the checkout holds, where the build reads it (`build.rs`, Java's `bc0a7e3a7`): `GITHUB_SHA` on a runner,
/// whose container may have no `.git`, then `git rev-parse HEAD`. Checked against the source rather than a literal: a
/// literal would pass on a build that stopped freezing the commit, which is the wiring this route exists to show.
fn checked_out_commit() -> String {
    if let Ok(sha) = std::env::var("GITHUB_SHA") {
        return sha.trim().to_ascii_lowercase();
    }
    let out = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .expect("git");
    assert!(out.status.success(), "git rev-parse HEAD: {out:?}");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// `GET /api/v1/build` (Java's `BuildRoutesTest`): any signed-in account reads the version and the full commit,
/// the auditor as the user; the anonymous is told nothing — the exact build names the published defects a server
/// still carries.
#[tokio::test]
async fn any_account_reads_the_build_and_the_anonymous_nothing() {
    let app = App::new("build").await;
    for (name, role) in [("dave", Role::User), ("auditor", Role::Auditor)] {
        app.account(name, role, false).await;
        let token = app.token(name).await;
        let (status, _, build) = app
            .call(Method::GET, "/api/v1/build", Some(&token), None)
            .await;
        assert_eq!(status, StatusCode::OK, "{name}: {build}");
        assert_eq!(
            build,
            json!({ "version": env!("CARGO_PKG_VERSION"), "commit": checked_out_commit() }),
            "{name}"
        );
    }
    let (status, _, problem) = app.call(Method::GET, "/api/v1/build", None, None).await;
    assert_eq!(
        (status, problem["code"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("authentication-required"))
    );
}

/// `GET /api/v1/transparency`: the auditor, the user and the audit reader read what this installation runs — the
/// build, the schema this binary applies, the database's own version, the five scanners by digest and the shape
/// they run in; the anonymous reads nothing. No value of the environment but an image's name reaches the answer.
#[tokio::test]
async fn any_account_reads_what_the_installation_runs_and_the_anonymous_nothing() {
    let app = App::new("transparency").await;
    app.account("reader", Role::AuditReader, false).await;
    vectispire_storage::fixtures::second_factor_proved(&app.db, "reader")
        .await
        .expect("the second factor proved");
    for (name, role) in [
        ("dave", Role::User),
        ("auditor", Role::Auditor),
        ("reader", Role::AuditReader),
    ] {
        if role != Role::AuditReader {
            app.account(name, role, false).await;
        }
        let token = app.token(name).await;
        let (status, _, seen) = app
            .call(Method::GET, "/api/v1/transparency", Some(&token), None)
            .await;
        assert_eq!(status, StatusCode::OK, "{name}: {seen}");
        assert_eq!(
            seen["build"]["commit"],
            json!(checked_out_commit()),
            "{name}"
        );
        let newest = vectispire_storage::migrate::migrations(app.db.engine())
            .expect("the migrations")
            .iter()
            .map(|migration| migration.version)
            .max();
        assert_eq!(
            seen["schemaVersion"].as_u64(),
            newest.map(u64::from),
            "{name}"
        );
        // S-8: the exact version is the audit reader's (and an administrator's); anybody else reads the major.
        let version = seen["database"]["version"].as_str().unwrap_or_default();
        if role == Role::AuditReader {
            assert!(version.contains('.'), "{name}: {seen}");
        } else {
            assert!(
                !version.is_empty() && version.chars().all(|c| c.is_ascii_digit()),
                "{name}: {seen}"
            );
        }
        let tools: Vec<&str> = seen["scanners"]
            .as_array()
            .expect("scanners")
            .iter()
            .map(|s| s["tool"].as_str().expect("tool"))
            .collect();
        assert_eq!(tools, ["syft", "grype", "gitleaks", "semgrep", "checkov"]);
        assert!(
            seen["scanners"]
                .as_array()
                .expect("scanners")
                .iter()
                .all(|s| s["image"]
                    .as_str()
                    .is_some_and(|image| image.contains("@sha256:"))),
            "{seen}"
        );
        assert_eq!(seen["isolation"]["network"], json!(false));
        assert_eq!(seen["isolation"]["capabilitiesDropped"], json!(["ALL"]));
        assert_eq!(seen["guarantees"]["evidenceRetentionDays"], json!(400));
    }
    let (status, _, problem) = app
        .call(Method::GET, "/api/v1/transparency", None, None)
        .await;
    assert_eq!(
        (status, problem["code"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("authentication-required"))
    );
}

/// Vectispire's own SBOMs, as the image carries them: summed up in the answer, served as they are, and taken away
/// with the answer in one signed dossier. A file that does not read as CycloneDX is served but never summed up.
#[tokio::test]
async fn the_installation_s_own_sboms_are_summed_up_served_and_signed_into_the_dossier() {
    let dir = std::env::temp_dir().join(format!("vectispire-own-sbom-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("the directory");
    let control_plane = br#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[
        {"type":"library","name":"serde","version":"1.0.228","licenses":[{"expression":"MIT OR Apache-2.0"}]},
        {"type":"library","name":"axum","version":"0.8.8","licenses":[{"expression":"MIT"}]}]}"#;
    let interface = br#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[
        {"type":"library","name":"serde","version":"1.0.228","licenses":[{"expression":"MIT OR Apache-2.0"}]}]}"#;
    std::fs::write(dir.join("vectispire-control-plane.cdx.json"), control_plane).expect("write");
    std::fs::write(dir.join("vectispire-interface.cdx.json"), interface).expect("write");
    std::fs::write(dir.join("vectispire-verifier.cdx.json"), b"not json").expect("write");
    let app = App::configured("own_sbom", |builder| builder.own_sbom(Some(dir.clone()))).await;
    app.account("reader", Role::AuditReader, false).await;
    vectispire_storage::fixtures::second_factor_proved(&app.db, "reader")
        .await
        .expect("the second factor proved");
    let token = app.token("reader").await;

    let (status, _, seen) = app
        .call(Method::GET, "/api/v1/transparency", Some(&token), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{seen}");
    assert_eq!(
        seen["ownSbom"]["parts"],
        json!([{"part": "control-plane", "components": 2}, {"part": "interface", "components": 1}])
    );
    assert_eq!(
        seen["ownSbom"]["components"],
        json!([
            {"name": "axum", "version": "0.8.8", "licence": "MIT", "parts": ["control-plane"]},
            {"name": "serde", "version": "1.0.228", "licence": "MIT OR Apache-2.0", "parts": ["control-plane", "interface"]}
        ])
    );

    let (status, headers, bytes) = app
        .download("/api/v1/transparency/sbom/control-plane", &token)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, control_plane);
    assert_eq!(
        headers[header::CONTENT_TYPE],
        "application/vnd.cyclonedx+json"
    );
    assert!(
        headers[header::CONTENT_DISPOSITION]
            .to_str()
            .expect("disposition")
            .contains("vectispire-control-plane.cdx.json")
    );
    let (status, _, bytes) = app
        .download("/api/v1/transparency/sbom/verifier", &token)
        .await;
    assert_eq!(
        (status, bytes.as_slice()),
        (StatusCode::OK, b"not json".as_slice())
    );
    let (status, _, _) = app
        .download("/api/v1/transparency/sbom/agent", &token)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, headers, archive) = app
        .download("/api/v1/transparency/dossier.zip", &token)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "application/zip");
    let files = vectispire_domain::checklists::document_zip::entries(&archive).expect("a zip");
    let names: Vec<&str> = files.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        [
            "dossier.json",
            "dossier.json.sig",
            "transparency.json",
            "vectispire-control-plane.cdx.json",
            "vectispire-verifier.cdx.json",
            "vectispire-interface.cdx.json",
            "VERIFY.txt",
        ]
    );
    let (_, _, published) = app.download("/api/v1/crypto/public-key.pub", &token).await;
    let key = vectispire_crypto::cosign::PublicKey::parse(&String::from_utf8_lossy(&published))
        .expect("key");
    let manifest = &files[0].1;
    assert!(
        key.verify(manifest, &String::from_utf8_lossy(&files[1].1)),
        "dossier.json.sig verifies"
    );
    // The offline verifier knows this document as the control plane writes it (S-14): the signature, the
    // manifest and every file it lists.
    let offline = vectispire_verify::verify(
        "dossier.zip",
        &archive,
        &vectispire_verify::Inputs {
            public_key: Some(String::from_utf8_lossy(&published).into_owned()),
            ..vectispire_verify::Inputs::default()
        },
    );
    assert_eq!(
        (offline.kind, offline.verdict),
        (
            vectispire_verify::Kind::TransparencyDossier,
            vectispire_verify::Verdict::Valid
        ),
        "{offline:#?}"
    );
    for (name, _) in &files[2..6] {
        assert!(
            offline.checks.iter().any(|c| c.ok && &c.name == name),
            "{name} was not checked: {offline:#?}"
        );
    }
    let document: Value = serde_json::from_slice(manifest).expect("manifest");
    assert_eq!(document["schema"], "vectispire-transparency-dossier");
    assert_eq!(document["generated_by"], "reader");
    // What it vouches for is signed with the claims: the control plane, never the agents (S-3).
    assert_eq!(document["scope"]["describes"], "control-plane");
    assert!(
        document["scope"]["statement"]
            .as_str()
            .is_some_and(|said| said.contains("does not describe the agents")),
        "{}",
        document["scope"]
    );
    let verify = String::from_utf8_lossy(&files.last().expect("VERIFY.txt").1).into_owned();
    assert!(verify.contains("does not describe the agents"), "{verify}");
    for (listed, (name, bytes)) in document["files"]
        .as_array()
        .expect("files")
        .iter()
        .zip(&files[2..6])
    {
        assert_eq!(listed["path"], name.as_str());
        assert_eq!(
            listed["sha256"],
            vectispire_kernel::digest::sha256_hex(bytes),
            "{name}"
        );
    }
    let answer: Value = serde_json::from_slice(&files[2].1).expect("transparency.json");
    assert_eq!(answer["ownSbom"], seen["ownSbom"]);
    // S-8: five dossiers per account in ten minutes; the sixth waits, and says how long.
    for _ in 1..5 {
        let (status, _, _) = app
            .download("/api/v1/transparency/dossier.zip", &token)
            .await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, headers, _) = app
        .download("/api/v1/transparency/dossier.zip", &token)
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(headers.contains_key(header::RETRY_AFTER), "{headers:?}");
    std::fs::remove_dir_all(&dir).expect("cleaned");

    // A build that carries none says so, and has none to serve.
    let bare = App::new("own_sbom_none").await;
    bare.account("dave", Role::User, false).await;
    let token = bare.token("dave").await;
    let (_, _, seen) = bare
        .call(Method::GET, "/api/v1/transparency", Some(&token), None)
        .await;
    assert_eq!(seen["ownSbom"], Value::Null, "{seen}");
    let (status, _, _) = bare
        .download("/api/v1/transparency/sbom/control-plane", &token)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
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
    // Read the other way, the same entries from the oldest: the trail's own order, the newest last.
    let (status, _, oldest) = app
        .call(
            Method::GET,
            "/api/v1/audit-log?limit=500&sort=timestamp",
            Some(&auditor),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{oldest}");
    let stamps = |page: &serde_json::Value| -> Vec<String> {
        page["items"]
            .as_array()
            .expect("items")
            .iter()
            .map(|e| e["id"].as_str().unwrap_or_default().to_owned())
            .collect()
    };
    let mut reversed = stamps(&page);
    reversed.reverse();
    assert_eq!(stamps(&oldest), reversed);
    assert_eq!(
        app.call(
            Method::GET,
            "/api/v1/audit-log?sort=user",
            Some(&auditor),
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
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

/// **The verdict counts an issue only when its state is exactly `open`.** MySQL's default collation is
/// case- and accent-insensitive, so `state = 'open'` lets `OPEN` and `öpen` through the statement; the row
/// is then read as its enum, and a spelling the enum does not carry is kept as it was and is open to nothing.
/// PostgreSQL's `where` already stops them. Either way the gate a pipeline asks gives the answer it gave when
/// the state was compared as text: the CI/CD verdict is a contract, and this is what holds it.
#[tokio::test]
async fn only_an_exactly_open_issue_reaches_the_verdict() {
    let app = App::new("gate_open_spelling").await;
    app.account("ciso", Role::Ciso, false).await;
    let token = app.token("ciso").await;
    let now = app.clock.now();
    let id = fixtures::repository(&app.db, "https://git.example/org/spelt.git", "spelt")
        .await
        .expect("repository");
    fixtures::scan(&app.db, id, "completed", now)
        .await
        .expect("scan");
    let issue = |fingerprint: &'static str, identifier: &'static str, state: &'static str| {
        fixtures::IssueFixture {
            repository: id,
            fingerprint,
            kind: "vulnerability",
            severity: "critical",
            identifier,
            kev: false,
            fix_versions: None,
            triage_status: "under_review",
            state,
        }
    };
    for (fingerprint, identifier, state) in [
        ("f-upper", "CVE-UPPER", "OPEN"),
        ("f-title", "CVE-TITLE", "Open"),
        ("f-accent", "CVE-ACCENT", "öpen"),
    ] {
        fixtures::issue(&app.db, &issue(fingerprint, identifier, state), now)
            .await
            .expect("issue");
    }
    let gate = json!({"repository_id": id});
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
        (verdict["passed"].as_bool(), verdict["evaluated"].as_u64()),
        (Some(true), Some(0)),
        "a state spelt otherwise than `open` is counted by no verdict: {verdict}"
    );

    fixtures::issue(&app.db, &issue("f-open", "CVE-OPEN", "open"), now)
        .await
        .expect("issue");
    let (_, _, verdict) = app
        .call(Method::POST, "/api/v1/gate", Some(&token), Some(gate))
        .await;
    assert_eq!(
        (verdict["passed"].as_bool(), verdict["evaluated"].as_u64()),
        (Some(false), Some(1)),
        "{verdict}"
    );
    let failing: Vec<&str> = verdict["violations"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v["identifier"].as_str())
        .collect();
    assert_eq!(failing, ["CVE-OPEN"], "{verdict}");
    assert_eq!(verdict["counts_by_severity"]["critical"], 1, "{verdict}");
}

#[tokio::test]
async fn gate_inputs_and_refusals() {
    let app = App::new("gate_refusals").await;
    app.account("ciso", Role::Ciso, false).await;
    app.account("dev", Role::Developer, false).await;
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
}

/// The coverage rule, as Java's gate applies it: the ecosystems of the target's inventory no installed rule
/// reads fail the verdict once a stored policy asks — not while only the shipped rule is installed (an
/// unconfigured instance), not for a target with no inventory — and the refusal is recorded and told to
/// the SIEM like any other.
#[tokio::test]
async fn the_coverage_rule_fails_a_target_whose_ecosystem_no_installed_rule_reads() {
    let app = App::new("gate_coverage").await;
    app.siem_on().await;
    app.account("ciso", Role::Ciso, false).await;
    let ciso = app.token("ciso").await;
    let target = scanned_repository(&app).await;
    let other = fixtures::repository(&app.db, "https://git.example/org/other.git", "other")
        .await
        .expect("repository");
    fixtures::scan(&app.db, other, "completed", app.clock.now())
        .await
        .expect("scan");
    let mut uncovered = full_policy("high");
    uncovered["failOnUncoveredLanguages"] = json!(true);
    let (status, _, _) = app
        .call(
            Method::PUT,
            "/api/v1/gate/policies/global",
            Some(&ciso),
            Some(uncovered),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let scan = fixtures::scalar(
        &app.db,
        &format!("select max(id) from t_scan where repo_id = {target}"),
    )
    .await
    .expect("scan");
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_component (scan_id, repo_id, name, version, purl, type) values
               ({scan}, {target}, 'left-pad', '1.3.0', 'pkg:npm/left-pad@1.3.0', 'library'),
               ({scan}, {target}, 'log4j-core', '2.17.1', 'pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1', 'library')"
        ),
    )
    .await
    .expect("inventory");
    let verdict_of = |repository: i64| {
        let app = &app;
        let ciso = &ciso;
        async move {
            let (status, _, verdict) = app
                .call(
                    Method::POST,
                    "/api/v1/gate",
                    Some(ciso),
                    Some(json!({"repository_id": repository})),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{verdict}");
            verdict
        }
    };

    // Only the shipped rule installed: unconfigured, and Java fails no build for it.
    assert_eq!(verdict_of(target).await["passed"], true);

    fixtures::execute(
        &app.db,
        r#"insert into t_semgrep_rule_set (name, files, content_hash, rule_count, file_count, size_bytes, is_active, uploaded_at)
           values ('team rules', '[{"path":"rule-0001.yaml","originalName":"java/sqli.yaml","content":"rules: []"}]', 'abc123', 1, 1, 9, true, '2026-06-01 12:00:00')"#,
    )
    .await
    .expect("rules");
    let verdict = verdict_of(target).await;
    assert_eq!(verdict["passed"], false, "{verdict}");
    let violations = verdict["violations"].as_array().expect("violations");
    assert_eq!(violations.len(), 1, "{verdict}");
    assert_eq!(violations[0]["rule"], "coverage");
    assert!(violations[0]["issueId"].is_null());
    assert_eq!(
        violations[0]["reason"],
        "no installed rule covers npm \u{2014} this target's code was not examined"
    );
    // The same verdict on a target with no inventory: nothing uncovered.
    assert_eq!(verdict_of(other).await["passed"], true);

    // Recorded, and told to the SIEM, as a refusal for any other rule.
    assert_eq!(
        fixtures::scalar(
            &app.db,
            &format!("select count(*) from t_gate_verdict where repo_id = {target} and passed = false and violations = 1"),
        )
        .await
        .expect("register"),
        1
    );
    let events = app.siem_events().await;
    assert!(
        events.iter().any(|e| e.contains("SECURITY_GATE_FAILED")
            && e.contains("1 violation(s) against the global policy")),
        "{events:?}"
    );

    // A rule for the language closes the gap.
    fixtures::execute(
        &app.db,
        r#"update t_semgrep_rule_set set files = '[{"path":"rule-0001.yaml","originalName":"java/sqli.yaml","content":"rules: []"},{"path":"rule-0002.yaml","originalName":"javascript/xss.yaml","content":"rules: []"}]'"#,
    )
    .await
    .expect("rules");
    assert_eq!(verdict_of(target).await["passed"], true);

    // Stored rules that no longer read back are Java's refusal, never the bundled rule alone.
    fixtures::execute(&app.db, "update t_semgrep_rule_set set files = 'not json'")
        .await
        .expect("corrupt");
    let (status, _, problem) = app
        .call(
            Method::POST,
            "/api/v1/gate",
            Some(&ciso),
            Some(json!({"repository_id": target})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
}

// ---- The agent protocol: an external contract, Java's answers. ----

const NOT_AN_AGENT: &str = "API key absent, invalid, or without the \"agent\" scope.";
const AGENT: &str = "6f1c1a52-6a0e-4a35-9a43-0d3c2b1a0001";
/// The seed of 32 sevens — the one the JVM signed the attestation vectors with.
const SEED: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";

impl App {
    /// A request with any headers and a raw body — the agent signs bytes, not a JSON value.
    async fn send(
        &self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::USER_AGENT, "agent-test");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        if !body.is_empty() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        let response = self
            .router
            .clone()
            .oneshot(request.body(Body::from(body.to_vec())).expect("request"))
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

    /// An integration key carrying `scopes`; the key itself, as it was shown once.
    async fn integration_key(&self, id: &str, scopes: &str, expires_at: Option<Instant>) -> String {
        let key = format!("zsk_{}", id.replace('-', "").repeat(2));
        let hash = vectispire_crypto::hash_password_with(&key, 64, 1, 1).expect("hash");
        fixtures::api_key(
            &self.db,
            id,
            &key[..12],
            &hash,
            scopes,
            expires_at,
            self.clock.now(),
        )
        .await
        .expect("key");
        key
    }

    /// An enabled agent with its key; the key.
    async fn agent(&self, id: &str, name: &str, signing_public_key: Option<&str>) -> String {
        let key_id = format!("{}k", &id[..35]);
        let key = self.integration_key(&key_id, "agent", None).await;
        let agent = fixtures::AgentFixture {
            id,
            name,
            key_id: &key_id,
            enabled: true,
            max_concurrent: Some(4),
            signing_public_key,
        };
        fixtures::agent(&self.db, &agent, self.clock.now())
            .await
            .expect("agent");
        key
    }

    async fn held_scan(&self, worker: &str, attempts: i32) -> i64 {
        let repository = fixtures::repository(
            &self.db,
            &format!("https://git.example/held/{worker}/{attempts}.git"),
            "held",
        )
        .await
        .expect("repository");
        let lease = self.clock.now() + Duration::minutes(5);
        fixtures::claimed_scan(
            &self.db,
            repository,
            worker,
            attempts,
            lease,
            self.clock.now(),
        )
        .await
        .expect("scan")
    }
}

fn bearer(key: &str) -> String {
    format!("Bearer {key}")
}

#[tokio::test]
async fn the_agent_protocol_answers_only_an_enabled_agent() {
    let app = App::new("agent_auth").await;
    let key = app.agent(AGENT, "edge-1", None).await;
    let hello = json!({"contract_version": "1"}).to_string();
    let hello = hello.as_bytes();
    let refused = |(status, problem): (StatusCode, Value)| {
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{problem}");
        assert_eq!(problem["code"], "authentication-required");
        problem["detail"].as_str().unwrap_or_default().to_owned()
    };

    // Nothing, a session, a key without the scope, an unknown key, an expired key: one sentence.
    assert_eq!(
        refused(
            app.send(Method::POST, "/api/v1/agent/hello", &[], hello)
                .await
        ),
        NOT_AN_AGENT
    );
    app.account("operator", Role::Superuser, false).await;
    let session = app.token("operator").await;
    assert_eq!(
        refused(
            app.send(
                Method::POST,
                "/api/v1/agent/hello",
                &[("authorization", &bearer(&session))],
                hello
            )
            .await
        ),
        NOT_AN_AGENT
    );
    let ci = app
        .integration_key(
            "6f1c1a52-6a0e-4a35-9a43-0d3c2b1a00c1",
            "read,scan,export",
            None,
        )
        .await;
    assert_eq!(
        refused(
            app.send(
                Method::POST,
                "/api/v1/agent/hello",
                &[("authorization", &bearer(&ci))],
                hello
            )
            .await
        ),
        NOT_AN_AGENT
    );
    // An agent's own key, issued without the scope.
    let unscoped_id = "6f1c1a52-6a0e-4a35-9a43-0d3c2b1a00a1";
    let unscoped = app.integration_key(unscoped_id, "read,scan", None).await;
    let agent = fixtures::AgentFixture {
        id: "6f1c1a52-6a0e-4a35-9a43-0d3c2b1a00a2",
        name: "unscoped",
        key_id: unscoped_id,
        enabled: true,
        max_concurrent: None,
        signing_public_key: None,
    };
    fixtures::agent(&app.db, &agent, app.clock.now())
        .await
        .expect("agent");
    assert_eq!(
        refused(
            app.send(
                Method::POST,
                "/api/v1/agent/hello",
                &[("authorization", &bearer(&unscoped))],
                hello
            )
            .await
        ),
        NOT_AN_AGENT
    );
    let forged = format!("{}{}", &key[..12], "x".repeat(40));
    assert_eq!(
        refused(
            app.send(
                Method::POST,
                "/api/v1/agent/hello",
                &[("authorization", &bearer(&forged))],
                hello
            )
            .await
        ),
        NOT_AN_AGENT
    );
    let expired_id = "6f1c1a52-6a0e-4a35-9a43-0d3c2b1a00e1";
    let expired = app
        .integration_key(expired_id, "agent", Some(app.clock.now()))
        .await;
    let agent = fixtures::AgentFixture {
        id: "6f1c1a52-6a0e-4a35-9a43-0d3c2b1a00e2",
        name: "expired",
        key_id: expired_id,
        enabled: true,
        max_concurrent: None,
        signing_public_key: None,
    };
    fixtures::agent(&app.db, &agent, app.clock.now())
        .await
        .expect("agent");
    assert_eq!(
        refused(
            app.send(
                Method::POST,
                "/api/v1/agent/hello",
                &[("authorization", &bearer(&expired))],
                hello
            )
            .await
        ),
        NOT_AN_AGENT
    );

    // A disabled agent is named: its operator has something to fix.
    let disabled_id = "6f1c1a52-6a0e-4a35-9a43-0d3c2b1a00d1";
    let disabled = app.integration_key(disabled_id, "agent", None).await;
    let agent = fixtures::AgentFixture {
        id: "6f1c1a52-6a0e-4a35-9a43-0d3c2b1a00d2",
        name: "retired",
        enabled: false,
        key_id: disabled_id,
        max_concurrent: None,
        signing_public_key: None,
    };
    fixtures::agent(&app.db, &agent, app.clock.now())
        .await
        .expect("agent");
    assert_eq!(
        refused(
            app.send(
                Method::POST,
                "/api/v1/agent/hello",
                &[("authorization", &bearer(&disabled))],
                hello
            )
            .await
        ),
        "Agent \"retired\" is disabled."
    );

    // Every agent route, not only hello.
    for (method, path) in [
        (Method::PUT, "/api/v1/agent/executors"),
        (Method::POST, "/api/v1/agent/jobs/1/heartbeat"),
        (Method::POST, "/api/v1/agent/jobs/1/failure"),
    ] {
        assert_eq!(
            refused(app.send(method, path, &[], b"{}").await),
            NOT_AN_AGENT,
            "{path}"
        );
    }

    // The X-API-Key alias, and the key's use recorded.
    let (status, body) = app
        .send(
            Method::POST,
            "/api/v1/agent/hello",
            &[("x-api-key", &key)],
            hello,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let used = format!(
        "select count(*) from t_api_key where id = '{}k' and last_used_at is not null",
        &AGENT[..35]
    );
    assert_eq!(fixtures::scalar(&app.db, &used).await.expect("count"), 1);
}

#[tokio::test]
async fn hello_checks_the_contract_and_records_what_the_agent_says() {
    let app = App::new("agent_hello").await;
    let key = app.agent(AGENT, "edge-1", None).await;
    let auth = bearer(&key);
    let headers = [("authorization", auth.as_str())];

    for (announced, shown) in [(json!("0"), "0"), (Value::Null, "unknown")] {
        let body = json!({"contract_version": announced}).to_string();
        let (status, problem) = app
            .send(
                Method::POST,
                "/api/v1/agent/hello",
                &headers,
                body.as_bytes(),
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{problem}");
        let detail = problem["detail"].as_str().expect("detail");
        assert!(
            detail.starts_with(&format!(
                "This agent speaks contract \"{shown}\" and Vectispire serves contract "
            )),
            "{detail}"
        );
    }

    let body = json!({
        "contract_version": " 1 ",
        "hostname": "  runner-7  ",
        "platform": "   ",
        "version": "0.12.0",
        "executors": [
            {"kind": "docker", "available": true, "targets": ["repository", null, "container"], "detail": null},
            null
        ]
    })
    .to_string();
    let (status, hello) = app
        .send(
            Method::POST,
            "/api/v1/agent/hello",
            &headers,
            body.as_bytes(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{hello}");
    assert_eq!(
        hello,
        json!({"id": AGENT, "name": "edge-1", "contractVersion": "1", "maxConcurrent": 4, "credentialsMode": "sealed"})
    );
    let said = fixtures::pairs(
        &app.db,
        &format!("select hostname, contract_version from t_agent where id = '{AGENT}'"),
    )
    .await
    .expect("agent");
    assert_eq!(said, [("runner-7".to_owned(), "1".to_owned())]);
    // A blank field is absent, not an empty string.
    let blank = format!(
        "select count(*) from t_agent where id = '{AGENT}' and platform is null and last_seen_at is not null"
    );
    assert_eq!(fixtures::scalar(&app.db, &blank).await.expect("count"), 1);
    let executors = fixtures::texts(
        &app.db,
        &format!("select executors from t_agent where id = '{AGENT}'"),
    )
    .await
    .expect("executors");
    assert_eq!(
        executors,
        [
            r#"[{"kind":"docker","available":true,"targets":["repository","container"],"detail":null}]"#
        ]
    );

    // The executors report: a list, or a 400.
    let (status, problem) = app
        .send(Method::PUT, "/api/v1/agent/executors", &headers, b"{}")
        .await;
    assert_eq!(
        (status, problem["detail"].as_str()),
        (
            StatusCode::BAD_REQUEST,
            Some("An executors report needs an \"executors\" list.")
        )
    );
    let report = json!({"executors": [{"kind": "kubernetes", "available": false, "targets": [], "detail": "no service account"}]}).to_string();
    let (status, _) = app
        .send(
            Method::PUT,
            "/api/v1/agent/executors",
            &headers,
            report.as_bytes(),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let executors = fixtures::texts(
        &app.db,
        &format!("select executors from t_agent where id = '{AGENT}'"),
    )
    .await
    .expect("executors");
    assert_eq!(
        executors,
        [r#"[{"kind":"kubernetes","available":false,"targets":[],"detail":"no service account"}]"#]
    );
}

#[tokio::test]
async fn a_heartbeat_renews_only_the_holder_s_lease() {
    let app = App::new("agent_heartbeat").await;
    let key = app.agent(AGENT, "edge-1", None).await;
    let auth = bearer(&key);
    let headers = [("authorization", auth.as_str())];
    let mine = app.held_scan(AGENT, 1).await;
    let theirs = app.held_scan("another-worker", 1).await;

    let (status, _) = app
        .send(
            Method::POST,
            &format!("/api/v1/agent/jobs/{mine}/heartbeat"),
            &headers,
            b"",
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, problem) = app
        .send(
            Method::POST,
            &format!("/api/v1/agent/jobs/{theirs}/heartbeat"),
            &headers,
            b"",
        )
        .await;
    assert_eq!(
        (status, problem["detail"].as_str()),
        (
            StatusCode::CONFLICT,
            Some("This scan is no longer yours: its lease was taken over.")
        )
    );
    let (status, _) = app
        .send(
            Method::POST,
            "/api/v1/agent/jobs/abc/heartbeat",
            &headers,
            b"",
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // The lease moved past the five minutes the fixture gave it: twenty from now.
    let renewed = format!(
        "select count(*) from t_scan where id = {mine} and lease_expires_at > (select lease_expires_at from t_scan where id = {theirs})"
    );
    assert_eq!(fixtures::scalar(&app.db, &renewed).await.expect("count"), 1);
}

#[tokio::test]
async fn a_failure_report_releases_the_attempt_once_and_audits_it() {
    let app = App::new("agent_failure").await;
    let key = app.agent(AGENT, "edge-1", None).await;
    let auth = bearer(&key);
    let headers = [("authorization", auth.as_str())];
    let scan = app.held_scan(AGENT, 1).await;
    let path = format!("/api/v1/agent/jobs/{scan}/failure");

    for unreadable in [
        &b"not json"[..],
        br#"{"attempt": 0}"#,
        br#"{"reason": "x"}"#,
    ] {
        let (status, problem) = app.send(Method::POST, &path, &headers, unreadable).await;
        assert_eq!(
            (status, problem["detail"].as_str()),
            (
                StatusCode::BAD_REQUEST,
                Some("A failure report needs a JSON body naming the attempt, from 1.")
            )
        );
    }

    let report = br#"{"attempt": 1, "reason": "clone failed: https://oauth2:ghp_abc@github.com/o/r.git", "kind": "transient"}"#;
    let (status, outcome) = app.send(Method::POST, &path, &headers, report).await;
    assert_eq!(status, StatusCode::OK, "{outcome}");
    assert_eq!(
        outcome,
        json!({"retried": true, "attempt": 1, "maxAttempts": 3, "permanent": false, "retryAt": "2026-06-01T12:01:00Z"})
    );
    let stored = fixtures::pairs(
        &app.db,
        &format!("select status, error from t_scan where id = {scan} and claimed_by is null"),
    )
    .await
    .expect("scan");
    assert_eq!(
        stored,
        [(
            "pending".to_owned(),
            "Attempt 1 of 3 could not run on agent \"edge-1\"; the scan is back in the queue, not before 2026-06-01T12:01:00Z: \
             clone failed: https://***@github.com/o/r.git"
                .to_owned()
        )]
    );
    assert_eq!(
        app.audited("AGENT_SCAN_FAILED").await,
        [(
            scan.to_string(),
            "Agent \"edge-1\" reported it could not run attempt 1 of 3 of the scan, a transient failure (not attested); \
             back in the queue, not before 2026-06-01T12:01:00Z."
                .to_owned()
        )]
    );

    // Applied once: the same report again, or a report for a scan the agent does not hold.
    let (status, problem) = app.send(Method::POST, &path, &headers, report).await;
    assert_eq!(
        (status, problem["detail"].as_str()),
        (
            StatusCode::CONFLICT,
            Some(
                "This scan is not yours at that attempt: the report was already applied, or the lease was taken over."
            )
        )
    );

    // The last attempt fails the scan.
    let last = app.held_scan(AGENT, 3).await;
    let (status, outcome) = app
        .send(
            Method::POST,
            &format!("/api/v1/agent/jobs/{last}/failure"),
            &headers,
            br#"{"attempt": 3}"#,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{outcome}");
    assert_eq!(
        outcome,
        json!({"retried": false, "attempt": 3, "maxAttempts": 3, "permanent": false, "retryAt": null})
    );
    let error = fixtures::texts(
        &app.db,
        &format!("select error from t_scan where id = {last} and status = 'failed'"),
    )
    .await
    .expect("scan");
    assert_eq!(
        error,
        [
            "Attempt 3 of 3 could not run on agent \"edge-1\", and it was the last: the agent gave no reason."
        ]
    );
}

#[tokio::test]
async fn a_pinned_agent_s_failure_report_must_be_signed() {
    let app = App::new("agent_signed").await;
    let pinned = vectispire_crypto::attestation::public_key(SEED).expect("public key");
    let key = app.agent(AGENT, "edge-1", Some(&pinned)).await;
    let auth = bearer(&key);
    let scan = app.held_scan(AGENT, 1).await;
    let path = format!("/api/v1/agent/jobs/{scan}/failure");
    let report = br#"{"attempt": 1, "kind": "permanent", "reason": "no such image"}"#;
    let header = vectispire_crypto::attestation::HEADER;
    let refusal = "This agent's reports must be signed: the X-Vectispire-Agent-Signature header is absent or does not verify against the key pinned for \"edge-1\".";

    let (status, problem) = app
        .send(Method::POST, &path, &[("authorization", &auth)], report)
        .await;
    assert_eq!(
        (status, problem["detail"].as_str()),
        (StatusCode::FORBIDDEN, Some(refusal))
    );
    assert_eq!(problem["code"], "forbidden");
    // Signed for another scan, or as a result rather than a failure: the same refusal.
    use vectispire_crypto::attestation::{Report, sign};
    for wrong in [
        sign(Report::Failure, SEED, scan + 1, report),
        sign(Report::Result, SEED, scan, report),
    ] {
        let wrong = wrong.expect("signature");
        let (status, _) = app
            .send(
                Method::POST,
                &path,
                &[("authorization", &auth), (header, &wrong)],
                report,
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let refused = app.audited("AGENT_RESULT_REFUSED").await;
    assert_eq!(refused.len(), 3);
    assert_eq!(
        refused[0].1,
        "Failure report submitted with no attestation by agent \"edge-1\", whose signing key is pinned. The scan was left as it was."
    );
    assert!(
        refused[1]
            .1
            .starts_with("Failure report submitted with an attestation that does not verify")
    );
    let untouched =
        format!("select count(*) from t_scan where id = {scan} and status = 'scanning'");
    assert_eq!(
        fixtures::scalar(&app.db, &untouched).await.expect("count"),
        1
    );

    let signature = sign(Report::Failure, SEED, scan, report).expect("signature");
    let (status, outcome) = app
        .send(
            Method::POST,
            &path,
            &[("authorization", &auth), (header, &signature)],
            report,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{outcome}");
    assert_eq!(
        outcome,
        json!({"retried": false, "attempt": 1, "maxAttempts": 3, "permanent": true, "retryAt": null})
    );
    assert_eq!(
        app.audited("AGENT_SCAN_FAILED").await[0].1,
        "Agent \"edge-1\" reported it could not run attempt 1 of 3 of the scan, a permanent failure, attestation verified; the scan failed."
    );
}

// ---- The claim: GET /api/v1/agent/jobs. ----

impl App {
    async fn poll(&self, key: &str, wait: &str) -> (StatusCode, Option<String>, Value) {
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!("/api/v1/agent/jobs?wait={wait}"))
            .header(header::AUTHORIZATION, bearer(key))
            .body(Body::empty())
            .expect("request");
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("response");
        let status = response.status();
        let limit = response
            .headers()
            .get("x-vectispire-max-concurrent")
            .map(|v| v.to_str().expect("ascii").to_owned());
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        (
            status,
            limit,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn image_scan(&self, image: &str, minutes_ago: i64, label: Option<&str>) -> i64 {
        let container = fixtures::container(&self.db, image, "1.0")
            .await
            .expect("container");
        let scan = fixtures::PendingScan {
            repository: None,
            container: Some(container),
            required_label: label,
            created_at: self.clock.now() - Duration::minutes(minutes_ago),
            not_before: None,
        };
        fixtures::pending_scan(&self.db, &scan).await.expect("scan")
    }

    async fn status_of(&self, scan: i64) -> String {
        fixtures::texts(
            &self.db,
            &format!("select status from t_scan where id = {scan}"),
        )
        .await
        .expect("status")
        .remove(0)
    }
}

/// A claim announces no contract: it is held to the one the agent's last hello recorded. An agent left
/// running across an upgrade that dropped that contract is refused — 409, the fix named — before a
/// scan is taken for it, and one served again claims again.
#[tokio::test]
async fn a_claim_is_refused_when_the_contract_its_hello_recorded_is_not_served() {
    let app = App::new("agent_claim_contract").await;
    let key = app.agent(AGENT, "edge-1", None).await;
    let scan = app.image_scan("team/api", 10, None).await;
    let recorded =
        |value: &str| format!("update t_agent set contract_version = {value} where id = '{AGENT}'");

    for (stored, fix) in [
        (
            "'99'",
            "so no work is handed to it. Upgrade the control plane first, then its agents.",
        ),
        ("'0'", "so no work is handed to it. Update the agent."),
        (
            "null",
            "it says hello before it claims work. Update the agent.",
        ),
    ] {
        fixtures::execute(&app.db, &recorded(stored))
            .await
            .expect("contract");
        let (status, limit, problem) = app.poll(&key, "0").await;
        assert_eq!(status, StatusCode::CONFLICT, "{stored}: {problem}");
        assert_eq!(problem["code"], "conflict", "{problem}");
        let detail = problem["detail"].as_str().expect("detail");
        assert!(detail.ends_with(fix), "{stored}: {detail}");
        assert_eq!(limit, None, "refused before the answer is shaped");
        assert_eq!(app.status_of(scan).await, "pending", "nothing taken for it");
    }

    // Its hello records a served number again, and the claim goes through.
    let (status, _) = app
        .send(
            Method::POST,
            "/api/v1/agent/hello",
            &[("authorization", bearer(&key).as_str())],
            br#"{"contract_version": "1"}"#,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, task) = app.poll(&key, "0").await;
    assert_eq!(status, StatusCode::OK, "{task}");
    assert_eq!(task["scanId"], scan);
}

#[tokio::test]
async fn a_claim_hands_an_image_task_within_the_agent_s_limit() {
    let app = App::new("agent_claim").await;
    let key = app.agent(AGENT, "edge-1", None).await;
    fixtures::execute(
        &app.db,
        &format!("update t_agent set max_concurrent = 1 where id = '{AGENT}'"),
    )
    .await
    .expect("limit");
    let first = app.image_scan("team/api", 10, None).await;
    let second = app.image_scan("team/web", 5, None).await;

    let (status, limit, task) = app.poll(&key, "0").await;
    assert_eq!(
        (status, limit.as_deref()),
        (StatusCode::OK, Some("1")),
        "{task}"
    );
    assert_eq!(
        task,
        json!({"scanId": first, "attempt": 1, "task": {
            "target": {"kind": "image", "reference": {"registry": null, "imageName": "team/api", "tag": "1.0"}, "platform": null},
            "rulesHash": null, "steps": ["DEPENDENCIES"], "plugins": []}})
    );
    let held = format!(
        "select count(*) from t_scan where id = {first} and status = 'scanning' and claimed_by = '{AGENT}' and attempts = 1 and lease_expires_at is not null"
    );
    assert_eq!(fixtures::scalar(&app.db, &held).await.expect("held"), 1);

    // Work is waiting and the agent is at its limit: nothing, and the limit said.
    let (status, limit, _) = app.poll(&key, "0").await;
    assert_eq!(
        (status, limit.as_deref()),
        (StatusCode::NO_CONTENT, Some("1"))
    );
    assert_eq!(app.status_of(second).await, "pending");

    // A lease the agent stopped renewing holds no slot.
    fixtures::execute(
        &app.db,
        &format!("update t_scan set lease_expires_at = '2026-06-01 11:00:00' where id = {first}"),
    )
    .await
    .expect("lapse");
    let (status, _, task) = app.poll(&key, "0").await;
    assert_eq!(
        (status, task["scanId"].as_i64()),
        (StatusCode::OK, Some(second))
    );

    // A raised limit is the next claim's.
    fixtures::execute(
        &app.db,
        &format!("update t_agent set max_concurrent = 2 where id = '{AGENT}'"),
    )
    .await
    .expect("limit");
    let third = app.image_scan("team/db", 1, None).await;
    let (status, limit, task) = app.poll(&key, "0").await;
    assert_eq!(
        (status, limit.as_deref(), task["scanId"].as_i64()),
        (StatusCode::OK, Some("2"), Some(third))
    );
    // Two live leases under a limit of two: full again.
    app.image_scan("team/cache", 0, None).await;
    assert_eq!(app.poll(&key, "0").await.0, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_claim_follows_labels_executors_and_delays() {
    let app = App::new("agent_claim_select").await;
    let key = app.agent(AGENT, "edge-1", None).await;
    let now = app.clock.now();
    // Oldest of all, and for an agent labelled `nobody`: it waits, its attempts unspent.
    let repository = fixtures::repository(&app.db, "https://git.example/a.git", "a")
        .await
        .expect("repository");
    let queued = fixtures::PendingScan {
        repository: Some(repository),
        container: None,
        required_label: Some("nobody"),
        created_at: now - Duration::minutes(60),
        not_before: None,
    };
    let source = fixtures::pending_scan(&app.db, &queued)
        .await
        .expect("scan");
    let gpu = app.image_scan("team/gpu", 50, Some("gpu")).await;
    let container = fixtures::container(&app.db, "team/later", "1.0")
        .await
        .expect("container");
    let later = fixtures::PendingScan {
        repository: None,
        container: Some(container),
        required_label: None,
        created_at: now - Duration::minutes(40),
        not_before: Some(now + Duration::minutes(1)),
    };
    let delayed = fixtures::pending_scan(&app.db, &later).await.expect("scan");

    assert_eq!(app.poll(&key, "0").await.0, StatusCode::NO_CONTENT);
    let untouched = format!(
        "select count(*) from t_scan where id in ({source}, {gpu}, {delayed}) and status = 'pending' and attempts = 0"
    );
    assert_eq!(
        fixtures::scalar(&app.db, &untouched).await.expect("count"),
        3
    );

    let auth = bearer(&key);
    let able = json!({"executors": [{"kind": "docker", "available": true, "targets": ["container", "repository"]}]});
    let unable = json!({"executors": [{"kind": "docker", "available": false, "targets": ["container"]}, {"kind": "git", "available": true, "targets": ["repository"]}]});

    // Carrying other labels: the labelled scan is not this agent's.
    app.send(
        Method::PUT,
        "/api/v1/agent/executors",
        &[("authorization", &auth)],
        able.to_string().as_bytes(),
    )
    .await;
    fixtures::execute(
        &app.db,
        &format!("update t_agent set labels = 'arm, other' where id = '{AGENT}'"),
    )
    .await
    .expect("labels");
    assert_eq!(app.poll(&key, "0").await.0, StatusCode::NO_CONTENT);

    // The right label — matched whatever its case and spaces — but no available executor runs an
    // image: nothing, and no 412 — the executor is down, not the key.
    fixtures::execute(
        &app.db,
        &format!("update t_agent set labels = ' GPU , other' where id = '{AGENT}'"),
    )
    .await
    .expect("labels");
    app.send(
        Method::PUT,
        "/api/v1/agent/executors",
        &[("authorization", &auth)],
        unable.to_string().as_bytes(),
    )
    .await;
    assert_eq!(app.poll(&key, "0").await.0, StatusCode::NO_CONTENT);

    // Able to: the labelled scan.
    app.send(
        Method::PUT,
        "/api/v1/agent/executors",
        &[("authorization", &auth)],
        able.to_string().as_bytes(),
    )
    .await;
    let (status, _, task) = app.poll(&key, "0").await;
    assert_eq!(
        (status, task["scanId"].as_i64()),
        (StatusCode::OK, Some(gpu)),
        "{task}"
    );
    assert_eq!(app.status_of(source).await, "pending");
    assert_eq!(app.status_of(delayed).await, "pending");

    // A delayed scan ahead in the queue does not hide a due one behind it.
    fixtures::execute(
        &app.db,
        &format!("update t_agent set max_concurrent = 4 where id = '{AGENT}'"),
    )
    .await
    .expect("limit");
    let due = app.image_scan("team/due", 30, None).await;
    let (status, _, task) = app.poll(&key, "0").await;
    assert_eq!(
        (status, task["scanId"].as_i64()),
        (StatusCode::OK, Some(due)),
        "{task}"
    );
    assert_eq!(app.status_of(delayed).await, "pending");
}

#[tokio::test]
async fn a_scan_whose_target_is_gone_fails_at_the_claim_and_a_wait_is_honoured() {
    let app = App::new("agent_claim_wait").await;
    let key = app.agent(AGENT, "edge-1", None).await;
    let broken = fixtures::PendingScan {
        repository: None,
        container: None,
        required_label: None,
        created_at: app.clock.now(),
        not_before: None,
    };
    let broken = fixtures::pending_scan(&app.db, &broken)
        .await
        .expect("scan");

    assert_eq!(app.poll(&key, "0").await.0, StatusCode::NO_CONTENT);
    let stored = fixtures::pairs(
        &app.db,
        &format!("select status, error from t_scan where id = {broken}"),
    )
    .await
    .expect("scan");
    assert_eq!(
        stored,
        [(
            "failed".to_owned(),
            format!(
                "Attempt 1 of 3 could not run for agent \"edge-1\", and another attempt would meet the same refusal: Scan {broken} names neither a repository nor a container."
            )
        )]
    );

    let (status, _, problem) = app.poll(&key, "soon").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");

    // A scan queued while the agent waits is handed to it before the wait runs out.
    let db = app.db.clone();
    let now = app.clock.now();
    // Only the scan is written inside the wait: the target is filed before it, so a loaded server
    // cannot spend the five seconds on rows the test needs nothing from.
    let container = fixtures::container(&app.db, "team/late", "2.0")
        .await
        .expect("container");
    let queue = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(1_200)).await;
        let scan = fixtures::PendingScan {
            repository: None,
            container: Some(container),
            required_label: None,
            created_at: now,
            not_before: None,
        };
        fixtures::pending_scan(&db, &scan).await.expect("scan")
    });
    // A wait far longer than the scan takes to arrive: what is checked is that it is handed over before
    // the wait runs out, not how fast a loaded server writes a row — five seconds failed under four
    // campaigns at once.
    let started = std::time::Instant::now();
    let (status, _, task) = app.poll(&key, "25").await;
    let late = queue.await.expect("queued");
    assert_eq!(
        (status, task["scanId"].as_i64()),
        (StatusCode::OK, Some(late)),
        "{task}"
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(25));

    // Nothing to take: the answer comes when the wait has run out, not before.
    let started = std::time::Instant::now();
    let (status, _, _) = app.poll(&key, "1").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        started.elapsed() >= std::time::Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    // Past thirty seconds a wait is held to thirty; a negative one is none.
    let started = std::time::Instant::now();
    assert_eq!(app.poll(&key, "-5").await.0, StatusCode::NO_CONTENT);
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
}

// ---- The sealing key: POST /api/v1/agent/sealing-key. ----

/// From `java parity/Sealing.java`: an X25519 key, a generation, and the pinned key's (seed 32 × 7)
/// signatures over them for AGENT — the current statement and the one an older agent signed.
const SEALING_KEY: &str = "MCowBQYDK2VuAyEAV9tLNZ8jrl4Ubk4lEgVnBHIlBjSMFQwUdT0Mkz0E1CE=";
const SEALING_GENERATION: i64 = 1_767_225_600_000;
const SIGNED_BY_AN_OLDER_AGENT: &str =
    "0GrL+yZK/z3fwcR/6UrwBCioTNSGkPlV9c79rx/KwERf5P4+gVesqGlGch50Sa46rw5dO6y81XBTjN9cgvv3DQ==";

#[tokio::test]
async fn a_sealing_key_is_believed_only_signed_by_the_pinned_key_and_never_older() {
    use vectispire_crypto::sealing::{KeyPair, sign_announcement};
    let app = App::new("agent_sealing_key").await;
    let agent_id = vectispire_kernel::ids::AgentId(AGENT.parse().expect("uuid"));
    let announce = |key: &str, generation: i64, signature: Option<&str>| {
        json!({"public_key": key, "generation": generation, "signature": signature}).to_string()
    };
    let signed = |key: &str, generation: i64| {
        sign_announcement(SEED, agent_id, generation, key).expect("signature")
    };

    // No pinned key: nothing to verify against, so nothing is believed — the administrator's fix.
    let unpinned = app
        .agent("6f1c1a52-6a0e-4a35-9a43-0d3c2b1a0f01", "unpinned", None)
        .await;
    let auth = bearer(&unpinned);
    let (status, problem) = app
        .send(
            Method::POST,
            "/api/v1/agent/sealing-key",
            &[("authorization", &auth)],
            announce(SEALING_KEY, 5, Some("x")).as_bytes(),
        )
        .await;
    assert_eq!(
        (status, problem["code"].as_str()),
        (StatusCode::PRECONDITION_FAILED, Some("precondition-failed")),
        "{problem}"
    );
    assert!(
        problem["detail"]
            .as_str()
            .expect("detail")
            .starts_with("No signing key is pinned for agent \"unpinned\"")
    );

    let pinned = vectispire_crypto::attestation::public_key(SEED).expect("public key");
    let key = app.agent(AGENT, "edge-1", Some(&pinned)).await;
    let auth = bearer(&key);
    let post = |body: String| {
        let auth = auth.clone();
        let app = &app;
        async move {
            app.send(
                Method::POST,
                "/api/v1/agent/sealing-key",
                &[("authorization", &auth)],
                body.as_bytes(),
            )
            .await
        }
    };

    for unreadable in [
        announce("not a key", 5, Some("x")),
        announce(SEALING_KEY, 0, Some("x")),
        json!({"generation": 5}).to_string(),
    ] {
        let (status, problem) = post(unreadable).await;
        assert_eq!(
            (status, problem["detail"].as_str()),
            (
                StatusCode::BAD_REQUEST,
                Some(
                    "A sealing key announcement needs an X25519 public key, a positive generation and a signature."
                )
            )
        );
    }

    // Not signed by the pinned key, or signed by an agent from before bound envelopes: refused, audited, named.
    let stranger = KeyPair::generate();
    let forged = sign_announcement(
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        agent_id,
        5,
        stranger.public_key(),
    )
    .expect("signature");
    let (status, problem) = post(announce(stranger.public_key(), 5, Some(&forged))).await;
    assert_eq!(
        (status, problem["detail"].as_str()),
        (
            StatusCode::FORBIDDEN,
            Some(
                "The sealing key's signature does not verify against the signing key pinned for \"edge-1\". No credential will be sealed for it."
            )
        )
    );
    assert_eq!(
        post(announce(
            SEALING_KEY,
            SEALING_GENERATION,
            Some(SIGNED_BY_AN_OLDER_AGENT)
        ))
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let refused = app.audited("AGENT_SEALING_KEY_REFUSED").await;
    assert_eq!(refused.len(), 2);
    assert_eq!(refused[0].0, AGENT);
    assert_eq!(
        refused[0].1,
        "Sealing key refused for agent \"edge-1\": its signature does not verify against the pinned signing key. No credential is sealed for it."
    );
    assert!(
        refused[1]
            .1
            .contains("signed by an agent older than this control plane"),
        "{}",
        refused[1].1
    );
    let held =
        format!("select count(*) from t_agent where id = '{AGENT}' and sealing_public_key is null");
    assert_eq!(fixtures::scalar(&app.db, &held).await.expect("count"), 1);

    // Signed: accepted and audited once; the same announcement again is not refused for being consistent.
    let (status, problem) = post(announce(
        SEALING_KEY,
        SEALING_GENERATION,
        Some(&signed(SEALING_KEY, SEALING_GENERATION)),
    ))
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{problem}");
    assert_eq!(
        post(announce(
            SEALING_KEY,
            SEALING_GENERATION,
            Some(&signed(SEALING_KEY, SEALING_GENERATION))
        ))
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    let accepted = app.audited("AGENT_SEALING_KEY_ACCEPTED").await;
    assert_eq!(
        accepted,
        [(
            AGENT.to_owned(),
            format!(
                "Sealing key accepted for agent \"edge-1\", signed with its pinned key (generation {SEALING_GENERATION}). Credentials delegated to it are sealed for this key."
            )
        )]
    );
    let stored = fixtures::texts(
        &app.db,
        &format!("select sealing_public_key from t_agent where id = '{AGENT}'"),
    )
    .await
    .expect("key");
    assert_eq!(stored, [SEALING_KEY]);

    // An older generation — a replay, a clock put back — cannot bring a key back, even signed.
    let older = KeyPair::generate();
    let (status, problem) = post(announce(
        older.public_key(),
        SEALING_GENERATION - 1,
        Some(&signed(older.public_key(), SEALING_GENERATION - 1)),
    ))
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    assert_eq!(app.audited("AGENT_SEALING_KEY_REFUSED").await.len(), 3);
    // A newer one rotates it.
    let newer = KeyPair::generate();
    assert_eq!(
        post(announce(
            newer.public_key(),
            SEALING_GENERATION + 1,
            Some(&signed(newer.public_key(), SEALING_GENERATION + 1))
        ))
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    let stored = fixtures::texts(
        &app.db,
        &format!("select sealing_public_key from t_agent where id = '{AGENT}'"),
    )
    .await
    .expect("key");
    assert_eq!(stored, [newer.public_key()]);
}

// ---- Repository tasks: the credential sealed for the verified key, or withheld. ----

const DEPLOY_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----\n";

impl App {
    /// A repository with a pending scan queued `minutes_ago`; its id and the scan's.
    async fn repository_scan(&self, url: &str, minutes_ago: i64) -> (i64, i64) {
        let repository = fixtures::repository(&self.db, url, "repo")
            .await
            .expect("repository");
        let scan = fixtures::PendingScan {
            repository: Some(repository),
            container: None,
            required_label: None,
            created_at: self.clock.now() - Duration::minutes(minutes_ago),
            not_before: None,
        };
        (
            repository,
            fixtures::pending_scan(&self.db, &scan).await.expect("scan"),
        )
    }

    /// An SSH key encrypted at rest under `key`, attached to the repository.
    async fn deployment_key(
        &self,
        repository: i64,
        id: &str,
        key: &vectispire_crypto::EncryptionKey,
    ) {
        let sealed = vectispire_crypto::Keyring::from(key.clone())
            .seal(DEPLOY_KEY, &vectispire_crypto::Context::ssh_private_key(id))
            .expect("seal");
        fixtures::execute(&self.db, &format!("insert into t_ssh_key (id, name, private_key, created_at) values ('{id}', 'deploy', '{sealed}', '2026-06-01 12:00:00')"))
            .await
            .expect("key");
        fixtures::execute(
            &self.db,
            &format!("update t_repository set ssh_key_id = '{id}' where id = {repository}"),
        )
        .await
        .expect("attach");
    }

    async fn announce_sealing_key(&self, key: &str, sealing: &vectispire_crypto::sealing::KeyPair) {
        let agent = vectispire_kernel::ids::AgentId(AGENT.parse().expect("uuid"));
        let signature =
            vectispire_crypto::sealing::sign_announcement(SEED, agent, 5, sealing.public_key())
                .expect("signature");
        let body =
            json!({"public_key": sealing.public_key(), "generation": 5, "signature": signature})
                .to_string();
        let (status, problem) = self
            .send(
                Method::POST,
                "/api/v1/agent/sealing-key",
                &[("authorization", &bearer(key))],
                body.as_bytes(),
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{problem}");
    }

    async fn delegated_agent(&self) -> String {
        let pinned = vectispire_crypto::attestation::public_key(SEED).expect("public key");
        let key = self.agent(AGENT, "edge-1", Some(&pinned)).await;
        fixtures::execute(&self.db, &format!("update t_agent set credentials_mode = 'delegated', max_concurrent = 8 where id = '{AGENT}'")).await.expect("mode");
        key
    }
}

#[tokio::test]
async fn a_delegated_agent_is_handed_a_credential_only_sealed_for_its_verified_key() {
    use vectispire_crypto::sealing::{Context, KeyPair};
    let app = App::new("agent_claim_sealed").await;
    let key = app.delegated_agent().await;
    let (keyed, keyed_scan) = app
        .repository_scan("git@git.example:team/api.git", 30)
        .await;
    app.deployment_key(keyed, "5d2c1a52-6a0e-4a35-9a43-0d3c2b1a0001", &test_key())
        .await;
    let (_, keyless_scan) = app
        .repository_scan("https://git.example/team/web.git", 20)
        .await;

    // The keyed scan is older, and skipped: this agent cannot be handed its key.
    let (status, _, task) = app.poll(&key, "0").await;
    assert_eq!(
        (status, task["scanId"].as_i64()),
        (StatusCode::OK, Some(keyless_scan)),
        "{task}"
    );
    assert_eq!(task["task"]["target"]["privateKey"], Value::Null);
    // Only it is left: 412, naming the step that is missing, and the scan untouched.
    let (status, _, problem) = app.poll(&key, "0").await;
    assert_eq!(
        (status, problem["code"].as_str()),
        (StatusCode::PRECONDITION_FAILED, Some("credential-withheld")),
        "{problem}"
    );
    assert!(problem["detail"].as_str().expect("detail").ends_with("it has announced none that verified. An agent announces one at start; one older than this version cannot, and must be updated."));
    let untouched = format!(
        "select count(*) from t_scan where id = {keyed_scan} and status = 'pending' and attempts = 0"
    );
    assert_eq!(
        fixtures::scalar(&app.db, &untouched).await.expect("count"),
        1
    );

    // Its sealing key announced and verified; the rules and a plugin in place, and Java's SAST switch left
    // off, as a converted database may carry it: the task asks for Semgrep all the same.
    let sealing = KeyPair::generate();
    app.announce_sealing_key(&key, &sealing).await;
    fixtures::execute(
        &app.db,
        "insert into t_setting (`key`, value) values ('sast_enabled', 'false')",
    )
    .await
    .expect("sast");
    fixtures::execute(
        &app.db,
        r#"insert into t_semgrep_rule_set (name, files, content_hash, rule_count, file_count, size_bytes, is_active, uploaded_at)
           values ('team rules', '[{"path":"rule-0001.yaml","originalName":"java/sqli.yaml","content":"rules: []"}]', 'abc123', 1, 1, 9, true, '2026-06-01 12:00:00')"#,
    )
    .await
    .expect("rules");
    fixtures::execute(
        &app.db,
        "insert into t_solution (name, created_at) values ('estate', '2026-06-01 12:00:00')",
    )
    .await
    .expect("solution");
    let solution = fixtures::scalar(&app.db, "select max(id) from t_solution")
        .await
        .expect("solution");
    fixtures::execute(&app.db, &format!("insert into t_project (solution_id, name, created_at) values ({solution}, 'api', '2026-06-01 12:00:00')")).await.expect("project");
    let project = fixtures::scalar(&app.db, "select max(id) from t_project")
        .await
        .expect("project");
    fixtures::execute(&app.db, &format!("update t_repository set project_id = {project}, sub_path = 'services/api' where id = {keyed}")).await.expect("file");
    fixtures::execute(&app.db, "insert into t_plugin (id, name, manifest_digest, enabled, created_at, created_by, updated_at, updated_by) values ('licences', 'Licences', 'd1g3st', true, '2026-06-01 12:00:00', 'admin', '2026-06-01 12:00:00', 'admin')").await.expect("plugin");
    fixtures::execute(&app.db, &format!("insert into t_plugin_activation (plugin_id, project_id, activated_at, activated_by) values ('licences', {project}, '2026-06-01 12:00:00', 'admin')")).await.expect("activation");

    let (status, _, claimed) = app.poll(&key, "0").await;
    assert_eq!(
        (status, claimed["scanId"].as_i64()),
        (StatusCode::OK, Some(keyed_scan)),
        "{claimed}"
    );
    let task = &claimed["task"];
    let target = &task["target"];
    assert_eq!(
        (
            target["kind"].as_str(),
            target["url"].as_str(),
            target["branch"].as_str(),
            target["subPath"].as_str(),
            &target["https"]
        ),
        (
            Some("repository"),
            Some("git@git.example:team/api.git"),
            Some("main"),
            Some("services/api"),
            &Value::Null
        )
    );
    let envelope = target["privateKey"].as_str().expect("sealed key");
    assert!(
        envelope.starts_with("sealed:v2:"),
        "never in the clear: {envelope}"
    );
    assert_eq!(
        sealing
            .open(envelope, &Context::deployment_key())
            .as_deref(),
        Some(DEPLOY_KEY)
    );
    assert_eq!(
        (&task["rulesHash"], &task["steps"], &task["plugins"]),
        (
            &json!("abc123"),
            &json!(["DEPENDENCIES", "SECRETS", "IAC", "SAST"]),
            &json!([{"id": "licences", "digest": "d1g3st", "runsUnsigned": false}])
        )
    );
    let languages = fixtures::texts(
        &app.db,
        &format!("select sast_languages from t_scan where id = {keyed_scan}"),
    )
    .await
    .expect("languages");
    assert_eq!(languages, ["java,python"]);
    assert_eq!(
        app.audited("AGENT_CREDENTIAL_SENT").await,
        [(
            keyed_scan.to_string(),
            format!(
                "Deployment key delegated to agent \"edge-1\" for scan {keyed_scan}, sealed for the agent's verified sealing key."
            )
        )]
    );
}

#[tokio::test]
async fn a_repository_task_is_refused_for_good_when_its_url_or_credential_cannot_be_used() {
    use vectispire_crypto::sealing::{Context, KeyPair};
    let app = App::new("agent_claim_refused").await;
    let key = app.delegated_agent().await;
    let sealing = KeyPair::generate();
    app.announce_sealing_key(&key, &sealing).await;
    let (_, file_scan) = app.repository_scan("file:///etc/passwd", 40).await;
    let (lost, lost_scan) = app
        .repository_scan("https://git.example/team/lost.git", 30)
        .await;
    let elsewhere =
        vectispire_crypto::EncryptionKey::derive("BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=")
            .expect("key");
    app.deployment_key(lost, "5d2c1a52-6a0e-4a35-9a43-0d3c2b1a0002", &elsewhere)
        .await;
    let (tokened, tokened_scan) = app
        .repository_scan("https://gitlab.example.org/team/api.git", 20)
        .await;
    let token = vectispire_crypto::Keyring::from(test_key())
        .seal(
            "glpat-secret",
            &vectispire_crypto::Context::git_token("t1", "gitlab.example.org"),
        )
        .expect("seal");
    fixtures::execute(&app.db, &format!("insert into t_git_token (id, name, host, username, token, created_at) values ('t1', 'ci', 'gitlab.example.org', 'oauth2', '{token}', '2026-06-01 12:00:00')")).await.expect("token");
    fixtures::execute(
        &app.db,
        &format!("update t_repository set https_token_id = 't1' where id = {tokened}"),
    )
    .await
    .expect("attach");

    // The refused scans fail for good at the claim, each with its reason; a poll that took one and
    // could not hand it out answers nothing for that check, as Java's does — the next takes the next.
    assert_eq!(app.poll(&key, "0").await.0, StatusCode::NO_CONTENT);
    assert_eq!(app.poll(&key, "0").await.0, StatusCode::NO_CONTENT);
    let (status, _, claimed) = app.poll(&key, "0").await;
    assert_eq!(
        (status, claimed["scanId"].as_i64()),
        (StatusCode::OK, Some(tokened_scan)),
        "{claimed}"
    );
    let errors = fixtures::pairs(
        &app.db,
        &format!(
            "select status, error from t_scan where id in ({file_scan}, {lost_scan}) order by id"
        ),
    )
    .await
    .expect("scans");
    let refusal = "Attempt 1 of 3 could not run for agent \"edge-1\", and another attempt would meet the same refusal: ";
    assert_eq!(
        errors,
        [
            (
                "failed".to_owned(),
                format!(
                    "{refusal}Repository URL refused: Scheme \"file\" is not allowed. Expected https, ssh or git."
                )
            ),
            (
                "failed".to_owned(),
                format!(
                    "{refusal}The SSH key \"deploy\" cannot be decrypted by any configured encryption key."
                )
            ),
        ]
    );
    // The token sealed under its host and user name: a rewritten host does not open it.
    let https = &claimed["task"]["target"]["https"];
    assert_eq!(
        (https["host"].as_str(), https["username"].as_str()),
        (Some("gitlab.example.org"), Some("oauth2"))
    );
    let envelope = https["token"].as_str().expect("sealed token");
    assert_eq!(
        sealing
            .open(
                envelope,
                &Context::https_token("gitlab.example.org", Some("oauth2"))
            )
            .as_deref(),
        Some("glpat-secret")
    );
    assert_eq!(
        sealing.open(
            envelope,
            &Context::https_token("evil.example", Some("oauth2"))
        ),
        None
    );
}

#[tokio::test]
async fn a_local_agent_clones_with_its_own_access_and_is_handed_no_credential() {
    let app = App::new("agent_claim_local").await;
    let key = app.agent(AGENT, "edge-1", None).await;
    fixtures::execute(
        &app.db,
        &format!("update t_agent set credentials_mode = 'local' where id = '{AGENT}'"),
    )
    .await
    .expect("mode");
    let (keyed, scan) = app
        .repository_scan("ssh://git@git.example:2222/team/api.git", 10)
        .await;
    // Unreadable here, and never read: one does not decrypt a secret one will not send.
    let elsewhere =
        vectispire_crypto::EncryptionKey::derive("BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=")
            .expect("key");
    app.deployment_key(keyed, "5d2c1a52-6a0e-4a35-9a43-0d3c2b1a0003", &elsewhere)
        .await;
    let (status, _, claimed) = app.poll(&key, "0").await;
    assert_eq!(
        (status, claimed["scanId"].as_i64()),
        (StatusCode::OK, Some(scan)),
        "{claimed}"
    );
    assert_eq!(
        (
            &claimed["task"]["target"]["privateKey"],
            &claimed["task"]["target"]["https"]
        ),
        (&Value::Null, &Value::Null)
    );
    assert!(app.audited("AGENT_CREDENTIAL_SENT").await.is_empty());
}

#[tokio::test]
async fn a_clone_the_outbound_guard_refuses_fails_at_the_claim() {
    use vectispire_domain::git_hosts::GitHostAllowlist;
    use vectispire_server::outbound::{Outbound, OutboundSettings};
    let settings = OutboundSettings {
        reserved: vectispire_domain::outbound::of_datasource(
            "jdbc:mysql://db.internal:3306/vectispire",
        )
        .expect("reserved"),
        git_hosts: GitHostAllowlist::parse("git.example, db.internal").expect("hosts"),
    };
    let outbound = Outbound::new(
        settings,
        std::sync::Arc::new(vectispire_domain::outbound::NoResolution),
    );
    let app = App::with_outbound("agent_claim_guard", outbound).await;
    let key = app.agent(AGENT, "edge-1", None).await;
    // Listed by the operator, and still the database: refused whatever the list says.
    let (_, database) = app
        .repository_scan("https://db.internal:3306/x.git", 30)
        .await;
    // Not listed, and a credential in the URL that the refusal must not repeat.
    let (_, unlisted) = app
        .repository_scan("https://user:s3cret@github.com/a/b.git", 20)
        .await;
    let (_, listed) = app
        .repository_scan("https://git.example/team/api.git", 10)
        .await;

    assert_eq!(app.poll(&key, "0").await.0, StatusCode::NO_CONTENT);
    assert_eq!(app.poll(&key, "0").await.0, StatusCode::NO_CONTENT);
    let (status, _, claimed) = app.poll(&key, "0").await;
    assert_eq!(
        (status, claimed["scanId"].as_i64()),
        (StatusCode::OK, Some(listed)),
        "{claimed}"
    );
    let errors = fixtures::texts(&app.db, &format!("select error from t_scan where id in ({database}, {unlisted}) and status = 'failed' order by id")).await.expect("scans");
    let refusal = "Attempt 1 of 3 could not run for agent \"edge-1\", and another attempt would meet the same refusal: ";
    assert_eq!(
        errors,
        [
            format!(
                "{refusal}Repository URL: db.internal:3306 is the database, which no setting may send requests to."
            ),
            format!(
                "{refusal}Cloning from github.com is not allowed on this instance; allowed hosts: git.example, db.internal."
            ),
        ]
    );
}

#[tokio::test]
async fn an_agent_fetches_a_rule_set_by_the_hash_its_task_carried() {
    let app = App::new("agent_rules").await;
    let key = app.agent(AGENT, "edge-1", None).await;
    let auth = bearer(&key);
    let files = r#"[{"path":"rule-0001.yaml","originalName":"java/sqli.yaml","content":"rules: [{id: sqli}]"},{"path":"rule-0002.yaml","originalName":null,"content":"rules: []"}]"#;
    for (name, hash, stored, active) in [
        ("old", "c0ffee", files, "null"),
        ("broken", "bad", "not json", "null"),
    ] {
        fixtures::execute(
            &app.db,
            &format!(
                "insert into t_semgrep_rule_set (name, files, content_hash, rule_count, file_count, size_bytes, is_active, uploaded_at)
                 values ('{name}', '{}', '{hash}', 1, 2, 30, {active}, '2026-06-01 12:00:00')",
                stored.replace('\'', "''")
            ),
        )
        .await
        .expect("rules");
    }

    // By content, whether or not the set is the active one (an inactive set is `null`, never `false`:
    // the column is unique, so that exactly one row can be `true`): the task was built when it was.
    let (status, set) = app
        .send(
            Method::GET,
            "/api/v1/agent/rules/c0ffee",
            &[("authorization", &auth)],
            b"",
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{set}");
    assert_eq!(
        set,
        json!({"contentHash": "c0ffee", "files": [
            {"path": "rule-0001.yaml", "originalName": "java/sqli.yaml", "content": "rules: [{id: sqli}]"},
            {"path": "rule-0002.yaml", "originalName": null, "content": "rules: []"}]})
    );
    let (status, problem) = app
        .send(
            Method::GET,
            "/api/v1/agent/rules/nothing",
            &[("authorization", &auth)],
            b"",
        )
        .await;
    assert_eq!(
        (status, problem["detail"].as_str(), problem["code"].as_str()),
        (
            StatusCode::NOT_FOUND,
            Some("No rule set with hash nothing."),
            Some("not-found")
        )
    );
    let (status, problem) = app
        .send(
            Method::GET,
            "/api/v1/agent/rules/bad",
            &[("authorization", &auth)],
            b"",
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
    assert!(
        problem["detail"]
            .as_str()
            .expect("detail")
            .ends_with("cannot be read back.")
    );
    assert_eq!(
        app.send(Method::GET, "/api/v1/agent/rules/c0ffee", &[], b"")
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
}

// ---- Results: POST /api/v1/agent/jobs/{scanId}/result. ----

impl App {
    async fn submit(
        &self,
        key: &str,
        scan: i64,
        body: &Value,
        signature: Option<&str>,
    ) -> (StatusCode, Value) {
        let auth = bearer(key);
        let mut headers = vec![("authorization", auth.as_str())];
        if let Some(signature) = signature {
            headers.push((vectispire_crypto::attestation::HEADER, signature));
        }
        self.send(
            Method::POST,
            &format!("/api/v1/agent/jobs/{scan}/result"),
            &headers,
            body.to_string().as_bytes(),
        )
        .await
    }

    async fn issues(&self, repository: i64) -> Vec<(String, String)> {
        fixtures::pairs(&self.db, &format!("select identifier, state from t_issue where repo_id = {repository} order by identifier")).await.expect("issues")
    }
}

#[tokio::test]
async fn a_result_folds_into_the_backlog_and_completes_the_scan() {
    let app = App::new("agent_result").await;
    let key = app.agent(AGENT, "edge-1", None).await;
    let repository = fixtures::repository(&app.db, "https://git.example/team/api.git", "api")
        .await
        .expect("repository");
    let lease = app.clock.now() + Duration::minutes(5);
    let first = fixtures::claimed_scan(&app.db, repository, AGENT, 1, lease, app.clock.now())
        .await
        .expect("scan");
    // The KEV catalogue lists the CVE: the finding carries the flag before the gate can read it.
    fixtures::execute(
        &app.db,
        "update t_threat_intel_sync set last_synced_at = '2026-06-01 00:00:00' where id = 1",
    )
    .await
    .expect("sync");
    fixtures::execute(&app.db, "insert into t_threat_intel_feed (cve_id, is_kev, updated_at) values ('CVE-2024-0001', true, '2026-06-01 00:00:00')").await.expect("kev");

    let result = json!({
        "sbom": {"source": {"type": "directory"}, "artifacts": []},
        "project": {"type": "maven", "version": "1.4.0"},
        "languages": ["java", null, "cobol"],
        "dependencies": [{"identifier": "CVE-2024-0001", "severity": "HIGH", "packageName": "log4j-core",
                          "installedVersion": "2.14.0", "fixVersions": "2.17.1", "description": "JNDI lookup",
                          "referenceUrl": "https://nvd.example/CVE-2024-0001", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.0"}],
        "secrets": [{"rule": "generic-api-key", "description": "A key", "file": "src/app.properties", "line": 3, "fingerprint": "f"}],
        "failures": [{"step": "iac", "reason": "checkov exited 2"}],
        "duration": "PT12.5S"
    });
    let (status, answer) = app.submit(&key, first, &result, None).await;
    assert_eq!(
        (status, &answer),
        (StatusCode::OK, &json!({"accepted": true})),
        "{answer}"
    );

    let scan = fixtures::texts(
        &app.db,
        &format!(
            "select concat(status, '|', findings_count, '|', new_issues_count, '|', duration_ms, '|', coalesce(detected_languages, '-'), '|',
                           examined_types, '|', project_type, '|', version, '|', error, '|', coalesce(claimed_by, 'released'))
               from t_scan where id = {first}"
        ),
    )
    .await
    .expect("scan");
    assert_eq!(
        scan,
        [
            "completed|2|2|12500|java|license,secret,vulnerability|maven|1.4.0|iac: checkov exited 2|released"
        ]
    );
    assert_eq!(
        app.issues(repository).await,
        [
            ("CVE-2024-0001".to_owned(), "open".to_owned()),
            ("generic-api-key".to_owned(), "open".to_owned())
        ]
    );
    let kev = format!(
        "select count(*) from t_finding f join t_issue i on i.id = f.issue_id where f.scan_id = {first} and f.identifier = 'CVE-2024-0001' and f.is_kev = true and i.is_kev = true"
    );
    assert_eq!(fixtures::scalar(&app.db, &kev).await.expect("kev"), 1);
    // Queued in the result's transaction, appended by the relay, with the delivery's id — beside the
    // checklists' answer, delivered too (the repository is in no project: nothing to answer).
    assert!(app.audited("AGENT_RESULT_SUBMITTED").await.is_empty());
    assert_eq!(
        vectispire_server::relay::relay(&app.state, 20).await.sent,
        2
    );
    let message = fixtures::texts(&app.db, "select id from t_outbox_message where message_type = 'agent_result_audit' and status = 'sent'").await.expect("message");
    assert_eq!(
        app.audited("AGENT_RESULT_SUBMITTED").await,
        [(
            first.to_string(),
            format!(
                "Result accepted from agent \"edge-1\" at 2026-06-01T12:00:00Z (not attested). Delivery {}.",
                message[0].trim_end()
            )
        )]
    );

    // The next scan saw no vulnerability and did not look for secrets: the first resolves, the
    // second stays open — absent is not empty (decision 0007).
    let second = fixtures::claimed_scan(&app.db, repository, AGENT, 1, lease, app.clock.now())
        .await
        .expect("scan");
    let (status, _) = app
        .submit(
            &key,
            second,
            &json!({"dependencies": [], "duration": 3}),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        app.issues(repository).await,
        [
            ("CVE-2024-0001".to_owned(), "resolved".to_owned()),
            ("generic-api-key".to_owned(), "open".to_owned())
        ]
    );
    let counts = fixtures::texts(&app.db, &format!("select concat(resolved_issues_count, '|', duration_ms, '|', coalesce(detected_languages, 'unknown')) from t_scan where id = {second}")).await.expect("scan");
    assert_eq!(counts, ["1|3000|unknown"]);
    // The SBOM is the scan's own: stored as the agent wrote it, keys in its order, and nothing at all
    // for a scan that had none.
    let sboms = fixtures::texts(
        &app.db,
        &format!(
            "select coalesce(sbom, 'none') from t_scan where id in ({first}, {second}) order by id"
        ),
    )
    .await
    .expect("sbom");
    assert_eq!(
        sboms,
        [r#"{"source":{"type":"directory"},"artifacts":[]}"#, "none"]
    );

    // Sent again: the scan is no longer this agent's, and nothing is written twice.
    let (status, problem) = app
        .submit(&key, second, &json!({"dependencies": []}), None)
        .await;
    assert_eq!(
        (status, problem["detail"].as_str()),
        (
            StatusCode::CONFLICT,
            Some("This scan is no longer yours: its results were discarded.")
        )
    );
    // A result not written queues nothing: the message commits with the result or not at all.
    let queued = fixtures::scalar(
        &app.db,
        "select count(*) from t_outbox_message where message_type = 'agent_result_audit'",
    )
    .await
    .expect("count");
    assert_eq!(queued, 2);
}

/// Java's `ScanDispatcher.announce`: a repository's completed scan queues what reacts to it, in its
/// transaction — the draft checklist's answers (on by default), the OWASP report only while both of its
/// switches are on; a failed scan queues nothing.
#[tokio::test]
async fn a_completed_scan_queues_its_reactions_and_a_failed_one_none() {
    let app = App::new("agent_result_reactions").await;
    let key = app.agent(AGENT, "edge-1", None).await;
    let repository = fixtures::repository(&app.db, "https://git.example/team/api.git", "api")
        .await
        .expect("repository");
    let lease = app.clock.now() + Duration::minutes(5);
    let queued = |scan: i64| {
        let db = app.db.clone();
        async move {
            fixtures::pairs(
                &db,
                &format!(
                    "select message_type, payload from t_outbox_message
                      where message_type in ('checklist_answer', 'owasp_report_after_scan')
                        and payload like '%\"repository_id\":{repository}%' and (message_type = 'checklist_answer' or payload like '%\"scan_id\":{scan},%')
                      order by message_type"
                ),
            )
            .await
            .expect("outbox")
        }
    };
    let completed = json!({"sbom": {"source": {"type": "directory"}, "artifacts": []}, "dependencies": [], "duration": "PT1S"});

    let first = fixtures::claimed_scan(&app.db, repository, AGENT, 1, lease, app.clock.now())
        .await
        .expect("scan");
    assert_eq!(
        app.submit(&key, first, &completed, None).await.0,
        StatusCode::OK
    );
    let rows = queued(first).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, "checklist_answer");
    let payload: Value = serde_json::from_str(&rows[0].1).expect("json");
    assert_eq!(payload["repository_id"], json!(repository));
    assert!(payload["message_id"].is_string());

    // Both switches on: the report is asked too, naming the scan.
    fixtures::execute(&app.db, "insert into t_setting (`key`, value) values ('ai_review_owasp_after_scan', 'true'), ('ai_review_enabled', 'true')").await.expect("switches");
    fixtures::execute(
        &app.db,
        "delete from t_outbox_message where message_type in ('checklist_answer', 'owasp_report_after_scan')",
    )
    .await
    .expect("cleared");
    let second = fixtures::claimed_scan(&app.db, repository, AGENT, 2, lease, app.clock.now())
        .await
        .expect("scan");
    assert_eq!(
        app.submit(&key, second, &completed, None).await.0,
        StatusCode::OK
    );
    let types: Vec<String> = queued(second).await.into_iter().map(|(t, _)| t).collect();
    assert_eq!(types, ["checklist_answer", "owasp_report_after_scan"]);

    // The checklists' switch off, and a failed scan: nothing is queued for either.
    fixtures::execute(
        &app.db,
        "insert into t_setting (`key`, value) values ('checklist_auto_answer', 'false')",
    )
    .await
    .expect("switch");
    fixtures::execute(
        &app.db,
        "update t_setting set value = 'false' where `key` = 'ai_review_enabled'",
    )
    .await
    .expect("switch");
    fixtures::execute(
        &app.db,
        "delete from t_outbox_message where message_type in ('checklist_answer', 'owasp_report_after_scan')",
    )
    .await
    .expect("cleared");
    let third = fixtures::claimed_scan(&app.db, repository, AGENT, 3, lease, app.clock.now())
        .await
        .expect("scan");
    assert_eq!(
        app.submit(&key, third, &completed, None).await.0,
        StatusCode::OK
    );
    assert!(queued(third).await.is_empty());
    fixtures::execute(&app.db, "update t_setting set value = 'true' where `key` in ('checklist_auto_answer', 'ai_review_enabled')").await.expect("switches");
    let fourth = fixtures::claimed_scan(&app.db, repository, AGENT, 4, lease, app.clock.now())
        .await
        .expect("scan");
    let failed =
        json!({"failures": [{"step": "sbom", "reason": "syft exited 1"}], "duration": "PT1S"});
    assert_eq!(
        app.submit(&key, fourth, &failed, None).await.0,
        StatusCode::OK
    );
    assert_eq!(
        fixtures::texts(
            &app.db,
            &format!("select status from t_scan where id = {fourth}")
        )
        .await
        .expect("status"),
        ["failed"]
    );
    assert!(queued(fourth).await.is_empty());
}

#[tokio::test]
async fn a_result_is_refused_unsigned_from_a_pinned_agent_unreadable_or_too_large() {
    use vectispire_crypto::attestation::{Report, sign};
    let app = App::new("agent_result_refused").await;
    let pinned = vectispire_crypto::attestation::public_key(SEED).expect("public key");
    let key = app.agent(AGENT, "edge-1", Some(&pinned)).await;
    let scan = app.held_scan(AGENT, 1).await;
    let body = json!({"dependencies": [], "secrets": []});

    let (status, problem) = app.submit(&key, scan, &body, None).await;
    assert_eq!(
        (status, problem["detail"].as_str()),
        (
            StatusCode::FORBIDDEN,
            Some(
                "This agent's results must be signed: the X-Vectispire-Agent-Signature header is absent or does not verify against the key pinned for \"edge-1\"."
            )
        )
    );
    // A failure report's signature does not stand for a result's.
    let as_failure =
        sign(Report::Failure, SEED, scan, body.to_string().as_bytes()).expect("signature");
    assert_eq!(
        app.submit(&key, scan, &body, Some(&as_failure)).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.audited("AGENT_RESULT_REFUSED")
            .await
            .iter()
            .map(|(_, d)| d.as_str())
            .collect::<Vec<_>>(),
        [
            "Result submitted with no attestation by agent \"edge-1\", whose signing key is pinned.",
            "Result submitted with an attestation that does not verify by agent \"edge-1\", whose signing key is pinned."
        ]
    );

    let unreadable = json!({"dependencies": "none"});
    let signature = sign(
        Report::Result,
        SEED,
        scan,
        unreadable.to_string().as_bytes(),
    )
    .expect("signature");
    let (status, problem) = app.submit(&key, scan, &unreadable, Some(&signature)).await;
    assert_eq!(
        (status, problem["detail"].as_str()),
        (
            StatusCode::BAD_REQUEST,
            Some("The result body is not a readable ScanArtifacts document.")
        )
    );

    // A failure report over the default ceiling: the 413 problem, naming it.
    let large = vec![b' '; 1024 * 1024 + 1];
    let (status, problem) = app
        .send(
            Method::POST,
            &format!("/api/v1/agent/jobs/{scan}/failure"),
            &[("authorization", &bearer(&key))],
            &large,
        )
        .await;
    assert_eq!(
        (status, problem["code"].as_str()),
        (StatusCode::PAYLOAD_TOO_LARGE, Some("content-too-large")),
        "{problem}"
    );
    assert_eq!(
        problem["detail"],
        "The request body is larger than the 1048576 bytes this route accepts."
    );

    // A result is written to a file as it arrives and never held whole (S-14): its ceiling is still
    // 256 MiB and its refusal the same problem — here on the length declared, before a byte is read.
    let (status, problem) = app
        .send(
            Method::POST,
            &format!("/api/v1/agent/jobs/{scan}/result"),
            &[
                ("authorization", &bearer(&key)),
                ("content-length", "268435457"),
            ],
            b"{",
        )
        .await;
    assert_eq!(
        (status, problem["code"].as_str(), problem["detail"].as_str()),
        (
            StatusCode::PAYLOAD_TOO_LARGE,
            Some("content-too-large"),
            Some("The request body is larger than the 268435456 bytes this route accepts.")
        ),
        "{problem}"
    );
    // A signed result with a byte-order mark and bytes after the document: the signature is over the
    // bytes as sent, and the document is read from the file as it was from memory.
    let marked = [
        b"\xEF\xBB\xBF".as_slice(),
        body.to_string().as_bytes(),
        b" trailing",
    ]
    .concat();
    let over_other_bytes =
        sign(Report::Result, SEED, scan, body.to_string().as_bytes()).expect("signature");
    let auth = bearer(&key);
    let path = format!("/api/v1/agent/jobs/{scan}/result");
    let signed_send = |signature: String| {
        let (app, auth, path, marked) = (&app, &auth, &path, &marked);
        async move {
            app.send(
                Method::POST,
                path,
                &[
                    ("authorization", auth.as_str()),
                    (vectispire_crypto::attestation::HEADER, signature.as_str()),
                ],
                marked,
            )
            .await
        }
    };
    assert_eq!(
        signed_send(over_other_bytes).await.0,
        StatusCode::FORBIDDEN,
        "a signature over the document alone is not one over what was sent"
    );
    let (status, answer) =
        signed_send(sign(Report::Result, SEED, scan, &marked).expect("signature")).await;
    assert_eq!(
        (status, &answer),
        (StatusCode::OK, &json!({"accepted": true})),
        "{answer}"
    );
    // Accepted once: the scan is no longer held, and the same result sent again says so.
    let signature =
        sign(Report::Result, SEED, scan, body.to_string().as_bytes()).expect("signature");
    assert_eq!(
        app.submit(&key, scan, &body, Some(&signature)).await.0,
        StatusCode::CONFLICT
    );
    let scan = app.held_scan(AGENT, 2).await;

    let signature =
        sign(Report::Result, SEED, scan, body.to_string().as_bytes()).expect("signature");
    let (status, answer) = app.submit(&key, scan, &body, Some(&signature)).await;
    assert_eq!(
        (status, &answer),
        (StatusCode::OK, &json!({"accepted": true})),
        "{answer}"
    );
    vectispire_server::relay::relay(&app.state, 20).await;
    assert!(
        app.audited("AGENT_RESULT_SUBMITTED").await[0]
            .1
            .contains(", attestation verified. Delivery ")
    );
}

#[tokio::test]
async fn the_relay_retries_abandons_and_leaves_what_it_does_not_deliver() {
    let app = App::new("outbox_relay").await;
    for (id, kind, payload, attempts, status, sent_at) in [
        (
            "00000000-0000-4000-8000-000000000001",
            "agent_result_audit",
            "not json",
            0,
            "pending",
            "null",
        ),
        (
            "00000000-0000-4000-8000-000000000002",
            "agent_result_audit",
            "not json",
            7,
            "pending",
            "null",
        ),
        // A type this build delivers nothing of — a newer version's, during an upgrade: not ours to spend.
        (
            "00000000-0000-4000-8000-000000000003",
            "scan_delta_pager",
            "{}",
            0,
            "pending",
            "null",
        ),
        (
            "00000000-0000-4000-8000-000000000004",
            "agent_result_audit",
            "{}",
            1,
            "sent",
            "'2026-05-20 12:00:00'",
        ),
        (
            "00000000-0000-4000-8000-000000000005",
            "agent_result_audit",
            "{}",
            1,
            "sent",
            "'2026-05-31 12:00:00'",
        ),
    ] {
        fixtures::execute(
            &app.db,
            &format!(
                "insert into t_outbox_message (id, message_type, payload, status, attempts, created_at, sent_at)
                 values ('{id}', '{kind}', '{payload}', '{status}', {attempts}, '2026-06-01 11:00:00', {sent_at})"
            ),
        )
        .await
        .expect("message");
    }

    let relayed = vectispire_server::relay::relay(&app.state, 20).await;
    assert_eq!((relayed.sent, relayed.failed, relayed.abandoned), (0, 1, 1));
    let rows = fixtures::pairs(
        &app.db,
        "select id, concat(status, '|', attempts, '|', coalesce(last_error, '-'), '|', case when next_attempt_at is null then 'none' else 'later' end)
           from t_outbox_message order by id",
    )
    .await
    .expect("rows");
    let unreadable = |id: &str| {
        format!("IllegalStateException: Agent result audit {id} has an unreadable payload")
    };
    assert_eq!(
        rows[0].1,
        format!(
            "pending|1|{}|later",
            unreadable("00000000-0000-4000-8000-000000000001")
        )
    );
    assert_eq!(
        rows[1].1,
        format!(
            "failed|8|{}|none",
            unreadable("00000000-0000-4000-8000-000000000002")
        )
    );
    assert_eq!(
        rows[2].1, "pending|0|-|none",
        "a type this build does not deliver is not ours to spend"
    );
    // Not due again until its wait has passed.
    assert_eq!(
        vectispire_server::relay::relay(&app.state, 20).await,
        vectispire_server::relay::Relayed::default()
    );

    // Delivered more than a week ago: purged; the rest kept.
    vectispire_server::relay::purge(&app.state).await;
    let left = fixtures::scalar(&app.db, "select count(*) from t_outbox_message")
        .await
        .expect("count");
    assert_eq!(left, 4);
}

#[tokio::test]
async fn a_lapsed_lease_goes_back_to_the_queue_or_fails_once_its_attempts_are_spent() {
    let app = App::new("lapsed_leases").await;
    let now = app.clock.now();
    let repository = fixtures::repository(&app.db, "https://git.example/l.git", "l")
        .await
        .expect("repository");
    let lapsed = fixtures::claimed_scan(
        &app.db,
        repository,
        "gone-agent",
        1,
        now - Duration::minutes(1),
        now,
    )
    .await
    .expect("scan");
    let exhausted = fixtures::claimed_scan(
        &app.db,
        repository,
        "gone-agent",
        3,
        now - Duration::minutes(1),
        now,
    )
    .await
    .expect("scan");
    let alive = fixtures::claimed_scan(
        &app.db,
        repository,
        "live-agent",
        1,
        now + Duration::minutes(5),
        now,
    )
    .await
    .expect("scan");

    let reclaimed = vectispire_server::dispatch::reclaim_lapsed(&app.state)
        .await
        .expect("reclaim");
    assert_eq!(
        (reclaimed.requeued, reclaimed.failed),
        (vec![lapsed], vec![exhausted])
    );
    let rows = fixtures::texts(
        &app.db,
        &format!(
            "select concat(status, '|', coalesce(claimed_by, 'released'), '|', coalesce(error, '-'), '|',
                           case when not_before is null then 'now' else 'later' end)
               from t_scan where id in ({lapsed}, {exhausted}, {alive}) order by id"
        ),
    )
    .await
    .expect("scans");
    assert_eq!(
        rows[0], "pending|released|-|later",
        "a lapse waits as a reported transient failure does"
    );
    assert_eq!(
        rows[1],
        format!(
            "failed|released|{}|now",
            vectispire_domain::queue::LEASE_EXHAUSTED
        )
    );
    assert_eq!(rows[2], "scanning|live-agent|-|now");
    // Swept twice, nothing happens twice.
    assert_eq!(
        vectispire_server::dispatch::reclaim_lapsed(&app.state)
            .await
            .expect("reclaim"),
        Default::default()
    );
}

#[tokio::test]
async fn an_undelivered_claim_requeues_on_tracked_tasks_drained_at_shutdown() {
    use axum::extract::FromRequestParts as _;

    let app = App::new("undelivered_tracked_requeue").await;
    let key = app.agent(AGENT, "edge-1", None).await;
    let auth = bearer(&key);
    let hello = json!({
        "contract_version": "1",
        "hostname": "runner-1",
        "version": "2.0.0",
        "executors": [{"kind": "docker", "available": true, "targets": ["repository"], "detail": null}]
    })
    .to_string();
    let (status, _) = app
        .send(
            Method::POST,
            "/api/v1/agent/hello",
            &[("authorization", auth.as_str())],
            hello.as_bytes(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let repository = fixtures::repository(&app.db, "https://git.example/undelivered.git", "u")
        .await
        .expect("repository");
    let scan = fixtures::pending_scan(
        &app.db,
        &fixtures::PendingScan {
            repository: Some(repository),
            container: None,
            required_label: None,
            created_at: app.clock.now() - Duration::minutes(1),
            not_before: None,
        },
    )
    .await
    .expect("scan");

    let (mut parts, ()) = Request::builder()
        .header("authorization", auth.as_str())
        .body(())
        .expect("request")
        .into_parts();
    let caller =
        vectispire_server::agent_auth::AgentCaller::from_request_parts(&mut parts, &app.state)
            .await
            .expect("agent caller");

    let claimed = vectispire_server::dispatch::claim(&app.state, &caller)
        .await
        .expect("claim")
        .expect("scan claimed");
    assert_eq!(claimed.task.scan_id, scan);

    // Dropping `claimed` without calling `.delivered()` spawns the requeue onto `app.state.work.tasks`, so
    // `pipeline::drain` waits for `queue::requeue` to commit before returning — with zero sleep.
    drop(claimed);
    assert!(
        vectispire_server::pipeline::drain(
            &app.state.work.tasks,
            std::time::Duration::from_secs(5)
        )
        .await
    );
    let row = fixtures::texts(
        &app.db,
        &format!(
            "select concat(status, '|', coalesce(claimed_by, 'none')) from t_scan where id = {scan}"
        ),
    )
    .await
    .expect("scan");
    assert_eq!(row, ["pending|none"]);
}

#[tokio::test]
async fn a_result_queues_its_notification_with_it_and_the_relay_sends_it_through_the_guard() {
    let app = App::new("result_notification").await;
    let key = app.agent(AGENT, "edge-1", None).await;
    fixtures::execute(&app.db, "insert into t_setting (`key`, value) values ('notification_webhook_url', 'https://hooks.example/vectispire')").await.expect("url");
    fixtures::execute(
        &app.db,
        "update t_integration set enabled = true where integration_key = 'notification.webhook'",
    )
    .await
    .expect("switch");
    let scan = app.held_scan(AGENT, 1).await;
    let result = json!({"dependencies": [{"identifier": "CVE-2024-0001", "severity": "CRITICAL", "packageName": "openssl",
                                          "installedVersion": "3.0.1", "purl": "pkg:deb/debian/openssl@3.0.1"}]});
    assert_eq!(
        app.submit(&key, scan, &result, None).await.0,
        StatusCode::OK
    );

    // Queued with the result, in its transaction: the audit entry, the scan's notification, and the
    // checklists' answer a repository's completed scan asks for.
    let queued = fixtures::texts(
        &app.db,
        "select message_type from t_outbox_message order by message_type",
    )
    .await
    .expect("queued");
    assert_eq!(
        queued,
        ["agent_result_audit", "checklist_answer", "scan_delta"]
    );

    // The relay hands it to the pinned sender, which asks the guard at the send: in this test nothing
    // resolves, so the attempt fails, is recorded with its reason, and waits for the next.
    let relayed = vectispire_server::relay::relay(&app.state, 20).await;
    assert_eq!((relayed.sent, relayed.failed), (2, 1));
    let row = fixtures::texts(&app.db, "select concat(status, '|', attempts, '|', last_error) from t_outbox_message where message_type = 'scan_delta'").await.expect("row");
    assert!(row[0].starts_with("pending|1|"), "{}", row[0]);
    assert!(
        row[0].contains("webhook URL"),
        "the refusal names the destination: {}",
        row[0]
    );
}

// ---- The agents' administration: /api/v1/admin/agents. ----

/// **A fleet of two architectures is named while nothing says which variant of an image to scan.** A
/// package's purl carries the architecture scanned and enters the fingerprint: an amd64 agent and an
/// arm64 one keep one image's system-package issues twice, the triage on one of them. The fingerprint
/// is not touched; the screen's rows say it, until `VECTISPIRE_IMAGE_SCAN_PLATFORM` is set or the
/// agents agree.
#[tokio::test]
async fn agents_of_two_architectures_are_named_until_the_image_platform_is_set() {
    let app = App::new("agents_architectures").await;
    app.account("admin", Role::Admin, false).await;
    let admin = app.token("admin").await;
    let mut ids = Vec::new();
    // The third is an agent of the previous version: it says its system only.
    for (name, platform) in [
        ("vm-1", "linux/amd64"),
        ("mac-1", "linux/arm64"),
        ("old-1", "linux"),
    ] {
        let (status, _, declared) = app
            .call(
                Method::POST,
                "/api/v1/admin/agents",
                Some(&admin),
                Some(json!({"name": name})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{declared}");
        let secret = declared["secret"].as_str().expect("secret").to_owned();
        let hello = json!({"contract_version": "1", "platform": platform}).to_string();
        let (status, _) = app
            .send(
                Method::POST,
                "/api/v1/agent/hello",
                &[("authorization", &bearer(&secret))],
                hello.as_bytes(),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        ids.push(declared["id"].as_str().expect("id").to_owned());
    }
    async fn named(app: &App, admin: &str) -> Vec<(String, bool)> {
        let (status, _, fleet) = app
            .call(Method::GET, "/api/v1/admin/agents", Some(admin), None)
            .await;
        assert_eq!(status, StatusCode::OK, "{fleet}");
        fleet
            .as_array()
            .expect("a list")
            .iter()
            .map(|agent| {
                (
                    agent["name"].as_str().expect("name").to_owned(),
                    agent["scansAnotherVariant"].as_bool().expect("the flag"),
                )
            })
            .collect()
    }
    let flags = |mac: bool, old: bool, vm: bool| {
        vec![
            ("mac-1".to_owned(), mac),
            ("old-1".to_owned(), old),
            ("vm-1".to_owned(), vm),
        ]
    };
    assert_eq!(named(&app, &admin).await, flags(true, false, true));

    // The same database behind a control plane told which platform to pull: nothing to name.
    let state = AppState::builder(app.db.clone(), app.clock.clone(), vec![test_key()])
        .scanning(vectispire_server::state::Scanning {
            image_platform: Some("linux/amd64".to_owned()),
            public_url: None,
        })
        .build()
        .expect("state");
    let pinned = App {
        router: router(state.clone(), None)
            .layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242)))),
        db: app.db.clone(),
        clock: app.clock.clone(),
        state,
    };
    assert_eq!(named(&pinned, &admin).await, flags(false, false, false));

    // A disabled agent scans nothing: the one left is alone on its architecture.
    let (status, _, changed) = app
        .call(
            Method::PATCH,
            &format!("/api/v1/admin/agents/{}", ids[1]),
            Some(&admin),
            Some(json!({"enabled": false})),
        )
        .await;
    assert_eq!(
        (status, changed["scansAnotherVariant"].as_bool()),
        (StatusCode::OK, Some(false)),
        "{changed}"
    );
    assert_eq!(named(&app, &admin).await, flags(false, false, false));
}

#[tokio::test]
async fn an_administrator_declares_changes_pins_and_removes_an_agent() {
    let app = App::new("agents_admin").await;
    app.account("admin", Role::Admin, false).await;
    app.account("user", Role::User, false).await;
    let admin = app.token("admin").await;
    let user = app.token("user").await;
    let declare = json!({"name": " edge-7 ", "labels": " GPU ,arm", "credentialsMode": "delegated", "maxConcurrent": 2});

    let (status, _, _) = app
        .call(
            Method::POST,
            "/api/v1/admin/agents",
            Some(&user),
            Some(declare.clone()),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a role marker short of administrator"
    );
    let (status, _, problem) = app
        .call(
            Method::POST,
            "/api/v1/admin/agents",
            Some(&admin),
            Some(json!({"name": "e", "maxConcurrent": 17})),
        )
        .await;
    assert_eq!(
        (status, problem["detail"].as_str()),
        (
            StatusCode::BAD_REQUEST,
            Some("max_concurrent must be between 1 and 16, not 17.")
        )
    );
    // Java's `credentials_mode` is refused, not read as absent: it declared a `local` agent where a
    // `delegated` one was asked for, and nothing was declared here.
    let (status, _, problem) = app
        .call(
            Method::POST,
            "/api/v1/admin/agents",
            Some(&admin),
            Some(json!({"name": "e", "credentials_mode": "delegated"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
    assert_eq!(
        fixtures::scalar(&app.db, "select count(*) from t_agent where name = 'e'")
            .await
            .expect("agents"),
        0,
        "the refused declaration declared nothing"
    );

    // Declared: the key appears once, and it is an agent's key.
    let (status, _, declared) = app
        .call(
            Method::POST,
            "/api/v1/admin/agents",
            Some(&admin),
            Some(declare),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{declared}");
    let id = declared["id"].as_str().expect("id").to_owned();
    let secret = declared["secret"].as_str().expect("secret").to_owned();
    assert!(secret.starts_with("zsk_") && secret.len() == 47, "{secret}");
    let (status, hello) = app
        .send(
            Method::POST,
            "/api/v1/agent/hello",
            &[("authorization", &bearer(&secret))],
            br#"{"contract_version": "1"}"#,
        )
        .await;
    assert_eq!(
        (
            status,
            hello["name"].as_str(),
            hello["credentialsMode"].as_str(),
            hello["maxConcurrent"].as_i64()
        ),
        (StatusCode::OK, Some("edge-7"), Some("delegated"), Some(2))
    );
    let stored_secret = fixtures::scalar(
        &app.db,
        &format!(
            "select count(*) from t_api_key where key_hash = '{secret}' or prefix <> '{}'",
            &secret[..12]
        ),
    )
    .await
    .expect("key");
    assert_eq!(stored_secret, 0, "only the hash and the prefix are stored");

    let (status, _, fleet) = app
        .call(Method::GET, "/api/v1/admin/agents", Some(&admin), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let listed = &fleet[0];
    assert_eq!(
        (
            listed["name"].as_str(),
            listed["labels"].as_str(),
            listed["online"].as_bool(),
            listed["signsResults"].as_bool(),
            listed["runningScans"].as_i64()
        ),
        (
            Some("edge-7"),
            Some("gpu,arm"),
            Some(true),
            Some(false),
            Some(0)
        )
    );

    // Changed: what moved is audited, what was not named is kept.
    let path = format!("/api/v1/admin/agents/{id}");
    let (status, _, changed) = app
        .call(
            Method::PATCH,
            &path,
            Some(&admin),
            Some(json!({"enabled": false, "maxConcurrent": 4})),
        )
        .await;
    assert_eq!(
        (
            status,
            changed["enabled"].as_bool(),
            changed["labels"].as_str(),
            changed["maxConcurrent"].as_i64()
        ),
        (StatusCode::OK, Some(false), Some("gpu,arm"), Some(4))
    );
    let updates: Vec<String> = app
        .audited("AGENT_UPDATED")
        .await
        .into_iter()
        .map(|(_, d)| d)
        .collect();
    assert_eq!(
        updates,
        [
            "Agent declared: edge-7 (delegated)",
            "Agent edge-7 disabled",
            "Agent edge-7 max concurrent scans: 4 (previously 2)"
        ]
    );
    let (status, problem) = app
        .send(
            Method::POST,
            "/api/v1/agent/hello",
            &[("authorization", &bearer(&secret))],
            br#"{"contract_version": "1"}"#,
        )
        .await;
    assert_eq!(
        (status, problem["detail"].as_str()),
        (
            StatusCode::UNAUTHORIZED,
            Some("Agent \"edge-7\" is disabled.")
        )
    );
    app.call(
        Method::PATCH,
        &path,
        Some(&admin),
        Some(json!({"enabled": true})),
    )
    .await;

    // A key generated here signs what the agent sends; pinning forgets the sealing key.
    fixtures::execute(&app.db, &format!("update t_agent set sealing_public_key = 'x', sealing_key_generation = 3 where id = '{id}'")).await.expect("sealing");
    let (status, _, problem) = app
        .call(
            Method::PUT,
            &format!("{path}/signing-key"),
            Some(&admin),
            Some(json!({"publicKey": "short"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
    let (status, _, pinned) = app
        .call(
            Method::PUT,
            &format!("{path}/signing-key"),
            Some(&admin),
            Some(json!({"publicKey": "generate"})),
        )
        .await;
    assert_eq!(
        (status, pinned["signsResults"].as_bool()),
        (StatusCode::OK, Some(true))
    );
    let seed = pinned["privateKey"].as_str().expect("seed");
    let public = fixtures::texts(&app.db, &format!("select signing_public_key from t_agent where id = '{id}' and sealing_public_key is null")).await.expect("pinned");
    assert_eq!(
        public,
        [vectispire_crypto::attestation::public_key(seed).expect("public")]
    );
    // Java's spelling is refused, not read as "no key": an absent member removes the one pinned, and Java's
    // `public_key` read leniently took the key away with a 200.
    let (status, _, problem) = app
        .call(
            Method::PUT,
            &format!("{path}/signing-key"),
            Some(&admin),
            Some(json!({"public_key": "generate"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
    assert_eq!(
        fixtures::texts(
            &app.db,
            &format!("select signing_public_key from t_agent where id = '{id}'")
        )
        .await
        .expect("kept"),
        public,
        "the refused body left the pinned key in place"
    );
    let (status, _, removed) = app
        .call(
            Method::PUT,
            &format!("{path}/signing-key"),
            Some(&admin),
            Some(json!({})),
        )
        .await;
    assert_eq!(
        (
            status,
            removed["signsResults"].as_bool(),
            &removed["privateKey"]
        ),
        (StatusCode::OK, Some(false), &Value::Null)
    );
    assert_eq!(app.audited("AGENT_SIGNING_KEY_PINNED").await.len(), 2);
    assert_eq!(
        app.call(
            Method::DELETE,
            &format!("{path}/sealing-key"),
            Some(&admin),
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(app.audited("AGENT_SEALING_KEY_RESET").await.len(), 1);

    // Removed: refused while it runs a scan; then the agent and its key go together.
    let agent_uuid: uuid::Uuid = id.parse().expect("uuid");
    let scan = app.held_scan(&agent_uuid.to_string(), 1).await;
    let (status, _, problem) = app.call(Method::DELETE, &path, Some(&admin), None).await;
    assert_eq!(
        (status, problem["detail"].as_str()),
        (
            StatusCode::BAD_REQUEST,
            Some("This agent is running 1 scan(s). Disable it and wait for it to finish.")
        )
    );
    fixtures::execute(
        &app.db,
        &format!("update t_scan set status = 'completed', claimed_by = null where id = {scan}"),
    )
    .await
    .expect("done");
    assert_eq!(
        app.call(Method::DELETE, &path, Some(&admin), None).await.0,
        StatusCode::NO_CONTENT
    );
    let left = fixtures::scalar(
        &app.db,
        "select (select count(*) from t_agent) + (select count(*) from t_api_key)",
    )
    .await
    .expect("count");
    assert_eq!(left, 0);
    assert_eq!(
        app.send(
            Method::POST,
            "/api/v1/agent/hello",
            &[("authorization", &bearer(&secret))],
            br#"{"contract_version": "1"}"#
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let (status, _, problem) = app.call(Method::DELETE, &path, Some(&admin), None).await;
    assert_eq!(
        (status, problem["detail"].as_str()),
        (StatusCode::NOT_FOUND, Some("Agent not found."))
    );
}

#[tokio::test]
async fn a_result_s_sbom_files_its_forbidden_licences_and_end_of_life_waits_for_its_catalogue() {
    let app = App::new("result_licences").await;
    let key = app.agent(AGENT, "edge-1", None).await;
    fixtures::execute(
        &app.db,
        "insert into t_setting (`key`, value) values ('license_blocklist', 'AGPL-3.0-only')",
    )
    .await
    .expect("blocklist");
    let scan = app.held_scan(AGENT, 1).await;
    let result = json!({"sbom": {"artifacts": [
        {"name": "ghostscript", "version": "9.5", "purl": "pkg:deb/debian/ghostscript@9.5", "licenses": [{"value": "agpl-3.0-only"}]},
        {"name": "zlib", "version": "1.3", "purl": "pkg:deb/debian/zlib@1.3", "licenses": ["Zlib"]}
    ]}});
    assert_eq!(
        app.submit(&key, scan, &result, None).await.0,
        StatusCode::OK
    );
    let issues = fixtures::texts(
        &app.db,
        "select concat(type, '|', identifier, '|', package_name) from t_issue order by id",
    )
    .await
    .expect("issues");
    // The licence as the SBOM spells it, as Java files it: the blocklist only decides the match.
    assert_eq!(issues, ["license|agpl-3.0-only|ghostscript"]);
    // The catalogue cannot be reached from this test: end of life is not examined — never "examined,
    // nothing found", which would resolve its backlog.
    let examined = fixtures::texts(
        &app.db,
        &format!("select examined_types from t_scan where id = {scan}"),
    )
    .await
    .expect("scan");
    assert_eq!(examined, ["license"]);
    // The inventory is written with the result, from the same document.
    let components = fixtures::texts(
        &app.db,
        &format!("select name from t_component where scan_id = {scan} order by name"),
    )
    .await
    .expect("components");
    assert_eq!(components, ["ghostscript", "zlib"]);
}

// ---- The SIEM's events, queued where Java queues them. ----

impl App {
    async fn siem_on(&self) {
        fixtures::execute(&self.db, "delete from t_siem_config")
            .await
            .expect("clear");
        fixtures::execute(
            &self.db,
            "insert into t_siem_config (id, enabled, protocol, endpoint, min_severity, created_at, updated_at)
             values (1, true, 'WEBHOOK', 'https://siem.example/ingest', 'LOW', '2026-06-01 12:00:00', '2026-06-01 12:00:00')",
        )
        .await
        .expect("siem");
    }

    async fn siem_events(&self) -> Vec<String> {
        fixtures::texts(&self.db, "select payload from t_outbox_message where message_type = 'siem_event' order by created_at, id").await.expect("events")
    }
}

#[tokio::test]
async fn a_throttled_sign_in_a_secret_found_and_a_broken_chain_are_told_to_the_siem() {
    let app = App::new("siem_signals").await;
    app.siem_on().await;
    app.account("bob", Role::User, false).await;
    app.account("ciso", Role::Ciso, false).await;
    let ciso = app.token("ciso").await;

    // The throttle's refusal: signalled with its audit entry, in the entry's transaction.
    for _ in 0..6 {
        app.login("bob", "wrong").await;
    }
    let events = app.siem_events().await;
    assert!(
        events.iter().any(|e| e.contains("SIGN_IN_THROTTLED")),
        "{events:?}"
    );

    // A secret found by an agent's scan: in the result's transaction.
    let key = app.agent(AGENT, "edge-1", None).await;
    let scan = app.held_scan(AGENT, 1).await;
    let result = json!({"secrets": [{"rule": "aws-access-key", "description": "AWS key", "file": "a.env", "line": 1, "fingerprint": "f"}]});
    assert_eq!(
        app.submit(&key, scan, &result, None).await.0,
        StatusCode::OK
    );
    assert!(
        app.siem_events()
            .await
            .iter()
            .any(|e| e.contains("SECRET_LEAK_DETECTED"))
    );

    // A chain found broken on verification: said through the outbox the tampering did not touch.
    fixtures::execute(
        &app.db,
        "update t_audit_log set description = 'rewritten' where operation_type = 'LOGIN_FAILURE'",
    )
    .await
    .expect("tamper");
    let (status, _, verification) = app
        .call(Method::GET, "/api/v1/audit-log/verify", Some(&ciso), None)
        .await;
    assert_eq!(
        (status, verification["intact"].as_bool()),
        (StatusCode::OK, Some(false))
    );
    let broken = app
        .siem_events()
        .await
        .into_iter()
        .find(|e| e.contains("AUDIT_CHAIN_BROKEN"))
        .expect("the alarm");
    assert!(
        broken.contains("The audit chain breaks at entry Entry "),
        "{broken}"
    );
}

#[tokio::test]
async fn a_refused_gate_is_told_to_the_siem_with_its_verdict() {
    let app = App::new("siem_gate").await;
    app.siem_on().await;
    app.account("ciso", Role::Ciso, false).await;
    let ciso = app.token("ciso").await;
    let repository = scanned_repository(&app).await;
    let (status, _, _) = app
        .call(
            Method::PUT,
            "/api/v1/gate/policies/global",
            Some(&ciso),
            Some(full_policy("low")),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let issue = fixtures::IssueFixture {
        repository,
        fingerprint: "f-gate",
        kind: "vulnerability",
        severity: "high",
        identifier: "CVE-2024-9",
        kev: false,
        fix_versions: None,
        triage_status: "under_review",
        state: "open",
    };
    fixtures::issue(&app.db, &issue, app.clock.now())
        .await
        .expect("issue");
    let (status, _, verdict) = app
        .call(
            Method::POST,
            "/api/v1/gate",
            Some(&ciso),
            Some(json!({"repository_id": repository})),
        )
        .await;
    assert_eq!(
        (status, verdict["passed"].as_bool()),
        (StatusCode::OK, Some(false)),
        "{verdict}"
    );
    let events = app.siem_events().await;
    let refused = events
        .iter()
        .find(|e| e.contains("SECURITY_GATE_FAILED"))
        .expect("the refusal");
    assert!(
        refused.contains("violation(s) against the global policy"),
        "{refused}"
    );
}

/// The pipeline is the binary's, not a test router's: every answer carries its request id, the long routes
/// it names are routes the binary serves, and the probe says DOWN while a supervised job crash-loops, UP once
/// it has stopped.
#[tokio::test]
async fn the_pipeline_wraps_the_router_the_binary_serves() {
    let app = App::new("pipeline").await;
    let request = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/nothing-here")
        .header("x-request-id", "trace-me-42")
        .body(Body::empty())
        .expect("request");
    let response = app.router.clone().oneshot(request).await.expect("response");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        response
            .headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok()),
        Some("trace-me-42")
    );
    let (_, headers, _) = app.call(Method::GET, "/actuator/health", None, None).await;
    assert!(headers.contains_key("x-request-id"));
    // S-12: the actuator and SCIM, answered or refused, are kept by no cache — as the API is.
    assert_eq!(
        headers[axum::http::header::CACHE_CONTROL],
        "no-cache, no-store, max-age=0, must-revalidate"
    );
    let (_, headers, _) = app.call(Method::GET, "/scim/v2/Users", None, None).await;
    assert_eq!(
        headers[axum::http::header::CACHE_CONTROL],
        "no-cache, no-store, max-age=0, must-revalidate"
    );

    let served = vectispire_server::routes::route_paths();
    for (method, path) in vectispire_server::pipeline::LONG_ROUTES {
        assert!(
            served.contains(path),
            "{method} {path} is given a long deadline and not served"
        );
    }

    fn panics_at_once(
        _: (),
        _: vectispire_server::maintenance::Pulse,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async { std::panic::panic_any("a turn went wrong") })
    }
    let stop = tokio_util::sync::CancellationToken::new();
    let supervisor = vectispire_server::maintenance::supervise(
        "crash-looping",
        panics_at_once,
        (),
        std::sync::Arc::clone(&app.state.work.jobs),
        stop.clone(),
        vectispire_server::maintenance::Supervision {
            first_backoff: std::time::Duration::from_millis(5),
            max_backoff: std::time::Duration::from_millis(20),
            stable_after: std::time::Duration::from_secs(60),
        },
    );
    let mut failing = false;
    for _ in 0..200 {
        if app.state.work.jobs.failing() == vec!["crash-looping"] {
            failing = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(failing, "the panicking job is reported");
    let (status, _, body) = app.call(Method::GET, "/actuator/health", None, None).await;
    assert_eq!(
        (status, body),
        (StatusCode::SERVICE_UNAVAILABLE, json!({"status": "DOWN"}))
    );
    // Not ready, but alive: its supervisor restarts the job, and killing the process would not.
    let (status, _, body) = app
        .call(Method::GET, "/actuator/health/readiness", None, None)
        .await;
    assert_eq!(
        (status, body),
        (StatusCode::SERVICE_UNAVAILABLE, json!({"status": "DOWN"}))
    );
    let (status, _, body) = app
        .call(Method::GET, "/actuator/health/liveness", None, None)
        .await;
    assert_eq!((status, body), (StatusCode::OK, json!({"status": "UP"})));
    stop.cancel();
    supervisor.await.expect("the supervisor stops");
    let (status, _, body) = app.call(Method::GET, "/actuator/health", None, None).await;
    assert_eq!((status, body), (StatusCode::OK, json!({"status": "UP"})));
    let (status, _, body) = app
        .call(Method::GET, "/actuator/health/readiness", None, None)
        .await;
    assert_eq!((status, body), (StatusCode::OK, json!({"status": "UP"})));
}

/// A sign-in opens its session, commits, and only then writes its audit entry. The client going away in
/// between used to drop the handler there: a session open and no `LOGIN_SUCCESS`, nothing in the log. The
/// request is now carried out to its end — polled once and dropped here, as a disconnect drops it.
#[tokio::test]
async fn a_change_whose_client_went_away_still_leaves_its_audit_entry() {
    let app = App::new("detached").await;
    app.account("alice", Role::User, false).await;
    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"username": "alice", "password": PASSWORD}).to_string(),
        ))
        .expect("request");
    let mut answer = Box::pin(app.router.clone().oneshot(request));
    tokio::select! {
        biased;
        _ = &mut answer => panic!("a sign-in cannot be answered at its first poll"),
        () = std::future::ready(()) => {}
    }
    drop(answer);
    let audited = |db: Database| async move {
        fixtures::scalar(
            &db,
            "select count(*) from t_audit_log where operation_type = 'LOGIN_SUCCESS'",
        )
        .await
        .expect("count")
    };
    let mut entries = 0;
    for _ in 0..200 {
        entries = audited(app.db.clone()).await;
        if entries == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(entries, 1, "the sign-in was cut with its client");
    assert_eq!(
        fixtures::scalar(&app.db, "select count(*) from t_session")
            .await
            .expect("sessions"),
        1
    );
}

/// The metrics are read with their token and nothing else — not without one configured, not with an administrator's
/// session —, never shed, and say counts only: a route's template, never the identifier in the path.
#[tokio::test]
async fn the_metrics_are_read_with_their_token_only() {
    const METRICS: &str = vectispire_server::metrics::PATH;
    let token = "m".repeat(vectispire_server::metrics::MIN_TOKEN_LENGTH);
    // Configured with none, it refuses everybody, an administrator included, as any route refuses no credential.
    let bare = App::new("metrics_off").await;
    bare.account("root", Role::Admin, false).await;
    let session = bare.token("root").await;
    for credential in [None, Some(session.as_str()), Some(token.as_str())] {
        let (status, headers, problem) = bare.call(Method::GET, METRICS, credential, None).await;
        assert_eq!(
            (status, problem["code"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("authentication-required")),
            "{credential:?}"
        );
        assert_eq!(headers[header::CONTENT_TYPE], "application/problem+json");
    }

    let app = App::new("metrics").await;
    let state = AppState::builder(app.db.clone(), app.clock.clone(), vec![test_key()])
        .metrics_token(Some(
            vectispire_server::metrics::MetricsToken::new(token.clone()).expect("token"),
        ))
        // A bound of its own, read back below; a scrape that took a permit would read itself in flight.
        .pipeline(vectispire_server::pipeline::PipelineSettings {
            max_in_flight: 4,
            ..vectispire_server::pipeline::PipelineSettings::default()
        })
        .build()
        .expect("state");
    let metered = App {
        router: router(state.clone(), None)
            .layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242)))),
        db: app.db.clone(),
        clock: app.clock.clone(),
        state,
    };
    metered.account("root", Role::Admin, false).await;
    let session = metered.token("root").await;
    let wrong = format!("{token}x");
    for credential in [None, Some(session.as_str()), Some(wrong.as_str())] {
        let (status, _, problem) = metered.call(Method::GET, METRICS, credential, None).await;
        assert_eq!(
            (status, problem["code"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("authentication-required")),
            "{credential:?}"
        );
    }

    // What the gauges count: one scan waiting, one held; two agents, one heard from a minute ago.
    let repository = fixtures::repository(&metered.db, "https://git.example/m.git", "m")
        .await
        .expect("repository");
    fixtures::scan(&metered.db, repository, "pending", metered.clock.now())
        .await
        .expect("pending");
    fixtures::scan(&metered.db, repository, "scanning", metered.clock.now())
        .await
        .expect("scanning");
    fixtures::scan(&metered.db, repository, "completed", metered.clock.now())
        .await
        .expect("completed");
    metered.agent(AGENT, "edge-1", None).await;
    metered
        .agent("6f1c1a52-6a0e-4a35-9a43-0d3c2b1a0020", "edge-2", None)
        .await;
    fixtures::execute(
        &metered.db,
        &format!("update t_agent set last_seen_at = '2026-06-01 11:59:00' where id = '{AGENT}'"),
    )
    .await
    .expect("seen");
    fixtures::execute(
        &metered.db,
        "update t_agent set last_seen_at = '2026-06-01 11:50:00' where id = '6f1c1a52-6a0e-4a35-9a43-0d3c2b1a0020'",
    )
    .await
    .expect("seen long ago");
    // A request naming an identifier, refused: counted under its template.
    metered
        .call(Method::GET, "/api/v1/repositories/987654/apis", None, None)
        .await;

    let request = Request::builder()
        .method(Method::GET)
        .uri(METRICS)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .expect("request");
    let response = metered
        .router
        .clone()
        .oneshot(request)
        .await
        .expect("answer");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        vectispire_server::metrics::CONTENT_TYPE
    );
    let page = String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf-8");
    for line in [
        "vectispire_database_counts_up 1",
        "vectispire_scans_queued 1",
        "vectispire_scans_running 1",
        "vectispire_agents_known 2",
        "vectispire_agents_enabled 2",
        "vectispire_agents_online 1",
        "vectispire_http_max_in_flight 4",
        // The scrape took no load permit: it is never shed, the bound full or not.
        "vectispire_http_requests_in_flight 0",
        "vectispire_http_requests_total{method=\"GET\",route=\"/api/v1/repositories/{id}/apis\",status=\"401\"} 1",
    ] {
        assert!(page.lines().any(|l| l == line), "{line} missing:\n{page}");
    }
    assert!(page.contains("\nvectispire_db_pool_max_connections "));
    for leaked in ["987654", "edge-1", "git.example", "root"] {
        assert!(!page.contains(leaked), "{leaked} reached the metrics");
    }
}

/// A request body that sends nothing until its sender is dropped, then fails: a client stalled mid-upload, which
/// holds its request — and its load permit — for as long as the test wants.
struct Stalled(Option<tokio::sync::oneshot::Receiver<()>>);

impl http_body::Body for Stalled {
    type Data = axum::body::Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        use std::future::Future as _;
        let Some(gone) = self.0.as_mut() else {
            return std::task::Poll::Ready(None);
        };
        match std::pin::Pin::new(gone).poll(cx) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(_) => {
                self.0 = None;
                std::task::Poll::Ready(Some(Err(std::io::Error::other("the client went away"))))
            }
        }
    }
}

/// The load shedding through the router the binary serves (`docs/en/LOAD_TEST_RUST.md` §3.4). An agent waits in its
/// long poll and holds no permit. Two people's requests fill the general bound of two: the next is refused at once —
/// 503, `Retry-After`, counted —, the sign-in and the probe are still served, and the agents are not touched: a scan
/// queued during the saturation is claimed during it, and a poll arriving is admitted. Freed, the instance serves
/// again. Then the agents' own bound full: a waiting poll skips its looks — the scan queued then waits —, one
/// arriving is admitted and skips its own, and once freed the next look takes the scan.
#[tokio::test]
async fn saturated_the_instance_sheds_at_once_and_a_waiting_agent_does_not_count() {
    const METRICS: &str = vectispire_server::metrics::PATH;
    let token = "m".repeat(vectispire_server::metrics::MIN_TOKEN_LENGTH);
    let base = App::new("shedding").await;
    let state = AppState::builder(base.db.clone(), base.clock.clone(), vec![test_key()])
        .metrics_token(Some(
            vectispire_server::metrics::MetricsToken::new(token.clone()).expect("token"),
        ))
        .pipeline(vectispire_server::pipeline::PipelineSettings {
            max_in_flight: 2,
            ..vectispire_server::pipeline::PipelineSettings::default()
        })
        .build()
        .expect("state");
    let app = App {
        router: router(state.clone(), None)
            .layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242)))),
        db: base.db.clone(),
        clock: base.clock.clone(),
        state,
    };
    let pipeline = app.state.access.pipeline.clone();
    app.account("root", Role::Admin, false).await;
    let session = app.token("root").await;
    let keys = [
        app.agent(AGENT, "edge-1", None).await,
        app.agent("6f1c1a52-6a0e-4a35-9a43-0d3c2b1a0040", "edge-2", None)
            .await,
        app.agent("6f1c1a52-6a0e-4a35-9a43-0d3c2b1a0050", "edge-3", None)
            .await,
    ];
    let scrape = || async {
        let request = Request::builder()
            .method(Method::GET)
            .uri(METRICS)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .expect("request");
        let response = app.router.clone().oneshot(request).await.expect("answer");
        assert_eq!(response.status(), StatusCode::OK, "a scrape is never shed");
        String::from_utf8(
            response
                .into_body()
                .collect()
                .await
                .expect("body")
                .to_bytes()
                .to_vec(),
        )
        .expect("utf-8")
    };
    let has = |page: &str, line: &str| page.lines().any(|l| l == line);
    let poll = |key: &str, wait: u32| {
        let router = app.router.clone();
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!("/api/v1/agent/jobs?wait={wait}"))
            .header(header::AUTHORIZATION, bearer(key))
            .body(Body::empty())
            .expect("request");
        tokio::spawn(async move { router.oneshot(request).await.expect("answer").status() })
    };
    // Waits, without blocking the runtime the requests run on, for what a spawned request does.
    async fn until(what: &str, done: impl Fn() -> bool) {
        let started = std::time::Instant::now();
        while !done() {
            assert!(
                started.elapsed() < std::time::Duration::from_secs(5),
                "{what}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    // An agent waits, the queue empty, for two seconds: a look a second, no permit between.
    // Waited for rather than slept on: the first look's queries took over 300 ms once on
    // PostgreSQL under the campaign's load. Admitted, the poll holds an agent permit until its
    // first look ends; a poll that never let it go would never show this state.
    let first = poll(&keys[0], 2);
    until(
        "a waiting poll holds no permit, general or the agents' own",
        || {
            pipeline.shedding().waiting == 1
                && pipeline.agent_polls().0 == 0
                && pipeline.in_flight() == 0
        },
    )
    .await;
    let page = scrape().await;
    assert!(has(&page, "vectispire_agent_polls_waiting 1"), "{page}");
    assert!(has(&page, "vectispire_http_requests_in_flight 0"), "{page}");

    // Two people's uploads stall mid-body: the general bound of two is theirs.
    let stalled: Vec<_> = (0..2)
        .map(|_| {
            let (sender, gone) = tokio::sync::oneshot::channel::<()>();
            let request = Request::builder()
                .method(Method::POST)
                .uri("/api/v1/teams")
                .header(header::AUTHORIZATION, format!("Bearer {session}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::new(Stalled(Some(gone))))
                .expect("request");
            let router = app.router.clone();
            let answer =
                tokio::spawn(
                    async move { router.oneshot(request).await.expect("answer").status() },
                );
            (sender, answer)
        })
        .collect();
    until("the stalled uploads hold the bound", || {
        pipeline.in_flight() == 2
    })
    .await;

    // Full: refused at once, with the wait to come back after — not queued behind the pool.
    let started = std::time::Instant::now();
    let (status, headers, problem) = app
        .call(Method::GET, "/api/v1/teams", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    assert_eq!(headers[header::RETRY_AFTER], "1");
    assert_eq!(problem["code"], "unavailable");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(1),
        "a refusal is immediate: {:?}",
        started.elapsed()
    );
    // The sign-in has a bound of its own, the probe none: both still served.
    let (status, _) = app.login("root", PASSWORD).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = app.call(Method::GET, "/actuator/health", None, None).await;
    assert_eq!(status, StatusCode::OK);
    // Nor are the agents touched: work queued now is claimed now, and a poll arriving now is admitted.
    let during = app.image_scan("team/api", 10, None).await;
    assert_eq!(
        first.await.expect("poll"),
        StatusCode::OK,
        "claimed while people are refused"
    );
    assert_ne!(app.status_of(during).await, "pending");
    let second = poll(&keys[1], 6);
    // Waited for rather than slept on: a fixed 200 ms lost the race on a loaded runner (PostgreSQL 17, 14/12/2026).
    until("the arrival was admitted and waits", || {
        pipeline.shedding().waiting == 1
    })
    .await;
    assert_eq!(pipeline.in_flight(), 2, "still saturated");

    // Freed — the clients gone —, the permits come back and the instance serves again.
    for (sender, answer) in stalled {
        drop(sender);
        assert_eq!(
            answer.await.expect("upload"),
            StatusCode::BAD_REQUEST,
            "a body cut short is the client's error"
        );
    }
    until("the uploads' permits come back", || {
        pipeline.in_flight() == 0
    })
    .await;
    let (status, _, teams) = app
        .call(Method::GET, "/api/v1/teams", Some(&session), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{teams}");

    // The agents' own bound full: the waiting poll skips its look, one arriving is admitted but skips its own —
    // ending empty, as a queue with nothing for it would —, the work waits.
    let full = pipeline.hold_agent_polls().expect("no agent at work");
    let after = app.image_scan("team/web", 5, None).await;
    let (status, _) = app
        .send(
            Method::GET,
            "/api/v1/agent/jobs?wait=0",
            &[("authorization", bearer(&keys[2]).as_str())],
            &[],
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    tokio::time::sleep(std::time::Duration::from_millis(1_200)).await;
    assert!(
        pipeline.shedding().skipped_checks >= 2,
        "{:?}",
        pipeline.shedding()
    );
    assert_eq!(
        app.status_of(after).await,
        "pending",
        "no look while the bound is full"
    );
    drop(full);
    // Freed, the next look takes it; the poll was never refused.
    assert_eq!(second.await.expect("poll"), StatusCode::OK);
    assert_ne!(app.status_of(after).await, "pending");

    let page = scrape().await;
    for line in [
        "vectispire_http_requests_shed_total{class=\"general\"} 1",
        "vectispire_http_requests_shed_total{class=\"sign_in\"} 0",
        "vectispire_http_requests_shed_total{class=\"agent_poll\"} 0",
        "vectispire_http_requests_total{method=\"GET\",route=\"/api/v1/teams\",status=\"503\"} 1",
        "vectispire_agent_polls_waiting 0",
        "vectispire_agent_polls_working 0",
        "vectispire_http_requests_in_flight 0",
    ] {
        assert!(has(&page, line), "{line} missing:\n{page}");
    }
}

/// `GET /v3/api-docs`: the contract the code generates — the committed `contracts/openapi.json`, which
/// `tests/openapi.rs` holds equal to it — to a signed-in account, never to the anonymous (Java's default too: a
/// catalogue of the instance's routes is reconnaissance).
#[tokio::test]
async fn the_api_contract_is_served_to_a_signed_in_account_only() {
    let app = App::new("api_docs").await;
    let (status, _, problem) = app.call(Method::GET, "/v3/api-docs", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{problem}");

    app.account("reader", Role::User, false).await;
    let token = app.token("reader").await;
    let (status, _, served) = app
        .call(Method::GET, "/v3/api-docs", Some(&token), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(served, vectispire_server::routes::contract());
    assert_eq!(served["openapi"], "3.1.0");
    assert!(served["paths"]["/v3/api-docs"]["get"].is_object());
}

/// The interface's files as the build leaves them after scripts/precompress-ui.sh: each beside its `.br` and
/// `.gz`, the bytes of each telling which one was served.
fn precompressed_build(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vectispire-ui-precompressed-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("assets")).expect("build dir");
    for (file, bytes) in [
        ("index.html", "<!DOCTYPE html><title>raw page</title>"),
        ("assets/ui-0123abcd.wasm", "raw module"),
        ("assets/ui-0123abcd.js", "raw loader"),
    ] {
        std::fs::write(dir.join(file), bytes).expect("raw");
        std::fs::write(dir.join(format!("{file}.br")), format!("br {file}")).expect("br");
        std::fs::write(dir.join(format!("{file}.gz")), format!("gz {file}")).expect("gz");
    }
    dir
}

/// What a browser downloads: brotli where it is accepted, gzip next, the raw file to a client that accepts neither —
/// under the original's type and cache policy, with `Vary: Accept-Encoding` and the security headers unchanged. The
/// page answered for a screen's path is compressed too. And no API answer is compressed, whatever is accepted.
#[tokio::test]
async fn the_interface_is_served_precompressed_by_what_the_client_accepts() {
    let app = App::new("ui_precompressed").await;
    let dir = precompressed_build("http");
    let served = router(app.state.clone(), Some(&dir))
        .layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
    let get = |path: &'static str, accept: Option<&'static str>| {
        let served = served.clone();
        async move {
            let mut request = Request::builder().uri(path);
            if let Some(accept) = accept {
                request = request.header(header::ACCEPT_ENCODING, accept);
            }
            let response = served
                .oneshot(request.body(Body::empty()).expect("request"))
                .await
                .expect("response");
            let (status, headers) = (response.status(), response.headers().clone());
            let body = response
                .into_body()
                .collect()
                .await
                .expect("body")
                .to_bytes();
            (status, headers, String::from_utf8_lossy(&body).into_owned())
        }
    };
    let module = "/assets/ui-0123abcd.wasm";
    for (accept, encoding, body) in [
        (
            Some("gzip, deflate, br, zstd"),
            Some("br"),
            "br assets/ui-0123abcd.wasm",
        ),
        (
            Some("br;q=0.5, gzip"),
            Some("gzip"),
            "gz assets/ui-0123abcd.wasm",
        ),
        (Some("gzip"), Some("gzip"), "gz assets/ui-0123abcd.wasm"),
        (Some("identity"), None, "raw module"),
        (None, None, "raw module"),
    ] {
        let (status, headers, served) = get(module, accept).await;
        assert_eq!(status, StatusCode::OK, "{accept:?}");
        assert_eq!(served, body, "{accept:?}");
        assert_eq!(
            headers
                .get(header::CONTENT_ENCODING)
                .map(|v| v.to_str().expect("ascii")),
            encoding,
            "{accept:?}"
        );
        assert_eq!(
            headers[header::CONTENT_TYPE],
            "application/wasm",
            "{accept:?}"
        );
        assert_eq!(
            headers[header::CACHE_CONTROL],
            "public, max-age=31536000, immutable",
            "{accept:?}"
        );
        assert_eq!(headers[header::VARY], "accept-encoding", "{accept:?}");
        assert!(
            headers.contains_key(header::CONTENT_SECURITY_POLICY),
            "{accept:?}"
        );
    }

    // The page, at its own path and as the answer for a screen's: compressed, and still revalidated on every load.
    for path in ["/", "/index.html", "/issues/42"] {
        let (status, headers, served) = get(path, Some("gzip, br")).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_eq!(served, "br index.html", "{path}");
        assert_eq!(headers[header::CONTENT_ENCODING], "br", "{path}");
        assert!(
            headers[header::CONTENT_TYPE]
                .to_str()
                .expect("ascii")
                .starts_with("text/html"),
            "{path}"
        );
        assert_eq!(headers[header::CACHE_CONTROL], "no-cache", "{path}");
        let (_, headers, served) = get(path, None).await;
        assert_eq!(served, "<!DOCTYPE html><title>raw page</title>", "{path}");
        assert!(!headers.contains_key(header::CONTENT_ENCODING), "{path}");
    }

    // An API answer is never compressed: none is configured, and its bodies carry secrets beside attacker-chosen text.
    let (status, headers, _) = get("/api/v1/auth/methods", Some("gzip, br")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key(header::CONTENT_ENCODING));
    let (status, headers, _) = get("/api/v1/no-such-route", Some("gzip, br")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!headers.contains_key(header::CONTENT_ENCODING));

    let _ = std::fs::remove_dir_all(&dir);
}

/// One `async fn` of a route file: its name, its signature and its body, as text.
struct RouteFn<'a> {
    name: &'a str,
    signature: &'a str,
    body: &'a str,
}

/// Every `async fn` of `source`, its body cut at the brace that closes it.
fn route_fns(source: &str) -> Vec<RouteFn<'_>> {
    let mut found = Vec::new();
    let mut rest = 0;
    while let Some(at) = source[rest..].find("async fn ") {
        let start = rest + at + "async fn ".len();
        let name_len = source[start..]
            .find(|c: char| !(c.is_alphanumeric() || c == '_'))
            .unwrap_or(0);
        let Some(open) = source[start..].find("{\n").map(|i| start + i) else {
            break;
        };
        let mut depth = 0usize;
        let mut end = open;
        for (i, c) in source[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = open + i;
                        break;
                    }
                }
                _ => {}
            }
        }
        found.push(RouteFn {
            name: &source[start..start + name_len],
            signature: &source[start..open],
            body: &source[open..end],
        });
        rest = end;
    }
    found
}

/// The name a handler gives its `Caller<…>` and the requirement it states, if it takes one.
fn caller_of(signature: &str) -> Option<(&str, &str)> {
    let at = signature.find(": Caller<")?;
    let name = signature[..at]
        .rsplit(|c: char| !(c.is_alphanumeric() || c == '_'))
        .next()?;
    let marker = &signature[at + ": Caller<".len()..];
    Some((name, &marker[..marker.find('>')?]))
}

/// Whether `body` hands `caller` on **as an argument** — `service::read(&state, &caller, id)`,
/// `Actor::from(&caller)` — which is what handing a caller to the service that resolves its allowance looks
/// like. The caller's name anywhere in the body used to pass: `caller.record(…)`, an audit entry, read as a
/// resolved visibility.
fn handed_as_argument(body: &str, caller: &str) -> bool {
    body.match_indices(caller).any(|(at, _)| {
        let before = body[..at].trim_end().chars().next_back();
        let after = body[at + caller.len()..].trim_start().chars().next();
        matches!(before, Some('&' | '(' | ',')) && matches!(after, Some(',' | ')'))
    })
}

/// `vectispire_server::routes::assessment::triage_rules::list` → `triage_rules::list`: the handler as the
/// lists below name it.
fn short(handler: &str) -> String {
    let mut parts: Vec<&str> = handler.rsplit("::").take(2).collect();
    parts.reverse();
    parts.join("::")
}

/// The handlers whose path or query names nothing a visibility narrows: `(module::handler, why)`.
const INSTALLATION_WIDE: &[(&str, &str)] = &[
    (
        "plugins::get",
        "a scanner plugin of the catalogue, the same for every account",
    ),
    (
        "plugins::list",
        "the catalogue of scanner plugins, the same for every account; the query is a filter on it",
    ),
    (
        "threat_intel::lookup",
        "what the public feeds record about a CVE",
    ),
    (
        "project_documents::schema",
        "the JSON Schema of an export's major version",
    ),
    (
        "audit::page",
        "the audit trail, read whole by whoever may read it: an entry belongs to no target's estate",
    ),
    (
        "audit_dossier::export",
        "the audit dossier of a period, the trail's own export",
    ),
    (
        "scan_coverage::forges",
        "the forges' inventory, served only to a reader of the whole estate (`EstateInventoryReader`)",
    ),
    (
        "scan_coverage::forges_csv",
        "the forges' inventory as CSV, served only to a reader of the whole estate",
    ),
    (
        "sessions::end",
        "one of the caller's own sessions, looked for among the caller's and nowhere else",
    ),
    ("sessions::end_others", "the caller's own sessions"),
    ("sessions::list", "the caller's own sessions"),
    (
        "transparency::sbom",
        "the product's own bill of materials, the same for every account",
    ),
];

/// The handlers that still take a bare `Caller` and hand it to the function that resolves its allowance,
/// as they did before [`vectispire_server::auth::Scoped`] existed. **This list only shrinks**: a handler
/// added here is a route whose visibility no type proves, and one moved to `Scoped` must leave it (a stale
/// line fails). Until then each is held to the reading below — its caller handed on as an argument.
const HANDS_ITS_CALLER_ON: &[&str] = &[
    "api_inventory::export_openapi",
    "api_inventory::overview",
    "asvs::export_csv",
    "asvs::export_json",
    "asvs::project_view",
    "asvs::save_entry",
    "asvs::set_level",
    "badges::publish",
    "badges::revoke",
    "badges::state_of",
    "exploration::attack_path",
    "exploration::attack_paths_overview",
    "exploration::diff",
    "exploration::diff_latest",
    "exploration::explore",
    "exploration::search",
    "exploration::top",
    "exploration::versions",
    "exports::scan_csaf",
    "exports::scan_cyclonedx",
    "exports::scan_openvex",
    "exports::target_csaf",
    "exports::target_csv",
    "exports::target_posture_pdf",
    "exports::target_sarif",
    "exports::target_vex",
    "history::csv",
    "history::dossier",
    "history::pdf",
    "imports::build_sbom_history",
    "imports::coverage_history",
    "imports::import_build_sbom",
    "imports::import_coverage",
    "imports::import_sarif",
    "imports::import_test_report",
    "imports::sarif_history",
    "imports::test_report_history",
    "issue_reports::csv",
    "issue_reports::pdf",
    "issue_tickets::attach",
    "issue_tickets::link",
    "issue_tickets::list",
    "licenses::conflicts",
    "licenses::inventory",
    "licenses::summary",
    "owasp::coverage",
    "owasp::coverage_csv",
    "owasp::latest_review",
    "owasp::request_review",
    "owasp::review_pdf",
    "owasp::weekly_coverage",
    "posture::container_card",
    "posture::coverage",
    "posture::debt",
    "posture::distribution",
    "posture::high_impact_fixes",
    "posture::repository_card",
    "project_checklists::answer",
    "project_checklists::answer_as_measured",
    "project_checklists::attach_file",
    "project_checklists::attach_link",
    "project_checklists::bundle",
    "project_checklists::confirm",
    "project_checklists::contact_candidates",
    "project_checklists::contacts",
    "project_checklists::context",
    "project_checklists::dismiss_suggestion",
    "project_checklists::download",
    "project_checklists::excerpts",
    "project_checklists::history",
    "project_checklists::link_contact",
    "project_checklists::list",
    "project_checklists::measurements",
    "project_checklists::offered",
    "project_checklists::open",
    "project_checklists::progress",
    "project_checklists::read",
    "project_checklists::reopen",
    "project_checklists::request_suggestions",
    "project_checklists::return_to_authors",
    "project_checklists::set_excerpts",
    "project_checklists::sign_off",
    "project_checklists::submit",
    "project_checklists::suggestion_exchange",
    "project_checklists::suggestions_of",
    "project_checklists::unlink_contact",
    "project_checklists::withdraw",
    "projects::components",
    "projects::get_one",
    "scan_coverage::report",
    "scan_coverage::report_csv",
    "scan_coverage::target",
    "triage::decide",
];

/// **The "404, never 403" guarantee, read from the router's types** (A-6). Every route whose signature takes
/// a path parameter or a query from a caller that may not see every target — a role without the global
/// scope, or a key — takes that caller as `Scoped`: its visibility is resolved as the request is admitted
/// and is in the handler's hands, where leaving it unused does not compile. The routes come from the router
/// itself (`routes::visibility`), so a handler in a file nobody reads, or one that takes its identifier from
/// the query, is in the count; the requirement is its extractor's type, not a word of its source.
///
/// A route that does not must be named: in [`INSTALLATION_WIDE`] with why nothing it names is narrowed, or in
/// [`HANDS_ITS_CALLER_ON`], the handlers not yet moved — which a new route cannot join unseen, and which are
/// held to the stricter of the two readings this test used to make of every handler.
///
/// What it does not prove: that the allowance a handler holds is applied to the identifier it was given —
/// each module's own HTTP tests do, with a restricted account and a restricted key.
#[test]
fn every_target_route_resolves_visibility() {
    let routes = vectispire_server::routes::visibility();
    let narrowed: Vec<_> = routes
        .iter()
        .filter(|(_, _, _, scope)| scope.names_something && scope.restrictable)
        .collect();
    assert!(
        narrowed.len() >= 130,
        "expected at least 130 routes naming something to a caller that may be restricted, saw {}",
        narrowed.len()
    );
    let resolved = narrowed.iter().filter(|route| route.3.resolved).count();
    assert!(
        resolved >= 45,
        "expected at least 45 routes taking their caller as Scoped, saw {resolved}"
    );
    let unresolved: std::collections::BTreeSet<String> = narrowed
        .iter()
        .filter(|route| !route.3.resolved)
        .map(|route| short(route.2))
        .collect();
    let installation_wide: std::collections::BTreeSet<String> = INSTALLATION_WIDE
        .iter()
        .map(|(handler, _)| (*handler).to_owned())
        .collect();
    let hands_on: std::collections::BTreeSet<String> = HANDS_ITS_CALLER_ON
        .iter()
        .map(|handler| (*handler).to_owned())
        .collect();

    let unlisted: Vec<_> = unresolved
        .iter()
        .filter(|handler| !installation_wide.contains(*handler) && !hands_on.contains(*handler))
        .collect();
    assert!(
        unlisted.is_empty(),
        "a route taking a path parameter or a query from a caller that may not see every target takes its \
         caller as `Scoped<…>` — or is listed in INSTALLATION_WIDE with its reason: {unlisted:?}"
    );
    // A line of a list that no longer excuses anything is a handler somebody would add beside it, unread.
    let stale: Vec<_> = installation_wide
        .union(&hands_on)
        .filter(|handler| !unresolved.contains(*handler))
        .collect();
    assert!(
        stale.is_empty(),
        "a list names a handler that needs no excuse any more — remove it: {stale:?}"
    );
    let both: Vec<_> = installation_wide.intersection(&hands_on).collect();
    assert!(both.is_empty(), "listed twice: {both:?}");

    // The handlers not yet moved, read as text: each resolves the allowance itself or hands its caller on.
    let routes_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/routes");
    let mut forgetful = Vec::new();
    for (_, _, handler, _) in narrowed.iter().filter(|route| !route.3.resolved) {
        let name = short(handler);
        if !hands_on.contains(&name) {
            continue;
        }
        let mut parts = handler.rsplit("::");
        let (function, module, area) = (
            parts.next().unwrap_or_default(),
            parts.next().unwrap_or_default(),
            parts.next().unwrap_or_default(),
        );
        let path = routes_dir.join(area).join(format!("{module}.rs"));
        let source =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let handlers = route_fns(&source);
        let found = handlers
            .iter()
            .find(|h| h.name == function)
            .unwrap_or_else(|| panic!("{name}: not found in {}", path.display()));
        let hands_over = caller_of(found.signature).is_some_and(|(caller, _)| {
            !caller.starts_with('_') && handed_as_argument(found.body, caller)
        });
        if !found.body.contains(".allowance(") && !hands_over {
            forgetful.push(name);
        }
    }
    assert!(
        forgetful.is_empty(),
        "a handler of HANDS_ITS_CALLER_ON neither resolves .allowance(&state) nor hands its caller on as an \
         argument: {forgetful:?}"
    );
}

/// The reading of the handlers not yet moved, on the shapes it must tell apart — and on the one it was
/// blind to: a caller named only to write an audit entry.
#[test]
fn the_visibility_guard_reads_handlers_and_keys() {
    let source = "
pub(in crate::routes) async fn resolves(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(id): Path<i64>,
) -> ApiResult<Json<View>> {
    let visible = caller.allowance(&state).await?;
    Ok(Json(read(&state.db, id, &visible).await?))
}

pub(in crate::routes) async fn hands_over(
    State(state): State<AppState>,
    caller: Caller<Administrator, ScanScope>,
    Path(id): Path<i64>,
) -> ApiResult<Json<View>> {
    Ok(Json(service::read(&state, &caller, id).await?))
}

pub(in crate::routes) async fn forgets(
    State(state): State<AppState>,
    _caller: Caller<Administrator, ScanScope>,
    Path(id): Path<i64>,
) -> ApiResult<Json<View>> {
    Ok(Json(read(&state.db, id).await?))
}

pub(in crate::routes) async fn only_audits(
    State(state): State<AppState>,
    caller: Caller<Administrator, ScanScope>,
    Path(id): Path<i64>,
) -> ApiResult<Json<View>> {
    let view = read(&state.db, id).await?;
    state.audit(caller.record(Operation::Read, id.to_string(), caller.actor())).await;
    Ok(Json(view))
}
";
    let handlers = route_fns(source);
    assert_eq!(
        handlers.iter().map(|h| h.name).collect::<Vec<_>>(),
        ["resolves", "hands_over", "forgets", "only_audits"]
    );
    assert_eq!(
        caller_of(handlers[1].signature),
        Some(("caller", "Administrator, ScanScope"))
    );
    assert_eq!(
        caller_of(handlers[2].signature).map(|c| c.0),
        Some("_caller")
    );
    assert!(handlers[0].body.contains(".allowance("));
    assert!(handed_as_argument(handlers[1].body, "caller"));
    assert!(!handed_as_argument(handlers[2].body, "caller"));
    // The caller's name is all over this body, and its visibility nowhere.
    assert!(!handed_as_argument(handlers[3].body, "caller"));
    assert!(handed_as_argument(
        "let actor = Actor::from(&caller);",
        "caller"
    ));
    assert!(!handed_as_argument("the_caller_id(x)", "caller"));
    assert_eq!(
        short("vectispire_server::routes::assessment::triage_rules::list"),
        "triage_rules::list"
    );
}

/// What the router's types say of a caller: a session's administrator sees everything, a key under an
/// administrator's marker may be restricted, and `Scoped` is what resolves.
#[test]
fn the_router_knows_which_callers_may_be_restricted() {
    let routes = vectispire_server::routes::visibility();
    let scope_of = |method: &Method, path: &str| {
        routes
            .iter()
            .find(|(m, p, _, _)| m == method && *p == path)
            .map(|route| route.3)
            .unwrap_or_else(|| panic!("{method} {path}"))
    };
    // Any account, a path id, taken as `Scoped`.
    let rule = scope_of(&Method::GET, "/api/v1/triage-rules/{id}");
    assert!(rule.names_something && rule.restrictable && rule.resolved);
    // An identifier in the query is in the count as one in the path.
    let rules = scope_of(&Method::GET, "/api/v1/triage-rules");
    assert!(rules.names_something && rules.restrictable && rules.resolved);
    // An administrator's session sees everything: nothing to resolve.
    let account = scope_of(&Method::PATCH, "/api/v1/users/{id}");
    assert!(account.names_something && !account.restrictable);
    // An administrator's key is narrowed by its restriction, whatever its owner's role.
    let scan = scope_of(&Method::POST, "/api/v1/repositories/{id}/scan");
    assert!(scan.names_something && scan.restrictable);
    // No caller at all: the sign-in door.
    let login = scope_of(&Method::POST, "/api/v1/auth/login");
    assert!(!login.restrictable && !login.resolved);
}

#[tokio::test]
async fn invalid_zsk_on_agent_route_counts_toward_bearer_ceiling() {
    let app = App::new("agent_bearer_ceiling").await;
    // Send invalid `zsk_...` credentials to an agent route; `AgentCaller` must mark
    // `bearer_ceiling::resolved(parts, false)` so `bearer_ceiling` counts the failure without
    // running a second Argon2id derivation, eventually answering 429 Too Many Requests.
    let mut saw_rate_limit = false;
    for attempt in 0..=60 {
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/agent/jobs")
            .header(
                header::AUTHORIZATION,
                format!("Bearer zsk_invalid_{attempt:08}"),
            )
            .extension(MockConnectInfo(SocketAddr::from((
                [198, 51, 100, 77],
                12345,
            ))))
            .body(Body::empty())
            .expect("request");
        let res = app.router.clone().oneshot(req).await.expect("response");
        if res.status() == StatusCode::TOO_MANY_REQUESTS {
            saw_rate_limit = true;
            break;
        }
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }
    assert!(
        saw_rate_limit,
        "invalid zsk_ keys on /api/v1/agent/* must trip bearer_ceiling"
    );
}
