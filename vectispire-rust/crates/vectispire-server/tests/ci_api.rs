//! The first block of the CI/CD API against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or
//! PostgreSQL): the backlog, the scans, the target lists and the scan triggers, by a session and by an
//! integration API key — Java's `ApiKeyIntegrationRoutesTest`, `VisibilityRoutesTest`,
//! `ListPagingRoutesTest`, `RemediationSlaRoutesTest`, `IssueOrderingTest`, `BacklogTargetTest` and the
//! records' field lists, carried. Fails without the URL: a suite that skips itself reports green having
//! checked nothing.

#![expect(clippy::expect_used, clippy::too_many_lines)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::SocketAddr;
use tower::ServiceExt as _;
use vectispire_domain::role::Role;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_server::clock::Clock;
use vectispire_server::{AppState, router};
use vectispire_storage::fixtures::{self, BacklogIssue, HistoryScan, OwnedKey};
use vectispire_storage::{Database, settings, users};

const PASSWORD: &str = "a long enough passphrase";

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

fn days_ago(days: i64) -> Instant {
    now() - Duration::days(days)
}

/// How a request presents its credential.
#[derive(Debug, Clone, Copy)]
enum As<'a> {
    Nobody,
    Bearer(&'a str),
    ApiKeyHeader(&'a str),
}

struct App {
    router: Router,
    db: Database,
    state: AppState,
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
    text: String,
}

impl App {
    async fn new(name: &str) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_ci_{name}"))
            .await
            .expect("a fresh database");
        let state = AppState::builder(db.clone(), Clock::fixed(now()), Vec::new())
            .build()
            .expect("state");
        let router = router(state.clone(), None)
            .layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        Self { router, db, state }
    }

    async fn account(&self, name: &str, role: Role) -> i64 {
        self.account_owing(name, role, false).await
    }

    async fn account_owing(&self, name: &str, role: Role, must_change: bool) -> i64 {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        users::insert(&self.db, name, None, role, &hash, must_change, now())
            .await
            .expect("account")
    }

    async fn call(&self, method: Method, path: &str, who: As<'_>) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::USER_AGENT, "ci-test");
        request = match who {
            As::Nobody => request,
            As::Bearer(token) => request.header(header::AUTHORIZATION, format!("Bearer {token}")),
            As::ApiKeyHeader(token) => request.header("X-API-Key", token),
        };
        let response = self
            .router
            .clone()
            .oneshot(request.body(Body::empty()).expect("request"))
            .await
            .expect("response");
        let (status, headers) = (response.status(), response.headers().clone());
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Reply {
            status,
            headers,
            body,
            text,
        }
    }

    async fn get(&self, path: &str, who: As<'_>) -> Reply {
        self.call(Method::GET, path, who).await
    }

    async fn post(&self, path: &str, who: As<'_>) -> Reply {
        self.call(Method::POST, path, who).await
    }

    async fn token(&self, name: &str) -> String {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/auth/login")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"username": name, "password": PASSWORD}).to_string(),
            ))
            .expect("request");
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let body: Value = serde_json::from_slice(&bytes).expect("json");
        // An administrator administers only on a session that proved a second factor (ASVS V6.3.3).
        vectispire_storage::fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        body["token"].as_str().expect("token").to_owned()
    }

    /// An integration key for `owner`, with `scopes`, restricted to `target` when given; its secret.
    async fn key(
        &self,
        name: &str,
        owner: Option<i64>,
        scopes: &str,
        target: Option<(&str, i64)>,
    ) -> String {
        self.key_expiring(name, owner, scopes, target, None).await
    }

    async fn key_expiring(
        &self,
        name: &str,
        owner: Option<i64>,
        scopes: &str,
        target: Option<(&str, i64)>,
        expires_at: Option<Instant>,
    ) -> String {
        let secret = format!("zsk_{name:x<43}");
        let hash = vectispire_crypto::hash_password_with(&secret, 64, 1, 1).expect("hash");
        let id = uuid::Uuid::new_v4().to_string();
        fixtures::owned_key(
            &self.db,
            &OwnedKey {
                id: &id,
                name,
                prefix: &secret[..12],
                hash: &hash,
                scopes,
                owner,
                target,
                expires_at,
            },
            now(),
        )
        .await
        .expect("key");
        secret
    }

    async fn repository(&self, url: &str) -> i64 {
        fixtures::repository(&self.db, url, "")
            .await
            .expect("repository")
    }

    async fn unnamed_repository(&self, url: &str) -> i64 {
        let id = self.repository(url).await;
        fixtures::execute(
            &self.db,
            &format!("update t_repository set name = null where id = {id}"),
        )
        .await
        .expect("unnamed");
        id
    }

    async fn container(&self, image: &str, tag: &str) -> i64 {
        fixtures::container(&self.db, image, tag)
            .await
            .expect("container")
    }

    async fn issue(&self, issue: BacklogIssue<'_>) -> i64 {
        fixtures::backlog_issue(&self.db, &issue)
            .await
            .expect("issue")
    }

    async fn scan(&self, scan: HistoryScan<'_>) -> i64 {
        fixtures::history_scan(&self.db, &scan).await.expect("scan")
    }

    async fn restrict(&self) {
        settings::put(&self.db, "target_visibility", "assigned")
            .await
            .expect("restrict");
    }

    async fn audited(&self, operation: &str) -> Vec<(String, String, String)> {
        let rows = fixtures::pairs(
            &self.db,
            &format!(
                "select resource_id, description from t_audit_log where operation_type = '{operation}' order by id"
            ),
        )
        .await
        .expect("audit");
        let actors = fixtures::texts(
            &self.db,
            &format!(
                "select user_id from t_audit_log where operation_type = '{operation}' order by id"
            ),
        )
        .await
        .expect("actors");
        rows.into_iter()
            .zip(actors)
            .map(|((resource, description), actor)| (resource, description, actor))
            .collect()
    }

    async fn count(&self, sql: &str) -> i64 {
        fixtures::scalar(&self.db, sql).await.expect("count")
    }
}

fn issue_on(repository: i64, identifier: &str) -> BacklogIssue<'_> {
    BacklogIssue {
        repository: Some(repository),
        container: None,
        fingerprint: identifier,
        kind: "vulnerability",
        severity: Some("high"),
        identifier,
        package_name: None,
        file_path: None,
        owasp_category: None,
        kev: false,
        direct: None,
        epss: None,
        triage_status: "under_review",
        state: "open",
        first_seen_at: days_ago(1),
        last_seen_at: days_ago(1),
        resolved_at: None,
    }
}

fn scan_of(repository: i64, created_at: Instant) -> HistoryScan<'static> {
    HistoryScan {
        repository: Some(repository),
        container: None,
        status: "completed",
        created_at,
        sbom: None,
        examined_types: None,
        plugin_steps: None,
        version: None,
        detected_languages: None,
    }
}

fn ids(body: &Value) -> Vec<i64> {
    body.as_array()
        .expect("an array")
        .iter()
        .map(|row| row["id"].as_i64().expect("id"))
        .collect()
}

fn item_identifiers(page: &Value) -> Vec<String> {
    page["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|row| row["identifier"].as_str().expect("identifier").to_owned())
        .collect()
}

fn keys(value: &Value) -> BTreeSet<String> {
    value
        .as_object()
        .expect("an object")
        .keys()
        .cloned()
        .collect()
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

const ISSUE_VIEW: &[&str] = &[
    "id",
    "repoId",
    "containerId",
    "fingerprint",
    "type",
    "identifier",
    "packageName",
    "packageVersion",
    "purl",
    "filePath",
    "owaspCategory",
    "source",
    "tool",
    "toolName",
    "toolVersion",
    "importSource",
    "severity",
    "epssScore",
    "isKev",
    "cvssScore",
    "cvssVector",
    "fixState",
    "fixVersions",
    "link",
    "description",
    "state",
    "firstSeenAt",
    "lastSeenAt",
    "resolvedAt",
    "resolutionSeconds",
    "firstSeenScanId",
    "lastSeenScanId",
    "timesSeen",
    "triageStatus",
    "triageJustification",
    "triageComment",
    "triagedBy",
    "triagedAt",
    "triageExpiresAt",
    "triageRequestedStatus",
    // Who asked for an exception and who approved it, with both dates — `four_eyes`, or `legacy` for an
    // acceptance from before 2.1 that names no second person (lot I §4).
    "triageRequestedBy",
    "triageRequestedAt",
    "triageApprovedBy",
    "triageApprovedAt",
    "triageApproval",
    // The standing triage rule whose decision the issue carries (decision 0050).
    "triageRuleId",
    "isDirectDependency",
    "line",
    "ticketRef",
    "ticketAttachedBy",
    "ticketUrl",
    // Rust's own, from 2.0.0: the waiver the scanned source wrote, shown rather than obeyed.
    "suppressedInSource",
];

fn problem(reply: &Reply) -> (StatusCode, &str, &str) {
    (
        reply.status,
        reply.body["code"].as_str().unwrap_or_default(),
        reply.body["detail"].as_str().unwrap_or_default(),
    )
}

// ---- authentication ----------------------------------------------------------------------------

#[tokio::test]
async fn a_key_reads_the_routes_it_was_invited_to_and_no_others() {
    let app = App::new("key_confinement").await;
    let admin = app.account("admin", Role::Admin).await;
    let repository = app.repository("https://example.invalid/org/app.git").await;
    let reader = app.key("reader", Some(admin), "read", None).await;
    let scanner = app.key("scanner", Some(admin), "scan", None).await;

    for path in [
        "/api/v1/issues",
        "/api/v1/scans",
        "/api/v1/repositories",
        "/api/v1/containers",
    ] {
        let reply = app.get(path, As::Bearer(&reader)).await;
        assert_eq!(reply.status, StatusCode::OK, "{path}: {}", reply.text);
        // The alias header carries a key as well.
        assert_eq!(
            app.get(path, As::ApiKeyHeader(&reader)).await.status,
            StatusCode::OK,
            "{path}"
        );
        // A scan key reaches no read route.
        assert_eq!(
            problem(&app.get(path, As::Bearer(&scanner)).await),
            (
                StatusCode::FORBIDDEN,
                "credential-not-accepted",
                "This API key lacks the read scope."
            ),
            "{path}"
        );
    }

    // A route that accepts no key — the administration, the audit log — says so; the account's role
    // (an administrator here) is exactly why the role markers cannot be left to do it.
    for path in [
        "/api/v1/admin/agents",
        "/api/v1/audit-log",
        "/api/v1/gate/policies",
    ] {
        assert_eq!(
            problem(&app.get(path, As::Bearer(&reader)).await),
            (
                StatusCode::FORBIDDEN,
                "credential-not-accepted",
                "This route does not accept an API key."
            ),
            "{path}"
        );
    }
    assert_eq!(
        problem(
            &app.post(
                &format!("/api/v1/repositories/{repository}/scan"),
                As::Bearer(&reader)
            )
            .await
        ),
        (
            StatusCode::FORBIDDEN,
            "credential-not-accepted",
            "This API key lacks the scan scope."
        )
    );
    let queued = app
        .post(
            &format!("/api/v1/repositories/{repository}/scan"),
            As::Bearer(&scanner),
        )
        .await;
    assert_eq!(queued.status, StatusCode::OK, "{}", queued.text);

    // Its use is traced.
    assert_eq!(
        app.count("select count(*) from t_api_key where last_used_at is not null")
            .await,
        2
    );
}

#[tokio::test]
async fn a_key_that_is_nobody_is_refused_as_anonymous() {
    let app = App::new("key_nobody").await;
    let admin = app.account("admin", Role::Admin).await;
    let gone = app.account("gone", Role::Admin).await;
    let session = app.token("admin").await;
    let ownerless = app.key("ownerless", None, "read", None).await;
    let deactivated = app.key("deactivated", Some(gone), "read", None).await;
    fixtures::execute(
        &app.db,
        &format!("update t_user set is_active = false where id = {gone}"),
    )
    .await
    .expect("deactivate");
    let expired = app
        .key_expiring("expired", Some(admin), "read", None, Some(now()))
        .await;
    let valid = app.key("valid", Some(admin), "read", None).await;

    let unauthenticated = |reply: Reply| {
        assert_eq!(
            problem(&reply),
            (
                StatusCode::UNAUTHORIZED,
                "authentication-required",
                "Authentication required: sign in, or send a valid credential as a bearer token."
            )
        );
    };
    unauthenticated(app.get("/api/v1/issues", As::Bearer(&ownerless)).await);
    unauthenticated(app.get("/api/v1/issues", As::Bearer(&deactivated)).await);
    unauthenticated(app.get("/api/v1/issues", As::Bearer(&expired)).await);
    unauthenticated(
        app.get("/api/v1/issues", As::Bearer(&format!("{valid}x")))
            .await,
    );
    unauthenticated(app.get("/api/v1/issues", As::Nobody).await);
    // The alias carries keys only: a session token there is not looked at.
    unauthenticated(app.get("/api/v1/issues", As::ApiKeyHeader(&session)).await);
    assert_eq!(
        app.get("/api/v1/issues", As::Bearer(&session)).await.status,
        StatusCode::OK
    );
    assert_eq!(
        app.get("/api/v1/issues", As::Bearer(&valid)).await.status,
        StatusCode::OK
    );
}

/// The verification cache spares the derivation and nothing else: the row still decides on every request —
/// a key expired or deleted after it was verified is refused at once, whatever the cache remembers, as it
/// would be on another instance that never verified it. A token sharing the key's prefix is derived and
/// refused; the trace of use is written once a minute.
#[tokio::test]
async fn a_verified_key_skips_its_derivation_and_its_row_still_decides() {
    let app = App::new("key_cache").await;
    let admin = app.account("admin", Role::Admin).await;
    let key = app.key("cached", Some(admin), "read", None).await;
    let unauthenticated = |reply: Reply| {
        assert_eq!(
            (reply.status, reply.body["code"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("authentication-required")),
            "{}",
            reply.text
        );
    };
    let derived = || app.state.derivations_run();
    let start = derived();

    assert_eq!(
        app.get("/api/v1/issues", As::Bearer(&key)).await.status,
        StatusCode::OK
    );
    assert_eq!(derived(), start + 1, "the first use is derived");
    app.state.clock.advance(Duration::seconds(10));
    assert_eq!(
        app.get("/api/v1/issues", As::ApiKeyHeader(&key))
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(derived(), start + 1, "a cache hit derives nothing");
    // The trace of use is not rewritten within the minute.
    assert_eq!(
        app.count("select count(*) from t_api_key where last_used_at > '2026-06-01 12:00:05'")
            .await,
        0
    );

    // Same prefix, another secret: derived, and refused.
    let wrong = format!("{}{}", &key[..12], "y".repeat(key.len() - 12));
    unauthenticated(app.get("/api/v1/issues", As::Bearer(&wrong)).await);
    assert_eq!(derived(), start + 2);

    // Expired after it was cached: refused on the next request.
    fixtures::execute(
        &app.db,
        "update t_api_key set expires_at = '2026-06-01 12:00:01' where name = 'cached'",
    )
    .await
    .expect("expire");
    unauthenticated(app.get("/api/v1/issues", As::Bearer(&key)).await);
    fixtures::execute(
        &app.db,
        "update t_api_key set expires_at = null where name = 'cached'",
    )
    .await
    .expect("unexpire");

    // Past the TTL, derived again — and the trace of use written again.
    app.state.clock.advance(Duration::seconds(61));
    assert_eq!(
        app.get("/api/v1/issues", As::Bearer(&key)).await.status,
        StatusCode::OK
    );
    assert_eq!(derived(), start + 3, "a lapsed entry is derived again");
    assert_eq!(
        app.count("select count(*) from t_api_key where last_used_at > '2026-06-01 12:01:00'")
            .await,
        1
    );

    // Deleted behind this process's back — revoked by another instance: refused at once.
    fixtures::execute(&app.db, "delete from t_api_key where name = 'cached'")
        .await
        .expect("revoke");
    unauthenticated(app.get("/api/v1/issues", As::Bearer(&key)).await);
    assert_eq!(derived(), start + 3, "a key with no row is not derived");
}

#[tokio::test]
async fn an_agent_key_is_kept_on_the_agent_routes() {
    let app = App::new("key_agent").await;
    let secret = "zsk_agentkeyxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
    let hash = vectispire_crypto::hash_password_with(secret, 64, 1, 1).expect("hash");
    let key_id = "6f1c1a52-6a0e-4a35-9a43-0d3c2b1a00aa";
    fixtures::api_key(&app.db, key_id, &secret[..12], &hash, "agent", None, now())
        .await
        .expect("key");
    fixtures::agent(
        &app.db,
        &fixtures::AgentFixture {
            id: "6f1c1a52-6a0e-4a35-9a43-0d3c2b1a00ab",
            name: "runner",
            key_id,
            enabled: true,
            max_concurrent: None,
            signing_public_key: None,
        },
        now(),
    )
    .await
    .expect("agent");
    assert_eq!(
        problem(&app.get("/api/v1/repositories", As::Bearer(secret)).await),
        (
            StatusCode::FORBIDDEN,
            "credential-not-accepted",
            "This route does not accept an agent key."
        )
    );
}

#[tokio::test]
async fn a_key_acts_with_its_account_s_role_and_owes_its_password_change() {
    let app = App::new("key_role").await;
    let user = app.account("bob", Role::User).await;
    let owing = app.account_owing("carol", Role::Admin, true).await;
    let repository = app.repository("https://example.invalid/org/app.git").await;
    let bobs = app
        .key("bobs-pipeline", Some(user), "read,scan", None)
        .await;
    let carols = app
        .key("carols-pipeline", Some(owing), "read,scan", None)
        .await;

    // The key holds `scan`, the route accepts it, and the account is no administrator.
    assert_eq!(
        problem(
            &app.post(
                &format!("/api/v1/repositories/{repository}/scan"),
                As::Bearer(&bobs)
            )
            .await
        ),
        (
            StatusCode::FORBIDDEN,
            "forbidden",
            "This credential is not allowed to call this route."
        )
    );
    assert_eq!(
        app.audited("ACCESS_DENIED").await,
        vec![(
            format!("/api/v1/repositories/{repository}/scan"),
            "Access denied: Access Denied".to_owned(),
            "bob (API key bobs-pipeline)".to_owned()
        )]
    );
    assert_eq!(
        app.count("select count(*) from t_scan").await,
        0,
        "nothing queued"
    );

    // Owing a password change, the account's key does nothing either — before the route is asked.
    assert_eq!(
        problem(&app.get("/api/v1/issues", As::Bearer(&carols)).await),
        (
            StatusCode::FORBIDDEN,
            "password-change-required",
            "A password change is required before any other action."
        )
    );
    assert_eq!(
        problem(&app.get("/api/v1/audit-log", As::Bearer(&carols)).await).1,
        "password-change-required"
    );
}

// ---- visibility ----------------------------------------------------------------------------------

#[tokio::test]
async fn a_restricted_key_sees_and_triggers_its_target_only() {
    let app = App::new("key_restricted").await;
    let admin = app.account("admin", Role::Admin).await;
    let mine = app.repository("https://example.invalid/org/mine.git").await;
    let theirs = app
        .repository("https://example.invalid/org/theirs.git")
        .await;
    let image = app.container("team/other", "latest").await;
    app.issue(issue_on(mine, "CVE-MINE")).await;
    let their_issue = app.issue(issue_on(theirs, "CVE-THEIRS")).await;
    let my_scan = app.scan(scan_of(mine, days_ago(2))).await;
    let their_scan = app.scan(scan_of(theirs, days_ago(1))).await;
    let reader = app
        .key("ci", Some(admin), "read,scan", Some(("repository", mine)))
        .await;

    assert_eq!(
        ids(&app
            .get("/api/v1/repositories", As::Bearer(&reader))
            .await
            .body),
        vec![mine]
    );
    assert!(
        ids(&app
            .get("/api/v1/containers", As::Bearer(&reader))
            .await
            .body)
        .is_empty()
    );
    let page = app.get("/api/v1/issues", As::Bearer(&reader)).await.body;
    assert_eq!(
        (item_identifiers(&page), page["total"].as_i64()),
        (vec!["CVE-MINE".to_owned()], Some(1))
    );
    assert_eq!(
        ids(&app.get("/api/v1/scans", As::Bearer(&reader)).await.body),
        vec![my_scan]
    );

    // Elsewhere, absent — in the words of an absence.
    let absent_scan = app
        .get(
            &format!("/api/v1/scans/{}", their_scan + 1000),
            As::Bearer(&reader),
        )
        .await;
    for path in [
        format!("/api/v1/scans/{their_scan}"),
        format!("/api/v1/scans/{their_scan}/sbom"),
    ] {
        let hidden = app.get(&path, As::Bearer(&reader)).await;
        assert_eq!(
            problem(&hidden),
            (StatusCode::NOT_FOUND, "not-found", "Scan not found."),
            "{path}"
        );
        assert_eq!(hidden.body["detail"], absent_scan.body["detail"]);
    }
    assert_eq!(
        problem(
            &app.get(
                &format!("/api/v1/issues/{their_issue}"),
                As::Bearer(&reader)
            )
            .await
        ),
        (StatusCode::NOT_FOUND, "not-found", "Issue not found.")
    );
    assert_eq!(
        problem(
            &app.get(
                &format!("/api/v1/issues/{}", their_issue + 1000),
                As::Bearer(&reader)
            )
            .await
        ),
        (StatusCode::NOT_FOUND, "not-found", "Issue not found.")
    );
    for path in [
        format!("/api/v1/repositories/{theirs}/scan"),
        format!("/api/v1/containers/{image}/scan"),
        format!("/api/v1/repositories/{}/scan", theirs + 1000),
    ] {
        assert_eq!(
            problem(&app.post(&path, As::Bearer(&reader)).await),
            (StatusCode::NOT_FOUND, "not-found", "Target not found."),
            "{path}"
        );
    }
    assert_eq!(
        app.post(
            &format!("/api/v1/repositories/{mine}/scan"),
            As::Bearer(&reader)
        )
        .await
        .status,
        StatusCode::OK
    );
    // Narrowing a list does not refuse it: a filter naming a hidden target is an empty page.
    let narrowed = app
        .get(
            &format!("/api/v1/issues?repository_id={theirs}"),
            As::Bearer(&reader),
        )
        .await;
    assert_eq!(
        (narrowed.status, narrowed.body["total"].as_i64()),
        (StatusCode::OK, Some(0))
    );
    assert!(
        ids(&app
            .get(
                &format!("/api/v1/scans?repo_id={theirs}"),
                As::Bearer(&reader)
            )
            .await
            .body)
        .is_empty()
    );
}

#[tokio::test]
async fn a_narrow_key_held_by_a_narrow_account_sees_the_intersection() {
    let app = App::new("key_intersection").await;
    app.restrict().await;
    let user = app.account("bob", Role::User).await;
    let granted = app
        .repository("https://example.invalid/org/granted.git")
        .await;
    let other = app
        .repository("https://example.invalid/org/other.git")
        .await;
    fixtures::grant(&app.db, Some(user), None, "repository", granted)
        .await
        .expect("grant");
    app.issue(issue_on(granted, "CVE-GRANTED")).await;
    app.issue(issue_on(other, "CVE-OTHER")).await;
    let session = app.token("bob").await;

    // The account sees its grant; a key restricted to a target the account was never given sees
    // nothing — intersected, never unioned.
    assert_eq!(
        ids(&app
            .get("/api/v1/repositories", As::Bearer(&session))
            .await
            .body),
        vec![granted]
    );
    let elsewhere = app
        .key("elsewhere", Some(user), "read", Some(("repository", other)))
        .await;
    assert!(
        ids(&app
            .get("/api/v1/repositories", As::Bearer(&elsewhere))
            .await
            .body)
        .is_empty()
    );
    assert_eq!(
        app.get("/api/v1/issues", As::Bearer(&elsewhere)).await.body["total"],
        0
    );
    // An unrestricted key sees what its account sees.
    let whole = app.key("whole", Some(user), "read", None).await;
    assert_eq!(
        ids(&app
            .get("/api/v1/repositories", As::Bearer(&whole))
            .await
            .body),
        vec![granted]
    );
    // A restriction nobody understands sees nothing, never everything.
    let admin = app.account("admin", Role::Admin).await;
    let strange = app
        .key("strange", Some(admin), "read", Some(("project", 1)))
        .await;
    assert!(
        ids(&app
            .get("/api/v1/repositories", As::Bearer(&strange))
            .await
            .body)
        .is_empty()
    );
}

#[tokio::test]
async fn a_restricted_session_sees_its_grants_and_nothing_else() {
    let app = App::new("session_grants").await;
    let reader = app.account("reader", Role::User).await;
    let mine = app.repository("https://example.invalid/org/mine.git").await;
    let theirs = app
        .repository("https://example.invalid/org/theirs.git")
        .await;
    let image = app.container("team/mine", "1.0").await;
    app.issue(issue_on(mine, "CVE-MINE")).await;
    app.issue(issue_on(theirs, "CVE-THEIRS")).await;
    let my_scan = app.scan(scan_of(mine, days_ago(2))).await;
    let their_scan = app.scan(scan_of(theirs, days_ago(1))).await;
    let token = app.token("reader").await;

    // Open by default: an account with no assignment still sees everything.
    assert_eq!(
        app.get("/api/v1/issues", As::Bearer(&token)).await.body["total"],
        2
    );

    // Restricted and unassigned: nothing, not everything.
    app.restrict().await;
    assert_eq!(
        app.get("/api/v1/issues", As::Bearer(&token)).await.body["total"],
        0
    );
    assert!(
        ids(&app
            .get("/api/v1/repositories", As::Bearer(&token))
            .await
            .body)
        .is_empty()
    );
    assert!(ids(&app.get("/api/v1/scans", As::Bearer(&token)).await.body).is_empty());

    // Restricted and assigned: its own and no others.
    fixtures::grant(&app.db, Some(reader), None, "repository", mine)
        .await
        .expect("grant");
    fixtures::grant(&app.db, Some(reader), None, "container", image)
        .await
        .expect("grant");
    let page = app.get("/api/v1/issues", As::Bearer(&token)).await.body;
    assert_eq!(
        (page["total"].as_i64(), item_identifiers(&page)),
        (Some(1), vec!["CVE-MINE".to_owned()])
    );
    assert_eq!(
        ids(&app
            .get("/api/v1/repositories", As::Bearer(&token))
            .await
            .body),
        vec![mine]
    );
    assert_eq!(
        ids(&app.get("/api/v1/containers", As::Bearer(&token)).await.body),
        vec![image]
    );
    assert_eq!(
        ids(&app.get("/api/v1/scans", As::Bearer(&token)).await.body),
        vec![my_scan]
    );
    let hidden = app
        .get(&format!("/api/v1/scans/{their_scan}"), As::Bearer(&token))
        .await;
    let absent = app
        .get(
            &format!("/api/v1/scans/{}", their_scan + 1000),
            As::Bearer(&token),
        )
        .await;
    assert_eq!(
        (hidden.status, &hidden.body["detail"]),
        (StatusCode::NOT_FOUND, &absent.body["detail"])
    );

    // Through a team's project, its images come with its repositories.
    let project = fixtures::project(&app.db, "Payments", now())
        .await
        .expect("project");
    fixtures::file_in_project(&app.db, true, theirs, project)
        .await
        .expect("file");
    let team = fixtures::team(&app.db, "payments", now())
        .await
        .expect("team");
    fixtures::member(&app.db, team, reader)
        .await
        .expect("member");
    fixtures::grant(&app.db, None, Some(team), "project", project)
        .await
        .expect("grant");
    assert_eq!(
        ids(&app
            .get("/api/v1/repositories", As::Bearer(&token))
            .await
            .body),
        vec![mine, theirs]
    );

    // An administrator sees everything, restricted mode or not.
    app.account("admin", Role::Admin).await;
    let admin = app.token("admin").await;
    assert_eq!(
        app.get("/api/v1/issues", As::Bearer(&admin)).await.body["total"],
        2
    );
}

// ---- the target lists ----------------------------------------------------------------------------

#[tokio::test]
async fn the_target_lists_answer_java_s_rows_to_a_session_and_a_key_alike() {
    let app = App::new("target_lists").await;
    let admin = app.account("admin", Role::Admin).await;
    let session = app.token("admin").await;
    let key = app.key("ci", Some(admin), "read", None).await;
    let repository = app
        .unnamed_repository("https://deploy:s3cret@git.example.invalid/org/app.git")
        .await;
    let named = app.repository("https://example.invalid/org/lib.git").await;
    fixtures::execute(&app.db, &format!(
        "update t_repository set name = 'Library', scan_interval_minutes = 90, required_agent_label = 'linux' where id = {named}"
    ))
    .await
    .expect("named");
    let project = fixtures::project(&app.db, "Payments", now())
        .await
        .expect("project");
    fixtures::file_in_project(&app.db, true, repository, project)
        .await
        .expect("file");
    app.issue(issue_on(repository, "CVE-1")).await;
    let mut resolved = issue_on(repository, "CVE-2");
    resolved.state = "resolved";
    app.issue(resolved).await;
    let older = app
        .scan(HistoryScan {
            detected_languages: Some("rust, Java,cobol"),
            ..scan_of(repository, days_ago(3))
        })
        .await;
    let latest = app
        .scan(HistoryScan {
            status: "failed",
            ..scan_of(repository, days_ago(1))
        })
        .await;
    settings::put(&app.db, "scan_default_interval_days", "7")
        .await
        .expect("setting");
    let image = app.container("team/api", "sha256:abc").await;
    fixtures::execute(&app.db, &format!("update t_container set registry = 'ghcr.io', scan_manual_only = true where id = {image}"))
        .await
        .expect("image");

    let by_session = app.get("/api/v1/repositories", As::Bearer(&session)).await;
    let by_key = app.get("/api/v1/repositories", As::Bearer(&key)).await;
    assert_eq!(by_session.status, StatusCode::OK);
    assert_eq!(
        by_session.body, by_key.body,
        "one shape for both credentials"
    );
    let rows = by_session.body.as_array().expect("rows");
    assert_eq!(
        keys(&rows[0]),
        set(&[
            "id",
            "url",
            "branch",
            "name",
            "subPath",
            "displayName",
            "scanIntervalMinutes",
            "scanCron",
            "scanManualOnly",
            "schedule",
            "requiredAgentLabel",
            "sshKeyId",
            "httpsTokenId",
            "lastScheduledScanAt",
            "lastScan",
            "openIssues",
            "tier",
            "projectId",
            "projectName",
            "detectedLanguages",
        ])
    );
    let first = &rows[0];
    assert_eq!(
        first["url"], "https://***@git.example.invalid/org/app.git",
        "a credential is never answered"
    );
    assert_eq!(first["name"], Value::Null);
    assert_eq!(first["displayName"], "org/app");
    assert_eq!(first["projectName"], "Payments / Payments");
    assert_eq!(first["openIssues"], 1);
    assert_eq!(first["lastScan"]["id"], latest);
    assert_eq!(first["lastScan"]["status"], "failed");
    // The languages of the newest *completed* scan, sorted, unknown names dropped.
    assert_ne!(older, latest);
    assert_eq!(first["detectedLanguages"], json!(["java", "rust"]));
    assert_eq!(
        first["schedule"],
        json!({"mode": "default", "intervalMinutes": 10080})
    );
    assert_eq!(first["tier"], "TIER_2_BUSINESS_OPERATIONAL");
    let second = &rows[1];
    assert_eq!(
        (second["displayName"].as_str(), second["name"].as_str()),
        (Some("Library"), Some("Library"))
    );
    assert_eq!(
        second["schedule"],
        json!({"mode": "interval", "intervalMinutes": 90})
    );
    assert_eq!(
        second["detectedLanguages"],
        Value::Null,
        "unknown is null, never []"
    );
    assert_eq!(second["lastScan"], Value::Null);

    let containers = app
        .get("/api/v1/containers", As::ApiKeyHeader(&key))
        .await
        .body;
    assert_eq!(
        keys(&containers[0]),
        set(&[
            "id",
            "registry",
            "imageName",
            "tag",
            "reference",
            "displayName",
            "scanIntervalMinutes",
            "scanCron",
            "scanManualOnly",
            "schedule",
            "requiredAgentLabel",
            "lastScheduledScanAt",
            "lastScan",
            "openIssues",
            "tier",
            "projectId",
            "projectName",
        ])
    );
    assert_eq!(containers[0]["reference"], "ghcr.io/team/api@sha256:abc");
    assert_eq!(containers[0]["displayName"], "team/api:sha256:abc");
    assert_eq!(
        containers[0]["schedule"],
        json!({"mode": "manual", "intervalMinutes": null})
    );

    // Paging: Java's ListWindow — refused rather than clamped.
    assert_eq!(
        ids(&app
            .get("/api/v1/repositories?limit=1&offset=1", As::Bearer(&key))
            .await
            .body),
        vec![named]
    );
    for (query, detail) in [
        ("limit=501", "The limit is between 1 and 500."),
        (
            "limit=2&offset=1",
            "The offset is zero or a multiple of the limit.",
        ),
        (
            "offset=0",
            "An offset is read with a limit; without either, the whole list is answered.",
        ),
        ("limit=many", "Failed to convert 'limit' with value: 'many'"),
    ] {
        assert_eq!(
            problem(
                &app.get(&format!("/api/v1/containers?{query}"), As::Bearer(&key))
                    .await
            ),
            (StatusCode::BAD_REQUEST, "invalid-request", detail),
            "{query}"
        );
    }
}

// ---- the scan triggers ---------------------------------------------------------------------------

#[tokio::test]
async fn a_scan_is_queued_once_with_its_target_s_requirements_and_audited() {
    let app = App::new("scan_trigger").await;
    let admin = app.account("admin", Role::Admin).await;
    let session = app.token("admin").await;
    let key = app.key("pipeline", Some(admin), "scan", None).await;
    let repository = app
        .repository("https://deploy:s3cret@example.invalid/org/app.git")
        .await;
    fixtures::execute(&app.db, &format!(
        "update t_repository set branch = 'release', sub_path = 'svc', required_agent_label = 'gpu' where id = {repository}"
    ))
    .await
    .expect("target");
    let image = app.container("team/api", "1.2").await;
    fixtures::execute(&app.db, &format!("update t_container set registry = 'ghcr.io', required_agent_label = 'arm' where id = {image}"))
        .await
        .expect("image");

    let queued = app
        .post(
            &format!("/api/v1/repositories/{repository}/scan"),
            As::Bearer(&key),
        )
        .await;
    assert_eq!(queued.status, StatusCode::OK, "{}", queued.text);
    assert_eq!(keys(&queued.body), set(&["id", "status"]));
    assert_eq!(queued.body["status"], "pending");
    let scan = queued.body["id"].as_i64().expect("id");
    let row = fixtures::texts(&app.db, &format!(
        "select concat(branch, '|', sub_path, '|', required_agent_label, '|', status) from t_scan where id = {scan}"
    ))
    .await
    .expect("row");
    assert_eq!(
        row,
        vec!["release|svc|gpu|pending".to_owned()],
        "copied at queue time"
    );

    // A second request while it waits is refused, by session as by key.
    for who in [As::Bearer(&key), As::Bearer(&session)] {
        assert_eq!(
            problem(
                &app.post(&format!("/api/v1/repositories/{repository}/scan"), who)
                    .await
            ),
            (
                StatusCode::CONFLICT,
                "already-queued",
                "A scan of this target is already queued."
            )
        );
    }
    // A running scan does not refuse one: it reports on the tree as it was when it started.
    fixtures::execute(
        &app.db,
        &format!("update t_scan set status = 'scanning' where id = {scan}"),
    )
    .await
    .expect("running");
    assert_eq!(
        app.post(
            &format!("/api/v1/repositories/{repository}/scan"),
            As::Bearer(&session)
        )
        .await
        .status,
        StatusCode::OK
    );

    let image_scan = app
        .post(
            &format!("/api/v1/containers/{image}/scan"),
            As::Bearer(&key),
        )
        .await;
    assert_eq!(image_scan.status, StatusCode::OK, "{}", image_scan.text);
    let image_scan = image_scan.body["id"].as_i64().expect("id");
    assert_eq!(
        fixtures::texts(&app.db, &format!("select concat(branch, '|', required_agent_label) from t_scan where id = {image_scan}"))
            .await
            .expect("row"),
        vec!["n/a|arm".to_owned()]
    );

    let mut audited = app.audited("SCAN_TRIGGERED").await;
    audited.sort();
    assert_eq!(
        audited,
        vec![
            (
                scan.to_string(),
                "Scan requested: https://***@example.invalid/org/app.git".to_owned(),
                "admin (API key pipeline)".to_owned()
            ),
            (
                (scan + 1).to_string(),
                "Scan requested: https://***@example.invalid/org/app.git".to_owned(),
                "admin".to_owned()
            ),
            (
                image_scan.to_string(),
                "Scan requested: ghcr.io/team/api:1.2".to_owned(),
                "admin (API key pipeline)".to_owned()
            ),
        ]
    );

    assert_eq!(
        problem(
            &app.post("/api/v1/repositories/seven/scan", As::Bearer(&session))
                .await
        ),
        (
            StatusCode::BAD_REQUEST,
            "invalid-request",
            "Failed to convert 'id' with value: 'seven'"
        )
    );
    assert_eq!(
        problem(
            &app.post(
                &format!("/api/v1/containers/{}/scan", image + 1000),
                As::Bearer(&session)
            )
            .await
        ),
        (StatusCode::NOT_FOUND, "not-found", "Target not found.")
    );
}

#[tokio::test]
async fn two_requests_at_once_queue_one_scan() {
    let app = App::new("scan_trigger_race").await;
    app.account("admin", Role::Admin).await;
    let session = app.token("admin").await;
    let repository = app.repository("https://example.invalid/org/app.git").await;
    let path = format!("/api/v1/repositories/{repository}/scan");
    let replies = futures_join(&app, &path, &session, 6).await;
    let ok = replies.iter().filter(|s| **s == StatusCode::OK).count();
    let conflict = replies
        .iter()
        .filter(|s| **s == StatusCode::CONFLICT)
        .count();
    assert_eq!((ok, conflict), (1, 5), "{replies:?}");
    assert_eq!(app.count("select count(*) from t_scan").await, 1);
}

async fn futures_join(app: &App, path: &str, token: &str, n: usize) -> Vec<StatusCode> {
    let mut handles = Vec::new();
    for _ in 0..n {
        let router = app.router.clone();
        let request = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .expect("request");
        handles.push(tokio::spawn(async move {
            router.oneshot(request).await.expect("response").status()
        }));
    }
    let mut statuses = Vec::new();
    for handle in handles {
        statuses.push(handle.await.expect("join"));
    }
    statuses
}

// ---- the scans -------------------------------------------------------------------------------------

#[tokio::test]
async fn the_history_is_newest_first_paged_as_java_pages_it() {
    let app = App::new("scan_history").await;
    let admin = app.account("admin", Role::Admin).await;
    let key = app.key("ci", Some(admin), "read", None).await;
    let repository = app.repository("https://example.invalid/org/app.git").await;
    let other = app
        .repository("https://example.invalid/org/other.git")
        .await;
    let image = app.container("team/api", "1.0").await;
    let first = app.scan(scan_of(repository, days_ago(3))).await;
    let second = app.scan(scan_of(other, days_ago(2))).await;
    let third = app
        .scan(HistoryScan {
            repository: None,
            container: Some(image),
            ..scan_of(0, days_ago(1))
        })
        .await;
    // Two at one instant: the higher id first.
    let fourth = app.scan(scan_of(repository, days_ago(1))).await;

    let all = app.get("/api/v1/scans", As::Bearer(&key)).await;
    assert_eq!(ids(&all.body), vec![fourth, third, second, first]);
    assert_eq!(
        keys(&all.body[0]),
        set(&[
            "id",
            "status",
            "branch",
            "createdAt",
            "durationMs",
            "findingsCount",
            "newIssuesCount",
            "resolvedIssuesCount",
            "error",
            "claimedBy",
            "attempts",
            "notBefore",
            "targetKind",
            "targetId",
            "targetName",
        ])
    );
    assert_eq!(
        (
            all.body[1]["targetKind"].as_str(),
            all.body[1]["targetId"].as_i64(),
            all.body[1]["targetName"].as_str()
        ),
        (Some("container"), Some(image), Some("team/api:1.0"))
    );
    assert_eq!(all.body[0]["targetName"], "org/app");
    assert_eq!(all.body[0]["createdAt"], "2026-05-31T12:00:00Z");

    assert_eq!(
        ids(&app
            .get(
                &format!("/api/v1/scans?repo_id={repository}"),
                As::Bearer(&key)
            )
            .await
            .body),
        vec![fourth, first]
    );
    assert_eq!(
        ids(&app
            .get(
                &format!("/api/v1/scans?container_id={image}"),
                As::Bearer(&key)
            )
            .await
            .body),
        vec![third]
    );
    assert_eq!(
        ids(&app
            .get("/api/v1/scans?limit=2&offset=2", As::Bearer(&key))
            .await
            .body),
        vec![second, first]
    );
    // A limit past the ceiling is brought within, not refused; a zero limit is one row.
    assert_eq!(
        app.get("/api/v1/scans?limit=100000", As::Bearer(&key))
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        ids(&app
            .get("/api/v1/scans?limit=0", As::Bearer(&key))
            .await
            .body),
        vec![fourth]
    );
    assert_eq!(
        problem(
            &app.get("/api/v1/scans?limit=2&offset=3", As::Bearer(&key))
                .await
        ),
        (
            StatusCode::BAD_REQUEST,
            "invalid-request",
            "The offset is zero or a multiple of the limit."
        )
    );
    assert_eq!(
        problem(&app.get("/api/v1/scans?repo_id=x", As::Bearer(&key)).await),
        (
            StatusCode::BAD_REQUEST,
            "invalid-request",
            "Failed to convert 'repo_id' with value: 'x'"
        )
    );
}

#[tokio::test]
async fn a_scan_s_detail_and_its_sbom() {
    let app = App::new("scan_detail").await;
    let admin = app.account("admin", Role::Admin).await;
    let key = app.key("ci", Some(admin), "read", None).await;
    let repository = app.repository("https://example.invalid/org/app.git").await;
    let document = r#"{"artifacts":[],"descriptor":{"name":"syft"} }"#;
    let scan = app
        .scan(HistoryScan {
            sbom: Some(document),
            examined_types: Some("vulnerability,sast,eol"),
            plugin_steps: Some(r#"[{"pluginId":"p","manifestDigest":"sha256:1","state":"absent","findings":null,"languages":[],"reason":"no image","refusal":null,"signature":null}]"#),
            version: Some("1.4.2"),
            ..scan_of(repository, days_ago(1))
        })
        .await;
    for (severity, identifier) in [
        ("low", "CVE-LOW"),
        ("critical", "CVE-CRIT"),
        ("weird", "X-1"),
        ("high", "CVE-HIGH"),
    ] {
        fixtures::finding(&app.db, scan, None, severity, identifier, now())
            .await
            .expect("finding");
    }
    let bare = app.scan(scan_of(repository, days_ago(2))).await;

    let detail = app
        .get(&format!("/api/v1/scans/{scan}"), As::Bearer(&key))
        .await;
    assert_eq!(detail.status, StatusCode::OK, "{}", detail.text);
    let body = &detail.body;
    assert_eq!(
        keys(body),
        set(&[
            "scan",
            "subPath",
            "projectType",
            "projectVersion",
            "hasSbom",
            "findings",
            "findingsTotal",
            "findingsTruncated",
            "plugins",
            "examinedTypes",
        ])
    );
    assert_eq!(body["scan"]["id"], scan);
    assert_eq!(
        (body["hasSbom"].as_bool(), body["projectVersion"].as_str()),
        (Some(true), Some("1.4.2"))
    );
    assert_eq!(
        body["examinedTypes"],
        json!(["eol", "sast", "vulnerability"])
    );
    assert_eq!(
        (
            body["findingsTotal"].as_i64(),
            body["findingsTruncated"].as_bool()
        ),
        (Some(4), Some(false))
    );
    let order: Vec<&str> = body["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .map(|f| f["identifier"].as_str().expect("id"))
        .collect();
    assert_eq!(
        order,
        vec!["CVE-CRIT", "CVE-HIGH", "CVE-LOW", "X-1"],
        "most severe first"
    );
    assert_eq!(
        keys(&body["findings"][0]),
        set(&[
            "id",
            "type",
            "severity",
            "identifier",
            "packageName",
            "packageVersion",
            "fixVersions",
            "filePath",
            "line",
            "description",
            "link",
            "tool",
            "toolName",
            "toolVersion",
        ])
    );
    assert_eq!(
        body["plugins"],
        json!([{"pluginId":"p","manifestDigest":"sha256:1","state":"absent","findings":null,"languages":[],"reason":"no image","refusal":null,"signature":null}])
    );
    let bare_detail = app
        .get(&format!("/api/v1/scans/{bare}"), As::Bearer(&key))
        .await
        .body;
    assert_eq!(
        (
            bare_detail["examinedTypes"].clone(),
            bare_detail["plugins"].clone(),
            bare_detail["hasSbom"].clone()
        ),
        (Value::Null, json!([]), json!(false))
    );

    let sbom = app
        .get(&format!("/api/v1/scans/{scan}/sbom"), As::Bearer(&key))
        .await;
    assert_eq!(sbom.status, StatusCode::OK);
    assert_eq!(sbom.text, document, "byte for byte");
    assert_eq!(sbom.headers[header::CONTENT_TYPE], "application/json");
    assert_eq!(
        sbom.headers[header::CONTENT_DISPOSITION],
        format!("attachment; filename=\"vectispire-scan-{scan}.sbom.json\"").as_str()
    );
    assert_eq!(
        problem(
            &app.get(&format!("/api/v1/scans/{bare}/sbom"), As::Bearer(&key))
                .await
        ),
        (
            StatusCode::NOT_FOUND,
            "not-found",
            "This scan produced no SBOM."
        )
    );
    assert_eq!(
        problem(&app.get("/api/v1/scans/nine", As::Bearer(&key)).await).2,
        "Failed to convert 'id' with value: 'nine'"
    );
}

/// `GET /api/v1/repositories/{id}/sbom/latest` — Rust's own route (Java's screen read the scans one by one):
/// the newest completed scan carrying an SBOM, the newer completed one that carried none, or why there is no
/// SBOM at all; a hidden repository answered as an absent one.
#[tokio::test]
async fn a_repositorys_latest_sbom_names_its_scan_and_hides_what_the_caller_may_not_see() {
    let app = App::new("latest_sbom").await;
    let admin_id = app.account("admin", Role::Admin).await;
    let admin = app.token("admin").await;
    let mine = app.repository("https://example.invalid/org/mine.git").await;
    let bare = app.repository("https://example.invalid/org/bare.git").await;
    let never = app
        .repository("https://example.invalid/org/never.git")
        .await;
    let theirs = app
        .repository("https://example.invalid/org/theirs.git")
        .await;
    let with_sbom = |repository, created_at| HistoryScan {
        sbom: Some(r#"{"artifacts":[]}"#),
        ..scan_of(repository, created_at)
    };
    let older = app.scan(with_sbom(mine, days_ago(9))).await;
    let source = app.scan(with_sbom(mine, days_ago(7))).await;
    let without = app.scan(scan_of(mine, days_ago(5))).await;
    // Neither a failed scan that kept a document nor a running one is a completed scan.
    app.scan(HistoryScan {
        status: "failed",
        ..with_sbom(mine, days_ago(3))
    })
    .await;
    app.scan(HistoryScan {
        status: "running",
        ..scan_of(mine, days_ago(1))
    })
    .await;
    app.scan(scan_of(bare, days_ago(4))).await;
    app.scan(scan_of(bare, days_ago(2))).await;
    app.scan(with_sbom(theirs, days_ago(1))).await;
    let latest = |id: i64| format!("/api/v1/repositories/{id}/sbom/latest");

    let found = app.get(&latest(mine), As::Bearer(&admin)).await;
    assert_eq!(found.status, StatusCode::OK, "{}", found.text);
    assert_eq!(
        keys(&found.body),
        set(&["scan", "newerWithoutSbom", "completedExamined"])
    );
    assert_eq!(
        (
            found.body["scan"]["id"].as_i64(),
            found.body["newerWithoutSbom"]["id"].as_i64(),
            found.body["completedExamined"].as_i64()
        ),
        (Some(source), Some(without), Some(3))
    );
    assert_ne!(
        Some(older),
        found.body["scan"]["id"].as_i64(),
        "the newest, not the first"
    );
    assert_eq!(found.body["scan"]["targetKind"], "repository");
    assert_eq!(found.body["scan"]["targetId"], mine);
    assert_eq!(found.body["scan"]["status"], "completed");

    // The newest completed scan carries it: no warning.
    let fresh = app.scan(with_sbom(mine, days_ago(0))).await;
    let now_fresh = app.get(&latest(mine), As::Bearer(&admin)).await.body;
    assert_eq!(
        (
            now_fresh["scan"]["id"].as_i64(),
            now_fresh["newerWithoutSbom"].clone()
        ),
        (Some(fresh), Value::Null)
    );

    // Completed scans without a document, and no completed scan at all: both a 200, told apart by the count.
    assert_eq!(
        app.get(&latest(bare), As::Bearer(&admin)).await.body,
        json!({"scan": null, "newerWithoutSbom": null, "completedExamined": 2})
    );
    assert_eq!(
        app.get(&latest(never), As::Bearer(&admin)).await.body,
        json!({"scan": null, "newerWithoutSbom": null, "completedExamined": 0})
    );

    // A key restricted to one repository: the others are absent, in the words of an absence.
    let reader = app
        .key("ci", Some(admin_id), "read", Some(("repository", mine)))
        .await;
    assert_eq!(
        app.get(&latest(mine), As::Bearer(&reader)).await.body["scan"]["id"].as_i64(),
        Some(fresh)
    );
    let absent = app.get(&latest(theirs + 1000), As::Bearer(&admin)).await;
    assert_eq!(
        problem(&absent),
        (StatusCode::NOT_FOUND, "not-found", "Target not found.")
    );
    for hidden in [theirs, bare] {
        let refused = app.get(&latest(hidden), As::Bearer(&reader)).await;
        assert_eq!(problem(&refused), problem(&absent), "repository {hidden}");
        assert_eq!(refused.body["detail"], absent.body["detail"]);
    }

    // An account the deployment assigns nothing sees no repository at all.
    app.account("reader", Role::User).await;
    let unassigned = app.token("reader").await;
    app.restrict().await;
    assert_eq!(
        problem(&app.get(&latest(mine), As::Bearer(&unassigned)).await),
        problem(&absent)
    );
    assert_eq!(
        problem(
            &app.get("/api/v1/repositories/nine/sbom/latest", As::Bearer(&admin))
                .await
        )
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.get(&latest(mine), As::Nobody).await.status,
        StatusCode::UNAUTHORIZED
    );
}

/// `GET /api/v1/containers/{id}/sbom/latest` — the repositories' rule for an image, one request where the
/// screen probed five scans: the newest completed scan carrying an SBOM, not an older one; no SBOM, a hidden
/// image and an absent one are each a 404.
#[tokio::test]
async fn an_images_latest_sbom_names_its_newest_scan_and_hides_what_the_caller_may_not_see() {
    let app = App::new("image_latest_sbom").await;
    let admin_id = app.account("admin", Role::Admin).await;
    let admin = app.token("admin").await;
    let mine = app.container("team/mine", "1.0").await;
    let bare = app.container("team/bare", "1.0").await;
    let theirs = app.container("team/theirs", "1.0").await;
    let of_image = |container, created_at, sbom| HistoryScan {
        repository: None,
        container: Some(container),
        sbom,
        ..scan_of(0, created_at)
    };
    let document = Some(r#"{"artifacts":[]}"#);
    let older = app.scan(of_image(mine, days_ago(9), document)).await;
    let source = app.scan(of_image(mine, days_ago(7), document)).await;
    let without = app.scan(of_image(mine, days_ago(5), None)).await;
    app.scan(HistoryScan {
        status: "failed",
        ..of_image(mine, days_ago(3), document)
    })
    .await;
    app.scan(of_image(bare, days_ago(2), None)).await;
    app.scan(of_image(theirs, days_ago(1), document)).await;
    let latest = |id: i64| format!("/api/v1/containers/{id}/sbom/latest");

    let found = app.get(&latest(mine), As::Bearer(&admin)).await;
    assert_eq!(found.status, StatusCode::OK, "{}", found.text);
    assert_eq!(
        keys(&found.body),
        set(&["scan", "newerWithoutSbom", "completedExamined"])
    );
    assert_eq!(
        (
            found.body["scan"]["id"].as_i64(),
            found.body["newerWithoutSbom"]["id"].as_i64(),
            found.body["completedExamined"].as_i64()
        ),
        (Some(source), Some(without), Some(3))
    );
    assert_ne!(
        Some(older),
        found.body["scan"]["id"].as_i64(),
        "the newest, not the first"
    );
    assert_eq!(found.body["scan"]["targetKind"], "container");
    assert_eq!(found.body["scan"]["targetId"], mine);

    // An image whose completed scans carried none: nothing to name.
    assert_eq!(
        problem(&app.get(&latest(bare), As::Bearer(&admin)).await),
        (
            StatusCode::NOT_FOUND,
            "not-found",
            "This image has no SBOM."
        )
    );

    // A key restricted to one image: the others are refused as absent, never forbidden.
    let reader = app
        .key("ci", Some(admin_id), "read", Some(("container", mine)))
        .await;
    assert_eq!(
        app.get(&latest(mine), As::Bearer(&reader)).await.body["scan"]["id"].as_i64(),
        Some(source)
    );
    // In the words of an absence, the repositories' — the history's own filter would also hide the scans, but
    // its "no SBOM" would then tell a hidden image from an absent one to a reader the deployment widens.
    let absent = app.get(&latest(theirs + 1000), As::Bearer(&reader)).await;
    assert_eq!(
        problem(&absent),
        (StatusCode::NOT_FOUND, "not-found", "Target not found.")
    );
    for hidden in [theirs, bare] {
        let refused = app.get(&latest(hidden), As::Bearer(&reader)).await;
        assert_eq!(problem(&refused), problem(&absent), "image {hidden}");
    }
    assert_eq!(
        app.get(&latest(mine), As::Nobody).await.status,
        StatusCode::UNAUTHORIZED
    );
}

// ---- the backlog -------------------------------------------------------------------------------------

#[tokio::test]
async fn the_backlog_is_ordered_filtered_and_paged_as_java_answers_it() {
    let app = App::new("backlog").await;
    let admin = app.account("admin", Role::Admin).await;
    let key = app.key("ci", Some(admin), "read", None).await;
    let repository = app.repository("https://example.invalid/org/app.git").await;
    let image = app.container("team/api", "1.0").await;
    let project = fixtures::project(&app.db, "Payments", now())
        .await
        .expect("project");
    fixtures::file_in_project(&app.db, false, image, project)
        .await
        .expect("file");
    let base = issue_on(repository, "");
    app.issue(BacklogIssue {
        identifier: "CVE-2021-44228",
        fingerprint: "a",
        severity: Some("critical"),
        kev: true,
        direct: Some(true),
        package_name: Some("log4j-core"),
        first_seen_at: days_ago(40),
        last_seen_at: days_ago(2),
        ..base
    })
    .await;
    app.issue(BacklogIssue {
        identifier: "CVE-2021-4428",
        fingerprint: "b",
        severity: Some("critical"),
        last_seen_at: days_ago(1),
        ..base
    })
    .await;
    app.issue(BacklogIssue {
        identifier: "GHSA-low",
        fingerprint: "c",
        severity: Some("low"),
        ..base
    })
    .await;
    app.issue(BacklogIssue {
        identifier: "odd",
        fingerprint: "d",
        severity: None,
        ..base
    })
    .await;
    app.issue(BacklogIssue {
        identifier: "secret-1",
        fingerprint: "e",
        kind: "secret",
        severity: Some("high"),
        file_path: Some("src/Config.java"),
        ..base
    })
    .await;
    app.issue(BacklogIssue {
        identifier: "sast-1",
        fingerprint: "f",
        kind: "sast",
        severity: Some("medium"),
        owasp_category: Some("A03"),
        triage_status: "not_affected",
        ..base
    })
    .await;
    app.issue(BacklogIssue {
        identifier: "CVE-IMAGE",
        fingerprint: "g",
        repository: None,
        container: Some(image),
        severity: Some("high"),
        first_seen_at: days_ago(31),
        ..base
    })
    .await;
    app.issue(BacklogIssue {
        identifier: "CVE-GONE",
        fingerprint: "h",
        state: "resolved",
        resolved_at: Some(days_ago(3)),
        ..base
    })
    .await;

    let page = backlog(&app, &key, "").await.body;
    assert_eq!(
        item_identifiers(&page),
        vec![
            "CVE-2021-4428",
            "CVE-2021-44228",
            "CVE-IMAGE",
            "secret-1",
            "sast-1",
            "GHSA-low",
            "odd"
        ],
        "most severe, then the most recently seen, then the newest; unknown severities last"
    );
    assert_eq!(
        (
            page["total"].as_i64(),
            page["limit"].as_i64(),
            page["offset"].as_i64()
        ),
        (Some(7), Some(50), Some(0))
    );
    let mut expected = set(ISSUE_VIEW);
    expected.extend(set(&[
        "targetKind",
        "targetName",
        "slaDueAt",
        "slaState",
        "slaDays",
    ]));
    assert_eq!(keys(&page["items"][0]), expected);
    let log4j = &page["items"][1];
    assert_eq!(
        (
            log4j["isKev"].as_bool(),
            log4j["isDirectDependency"].as_bool()
        ),
        (Some(true), Some(true))
    );
    assert_eq!(
        (log4j["targetKind"].as_str(), log4j["targetName"].as_str()),
        (Some("repository"), Some("org/app"))
    );
    // Critical: fifteen days from the first sighting, forty days ago — twenty-five days late.
    assert_eq!(
        (
            log4j["slaState"].as_str(),
            log4j["slaDays"].as_i64(),
            log4j["slaDueAt"].as_str()
        ),
        (Some("overdue"), Some(-25), Some("2026-05-07T12:00:00Z"))
    );
    let image_row = &page["items"][2];
    assert_eq!(
        (
            image_row["targetKind"].as_str(),
            image_row["targetName"].as_str()
        ),
        (Some("container"), Some("team/api:1.0"))
    );
    assert_eq!(image_row["slaState"], "overdue");
    // Settled triage and unknown severities carry no deadline.
    assert_eq!(
        (
            page["items"][4]["slaState"].clone(),
            page["items"][6]["slaDays"].clone()
        ),
        (Value::Null, Value::Null)
    );
    assert_eq!(page["items"][5]["slaState"], "on_time");

    only(
        &app,
        &key,
        "?severity=CRITICAL",
        vec!["CVE-2021-4428", "CVE-2021-44228"],
    )
    .await;
    only(&app, &key, "?type=secret", vec!["secret-1"]).await;
    only(&app, &key, "?is_kev=true", vec!["CVE-2021-44228"]).await;
    only(&app, &key, "?only_direct=yes", vec!["CVE-2021-44228"]).await;
    only(&app, &key, "?search=LOG4J", vec!["CVE-2021-44228"]).await;
    only(&app, &key, "?search=config", vec!["secret-1"]).await;
    // `identifier` is exact where `search` is a substring.
    only(
        &app,
        &key,
        "?identifier=cve-2021-4428",
        vec!["CVE-2021-4428"],
    )
    .await;
    only(
        &app,
        &key,
        "?search=cve-2021-442",
        vec!["CVE-2021-4428", "CVE-2021-44228"],
    )
    .await;
    only(
        &app,
        &key,
        &format!("?container_id={image}"),
        vec!["CVE-IMAGE"],
    )
    .await;
    only(
        &app,
        &key,
        &format!("?project_id={project}"),
        vec!["CVE-IMAGE"],
    )
    .await;
    only(&app, &key, "?project_id=999999", vec![]).await;
    only(&app, &key, "?state=resolved", vec!["CVE-GONE"]).await;
    only(&app, &key, "?triage_status=not_affected", vec!["sast-1"]).await;
    // Compared as sent, as Java compares it — not refused, and decided by the column: MySQL's collation
    // folds case, PostgreSQL compares exactly. The engines answer differently here as they do for Java.
    let folded = match app.db.engine() {
        vectispire_storage::Engine::MySql => vec!["sast-1"],
        vectispire_storage::Engine::Postgres => vec![],
    };
    only(&app, &key, "?triage_status=NOT_AFFECTED", folded).await;
    only(&app, &key, "?unsettled=true&severity=medium", vec![]).await;
    only(
        &app,
        &key,
        "?overdue=true",
        vec!["CVE-2021-44228", "CVE-IMAGE"],
    )
    .await;
    only(
        &app,
        &key,
        "?owasp_category=a06",
        vec![
            "CVE-2021-4428",
            "CVE-2021-44228",
            "CVE-IMAGE",
            "GHSA-low",
            "odd",
        ],
    )
    .await;
    only(&app, &key, "?owasp_category=A03", vec!["sast-1"]).await;
    only(&app, &key, "?owasp_category=A07", vec!["secret-1"]).await;

    // The window: clamped, and cut at the page the offset falls in while the answer says what was asked.
    let paged = backlog(&app, &key, "?limit=2&offset=3").await.body;
    assert_eq!(item_identifiers(&paged), vec!["CVE-IMAGE", "secret-1"]);
    assert_eq!(
        (
            paged["limit"].as_i64(),
            paged["offset"].as_i64(),
            paged["total"].as_i64()
        ),
        (Some(2), Some(3), Some(7))
    );
    let clamped = backlog(&app, &key, "?limit=0&offset=-5").await.body;
    assert_eq!(
        (clamped["limit"].as_i64(), clamped["offset"].as_i64()),
        (Some(1), Some(0))
    );

    for (query, detail) in [
        (
            "?state=opne",
            "Unknown state \"opne\". Expected open, resolved or all.",
        ),
        (
            "?severity=urgent",
            "Unknown severity \"urgent\". Expected one of: critical, high, medium, low, negligible, unknown.",
        ),
        (
            "?is_kev=perhaps",
            "Failed to convert 'is_kev' with value: 'perhaps'",
        ),
        (
            "?repository_id=abc",
            "Failed to convert 'repository_id' with value: 'abc'",
        ),
        (
            "?open_at=yesterday",
            "open_at must be an ISO date, YYYY-MM-DD: \"yesterday\".",
        ),
    ] {
        assert_eq!(
            problem(&backlog(&app, &key, query).await),
            (StatusCode::BAD_REQUEST, "invalid-request", detail),
            "{query}"
        );
    }
}

async fn backlog(app: &App, token: &str, query: &str) -> Reply {
    app.get(&format!("/api/v1/issues{query}"), As::Bearer(token))
        .await
}

/// Asserts the backlog asked `query` lists exactly `expected`, in that order, and counts as many.
async fn only(app: &App, token: &str, query: &str, expected: Vec<&str>) {
    let reply = backlog(app, token, query).await;
    assert_eq!(reply.status, StatusCode::OK, "{query}: {}", reply.text);
    assert_eq!(item_identifiers(&reply.body), expected, "{query}");
    assert_eq!(
        reply.body["total"].as_i64(),
        Some(i64::try_from(expected.len()).expect("len")),
        "{query}"
    );
}

async fn sorted_identifiers(app: &App, token: &str, query: &str) -> Vec<String> {
    let reply = backlog(app, token, query).await;
    assert_eq!(reply.status, StatusCode::OK, "{query}: {}", reply.text);
    let mut found = item_identifiers(&reply.body);
    found.sort();
    found
}

#[tokio::test]
async fn the_backlog_s_dates_read_reopenings_from_the_triage_history() {
    let app = App::new("backlog_dates").await;
    app.account("admin", Role::Admin).await;
    let session = app.token("admin").await;
    let repository = app.repository("https://example.invalid/org/app.git").await;
    let base = issue_on(repository, "");
    // Open since the 10th of May.
    app.issue(BacklogIssue {
        identifier: "OPEN",
        fingerprint: "a",
        first_seen_at: Instant::utc(2026, 5, 10, 8, 0, 0).expect("t"),
        ..base
    })
    .await;
    // Resolved on the 20th.
    app.issue(BacklogIssue {
        identifier: "FIXED",
        fingerprint: "b",
        state: "resolved",
        first_seen_at: Instant::utc(2026, 5, 1, 8, 0, 0).expect("t"),
        resolved_at: Instant::utc(2026, 5, 20, 8, 0, 0),
        ..base
    })
    .await;
    // Resolved on the 12th, reopened on the 25th: closed in between.
    let reopened = app
        .issue(BacklogIssue {
            identifier: "REOPENED",
            fingerprint: "c",
            first_seen_at: Instant::utc(2026, 5, 2, 8, 0, 0).expect("t"),
            ..base
        })
        .await;
    fixtures::triage_event(
        &app.db,
        reopened,
        "reopen",
        "under_review",
        Instant::utc(2026, 5, 25, 8, 0, 0).expect("t"),
        Instant::utc(2026, 5, 12, 8, 0, 0),
    )
    .await
    .expect("reopening");

    // A date asks every state unless one is named.
    assert_eq!(
        sorted_identifiers(&app, &session, "?open_at=2026-05-15").await,
        vec!["FIXED", "OPEN"],
        "the reopened one was closed that day"
    );
    assert_eq!(
        sorted_identifiers(&app, &session, "?open_at=2026-05-26").await,
        vec!["OPEN", "REOPENED"]
    );
    assert_eq!(
        sorted_identifiers(&app, &session, "?open_at=2026-05-15&state=open").await,
        vec!["OPEN"]
    );
    assert_eq!(
        sorted_identifiers(
            &app,
            &session,
            "?resolved_from=2026-05-11&resolved_to=2026-05-13"
        )
        .await,
        vec!["REOPENED"],
        "an earlier resolution a reopening recorded"
    );
    assert_eq!(
        sorted_identifiers(
            &app,
            &session,
            "?resolved_from=2026-05-20&resolved_to=2026-05-20"
        )
        .await,
        vec!["FIXED"]
    );
    assert_eq!(
        sorted_identifiers(&app, &session, "?reopened_from=2026-05-25").await,
        vec!["REOPENED"]
    );
    assert_eq!(
        sorted_identifiers(
            &app,
            &session,
            "?first_seen_from=2026-05-02&first_seen_to=2026-05-10"
        )
        .await,
        vec!["OPEN", "REOPENED"]
    );
    assert_eq!(
        problem(
            &app.get(
                "/api/v1/issues?resolved_from=2026-05-20&resolved_to=2026-05-19",
                As::Bearer(&session)
            )
            .await
        )
        .2,
        "resolved_to comes before resolved_from."
    );
}

#[tokio::test]
async fn an_issue_s_detail_shows_where_it_was_seen_and_what_was_decided() {
    let app = App::new("issue_detail").await;
    let admin = app.account("admin", Role::Admin).await;
    let key = app.key("ci", Some(admin), "read", None).await;
    let repository = app.repository("https://example.invalid/org/app.git").await;
    let issue = app.issue(issue_on(repository, "CVE-1")).await;
    let older = app
        .scan(HistoryScan {
            version: Some("1.0"),
            ..scan_of(repository, days_ago(3))
        })
        .await;
    let newer = app.scan(scan_of(repository, days_ago(1))).await;
    fixtures::finding(&app.db, older, Some(issue), "medium", "CVE-1", now())
        .await
        .expect("finding");
    fixtures::finding(&app.db, newer, Some(issue), "high", "CVE-1", now())
        .await
        .expect("finding");
    fixtures::triage_event(&app.db, issue, "manual", "affected", days_ago(2), None)
        .await
        .expect("decision");
    fixtures::triage_event(&app.db, issue, "manual", "fixed", days_ago(1), None)
        .await
        .expect("decision");

    let detail = app
        .get(&format!("/api/v1/issues/{issue}"), As::Bearer(&key))
        .await;
    assert_eq!(detail.status, StatusCode::OK, "{}", detail.text);
    let mut expected = set(ISSUE_VIEW);
    expected.extend(set(&["targetKind", "targetName", "sightings", "decisions"]));
    assert_eq!(keys(&detail.body), expected);
    assert_eq!(
        (
            detail.body["targetKind"].as_str(),
            detail.body["targetName"].as_str()
        ),
        (Some("repository"), Some("org/app"))
    );
    let sightings = detail.body["sightings"].as_array().expect("sightings");
    assert_eq!(
        sightings
            .iter()
            .map(|s| s["scanId"].as_i64().expect("id"))
            .collect::<Vec<_>>(),
        vec![newer, older],
        "newest first"
    );
    assert_eq!(
        keys(&sightings[0]),
        set(&[
            "scanId",
            "status",
            "branch",
            "version",
            "scannedAt",
            "severity"
        ])
    );
    assert_eq!(
        (
            sightings[1]["version"].as_str(),
            sightings[1]["severity"].as_str()
        ),
        (Some("1.0"), Some("medium"))
    );
    let decisions = detail.body["decisions"].as_array().expect("decisions");
    assert_eq!(
        decisions
            .iter()
            .map(|d| d["toStatus"].as_str().expect("to"))
            .collect::<Vec<_>>(),
        vec!["affected", "fixed"],
        "oldest first"
    );
    assert_eq!(
        keys(&decisions[0]),
        set(&[
            "fromStatus",
            "toStatus",
            "justification",
            "comment",
            "actor",
            "origin",
            "occurredAt",
            "expiresAt",
            "scanId",
            "version",
            "previousResolvedAt",
            "requestedStatus",
            "ruleId",
        ])
    );
    assert_eq!(
        decisions[0]["version"],
        Value::Null,
        "an issue's detail does not resolve it"
    );
}

// ---- the gate, asked by a pipeline -----------------------------------------------------------------

#[tokio::test]
async fn a_pipeline_s_key_records_a_gate_verdict_with_its_owner_s_role() {
    let app = App::new("gate_key").await;
    let admin = app.account("admin", Role::Admin).await;
    let governor = app.account("governor", Role::Superuser).await;
    let repository = app.repository("https://example.invalid/org/app.git").await;
    let pipeline = app.key("pipeline", Some(admin), "scan", None).await;
    let governors = app
        .key("governor-pipeline", Some(governor), "scan", None)
        .await;
    let reader = app.key("reader", Some(admin), "read", None).await;

    let ask = |token: &str| {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/gate")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"repository_id": repository}).to_string()))
            .expect("request");
        let router = app.router.clone();
        async move { router.oneshot(request).await.expect("response").status() }
    };
    assert_eq!(ask(&pipeline).await, StatusCode::OK);
    assert_eq!(
        fixtures::texts(&app.db, "select decided_by from t_gate_verdict")
            .await
            .expect("verdicts"),
        vec!["admin (API key pipeline)".to_owned()]
    );
    // The governor's account acts under no rule — so neither does a key it issued for itself.
    assert_eq!(ask(&governors).await, StatusCode::FORBIDDEN);
    assert_eq!(
        ask(&reader).await,
        StatusCode::FORBIDDEN,
        "the gate asks the scan scope"
    );
    assert_eq!(app.count("select count(*) from t_gate_verdict").await, 1);
}

/// A page of the backlog read in the order asked: by a column of the issue, reversed by a leading minus, an empty
/// value last both ways — MySQL would put it first ascending and PostgreSQL last, so the clause says where.
#[tokio::test]
async fn the_backlog_reads_in_the_order_asked_and_an_empty_value_last_either_way() {
    let app = App::new("backlog_sort").await;
    app.account("admin", Role::Admin).await;
    let session = app.token("admin").await;
    let repository = app
        .repository("https://example.invalid/org/sorted.git")
        .await;
    let base = issue_on(repository, "");
    for (identifier, severity, epss, days) in [
        ("B-medium", "medium", Some(0.9), 3),
        ("A-critical", "critical", None, 1),
        ("C-low", "low", Some(0.1), 5),
    ] {
        app.issue(BacklogIssue {
            identifier,
            fingerprint: identifier,
            severity: Some(severity),
            epss,
            first_seen_at: days_ago(days),
            last_seen_at: days_ago(days),
            ..base
        })
        .await;
    }
    let order = |query: &'static str| {
        let app = &app;
        let session = &session;
        async move {
            let reply = backlog(app, session, query).await;
            assert_eq!(reply.status, StatusCode::OK, "{query}: {}", reply.text);
            item_identifiers(&reply.body)
        }
    };
    // Unasked, the order it always had: the most severe first.
    assert_eq!(order("").await, ["A-critical", "B-medium", "C-low"]);
    assert_eq!(
        order("?sort=-severity").await,
        ["C-low", "B-medium", "A-critical"]
    );
    assert_eq!(
        order("?sort=identifier").await,
        ["A-critical", "B-medium", "C-low"]
    );
    assert_eq!(
        order("?sort=-identifier").await,
        ["C-low", "B-medium", "A-critical"]
    );
    // The oldest first, then the newest.
    assert_eq!(
        order("?sort=first_seen").await,
        ["C-low", "B-medium", "A-critical"]
    );
    assert_eq!(
        order("?sort=-first_seen").await,
        ["A-critical", "B-medium", "C-low"]
    );
    // No EPSS score is last whichever the direction.
    assert_eq!(
        order("?sort=epss").await,
        ["C-low", "B-medium", "A-critical"]
    );
    assert_eq!(
        order("?sort=-epss").await,
        ["B-medium", "C-low", "A-critical"]
    );
    // A page cut from the order asked, not from the default one.
    let reply = backlog(&app, &session, "?sort=-first_seen&limit=1&offset=1").await;
    assert_eq!(item_identifiers(&reply.body), ["B-medium"]);

    let refused = backlog(&app, &session, "?sort=id").await;
    assert_eq!(
        problem(&refused).0,
        StatusCode::BAD_REQUEST,
        "{}",
        refused.text
    );
}

/// The scan history read in the order asked, newest first unasked; an unknown column is a 400 naming the known.
#[tokio::test]
async fn the_scan_history_reads_in_the_order_asked() {
    let app = App::new("scan_sort").await;
    app.account("admin", Role::Admin).await;
    let session = app.token("admin").await;
    let repository = app
        .repository("https://example.invalid/org/scanned.git")
        .await;
    let old = app
        .scan(HistoryScan {
            status: "failed",
            ..scan_of(repository, days_ago(3))
        })
        .await;
    let new = app.scan(scan_of(repository, days_ago(1))).await;
    let middle = app
        .scan(HistoryScan {
            status: "queued",
            ..scan_of(repository, days_ago(2))
        })
        .await;
    let order = |query: &'static str| {
        let app = &app;
        let session = &session;
        async move {
            let reply = app
                .get(&format!("/api/v1/scans{query}"), As::Bearer(session))
                .await;
            assert_eq!(reply.status, StatusCode::OK, "{query}: {}", reply.text);
            ids(&reply.body)
        }
    };
    assert_eq!(order("").await, [new, middle, old]);
    assert_eq!(order("?sort=created").await, [old, middle, new]);
    assert_eq!(order("?sort=status").await, [new, old, middle]);
    assert_eq!(order("?sort=-status").await, [middle, old, new]);
    let refused = app
        .get("/api/v1/scans?sort=repo_id", As::Bearer(&session))
        .await;
    assert_eq!(
        problem(&refused).0,
        StatusCode::BAD_REQUEST,
        "{}",
        refused.text
    );
    assert!(refused.text.contains("new_issues"), "{}", refused.text);
}

/// The scan history narrowed by status, branch, period and new issues — on the server, so that a page holds the
/// matches and not the matches among twenty — and never past what the caller sees: a restricted reader asking
/// for the failures gets its own, not the deployment's.
#[tokio::test]
async fn the_scan_history_is_narrowed_on_the_server_within_what_the_caller_sees() {
    let app = App::new("scan_filters").await;
    app.account("admin", Role::Admin).await;
    let reader = app.account("reader", Role::User).await;
    let session = app.token("admin").await;
    let mine = app.repository("https://example.invalid/org/mine.git").await;
    let theirs = app
        .repository("https://example.invalid/org/theirs.git")
        .await;
    let failed_old = app
        .scan(HistoryScan {
            status: "failed",
            ..scan_of(mine, days_ago(10))
        })
        .await;
    let running = app
        .scan(HistoryScan {
            status: "scanning",
            ..scan_of(mine, days_ago(2))
        })
        .await;
    let found = app.scan(scan_of(mine, days_ago(1))).await;
    let their_failure = app
        .scan(HistoryScan {
            status: "failed",
            ..scan_of(theirs, days_ago(1))
        })
        .await;
    fixtures::execute(
        &app.db,
        &format!("update t_scan set branch = 'release', new_issues_count = 3 where id = {found}"),
    )
    .await
    .expect("branch");
    let narrowed = |who: &str, query: String| {
        let app = &app;
        let who = who.to_owned();
        async move {
            let reply = app
                .get(&format!("/api/v1/scans{query}"), As::Bearer(&who))
                .await;
            assert_eq!(reply.status, StatusCode::OK, "{query}: {}", reply.text);
            ids(&reply.body)
        }
    };
    assert_eq!(
        narrowed(&session, "?status=failed".to_owned()).await,
        [their_failure, failed_old]
    );
    // What is still in flight: two statuses at once.
    assert_eq!(
        narrowed(&session, "?status=pending,scanning".to_owned()).await,
        [running]
    );
    assert_eq!(
        narrowed(&session, "?branch=release".to_owned()).await,
        [found]
    );
    assert_eq!(
        narrowed(&session, "?new_issues=true".to_owned()).await,
        [found]
    );
    // The period is whole days in UTC, its last one included.
    let day = |n: i64| vectispire_domain::day::Day::of(days_ago(n)).to_string();
    assert_eq!(
        narrowed(&session, format!("?from={}&to={}", day(2), day(2))).await,
        [running]
    );
    assert_eq!(
        narrowed(&session, format!("?to={}", day(5))).await,
        [failed_old]
    );
    // The filters add up, and a page is cut from the matches.
    assert_eq!(
        narrowed(&session, format!("?repo_id={mine}&status=failed")).await,
        [failed_old]
    );
    assert_eq!(
        narrowed(&session, "?status=failed&limit=1&offset=1".to_owned()).await,
        [failed_old]
    );

    // A restricted reader asking for the failures gets its own only.
    app.restrict().await;
    fixtures::grant(&app.db, Some(reader), None, "repository", mine)
        .await
        .expect("grant");
    let token = app.token("reader").await;
    assert_eq!(
        narrowed(&token, "?status=failed".to_owned()).await,
        [failed_old]
    );

    for refused in [
        "?status=broken",
        "?from=17/12/2026",
        "?from=2026-12-17&to=2026-12-10",
        "?new_issues=perhaps",
    ] {
        let reply = app
            .get(&format!("/api/v1/scans{refused}"), As::Bearer(&session))
            .await;
        assert_eq!(
            problem(&reply).0,
            StatusCode::BAD_REQUEST,
            "{refused}: {}",
            reply.text
        );
    }
}
