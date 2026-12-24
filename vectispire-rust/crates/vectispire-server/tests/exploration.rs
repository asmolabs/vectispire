//! The exploration and threat screens against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL) —
//! Java's `InventoryControllerTest`, `SbomDiffServiceTest`, `BlastRadiusServiceTest`, `AttackPathServiceTest`,
//! `HistoryControllerTest`, `ExceptionsRegisterTest`, `VexIngestorServiceTest`, `ThreatIntelFeedServiceTest`,
//! `EpssFeedTest`, `NotificationTestServiceTest`, `AgentsAdminControllerTest` and `AiAdvisorServiceTest`, case
//! by case where they decide something a client sees. Each refusal on the guard it names: the fixture
//! satisfies every other condition. Fails without the URL.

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
use vectispire_domain::outbound::Policy;
use vectispire_domain::role::Role;
use vectispire_kernel::instant::Instant;
use vectispire_server::clock::Clock;
use vectispire_server::threat_feeds::FeedSources;
use vectispire_server::{AppState, router};
use vectispire_storage::fixtures;
use vectispire_storage::{Database, settings, users};

const PASSWORD: &str = "a long enough passphrase";

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

struct App {
    router: Router,
    db: Database,
}

struct Raw {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: Vec<u8>,
}

impl App {
    async fn new(name: &str) -> Self {
        Self::with_feeds(name, FeedSources::default()).await
    }

    async fn with_feeds(name: &str, feeds: FeedSources) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL").expect(
            "VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one",
        );
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_explore_{name}"))
            .await
            .expect("a fresh database");
        settings::put(&db, "target_visibility", "assigned")
            .await
            .expect("visibility");
        let state = AppState::builder(db.clone(), Clock::fixed(now()), Vec::new())
            .threat_feeds(feeds)
            .build()
            .expect("state");
        let router =
            router(state, None).layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        Self { router, db }
    }

    async fn signed_in(&self, name: &str, role: Role) -> (i64, String) {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        let id = users::insert(&self.db, name, None, role, &hash, false, now())
            .await
            .expect("account");
        let raw = self
            .raw(
                Method::POST,
                "/api/v1/auth/login",
                None,
                Some(json!({"username": name, "password": PASSWORD}).to_string()),
            )
            .await;
        let body: Value = serde_json::from_slice(&raw.body).expect("json");
        // An administrator administers only on a session that proved a second factor (ASVS V6.3.3).
        vectispire_storage::fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        (id, body["token"].as_str().expect("token").to_owned())
    }

    async fn raw(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<String>,
    ) -> Raw {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = match body {
            Some(body) => request
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body)),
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
        let headers = response.headers().clone();
        let body = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec();
        Raw {
            status,
            headers,
            body,
        }
    }

    async fn call(&self, method: Method, path: &str, token: &str) -> (StatusCode, Value) {
        self.send(method, path, token, None).await
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        token: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let raw = self
            .raw(method, path, Some(token), body.map(|b| b.to_string()))
            .await;
        (
            raw.status,
            serde_json::from_slice(&raw.body).unwrap_or(Value::Null),
        )
    }

    async fn sql(&self, sql: &str) {
        fixtures::execute(&self.db, sql).await.expect(sql);
    }

    async fn scalar(&self, sql: &str) -> i64 {
        fixtures::scalar(&self.db, sql).await.expect(sql)
    }

    async fn repository(&self, name: &str) -> i64 {
        fixtures::repository(
            &self.db,
            &format!("https://git.example.com/{name}.git"),
            name,
        )
        .await
        .expect("repository")
    }

    /// A completed scan of a repository, with its project version and SBOM; its id.
    async fn scan(
        &self,
        repository: i64,
        at: &str,
        version: Option<&str>,
        sbom: Option<&str>,
    ) -> i64 {
        let created = Instant::parse(at).expect("instant");
        fixtures::history_scan(
            &self.db,
            &fixtures::HistoryScan {
                repository: Some(repository),
                container: None,
                status: "completed",
                created_at: created,
                sbom,
                examined_types: None,
                plugin_steps: None,
                version,
                detected_languages: None,
            },
        )
        .await
        .expect("scan")
    }

    async fn component(&self, scan: i64, repository: i64, name: &str, version: &str) {
        self.sql(&format!(
            "insert into t_component (scan_id, repo_id, scan_created_at, name, version, purl, type, is_direct)
             values ({scan}, {repository}, '2026-05-01 10:00:00', '{name}', '{version}', 'pkg:maven/org.example/{name}@{version}',
                     'java-archive', true)"
        ))
        .await;
    }

    /// An open issue on a repository; its id.
    async fn issue(&self, repository: i64, identifier: &str, triage: &str, state: &str) -> i64 {
        fixtures::backlog_issue(
            &self.db,
            &fixtures::BacklogIssue {
                repository: Some(repository),
                container: None,
                fingerprint: &format!("fp-{repository}-{identifier}-{triage}-{state}"),
                kind: "vulnerability",
                severity: Some("critical"),
                identifier,
                package_name: Some("log4j-core"),
                file_path: None,
                owasp_category: None,
                kev: false,
                direct: Some(true),
                epss: None,
                triage_status: triage,
                state,
                first_seen_at: now(),
                last_seen_at: now(),
                resolved_at: None,
            },
        )
        .await
        .expect("issue")
    }

    async fn finding(
        &self,
        scan: i64,
        issue: Option<i64>,
        identifier: &str,
        package: &str,
        cvss: f64,
    ) {
        self.sql(&format!(
            "insert into t_finding (scan_id, issue_id, type, severity, identifier, package_name, package_version, purl,
                                    source, is_kev, created_at, cvss_score, is_direct_dependency)
             values ({scan}, {}, 'vulnerability', 'critical', '{identifier}', '{package}', '2.14.1',
                     'pkg:maven/org.example/{package}@2.14.1', 'grype', false, '2026-05-01 10:00:00', {cvss}, true)",
            issue.map_or("null".to_owned(), |i| i.to_string())
        ))
        .await;
    }
}

#[tokio::test]
async fn the_inventory_answers_within_the_readers_estate() {
    let app = App::new("inventory").await;
    let (user_id, user) = app.signed_in("user", Role::User).await;
    let seen = app.repository("seen").await;
    let hidden = app.repository("hidden").await;
    fixtures::grant(&app.db, Some(user_id), None, "repository", seen)
        .await
        .expect("grant");
    let mine = app
        .scan(seen, "2026-05-01T10:00:00Z", Some("1.17.6"), None)
        .await;
    let theirs = app
        .scan(hidden, "2026-05-02T10:00:00Z", Some("9.9.9"), None)
        .await;
    app.component(mine, seen, "log4j-core", "2.14.1").await;
    app.component(theirs, hidden, "log4j-core", "2.15.0").await;
    app.component(theirs, hidden, "log_4j%", "1.0").await;

    assert_eq!(
        app.raw(
            Method::GET,
            "/api/v1/inventory/search?name=log4j",
            None,
            None
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    let (status, body) = app
        .call(Method::GET, "/api/v1/inventory/search?name=%20", &user)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["detail"], "A component name is required.");
    let long = "a".repeat(501);
    let (status, _) = app
        .call(
            Method::GET,
            &format!("/api/v1/inventory/search?name={long}"),
            &user,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, body) = app
        .call(Method::GET, "/api/v1/inventory/search?name=LOG4J", &user)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["total"], 1,
        "the hidden repository's row is not read: {body}"
    );
    let hit = &body["occurrences"][0];
    assert_eq!(hit["componentVersion"], "2.14.1");
    assert_eq!(hit["projectVersion"], "1.17.6");
    assert_eq!(hit["target"]["kind"], "repository");
    assert_eq!(hit["target"]["name"], "seen");
    assert_eq!(hit["source"], "scanner");
    assert_eq!(hit["scannerVersion"], Value::Null);
    assert_eq!(body["truncated"], false);

    let (_, versions) = app
        .call(Method::GET, "/api/v1/inventory/versions?name=log4j", &user)
        .await;
    assert_eq!(versions, json!(["2.14.1"]));
    let (_, versions) = app
        .call(Method::GET, "/api/v1/inventory/versions", &user)
        .await;
    assert_eq!(versions, json!([]));
    let (_, admin) = app.signed_in("admin", Role::Admin).await;
    let (_, versions) = app
        .call(Method::GET, "/api/v1/inventory/versions?name=log4j", &admin)
        .await;
    assert_eq!(versions, json!(["2.15.0", "2.14.1"]));
    // `%` and `_` are matched as themselves, not as wildcards.
    let (_, body) = app
        .call(Method::GET, "/api/v1/inventory/search?name=_4j%25", &admin)
        .await;
    assert_eq!(body["total"], 1, "{body}");
    assert_eq!(body["occurrences"][0]["component"], "log_4j%");
}

#[tokio::test]
async fn the_inventory_summary_counts_the_newest_scans_the_reader_sees() {
    let app = App::new("inventory-summary").await;
    let (user_id, user) = app.signed_in("user", Role::User).await;
    let seen = app.repository("seen").await;
    let also = app.repository("also").await;
    let hidden = app.repository("hidden").await;
    for repository in [seen, also] {
        fixtures::grant(&app.db, Some(user_id), None, "repository", repository)
            .await
            .expect("grant");
    }
    // An older scan of `seen` listed a version that is no longer shipped: it is not today's inventory.
    let older = app.scan(seen, "2026-04-01T10:00:00Z", None, None).await;
    app.component(older, seen, "commons-text", "1.9").await;
    let newest = app.scan(seen, "2026-05-01T10:00:00Z", None, None).await;
    app.component(newest, seen, "log4j-core", "2.14.1").await;
    app.component(newest, seen, "jackson-databind", "2.15.0")
        .await;
    let other = app.scan(also, "2026-05-01T11:00:00Z", None, None).await;
    app.component(other, also, "jackson-databind", "2.17.0")
        .await;
    let theirs = app.scan(hidden, "2026-05-02T10:00:00Z", None, None).await;
    app.component(theirs, hidden, "jackson-databind", "2.17.0")
        .await;
    let open = app
        .issue(seen, "CVE-2021-44228", "under_review", "open")
        .await;
    app.sql(&format!(
        "update t_issue set package_version = '2.14.1' where id = {open}"
    ))
    .await;

    assert_eq!(
        app.raw(Method::GET, "/api/v1/inventory/summary", None, None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let (status, body) = app
        .call(Method::GET, "/api/v1/inventory/summary", &user)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["components"], 3,
        "the older scan's row is not counted: {body}"
    );
    assert_eq!(body["vulnerable"], 1, "{body}");
    assert_eq!(body["severalVersions"], 1, "{body}");
    assert_eq!(
        body["targets"], 2,
        "the hidden repository is not counted: {body}"
    );
    assert_eq!(body["targetsWithInventory"], 2, "{body}");
    assert_eq!(
        body["widest"][0],
        json!({"name": "jackson-databind", "versions": 2, "targets": 2, "vulnerableVersions": 0})
    );
    assert_eq!(body["widest"][1]["name"], "log4j-core");
    assert_eq!(body["widest"][1]["vulnerableVersions"], 1);

    let (_, admin) = app.signed_in("admin", Role::Admin).await;
    let (_, body) = app
        .call(Method::GET, "/api/v1/inventory/summary", &admin)
        .await;
    assert_eq!(body["targets"], 3, "{body}");
    assert_eq!(body["widest"][0]["targets"], 3, "{body}");
}

#[tokio::test]
async fn two_scans_are_compared_only_when_both_are_seen() {
    let app = App::new("sbom").await;
    let (user_id, user) = app.signed_in("user", Role::User).await;
    let seen = app.repository("seen").await;
    let hidden = app.repository("hidden").await;
    fixtures::grant(&app.db, Some(user_id), None, "repository", seen)
        .await
        .expect("grant");
    let sbom = r#"{"artifacts":[{"name":"a","version":"1","licenses":["MIT"]}]}"#;
    let first = app
        .scan(seen, "2026-05-01T10:00:00Z", Some("1.0"), Some(sbom))
        .await;
    let second = app
        .scan(
            seen,
            "2026-05-02T10:00:00Z",
            None,
            Some(r#"{"artifacts":[{"name":"a","version":"2"},{"name":"b","version":"1"}]}"#),
        )
        .await;
    let other = app
        .scan(hidden, "2026-05-03T10:00:00Z", None, Some(sbom))
        .await;
    let issue = app
        .issue(seen, "CVE-2021-44228", "under_review", "open")
        .await;
    app.finding(first, Some(issue), "CVE-2021-44228", "a", 9.8)
        .await;

    // Both ends: a hidden one is refused whichever side it is on, as an absent one.
    for path in [
        format!("/api/v1/sbom/diff?fromScanId={first}&toScanId={other}"),
        format!("/api/v1/sbom/diff?fromScanId={other}&toScanId={first}"),
        format!("/api/v1/sbom/diff?fromScanId={first}&toScanId=999999"),
    ] {
        let (status, body) = app.call(Method::GET, &path, &user).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
        assert_eq!(body["detail"], "Scan not found.");
    }
    let (status, _) = app
        .call(
            Method::GET,
            "/api/v1/sbom/diff?fromScanId=x&toScanId=1",
            &user,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, body) = app
        .call(
            Method::GET,
            &format!("/api/v1/sbom/diff?fromScanId={first}&toScanId={second}"),
            &user,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["fromVersion"], "1.0");
    assert_eq!(body["toVersion"], format!("scan-{second}"));
    assert_eq!(
        (
            body["addedCount"].clone(),
            body["versionChangedCount"].clone()
        ),
        (json!(1), json!(1))
    );
    assert_eq!(body["resolvedCveCount"], 1);
    assert_eq!(body["componentDeltas"][0]["oldLicense"], "MIT");
    assert_eq!(body["componentDeltas"][0]["newLicense"], "UNKNOWN");

    // The newest two: the second against the first. A hidden target is a target not found.
    let (status, body) = app
        .call(
            Method::GET,
            &format!("/api/v1/sbom/diff/latest?repositoryId={seen}"),
            &user,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (body["fromScanId"].clone(), body["toScanId"].clone()),
        (json!(first), json!(second))
    );
    let (status, body) = app
        .call(
            Method::GET,
            &format!("/api/v1/sbom/diff/latest?repositoryId={hidden}"),
            &user,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["detail"], "Target not found.");
    let (status, _) = app
        .call(
            Method::GET,
            &format!("/api/v1/sbom/diff/latest?repositoryId={seen}&containerId=4"),
            &user,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "both named are both checked");
    let (status, _) = app
        .call(Method::GET, "/api/v1/sbom/diff/latest", &user)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // An SBOM that does not parse refuses the comparison rather than read as everything removed.
    app.sql(&format!(
        "update t_scan set sbom = '{{broken' where id = {second}"
    ))
    .await;
    let (status, body) = app
        .call(
            Method::GET,
            &format!("/api/v1/sbom/diff?fromScanId={first}&toScanId={second}"),
            &user,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "sbom-unreadable");
}

#[tokio::test]
async fn the_blast_radius_and_the_attack_surface_stay_in_the_readers_estate() {
    let app = App::new("blast").await;
    let (user_id, user) = app.signed_in("user", Role::User).await;
    let (_, ciso) = app.signed_in("ciso", Role::Ciso).await;
    let seen = app.repository("seen").await;
    let hidden = app.repository("hidden").await;
    fixtures::grant(&app.db, Some(user_id), None, "repository", seen)
        .await
        .expect("grant");
    let mine = app.scan(seen, "2026-05-01T10:00:00Z", None, None).await;
    let theirs = app.scan(hidden, "2026-05-01T10:00:00Z", None, None).await;
    app.finding(mine, None, "CVE-2021-44228", "log4j-core", 10.0)
        .await;
    app.finding(theirs, None, "CVE-2021-44228", "log4j-core", 10.0)
        .await;
    app.finding(theirs, None, "CVE-2022-1", "secret-lib", 5.0)
        .await;

    let (status, body) = app
        .call(
            Method::GET,
            "/api/v1/blast-radius/explore?q=cve-2021-44228",
            &user,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["queryType"], "CVE");
    assert_eq!(body["totalTargetsAffected"], 1, "{body}");
    assert_eq!(body["targets"][0]["targetName"], "seen");
    let (_, body) = app
        .call(
            Method::GET,
            "/api/v1/blast-radius/explore?q=cve-2021-44228",
            &ciso,
        )
        .await;
    assert_eq!(body["totalTargetsAffected"], 2);

    let (_, top) = app
        .call(Method::GET, "/api/v1/blast-radius/top-impact", &user)
        .await;
    assert_eq!(top.as_array().expect("list").len(), 1, "{top}");
    assert_eq!(top[0]["packageName"], "log4j-core");
    assert_eq!(top[0]["affectedTargetsCount"], 1);
    let (status, _) = app
        .call(
            Method::GET,
            "/api/v1/blast-radius/top-impact?limit=0",
            &user,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    for (scan, repository, path) in [(mine, seen, "/admin/users"), (theirs, hidden, "/internal")] {
        app.sql(&format!(
            "insert into t_api_endpoint (scan_id, repository_id, http_method, path, auth_required, visibility, framework, created_at)
             values ({scan}, {repository}, 'GET', '{path}', false, 'PUBLIC', 'spring', '2026-06-01 12:00:00')"
        ))
        .await;
    }
    let (status, body) = app.call(Method::GET, "/api/v1/attack-surface", &user).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["summary"]["totalEndpoints"], 1);
    assert_eq!(body["highRiskEndpoints"][0]["path"], "/admin/users");
    assert_eq!(body["frameworks"], json!(["spring"]));

    // Reading is a reader's; destroying is the security lead's.
    let (status, _) = app
        .call(Method::DELETE, "/api/v1/attack-surface", &user)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(app.scalar("select count(*) from t_api_endpoint").await, 2);
    let (status, _) = app
        .call(Method::DELETE, "/api/v1/attack-surface", &ciso)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(app.scalar("select count(*) from t_api_endpoint").await, 0);

    // The attack paths: a hidden repository is an absent one; the overview pages what the reader sees.
    app.issue(seen, "CVE-2021-44228", "under_review", "open")
        .await;
    let (status, body) = app
        .call(
            Method::GET,
            &format!("/api/v1/attack-paths/repositories/{hidden}"),
            &user,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = app
        .call(
            Method::GET,
            &format!("/api/v1/attack-paths/repositories/{seen}"),
            &user,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["targetName"], "seen");
    assert!(
        body["nodes"]
            .as_array()
            .expect("nodes")
            .iter()
            .any(|n| n["type"] == "VULNERABLE_COMPONENT")
    );
    let (_, overview) = app
        .call(Method::GET, "/api/v1/attack-paths/overview", &user)
        .await;
    assert_eq!(overview.as_array().expect("graphs").len(), 1);
    let (_, overview) = app
        .call(
            Method::GET,
            "/api/v1/attack-paths/overview?limit=1&offset=1",
            &ciso,
        )
        .await;
    assert_eq!(overview[0]["targetId"], hidden);
    let (status, _) = app
        .call(
            Method::GET,
            "/api/v1/attack-paths/overview?limit=2&offset=1",
            &ciso,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_trail_is_the_readers_and_its_csv_an_attachment() {
    let app = App::new("history").await;
    let (user_id, user) = app.signed_in("user", Role::User).await;
    let seen = app.repository("seen").await;
    let hidden = app.repository("hidden").await;
    let never = app.repository("never").await;
    fixtures::grant(&app.db, Some(user_id), None, "repository", seen)
        .await
        .expect("grant");
    fixtures::grant(&app.db, Some(user_id), None, "repository", never)
        .await
        .expect("grant");
    let scan = app
        .scan(seen, "2026-05-01T10:00:00Z", Some("2.4.1"), None)
        .await;
    app.scan(hidden, "2026-05-02T10:00:00Z", None, None).await;
    let issue = app.issue(seen, "CVE-2026-1", "not_affected", "open").await;
    app.finding(scan, Some(issue), "CVE-2026-1", "lib", 5.0)
        .await;
    app.finding(scan, Some(issue), "CVE-2026-1", "lib", 5.0)
        .await;
    app.sql(&format!(
        "insert into t_issue_triage_event (issue_id, from_status, to_status, justification, comment, actor, origin, occurred_at, scan_id)
         values ({issue}, 'under_review', 'not_affected', 'component_not_present', '=HYPERLINK(\"x\")', 'alice', 'manual',
                 '2026-05-02 08:00:00', {scan})"
    ))
    .await;

    let (status, body) = app
        .call(Method::GET, "/api/v1/history/repositories", &user)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ids: Vec<i64> = body
        .as_array()
        .expect("rows")
        .iter()
        .map(|r| r["id"].as_i64().expect("id"))
        .collect();
    assert_eq!(
        ids,
        vec![seen, never],
        "scanned first, never-scanned last, the hidden one absent"
    );
    assert_eq!(body[0]["version"], "2.4.1");
    assert_eq!(body[0]["decisions"], 1);
    let (status, _) = app
        .call(Method::GET, "/api/v1/history/repositories?offset=1", &user)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, body) = app
        .call(
            Method::GET,
            &format!("/api/v1/history/repositories/{hidden}"),
            &user,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["detail"], "Target not found.");
    let (status, _) = app
        .call(
            Method::GET,
            &format!("/api/v1/history/repositories/{seen}?limit=0"),
            &user,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = app
        .call(
            Method::GET,
            &format!("/api/v1/history/repositories/{seen}"),
            &user,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let observed = &body["scans"][0]["issues"];
    assert_eq!(
        observed.as_array().expect("issues").len(),
        1,
        "one line per issue, not per finding"
    );
    assert_eq!(observed[0]["decisions"][0]["version"], "2.4.1");

    let raw = app
        .raw(
            Method::GET,
            &format!("/api/v1/history/repositories/{hidden}/export.csv"),
            Some(&user),
            None,
        )
        .await;
    assert_eq!(raw.status, StatusCode::NOT_FOUND);
    let raw = app
        .raw(
            Method::GET,
            &format!("/api/v1/history/repositories/{seen}/export.csv"),
            Some(&user),
            None,
        )
        .await;
    assert_eq!(raw.status, StatusCode::OK);
    assert_eq!(
        raw.headers[header::CONTENT_DISPOSITION],
        format!("attachment; filename=\"vectispire-history-{seen}.csv\"")
    );
    let text = String::from_utf8(raw.body).expect("utf-8");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(
        lines[1].contains("\"'=HYPERLINK(\"\"x\"\")\""),
        "neutralised then quoted: {text}"
    );
    assert!(lines[1].starts_with("\"seen\",\"https://git.example.com/seen.git\""));
}

#[tokio::test]
async fn an_exception_is_reviewed_by_an_approver_within_sight() {
    let app = App::new("exceptions").await;
    let (user_id, user) = app.signed_in("user", Role::User).await;
    let (_, ciso) = app.signed_in("ciso", Role::Ciso).await;
    let (_, governor) = app.signed_in("governor", Role::Superuser).await;
    let seen = app.repository("seen").await;
    let hidden = app.repository("hidden").await;
    fixtures::grant(&app.db, Some(user_id), None, "repository", seen)
        .await
        .expect("grant");
    let granted = app.issue(seen, "CVE-1", "not_affected", "open").await;
    let waiting = app.issue(seen, "CVE-2", "pending_approval", "open").await;
    let elsewhere = app.issue(hidden, "CVE-3", "will_not_fix", "open").await;
    app.issue(seen, "CVE-4", "under_review", "open").await;
    app.sql(&format!(
        "update t_issue set triaged_at = '2026-05-01 10:00:00', triage_expires_at = '2026-05-20 00:00:00' where id = {granted}"
    ))
    .await;

    let (status, body) = app.call(Method::GET, "/api/v1/exceptions", &user).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["entries"].as_array().expect("entries").len(),
        2,
        "{body}"
    );
    assert_eq!(
        body["counts"],
        json!({"granted": 1, "awaitingApproval": 1, "lapsed": 1, "neverReviewed": 2})
    );
    assert_eq!(body["entries"][0]["issueId"], granted);
    assert_eq!(body["entries"][0]["lapsed"], true);
    let (_, body) = app.call(Method::GET, "/api/v1/exceptions", &ciso).await;
    assert_eq!(body["counts"]["granted"], 2);
    let (status, _) = app
        .call(Method::GET, "/api/v1/exceptions?limit=501", &ciso)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let confirm = json!({"outcome": "CONFIRMED", "comment": "still holds"});
    // A role marker first, the approver's role second, the issue's visibility third.
    let (status, _) = app
        .send(
            Method::POST,
            &format!("/api/v1/exceptions/{granted}/reviews"),
            &user,
            Some(confirm.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = app
        .send(
            Method::POST,
            &format!("/api/v1/exceptions/{granted}/reviews"),
            &governor,
            Some(confirm.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body["detail"]
            .as_str()
            .expect("detail")
            .contains("platform governor")
    );
    let (_, restricted_ciso) = app.signed_in("ciso2", Role::Ciso).await;
    let ciso2 = app
        .scalar("select id from t_user where username = 'ciso2'")
        .await;
    fixtures::grant(&app.db, Some(ciso2), None, "repository", seen)
        .await
        .expect("grant");
    let (status, body) = app
        .send(
            Method::POST,
            &format!("/api/v1/exceptions/{elsewhere}/reviews"),
            &restricted_ciso,
            Some(confirm.clone()),
        )
        .await;
    // A CISO sees the whole estate: the issue is reviewed; the absent one is not found.
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = app
        .send(
            Method::POST,
            "/api/v1/exceptions/999999/reviews",
            &ciso,
            Some(confirm.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = app
        .send(
            Method::POST,
            &format!("/api/v1/exceptions/{granted}/reviews"),
            &ciso,
            Some(json!({"outcome": "EXTENDED"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        body["detail"],
        "Extending an exception needs the date it now runs to."
    );

    let before = app
        .scalar(&format!(
            "select revision from t_issue where id = {granted}"
        ))
        .await;
    let (status, body) = app
        .send(
            Method::POST,
            &format!("/api/v1/exceptions/{granted}/reviews"),
            &ciso,
            Some(confirm),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        app.scalar(&format!(
            "select revision from t_issue where id = {granted}"
        ))
        .await,
        before,
        "a confirmation changes nothing"
    );
    assert_eq!(
        app.scalar(&format!("select count(*) from t_issue_triage_event where issue_id = {granted} and origin = 'review' and actor = 'ciso'")).await,
        1
    );
    let entry = body["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .find(|e| e["issueId"] == granted)
        .expect("entry")
        .clone();
    assert_eq!(entry["lastReviewedBy"], "ciso");

    let (status, _) = app
        .send(
            Method::POST,
            &format!("/api/v1/exceptions/{waiting}/reviews"),
            &ciso,
            Some(json!({"outcome": "REVOKED"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        fixtures::texts(
            &app.db,
            &format!("select triage_status from t_issue where id = {waiting}")
        )
        .await
        .expect("status"),
        vec!["under_review".to_owned()]
    );
    let (status, body) = app
        .send(
            Method::POST,
            &format!("/api/v1/exceptions/{waiting}/reviews"),
            &ciso,
            Some(json!({"outcome": "CONFIRMED"})),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "nothing left to review: {body}"
    );
}

#[tokio::test]
async fn a_vex_document_is_a_triage_decision_by_whoever_uploads_it() {
    let app = App::new("vex").await;
    let (_, user) = app.signed_in("user", Role::User).await;
    let (_, ciso) = app.signed_in("ciso", Role::Ciso).await;
    let (_, governor) = app.signed_in("governor", Role::Superuser).await;
    let seen = app.repository("seen").await;
    let hidden = app.repository("hidden").await;
    let open = app
        .issue(seen, "CVE-2021-44228", "under_review", "open")
        .await;
    let resolved = app
        .issue(seen, "CVE-2021-44228", "under_review", "resolved")
        .await;
    let asked_otherwise = app
        .issue(seen, "cve-2021-44228", "pending_approval", "open")
        .await;
    app.sql(&format!(
        "update t_issue set triage_requested_status = 'will_not_fix' where id = {asked_otherwise}"
    ))
    .await;
    let other = app
        .issue(hidden, "CVE-2021-44228", "under_review", "open")
        .await;
    let document = json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "author": "ACME",
        "statements": [
            {"vulnerability": {"name": "CVE-2021-44228"}, "status": "not_affected", "justification": "vulnerable_code_not_present"},
            {"vulnerability": {"name": "CVE-1999-0001"}, "status": "affected"}
        ]
    });

    let (status, _) = app
        .send(
            Method::POST,
            "/api/v1/vex/ingest",
            &user,
            Some(document.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = app
        .send(
            Method::POST,
            "/api/v1/vex/ingest",
            &governor,
            Some(document.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body["detail"]
            .as_str()
            .expect("detail")
            .contains("platform governor")
    );
    let (status, body) = app
        .send(
            Method::POST,
            "/api/v1/vex/ingest",
            &ciso,
            Some(json!({"hello": 1})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, body) = app.send(Method::POST, "/api/v1/vex/ingest", &ciso, Some(json!({"statements": [{"vulnerability": {"name": "CVE-1"}, "status": "NOT_AFFECTED"}]}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["detail"]
            .as_str()
            .expect("detail")
            .starts_with("No VEX format could read this document")
    );

    let entries_before = app.scalar("select count(*) from t_audit_log").await;
    let (status, body) = app
        .send(Method::POST, "/api/v1/vex/ingest", &ciso, Some(document))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["statementsProcessed"], 2);
    assert_eq!(body["triagedIssues"], 2, "{body}");
    assert_eq!(body["appliedCves"], json!(["CVE-2021-44228"]));
    // Lot I §4: a `not_affected` is an exception, and the import is a request whoever uploads it — the CISO's
    // included. Nothing is hidden until a second person approves.
    assert_eq!(body["pendingApproval"], true);
    let status_of = |id: i64| format!("select triage_status from t_issue where id = {id}");
    assert_eq!(
        fixtures::texts(&app.db, &status_of(open)).await.expect("s"),
        vec!["pending_approval".to_owned()]
    );
    assert_eq!(
        fixtures::texts(&app.db, &status_of(resolved))
            .await
            .expect("s"),
        vec!["under_review".to_owned()],
        "resolved is left"
    );
    assert_eq!(
        fixtures::texts(&app.db, &status_of(asked_otherwise))
            .await
            .expect("s"),
        vec!["pending_approval".to_owned()],
        "a request for another status is a person's open question"
    );
    assert_eq!(
        fixtures::texts(&app.db, &status_of(other))
            .await
            .expect("s"),
        vec!["pending_approval".to_owned()]
    );
    assert_eq!(
        fixtures::texts(
            &app.db,
            &format!("select triaged_by from t_issue where id = {open}")
        )
        .await
        .expect("by"),
        vec!["ciso".to_owned()]
    );
    assert_eq!(
        app.scalar("select count(*) from t_audit_log").await,
        entries_before + 1
    );
    let description = fixtures::texts(
        &app.db,
        "select description from t_audit_log where operation_type = 'ISSUE_TRIAGED'",
    )
    .await
    .expect("audit");
    assert!(
        description[0].starts_with(
            "VEX import: 2 issue(s) triaged not affected (pending approval) for 1 vulnerability — CVE-2021-44228"
        ),
        "{description:?}"
    );
}

#[tokio::test]
async fn the_register_is_read_within_the_readers_targets() {
    let app = App::new("register_sight").await;
    let seen = app.repository("seen").await;
    let hidden = app.repository("hidden").await;
    let (user_id, user) = app.signed_in("user", Role::User).await;
    fixtures::grant(&app.db, Some(user_id), None, "repository", seen)
        .await
        .expect("grant");
    let mine = app.issue(seen, "CVE-9", "will_not_fix", "open").await;
    let theirs = app.issue(hidden, "CVE-9", "will_not_fix", "open").await;
    let (_, body) = app.call(Method::GET, "/api/v1/exceptions", &user).await;
    let ids: Vec<i64> = body["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .map(|e| e["issueId"].as_i64().expect("id"))
        .collect();
    assert_eq!(ids, vec![mine], "{body}");
    assert!(!ids.contains(&theirs));
}

async fn feed_answer(server_body: String) -> FakeServer {
    FakeServer::start(move |seen| match seen.target.as_str() {
        "/kev.json" => Answer::json(200, serde_json::from_str(&server_body).expect("kev")),
        "/epss" => {
            Answer::json(302, json!({})).with_header("location", "/epss_scores-2026-06-01.csv")
        }
        "/epss_scores-2026-06-01.csv" => {
            let mut text =
                "#model_version:v2025.03.14,score_date:2026-06-01\ncve,epss,percentile\n"
                    .to_owned();
            for i in 0..100_000 {
                text.push_str(&format!("CVE-2020-{:05},0.00043,0.1\n", 10_000 + i));
            }
            text.push_str("CVE-2021-44228,0.97,0.99\n");
            Answer {
                status: 200,
                headers: Vec::new(),
                body: text,
            }
        }
        _ => Answer::json(404, json!({})),
    })
    .await
}

#[tokio::test]
async fn the_feeds_are_synchronised_through_the_guard_and_audited_once_each() {
    let catalogue = json!({
        "catalogVersion": "2026.06.01", "dateReleased": "2026-06-01T00:00:00.000Z", "count": 1,
        "vulnerabilities": [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10"}]
    })
    .to_string();
    let server = feed_answer(catalogue).await;
    // The default policy refuses the loopback address the test's server listens on: the sync records why.
    let refused = App::with_feeds(
        "feeds_refused",
        FeedSources {
            kev_url: format!("{}/kev.json", server.origin()),
            kev_policy: Policy::PublicOnly,
            epss_url: format!("{}/epss", server.origin()),
            epss_policy: Policy::PublicOnly,
            ..FeedSources::default()
        },
    )
    .await;
    let (_, lead) = refused.signed_in("ciso", Role::Ciso).await;
    let (status, body) = refused
        .call(Method::POST, "/api/v1/threat-intel/sync", &lead)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "FAILED");
    assert!(
        body["lastError"]
            .as_str()
            .expect("error")
            .starts_with("KEV catalogue: "),
        "{body}"
    );
    assert_eq!(body["epss"]["status"], "FAILED");
    assert!(
        server.requests().is_empty(),
        "nothing left: {:?}",
        server.requests()
    );

    let app = App::with_feeds(
        "feeds",
        FeedSources {
            kev_url: format!("{}/kev.json", server.origin()),
            kev_policy: Policy::InternalAllowed,
            epss_url: format!("{}/epss", server.origin()),
            epss_policy: Policy::InternalAllowed,
            ..FeedSources::default()
        },
    )
    .await;
    let (_, user) = app.signed_in("user", Role::User).await;
    let (_, auditor) = app.signed_in("auditor", Role::Auditor).await;
    let (_, lead) = app.signed_in("ciso", Role::Ciso).await;
    let repository = app.repository("app").await;
    let issue = app
        .issue(repository, "cve-2021-44228", "under_review", "open")
        .await;

    let (status, _) = app
        .call(Method::GET, "/api/v1/threat-intel/status", &user)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = app
        .call(Method::GET, "/api/v1/threat-intel/status", &auditor)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "NEVER_SYNCED");
    let (status, _) = app
        .call(Method::POST, "/api/v1/threat-intel/sync", &auditor)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = app.call(Method::POST, "/api/v1/epss/sync", &user).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = app
        .call(Method::GET, "/api/v1/epss/cve/CVE-2021-44228", &user)
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "nothing recorded before a synchronisation"
    );

    let (status, body) = app.call(Method::POST, "/api/v1/epss/sync", &lead).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "SYNCED", "{body}");
    assert_eq!(body["totalKev"], 1);
    assert_eq!(body["backlogUpdatedCount"], 1);
    assert_eq!(body["epss"]["status"], "SYNCED", "{body}");
    assert_eq!(body["epss"]["totalScored"], 100_001);
    assert_eq!(body["epss"]["backlogUpdatedCount"], 1);
    assert_eq!(
        app.scalar(&format!(
            "select count(*) from t_issue where id = {issue} and is_kev = true"
        ))
        .await,
        1
    );
    let synced = fixtures::texts(&app.db, "select description from t_audit_log where operation_type = 'THREAT_INTEL_SYNCED' order by timestamp")
        .await
        .expect("audit");
    assert_eq!(synced.len(), 2, "{synced:?}");
    assert!(synced[0].starts_with("CISA KEV catalogue synchronized from the EPSS screen (version 2026.06.01, KEV=1, updated=1)"));
    assert!(
        synced[1].starts_with("EPSS scores synchronized from the EPSS screen (model v2025.03.14"),
        "{synced:?}"
    );

    let (status, body) = app
        .call(Method::GET, "/api/v1/epss/cve/cve-2021-44228", &user)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["kev"], true);
    assert_eq!(body["epssScore"], 0.97);
    assert_eq!(body["notes"], "Listed in the CISA KEV catalogue");

    let (status, body) = app
        .call(Method::GET, "/api/v1/epss/priorities", &user)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["totalVulnerabilities"], 0,
        "the reader was granted nothing"
    );
    let (_, body) = app
        .call(Method::GET, "/api/v1/epss/priorities", &lead)
        .await;
    assert_eq!(body["totalVulnerabilities"], 1);
    assert_eq!(body["topPriorities"][0]["priorityTier"], "CRITICAL_ARMED");
    assert_eq!(body["topPriorities"][0]["recommendedAction"], "P0_KEV_24H");

    // The same file again is confirmed, not rewritten.
    let (_, body) = app
        .call(Method::POST, "/api/v1/threat-intel/sync", &lead)
        .await;
    assert_eq!(body["epss"]["status"], "SYNCED");
    let confirmed = fixtures::texts(&app.db, "select description from t_audit_log where operation_type = 'THREAT_INTEL_SYNCED' order by timestamp desc")
        .await
        .expect("audit");
    assert!(
        confirmed[0].starts_with("EPSS scores confirmed from the threat intelligence screen"),
        "{confirmed:?}"
    );
    assert_eq!(
        app.scalar("select count(distinct generation) from t_epss_score")
            .await,
        1
    );
}

#[tokio::test]
async fn the_notification_test_is_a_leads_and_says_nothing_of_why() {
    let hook = FakeServer::start(|_| Answer::json(200, json!({"ok": true}))).await;
    let app = App::new("notifications").await;
    let (_, user) = app.signed_in("user", Role::User).await;
    let (_, lead) = app.signed_in("ciso", Role::Ciso).await;
    let (_, admin) = app.signed_in("admin", Role::Admin).await;
    app.sql("update t_integration set enabled = true where integration_key like 'notification.%'")
        .await;
    settings::put(
        &app.db,
        "notification_slack_url",
        &format!("{}/services/T000/B000/XXXXXXXXXXXX", hook.origin()),
    )
    .await
    .expect("slack");
    settings::put(&app.db, "notification_mail_to", "soc@example.org")
        .await
        .expect("mail");

    let (status, body) = app
        .call(Method::GET, "/api/v1/notifications/channels", &user)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let channels = body.as_array().expect("channels");
    let slack = channels
        .iter()
        .find(|c| c["kind"] == "slack")
        .expect("slack")
        .clone();
    assert_eq!(slack["configured"], true);
    assert_eq!(slack["destination"], "", "{slack}");
    let mail = channels.iter().find(|c| c["kind"] == "mail").expect("mail");
    assert_eq!(mail["destination"], "", "{mail}");

    let (status, body) = app
        .call(Method::GET, "/api/v1/notifications/channels", &admin)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let channels = body.as_array().expect("channels");
    let slack = channels
        .iter()
        .find(|c| c["kind"] == "slack")
        .expect("slack");
    let dest = slack["destination"].as_str().expect("masked");
    assert_eq!(dest, format!("{}/...", hook.origin()), "{slack}");
    assert!(!dest.contains("XXXXXXXXXXXX"), "{slack}");
    let mail = channels.iter().find(|c| c["kind"] == "mail").expect("mail");
    assert_eq!(mail["destination"], "***", "{mail}");

    let (status, _) = app
        .call(Method::POST, "/api/v1/notifications/test/slack", &user)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = app
        .call(Method::POST, "/api/v1/notifications/test/pager", &lead)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, body) = app
        .call(Method::POST, "/api/v1/notifications/test/discord", &lead)
        .await;
    assert_eq!(body["success"], false);
    assert_eq!(
        body["message"],
        "Channel is not configured with a destination URL/recipient."
    );

    // The loopback address is private: refused by the guard, and the answer does not say so.
    let (status, body) = app
        .call(Method::POST, "/api/v1/notifications/test/slack", &lead)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["success"], false);
    assert!(
        !body["message"]
            .as_str()
            .expect("message")
            .contains("127.0.0.1"),
        "{body}"
    );
    assert!(hook.requests().is_empty());
    settings::put(&app.db, "notification_allow_private_url", "true")
        .await
        .expect("private");
    let (_, body) = app
        .call(Method::POST, "/api/v1/notifications/test/slack", &lead)
        .await;
    assert_eq!(body["success"], true, "{body}");
    assert_eq!(hook.requests().len(), 1);

    app.sql(
        "update t_integration set enabled = false where integration_key = 'notification.slack'",
    )
    .await;
    let (status, body) = app
        .call(Method::POST, "/api/v1/notifications/test/slack", &lead)
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "integration-disabled");
}

#[tokio::test]
async fn the_queue_says_why_a_scan_waits() {
    let app = App::new("activity").await;
    let (_, user) = app.signed_in("user", Role::User).await;
    let (_, admin) = app.signed_in("admin", Role::Admin).await;
    let repository = app.repository("app").await;
    app.sql(&format!(
        "insert into t_scan (repo_id, branch, status, created_at, required_agent_label, findings_count, new_issues_count,
                             resolved_issues_count, attempts)
         values ({repository}, 'main', 'pending', '2026-06-01 11:00:00', 'customer', 0, 0, 0, 0)"
    ))
    .await;
    app.sql(&format!(
        "update t_repository set https_token_id = null, ssh_key_id = null where id = {repository}"
    ))
    .await;

    for path in [
        "/api/v1/admin/agents/activity",
        "/api/v1/admin/agents/non-routables",
        "/api/v1/admin/agents/credentialed-backlog",
        "/api/v1/admin/agents/built-in-worker",
    ] {
        let (status, _) = app.call(Method::GET, path, &user).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }
    let (status, body) = app
        .call(Method::GET, "/api/v1/admin/agents/activity", &admin)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["pending"][0]["routable"], false);
    assert_eq!(body["pending"][0]["waitSeconds"], 3600);
    assert_eq!(body["stats"]["pendingScans"], 1);
    let (_, body) = app
        .call(Method::GET, "/api/v1/admin/agents/non-routables", &admin)
        .await;
    assert_eq!(body, json!([{"label": "customer", "queued": 1}]));
    let (_, body) = app
        .call(
            Method::GET,
            "/api/v1/admin/agents/credentialed-backlog",
            &admin,
        )
        .await;
    assert_eq!(
        body["scans"], 0,
        "the repository carries no credential: {body}"
    );
    let (_, body) = app
        .call(Method::GET, "/api/v1/admin/agents/built-in-worker", &admin)
        .await;
    assert_eq!(
        body,
        json!({"enabled": false, "runsScans": false, "executors": [], "checkedAt": null})
    );
}

#[tokio::test]
async fn the_advisor_explains_what_it_read_within_sight() {
    let app = App::new("advisor").await;
    let (user_id, user) = app.signed_in("user", Role::Developer).await;
    let (_, auditor) = app.signed_in("auditor", Role::Auditor).await;
    let seen = app.repository("seen").await;
    let hidden = app.repository("hidden").await;
    fixtures::grant(&app.db, Some(user_id), None, "repository", seen)
        .await
        .expect("grant");
    let mine = app
        .issue(seen, "CVE-2021-44228", "under_review", "open")
        .await;
    let theirs = app
        .issue(hidden, "CVE-2099-0001", "under_review", "open")
        .await;
    app.sql(&format!("update t_issue set fix_versions = '2.17.1', purl = 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1' where id = {mine}")).await;

    let (status, body) = app
        .call(Method::GET, "/api/v1/ai-advisor/status", &user)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], false);
    assert!(body.get("ollamaUrl").is_none());

    let (status, _) = app
        .call(
            Method::POST,
            &format!("/api/v1/ai-advisor/explain/issue/{mine}"),
            &auditor,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "the auditor causes nothing");
    let (status, body) = app
        .call(
            Method::POST,
            &format!("/api/v1/ai-advisor/explain/issue/{theirs}"),
            &user,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["detail"], "Issue not found.");
    let (status, body) = app
        .call(
            Method::POST,
            &format!("/api/v1/ai-advisor/explain/issue/{mine}?language=de"),
            &user,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, body) = app
        .call(
            Method::POST,
            &format!("/api/v1/ai-advisor/explain/issue/{mine}"),
            &user,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["remediation"]["fixAction"],
        "Upgrade 'log4j-core' from version unknown to 2.17.1."
    );
    assert!(
        body["remediation"]["cliCommand"]
            .as_str()
            .expect("command")
            .starts_with("mvn versions:use-dep-version")
    );
    assert_eq!(body["deterministic"]["kev"], "UNKNOWN");

    // A CVE carried only where the reader cannot see reads as one carried nowhere.
    let (_, hidden_one) = app
        .call(
            Method::POST,
            "/api/v1/ai-advisor/explain/cve/CVE-2099-0001",
            &user,
        )
        .await;
    let (_, nowhere) = app
        .call(
            Method::POST,
            "/api/v1/ai-advisor/explain/cve/CVE-2099-0002",
            &user,
        )
        .await;
    assert_eq!(hidden_one["deterministic"], nowhere["deterministic"]);
    assert_eq!(hidden_one["vexSuggestion"]["status"], "under_investigation");

    // Model review on, its provider switched off: the provider's refusal, never another provider.
    settings::put(&app.db, "ai_review_enabled", "true")
        .await
        .expect("on");
    app.sql("update t_integration set enabled = false where integration_key = 'ai.ollama'")
        .await;
    let (status, body) = app
        .call(
            Method::POST,
            &format!("/api/v1/ai-advisor/explain/issue/{mine}"),
            &user,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "integration-disabled");
}

/// The trail's list and the attack paths' overview page what the reader sees: nine repositories, three hidden
/// among the newest scanned — a page cut before the visibility would come back short. Every page is the whole
/// list's, and the whole list is what the trail read repository by repository answered before.
#[tokio::test]
async fn the_trail_and_the_overview_page_after_the_visibility() {
    use vectispire_domain::triage_history::{self, RepositoryHistory};
    let app = App::new("paging").await;
    let (user_id, user) = app.signed_in("user", Role::User).await;
    let mut ids = Vec::new();
    for i in 0..9 {
        ids.push(app.repository(&format!("paged{i}")).await);
    }
    for (index, day) in [
        (0, 3),
        (1, 5),
        (2, 5),
        (3, 1),
        (5, 7),
        (7, 2),
        (8, 4),
        (0, 6),
    ] {
        app.scan(
            ids[index],
            &format!("2026-05-0{day}T10:00:00Z"),
            Some("1.0"),
            None,
        )
        .await;
    }
    let issue = app
        .issue(ids[2], "CVE-2026-7", "under_review", "open")
        .await;
    app.sql(&format!(
        "insert into t_issue_triage_event (issue_id, from_status, to_status, actor, origin, occurred_at)
         values ({issue}, 'under_review', 'affected', 'alice', 'manual', '2026-05-06 08:00:00')"
    ))
    .await;
    let granted = [0, 2, 3, 4, 6, 8];
    for index in granted {
        fixtures::grant(&app.db, Some(user_id), None, "repository", ids[index])
            .await
            .expect("grant");
    }

    // The list as the route built it before: each visible repository read alone, then ordered.
    let mut before = Vec::new();
    for index in granted {
        let facts = vectispire_storage::triage_history::repository(&app.db, ids[index])
            .await
            .expect("facts")
            .expect("filed");
        before.push(facts);
    }
    let mut order: Vec<_> = before
        .iter()
        .map(|f| (f.id, f.scans.iter().map(|s| s.created_at).max()))
        .collect();
    triage_history::order(&mut order);
    let expected: Vec<Value> = order
        .iter()
        .map(|(id, _)| {
            serde_json::to_value(RepositoryHistory::from(
                before.iter().find(|f| f.id == *id).expect("facts"),
            ))
            .expect("json")
        })
        .collect();

    let (status, whole) = app
        .call(Method::GET, "/api/v1/history/repositories", &user)
        .await;
    assert_eq!(status, StatusCode::OK, "{whole}");
    assert_eq!(whole.as_array().expect("rows"), &expected);
    let mut paged = Vec::new();
    for offset in [0, 2, 4, 6] {
        let (status, page) = app
            .call(
                Method::GET,
                &format!("/api/v1/history/repositories?limit=2&offset={offset}"),
                &user,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let page = page.as_array().expect("page").clone();
        assert!(page.len() <= 2);
        paged.extend(page);
    }
    assert_eq!(paged, expected, "every page a page of what the reader sees");

    let (status, overview) = app
        .call(Method::GET, "/api/v1/attack-paths/overview", &user)
        .await;
    assert_eq!(status, StatusCode::OK, "{overview}");
    let whole: Vec<i64> = overview
        .as_array()
        .expect("graphs")
        .iter()
        .map(|g| g["targetId"].as_i64().expect("id"))
        .collect();
    assert_eq!(
        whole,
        granted.iter().map(|i| ids[*i]).collect::<Vec<_>>(),
        "by id, the hidden ones absent"
    );
    let mut paged = Vec::new();
    for offset in [0, 4, 8] {
        let (status, page) = app
            .call(
                Method::GET,
                &format!("/api/v1/attack-paths/overview?limit=4&offset={offset}"),
                &user,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        paged.extend(
            page.as_array()
                .expect("page")
                .iter()
                .map(|g| g["targetId"].as_i64().expect("id")),
        );
    }
    assert_eq!(paged, whole);
}
