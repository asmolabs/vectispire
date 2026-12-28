//! The posture views against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL) — Java's
//! `ScorecardRoutesTest`, `SecurityScorecardDatabaseTest`, `SecurityDebtRoutesTest`, `ScoreSimulationRoutesTest`
//! (their refusals and visibility), the scope compliance routes (CI/CD contracts), the compliance history
//! and its capture, started by the maintenance the binary starts. Every refusal fails on the guard it
//! names: the fixture satisfies every other condition. Fails without the URL, never skips.

#![expect(clippy::expect_used, clippy::too_many_lines)]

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
use vectispire_server::{AppState, router};
use vectispire_storage::fixtures::{self, IssueFixture, OwnedKey};
use vectispire_storage::{Database, settings, users};

const PASSWORD: &str = "a long enough passphrase";

fn now() -> Instant {
    Instant::utc(2026, 6, 15, 12, 0, 0).expect("instant")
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
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_posture_{name}"))
            .await
            .expect("a fresh database");
        // A partitioned estate, as a new installation is seeded: an account sees what it was granted.
        settings::put(&db, "target_visibility", "assigned")
            .await
            .expect("visibility");
        let state = AppState::builder(
            db.clone(),
            Clock::fixed(now()),
            vec![
                vectispire_crypto::EncryptionKey::derive(&base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    [7_u8; 32],
                ))
                .expect("a key"),
            ],
        )
        .build()
        .expect("state");
        let router = router(state.clone(), None)
            .layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        Self { router, db, state }
    }

    async fn account(&self, name: &str, role: Role) -> (i64, String) {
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

    async fn key(&self, name: &str, owner: i64, scopes: &str) -> String {
        self.key_on(name, owner, scopes, None).await
    }

    async fn key_on(
        &self,
        name: &str,
        owner: i64,
        scopes: &str,
        target: Option<(&str, i64)>,
    ) -> String {
        let secret = format!("zsk_{name:x<43}");
        let hash = vectispire_crypto::hash_password_with(&secret, 64, 1, 1).expect("hash");
        fixtures::owned_key(
            &self.db,
            &OwnedKey {
                id: &uuid::Uuid::new_v4().to_string(),
                name,
                prefix: &secret[..12],
                hash: &hash,
                scopes,
                owner: Some(owner),
                target,
                expires_at: None,
            },
            now(),
        )
        .await
        .expect("key");
        secret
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
        let body = match body {
            Some(json) => {
                request = request.header(header::CONTENT_TYPE, "application/json");
                Body::from(json.to_string())
            }
            None => Body::empty(),
        };
        let response = self
            .router
            .clone()
            .oneshot(request.body(body).expect("request"))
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

    async fn bytes(&self, path: &str, token: &str) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let request = Request::builder()
            .uri(path)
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
        let body = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        (status, headers, body.to_vec())
    }

    async fn get(&self, path: &str, token: &str) -> (StatusCode, Value) {
        self.call(Method::GET, path, Some(token), None).await
    }

    async fn ok(&self, path: &str, token: &str) -> Value {
        let (status, body) = self.get(path, token).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        body
    }

    async fn repository(&self, name: &str) -> i64 {
        fixtures::repository(
            &self.db,
            &format!("https://git.example/team/{name}.git"),
            name,
        )
        .await
        .expect("repository")
    }

    async fn completed(&self, repository: i64) {
        fixtures::scan(&self.db, repository, "completed", now() - Duration::days(1))
            .await
            .expect("scan");
    }

    async fn issue(
        &self,
        repository: i64,
        identifier: &str,
        severity: &str,
        kind: &str,
        kev: bool,
    ) {
        fixtures::issue(
            &self.db,
            &IssueFixture {
                repository,
                fingerprint: &format!("{repository}-{identifier}"),
                kind,
                severity,
                identifier,
                kev,
                fix_versions: None,
                triage_status: "under_review",
                state: "open",
            },
            now() - Duration::days(40),
        )
        .await
        .expect("issue");
    }

    async fn execute(&self, sql: &str) {
        fixtures::execute(&self.db, sql).await.expect(sql);
    }
}

fn problem(body: &Value) -> (&str, &str) {
    (
        body["code"].as_str().unwrap_or_default(),
        body["detail"].as_str().unwrap_or_default(),
    )
}

/// The screen routes read a session only; the simulation is an administrator's, the history a governance
/// reader's; the scope compliance routes take a `read` key and refuse any other.
#[tokio::test]
async fn each_route_refuses_on_its_own_requirement() {
    let app = App::new("refusals").await;
    let (_, user) = app.account("user", Role::User).await;
    let (admin_id, admin) = app.account("admin", Role::Admin).await;
    let (_, auditor) = app.account("auditor", Role::Auditor).await;
    let project = fixtures::project(&app.db, "Payments", now())
        .await
        .expect("project");
    let solution = fixtures::scalar(
        &app.db,
        &format!("select solution_id from t_project where id = {project}"),
    )
    .await
    .expect("solution");

    // An administrator's: a user is refused for the role, with every other condition met.
    assert_eq!(
        app.get("/api/v1/scorecards/simulation", &user).await.0,
        StatusCode::FORBIDDEN
    );
    app.ok("/api/v1/scorecards/simulation", &admin).await;
    let (status, body) = app
        .get("/api/v1/scorecards/simulation?high=-1&k=0", &admin)
        .await;
    assert_eq!(
        (status, problem(&body).1),
        (
            StatusCode::BAD_REQUEST,
            "high must be a number between 0 and 1000000."
        )
    );
    let (status, body) = app.get("/api/v1/scorecards/simulation?k=0", &admin).await;
    assert_eq!(
        (status, problem(&body).1),
        (StatusCode::BAD_REQUEST, "k must be greater than zero.")
    );

    // A governance reader's.
    assert_eq!(
        app.get("/api/v1/compliance/history", &user).await.0,
        StatusCode::FORBIDDEN
    );
    app.ok("/api/v1/compliance/history", &auditor).await;

    // The screens read a session; a key, however scoped, is not accepted there.
    let read = app.key("reader", admin_id, "read").await;
    for path in [
        "/api/v1/dashboard",
        "/api/v1/scorecards/global",
        "/api/v1/security/overview",
        "/api/v1/remediation/debt",
    ] {
        assert_eq!(
            app.get(path, &read).await.0,
            StatusCode::FORBIDDEN,
            "{path}"
        );
        app.ok(path, &user).await;
    }

    // The CI/CD routes: a read key, not a scan key.
    let scan = app.key("scanner", admin_id, "scan").await;
    for path in [
        format!("/api/v1/projects/{project}/compliance"),
        format!("/api/v1/solutions/{solution}/compliance"),
    ] {
        assert_eq!(
            app.get(&path, &scan).await.0,
            StatusCode::FORBIDDEN,
            "{path}"
        );
        app.ok(&path, &read).await;
    }

    // Input refused at the edge, in words.
    for (path, detail) in [
        (
            "/api/v1/dashboard/trends?days=0",
            "days must be between 1 and 365.",
        ),
        (
            "/api/v1/dashboard/posture-analytics?days=6",
            "days must be between 7 and 365.",
        ),
        (
            "/api/v1/remediation/distribution?days=366",
            "days must be between 7 and 365.",
        ),
        (
            "/api/v1/remediation/high-impact-fixes?limit=51",
            "limit must be between 1 and 50.",
        ),
        (
            "/api/v1/remediation/debt?repositoryId=1&containerId=1",
            "Name a repository or an image, not both.",
        ),
    ] {
        let (status, body) = app.get(path, &user).await;
        assert_eq!(
            (status, problem(&body).1),
            (StatusCode::BAD_REQUEST, detail),
            "{path}"
        );
    }
    let (status, _) = app.get("/api/v1/dashboard/trends?days=soon", &user).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = app.get("/api/v1/projects/abc/compliance", &read).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// A reader granted one repository is shown its figures and none of the other's — on every view — and a
/// hidden target is refused as an absent one.
#[tokio::test]
async fn every_figure_is_narrowed_before_it_is_computed() {
    let app = App::new("narrowed").await;
    let (reader_id, reader) = app.account("reader", Role::User).await;
    let (_, admin) = app.account("admin", Role::Admin).await;
    let mine = app.repository("mine").await;
    let theirs = app.repository("theirs").await;
    fixtures::grant(&app.db, Some(reader_id), None, "repository", mine)
        .await
        .expect("grant");
    for repository in [mine, theirs] {
        app.completed(repository).await;
    }
    app.issue(mine, "CVE-1", "high", "vulnerability", false)
        .await;
    app.issue(theirs, "CVE-2", "critical", "vulnerability", true)
        .await;
    app.issue(theirs, "CVE-3", "critical", "vulnerability", false)
        .await;
    app.issue(theirs, "rule.secret", "low", "quality", false)
        .await;
    app.execute(&format!(
        "update t_issue set package_name = 'log4j', package_version = '2.14.0', fix_versions = '2.17.1' where repo_id = {theirs} and type = 'vulnerability'"
    ))
    .await;

    let dashboard = app.ok("/api/v1/dashboard", &reader).await;
    assert_eq!(dashboard["posture"]["totalCount"], 1);
    assert_eq!(dashboard["backlogBySeverity"], json!({"high": 1}));
    assert_eq!(dashboard["qualityTotal"], 0);
    assert_eq!(dashboard["recentScans"].as_array().map(Vec::len), Some(1));
    assert_eq!(dashboard["recentScans"][0]["targetName"], "mine — main");
    let whole = app.ok("/api/v1/dashboard", &admin).await;
    assert_eq!(whole["posture"]["totalCount"], 2);
    assert_eq!(whole["posture"]["kevCount"], 1);
    assert_eq!(whole["qualityTotal"], 1);
    assert!(
        whole["failing"][1]["violations"][0]["rule"] == "kev",
        "{whole}"
    );

    let overview = app.ok("/api/v1/security/overview", &reader).await;
    assert_eq!(overview["targets"].as_array().map(Vec::len), Some(1));
    assert_eq!(overview["targets"][0]["name"], "mine");
    assert_eq!(overview["targets"][0]["policy"]["source"], "built-in");

    let portfolio = app.ok("/api/v1/scorecards/global", &reader).await;
    assert_eq!(portfolio["totalTargets"], 1);
    assert_eq!(portfolio["openCriticalCount"], 0);
    assert_eq!(portfolio["weakestTarget"]["targetName"], "mine");
    let estate = app.ok("/api/v1/scorecards/global", &admin).await;
    assert_eq!(estate["totalTargets"], 2);
    assert_eq!(estate["weakestTarget"]["targetName"], "theirs");
    assert_eq!(
        estate["weakestTarget"]["score"], 53,
        "an exploited critical, a critical and a low: 100 × exp(−35.125/55), under the cap"
    );

    // A hidden repository and an absent one: the same 404, the same words.
    for id in [theirs, 9_999] {
        for path in [
            format!("/api/v1/scorecards/repositories/{id}"),
            format!("/api/v1/remediation/debt?repositoryId={id}"),
        ] {
            let (status, body) = app.get(&path, &reader).await;
            assert_eq!(
                (status, problem(&body).1),
                (StatusCode::NOT_FOUND, "Target not found."),
                "{path}"
            );
        }
    }
    let card = app
        .ok(&format!("/api/v1/scorecards/repositories/{mine}"), &reader)
        .await;
    assert_eq!(card["score"], 93, "one high: 100 × exp(−4/55)");
    assert_eq!(card["grade"], "A");

    let debt = app.ok("/api/v1/remediation/debt", &reader).await;
    assert_eq!(debt["totalOpenIssues"], 1);
    assert_eq!(debt["topHighImpactFixes"], json!([]));
    let fixes = app
        .ok("/api/v1/remediation/high-impact-fixes", &admin)
        .await;
    assert_eq!(fixes[0]["packageName"], "log4j");
    assert_eq!(fixes[0]["recommendedVersion"], "2.17.1");
    assert_eq!(fixes[0]["affectedTargetNames"], json!(["theirs"]));
    let coverage = app.ok("/api/v1/remediation/coverage", &reader).await;
    assert_eq!(coverage["openFindings"], 1);

    let trends = app.ok("/api/v1/dashboard/trends?days=7", &reader).await;
    assert_eq!(trends["points"].as_array().map(Vec::len), Some(7));
    assert_eq!(trends["points"][6]["open"], 1);
    let analytics = app.ok("/api/v1/dashboard/posture-analytics", &reader).await;
    let ranked: Vec<&str> = analytics["targetScoreboard"]
        .as_array()
        .expect("a ranking")
        .iter()
        .filter_map(|r| r["targetName"].as_str())
        .collect();
    assert_eq!(ranked, vec!["mine"]);

    let quality = app.ok("/api/v1/quality/overview", &reader).await;
    assert_eq!(quality["openCount"], 0);
    let quality = app.ok("/api/v1/quality/overview", &admin).await;
    assert_eq!(
        quality["topTargets"],
        // The id beside the name: the row opens that repository's backlog, and a name is not unique.
        json!([{"label": "theirs", "count": 1, "repositoryId": theirs}])
    );

    let distribution = app.ok("/api/v1/remediation/distribution", &reader).await;
    let high = distribution["bySeverity"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|r| r["severity"] == "high")
        .cloned()
        .expect("high");
    assert_eq!(high["oldestOpenDays"], 40);
    assert_eq!(high["openOverdue"], 1, "a high is late after 30 days");
}

/// `GET /api/v1/projects/{id}/compliance` and `…/solutions/{id}/compliance`: Java's shape, the scope card
/// graded by its weakest observed target and capped at the observed share, partial for a partial reader,
/// and 404 in one sentence for absent and hidden alike.
#[tokio::test]
async fn a_scope_s_compliance_is_the_contract() {
    let app = App::new("scope").await;
    let (_, admin) = app.account("admin", Role::Admin).await;
    let (reader_id, reader) = app.account("reader", Role::User).await;
    let (_, stranger) = app.account("stranger", Role::User).await;
    let project = fixtures::project(&app.db, "Payments", now())
        .await
        .expect("project");
    let solution = fixtures::scalar(
        &app.db,
        &format!("select solution_id from t_project where id = {project}"),
    )
    .await
    .expect("solution");
    let api = app.repository("api").await;
    let image = fixtures::container(&app.db, "registry/app", "1.0")
        .await
        .expect("image");
    fixtures::file_in_project(&app.db, true, api, project)
        .await
        .expect("filed");
    fixtures::file_in_project(&app.db, false, image, project)
        .await
        .expect("filed");
    app.completed(api).await;
    app.issue(api, "CVE-9", "critical", "vulnerability", false)
        .await;
    fixtures::grant(&app.db, Some(reader_id), None, "repository", api)
        .await
        .expect("grant");

    let body = app
        .ok(&format!("/api/v1/projects/{project}/compliance"), &admin)
        .await;
    assert_eq!(body["kind"], "project");
    assert_eq!(body["id"], project);
    assert_eq!(body["name"], "Payments");
    assert_eq!(body["partial"], false);
    assert_eq!(body["targetCount"], 2);
    assert_eq!(body["compliance"]["totalMonitoredTargets"], 2);
    assert_eq!(body["compliance"]["observedTargets"], 1);
    let card = &body["scorecard"];
    assert_eq!(card["targetKind"], "project");
    assert_eq!(
        card["score"], 50,
        "83 for one critical, held at 1/2 observed"
    );
    assert_eq!(card["grade"], "D");
    assert_eq!(card["riskPoints"], 10.0);
    assert_eq!(card["weakestTarget"]["targetName"], "api");
    assert_eq!(card["weakestTarget"]["score"], 83);
    assert_eq!(
        card["recommendations"][0],
        "Scan the 1 target(s) never scanned: the score covers 1/2 target(s), and is capped at that share."
    );

    let partial = app
        .ok(&format!("/api/v1/projects/{project}/compliance"), &reader)
        .await;
    assert_eq!(partial["partial"], true);
    assert_eq!(partial["targetCount"], 1);
    assert_eq!(partial["scorecard"]["score"], 83);
    assert_eq!(partial["compliance"]["totalMonitoredTargets"], 1);

    let whole = app
        .ok(&format!("/api/v1/solutions/{solution}/compliance"), &admin)
        .await;
    assert_eq!(whole["kind"], "solution");
    assert_eq!(whole["scorecard"]["targetKind"], "solution");
    assert_eq!(whole["targetCount"], 2);

    for (path, sentence) in [
        (
            format!("/api/v1/projects/{project}/compliance"),
            "Project not found.",
        ),
        (
            "/api/v1/projects/9999/compliance".to_owned(),
            "Project not found.",
        ),
        (
            format!("/api/v1/solutions/{solution}/compliance"),
            "Solution not found.",
        ),
        (
            "/api/v1/solutions/9999/compliance".to_owned(),
            "Solution not found.",
        ),
    ] {
        let (status, body) = app.get(&path, &stranger).await;
        assert_eq!(
            (status, problem(&body).1),
            (StatusCode::NOT_FOUND, sentence),
            "{path}"
        );
    }
}

/// The simulation with no parameter is the production formula: every current and candidate column agree.
#[tokio::test]
async fn the_simulation_with_the_production_weights_agrees_with_the_cards() {
    let app = App::new("simulation").await;
    let (_, admin) = app.account("admin", Role::Admin).await;
    let project = fixtures::project(&app.db, "Shop", now())
        .await
        .expect("project");
    let api = app.repository("api").await;
    let never = app.repository("never").await;
    fixtures::file_in_project(&app.db, true, api, project)
        .await
        .expect("filed");
    app.completed(api).await;
    app.issue(api, "CVE-1", "critical", "vulnerability", true)
        .await;
    app.issue(never, "CVE-2", "high", "vulnerability", false)
        .await;
    let simulation = app.ok("/api/v1/scorecards/simulation", &admin).await;
    for row in simulation["targets"].as_array().expect("targets") {
        assert_eq!(row["currentScore"], row["candidateScore"], "{row}");
        assert_eq!(row["currentGrade"], row["candidateGrade"], "{row}");
    }
    let never_row = simulation["targets"]
        .as_array()
        .expect("targets")
        .iter()
        .find(|r| r["targetName"] == "never")
        .cloned()
        .expect("listed for its open issue");
    assert_eq!(never_row["currentGrade"], "NO_DATA");
    let scope = &simulation["scopes"][0];
    assert_eq!(scope["name"], "Shop");
    assert_eq!(scope["currentScore"], scope["weakestScore"]);
    assert_eq!(scope["currentDoubleCounted"], false);
    let card = app
        .ok(&format!("/api/v1/projects/{project}/compliance"), &admin)
        .await;
    assert_eq!(card["scorecard"]["score"], scope["currentScore"]);
}

/// A capture writes this month's row per measured framework, rewrites it at the next pass rather than
/// adding one, drops it when nothing is measured any more, and the history reads it back attributed.
#[tokio::test]
async fn the_monthly_capture_is_written_once_per_month_and_read_back() {
    let app = App::new("history").await;
    let (_, auditor) = app.account("auditor", Role::Auditor).await;
    assert_eq!(
        vectispire_server::compliance_history::capture(&app.state).await,
        0,
        "nothing measured, nothing captured"
    );
    let api = app.repository("api").await;
    app.completed(api).await;
    let captured = vectispire_server::compliance_history::capture(&app.state).await;
    assert!(captured > 0);
    vectispire_server::compliance_history::capture(&app.state).await;
    let rows = fixtures::scalar(&app.db, "select count(*) from t_compliance_snapshot")
        .await
        .expect("rows");
    assert_eq!(
        rows,
        i64::try_from(captured).expect("a count"),
        "rewritten, not added"
    );
    let stored = fixtures::pairs(
        &app.db,
        "select period, status from t_compliance_snapshot where framework = 'ISO_27001'",
    )
    .await
    .expect("the row");
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].0, "2026-06");

    let history = app.ok("/api/v1/compliance/history", &auditor).await;
    let iso = history
        .as_array()
        .expect("series")
        .iter()
        .find(|s| s["framework"] == "ISO_27001")
        .cloned()
        .expect("ISO 27001");
    assert_eq!(iso["steps"][0]["movement"], "FIRST");
    assert_eq!(iso["steps"][0]["snapshot"]["targets"], 1);
    assert_eq!(iso["comparable"], false);

    // The estate no longer measured: this month's rows go.
    app.execute("delete from t_scan").await;
    vectispire_server::compliance_history::capture(&app.state).await;
    assert_eq!(
        fixtures::scalar(&app.db, "select count(*) from t_compliance_snapshot")
            .await
            .expect("rows"),
        0
    );

    // A capture past the evidence window is purged.
    app.completed(api).await;
    vectispire_server::compliance_history::capture(&app.state).await;
    app.execute("update t_compliance_snapshot set captured_at = '2020-01-01 00:00:00'")
        .await;
    assert!(vectispire_server::compliance_history::purge(&app.state).await > 0);
}

/// Code analysis is always on: Java's switch left off in `t_setting`, as a converted database may carry it,
/// the month still says the rules reach a repository whose newest scan read its Java with Java rules.
#[tokio::test]
async fn the_capture_reads_code_analysis_as_always_on() {
    let app = App::new("history_sast").await;
    let (_, auditor) = app.account("auditor", Role::Auditor).await;
    app.execute("insert into t_setting (`key`, value) values ('sast_enabled', 'false')")
        .await;
    app.execute(r#"insert into t_semgrep_rule_set (name, files, content_hash, rule_count, file_count, size_bytes, is_active, uploaded_at)
               values ('team rules', '[{"path":"rule-0001.yaml","originalName":"java/sqli.yaml","content":"rules: []"}]', 'abc123', 1, 1, 9, true, '2026-06-01 12:00:00')"#)
        .await;
    let api = app.repository("api").await;
    app.completed(api).await;
    app.execute(
        "update t_scan set examined_types = 'sast,vulnerability', detected_languages = 'java', sast_languages = 'java'",
    )
    .await;
    assert!(vectispire_server::compliance_history::capture(&app.state).await > 0);
    let history = app.ok("/api/v1/compliance/history", &auditor).await;
    let reaches: Vec<&Value> = history
        .as_array()
        .expect("series")
        .iter()
        .map(|s| &s["steps"][0]["snapshot"]["codeAnalysisReaches"])
        .collect();
    assert!(!reaches.is_empty());
    assert!(
        reaches.iter().all(|r| **r == Value::Bool(true)),
        "{reaches:?}"
    );
}

/// The composition, not the function: what `main` starts captures the month.
#[tokio::test]
async fn the_maintenance_the_binary_starts_captures_the_month() {
    let app = App::new("maintenance").await;
    let api = app.repository("api").await;
    app.completed(api).await;
    // Manual only: the scheduler started beside it would otherwise queue a scan, and a scan in flight is
    // no observation — the month would rightly read as not measured.
    app.execute("update t_repository set scan_manual_only = true")
        .await;
    let jobs = vectispire_server::maintenance::spawn(&app.state);
    let mut captured = false;
    for _ in 0..100 {
        if fixtures::scalar(&app.db, "select count(*) from t_compliance_snapshot")
            .await
            .expect("rows")
            > 0
        {
            captured = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    for job in jobs {
        job.handle.abort();
    }
    assert!(captured, "the started tasks never captured the month");
}

/// `GET /api/v1/compliance/evidence-bundle.zip`: a governance reader's, with an export key or a session;
/// every entry listed in the manifest with its size and digest, the manifest signed by the published key;
/// a key restricted to one target takes its own archive, the trail and the progression withheld and said so.
#[tokio::test]
async fn the_evidence_bundle_is_verifiable_and_narrowed() {
    use vectispire_domain::checklists::document_zip::read_entry;
    const PATH: &str = "/api/v1/compliance/evidence-bundle.zip";
    let app = App::new("bundle").await;
    let (_, user) = app.account("user", Role::User).await;
    let (lead_id, lead) = app.account("lead", Role::Ciso).await;
    let api = app.repository("api").await;
    let other = app.repository("other").await;
    app.completed(api).await;
    app.issue(api, "CVE-2024-1", "critical", "vulnerability", false)
        .await;
    app.execute(&format!(
        "update t_scan set sbom = '{{\"artifacts\": []}}' where repo_id = {api}"
    ))
    .await;
    app.completed(other).await;
    vectispire_server::compliance_history::capture(&app.state).await;

    // Refused for the role, and for a key lacking the export scope.
    assert_eq!(app.get(PATH, &user).await.0, StatusCode::FORBIDDEN);
    let read = app.key("reader", lead_id, "read").await;
    assert_eq!(app.get(PATH, &read).await.0, StatusCode::FORBIDDEN);

    let export = app.key("archiver", lead_id, "export").await;
    let (status, headers, zip) = app.bytes(PATH, &export).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "application/zip");
    assert_eq!(
        headers[header::CONTENT_DISPOSITION],
        "attachment; filename=\"vectispire-audit-evidence-bundle.zip\""
    );
    let manifest_bytes = read_entry(&zip, "manifest.json").expect("a manifest");
    let manifest: Value = serde_json::from_slice(&manifest_bytes).expect("json");
    assert_eq!(manifest["version"], "1.6");
    assert_eq!(manifest["generatedBy"], "lead (API key archiver)");
    assert_eq!(manifest["auditChainStatus"], "VERIFIED_INTACT");
    let files = manifest["files"].as_array().expect("files");
    for file in files {
        let path = file["path"].as_str().expect("path");
        let bytes = read_entry(&zip, path).unwrap_or_else(|| panic!("{path} listed and absent"));
        assert_eq!(file["sizeBytes"], bytes.len(), "{path}");
        assert_eq!(
            file["sha256"],
            vectispire_kernel::digest::sha256_hex(&bytes),
            "{path}"
        );
    }
    let paths: Vec<&str> = files.iter().filter_map(|f| f["path"].as_str()).collect();
    for expected in [
        "00_vectispire_public_key.pub",
        "01_compliance_frameworks.json",
        "02_immutable_audit_log.jsonl",
        "03_triage_and_exemptions.json",
        "05_openvex_advisory.json",
        "05_openvex_advisory.json.sig",
        "06_csaf_2_0_vex.json.sig",
        "07_license_compliance.json",
        "08_cyclonedx_1_5_vex.json.sig",
        "09_gate_verdict_register.json",
        "10_exception_register.json",
        "11_remediation_timeliness.json",
        "12_control_coverage.json",
        "13_statement_of_applicability.json",
        "14_compliance_progression.json",
        "16_audit_chain_anchors.json",
    ] {
        assert!(
            paths.contains(&expected),
            "{expected} missing from {paths:?}"
        );
    }
    assert!(
        paths.iter().any(|p| p.starts_with("04_attestations/scan_")),
        "{paths:?}"
    );
    assert_eq!(
        manifest["withheld"],
        json!([]),
        "nothing withheld from the estate"
    );
    // Section 15: the grid by rule, the declarations beside it, as Java's bundle mapper writes them.
    let grid: Value = serde_json::from_slice(
        &read_entry(&zip, "15_owasp_top10_coverage.json").expect("section 15"),
    )
    .expect("json");
    assert_eq!(grid["lines"].as_array().map(Vec::len), Some(10));
    assert_eq!(grid["lines"][0]["state"], "NOT_COVERED");
    assert_eq!(grid["scope"], Value::Null);
    // The export's own entry is inside the trail it carries.
    let trail = String::from_utf8(read_entry(&zip, "02_immutable_audit_log.jsonl").expect("trail"))
        .expect("utf-8");
    assert!(
        trail.contains("Certified Audit Evidence Bundle exported"),
        "{trail}"
    );
    assert_eq!(
        manifest["totalAuditLogEntries"],
        trail.matches("\n}\n").count()
    );

    // The manifest's signature verifies with the instance's published key, not with anything else.
    let public = String::from_utf8(read_entry(&zip, "00_vectispire_public_key.pub").expect("key"))
        .expect("utf-8");
    let key = vectispire_crypto::cosign::PublicKey::parse(&public).expect("a public key");
    let signature = String::from_utf8(read_entry(&zip, "manifest.json.sig").expect("signature"))
        .expect("utf-8");
    assert!(key.verify(&manifest_bytes, &signature));
    // The whole archive verified offline, as an auditor does: every file against the signed manifest, the
    // detached signatures beside the VEX documents, the audit trail's chain end to end.
    let offline = vectispire_verify::verify(
        "bundle.zip",
        &zip,
        &vectispire_verify::Inputs {
            public_key: Some(public.clone()),
            ..vectispire_verify::Inputs::default()
        },
    );
    assert_eq!(
        (offline.kind, offline.verdict),
        (
            vectispire_verify::Kind::EvidenceBundle,
            vectispire_verify::Verdict::Valid
        ),
        "{offline:#?}"
    );
    assert!(offline.audit_log.is_some_and(|log| log.entries > 0));
    let mut tampered = manifest_bytes.clone();
    tampered.push(b' ');
    assert!(!key.verify(&tampered, &signature));

    // The gate's register, newest first: one verdict of `api`, then the cap's worth of `other`'s after it. A
    // read capped over the estate and narrowed afterwards would hand the key none of its own and call the
    // section truncated.
    let row = |id: usize, repository: i64, day: u8| {
        format!(
            "('00000000-0000-0000-0000-{id:012}', {repository}, false, 5, 1, 0, 0, 0, 0, 'high', 'GLOBAL', 3, false, '2026-06-{day:02} 10:00:00', null)"
        )
    };
    let verdicts = "insert into t_gate_verdict (id, repo_id, passed, evaluated, violations, critical_count, high_count,
                                     medium_count, low_count, fail_on_severity, policy_source, policy_version,
                                     relaxations_ignored, decided_at, decided_by) values";
    app.execute(&format!("{verdicts} {}", row(0, api, 1))).await;
    let cap = usize::try_from(vectispire_domain::evidence_bundle::VERDICT_READ_CAP).expect("cap");
    for chunk in (1..=cap).collect::<Vec<_>>().chunks(500) {
        let values: Vec<String> = chunk.iter().map(|id| row(*id, other, 10)).collect();
        app.execute(&format!("{verdicts} {}", values.join(", ")))
            .await;
    }

    // A key restricted to one repository: its own archive, the estate's sections withheld and said so.
    let narrow = app
        .key_on("narrow", lead_id, "export", Some(("repository", api)))
        .await;
    let (status, _, zip) = app.bytes(PATH, &narrow).await;
    assert_eq!(status, StatusCode::OK);
    let manifest: Value =
        serde_json::from_slice(&read_entry(&zip, "manifest.json").expect("manifest"))
            .expect("json");
    assert!(read_entry(&zip, "02_immutable_audit_log.jsonl").is_none());
    assert!(read_entry(&zip, "14_compliance_progression.json").is_none());
    assert!(manifest["totalAuditLogEntries"].is_null());
    let withheld: Vec<&str> = manifest["withheld"]
        .as_array()
        .expect("withheld")
        .iter()
        .filter_map(|w| w["path"].as_str())
        .collect();
    assert_eq!(
        withheld,
        vec![
            "02_immutable_audit_log.jsonl",
            "14_compliance_progression.json",
            "16_audit_chain_anchors.json",
        ]
    );
    let register: Value = serde_json::from_slice(
        &read_entry(&zip, "09_gate_verdict_register.json").expect("the key's own register"),
    )
    .expect("json");
    assert_eq!(
        (register["total"].as_u64(), register["refused"].as_u64()),
        (Some(1), Some(1)),
        "the key's verdict, under the estate's newer ones: {}",
        register["coverage"]
    );
    assert_eq!(register["coverage"]["truncated"], false);
    let narrowed: Value = serde_json::from_slice(
        &read_entry(&zip, "15_owasp_top10_coverage.json").expect("the key's own grid"),
    )
    .expect("json");
    assert_eq!(narrowed["lines"].as_array().map(Vec::len), Some(10));
    let summary: Value = serde_json::from_slice(
        &read_entry(&zip, "01_compliance_frameworks.json").expect("summary"),
    )
    .expect("json");
    assert_eq!(
        summary["totalMonitoredTargets"], 1,
        "the other repository is not the key's"
    );
    let audited = fixtures::scalar(
        &app.db,
        "select count(*) from t_audit_log where operation_type = 'REPORT_EXPORTED' and resource_id = 'evidence_vault'",
    )
    .await
    .expect("audited");
    assert_eq!(audited, 2);
    // A session of a governance reader opens it too.
    assert_eq!(app.bytes(PATH, &lead).await.0, StatusCode::OK);
}

/// "Can I release?": a developer reads the verdict of a repository they see and the rules it was judged by —
/// the rules only, never the note or who set them — a hidden repository answers 404 as an absent one does, and
/// looking records no verdict.
#[tokio::test]
async fn a_developer_reads_the_release_rules_of_a_repository_they_see_and_nothing_else() {
    let app = App::new("release").await;
    let (developer_id, developer) = app.account("developer", Role::Developer).await;
    let (_, ciso) = app.account("ciso", Role::Ciso).await;
    let mine = app.repository("mine").await;
    let theirs = app.repository("theirs").await;
    fixtures::grant(&app.db, Some(developer_id), None, "repository", mine)
        .await
        .expect("grant");
    app.completed(mine).await;
    app.issue(mine, "CVE-1", "high", "vulnerability", false)
        .await;

    // The application's own rules: a high blocks.
    let path = format!("/api/v1/targets/repository/{mine}/release");
    let check = app.ok(&path, &developer).await;
    assert_eq!(check["target"]["name"], "mine");
    assert_eq!(check["target"]["policy"]["source"], "built-in");
    assert_eq!(check["target"]["verdict"]["passed"], false);
    assert_eq!(
        check["target"]["verdict"]["violations"][0]["rule"],
        "severity"
    );
    assert_eq!(
        check["target"]["verdict"]["violations"][0]["identifier"],
        "CVE-1"
    );
    assert_eq!(check["rules"]["failOnSeverity"], "high");
    assert_eq!(check["rules"]["failOnKev"], true);
    assert_eq!(check["rules"]["includeTriaged"], false);

    // The organisation relaxes to critical, with a note a developer is not shown.
    let (status, _) = app
        .call(
            Method::PUT,
            "/api/v1/gate/policies/global",
            Some(&ciso),
            Some(json!({"failOnSeverity": "critical", "failOnKev": true, "fixableOnly": false,
                "includeTriaged": false, "includeAiReview": false, "note": "Agreed with the board."})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let check = app.ok(&path, &developer).await;
    assert_eq!(check["target"]["verdict"]["passed"], true);
    assert_eq!(check["target"]["policy"]["source"], "global");
    assert_eq!(check["rules"]["failOnSeverity"], "critical");
    let text = check.to_string();
    assert!(!text.contains("Agreed with the board"), "{text}");
    assert!(
        !text.contains("ciso"),
        "who set the rules is not said: {text}"
    );
    // The register a developer may not read is not the way in either.
    let (status, _) = app.get("/api/v1/gate/policies", &developer).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Hidden and absent: the same answer, before anything about the target is read.
    let hidden = app
        .get(
            &format!("/api/v1/targets/repository/{theirs}/release"),
            &developer,
        )
        .await;
    let absent = app
        .get("/api/v1/targets/repository/9999/release", &developer)
        .await;
    assert_eq!(hidden.0, StatusCode::NOT_FOUND);
    assert_eq!(
        (hidden.0, problem(&hidden.1)),
        (absent.0, problem(&absent.1))
    );
    let (status, _) = app
        .get(
            &format!("/api/v1/targets/repository/{theirs}/release"),
            &ciso,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a reader of the whole estate reads it"
    );
    let (status, _) = app
        .get(
            &format!("/api/v1/targets/solution/{mine}/release"),
            &developer,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = app.call(Method::GET, &path, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Looking is not asking: the register holds what pipelines were answered, and nothing was.
    let register = app.ok("/api/v1/gate/verdicts", &ciso).await;
    assert_eq!(register["verdicts"], json!([]), "{register}");
}
