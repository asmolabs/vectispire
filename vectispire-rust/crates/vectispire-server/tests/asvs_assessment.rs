//! End-to-end integration tests for the dedicated OWASP ASVS 5.0 project assessment module
//! (`/api/v1/asvs` and `/api/v1/projects/{id}/asvs…`) against a real MySQL or PostgreSQL server
//! (`VECTISPIRE_TEST_DB_URL`). Fails without the URL.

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
use vectispire_kernel::instant::Instant;
use vectispire_server::clock::Clock;
use vectispire_server::{AppState, router};
use vectispire_storage::fixtures::{self, BacklogIssue};
use vectispire_storage::{Database, users};

const PASSWORD: &str = "a long enough passphrase";

fn now() -> Instant {
    Instant::utc(2026, 12, 17, 10, 0, 0).expect("instant")
}

struct App {
    router: Router,
    db: Database,
}

struct Response {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    bytes: Vec<u8>,
}

impl Response {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.bytes).unwrap_or(Value::Null)
    }

    fn text(&self) -> String {
        String::from_utf8(self.bytes.clone()).expect("utf8")
    }
}

impl App {
    async fn new(name: &str) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_asvs_{name}"))
            .await
            .expect("a fresh migrated database");
        let state = AppState::builder(db.clone(), Clock::fixed(now()), Vec::new())
            .build()
            .expect("state");
        let router =
            router(state, None).layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        Self { router, db }
    }

    async fn sql(&self, sql: &str) {
        fixtures::execute(&self.db, sql).await.expect(sql);
    }

    async fn account(&self, name: &str, role: Role) -> (i64, String) {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        let id = users::insert(&self.db, name, None, role, &hash, false, now())
            .await
            .expect("account");
        let answer = self
            .call(
                Method::POST,
                "/api/v1/auth/login",
                None,
                Some(json!({"username": name, "password": PASSWORD})),
            )
            .await;
        assert_eq!(answer.status, StatusCode::OK, "login failed for {name}");
        // Every role but a plain account's acts only on a session that proved a second factor (ASVS V6.3.3).
        fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        let token = answer.json()["token"]
            .as_str()
            .expect("bearer token")
            .to_owned();
        (id, token)
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> Response {
        let mut req = Request::builder().method(method).uri(path);
        if let Some(t) = token {
            req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        let body = match body {
            Some(v) => {
                req = req.header(header::CONTENT_TYPE, "application/json");
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        let resp = self
            .router
            .clone()
            .oneshot(req.body(body).expect("request"))
            .await
            .expect("response");
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec();
        Response {
            status,
            headers,
            bytes,
        }
    }
}

#[tokio::test]
async fn end_to_end_deterministic_asvs_flow_visibility_and_exports() {
    let app = App::new("e2e").await;
    let (_, ciso) = app.account("ciso", Role::Ciso).await;
    let (_, outsider) = app.account("outsider", Role::User).await;

    // Switch target visibility to `assigned` so accounts without grants see nothing.
    app.sql("delete from t_setting where `key` = 'target_visibility'")
        .await;
    app.sql("insert into t_setting (`key`, value) values ('target_visibility', 'assigned')")
        .await;

    // Seed a project, a repository filed in it, and an open SAST issue with CWE-89 + ASVS V1.2.4.
    let project_id = fixtures::project(&app.db, "Payments", now())
        .await
        .expect("project");
    let repo_id = fixtures::repository(&app.db, "https://git.example/payments", "payments-api")
        .await
        .expect("repository");
    fixtures::file_in_project(&app.db, true, project_id, repo_id)
        .await
        .expect("filed");
    let issue_id = fixtures::backlog_issue(
        &app.db,
        &BacklogIssue {
            repository: Some(repo_id),
            container: None,
            fingerprint: "asvs-sqli-fp",
            kind: "sast",
            severity: Some("HIGH"),
            identifier: "vectispire.rust.owasp.a03.sqlx-formatted-query",
            package_name: None,
            file_path: Some("src/orders.rs"),
            owasp_category: Some("A03"),
            kev: false,
            direct: None,
            epss: None,
            triage_status: "under_review",
            state: "open",
            first_seen_at: now(),
            last_seen_at: now(),
            resolved_at: None,
        },
    )
    .await
    .expect("issue");
    app.sql(&format!(
        "update t_issue set cwes = 'CWE-89', asvs_refs = 'V1.2.4', line = 42 where id = {issue_id}"
    ))
    .await;

    // 1. Visibility: outsider with no grants sees nothing in /api/v1/asvs and gets 404 on the project.
    let outsider_overview = app
        .call(Method::GET, "/api/v1/asvs?lang=fr", Some(&outsider), None)
        .await;
    assert_eq!(outsider_overview.status, StatusCode::OK);
    assert_eq!(
        outsider_overview.json()["projects"]
            .as_array()
            .expect("array")
            .len(),
        0
    );
    let outsider_project = app
        .call(
            Method::GET,
            &format!("/api/v1/projects/{project_id}/asvs?lang=fr"),
            Some(&outsider),
            None,
        )
        .await;
    assert_eq!(outsider_project.status, StatusCode::NOT_FOUND);

    // 2. CISO reads overview & project view (default L1 = 70 requirements) and sees V1.2.4 fail by findings.
    let overview = app
        .call(Method::GET, "/api/v1/asvs?lang=fr", Some(&ciso), None)
        .await;
    assert_eq!(overview.status, StatusCode::OK);
    let ov_json = overview.json();
    assert_eq!(ov_json["projects"][0]["projectName"], "Payments");
    assert_eq!(ov_json["projects"][0]["targetLevel"], "L1");
    assert_eq!(ov_json["projects"][0]["summary"]["total"], 70);
    assert_eq!(ov_json["projects"][0]["summary"]["withFindings"], 1);

    // 3. Upgrade target level to L2 (253 requirements).
    let level_resp = app
        .call(
            Method::PUT,
            &format!("/api/v1/projects/{project_id}/asvs/level?lang=fr"),
            Some(&ciso),
            Some(json!({"level": "L2"})),
        )
        .await;
    assert_eq!(level_resp.status, StatusCode::OK);
    assert_eq!(level_resp.json()["targetLevel"], "L2");
    assert_eq!(level_resp.json()["summary"]["total"], 253);

    // 4. NotApplicable without justification is rejected (400); invalid req_id is 404.
    let bad_na = app
        .call(
            Method::PUT,
            &format!("/api/v1/projects/{project_id}/asvs/requirements/V17.1.1"),
            Some(&ciso),
            Some(json!({"status": "NOT_APPLICABLE", "comment": "   "})),
        )
        .await;
    assert_eq!(bad_na.status, StatusCode::BAD_REQUEST);

    let bad_id = app
        .call(
            Method::PUT,
            &format!("/api/v1/projects/{project_id}/asvs/requirements/V99.9.9"),
            Some(&ciso),
            Some(json!({"status": "COMPLIANT"})),
        )
        .await;
    assert_eq!(bad_id.status, StatusCode::NOT_FOUND);

    // 5. Declaring V1.2.4 COMPLIANT while the CWE-89 issue is open surfaces divergence CONTRADICTED.
    let decided = app
        .call(
            Method::PUT,
            &format!("/api/v1/projects/{project_id}/asvs/requirements/V1.2.4?lang=en"),
            Some(&ciso),
            Some(json!({
                "status": "COMPLIANT",
                "comment": "Claimed parameterized",
                "evidenceUrl": "https://docs.example/asvs-v1"
            })),
        )
        .await;
    assert_eq!(decided.status, StatusCode::OK);
    let body = decided.json();
    assert_eq!(body["summary"]["contradicted"], 1);
    let sqli = body["requirements"]
        .as_array()
        .expect("reqs")
        .iter()
        .find(|r| r["reqId"] == "V1.2.4")
        .expect("V1.2.4");
    assert_eq!(sqli["measured"], "FAIL_BY_FINDINGS");
    assert_eq!(sqli["divergence"], "CONTRADICTED");
    assert_eq!(sqli["suggestion"]["kind"], "NO");
    assert_eq!(sqli["suggestion"]["supported"], true);

    // 6. Export CSV and JSON.
    let csv = app
        .call(
            Method::GET,
            &format!("/api/v1/projects/{project_id}/asvs/export.csv?lang=en"),
            Some(&ciso),
            None,
        )
        .await;
    assert_eq!(csv.status, StatusCode::OK);
    assert!(
        csv.headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/csv"))
    );
    let csv_text = csv.text();
    assert!(csv_text.contains("V1.2.4"));
    assert!(csv_text.contains("CONTRADICTED"));

    let json_export = app
        .call(
            Method::GET,
            &format!("/api/v1/projects/{project_id}/asvs/export.json?lang=en"),
            Some(&ciso),
            None,
        )
        .await;
    assert_eq!(json_export.status, StatusCode::OK);
    assert_eq!(json_export.json()["standardVersion"], "5.0.0");
    assert_eq!(json_export.json()["summary"]["contradicted"], 1);
}
