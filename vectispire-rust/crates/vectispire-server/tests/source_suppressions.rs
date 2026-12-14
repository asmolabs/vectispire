//! **A suppression written in the scanned source keeps the issue open, and the person who triages sees
//! it** — against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL; fails without it).
//!
//! The scanners used to obey `# nosemgrep`, `#checkov:skip=` and `gitleaks:allow`: the finding left the
//! report, the scan read "ran, found nothing", the issue resolved (decision 0007) and the gate passed — on a
//! commit, with no triage and no name. Here an agent posts what the agent's own readers make of the pinned
//! scanners' real output (`vectispire-scanning/tests/fixtures/suppressions/`, see `tests/suppressions.rs`
//! there): first the tree without the comments, then with them. Every issue stays open, under the same id
//! — the fingerprint is the one the finding has without the comment — and its answer on the API carries
//! `suppressedInSource`.

#![allow(clippy::expect_used, clippy::too_many_lines)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use tower::ServiceExt as _;
use vectispire_domain::json_tree::JsonNode;
use vectispire_domain::role::Role;
use vectispire_domain::scan_artifacts::{ScanArtifacts, ScanDuration, SecretFinding};
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_scanning::{iac, sast};
use vectispire_server::clock::Clock;
use vectispire_server::{AppState, router};
use vectispire_storage::{Database, fixtures, users};

const PASSWORD: &str = "a long enough passphrase";
const AGENT: &str = "6f1c1a52-6a0e-4a35-9a43-0d3c2b1a0003";

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

fn fixture(name: &str) -> JsonNode {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vectispire-scanning/tests/fixtures/suppressions")
        .join(name);
    JsonNode::read(&std::fs::read_to_string(path).expect("fixture")).expect("json")
}

/// What the agent sends for the fixture tree: without the comments (`waived` false), or with them, each
/// waived finding marked as the agent's readers mark it.
fn result(waived: bool) -> Value {
    let semgrep = fixture("semgrep.json");
    let sast = if waived {
        let suppressed = sast::Suppressed::of_sarif(&fixture("semgrep.sarif")).expect("sarif");
        sast::findings_marked(&semgrep, "", &suppressed).expect("sast")
    } else {
        sast::findings(&semgrep, "").expect("sast")
    };
    let checkov = fixture(if waived {
        "checkov.json"
    } else {
        "checkov-without-comments.json"
    });
    let secret = SecretFinding {
        rule: Some("aws-access-token".to_owned()),
        description: Some("AWS".to_owned()),
        file: Some("app/config.py".to_owned()),
        line: 2,
        fingerprint: Some("/repo/source/app/config.py:aws-access-token:2".to_owned()),
        suppressed_in_source: waived.then(|| "gitleaks:allow".to_owned()),
    };
    let artifacts = ScanArtifacts {
        asvs_excerpts: None,
        sbom: None,
        project: None,
        languages: None,
        dependencies: None,
        secrets: Some(vec![secret]),
        iac: Some(iac::findings(&checkov, "").expect("iac")),
        sast: Some(sast),
        api_endpoints: None,
        api_contracts: None,
        plugins: Vec::new(),
        failures: Vec::new(),
        duration: Some(ScanDuration::from_millis(1000)),
        evidence: None,
    };
    serde_json::from_str(&artifacts.to_body()).expect("the agent's body")
}

struct App {
    router: Router,
    db: Database,
    agent_key: String,
}

impl App {
    async fn new(name: &str) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_suppressed_{name}"))
            .await
            .expect("a fresh database");
        let state = AppState::new(db.clone(), Clock::fixed(now()), Vec::new()).expect("state");
        let router =
            router(state, None).layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        let key_id = format!("{}k", &AGENT[..35]);
        let agent_key = format!("zsk_{}", key_id.replace('-', "").repeat(2));
        let hash = vectispire_crypto::hash_password_with(&agent_key, 64, 1, 1).expect("hash");
        fixtures::api_key(&db, &key_id, &agent_key[..12], &hash, "agent", None, now())
            .await
            .expect("key");
        fixtures::agent(
            &db,
            &fixtures::AgentFixture {
                id: AGENT,
                name: "edge",
                key_id: &key_id,
                enabled: true,
                max_concurrent: Some(4),
                signing_public_key: None,
            },
            now(),
        )
        .await
        .expect("agent");
        Self {
            router,
            db,
            agent_key,
        }
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        token: &str,
        body: Option<&Value>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"));
        if body.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        let request = request
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .expect("request");
        let response = self.router.clone().oneshot(request).await.expect("answer");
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

    async fn submit(&self, repository: i64, body: &Value) {
        let scan = fixtures::claimed_scan(
            &self.db,
            repository,
            AGENT,
            1,
            now() + Duration::minutes(5),
            now(),
        )
        .await
        .expect("scan");
        let (status, answer) = self
            .call(
                Method::POST,
                &format!("/api/v1/agent/jobs/{scan}/result"),
                &self.agent_key,
                Some(body),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }

    async fn signed_in(&self, name: &str, role: Role) -> String {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        users::insert(&self.db, name, None, role, &hash, false, now())
            .await
            .expect("account");
        let request = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/auth/login")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"username": name, "password": PASSWORD}).to_string(),
            ))
            .expect("request");
        let response = self.router.clone().oneshot(request).await.expect("answer");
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

    /// The target's issues by fingerprint: id, state, mark.
    async fn issues(&self, repository: i64) -> BTreeMap<String, (String, String, String)> {
        fixtures::texts(
            &self.db,
            &format!(
                "select concat(fingerprint, '|', id, '|', state, '|', coalesce(suppressed_in_source, '-'))
                   from t_issue where repo_id = {repository}"
            ),
        )
        .await
        .expect("issues")
        .into_iter()
        .map(|row| {
            let parts: Vec<&str> = row.trim_end().splitn(4, '|').collect();
            (
                parts[0].to_owned(),
                (parts[1].to_owned(), parts[2].to_owned(), parts[3].to_owned()),
            )
        })
        .collect()
    }
}

#[tokio::test]
async fn a_finding_waived_in_source_keeps_its_issue_open_and_the_waiver_is_shown() {
    let app = App::new("waived").await;
    let repository = fixtures::repository(&app.db, "https://git.example/team/shop.git", "shop")
        .await
        .expect("repository");

    app.submit(repository, &result(false)).await;
    let before = app.issues(repository).await;
    assert!(before.len() > 5, "{before:?}");
    assert!(
        before
            .values()
            .all(|(_, state, mark)| state == "open" && mark == "-"),
        "{before:?}"
    );

    app.submit(repository, &result(true)).await;
    let after = app.issues(repository).await;
    // The same issues, under the same ids, all still open: no fingerprint moved, nothing resolved.
    assert_eq!(
        after
            .iter()
            .map(|(fingerprint, (id, state, _))| (fingerprint, id, state))
            .collect::<Vec<_>>(),
        before
            .iter()
            .map(|(fingerprint, (id, state, _))| (fingerprint, id, state))
            .collect::<Vec<_>>()
    );
    let resolved = fixtures::scalar(
        &app.db,
        &format!("select count(*) from t_scan where repo_id = {repository} and resolved_issues_count <> 0"),
    )
    .await
    .expect("resolved");
    assert_eq!(resolved, 0);
    let mut marks: Vec<&str> = after
        .values()
        .map(|(_, _, mark)| mark.as_str())
        .filter(|mark| *mark != "-")
        .collect();
    marks.sort_unstable();
    marks.dedup();
    // Every waiver shows — `app/run.py`'s `eval` and `infra/main.tf`'s CKV_AWS_18 among them, although
    // each shares its identity with an occurrence nobody waived, which came first.
    assert_eq!(
        marks,
        [
            "NOSEMGREP",
            "checkov:skip",
            "checkov:skip: Access logging is collected elsewhere",
            "checkov:skip: no healthcheck in batch jobs",
            "checkov:skip: privilege escalation is needed by the init step",
            "gitleaks:allow",
            "nosemgrep",
        ]
    );
    // Each occurrence keeps its own mark in the scan's findings.
    let rows = fixtures::scalar(
        &app.db,
        "select count(*) from t_finding where suppressed_in_source is not null",
    )
    .await
    .expect("findings");
    assert!(rows >= 6, "{rows}");

    // The person who triages reads it on the issue: the secret's, by the API.
    let token = app.signed_in("reviewer", Role::Admin).await;
    let secret = fixtures::scalar(
        &app.db,
        &format!("select id from t_issue where repo_id = {repository} and type = 'secret'"),
    )
    .await
    .expect("secret");
    let (status, detail) = app
        .call(
            Method::GET,
            &format!("/api/v1/issues/{secret}"),
            &token,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(
        (&detail["state"], &detail["suppressedInSource"]),
        (&json!("open"), &json!("gitleaks:allow"))
    );
    let (status, page) = app
        .call(Method::GET, "/api/v1/issues?type=secret", &token, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(
        page["items"][0]["suppressedInSource"],
        json!("gitleaks:allow")
    );

    // The comment removed, the mark goes; the issue is the same one.
    app.submit(repository, &result(false)).await;
    assert_eq!(app.issues(repository).await, before);
}
