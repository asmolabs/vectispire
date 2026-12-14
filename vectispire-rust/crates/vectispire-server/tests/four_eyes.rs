//! Four-eyes risk acceptance and the audit dossier against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or
//! PostgreSQL), lot I §4: an accepted risk asked by one person and approved by another — never by its author,
//! whatever their role — the request hiding nothing while it waits, the queue, the refusal and the withdrawal,
//! the extension a second person's too; and the signed dossier of a period, served to the governance readers
//! and the audit reader only. Each refusal on the guard it names. Fails without the URL.

#![allow(clippy::expect_used, clippy::too_many_lines)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::SocketAddr;
use tower::ServiceExt as _;
use vectispire_domain::role::Role;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::digest::sha256_hex;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_server::clock::Clock;
use vectispire_server::{AppState, router};
use vectispire_storage::fixtures::{self, BacklogIssue};
use vectispire_storage::{Database, posture, settings, users};

const PASSWORD: &str = "a long enough passphrase";

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

fn hash(n: u32) -> String {
    format!("{n:064x}")
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    bytes: Vec<u8>,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.bytes).unwrap_or(Value::Null)
    }

    fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    }
}

struct App {
    router: Router,
    db: Database,
}

impl App {
    async fn new(name: &str) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_four_eyes_{name}"))
            .await
            .expect("a fresh database");
        settings::put(&db, "target_visibility", "assigned")
            .await
            .expect("visibility");
        // A key to seal the platform's signing key with: the dossier is signed as the exports are.
        let key = {
            use base64::Engine as _;
            vectispire_crypto::EncryptionKey::derive(
                &base64::engine::general_purpose::STANDARD.encode([1_u8; 32]),
            )
            .expect("key")
        };
        let state = AppState::new(db.clone(), Clock::fixed(now()), vec![key]).expect("state");
        let router =
            router(state, None).layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        Self { router, db }
    }

    async fn signed_in(&self, name: &str, role: Role) -> (i64, String) {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        let id = users::insert(&self.db, name, None, role, &hash, false, now())
            .await
            .expect("account");
        let reply = self
            .call(
                Method::POST,
                "/api/v1/auth/login",
                None,
                Some(json!({"username": name, "password": PASSWORD})),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
        fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        (
            id,
            reply.json()["token"].as_str().expect("token").to_owned(),
        )
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::USER_AGENT, "four-eyes-test");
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
        let response = self.router.clone().oneshot(request).await.expect("answer");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec();
        Reply {
            status,
            headers,
            bytes,
        }
    }

    async fn post(&self, token: &str, path: &str, body: Option<Value>) -> Reply {
        self.call(Method::POST, path, Some(token), body).await
    }

    async fn get(&self, token: &str, path: &str) -> Reply {
        self.call(Method::GET, path, Some(token), None).await
    }

    async fn triage(&self, token: &str, id: i64, body: Value) -> Reply {
        self.post(token, &format!("/api/v1/issues/{id}/triage"), Some(body))
            .await
    }

    async fn repository(&self, url: &str) -> i64 {
        fixtures::repository(&self.db, url, "")
            .await
            .expect("repository")
    }

    async fn issue(&self, repository: i64, fingerprint: &str) -> i64 {
        fixtures::backlog_issue(
            &self.db,
            &BacklogIssue {
                repository: Some(repository),
                container: None,
                fingerprint,
                kind: "vulnerability",
                severity: Some("high"),
                identifier: "CVE-2026-1",
                package_name: Some("openssl"),
                file_path: None,
                owasp_category: None,
                kev: false,
                direct: None,
                epss: None,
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

    /// The open backlog as the dashboard counts it: what an exception hides is not in it.
    async fn open_high(&self) -> i64 {
        posture::backlog_by_severity(&self.db, &Visibility::Everything)
            .await
            .expect("counts")
            .get("high")
            .copied()
            .unwrap_or(0)
    }

    async fn audited(&self, operation: &str) -> Vec<String> {
        fixtures::texts(
            &self.db,
            &format!(
                "select concat(coalesce(user_id, '-'), ' | ', description) from t_audit_log
                  where operation_type = '{operation}' order by `timestamp`, id"
            ),
        )
        .await
        .expect("audit")
    }
}

const ACCEPT: &str = r#"{"status": "not_affected", "justification": "component_not_present", "comment": "Not shipped.", "expiresInDays": 90}"#;

fn accept() -> Value {
    serde_json::from_str(ACCEPT).expect("body")
}

#[tokio::test]
async fn an_exception_waits_for_a_second_person_and_hides_nothing_meanwhile() {
    let app = App::new("waits").await;
    let (dev_id, dev) = app.signed_in("dev", Role::User).await;
    let (_, ciso) = app.signed_in("ciso", Role::Ciso).await;
    let (_, auditor) = app.signed_in("auditor", Role::Auditor).await;
    let granted = app.repository("https://git.example.com/granted.git").await;
    let hidden = app.repository("https://git.example.com/hidden.git").await;
    fixtures::grant(&app.db, Some(dev_id), None, "repository", granted)
        .await
        .expect("grant");
    let issue = app.issue(granted, &hash(1)).await;
    let theirs = app.issue(hidden, &hash(2)).await;
    assert_eq!(app.open_high().await, 2);

    // Asked: the issue waits, its requester named, and it is still in the open backlog.
    let reply = app.triage(&dev, issue, accept()).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
    let view = reply.json();
    assert_eq!(view["triageStatus"], "pending_approval");
    assert_eq!(view["triageRequestedStatus"], "not_affected");
    assert_eq!(view["triageRequestedBy"], "dev");
    assert_eq!(view["triageRequestedAt"], "2026-06-01T12:00:00Z");
    assert_eq!(app.open_high().await, 2, "a request hides nothing");

    // The queue lists it to whoever sees the issue — to its author as to an approver — and to nobody else.
    for token in [&dev, &ciso] {
        let reply = app.get(token, "/api/v1/exceptions/pending").await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
        let pending = reply.json();
        assert_eq!(pending["issues"][0]["issueId"], issue);
        assert_eq!(pending["issues"][0]["requestedBy"], "dev");
        assert_eq!(pending["issues"][0]["requestedStatus"], "not_affected");
        assert_eq!(pending["truncated"], false);
    }

    // 403: a role that approves nothing; 404: an issue outside the caller's estate, as one that does not exist.
    let reply = app
        .post(&dev, &format!("/api/v1/exceptions/{issue}/approve"), None)
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN, "{}", reply.json());
    let reply = app
        .post(
            &auditor,
            &format!("/api/v1/exceptions/{issue}/approve"),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN, "{}", reply.json());
    for path in [
        format!("/api/v1/exceptions/{theirs}/refuse"),
        "/api/v1/exceptions/999999/refuse".to_owned(),
    ] {
        let reply = app.post(&dev, &path, None).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{}", reply.json());
    }
    // 409: an issue that waits for nothing.
    let reply = app
        .post(&ciso, &format!("/api/v1/exceptions/{theirs}/approve"), None)
        .await;
    assert_eq!(
        (reply.status, reply.json()["code"].as_str()),
        (StatusCode::CONFLICT, Some("exception-not-pending"))
    );

    // Approved by somebody else: granted as asked — the reason and the date the request carried.
    let reply = app
        .post(&ciso, &format!("/api/v1/exceptions/{issue}/approve"), None)
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
    let view = reply.json();
    assert_eq!(view["triageStatus"], "not_affected");
    assert_eq!(view["triageJustification"], "component_not_present");
    assert_eq!(view["triageComment"], "Not shipped.");
    assert_eq!(view["triageExpiresAt"], "2026-08-30T12:00:00Z");
    assert_eq!(view["triageRequestedBy"], "dev");
    assert_eq!(view["triageApprovedBy"], "ciso");
    assert_eq!(view["triageApprovedAt"], "2026-06-01T12:00:00Z");
    assert_eq!(view["triageApproval"], "four_eyes");
    assert_eq!(app.open_high().await, 1, "the approval is what settles it");
    // The register names both people; the queue is empty; approving again finds nothing waiting.
    let register = app.get(&ciso, "/api/v1/exceptions").await.json();
    let entry = register["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .find(|e| e["issueId"] == issue)
        .expect("listed")
        .clone();
    assert_eq!(
        (
            &entry["requestedBy"],
            &entry["approvedBy"],
            &entry["approval"]
        ),
        (&json!("dev"), &json!("ciso"), &json!("four_eyes"))
    );
    assert_eq!(
        app.get(&ciso, "/api/v1/exceptions/pending").await.json()["issues"],
        json!([])
    );
    let reply = app
        .post(&ciso, &format!("/api/v1/exceptions/{issue}/approve"), None)
        .await;
    assert_eq!(reply.status, StatusCode::CONFLICT, "{}", reply.json());
    let approvals = app.audited("ISSUE_TRIAGED").await;
    assert_eq!(approvals.len(), 2, "{approvals:?}");
    assert!(
        approvals[1].starts_with(
            "ciso | Exception approved: \"not_affected\" asked by dev on 2026-06-01T12:00:00Z, approved as asked"
        ),
        "{approvals:?}"
    );
}

#[tokio::test]
async fn the_author_of_a_request_never_approves_it_nor_extends_it_alone() {
    let app = App::new("author").await;
    // The author an administrator — the strongest role that triages — and the second person a CISO.
    let (_, author) = app.signed_in("admin", Role::Admin).await;
    let (_, second) = app.signed_in("ciso", Role::Ciso).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    let issue = app.issue(repository, &hash(1)).await;
    // With the four-eyes setting off too: the setting governs `fixed`, never an accepted risk.
    settings::put(&app.db, "triage_four_eyes_required", "false")
        .await
        .expect("off");

    let reply = app.triage(&author, issue, accept()).await;
    assert_eq!(reply.json()["triageStatus"], "pending_approval");
    // Neither through the queue nor by deciding the issue again: four eyes are two people, whatever the role.
    let reply = app
        .post(
            &author,
            &format!("/api/v1/exceptions/{issue}/approve"),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.json());
    assert!(
        reply.json()["detail"]
            .as_str()
            .is_some_and(|d| d.contains("admin")),
        "{}",
        reply.json()
    );
    let reply = app.triage(&author, issue, accept()).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.json());
    let reply = app
        .post(
            &second,
            &format!("/api/v1/exceptions/{issue}/approve"),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());

    // The extension is a new term for the risk: its author does not grant it alone, another approver does.
    let extend = json!({"outcome": "EXTENDED", "comment": "Still not shipped.",
                        "newExpiry": "2026-12-01T00:00:00Z"});
    let reply = app
        .post(
            &author,
            &format!("/api/v1/exceptions/{issue}/reviews"),
            Some(extend.clone()),
        )
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.json());
    let reply = app
        .post(
            &second,
            &format!("/api/v1/exceptions/{issue}/reviews"),
            Some(extend),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
}

#[tokio::test]
async fn a_request_turned_down_or_withdrawn_returns_under_review_with_its_reason() {
    let app = App::new("refused").await;
    let (dev_id, dev) = app.signed_in("dev", Role::User).await;
    let (other_id, other) = app.signed_in("other", Role::User).await;
    let (_, ciso) = app.signed_in("ciso", Role::Ciso).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    for id in [dev_id, other_id] {
        fixtures::grant(&app.db, Some(id), None, "repository", repository)
            .await
            .expect("grant");
    }
    let refused = app.issue(repository, &hash(1)).await;
    let withdrawn = app.issue(repository, &hash(2)).await;
    for id in [refused, withdrawn] {
        assert_eq!(app.triage(&dev, id, accept()).await.status, StatusCode::OK);
    }
    // 403: somebody who neither approves nor asked.
    let reply = app
        .post(
            &other,
            &format!("/api/v1/exceptions/{refused}/refuse"),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN, "{}", reply.json());

    let reply = app
        .post(
            &ciso,
            &format!("/api/v1/exceptions/{refused}/refuse"),
            Some(json!({"reason": "The package is shipped in the image."})),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
    assert_eq!(reply.json()["triageStatus"], "under_review");
    assert_eq!(
        reply.json()["triageComment"],
        "The package is shipped in the image."
    );
    assert_eq!(reply.json()["triageRequestedBy"], Value::Null);
    let reply = app
        .post(
            &dev,
            &format!("/api/v1/exceptions/{withdrawn}/refuse"),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
    assert_eq!(reply.json()["triageStatus"], "under_review");
    let sentences = app.audited("ISSUE_TRIAGED").await;
    assert!(
        sentences
            .iter()
            .any(|s| s.starts_with("ciso | Exception turned down: \"not_affected\" asked by dev")),
        "{sentences:?}"
    );
    assert!(
        sentences
            .iter()
            .any(|s| s.starts_with("dev | Exception withdrawn by its author:")),
        "{sentences:?}"
    );
}

#[tokio::test]
async fn the_audit_dossier_is_signed_and_served_to_the_audit_readers_only() {
    let app = App::new("dossier").await;
    let (_, reader) = app.signed_in("reader", Role::AuditReader).await;
    let (_, ciso) = app.signed_in("ciso", Role::Ciso).await;
    let (_, admin) = app.signed_in("admin", Role::Admin).await;
    let (_, dev) = app.signed_in("dev", Role::User).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    let issue = app.issue(repository, &hash(1)).await;
    for token in [&admin, &ciso] {
        assert_eq!(
            app.triage(token, issue, accept()).await.status,
            StatusCode::OK
        );
    }
    let path = "/api/v1/audit-log/dossier.zip?from=2026-05-01&to=2026-06-30";

    // 401 without a session, 403 for a role outside the audit trail's readers, 400 for a period it refuses.
    assert_eq!(
        app.call(Method::GET, path, None, None).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(app.get(&dev, path).await.status, StatusCode::FORBIDDEN);
    for bad in [
        "/api/v1/audit-log/dossier.zip",
        "/api/v1/audit-log/dossier.zip?from=2026-06-30&to=2026-05-01",
        "/api/v1/audit-log/dossier.zip?from=2026-5-1&to=2026-06-30",
        "/api/v1/audit-log/dossier.zip?from=2010-01-01&to=2026-06-30",
    ] {
        let reply = app.get(&reader, bad).await;
        assert_eq!(
            reply.status,
            StatusCode::BAD_REQUEST,
            "{bad}: {}",
            reply.json()
        );
    }

    for token in [&reader, &ciso] {
        let reply = app.get(token, path).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
        assert_eq!(reply.header("content-type"), "application/zip");
        assert!(
            reply
                .header("content-disposition")
                .contains("vectispire-audit-dossier-2026-05-01-2026-06-30.zip"),
            "{}",
            reply.header("content-disposition")
        );
        let files =
            vectispire_domain::checklists::document_zip::entries(&reply.bytes).expect("a zip");
        let names: Vec<&str> = files.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            [
                "dossier.json",
                "dossier.json.sig",
                "exceptions.json",
                "triage_rules.json",
                "triage_decisions.json",
                "audit_log.json",
                "audit_verification.json",
                "coverage.json",
                "scanner_versions.json",
                "VERIFY.txt",
            ]
        );
        // One signature over a manifest that pins every file.
        let published = app
            .call(Method::GET, "/api/v1/crypto/public-key.pub", None, None)
            .await;
        let key =
            vectispire_crypto::cosign::PublicKey::parse(&String::from_utf8_lossy(&published.bytes))
                .expect("key");
        let manifest = &files[0].1;
        assert!(
            key.verify(manifest, &String::from_utf8_lossy(&files[1].1)),
            "dossier.json.sig verifies"
        );
        let document: Value = serde_json::from_slice(manifest).expect("manifest");
        assert_eq!(document["schema"], "vectispire-audit-dossier");
        assert_eq!(document["signing_key_id"], key.key_id());
        assert_eq!(document["period"]["from"], "2026-05-01");
        assert_eq!(
            document["period"]["until_exclusive"],
            "2026-07-01T00:00:00Z"
        );
        for (listed, (name, bytes)) in document["files"]
            .as_array()
            .expect("files")
            .iter()
            .zip(&files[2..9])
        {
            assert_eq!(listed["path"], name.as_str());
            assert_eq!(listed["sha256"], sha256_hex(bytes), "{name}");
        }
        // The exception with its two people, the decisions of the period, the chain verified.
        let exceptions: Value = serde_json::from_slice(&files[2].1).expect("exceptions");
        let entry = &exceptions[0];
        assert_eq!(
            (
                &entry["issueId"],
                &entry["requestedBy"],
                &entry["approvedBy"],
                &entry["approval"]
            ),
            (
                &json!(issue),
                &json!("admin"),
                &json!("ciso"),
                &json!("four_eyes")
            )
        );
        let decisions: Value = serde_json::from_slice(&files[4].1).expect("decisions");
        assert_eq!(decisions.as_array().map(Vec::len), Some(2), "{decisions}");
        let verification: Value = serde_json::from_slice(&files[6].1).expect("verification");
        assert_eq!(verification["intact"], true, "{verification}");
        let coverage: Value = serde_json::from_slice(&files[7].1).expect("coverage");
        assert_eq!(coverage["source"], "last-scan-per-target", "{coverage}");
    }
    // Each one taken is in the trail, with the manifest's digest.
    let taken = app.audited("AUDIT_DOSSIER_EXPORTED").await;
    assert_eq!(taken.len(), 2, "{taken:?}");
    assert!(taken[0].starts_with("reader | "), "{taken:?}");
}
