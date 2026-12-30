//! **How a scan was made, kept beside what it found** (decision 0049) — against a real server
//! (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL; fails without it).
//!
//! An agent posts a result carrying its evidence: the commit cloned, each scanner's image, version, times and
//! output. The control plane keeps it in the result's transaction, serves the provenance to whoever sees the
//! scan and the signed bundle to the export's roles — the scan first, then the role, 404 never 403 for a hidden
//! one. An agent older than the record posts none and is served as before, its scan marked as carrying none. The
//! retention purge drops the outputs and says when, the provenance stays.

#![expect(clippy::expect_used, clippy::too_many_lines)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Map, Value, json};
use std::net::SocketAddr;
use tower::ServiceExt as _;
use vectispire_domain::retention::RetentionPolicy;
use vectispire_domain::role::Role;
use vectispire_domain::scan_artifacts::{Sbom, ScanArtifacts, ScanDuration};
use vectispire_domain::scan_evidence::{
    DEFAULT_RAW_CAP_BYTES, EvidenceTool, ScanEvidence, ToolRun, keep,
};
use vectispire_kernel::digest::sha256_hex;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_server::clock::Clock;
use vectispire_server::{AppState, router};
use vectispire_storage::{Database, fixtures, users};

const PASSWORD: &str = "a long enough passphrase";
const AGENT: &str = "6f1c1a52-6a0e-4a35-9a43-0d3c2b1a0049";
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
/// What a secret scanner found: never in a provenance, never in a bundle.
const SECRET_VALUE: &str = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
const GRYPE: &str = "NAME     INSTALLED  FIXED-IN  TYPE  VULNERABILITY   SEVERITY\nopenssl  3.0.1      3.0.2     deb   CVE-2026-0001   High\n";

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

fn sbom() -> Value {
    json!({"artifacts": [], "source": {"type": "directory"}, "descriptor": {"name": "syft", "version": "1.18.1"}})
}

/// A run of `tool` whose output is what the agent's `keep` makes of `output`.
fn run(tool: EvidenceTool, output: &str, exit_code: Option<i32>, details: Value) -> ToolRun {
    let kept = keep(tool, output, DEFAULT_RAW_CAP_BYTES);
    ToolRun {
        tool: tool.wire_name().to_owned(),
        image_ref: format!("example.invalid/{}:1", tool.wire_name()),
        image_digest: Some(format!("sha256:{}", "a".repeat(64))),
        tool_version: Some("1.0.0".to_owned()),
        started_at: now() - Duration::minutes(2),
        ended_at: now() - Duration::minutes(1),
        exit_code,
        details: details.as_object().cloned().unwrap_or_else(Map::new),
        raw: kept.gzip,
        raw_sha256: kept.sha256,
        raw_bytes: kept.bytes,
        raw_absent_reason: kept.absent_reason,
    }
}

fn evidence() -> ScanEvidence {
    ScanEvidence {
        scanned_commit: Some(COMMIT.to_owned()),
        image_digest: None,
        tools: vec![
            run(EvidenceTool::Syft, &sbom().to_string(), Some(0), json!({})),
            run(
                EvidenceTool::Grype,
                GRYPE,
                Some(0),
                json!({"databaseGeneration": "v6"}),
            ),
            run(
                EvidenceTool::Gitleaks,
                &format!(
                    r#"[{{"RuleID":"github-pat","File":"/repo/source/app.py","StartLine":1,"Secret":"{SECRET_VALUE}","Match":"token = {SECRET_VALUE}"}}]"#
                ),
                Some(1),
                json!({"configSha256": "b".repeat(64)}),
            ),
            run(
                EvidenceTool::Semgrep,
                r#"{"results":[],"errors":[],"version":"1.102.0"}"#,
                None,
                json!({}),
            ),
        ],
    }
}

fn result(evidence: Option<ScanEvidence>) -> Value {
    let artifacts = ScanArtifacts {
        asvs_excerpts: None,
        sbom: Sbom::catalogue(sbom()),
        project: None,
        languages: None,
        dependencies: Some(Vec::new()),
        secrets: Some(Vec::new()),
        iac: None,
        sast: Some(Vec::new()),
        api_endpoints: None,
        api_contracts: None,
        plugins: Vec::new(),
        failures: Vec::new(),
        duration: Some(ScanDuration::from_millis(1000)),
        evidence,
    };
    serde_json::from_str(&artifacts.to_body()).expect("the agent's body")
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

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes).into_owned()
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
    state: AppState,
    agent_key: String,
}

impl App {
    async fn new(name: &str) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_evidence_{name}"))
            .await
            .expect("a fresh database");
        // A key to seal the platform's signing key with: the bundle is signed as the project export is.
        let key = {
            use base64::Engine as _;
            vectispire_crypto::EncryptionKey::derive(
                &base64::engine::general_purpose::STANDARD.encode([1_u8; 32]),
            )
            .expect("key")
        };
        let state = AppState::new(db.clone(), Clock::fixed(now()), vec![key]).expect("state");
        let router = router(state.clone(), None)
            .layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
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
            state,
            agent_key,
        }
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<&Value>,
    ) -> Reply {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if body.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        let request = request
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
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

    /// A scan of `repository` claimed by the agent, and its result posted; the scan's id.
    async fn scanned(&self, repository: i64, body: &Value) -> i64 {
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
        let reply = self
            .call(
                Method::POST,
                &format!("/api/v1/agent/jobs/{scan}/result"),
                Some(&self.agent_key),
                Some(body),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
        scan
    }

    async fn signed_in(&self, name: &str, role: Role) -> String {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        users::insert(&self.db, name, None, role, &hash, false, now())
            .await
            .expect("account");
        let reply = self
            .call(
                Method::POST,
                "/api/v1/auth/login",
                None,
                Some(&json!({"username": name, "password": PASSWORD})),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
        fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        reply.json()["token"].as_str().expect("token").to_owned()
    }

    async fn count(&self, sql: &str) -> i64 {
        fixtures::scalar(&self.db, sql).await.expect("count")
    }
}

fn entries(zip: &[u8]) -> Vec<(String, Vec<u8>)> {
    vectispire_domain::checklists::document_zip::entries(zip).expect("a zip")
}

#[tokio::test]
async fn a_scan_keeps_how_it_was_made_and_serves_it_signed_to_the_export_s_roles() {
    let app = App::new("served").await;
    let repository = fixtures::repository(&app.db, "https://git.example/team/shop.git", "shop")
        .await
        .expect("repository");
    let scan = app.scanned(repository, &result(Some(evidence()))).await;
    let admin = app.signed_in("admin", Role::Admin).await;

    // ---- the provenance: the commit, each run, no output and no secret.
    let reply = app
        .call(
            Method::GET,
            &format!("/api/v1/scans/{scan}/provenance"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    assert!(!reply.text().contains(SECRET_VALUE));
    let provenance = reply.json();
    assert_eq!(provenance["scanId"], scan);
    assert_eq!(provenance["targetKind"], "repository");
    assert_eq!(provenance["targetId"], repository);
    assert_eq!(provenance["targetName"], "shop");
    assert_eq!(provenance["scannedCommit"], COMMIT);
    assert_eq!(provenance["imageDigest"], Value::Null);
    assert_eq!(provenance["reported"], true);
    let tools: Vec<&str> = provenance["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .map(|t| t["tool"].as_str().expect("tool"))
        .collect();
    assert_eq!(tools, ["syft", "grype", "gitleaks", "semgrep"]);
    let syft = &provenance["tools"][0];
    assert_eq!(syft["rawKept"], false);
    assert_eq!(
        syft["rawAbsentReason"],
        "Kept as the scan's SBOM, not stored twice."
    );
    let grype = &provenance["tools"][1];
    assert_eq!(grype["rawKept"], true);
    assert_eq!(grype["rawSha256"], sha256_hex(GRYPE.as_bytes()));
    assert_eq!(grype["rawBytes"], GRYPE.len());
    assert_eq!(grype["details"]["databaseGeneration"], "v6");
    assert_eq!(grype["toolVersion"], "1.0.0");
    assert_eq!(grype["startedAt"], "2026-06-01T11:58:00Z");
    assert_eq!(grype["exitCode"], 0);
    let gitleaks = &provenance["tools"][2];
    assert_eq!(gitleaks["rawKept"], true);
    assert_eq!(gitleaks["details"]["configSha256"], "b".repeat(64));
    assert_eq!(gitleaks["exitCode"], 1);
    assert_eq!(provenance["tools"][3]["exitCode"], Value::Null);

    // ---- the bundle: a signed manifest naming every file by its digest, the files as they were produced.
    let reply = app
        .call(
            Method::GET,
            &format!("/api/v1/scans/{scan}/evidence"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    assert_eq!(reply.header("content-type"), "application/zip");
    assert_eq!(reply.header("x-content-type-options"), "nosniff");
    assert_eq!(
        reply.header("content-disposition"),
        format!(
            "attachment; filename=\"vectispire-scan-{scan}-evidence.zip\"; filename*=UTF-8''vectispire-scan-{scan}-evidence.zip"
        )
    );
    let files = entries(&reply.bytes);
    let names: Vec<&str> = files.iter().map(|f| f.0.as_str()).collect();
    assert_eq!(
        names,
        [
            "evidence.json",
            "evidence.json.sig",
            "raw/syft.json",
            "raw/grype.json",
            "raw/gitleaks.redacted.json",
            "raw/semgrep.json",
            "VERIFY.txt"
        ]
    );
    let whole = String::from_utf8_lossy(&reply.bytes).into_owned();
    for (name, content) in &files {
        assert!(
            !String::from_utf8_lossy(content).contains(SECRET_VALUE),
            "{name} carries no secret"
        );
    }
    assert!(!whole.contains(SECRET_VALUE));
    let manifest = &files[0].1;
    let published = app
        .call(Method::GET, "/api/v1/crypto/public-key.pub", None, None)
        .await;
    let key = vectispire_crypto::cosign::PublicKey::parse(&published.text()).expect("key");
    assert!(
        key.verify(manifest, &String::from_utf8_lossy(&files[1].1)),
        "evidence.json.sig verifies"
    );
    // The package as the server made it, verified offline as an auditor does (`vectispire-verify`).
    let offline = vectispire_verify::verify(
        "evidence.zip",
        &reply.bytes,
        &vectispire_verify::Inputs {
            public_key: Some(published.text()),
            ..vectispire_verify::Inputs::default()
        },
    );
    assert_eq!(
        (offline.kind, offline.verdict),
        (
            vectispire_verify::Kind::ScanEvidence,
            vectispire_verify::Verdict::Valid
        ),
        "{offline:#?}"
    );
    let document: Value = serde_json::from_slice(manifest).expect("manifest");
    assert_eq!(document["schema"], "vectispire-scan-evidence");
    assert_eq!(document["signing_key_id"], key.key_id());
    assert_eq!(document["scan"]["id"], scan);
    assert_eq!(document["scan"]["status"], "completed");
    assert_eq!(document["scan"]["target"]["name"], "shop");
    assert_eq!(document["scanned_commit"], COMMIT);
    assert_eq!(document["executor_reported"], true);
    assert_eq!(document["statement"], Value::Null);
    assert_eq!(document["tools"][1]["raw_file"], "raw/grype.json");
    assert_eq!(document["tools"][0]["raw_file"], Value::Null);
    // Each file is the one its signed digest names — the grype report byte for byte as it was printed.
    let listed = document["files"].as_array().expect("files");
    assert_eq!(listed.len(), 4);
    for entry in listed {
        let path = entry["path"].as_str().expect("path");
        let (_, content) = files
            .iter()
            .find(|f| f.0 == path)
            .expect("the file is in the zip");
        assert_eq!(entry["sha256"], sha256_hex(content), "{path}");
        assert_eq!(entry["bytes"], content.len(), "{path}");
    }
    assert_eq!(files[3].1, GRYPE.as_bytes());
    assert_eq!(
        serde_json::from_slice::<Value>(&files[2].1).expect("sbom"),
        sbom()
    );
    let verify = String::from_utf8_lossy(&files[6].1).into_owned();
    assert!(verify.contains(&format!("{}  raw/grype.json", sha256_hex(GRYPE.as_bytes()))));

    // Audited with the manifest's digest first: the description is bounded where the log stores it, and the
    // digest is the one value a SOC matches the file it later finds against.
    let audited = fixtures::texts(
        &app.db,
        "select description from t_audit_log where operation_type = 'SCAN_EVIDENCE_EXPORTED'",
    )
    .await
    .expect("audit");
    let said = format!(
        "Scan evidence downloaded, evidence.json SHA-256 {}: scan {scan} of repository \"shop\", 4 scanner run(s), files raw/syft.json, raw/grype.json, raw/gitleaks.redacted.json, raw/semgrep.json, signed with key {}.",
        sha256_hex(manifest),
        key.key_id()
    );
    assert_eq!(audited.len(), 1);
    assert!(
        audited[0].len() > 120 && said.starts_with(&audited[0]),
        "{}",
        audited[0]
    );

    // ---- who: an auditor takes it, the governor is refused after the scan, a hidden scan is absent.
    let auditor = app.signed_in("auditor", Role::Auditor).await;
    let governor = app.signed_in("governor", Role::Superuser).await;
    let path = format!("/api/v1/scans/{scan}/evidence");
    assert_eq!(
        app.call(Method::GET, &path, Some(&auditor), None)
            .await
            .status,
        StatusCode::OK
    );
    let refused = app.call(Method::GET, &path, Some(&governor), None).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.text());
    assert_eq!(
        refused.json()["detail"],
        "A scan's evidence is taken by a write account or an auditor; the platform governor's role acts on nothing a project holds."
    );
    let absent = app
        .call(
            Method::GET,
            "/api/v1/scans/999999/evidence",
            Some(&governor),
            None,
        )
        .await;
    assert_eq!(
        (absent.status, absent.json()["detail"].clone()),
        (StatusCode::NOT_FOUND, json!("Scan not found."))
    );
    assert_eq!(
        app.call(Method::GET, &path, None, None).await.status,
        StatusCode::UNAUTHORIZED
    );

    vectispire_storage::settings::put(&app.db, "target_visibility", "assigned")
        .await
        .expect("restrict");
    let reader = app.signed_in("reader", Role::User).await;
    for route in ["provenance", "evidence"] {
        let hidden = app
            .call(
                Method::GET,
                &format!("/api/v1/scans/{scan}/{route}"),
                Some(&reader),
                None,
            )
            .await;
        assert_eq!(
            (hidden.status, hidden.json()["detail"].clone()),
            (StatusCode::NOT_FOUND, json!("Scan not found.")),
            "{route}"
        );
    }
    assert_eq!(
        app.count(
            "select count(*) from t_audit_log where operation_type = 'SCAN_EVIDENCE_EXPORTED'"
        )
        .await,
        2,
        "the refused and the hidden are not audited as downloads"
    );
}

/// The transparency screen dates the vulnerability database from the newest scan's evidence — the agents' hosts hold
/// it, not the control plane — in grype 0.87's shape (`status.built`); before any scan, it says none.
#[tokio::test]
async fn the_newest_scan_dates_the_vulnerability_database_an_auditor_reads() {
    let app = App::new("database_date").await;
    let user = app.signed_in("dave", Role::User).await;
    let before = app
        .call(Method::GET, "/api/v1/transparency", Some(&user), None)
        .await;
    assert_eq!(before.status, StatusCode::OK, "{}", before.text());
    assert_eq!(before.json()["vulnerabilityDatabase"], Value::Null);

    let repository = fixtures::repository(&app.db, "https://git.example/team/shop.git", "shop")
        .await
        .expect("repository");
    let mut dated = evidence();
    dated.tools[1].details = json!({
        "database": {"status": {"built": "2026-05-31T01:31:43Z", "schemaVersion": "v6.0.2"}},
        "databaseGeneration": "1780190000000-0a1b2c3d",
    })
    .as_object()
    .cloned()
    .expect("details");
    app.scanned(repository, &result(Some(dated))).await;

    let after = app
        .call(Method::GET, "/api/v1/transparency", Some(&user), None)
        .await;
    assert_eq!(after.status, StatusCode::OK, "{}", after.text());
    let database = &after.json()["vulnerabilityDatabase"];
    assert_eq!(database["built"], "2026-05-31T01:31:43Z", "{database}");
    assert_eq!(database["grypeVersion"], "1.0.0");
    assert!(database["usedAt"].is_string(), "{database}");
    // Nothing of the scan or its target: the database is the installation's, whoever reads it.
    assert!(!after.text().contains("shop"), "{}", after.text());
}

#[tokio::test]
async fn an_agent_that_reports_no_evidence_is_served_and_its_scan_says_so() {
    let app = App::new("older").await;
    let repository = fixtures::repository(&app.db, "https://git.example/team/shop.git", "shop")
        .await
        .expect("repository");
    let scan = app.scanned(repository, &result(None)).await;
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_scan where id = {scan} and status = 'completed' and {} = 0",
            app.db.engine().flag("evidence_reported")
        ))
        .await,
        1
    );
    let reader = app.signed_in("reader", Role::User).await;
    let provenance = app
        .call(
            Method::GET,
            &format!("/api/v1/scans/{scan}/provenance"),
            Some(&reader),
            None,
        )
        .await
        .json();
    assert_eq!(provenance["reported"], false);
    assert_eq!(provenance["tools"], json!([]));
    assert_eq!(provenance["scannedCommit"], Value::Null);

    // It still downloads, the manifest saying in words that nothing was recorded.
    let reply = app
        .call(
            Method::GET,
            &format!("/api/v1/scans/{scan}/evidence"),
            Some(&reader),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    let files = entries(&reply.bytes);
    let names: Vec<&str> = files.iter().map(|f| f.0.as_str()).collect();
    assert_eq!(
        names,
        [
            "evidence.json",
            "evidence.json.sig",
            "raw/syft.json",
            "VERIFY.txt"
        ]
    );
    let document: Value = serde_json::from_slice(&files[0].1).expect("manifest");
    assert_eq!(document["executor_reported"], false);
    assert!(
        document["statement"]
            .as_str()
            .is_some_and(|s| s.starts_with("The executor that ran this scan reported no evidence"))
    );
}

#[tokio::test]
async fn retention_drops_the_outputs_and_says_when_the_provenance_stays() {
    let app = App::new("retained").await;
    let repository = fixtures::repository(&app.db, "https://git.example/team/shop.git", "shop")
        .await
        .expect("repository");
    let old = app.scanned(repository, &result(Some(evidence()))).await;
    // Bare of any SBOM or CVE list: the kept outputs alone make it a scan the purge reads.
    fixtures::execute(
        &app.db,
        &format!(
            "update t_scan set created_at = '2025-01-01 00:00:00', sbom = null, cves = null where id = {old}"
        ),
    )
    .await
    .expect("aged");
    let newest = app.scanned(repository, &result(Some(evidence()))).await;

    let dropped =
        vectispire_storage::retention::drop_payloads(&app.db, &RetentionPolicy::of(1, 0), now())
            .await
            .expect("retention");
    assert_eq!(dropped, 1);
    assert_eq!(
        fixtures::texts(
            &app.db,
            &format!(
                "select raw_absent_reason from t_scan_evidence where scan_id = {old} and tool <> 'syft' order by id"
            ),
        )
        .await
        .expect("reasons"),
        ["Removed by retention on 2026-06-01."; 3]
    );
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_scan_evidence where scan_id = {old} and raw is not null"
        ))
        .await,
        0
    );
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_scan_evidence where scan_id = {old} and tool = 'syft' and raw_absent_reason = 'Kept as the scan''s SBOM, not stored twice.'"
        ))
        .await,
        1,
        "a reason already there is kept"
    );
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_scan_evidence where scan_id = {newest} and raw is not null"
        ))
        .await,
        3,
        "the kept scan keeps its outputs"
    );
    // A second turn finds nothing left to drop.
    assert_eq!(
        vectispire_storage::retention::drop_payloads(&app.db, &RetentionPolicy::of(1, 0), now())
            .await
            .expect("retention"),
        0
    );

    // The bundle of the purged scan lists no output, each record saying why.
    let admin = app.signed_in("admin", Role::Admin).await;
    let reply = app
        .call(
            Method::GET,
            &format!("/api/v1/scans/{old}/evidence"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    let files = entries(&reply.bytes);
    let names: Vec<&str> = files.iter().map(|f| f.0.as_str()).collect();
    assert_eq!(names, ["evidence.json", "evidence.json.sig", "VERIFY.txt"]);
    let document: Value = serde_json::from_slice(&files[0].1).expect("manifest");
    assert_eq!(
        document["tools"][1]["raw_absent_reason"],
        "Removed by retention on 2026-06-01."
    );
    assert_eq!(
        document["tools"][1]["raw_sha256"],
        sha256_hex(GRYPE.as_bytes()),
        "the digest stays, a statement of what ran"
    );
}

#[tokio::test]
async fn a_single_scanner_s_raw_output_serves_only_visible_scans_to_export_roles() {
    let app = App::new("tool_raw").await;
    let repository = fixtures::repository(&app.db, "https://git.example/team/shop.git", "shop")
        .await
        .expect("repository");
    let scan = app.scanned(repository, &result(Some(evidence()))).await;
    let admin = app.signed_in("admin", Role::Admin).await;
    let auditor = app.signed_in("auditor", Role::Auditor).await;
    let governor = app.signed_in("governor", Role::Superuser).await;

    // ---- Grype raw output: exact bytes, attachment filename, no secrets leaked in gitleaks.
    let reply = app
        .call(
            Method::GET,
            &format!("/api/v1/scans/{scan}/evidence/grype"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    assert_eq!(reply.header("content-type"), "application/json");
    assert_eq!(reply.header("x-content-type-options"), "nosniff");
    assert_eq!(
        reply.header("content-disposition"),
        format!(
            "attachment; filename=\"vectispire-scan-{scan}-grype.json\"; filename*=UTF-8''vectispire-scan-{scan}-grype.json"
        )
    );
    assert_eq!(reply.bytes, GRYPE.as_bytes());

    let gitleaks = app
        .call(
            Method::GET,
            &format!("/api/v1/scans/{scan}/evidence/gitleaks"),
            Some(&auditor),
            None,
        )
        .await;
    assert_eq!(gitleaks.status, StatusCode::OK, "{}", gitleaks.text());
    assert!(!gitleaks.text().contains(SECRET_VALUE));
    assert!(gitleaks.text().contains("github-pat"));

    // Syft is served from t_scan.sbom too.
    let syft = app
        .call(
            Method::GET,
            &format!("/api/v1/scans/{scan}/evidence/syft"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(syft.status, StatusCode::OK, "{}", syft.text());
    assert_eq!(syft.json(), sbom());

    // ---- Absent step (checkov did not run) and unknown tool -> 404, never an empty body.
    let absent_step = app
        .call(
            Method::GET,
            &format!("/api/v1/scans/{scan}/evidence/checkov"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(absent_step.status, StatusCode::NOT_FOUND);
    assert_eq!(
        absent_step.json()["detail"],
        "This scan recorded no run for that scanner."
    );
    let unknown_tool = app
        .call(
            Method::GET,
            &format!("/api/v1/scans/{scan}/evidence/trivy"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(unknown_tool.status, StatusCode::NOT_FOUND);

    // ---- Role & API key scope: governor refused 403 after visibility; read-only API key refused 403; export key 200.
    let refused_governor = app
        .call(
            Method::GET,
            &format!("/api/v1/scans/{scan}/evidence/grype"),
            Some(&governor),
            None,
        )
        .await;
    assert_eq!(refused_governor.status, StatusCode::FORBIDDEN);

    let issue_key = |name: &'static str, scope: &'static str| {
        let app = &app;
        let admin = &admin;
        async move {
            let body = json!({"name": name, "scopes": [scope]});
            let issued = app
                .call(Method::POST, "/api/v1/api-keys", Some(admin), Some(&body))
                .await;
            assert_eq!(issued.status, StatusCode::CREATED, "{}", issued.text());
            issued.json()["secret"].as_str().expect("secret").to_owned()
        }
    };
    let read_key = issue_key("read-raw-key", "read").await;
    assert_eq!(
        app.call(
            Method::GET,
            &format!("/api/v1/scans/{scan}/evidence/grype"),
            Some(&read_key),
            None
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );

    let export_key = issue_key("export-raw-key", "export").await;
    assert_eq!(
        app.call(
            Method::GET,
            &format!("/api/v1/scans/{scan}/evidence/grype"),
            Some(&export_key),
            None
        )
        .await
        .status,
        StatusCode::OK
    );

    // ---- Visibility: hidden scan answers 404, never 403, even to the governor or an export key.
    vectispire_storage::settings::put(&app.db, "target_visibility", "assigned")
        .await
        .expect("restrict");
    let reader = app.signed_in("reader", Role::User).await;
    for (caller, scan_id) in [(&reader, scan), (&governor, 999_999)] {
        let hidden = app
            .call(
                Method::GET,
                &format!("/api/v1/scans/{scan_id}/evidence/grype"),
                Some(caller),
                None,
            )
            .await;
        assert_eq!(
            (hidden.status, hidden.json()["detail"].clone()),
            (StatusCode::NOT_FOUND, json!("Scan not found."))
        );
    }

    // ---- Older scan without evidence -> 404 saying executor reported none.
    let older = app.scanned(repository, &result(None)).await;
    let no_evidence = app
        .call(
            Method::GET,
            &format!("/api/v1/scans/{older}/evidence/grype"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(no_evidence.status, StatusCode::NOT_FOUND);
    assert_eq!(
        no_evidence.json()["detail"],
        "The executor that ran this scan reported no evidence."
    );

    // ---- Tampered digest in storage -> 500, never served.
    fixtures::execute(
        &app.db,
        &format!(
            "update t_scan_evidence set raw_sha256 = '{}' where scan_id = {scan} and tool = 'grype'",
            "0".repeat(64)
        ),
    )
    .await
    .expect("tamper");
    let tampered = app
        .call(
            Method::GET,
            &format!("/api/v1/scans/{scan}/evidence/grype"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(tampered.status, StatusCode::INTERNAL_SERVER_ERROR);

    assert_eq!(
        app.count(
            "select count(*) from t_audit_log where operation_type = 'SCAN_EVIDENCE_EXPORTED'"
        )
        .await,
        4,
        "only the four successful exports are audited"
    );
}

#[tokio::test]
async fn executed_commands_are_recorded_in_the_audit_log_and_provenance() {
    let app = App::new("audit_commands").await;
    let repository = fixtures::repository(&app.db, "https://git.example/team/cmd.git", "cmd")
        .await
        .expect("repository");
    let mut with_commands = evidence();
    let syft_cmd = "docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges --network none -v workspace:/src:ro anchore/syft@sha256:0123 /src";
    let grype_cmd = "docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges --network none -v db:/db:ro anchore/grype@sha256:4567 sbom:/sbom.json";
    with_commands.tools[0]
        .details
        .insert("commandLine".to_owned(), Value::String(syft_cmd.to_owned()));
    with_commands.tools[1].details.insert(
        "commandLine".to_owned(),
        Value::String(grype_cmd.to_owned()),
    );
    let scan = app.scanned(repository, &result(Some(with_commands))).await;
    vectispire_server::relay::relay(&app.state, 20).await;

    let descriptions = fixtures::texts(
        &app.db,
        &format!(
            "select description from t_audit_log where operation_type = 'AGENT_RESULT_SUBMITTED' and resource_id = '{scan}' order by timestamp, id"
        ),
    )
    .await
    .expect("audit");
    assert_eq!(descriptions.len(), 3, "{descriptions:?}");
    assert!(
        descriptions
            .iter()
            .any(|d| d.starts_with("Result accepted from agent \"edge\" at ")),
        "{descriptions:?}"
    );
    assert!(
        descriptions
            .iter()
            .any(|d| d.starts_with(&format!("[syft] {syft_cmd} Delivery ")) && d.ends_with('.')),
        "{descriptions:?}"
    );
    assert!(
        descriptions
            .iter()
            .any(|d| d.starts_with(&format!("[grype] {grype_cmd} Delivery ")) && d.ends_with('.')),
        "{descriptions:?}"
    );

    let admin = app.signed_in("admin", Role::Admin).await;
    let reply = app
        .call(
            Method::GET,
            &format!("/api/v1/scans/{scan}/provenance"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    let provenance = reply.json();
    assert_eq!(provenance["tools"][0]["details"]["commandLine"], syft_cmd);
    assert_eq!(provenance["tools"][1]["details"]["commandLine"], grype_cmd);
}
