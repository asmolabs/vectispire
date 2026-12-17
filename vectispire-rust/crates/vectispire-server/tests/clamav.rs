//! The antivirus on uploads against a real clamd (`VECTISPIRE_TEST_CLAMAV_ADDRESS`, `host:port`;
//! `scripts/test-clamav.sh` starts the pinned `clamav/clamav` image with its signatures, `StreamMaxLength 40M` and
//! `AlertExceedsMax yes`) and a real database (`VECTISPIRE_TEST_DB_URL`). Fails without either: a suite that skips
//! itself reports green having checked nothing.
//!
//! The start's check, the client past clamd's `StreamMaxLength`, and the routes: the EICAR test file refused 422
//! with nothing stored and the refusal audited; a clean file stored; clamd gone after the start, the upload refused
//! 503 with nothing stored. **The EICAR string is assembled at run time** from two halves, so that no source or
//! binary of this repository carries it whole for a workstation's antivirus to quarantine.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::too_many_lines)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine as _;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::time::Duration;
use tower::ServiceExt as _;
use vectispire_domain::role::Role;
use vectispire_kernel::instant::Instant;
use vectispire_server::antivirus::clamd::{Clamd, ClamdError, ClamdSettings, Verdict};
use vectispire_server::antivirus::{self, Antivirus, StartRefused, UploadKind};
use vectispire_server::clock::Clock;
use vectispire_server::outbound::Outbound;
use vectispire_server::{AppState, router};
use vectispire_storage::fixtures::{self, OwnedKey, SourceFixture};
use vectispire_storage::{Database, users};

/// The JVM's checklist workbook (`parity/Checklists.java`), as `tests/checklists.rs` holds it.
const WORKBOOK_BASE64: &str = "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";

const PASSWORD: &str = "a long enough passphrase";
const XLSX: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";

/// The anti-malware industry's test file, which every engine reports and which does nothing. Its second half is
/// written backwards, so that the two literals laid side by side in the binary never spell it.
fn eicar() -> Vec<u8> {
    let mut file = br"X5O!P%@AP[4\PZX54(P^)7CC)7}$".to_vec();
    file.extend(b"*H+H$!ELIF-TSET-SURIVITNA-DRADNATS-RACIE".iter().rev());
    file
}

fn now() -> Instant {
    Instant::utc(2026, 10, 1, 10, 0, 0).expect("instant")
}

fn clamd_address() -> (String, u16) {
    let address = std::env::var("VECTISPIRE_TEST_CLAMAV_ADDRESS").expect(
        "VECTISPIRE_TEST_CLAMAV_ADDRESS is not set: this suite runs against a real clamd (scripts/test-clamav.sh) and fails without one",
    );
    let (host, port) = address.rsplit_once(':').expect("host:port");
    (host.to_owned(), port.parse().expect("a port"))
}

fn settings_at(host: &str, port: u16) -> ClamdSettings {
    ClamdSettings {
        host: host.to_owned(),
        port,
        connect_timeout: Duration::from_secs(5),
        scan_timeout: Duration::from_secs(50),
    }
}

fn settings() -> ClamdSettings {
    let (host, port) = clamd_address();
    settings_at(&host, port)
}

/// A port nothing listens on.
async fn closed_port() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    listener.local_addr().expect("address").port()
}

/// A relay in front of the real clamd, which the test stops: clamd answering at the start, gone afterwards.
struct Relay {
    port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl Relay {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("address").port();
        let (host, clamd_port) = clamd_address();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut inbound, _)) = listener.accept().await else {
                    return;
                };
                let target = format!("{host}:{clamd_port}");
                tokio::spawn(async move {
                    if let Ok(mut outbound) = tokio::net::TcpStream::connect(target).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                });
            }
        });
        Self { port, task }
    }

    /// The listener closed: every later connection is refused.
    async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
    }
}

#[tokio::test]
async fn the_start_pings_clamd_and_streams_the_largest_upload_to_it() {
    let guard = Outbound::unrestricted().guard;
    let started = antivirus::start(Some(settings()), guard.clone())
        .await
        .expect("clamd answers and takes the largest upload whole");
    assert!(started.active());

    // Not configured: off, and nothing asked.
    assert!(matches!(
        antivirus::start(None, guard.clone()).await,
        Ok(Antivirus::Off)
    ));

    // Configured and absent: the start stops, naming the variable.
    let absent = antivirus::start(
        Some(settings_at("127.0.0.1", closed_port().await)),
        guard.clone(),
    )
    .await
    .expect_err("nothing listens");
    assert!(matches!(
        absent,
        StartRefused::Unanswered(ClamdError::Unreachable { .. })
    ));
    assert!(
        absent.to_string().contains("VECTISPIRE_CLAMAV_ADDRESS"),
        "{absent}"
    );

    // A clamd whose StreamMaxLength (40M here) is below an upload Vectispire accepts stops the start too, naming
    // what to raise: 48 MiB stands for a ceiling raised past it.
    let clamd = Clamd::new(settings(), guard);
    let refused = antivirus::verify(&clamd, 48 * 1024 * 1024, UploadKind::RuleSet.route())
        .await
        .expect_err("past StreamMaxLength");
    assert!(
        matches!(&refused, StartRefused::StreamTooShort { bytes, .. } if *bytes == 48 * 1024 * 1024),
        "{refused}"
    );
    assert!(refused.to_string().contains("StreamMaxLength"), "{refused}");
}

#[tokio::test]
async fn the_client_reads_clamd_s_verdicts_and_its_stream_limit() {
    let clamd = Clamd::new(settings(), Outbound::unrestricted().guard);
    clamd.ping().await.expect("PONG");
    assert_eq!(
        clamd.scan(&[b"a perfectly ordinary file"]).await,
        Ok(Verdict::Clean)
    );
    let found = clamd.scan(&[&eicar()]).await.expect("a verdict");
    let Verdict::Infected(signature) = found else {
        panic!("EICAR not found: {found:?}");
    };
    assert!(signature.as_str().contains("Eicar"), "{signature}");
    // The file split across parts and chunks is still one stream.
    let file = eicar();
    let (head, tail) = file.split_at(20);
    assert!(matches!(
        clamd.scan(&[head, b"", tail]).await,
        Ok(Verdict::Infected(_))
    ));
    // Past StreamMaxLength: clamd's refusal, never a verdict.
    let long = vec![0_u8; 41 * 1024 * 1024];
    assert!(matches!(
        clamd.scan(&[&long]).await,
        Err(ClamdError::StreamTooLong { .. })
    ));
}

struct Reply {
    status: StatusCode,
    body: Value,
}

/// Two CISOs: the one who uploads, and the one who publishes what the first imported (four-eyes). No administrator,
/// whose session would owe its second factor first.
struct App {
    router: Router,
    db: Database,
    lead: String,
    ciso: String,
}

impl App {
    async fn new(name: &str, antivirus: Antivirus) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL").expect(
            "VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one",
        );
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_clamav_{name}"))
            .await
            .expect("a fresh database");
        let key = vectispire_crypto::EncryptionKey::derive(
            &base64::engine::general_purpose::STANDARD.encode([1_u8; 32]),
        )
        .expect("key");
        let state = AppState::builder(db.clone(), Clock::fixed(now()), vec![key])
            .antivirus(antivirus)
            .build()
            .expect("state");
        let router =
            router(state, None).layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        for (account, role) in [("lead", Role::Ciso), ("ciso", Role::Ciso)] {
            users::insert(&db, account, None, role, &hash, false, now())
                .await
                .expect("account");
        }
        let mut app = Self {
            router,
            db,
            lead: String::new(),
            ciso: String::new(),
        };
        app.lead = app.login("lead").await;
        app.ciso = app.login("ciso").await;
        app
    }

    async fn login(&self, name: &str) -> String {
        let reply = self
            .send(
                Method::POST,
                "/api/v1/auth/login",
                None,
                Some((
                    "application/json",
                    json!({"username": name, "password": PASSWORD})
                        .to_string()
                        .into_bytes(),
                )),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        // Every role but a plain account's acts only on a session that proved a second factor (ASVS V6.3.3).
        fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        reply.body["token"].as_str().expect("token").to_owned()
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<(&str, Vec<u8>)>,
    ) -> Reply {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = match body {
            Some((kind, bytes)) => request
                .header(header::CONTENT_TYPE, kind)
                .body(Body::from(bytes)),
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
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        Reply {
            status,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }
    }

    async fn call(&self, method: Method, path: &str, token: &str, body: Value) -> Reply {
        self.send(
            method,
            path,
            Some(token),
            Some(("application/json", body.to_string().into_bytes())),
        )
        .await
    }

    async fn count(&self, sql: &str) -> i64 {
        fixtures::scalar(&self.db, sql).await.expect("count")
    }

    /// A published template, a project, and its checklist opened: the line a proof is attached to.
    async fn proof_route(&self) -> String {
        let workbook = base64::engine::general_purpose::STANDARD
            .decode(WORKBOOK_BASE64)
            .expect("base64");
        let imported = self
            .send(
                Method::POST,
                "/api/v1/checklist-templates/release/versions?name=Release",
                Some(&self.lead),
                Some((XLSX, workbook)),
            )
            .await;
        assert_eq!(imported.status, StatusCode::CREATED, "{}", imported.body);
        let layout = json!({
            "sheet": "Checklist",
            "columns": {"domain": "A", "objective": "B", "control": "C", "contact": "D", "kpi": "E", "answer": "F", "comment": "G"},
            "firstItemRow": 7,
            "lastItemRow": 11,
            "header": {"date": {"label": "A2", "value": "B2"}, "product": {"label": "A3", "value": "B3"}},
            "answers": {"yes": "Done", "no": "Not done"}
        });
        let confirmed = self
            .call(
                Method::PUT,
                "/api/v1/checklist-templates/release/versions/1/layout?revision=1",
                &self.lead,
                layout,
            )
            .await;
        assert_eq!(confirmed.status, StatusCode::OK, "{}", confirmed.body);
        let published = self
            .call(
                Method::POST,
                "/api/v1/checklist-templates/release/versions/1/publish",
                &self.ciso,
                json!({"revision": 2}),
            )
            .await;
        assert_eq!(published.status, StatusCode::OK, "{}", published.body);
        let project = fixtures::project(&self.db, "Ledger", now())
            .await
            .expect("project");
        let repository = fixtures::repository(&self.db, "https://git.example/ledger.git", "ledger")
            .await
            .expect("repository");
        fixtures::file_in_project(&self.db, true, repository, project)
            .await
            .expect("filed");
        let base = format!("/api/v1/projects/{project}/checklists");
        let opened = self
            .call(
                Method::POST,
                &base,
                &self.lead,
                json!({"template": "release", "version": 1}),
            )
            .await;
        assert_eq!(opened.status, StatusCode::CREATED, "{}", opened.body);
        let item = opened.body["lines"][0]["itemId"].as_i64().expect("item");
        format!("{base}/1/items/{item}/evidence/files?performedOn=2026-09-29&edition=1")
    }

    async fn proof(&self, route: &str, name: &str, content: Vec<u8>) -> Reply {
        self.send(
            Method::POST,
            &format!("{route}&name={name}"),
            Some(&self.lead),
            Some(("application/octet-stream", content)),
        )
        .await
    }

    async fn stored_proofs(&self) -> (i64, i64) {
        (
            self.count("select count(*) from t_checklist_file").await,
            self.count("select count(*) from t_checklist_evidence")
                .await,
        )
    }
}

#[tokio::test]
async fn an_infected_proof_is_refused_audited_and_never_stored_and_a_clean_one_is() {
    let antivirus = antivirus::start(Some(settings()), Outbound::unrestricted().guard)
        .await
        .expect("clamd");
    let app = App::new("proofs", antivirus).await;
    let route = app.proof_route().await;

    let infected = app.proof(&route, "notes.txt", eicar()).await;
    assert_eq!(
        infected.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        infected.body
    );
    assert_eq!(infected.body["code"], "upload-infected");
    let signature = infected.body["signature"]
        .as_str()
        .expect("the signature named");
    assert!(signature.contains("Eicar"), "{signature}");
    assert!(
        infected.body["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("nothing was stored"),
        "{}",
        infected.body
    );
    assert_eq!(
        app.stored_proofs().await,
        (0, 0),
        "an infected proof is never stored"
    );
    let audited = app
        .count("select count(*) from t_audit_log where operation_type = 'UPLOAD_INFECTED' and user_id = 'lead' and description like '%checklist proof \"notes.txt\"%Eicar%Nothing was stored.'")
        .await;
    assert_eq!(
        audited, 1,
        "the refusal is audited in the uploader's name, with the file and the signature"
    );

    let clean = app
        .proof(
            &route,
            "notes.txt",
            b"the penetration test's report".to_vec(),
        )
        .await;
    assert_eq!(clean.status, StatusCode::CREATED, "{}", clean.body);
    assert_eq!(app.stored_proofs().await, (1, 1));
}

#[tokio::test]
async fn every_other_upload_is_scanned_before_it_is_read() {
    let antivirus = antivirus::start(Some(settings()), Outbound::unrestricted().guard)
        .await
        .expect("clamd");
    let app = App::new("uploads", antivirus).await;

    // The workbook: refused as infected, not as "not an .xlsx" — scanned before the reader sees it.
    let workbook = app
        .send(
            Method::POST,
            "/api/v1/checklist-templates/release/versions?name=Release",
            Some(&app.lead),
            Some((XLSX, eicar())),
        )
        .await;
    assert_eq!(
        (workbook.status, workbook.body["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("upload-infected")),
        "{}",
        workbook.body
    );
    assert_eq!(
        app.count("select count(*) from t_checklist_template_version")
            .await,
        0
    );

    // A rule set: each file's content is scanned on its own — the second file's, though the first is clean and EICAR
    // is only recognised at a file's start.
    let rules = String::from_utf8(eicar()).expect("ascii");
    let rule_set = app
        .call(
            Method::POST,
            "/api/v1/rule-sets",
            &app.lead,
            json!({"name": "house rules", "files": [
                {"name": "a.yaml", "content": "rules: []\n"},
                {"name": "b.yaml", "content": rules}
            ]}),
        )
        .await;
    assert_eq!(
        (rule_set.status, rule_set.body["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("upload-infected")),
        "{}",
        rule_set.body
    );
    assert_eq!(
        app.count("select count(*) from t_semgrep_rule_set").await,
        0
    );

    // A VEX document, read and discarded at once, is scanned all the same.
    let vex = app
        .send(
            Method::POST,
            "/api/v1/vex/ingest",
            Some(&app.ciso),
            Some(("application/json", eicar())),
        )
        .await;
    assert_eq!(
        (vex.status, vex.body["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("upload-infected")),
        "{}",
        vex.body
    );
    assert_eq!(
        app.count("select count(*) from t_audit_log where operation_type = 'UPLOAD_INFECTED'")
            .await,
        3
    );
    let named = app
        .count("select count(*) from t_audit_log where operation_type = 'UPLOAD_INFECTED' and description like 'A file \"b.yaml\" of a rule set,%'")
        .await;
    assert_eq!(named, 1, "the rule set's refusal names the file");

    // And a clean rule set goes through.
    let clean = app
        .call(
            Method::POST,
            "/api/v1/rule-sets",
            &app.lead,
            json!({"name": "house rules", "files": [{"name": "a.yaml", "content": "rules: []\n"}]}),
        )
        .await;
    assert_eq!(clean.status, StatusCode::CREATED, "{}", clean.body);
}

#[tokio::test]
async fn clamd_gone_after_the_start_refuses_the_upload_and_stores_nothing() {
    let relay = Relay::start().await;
    let antivirus = antivirus::start(
        Some(settings_at("127.0.0.1", relay.port)),
        Outbound::unrestricted().guard,
    )
    .await
    .expect("clamd answers through the relay at the start");
    let app = App::new("unavailable", antivirus).await;
    let route = app.proof_route().await;
    relay.stop().await;

    let refused = app
        .proof(
            &route,
            "notes.txt",
            b"the penetration test's report".to_vec(),
        )
        .await;
    assert_eq!(
        refused.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        refused.body
    );
    assert_eq!(refused.body["code"], "antivirus-unavailable");
    assert!(
        refused.body["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("ClamAV"),
        "the problem names the antivirus: {}",
        refused.body
    );
    assert!(
        !refused.body.to_string().contains("127.0.0.1"),
        "clamd's address stays in the log: {}",
        refused.body
    );
    assert_eq!(
        app.stored_proofs().await,
        (0, 0),
        "nothing accepted unscanned"
    );
    assert_eq!(
        app.count("select count(*) from t_audit_log where operation_type = 'UPLOAD_INFECTED'")
            .await,
        0
    );
}

#[tokio::test]
async fn an_import_is_scanned_once_its_key_is_admitted_and_before_it_is_read() {
    let antivirus = antivirus::start(Some(settings()), Outbound::unrestricted().guard)
        .await
        .expect("clamd");
    let app = App::new("imports", antivirus).await;
    let owner = app
        .count("select id from t_user where username = 'lead'")
        .await;
    let project = fixtures::project(&app.db, "payments", now())
        .await
        .expect("project");
    let repository = fixtures::repository(&app.db, "https://example.invalid/r.git", "")
        .await
        .expect("repository");
    fixtures::file_in_project(&app.db, true, repository, project)
        .await
        .expect("filed");
    let secret = format!("zsk_{:x<43}", "team-ci");
    let id = uuid::Uuid::new_v4().to_string();
    fixtures::owned_key(
        &app.db,
        &OwnedKey {
            id: &id,
            name: "team-ci",
            prefix: &secret[..12],
            hash: &vectispire_crypto::hash_password_with(&secret, 64, 1, 1).expect("hash"),
            scopes: "sarif_import",
            owner: Some(owner),
            target: None,
            expires_at: None,
        },
        now(),
    )
    .await
    .expect("key");
    fixtures::sarif_source(
        &app.db,
        &SourceFixture {
            slug: "team-ci",
            api_key_id: &id,
            project: Some(project),
            repository: None,
            tools: "semgrep oss",
            kinds: "sarif",
            enabled: true,
        },
        now(),
    )
    .await
    .expect("source");
    let route = format!("/api/v1/repositories/{repository}/sarif-imports");

    // Not admitted: the key's refusal, before anything is sent to clamd.
    let session = app
        .send(
            Method::POST,
            &route,
            Some(&app.lead),
            Some(("application/sarif+json", eicar())),
        )
        .await;
    assert_eq!(session.status, StatusCode::FORBIDDEN, "{}", session.body);

    // Admitted: refused as infected, not as unreadable SARIF — scanned before the reader.
    let infected = app
        .send(
            Method::POST,
            &route,
            Some(&secret),
            Some(("application/sarif+json", eicar())),
        )
        .await;
    assert_eq!(
        (infected.status, infected.body["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("upload-infected")),
        "{}",
        infected.body
    );
    assert_eq!(app.count("select count(*) from t_sarif_import").await, 0);
    let audited = app
        .count(&format!(
            "select count(*) from t_audit_log where operation_type = 'UPLOAD_INFECTED' and resource_id = '{repository}' and description like 'A SARIF report,%'"
        ))
        .await;
    assert_eq!(audited, 1);
}
