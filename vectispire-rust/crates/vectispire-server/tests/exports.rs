//! The exports and the gate's register against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or
//! PostgreSQL): SARIF, CSV, CSAF and OpenVEX of a target, CSAF, OpenVEX and CycloneDX of a scan, of the
//! estate and of a project, and `GET /gate/verdicts` — by a session and by an integration API key. Java's
//! `ExportsTest`, `CsafRoutesTest`, `VexRoutesTest`, `CycloneDxRoutesTest`, `DocumentVersionRoutesTest`,
//! `VisibilityRoutesTest`, `ProjectAggregatesRoutesTest`, `GateVerdictsWithoutTargetRoutesTest`,
//! `GateRegisterNamesRoutesTest` and `ErrorResponsesTest`, carried. Fails without the URL: a suite that
//! skips itself reports green having checked nothing.

#![expect(clippy::expect_used, clippy::too_many_lines, clippy::indexing_slicing)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::SocketAddr;
use tower::ServiceExt as _;
use vectispire_domain::role::Role;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_server::clock::Clock;
use vectispire_server::state::Scanning;
use vectispire_server::{AppState, router};
use vectispire_storage::fixtures::{self, BacklogIssue, HistoryScan, OwnedKey, VerdictFixture};
use vectispire_storage::{Database, settings, users};

const PASSWORD: &str = "a long enough passphrase";
const PUBLIC_URL: &str = "https://vectispire.example";
const VERSION: &str = env!("CARGO_PKG_VERSION");

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

fn days_ago(days: i64) -> Instant {
    now() - Duration::days(days)
}

struct App {
    router: Router,
    db: Database,
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
    text: String,
}

impl Reply {
    fn header(&self, name: header::HeaderName) -> &str {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    }

    fn detail(&self) -> &str {
        self.body["detail"].as_str().unwrap_or_default()
    }
}

impl App {
    async fn new(name: &str) -> Self {
        Self::with_public_url(name, None).await
    }

    async fn with_public_url(name: &str, public_url: Option<&str>) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_exports_{name}"))
            .await
            .expect("a fresh database");
        let state = AppState::builder(db.clone(), Clock::fixed(now()), Vec::new())
            .scanning(Scanning {
                image_platform: None,
                public_url: public_url.map(str::to_owned),
            })
            .build()
            .expect("state");
        let router =
            router(state, None).layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        Self { router, db }
    }

    async fn account(&self, name: &str, role: Role) -> i64 {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        users::insert(&self.db, name, None, role, &hash, false, now())
            .await
            .expect("account")
    }

    async fn request(&self, method: Method, path: &str, token: &str, body: Option<Value>) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"));
        if body.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        let response = self
            .router
            .clone()
            .oneshot(
                request
                    .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
                    .expect("request"),
            )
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

    async fn get(&self, path: &str, token: &str) -> Reply {
        self.request(Method::GET, path, token, None).await
    }

    async fn token(&self, name: &str) -> String {
        let response = self
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/auth/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"username": name, "password": PASSWORD}).to_string(),
                    ))
                    .expect("request"),
            )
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

    async fn admin(&self) -> String {
        self.account("admin", Role::Admin).await;
        self.token("admin").await
    }

    /// A user granted `repositories`, with visibility restricted to grants; its token.
    async fn reader_of(&self, name: &str, repositories: &[i64], containers: &[i64]) -> String {
        settings::put(&self.db, "target_visibility", "assigned")
            .await
            .expect("restrict");
        let user = self.account(name, Role::User).await;
        for id in repositories {
            fixtures::grant(&self.db, Some(user), None, "repository", *id)
                .await
                .expect("grant");
        }
        for id in containers {
            fixtures::grant(&self.db, Some(user), None, "container", *id)
                .await
                .expect("grant");
        }
        self.token(name).await
    }

    async fn key(&self, name: &str, owner: i64, scopes: &str) -> String {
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
                owner: Some(owner),
                target: None,
                expires_at: None,
            },
            now(),
        )
        .await
        .expect("key");
        secret
    }

    /// A key whose owner's estate is narrowed to one target.
    async fn restricted_key(
        &self,
        name: &str,
        owner: i64,
        scopes: &str,
        target: (&str, i64),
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
                owner: Some(owner),
                target: Some(target),
                expires_at: None,
            },
            now(),
        )
        .await
        .expect("key");
        secret
    }

    async fn repository(&self, name: &str) -> i64 {
        fixtures::repository(
            &self.db,
            &format!("https://example.invalid/{name}.git"),
            name,
        )
        .await
        .expect("repository")
    }

    async fn container(&self, image: &str) -> i64 {
        fixtures::container(&self.db, image, "1.0")
            .await
            .expect("container")
    }

    async fn issue(&self, issue: BacklogIssue<'_>) -> i64 {
        fixtures::backlog_issue(&self.db, &issue)
            .await
            .expect("issue")
    }

    /// Columns the backlog fixture leaves empty, as SQL assignments of literals.
    async fn update_issue(&self, id: i64, assignments: &str) {
        fixtures::execute(
            &self.db,
            &format!("update t_issue set {assignments} where id = {id}"),
        )
        .await
        .expect("update");
    }

    async fn scan(&self, repository: Option<i64>, container: Option<i64>, status: &str) -> i64 {
        fixtures::history_scan(
            &self.db,
            &HistoryScan {
                repository,
                container,
                status,
                created_at: days_ago(2),
                sbom: None,
                examined_types: None,
                plugin_steps: None,
                version: None,
                detected_languages: None,
            },
        )
        .await
        .expect("scan")
    }

    async fn sql(&self, statement: &str) {
        fixtures::execute(&self.db, statement).await.expect("sql");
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
        first_seen_at: days_ago(10),
        last_seen_at: days_ago(1),
        resolved_at: None,
    }
}

const TARGET_ROUTES: [&str; 7] = [
    "issues.sarif",
    "issues.csv",
    "issues.csaf.json",
    "vex",
    "posture.pdf",
    // Rust's own complete exports, refused exactly as the documents pipelines read.
    "issues-complete.csv",
    "issues-report.pdf",
];

// ---- a target's documents ---------------------------------------------------------------------

#[tokio::test]
async fn a_target_s_four_documents_with_java_s_headers_and_bytes() {
    let app = App::with_public_url("target", Some(PUBLIC_URL)).await;
    let admin = app.admin().await;
    let repo = app.repository("corp/backend").await;

    let log4j = app
        .issue(BacklogIssue {
            severity: Some("critical"),
            package_name: Some("org.apache.logging.log4j:log4j-core"),
            kev: true,
            direct: Some(false),
            epss: Some(0.00043),
            file_path: Some("pom.xml"),
            ..issue_on(repo, "CVE-2021-44228")
        })
        .await;
    app.update_issue(
        log4j,
        "package_version = '2.14.1', purl = 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', cvss_score = 10.0,
         line = 42, fix_state = 'fixed', fix_versions = '2.17.1', triage_status = 'not_affected',
         triage_justification = 'vulnerable_code_not_in_execute_path', triage_comment = 'JNDI disabled',
         triaged_by = 'alice', times_seen = 4",
    )
    .await;
    fixtures::set_instant(&app.db, "t_issue", "triaged_at", log4j, Some(days_ago(3)))
        .await
        .expect("triaged");
    fixtures::set_instant(
        &app.db,
        "t_issue",
        "triage_expires_at",
        log4j,
        Some(now() + Duration::days(30)),
    )
    .await
    .expect("expiry");
    // A package whose name a spreadsheet would execute — chosen by whoever can commit to the target.
    let secret = app
        .issue(BacklogIssue {
            kind: "secret",
            severity: Some("medium"),
            package_name: Some("=HYPERLINK(\"http://x\",\"y\")"),
            file_path: Some("src/config.js"),
            ..issue_on(repo, "aws-access-key")
        })
        .await;
    let resolved = app
        .issue(BacklogIssue {
            state: "resolved",
            resolved_at: Some(days_ago(1)),
            ..issue_on(repo, "CVE-2020-0001")
        })
        .await;
    // Another target's issue is in none of them.
    let other = app.repository("corp/other").await;
    app.issue(issue_on(other, "CVE-2099-0001")).await;

    // SARIF: the open issues, the triaged one suppressed, the resolved one left out.
    let sarif = app
        .get(
            &format!("/api/v1/targets/repository/{repo}/issues.sarif"),
            &admin,
        )
        .await;
    assert_eq!(sarif.status, StatusCode::OK, "{}", sarif.text);
    assert_eq!(sarif.header(header::CONTENT_TYPE), "application/sarif+json");
    assert_eq!(
        sarif.header(header::CONTENT_DISPOSITION),
        format!("attachment; filename=\"vectispire-repository-{repo}.sarif\"")
    );
    let run = &sarif.body["runs"][0];
    assert_eq!(run["tool"]["driver"]["version"], VERSION);
    assert_eq!(run["tool"]["driver"]["informationUri"], PUBLIC_URL);
    assert_eq!(run["properties"]["target"], "corp/backend");
    let results = run["results"].as_array().expect("results");
    assert_eq!(results.len(), 2, "the resolved issue is left out");
    assert_eq!(results[0]["properties"]["vectispireIssueId"], log4j);
    assert_eq!(
        results[0]["suppressions"][0]["justification"],
        "not_affected — vulnerable_code_not_in_execute_path — JNDI disabled — decided by alice — to review on 2026-07-01"
    );
    assert_eq!(
        results[0]["message"]["text"],
        "org.apache.logging.log4j:log4j-core 2.14.1 — CVE-2021-44228 — fixed in 2.17.1 — known active exploitation (CISA KEV) — transitive dependency"
    );
    assert_eq!(
        results[0]["partialFingerprints"]["vectispireIssueFingerprint"],
        "CVE-2021-44228"
    );
    assert!(results[1].get("suppressions").is_none());
    assert!(!sarif.text.contains("CVE-2099-0001") && !sarif.text.contains("CVE-2020-0001"));

    // CSV: every issue, the formula disarmed inside its quotes, rows in CRLF.
    let csv = app
        .get(
            &format!("/api/v1/targets/repository/{repo}/issues.csv"),
            &admin,
        )
        .await;
    assert_eq!(csv.status, StatusCode::OK);
    assert_eq!(csv.header(header::CONTENT_TYPE), "text/csv;charset=utf-8");
    assert_eq!(
        csv.header(header::CONTENT_DISPOSITION),
        format!("attachment; filename=\"vectispire-repository-{repo}.csv\"")
    );
    let expected = format!(
        "id,type,identifier,severity,cvss_score,epss_score,is_kev,package_name,package_version,purl,dependency,file_path,line,fix_state,fix_versions,state,triage_status,triage_justification,triaged_by,triaged_at,triage_expires_at,first_seen_at,last_seen_at,times_seen,link\r\n\
         {log4j},vulnerability,CVE-2021-44228,critical,10,4.3E-4,true,org.apache.logging.log4j:log4j-core,2.14.1,pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1,transitive,pom.xml,42,fixed,2.17.1,open,not_affected,vulnerable_code_not_in_execute_path,alice,2026-05-29T12:00:00.000Z,2026-07-01T12:00:00.000Z,2026-05-22T12:00:00.000Z,2026-05-31T12:00:00.000Z,4,\r\n\
         {secret},secret,aws-access-key,medium,,,false,\"'=HYPERLINK(\"\"http://x\"\",\"\"y\"\")\",,,,src/config.js,,unknown,,open,under_review,,,,,2026-05-22T12:00:00.000Z,2026-05-31T12:00:00.000Z,1,\r\n\
         {resolved},vulnerability,CVE-2020-0001,high,,,false,,,,,,,unknown,,resolved,under_review,,,,,2026-05-22T12:00:00.000Z,2026-05-31T12:00:00.000Z,1,\r\n"
    );
    assert_eq!(csv.text, expected);
    // `state` narrows to one state; `all`, blank and absent read every one.
    let open = app
        .get(
            &format!("/api/v1/targets/repository/{repo}/issues.csv?state=open"),
            &admin,
        )
        .await;
    assert_eq!(open.text.lines().count(), 3);
    for every in ["all", "", "%20"] {
        let all = app
            .get(
                &format!("/api/v1/targets/repository/{repo}/issues.csv?state={every}"),
                &admin,
            )
            .await;
        assert_eq!(all.text.lines().count(), 4, "state={every:?}");
    }

    // CSAF: the publisher the caller names, the namespace the installation states.
    let csaf = app
        .get(
            &format!("/api/v1/targets/repository/{repo}/issues.csaf.json?author=Security%20Team"),
            &admin,
        )
        .await;
    assert_eq!(csaf.status, StatusCode::OK);
    assert_eq!(
        csaf.header(header::CONTENT_TYPE),
        "application/vnd.oasis.csaf+json;version=2.0"
    );
    assert_eq!(
        csaf.header(header::CONTENT_DISPOSITION),
        format!("attachment; filename=\"vectispire-repository-{repo}.csaf.json\"")
    );
    let document = &csaf.body["document"];
    assert_eq!(document["publisher"]["name"], "Security Team");
    assert_eq!(document["publisher"]["namespace"], PUBLIC_URL);
    // `Math.abs("corp/backend".hashCode())`, as the JVM computed it (parity/Exports.java).
    assert_eq!(
        document["tracking"]["id"],
        format!(
            "CSAF-{}-757508399",
            now().offset_date_time().unix_timestamp()
        )
    );
    assert_eq!(
        document["tracking"]["generator"]["engine"]["version"],
        VERSION
    );
    assert_eq!(
        document["tracking"]["current_release_date"],
        "2026-06-01T12:00:00Z"
    );
    assert_eq!(
        csaf.body["vulnerabilities"].as_array().map(Vec::len),
        Some(3)
    );
    assert_eq!(
        csaf.body["vulnerabilities"][0]["product_status"]["known_not_affected"][0],
        "CSAFPID-0001"
    );
    // The configured author when none is named.
    let unnamed = app
        .get(
            &format!("/api/v1/targets/repository/{repo}/issues.csaf.json"),
            &admin,
        )
        .await;
    assert_eq!(unnamed.body["document"]["publisher"]["name"], "Vectispire");

    // OpenVEX: a statement per identified vulnerability, dated by its decision.
    let vex = app
        .get(
            &format!("/api/v1/targets/repository/{repo}/vex?author=%20"),
            &admin,
        )
        .await;
    assert_eq!(vex.status, StatusCode::OK);
    assert_eq!(vex.header(header::CONTENT_TYPE), "application/json");
    assert_eq!(
        vex.header(header::CONTENT_DISPOSITION),
        format!("attachment; filename=\"vectispire-repository-{repo}.openvex.json\"")
    );
    assert_eq!(
        vex.body["@id"],
        format!("{PUBLIC_URL}/vex/repository/{repo}")
    );
    assert_eq!(
        vex.body["author"], "Vectispire",
        "a blank author is the configured one"
    );
    assert_eq!(vex.body["role"], Value::Null);
    assert!(vex.text.contains("\"role\":null"));
    let statements = vex.body["statements"].as_array().expect("statements");
    assert_eq!(statements.len(), 2, "the secret makes no statement");
    assert_eq!(statements[0]["status"], "not_affected");
    assert_eq!(
        statements[0]["justification"],
        "vulnerable_code_not_in_execute_path"
    );
    assert_eq!(statements[0]["timestamp"], "2026-05-29T12:00:00Z");
    assert_eq!(statements[0]["products"][0]["@id"], "corp/backend");
    assert_eq!(statements[1]["status"], "fixed");

    // No public URL: the document's identifier is a URN.
    let plain = App::new("target_urn").await;
    let token = plain.admin().await;
    let repo = plain.repository("r").await;
    let vex = plain
        .get(&format!("/api/v1/targets/repository/{repo}/vex"), &token)
        .await;
    assert_eq!(
        vex.body["@id"],
        format!("urn:vectispire/vex/repository/{repo}")
    );
    let sarif = plain
        .get(
            &format!("/api/v1/targets/repository/{repo}/issues.sarif"),
            &token,
        )
        .await;
    assert!(
        sarif.body["runs"][0]["tool"]["driver"]
            .get("informationUri")
            .is_none()
    );
    assert_eq!(sarif.body["runs"][0]["results"], json!([]));
}

#[tokio::test]
async fn a_hidden_target_is_not_found_and_a_malformed_one_a_bad_request() {
    let app = App::new("hidden").await;
    let admin = app.admin().await;
    let mine = app.repository("mine").await;
    let theirs = app.repository("theirs").await;
    let image = app.container("team/ledger").await;
    app.issue(issue_on(theirs, "CVE-2026-2")).await;
    let reader = app.reader_of("reader", &[mine], &[]).await;

    // 403 would answer the question the probe asks — whether that repository exists.
    for route in TARGET_ROUTES {
        for id in [theirs, 987_654] {
            let refused = app
                .get(&format!("/api/v1/targets/repository/{id}/{route}"), &reader)
                .await;
            assert_eq!(
                (
                    refused.status,
                    refused.detail(),
                    refused.body["code"].as_str()
                ),
                (
                    StatusCode::NOT_FOUND,
                    "Target not found.",
                    Some("not-found")
                ),
                "{route} {id}"
            );
        }
        let image_refused = app
            .get(
                &format!("/api/v1/targets/container/{image}/{route}"),
                &reader,
            )
            .await;
        assert_eq!(image_refused.status, StatusCode::NOT_FOUND);
        assert_eq!(
            app.get(
                &format!("/api/v1/targets/repository/{mine}/{route}"),
                &reader
            )
            .await
            .status,
            StatusCode::OK,
            "{route}: the guard must not narrow what the reader was given"
        );
        // Whoever sees everything is told the target does not exist, in Java's words.
        let absent = app
            .get(&format!("/api/v1/targets/container/987654/{route}"), &admin)
            .await;
        assert_eq!(
            (absent.status, absent.detail()),
            (StatusCode::NOT_FOUND, "No container with id 987654.")
        );
        let kind = app
            .get(&format!("/api/v1/targets/nonsense/1/{route}"), &admin)
            .await;
        assert_eq!(
            (kind.status, kind.detail()),
            (
                StatusCode::BAD_REQUEST,
                "Unknown target kind: nonsense. Expected \"repository\" or \"container\"."
            )
        );
        // The id is converted before the kind is read, as Spring resolves the arguments in order.
        let id = app
            .get(&format!("/api/v1/targets/nonsense/x1/{route}"), &admin)
            .await;
        assert_eq!(
            (id.status, id.detail()),
            (
                StatusCode::BAD_REQUEST,
                "Failed to convert 'id' with value: 'x1'"
            )
        );
    }
}

#[tokio::test]
async fn an_export_key_reads_the_documents_and_a_read_key_the_register() {
    let app = App::new("scopes").await;
    let owner = app.account("ci-owner", Role::Admin).await;
    let repo = app.repository("r").await;
    let scan = app.scan(Some(repo), None, "completed").await;
    let exporting = app.key("exporter", owner, "export").await;
    let reading = app.key("reader", owner, "read").await;

    let documents = [
        format!("/api/v1/targets/repository/{repo}/issues.sarif"),
        format!("/api/v1/targets/repository/{repo}/issues.csv"),
        format!("/api/v1/targets/repository/{repo}/issues.csaf.json"),
        format!("/api/v1/targets/repository/{repo}/vex"),
        format!("/api/v1/targets/repository/{repo}/posture.pdf"),
        format!("/api/v1/csaf/scans/{scan}/csaf.json"),
        "/api/v1/csaf/aggregate.json".to_owned(),
        format!("/api/v1/vex/scans/{scan}/openvex.json"),
        "/api/v1/vex/aggregate.json".to_owned(),
        format!("/api/v1/cyclonedx/scans/{scan}/cyclonedx-vex.json"),
        "/api/v1/cyclonedx/aggregate.json".to_owned(),
    ];
    for route in &documents {
        assert_eq!(
            app.get(route, &exporting).await.status,
            StatusCode::OK,
            "{route}"
        );
        let refused = app.get(route, &reading).await;
        assert_eq!(
            (
                refused.status,
                refused.body["code"].as_str(),
                refused.detail()
            ),
            (
                StatusCode::FORBIDDEN,
                Some("credential-not-accepted"),
                "This API key lacks the export scope."
            ),
            "{route}"
        );
    }
    assert_eq!(
        app.get("/api/v1/gate/verdicts", &reading).await.status,
        StatusCode::OK
    );
    let refused = app.get("/api/v1/gate/verdicts", &exporting).await;
    assert_eq!(
        (refused.status, refused.detail()),
        (StatusCode::FORBIDDEN, "This API key lacks the read scope.")
    );
}

// ---- a scan's documents -------------------------------------------------------------------------

#[tokio::test]
async fn a_scan_s_csaf_openvex_and_cyclonedx() {
    let app = App::new("scan").await;
    let admin = app.admin().await;
    let repo = app.repository("corp/auth-service").await;
    let scan = app.scan(Some(repo), None, "completed").await;
    app.sql(&format!(
        "insert into t_finding (scan_id, type, severity, identifier, package_name, package_version, purl, source, is_kev, cvss_score, created_at)
         values ({scan}, 'sca', 'HIGH', 'CVE-2023-44487', 'io.netty/netty-codec-http2', '4.1.99.Final',
                 'pkg:maven/io.netty/netty-codec-http2@4.1.99.Final', 'trivy', false, 7.5, '2026-05-30 12:00:00'),
                ({scan}, 'sca', 'low', 'GHSA-xxxx', 'left-pad', '1.0', null, 'trivy', false, null, '2026-05-30 12:00:00'),
                ({scan}, 'sca', null, 'cve-2024-0002', null, null, null, 'trivy', false, null, '2026-05-30 12:00:00')"
    ))
    .await;
    // A column nothing computes, set behind the back: a document must not state it as a call graph.
    app.sql("update t_finding set reachability = 'UNREACHABLE'")
        .await;
    // The triage of the scan's target answers the first CVE; the second has none.
    let issue = app.issue(issue_on(repo, "CVE-2023-44487")).await;
    app.update_issue(
        issue,
        "triage_status = 'not_affected', triage_justification = 'vulnerable_code_not_in_execute_path', triage_comment = 'unused'",
    )
    .await;

    let csaf = app
        .get(&format!("/api/v1/csaf/scans/{scan}/csaf.json"), &admin)
        .await;
    assert_eq!(csaf.status, StatusCode::OK, "{}", csaf.text);
    assert_eq!(csaf.header(header::CONTENT_TYPE), "application/json");
    assert_eq!(
        csaf.header(header::CONTENT_DISPOSITION),
        format!("attachment; filename=\"scan-{scan}-csaf.json\"")
    );
    assert_eq!(csaf.body["document"]["category"], "csaf_vex");
    assert_eq!(
        csaf.body["document"]["publisher"]["name"],
        "Vectispire Control Plane"
    );
    assert_eq!(
        csaf.body["document"]["tracking"]["id"],
        format!("VECTISPIRE-SCAN-{scan}")
    );
    assert_eq!(
        csaf.body["document"]["tracking"]["current_release_date"],
        "2026-05-30T12:00:00Z"
    );
    assert_eq!(
        csaf.body["document"]["tracking"]["generator"]["engine"]["version"],
        VERSION
    );
    let vulnerabilities = csaf.body["vulnerabilities"]
        .as_array()
        .expect("vulnerabilities");
    assert_eq!(vulnerabilities.len(), 2, "the GHSA identifier is not a CVE");
    assert_eq!(vulnerabilities[0]["cve"], "CVE-2023-44487");
    // Known affected: the reachability column and the finding clear nothing.
    assert!(
        vulnerabilities[0]["product_status"]
            .get("known_not_affected")
            .is_none()
    );
    // `Math.abs("io.netty/netty-codec-http2@4.1.99.Final".hashCode())` — and `unknown@latest`'s, JVM values.
    assert_eq!(vulnerabilities[1]["title"], "cve-2024-0002 in unknown");
    assert_eq!(
        vulnerabilities[1]["product_status"]["known_affected"][0],
        "CSAFPID-1509895229"
    );
    let products = csaf.body["product_tree"]["full_product_names"]
        .as_array()
        .expect("products");
    assert_eq!(products.len(), 2);
    assert!(
        products
            .iter()
            .any(|p| p["product_identification_helper"]["purl"] == "pkg:generic/unknown@latest")
    );

    let vex = app
        .get(&format!("/api/v1/vex/scans/{scan}/openvex.json"), &admin)
        .await;
    assert_eq!(vex.status, StatusCode::OK);
    assert_eq!(
        vex.header(header::CONTENT_DISPOSITION),
        format!("attachment; filename=\"scan-{scan}-openvex.json\"")
    );
    assert_eq!(vex.body["@context"], "https://openvex.dev/ns/v0.2.0");
    assert_eq!(vex.body["author"], "Vectispire ASPM Control Plane");
    assert_eq!(vex.body["role"], "Document Creator");
    assert_eq!(
        vex.body["@id"],
        format!("https://vectispire.internal/api/v1/vex/scans/{scan}/openvex.json")
    );
    assert_eq!(
        vex.body["statements"][0]["vulnerability"]["name"],
        "CVE-2023-44487"
    );
    assert_eq!(vex.body["statements"][0]["status"], "under_investigation");
    assert!(vex.body["statements"][0].get("justification").is_none());
    assert_eq!(
        vex.body["statements"][0]["action_statement"],
        "Awaiting contextual triage."
    );
    assert_eq!(
        vex.body["statements"][1]["products"][0]["@id"],
        "pkg:generic/unknown@latest"
    );

    let cdx = app
        .get(
            &format!("/api/v1/cyclonedx/scans/{scan}/cyclonedx-vex.json"),
            &admin,
        )
        .await;
    assert_eq!(cdx.status, StatusCode::OK);
    assert_eq!(
        cdx.header(header::CONTENT_DISPOSITION),
        format!("attachment; filename=\"scan-{scan}-cyclonedx-vex.json\"")
    );
    assert_eq!(cdx.body["bomFormat"], "CycloneDX");
    assert_eq!(cdx.body["specVersion"], "1.5");
    assert!(
        cdx.body["serialNumber"]
            .as_str()
            .is_some_and(|s| s.starts_with("urn:uuid:"))
    );
    assert_eq!(cdx.body["metadata"]["tools"][0]["version"], VERSION);
    assert_eq!(
        cdx.body["metadata"]["component"]["name"],
        format!("repo-{repo}")
    );
    assert_eq!(cdx.body["metadata"]["component"]["version"], "latest");
    let first = &cdx.body["vulnerabilities"][0];
    assert_eq!(first["id"], "CVE-2023-44487");
    // `Math.abs("pkg:maven/io.netty/netty-codec-http2@4.1.99.Final".hashCode())`, a JVM value.
    assert_eq!(first["bom-ref"], "vuln-CVE-2023-44487-624421254");
    assert_eq!(first["ratings"][0]["severity"], "high");
    assert_eq!(first["ratings"][0]["score"], 7.5);
    assert_eq!(
        first["analysis"],
        json!({"state": "not_affected", "justification": "code_not_reachable", "detail": "unused"})
    );
    let second = &cdx.body["vulnerabilities"][1];
    assert_eq!(second["ratings"][0]["severity"], "medium");
    assert_eq!(
        second["analysis"],
        json!({"state": "in_triage", "detail": "Discovered during automated scan", "responses": []})
    );
    let component = cdx.body["components"]
        .as_array()
        .and_then(|c| c.iter().find(|c| c["name"] == "netty-codec-http2").cloned())
        .expect("netty");
    assert_eq!(component["group"], "io.netty");
    assert_eq!(component["scope"], "required");
}

#[tokio::test]
async fn a_hidden_scan_is_refused_as_an_absent_one() {
    let app = App::new("hidden_scan").await;
    let admin = app.admin().await;
    let mine = app.repository("mine").await;
    let theirs = app.repository("theirs").await;
    let my_scan = app.scan(Some(mine), None, "completed").await;
    let their_scan = app.scan(Some(theirs), None, "completed").await;
    let reader = app.reader_of("reader", &[mine], &[]).await;
    for template in [
        "/api/v1/csaf/scans/{}/csaf.json",
        "/api/v1/vex/scans/{}/openvex.json",
        "/api/v1/cyclonedx/scans/{}/cyclonedx-vex.json",
    ] {
        let path = |id: &str| template.replace("{}", id);
        let hidden = app.get(&path(&their_scan.to_string()), &reader).await;
        let absent = app.get(&path("987654"), &reader).await;
        assert_eq!(
            (hidden.status, hidden.detail()),
            (StatusCode::NOT_FOUND, "Scan not found.")
        );
        assert_eq!(
            absent.text, hidden.text,
            "{template}: absent and hidden read alike"
        );
        assert_eq!(
            app.get(&path(&my_scan.to_string()), &reader).await.status,
            StatusCode::OK
        );
        let malformed = app.get(&path("abc"), &admin).await;
        assert_eq!(
            (malformed.status, malformed.detail()),
            (
                StatusCode::BAD_REQUEST,
                "Failed to convert 'scanId' with value: 'abc'"
            )
        );
    }
}

// ---- the estate's documents ---------------------------------------------------------------------

#[tokio::test]
async fn an_aggregate_is_narrowed_to_the_caller_s_estate_before_it_is_built() {
    let app = App::new("aggregate").await;
    let admin = app.admin().await;
    let mine = app.repository("mine").await;
    let theirs = app.repository("theirs").await;
    let image = app.container("team/ledger").await;
    app.issue(issue_on(mine, "CVE-2026-1")).await;
    app.issue(issue_on(theirs, "CVE-2026-2")).await;
    app.issue(BacklogIssue {
        repository: None,
        container: Some(image),
        ..issue_on(mine, "CVE-2026-3")
    })
    .await;
    // Not a CVE: in no aggregate.
    app.issue(issue_on(mine, "GHSA-2026-4")).await;
    let reader = app.reader_of("reader", &[mine], &[]).await;
    let nobody = app.reader_of("nobody", &[], &[]).await;

    for route in [
        "/api/v1/csaf/aggregate.json",
        "/api/v1/cyclonedx/aggregate.json",
        "/api/v1/vex/aggregate.json",
    ] {
        let narrowed = app.get(route, &reader).await;
        assert_eq!(narrowed.status, StatusCode::OK);
        assert!(narrowed.text.contains("CVE-2026-1"), "{route}");
        assert!(
            !narrowed.text.contains("CVE-2026-2") && !narrowed.text.contains("CVE-2026-3"),
            "{route} must not carry the neighbour's identifier"
        );
        assert!(!narrowed.text.contains("GHSA-2026-4"), "{route}");
        let whole = app.get(route, &admin).await;
        assert!(
            ["CVE-2026-1", "CVE-2026-2", "CVE-2026-3"]
                .iter()
                .all(|cve| whole.text.contains(cve)),
            "{route}"
        );
        let empty = app.get(route, &nobody).await;
        assert!(
            !empty.text.contains("CVE-2026"),
            "{route}: nothing granted, nothing read"
        );
    }
    let csaf = app.get("/api/v1/csaf/aggregate.json", &admin).await;
    assert_eq!(
        csaf.header(header::CONTENT_DISPOSITION),
        "attachment; filename=\"vectispire-aggregate-csaf.json\""
    );
    assert_eq!(
        csaf.body["document"]["tracking"]["id"],
        "VECTISPIRE-AGGREGATE-CSAF"
    );
    assert_eq!(
        csaf.body["document"]["publisher"]["name"],
        "Vectispire Control Plane"
    );
    assert_eq!(
        csaf.body["document"]["tracking"]["current_release_date"],
        "2026-06-01T12:00:00Z"
    );
    let vex = app.get("/api/v1/vex/aggregate.json", &admin).await;
    assert_eq!(
        vex.header(header::CONTENT_DISPOSITION),
        "attachment; filename=\"vectispire-aggregate-openvex.json\""
    );
    assert_eq!(vex.body["author"], "Vectispire ASPM Control Plane");
    let cdx = app.get("/api/v1/cyclonedx/aggregate.json", &admin).await;
    assert_eq!(
        cdx.header(header::CONTENT_DISPOSITION),
        "attachment; filename=\"vectispire-aggregate-cyclonedx-vex.json\""
    );
    // The fleet is not a release: no version, and no null field on its root.
    assert_eq!(
        cdx.body["metadata"]["component"],
        json!({"bom-ref": "urn:vectispire:inventory:aggregate", "type": "application",
               "group": "com.asmolabs.vectispire", "name": "vectispire-monitored-fleet"})
    );
    assert_eq!(cdx.body["metadata"]["tools"][0]["name"], "Vectispire");
}

#[tokio::test]
async fn a_triage_is_stated_alike_in_the_three_vex_formats() {
    let app = App::new("triage").await;
    let admin = app.admin().await;
    let repo = app.repository("r").await;
    let accepted = app.issue(issue_on(repo, "CVE-2026-0001")).await;
    app.update_issue(
        accepted,
        "triage_status = 'will_not_fix', triage_justification = 'inline_mitigations_already_exist',
         triage_comment = 'Isolated behind the gateway.', purl = 'pkg:npm/a@1.0'",
    )
    .await;
    let cleared = app.issue(issue_on(repo, "CVE-2026-0002")).await;
    app.update_issue(
        cleared,
        "triage_status = 'not_affected', triage_justification = 'vulnerable_code_cannot_be_controlled_by_adversary',
         triage_comment = 'Not reachable from input.', purl = 'pkg:npm/b@1.0'",
    )
    .await;
    let unjustified = app.issue(issue_on(repo, "CVE-2026-0003")).await;
    app.update_issue(
        unjustified,
        "triage_status = 'not_affected', purl = 'pkg:npm/c@1.0'",
    )
    .await;
    let gone = app
        .issue(BacklogIssue {
            state: "resolved",
            ..issue_on(repo, "CVE-2026-0004")
        })
        .await;
    app.update_issue(gone, "purl = 'pkg:npm/d@1.0'").await;

    let vex = app.get("/api/v1/vex/aggregate.json", &admin).await;
    let statements = vex.body["statements"].as_array().expect("statements");
    assert_eq!(
        statements[0]["status"], "affected",
        "an accepted risk is exposure"
    );
    assert_eq!(
        statements[0]["action_statement"],
        "Will not fix: the risk was accepted — Isolated behind the gateway."
    );
    assert!(statements[0].get("justification").is_none());
    assert_eq!(statements[1]["status"], "not_affected");
    assert_eq!(
        statements[1]["justification"],
        "vulnerable_code_cannot_be_controlled_by_adversary"
    );
    assert_eq!(
        statements[1]["impact_statement"],
        "Not reachable from input."
    );
    assert_eq!(
        statements[2]["status"], "under_investigation",
        "no justification, no clearance"
    );
    assert_eq!(statements[2]["status_notes"], "Awaiting triage.");
    assert_eq!(statements[3]["status"], "fixed");
    assert_eq!(
        statements[3]["status_notes"],
        "Remediated and verified resolved."
    );

    let csaf = app.get("/api/v1/csaf/aggregate.json", &admin).await;
    let vulnerabilities = csaf.body["vulnerabilities"]
        .as_array()
        .expect("vulnerabilities");
    let accepted_csaf = &vulnerabilities[0];
    assert!(accepted_csaf["product_status"]["known_affected"].is_array());
    assert!(
        accepted_csaf["product_status"]
            .get("known_not_affected")
            .is_none()
    );
    assert_eq!(
        accepted_csaf["remediations"][0]["category"],
        "no_fix_planned"
    );
    assert_eq!(accepted_csaf["threats"][0]["category"], "impact");
    let cleared_csaf = &vulnerabilities[1];
    assert!(cleared_csaf["product_status"]["known_not_affected"].is_array());
    assert_eq!(
        cleared_csaf["flags"][0]["label"],
        "vulnerable_code_cannot_be_controlled_by_adversary"
    );
    assert!(cleared_csaf["flags"][0].get("date").is_none());
    assert!(vulnerabilities[2]["product_status"]["under_investigation"].is_array());
    assert!(vulnerabilities[3]["product_status"]["fixed"].is_array());

    let cdx = app.get("/api/v1/cyclonedx/aggregate.json", &admin).await;
    let analyses: Vec<&Value> = cdx.body["vulnerabilities"]
        .as_array()
        .expect("vulnerabilities")
        .iter()
        .map(|v| &v["analysis"])
        .collect();
    assert_eq!(
        analyses[0],
        &json!({"state": "exploitable", "detail": "Isolated behind the gateway.", "responses": ["will_not_fix"]})
    );
    assert_eq!(
        analyses[1],
        &json!({"state": "not_affected", "justification": "requires_environment", "detail": "Not reachable from input."})
    );
    assert_eq!(analyses[2]["state"], "in_triage");
    assert_eq!(
        analyses[3],
        &json!({"state": "resolved", "detail": "Evaluated by Vectispire VEX Engine", "responses": ["update"]})
    );

    // The target's own OpenVEX says the same of the same issues.
    let target = app
        .get(&format!("/api/v1/targets/repository/{repo}/vex"), &admin)
        .await;
    let statuses: Vec<&str> = target.body["statements"]
        .as_array()
        .expect("statements")
        .iter()
        .map(|s| s["status"].as_str().unwrap_or_default())
        .collect();
    assert_eq!(
        statuses,
        ["affected", "not_affected", "under_investigation", "fixed"]
    );
}

// ---- a project's consolidated SBOM --------------------------------------------------------------

#[tokio::test]
async fn a_project_s_cyclonedx_lists_its_merge_its_cves_and_says_when_it_is_whole() {
    let app = App::new("project").await;
    let admin = app.admin().await;
    let owner = app.account("ci-owner", Role::Admin).await;
    let project = fixtures::project(&app.db, "Documented", now())
        .await
        .expect("project");
    let api = app.repository("api").await;
    let web = app.repository("web").await;
    for repo in [api, web] {
        fixtures::file_in_project(&app.db, true, repo, project)
            .await
            .expect("file");
    }
    let purl = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1";
    for repo in [api, web] {
        // An older completed scan's inventory is not read in place of the newest one's.
        let older = app.scan(Some(repo), None, "completed").await;
        app.sql(&format!(
            "insert into t_component (scan_id, name, version, purl, type) values ({older}, 'stale-lib', '0.1', null, 'library')"
        ))
        .await;
        let scan = app.scan(Some(repo), None, "completed").await;
        app.sql(&format!(
            "insert into t_component (scan_id, name, version, purl, type)
             values ({scan}, 'org.apache.logging.log4j:log4j-core', '2.14.1', '{purl}', 'library')"
        ))
        .await;
    }
    let cve = app
        .issue(BacklogIssue {
            severity: Some("critical"),
            package_name: Some("org.apache.logging.log4j:log4j-core"),
            ..issue_on(api, "CVE-2021-44228")
        })
        .await;
    app.update_issue(cve, &format!("purl = '{purl}', package_version = '2.14.1'"))
        .await;
    let outsider = app.repository("outside").await;
    app.issue(issue_on(outsider, "CVE-2099-0001")).await;
    let exporting = app.key("exporter", owner, "export").await;
    let reading = app.key("reader", owner, "read").await;
    let route = format!("/api/v1/cyclonedx/projects/{project}/cyclonedx-vex.json");

    let reply = app.get(&route, &exporting).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(
        reply.header(header::CONTENT_DISPOSITION),
        format!("attachment; filename=\"project-{project}-cyclonedx-vex.json\"")
    );
    let document = &reply.body;
    assert_eq!(document["bomFormat"], "CycloneDX");
    assert_eq!(document["metadata"]["component"]["name"], "Documented");
    assert!(document["metadata"]["component"].get("version").is_none());
    let components = document["components"].as_array().expect("components");
    assert_eq!(
        components.len(),
        1,
        "one line for the two repositories, none from the older scans"
    );
    assert_eq!(components[0]["bom-ref"], purl);
    assert_eq!(
        components[0]["properties"],
        json!([{"name": "vectispire:target", "value": format!("repository:{api}")},
               {"name": "vectispire:target", "value": format!("repository:{web}")}])
    );
    let vulnerabilities = document["vulnerabilities"]
        .as_array()
        .expect("vulnerabilities");
    assert_eq!(
        vulnerabilities.len(),
        1,
        "the project's CVE, not the outsider's"
    );
    assert_eq!(vulnerabilities[0]["id"], "CVE-2021-44228");
    assert_eq!(vulnerabilities[0]["affects"][0]["ref"], purl);
    assert_eq!(document["compositions"][0]["aggregate"], "complete");
    assert_eq!(
        document["metadata"]["properties"],
        json!([{"name": "vectispire:project", "value": project.to_string()}])
    );
    assert_eq!(
        app.get(&route, &reading).await.status,
        StatusCode::FORBIDDEN
    );

    // A target never scanned makes it incomplete, and the document names it.
    let image = app.container("unread").await;
    fixtures::file_in_project(&app.db, false, image, project)
        .await
        .expect("file");
    let incomplete = app.get(&route, &admin).await;
    assert_eq!(
        incomplete.body["compositions"][0]["aggregate"],
        "incomplete"
    );
    assert_eq!(
        incomplete.body["metadata"]["properties"][1],
        json!({"name": "vectispire:inventory-unknown", "value": format!("container:{image}")})
    );

    // A partial reader is told so, and reads nothing of what it may not see.
    let secret_scan = app.scan(Some(web), None, "completed").await;
    app.sql(&format!(
        "insert into t_component (scan_id, name, version, purl, type) values ({secret_scan}, 'secret-lib', '1', null, 'library')"
    ))
    .await;
    let partial = app.reader_of("partial", &[api], &[]).await;
    let seen = app.get(&route, &partial).await;
    assert_eq!(seen.status, StatusCode::OK);
    assert!(!seen.text.contains("secret-lib"));
    assert_eq!(seen.body["compositions"][0]["aggregate"], "incomplete");
    assert_eq!(
        seen.body["metadata"]["properties"][1],
        json!({"name": "vectispire:partial", "value": "true"})
    );

    // Absent and wholly hidden alike.
    let outsider_reader = app.reader_of("outsider", &[outsider], &[]).await;
    let hidden = app.get(&route, &outsider_reader).await;
    let absent = app
        .get(
            "/api/v1/cyclonedx/projects/987654/cyclonedx-vex.json",
            &admin,
        )
        .await;
    assert_eq!(
        (hidden.status, hidden.detail()),
        (StatusCode::NOT_FOUND, "Project not found.")
    );
    assert_eq!(absent.detail(), hidden.detail());
    let malformed = app
        .get("/api/v1/cyclonedx/projects/p/cyclonedx-vex.json", &admin)
        .await;
    assert_eq!(
        (malformed.status, malformed.detail()),
        (
            StatusCode::BAD_REQUEST,
            "Failed to convert 'projectId' with value: 'p'"
        )
    );
}

// ---- the gate's register ------------------------------------------------------------------------

fn verdict<'a>(
    id: &'a str,
    repository: Option<i64>,
    container: Option<i64>,
    at: Instant,
) -> VerdictFixture<'a> {
    VerdictFixture {
        id,
        repository,
        container,
        passed: false,
        counts: [1, 2, 3, 4],
        decided_at: at,
        decided_by: Some("restored"),
    }
}

async fn record(app: &App, verdict: VerdictFixture<'_>) {
    fixtures::verdict(&app.db, &verdict).await.expect("verdict");
}

fn ids(register: &Value) -> Vec<String> {
    register["verdicts"]
        .as_array()
        .expect("verdicts")
        .iter()
        .map(|v| v["id"].as_str().unwrap_or_default().to_owned())
        .collect()
}

const A: &str = "00000000-0000-4000-8000-00000000000a";
const B: &str = "00000000-0000-4000-8000-00000000000b";
const C: &str = "00000000-0000-4000-8000-00000000000c";
const D: &str = "00000000-0000-4000-8000-00000000000d";
const E: &str = "00000000-0000-4000-8000-00000000000e";

#[tokio::test]
async fn the_register_lists_named_verdicts_newest_first_with_java_s_fields() {
    let app = App::new("register").await;
    let admin = app.admin().await;
    let repo = app.repository("Payments API").await;
    let image = app.container("team/ledger").await;
    record(&app, verdict(A, Some(repo), None, days_ago(3))).await;
    record(
        &app,
        VerdictFixture {
            passed: true,
            ..verdict(B, None, Some(image), days_ago(2))
        },
    )
    .await;
    // A row naming no target — never written by the gate, possible after a restore.
    record(&app, verdict(C, None, None, days_ago(1))).await;

    let register = app.get("/api/v1/gate/verdicts", &admin).await;
    assert_eq!(register.status, StatusCode::OK, "{}", register.text);
    assert_eq!(ids(&register.body), [C, B, A]);
    assert_eq!(
        (
            register.body["passed"].as_i64(),
            register.body["refused"].as_i64()
        ),
        (Some(1), Some(2))
    );
    assert_eq!(register.body["next_cursor"], Value::Null);
    assert!(register.text.contains("\"next_cursor\":null"));
    assert_eq!(
        register.body["verdicts"][2],
        json!({
            "id": A, "target_kind": "REPOSITORY", "target_id": repo, "target_name": "Payments API",
            "passed": false, "evaluated": 5, "violations": 1,
            "counts_by_severity": {"critical": 1, "high": 2, "medium": 3, "low": 4},
            "fail_on_severity": "high", "policy_source": "GLOBAL", "policy_version": 3,
            "relaxations_ignored": false, "decided_at": "2026-05-29T12:00:00Z", "decided_by": "restored"
        })
    );
    assert_eq!(register.body["verdicts"][1]["target_kind"], "CONTAINER");
    assert_eq!(
        register.body["verdicts"][1]["target_name"],
        "team/ledger:1.0"
    );
    // Listed with no target, not as a container with no id, and named nothing.
    let orphan = &register.body["verdicts"][0];
    assert_eq!(
        (
            &orphan["target_kind"],
            &orphan["target_id"],
            &orphan["target_name"]
        ),
        (&Value::Null, &Value::Null, &Value::Null)
    );

    // The limit is brought within 1–500, a value Spring cannot convert is refused in its words, an
    // unreadable cursor is the first page.
    let one = app.get("/api/v1/gate/verdicts?limit=0", &admin).await;
    assert_eq!(ids(&one.body), [C]);
    assert_eq!(
        app.get("/api/v1/gate/verdicts?limit=100000", &admin)
            .await
            .body["verdicts"]
            .as_array()
            .map(Vec::len),
        Some(3)
    );
    let refused = app.get("/api/v1/gate/verdicts?limit=x", &admin).await;
    assert_eq!(
        (refused.status, refused.detail()),
        (
            StatusCode::BAD_REQUEST,
            "Failed to convert 'limit' with value: 'x'"
        )
    );
    for unreadable in [
        "garbage",
        "12:not-a-uuid",
        "x:00000000-0000-4000-8000-00000000000a",
    ] {
        assert_eq!(
            ids(&app
                .get(
                    &format!("/api/v1/gate/verdicts?cursor={unreadable}"),
                    &admin
                )
                .await
                .body),
            [C, B, A],
            "{unreadable}"
        );
    }
}

#[tokio::test]
async fn the_register_pages_by_instant_and_id_and_its_cursor_stays_within_the_reader() {
    let app = App::new("register_paging").await;
    let admin = app.admin().await;
    let mine = app.repository("mine").await;
    let theirs = app.repository("theirs-secret-name").await;
    let image = app.container("shared").await;
    // Three verdicts in one millisecond: the id breaks the tie, newest first means the highest id first.
    let tie = days_ago(1);
    record(&app, verdict(A, Some(mine), None, tie)).await;
    record(&app, verdict(C, Some(mine), None, tie)).await;
    record(&app, verdict(B, Some(mine), None, tie)).await;
    // Theirs is the newest; and a row naming both, whose target is the repository the reader is not given.
    record(&app, verdict(D, Some(theirs), None, days_ago(0))).await;
    record(&app, verdict(E, Some(theirs), Some(image), days_ago(2))).await;

    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let path = cursor.as_ref().map_or_else(
            || "/api/v1/gate/verdicts?limit=2".to_owned(),
            |c| format!("/api/v1/gate/verdicts?limit=2&cursor={c}"),
        );
        let page = app.get(&path, &admin).await;
        seen.extend(ids(&page.body));
        match page.body["next_cursor"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => break,
        }
    }
    assert_eq!(seen, [D, C, B, A, E], "every row once, ties by id");

    // The register is a governance reader's, and every governance role sees the whole estate: what
    // narrows it is the credential — a read key given one repository, held by an auditor.
    let auditor = app.account("auditor", Role::Auditor).await;
    let reader = app
        .restricted_key("reader", auditor, "read", ("repository", mine))
        .await;
    let first = app.get("/api/v1/gate/verdicts?limit=1", &reader).await;
    assert_eq!(ids(&first.body), [C]);
    assert_eq!(first.body["verdicts"][0]["target_id"], mine);
    let next = first.body["next_cursor"]
        .as_str()
        .expect("a cursor")
        .to_owned();
    assert!(
        next.ends_with(C),
        "the cursor names a row the reader was shown: {next}"
    );
    let mut pages = vec![first.text.clone()];
    let mut cursor = Some(next);
    while let Some(c) = cursor {
        let page = app
            .get(
                &format!("/api/v1/gate/verdicts?limit=1&cursor={c}"),
                &reader,
            )
            .await;
        pages.push(page.text.clone());
        cursor = page.body["next_cursor"].as_str().map(str::to_owned);
        assert!(
            !page.text.contains(D) && !page.text.contains(E),
            "a cursor never names theirs, nor the row naming both"
        );
    }
    let all = pages.join("");
    assert!(all.contains(A) && all.contains(B) && all.contains(C));
    assert!(!all.contains("theirs-secret-name"));
}

/// The register is evidence for an assessment: the governance readers read it, an ordinary account and a
/// security champion are refused — and a read key acts with its owner's role, so an ordinary account's
/// key is refused too. Java served it to every account and hid it in its interface alone.
#[tokio::test]
async fn the_register_is_the_governance_readers() {
    let app = App::new("register_roles").await;
    let repo = app.repository("guarded").await;
    record(&app, verdict(A, Some(repo), None, days_ago(1))).await;
    for (name, role, expected) in [
        ("root", Role::Superuser, StatusCode::OK),
        ("ciso", Role::Ciso, StatusCode::OK),
        ("auditor", Role::Auditor, StatusCode::OK),
        ("champion", Role::SecurityChampion, StatusCode::FORBIDDEN),
        ("user", Role::User, StatusCode::FORBIDDEN),
    ] {
        let id = app.account(name, role).await;
        let token = app.token(name).await;
        let read = app.get("/api/v1/gate/verdicts", &token).await;
        assert_eq!(read.status, expected, "{role}: {}", read.text);
        assert_eq!(
            read.text.contains(A),
            expected == StatusCode::OK,
            "{role}: {}",
            read.text
        );
        let key = app.key(&format!("{name}-ci"), id, "read").await;
        assert_eq!(
            app.get("/api/v1/gate/verdicts", &key).await.status,
            expected,
            "{role}'s read key"
        );
    }
}

#[tokio::test]
async fn a_verdict_the_gate_records_is_listed() {
    let app = App::new("register_wired").await;
    let admin = app.admin().await;
    let repo = app.repository("asked").await;
    let asked = app
        .request(
            Method::POST,
            "/api/v1/gate",
            &admin,
            Some(json!({"repository_id": repo})),
        )
        .await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.text);
    let register = app.get("/api/v1/gate/verdicts", &admin).await;
    let rows = register.body["verdicts"].as_array().expect("verdicts");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["target_id"], repo);
    assert_eq!(rows[0]["target_name"], "asked");
    assert_eq!(rows[0]["decided_by"], "admin");
    assert_eq!(rows[0]["decided_at"], "2026-06-01T12:00:00Z");
}
