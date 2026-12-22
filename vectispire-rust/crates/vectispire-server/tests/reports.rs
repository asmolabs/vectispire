//! The four PDF routes against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL), each document
//! read back rather than merely produced — Java's `PostureReportTest`, `ComplianceRoutesTest` (the export
//! and its audit), `HistoryTest` (the PDF) and `OwaspReportTest` / `OwaspReviewRefusalRoutesTest` (the
//! export), carried. What the documents say line for line is `java_parity_pdf.rs`'s; here: who may, what is
//! refused and in which words, the headers, what is audited, and that the figures are the caller's.
//! Every refusal fails on the guard it names. Fails without the URL, never skips.

#![expect(clippy::expect_used, clippy::too_many_lines)]

mod pdf_reader;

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
use vectispire_server::{AppState, router};
use vectispire_storage::fixtures::{self, BacklogIssue, HistoryScan, OwnedKey};
use vectispire_storage::{Database, Engine, settings, users};

const PASSWORD: &str = "a long enough passphrase";

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

struct App {
    router: Router,
    db: Database,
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

    fn detail(&self) -> String {
        self.json()["detail"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }

    fn header(&self, name: header::HeaderName) -> &str {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    }

    /// The document, checked to be one, as a reader reads it.
    fn document(&self) -> pdf_reader::Read {
        assert_eq!(
            self.status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&self.bytes)
        );
        assert_eq!(self.header(header::CONTENT_TYPE), "application/pdf");
        assert!(self.bytes.starts_with(b"%PDF-"));
        pdf_reader::read(&self.bytes)
    }
}

impl App {
    async fn new(name: &str) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_reports_{name}"))
            .await
            .expect("a fresh database");
        let state = AppState::builder(db.clone(), Clock::fixed(now()), Vec::new())
            .brand(vectispire_domain::brand::Brand::new(Some(
                " Acme Sécurité ",
            )))
            .build()
            .expect("state");
        let router =
            router(state, None).layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        Self { router, db }
    }

    async fn sql(&self, sql: &str) {
        fixtures::execute(&self.db, sql).await.expect(sql);
    }

    async fn texts(&self, sql: &str) -> Vec<String> {
        fixtures::texts(&self.db, sql).await.expect(sql)
    }

    async fn account(&self, name: &str, role: Role) -> (i64, String) {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        let id = users::insert(&self.db, name, None, role, &hash, false, now())
            .await
            .expect("account");
        let answer = self
            .call(
                "/api/v1/auth/login",
                None,
                Some(json!({"username": name, "password": PASSWORD})),
            )
            .await;
        assert_eq!(answer.status, StatusCode::OK);
        // An administrator administers only on a session that proved a second factor (ASVS V6.3.3).
        vectispire_storage::fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        (
            id,
            answer.json()["token"].as_str().expect("token").to_owned(),
        )
    }

    /// A user seeing `repositories` only; its token.
    async fn reader_of(&self, name: &str, repositories: &[i64]) -> String {
        settings::put(&self.db, "target_visibility", "assigned")
            .await
            .expect("restrict");
        let (user, token) = self.account(name, Role::User).await;
        for id in repositories {
            fixtures::grant(&self.db, Some(user), None, "repository", *id)
                .await
                .expect("grant");
        }
        token
    }

    async fn key(&self, name: &str, owner: i64, scopes: &str) -> String {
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
                target: None,
                expires_at: None,
            },
            now(),
        )
        .await
        .expect("key");
        secret
    }

    async fn call(&self, path: &str, token: Option<&str>, body: Option<Value>) -> Reply {
        let method = if body.is_some() {
            Method::POST
        } else {
            Method::GET
        };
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
        let (status, headers) = (response.status(), response.headers().clone());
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

    async fn get(&self, path: &str, token: &str) -> Reply {
        self.call(path, Some(token), None).await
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

    async fn scan(&self, repository: i64, status: &str, version: Option<&str>) -> i64 {
        fixtures::history_scan(
            &self.db,
            &HistoryScan {
                repository: Some(repository),
                container: None,
                status,
                created_at: now() - Duration::days(2),
                sbom: None,
                examined_types: Some("vulnerability"),
                plugin_steps: None,
                version,
                detected_languages: None,
            },
        )
        .await
        .expect("scan")
    }

    async fn issue(&self, repository: i64, identifier: &str, state: &str, age_days: i64) -> i64 {
        fixtures::backlog_issue(
            &self.db,
            &BacklogIssue {
                repository: Some(repository),
                container: None,
                fingerprint: &format!("{repository}-{identifier}"),
                kind: "vulnerability",
                severity: Some("high"),
                identifier,
                package_name: Some("openssl"),
                file_path: None,
                owasp_category: None,
                kev: true,
                direct: None,
                epss: None,
                triage_status: "under_review",
                state,
                first_seen_at: now() - Duration::days(age_days),
                last_seen_at: now() - Duration::hours(1),
                resolved_at: None,
            },
        )
        .await
        .expect("issue")
    }

    /// An instant as a literal for this engine's `timestamp` column.
    fn literal(&self, at: &str) -> String {
        if self.db.engine() == Engine::MySql {
            format!("'{at}'")
        } else {
            format!("'{at}+00'")
        }
    }

    async fn review(
        &self,
        scan: i64,
        repository: i64,
        status: &str,
        response: Option<&str>,
        error: Option<&str>,
    ) {
        let quoted =
            |value: Option<&str>| value.map_or_else(|| "null".to_owned(), |v| format!("'{v}'"));
        self.sql(&format!(
            "insert into t_ai_review_result (scan_id, repo_id, model, prompt, status, response, error, created_at, deadline_at)
             values ({scan}, {repository}, 'gemma4:26b', 'p', '{status}', {}, {}, {}, {})",
            quoted(response),
            quoted(error),
            self.literal("2026-06-01 10:00:00"),
            self.literal("2026-06-01 13:00:00"),
        ))
        .await;
    }
}

// --------------------------------------------------------------------- GET /targets/{kind}/{id}/posture.pdf

#[tokio::test]
async fn the_posture_names_the_target_its_verdict_and_what_is_late() {
    let app = App::new("posture").await;
    let (_, admin) = app.account("admin", Role::Admin).await;
    let repository = app.repository("org/project").await;
    app.scan(repository, "completed", Some("2.4.1")).await;
    app.issue(repository, "CVE-2026-LATE", "open", 45).await;
    app.issue(repository, "CVE-2026-FRESH", "open", 0).await;
    app.issue(repository, "CVE-2026-GONE", "resolved", 400)
        .await;

    let reply = app
        .get(
            &format!("/api/v1/targets/repository/{repository}/posture.pdf"),
            &admin,
        )
        .await;
    assert_eq!(
        reply.header(header::CONTENT_DISPOSITION),
        format!("attachment; filename=\"vectispire-repository-{repository}.pdf\"")
    );
    let text = reply.document().text();
    // The brand the deployment states, trimmed.
    assert!(text.contains("Acme Sécurité — security posture"), "{text}");
    assert!(text.contains("repository: org/project"));
    assert!(text.contains("Last scan: 2026-05-30 12:00 UTC"));
    // Every state unless one is asked for, as Java counts them; the resolved one is not late.
    assert!(text.contains("Open findings: 3"));
    assert!(text.contains("3 actively exploited (KEV)"));
    assert!(text.contains("1 past their remediation deadline"));
    assert!(text.contains("CVE-2026-LATE"));
    assert!(!text.contains("NOT OBSERVED"));

    let open = app
        .get(
            &format!("/api/v1/targets/repository/{repository}/posture.pdf?state=open"),
            &admin,
        )
        .await
        .document()
        .text();
    assert!(open.contains("Open findings: 2"), "{open}");
    assert!(!open.contains("CVE-2026-GONE"));
}

#[tokio::test]
async fn a_target_nobody_scanned_is_not_observed_beside_its_verdict() {
    let app = App::new("unobserved").await;
    let (_, admin) = app.account("admin", Role::Admin).await;
    let repository = app.repository("never").await;
    let text = app
        .get(
            &format!("/api/v1/targets/repository/{repository}/posture.pdf"),
            &admin,
        )
        .await
        .document()
        .text();
    // Whatever the verdict says, the observation is printed beside it.
    assert!(text.contains("Verdict: "), "{text}");
    assert!(text.contains("Last scan: never"));
    assert!(text.contains("NOT OBSERVED — never scanned"));
    assert!(text.contains("not because nothing is there"));
}

// ----------------------------------------------- GET /targets/{kind}/{id}/issues-complete.csv, issues-report.pdf

/// An issue reported by Semgrep at a place, triaged once with a comment a spreadsheet would run, and a
/// vulnerability with a fixed version — what the complete exports must carry whole.
async fn triaged_issues(app: &App, repository: i64) -> (i64, i64) {
    let vulnerability = app.issue(repository, "CVE-2026-1000", "open", 3).await;
    app.sql(&format!(
        "update t_issue set source = 'grype', package_version = '3.0.0', fix_versions = '3.0.1',
                purl = 'pkg:npm/openssl@3.0.0', description = 'Heap overflow in the handshake.' where id = {vulnerability}"
    ))
    .await;
    let rule = app.issue(repository, "python.sqli", "open", 3).await;
    app.sql(&format!(
        "update t_issue set type = 'sast', source = 'semgrep', package_name = null, file_path = 'app/db.py', line = 12,
                severity = 'low', triage_status = 'not_affected', triage_justification = 'code_not_reachable',
                triage_comment = '=HYPERLINK(1)', triaged_by = 'alice' where id = {rule}"
    ))
    .await;
    app.sql(&format!(
        "insert into t_issue_triage_event (issue_id, from_status, to_status, justification, comment, actor, origin, occurred_at)
         values ({rule}, 'under_review', 'not_affected', 'code_not_reachable', 'dead code', 'alice', 'manual', {})",
        app.literal("2026-05-31 09:30:00")
    ))
    .await;
    (vulnerability, rule)
}

#[tokio::test]
async fn the_complete_csv_carries_the_tool_the_remediation_and_the_triage_history() {
    let app = App::new("complete_csv").await;
    let (_, admin) = app.account("admin", Role::Admin).await;
    let repository = app.repository("shop").await;
    let (vulnerability, rule) = triaged_issues(&app, repository).await;

    let reply = app
        .get(
            &format!("/api/v1/targets/repository/{repository}/issues-complete.csv?language=fr"),
            &admin,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.header(header::CONTENT_TYPE), "text/csv;charset=utf-8");
    assert_eq!(
        reply.header(header::CONTENT_DISPOSITION),
        format!("attachment; filename=\"vectispire-repository-{repository}.issues-complete.csv\"")
    );
    let text = String::from_utf8(reply.bytes.clone()).expect("utf-8");
    let lines: Vec<&str> = text.split("\r\n").collect();
    assert!(
        lines[0].contains(",tool,") && lines[0].ends_with(",triage_history"),
        "{}",
        lines[0]
    );
    // Most severe first: the high vulnerability, then the low rule.
    assert!(
        lines[1].starts_with(&format!(
            "{vulnerability},vulnerability,CVE-2026-1000,high,"
        )),
        "{text}"
    );
    assert!(lines[1].contains(",grype,"), "{text}");
    assert!(
        lines[1].contains("Mettre à jour openssl de la version 3.0.0 vers 3.0.1."),
        "{text}"
    );
    assert!(
        lines[1].contains("Heap overflow in the handshake."),
        "{text}"
    );
    assert!(
        lines[2].starts_with(&format!("{rule},sast,python.sqli,low,")),
        "{text}"
    );
    assert!(lines[2].contains(",semgrep,"), "{text}");
    assert!(
        lines[2].contains("Revoir le code dans app/db.py:12 (règle python.sqli)"),
        "{text}"
    );
    assert!(
        lines[2].contains("2026-05-31 09:30 UTC: under_review → not_affected (code_not_reachable) par alice [manual] — dead code"),
        "{text}"
    );
    // A triage comment is forced to text: a spreadsheet would run it.
    assert!(lines[2].contains(",'=HYPERLINK(1),"), "{text}");

    let refused = app
        .get(
            &format!("/api/v1/targets/repository/{repository}/issues-complete.csv?language=de"),
            &admin,
        )
        .await;
    assert_eq!(
        (refused.status, refused.detail()),
        (
            StatusCode::BAD_REQUEST,
            "language must be one of en, fr.".to_owned()
        )
    );
}

#[tokio::test]
async fn the_issue_report_is_a_block_per_issue_with_its_remediation() {
    let app = App::new("issue_report").await;
    let (_, admin) = app.account("admin", Role::Admin).await;
    let repository = app.repository("shop").await;
    triaged_issues(&app, repository).await;

    let reply = app
        .get(
            &format!("/api/v1/targets/repository/{repository}/issues-report.pdf"),
            &admin,
        )
        .await;
    assert_eq!(
        reply.header(header::CONTENT_DISPOSITION),
        format!("attachment; filename=\"vectispire-repository-{repository}.issues-report.pdf\"")
    );
    let text = reply.document().text();
    assert!(text.contains("Acme Sécurité — issue report"), "{text}");
    assert!(text.contains("Repository: shop"), "{text}");
    assert!(
        text.contains("HIGH (1)") && text.contains("LOW (1)"),
        "{text}"
    );
    assert!(text.contains("grype") && text.contains("semgrep"), "{text}");
    assert!(
        text.contains("Upgrade openssl from version 3.0.0 to 3.0.1."),
        "{text}"
    );
    assert!(text.contains("dead code"), "{text}");

    let french = app
        .get(
            &format!(
                "/api/v1/targets/repository/{repository}/issues-report.pdf?language=fr&state=open"
            ),
            &admin,
        )
        .await
        .document()
        .text();
    assert!(french.contains("rapport des issues"), "{french}");
    assert!(french.contains("Remédiation"), "{french}");
}

#[tokio::test]
async fn the_backlog_is_filtered_by_the_tool_that_reported_it() {
    let app = App::new("tool_filter").await;
    let (_, admin) = app.account("admin", Role::Admin).await;
    let repository = app.repository("shop").await;
    let (vulnerability, rule) = triaged_issues(&app, repository).await;

    let tools = app.get("/api/v1/issues/tools", &admin).await;
    assert_eq!(tools.status, StatusCode::OK);
    assert_eq!(tools.json(), json!(["grype", "semgrep"]));

    let ids = |reply: Reply| -> Vec<i64> {
        reply.json()["items"]
            .as_array()
            .map(|items| items.iter().filter_map(|i| i["id"].as_i64()).collect())
            .unwrap_or_default()
    };
    // Case aside, as the identifier filter compares.
    let semgrep = app
        .get("/api/v1/issues?tool=SEMGREP&state=all", &admin)
        .await;
    assert_eq!(ids(semgrep), vec![rule]);
    let grype = app.get("/api/v1/issues?tool=grype", &admin).await;
    assert_eq!(ids(grype), vec![vulnerability]);
    let none = app.get("/api/v1/issues?tool=trivy", &admin).await;
    assert_eq!(none.json()["total"], json!(0));
    let long = app
        .get(&format!("/api/v1/issues?tool={}", "x".repeat(201)), &admin)
        .await;
    assert_eq!(long.status, StatusCode::BAD_REQUEST);
}

// ------------------------------------------------------------------------------- GET /compliance/export.pdf

#[tokio::test]
async fn the_compliance_report_is_the_callers_and_audits_the_scope_it_read() {
    let app = App::new("compliance").await;
    let (owner, admin) = app.account("admin", Role::Admin).await;
    let mine = app.repository("mine").await;
    let theirs = app.repository("theirs").await;
    app.scan(mine, "completed", None).await;
    app.scan(theirs, "completed", None).await;

    let reply = app.get("/api/v1/compliance/export.pdf", &admin).await;
    assert_eq!(
        reply.header(header::CONTENT_DISPOSITION),
        "attachment; filename=\"vectispire-compliance-report.pdf\""
    );
    let document = reply.document();
    let text = document.text();
    assert!(text.contains("Acme Sécurité — Regulatory Compliance & Posture Audit"));
    assert!(text.contains("Monitored Targets: 2  ("), "{text}");
    assert!(text.contains("Executive Summary by Framework"));
    assert!(text.contains("NIS 2 Directive"));
    let pages = document.pages.len();
    assert!(text.contains(&format!(
        "Acme Sécurité — Executive Regulatory Compliance Report  ·  {pages} / {pages}"
    )));

    // A reader of one repository reads a report of one.
    let reader = app.reader_of("reader", &[mine]).await;
    let narrowed = app
        .get("/api/v1/compliance/export.pdf", &reader)
        .await
        .document()
        .text();
    assert!(narrowed.contains("Monitored Targets: 1  ("), "{narrowed}");

    for estate in ["ALL", "undefined", "%20"] {
        assert_eq!(
            app.get(
                &format!("/api/v1/compliance/export.pdf?targetId={estate}"),
                &admin
            )
            .await
            .status,
            StatusCode::OK
        );
    }
    assert_eq!(
        app.get(
            &format!("/api/v1/compliance/export.pdf?targetId=repo:{mine}"),
            &admin
        )
        .await
        .status,
        StatusCode::OK
    );
    // Refused in words before anything is read or audited.
    let malformed = app
        .get("/api/v1/compliance/export.pdf?targetId=42", &admin)
        .await;
    assert_eq!(
        (malformed.status, malformed.detail()),
        (
            StatusCode::BAD_REQUEST,
            "A target is written repository:<id> or container:<id>.".to_owned()
        )
    );
    // Session or an `export` key; a `read` key is refused for its scope.
    let exporting = app.key("exporter", owner, "export").await;
    let reading = app.key("reader", owner, "read").await;
    assert_eq!(
        app.get("/api/v1/compliance/export.pdf", &exporting)
            .await
            .status,
        StatusCode::OK
    );
    let refused = app.get("/api/v1/compliance/export.pdf", &reading).await;
    assert_eq!(
        (refused.status, refused.detail()),
        (
            StatusCode::FORBIDDEN,
            "This API key lacks the export scope.".to_owned()
        )
    );

    assert_eq!(
        app.texts(
            "select description from t_audit_log where operation_type = 'REPORT_EXPORTED' order by `timestamp`, id"
        )
        .await,
        [
            "Regulatory Compliance PDF report exported for the whole estate".to_owned(),
            "Regulatory Compliance PDF report exported for the whole estate".to_owned(),
            "Regulatory Compliance PDF report exported for the whole estate".to_owned(),
            "Regulatory Compliance PDF report exported for the whole estate".to_owned(),
            "Regulatory Compliance PDF report exported for the whole estate".to_owned(),
            format!("Regulatory Compliance PDF report exported for repo:{mine}"),
            "Regulatory Compliance PDF report exported for the whole estate".to_owned(),
        ]
    );
    assert_eq!(
        app.texts(
            "select resource_id from t_audit_log where operation_type = 'REPORT_EXPORTED' group by resource_id"
        )
        .await,
        ["compliance"]
    );
}

// --------------------------------------------------------------------- GET /history/repositories/{id}/export.pdf

#[tokio::test]
async fn the_history_is_a_readers_and_says_what_was_not_decided() {
    let app = App::new("history").await;
    let (_, admin) = app.account("admin", Role::Admin).await;
    let mine = app.repository("mine").await;
    let theirs = app.repository("theirs").await;
    let scan = app.scan(mine, "completed", Some("2.4.1")).await;
    let issue = app.issue(mine, "CVE-2026-1234", "open", 3).await;
    fixtures::finding(&app.db, scan, Some(issue), "high", "CVE-2026-1234", now())
        .await
        .expect("finding");

    let reply = app
        .get(
            &format!("/api/v1/history/repositories/{mine}/export.pdf"),
            &admin,
        )
        .await;
    assert_eq!(
        reply.header(header::CONTENT_DISPOSITION),
        format!("attachment; filename=\"vectispire-history-{mine}.pdf\"")
    );
    let text = reply.document().text();
    assert!(
        text.contains("Acme Sécurité — detection and triage history"),
        "{text}"
    );
    assert!(text.contains("version 2.4.1"));
    assert!(text.contains("CVE-2026-1234"));
    assert!(text.contains("no decision recorded"));
    assert!(text.contains("No triage decision has been recorded for this target."));

    // 404, never 403, for a repository the reader was not given — in the words an absent one gets.
    let reader = app.reader_of("reader", &[mine]).await;
    for id in [theirs, 987_654] {
        let refused = app
            .get(
                &format!("/api/v1/history/repositories/{id}/export.pdf"),
                &reader,
            )
            .await;
        assert_eq!(
            (refused.status, refused.detail()),
            (StatusCode::NOT_FOUND, "Target not found.".to_owned()),
            "{id}"
        );
    }
    assert_eq!(
        app.get(
            &format!("/api/v1/history/repositories/{mine}/export.pdf"),
            &reader
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(
        app.get("/api/v1/history/repositories/x/export.pdf", &admin)
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
}

// ---------------------------------------------------------- GET /repositories/{id}/owasp-review/export.pdf

#[tokio::test]
async fn the_owasp_report_is_a_document_only_once_written() {
    let app = App::new("owasp").await;
    let (_, admin) = app.account("admin", Role::Admin).await;
    let repository = app.repository("arm-libs").await;
    let theirs = app.repository("theirs").await;
    let path = format!("/api/v1/repositories/{repository}/owasp-review/export.pdf");

    // The language is read before anything is looked up.
    let language = app
        .get(
            "/api/v1/repositories/987654/owasp-review/export.pdf?language=de",
            &admin,
        )
        .await;
    assert_eq!(language.status, StatusCode::BAD_REQUEST);
    // Never reviewed: 404 in the report's own words.
    let none = app.get(&path, &admin).await;
    assert_eq!(
        (none.status, none.detail()),
        (
            StatusCode::NOT_FOUND,
            vectispire_domain::owasp::review::NO_REPORT.to_owned()
        )
    );

    let scan = app.scan(repository, "completed", Some("1.17.6")).await;
    app.review(scan, repository, "running", None, None).await;
    let running = app.get(&path, &admin).await;
    assert_eq!(
        (running.status, running.detail()),
        (
            StatusCode::CONFLICT,
            "The report is still being written. Export it once the model has answered.".to_owned()
        )
    );

    app.review(
        scan,
        repository,
        "failed",
        None,
        Some("The model could not be reached."),
    )
    .await;
    let failed = app.get(&path, &admin).await;
    assert_eq!(
        (failed.status, failed.detail()),
        (
            StatusCode::CONFLICT,
            "The last run did not produce a report: The model could not be reached.".to_owned()
        )
    );

    app.issue(repository, "CVE-2026-1", "open", 3).await;
    app.review(
        scan,
        repository,
        "completed",
        Some("## A03 — Injection\n\nA finding worth reporting."),
        None,
    )
    .await;
    let reply = app.get(&path, &admin).await;
    assert_eq!(
        reply.header(header::CONTENT_DISPOSITION),
        format!("attachment; filename=\"vectispire-owasp-{repository}.pdf\"")
    );
    let text = reply.document().text();
    for expected in [
        "OWASP Top 10:2021 — posture report",
        "arm-libs",
        "version 1.17.6",
        "Open findings at the time of writing: 1",
        &format!("Built from scan #{scan} of 2026-05-30 12:00 UTC"),
        "Written by gemma4:26b",
        "Generated 2026-06-01 10:00 UTC",
        "OWASP Top 10:2021 coverage, by rule",
        "A03 — Injection",
        "A finding worth reporting.",
    ] {
        assert!(text.contains(expected), "{expected}\n{text}");
    }
    assert!(text.contains("Acme Sécurité — OWASP Top 10:2021 report — arm-libs  ·  1 / "));

    let french = app
        .get(&format!("{path}?language=fr"), &admin)
        .await
        .document()
        .text();
    assert!(french.contains("OWASP Top 10:2021 — rapport de posture"));
    assert!(french.contains("reproduit tel qu'il l'a écrit"));
    assert!(french.contains("A finding worth reporting."));

    // 404, never 403, for a repository the reader was not given — one with a report of its own, so the
    // refusal is the visibility's and nothing else's.
    let their_scan = app.scan(theirs, "completed", None).await;
    app.review(their_scan, theirs, "completed", Some("Their report."), None)
        .await;
    let theirs_path = format!("/api/v1/repositories/{theirs}/owasp-review/export.pdf");
    assert_eq!(app.get(&theirs_path, &admin).await.status, StatusCode::OK);
    let reader = app.reader_of("reader", &[repository]).await;
    let hidden = app.get(&theirs_path, &reader).await;
    assert_eq!(
        (hidden.status, hidden.detail()),
        (StatusCode::NOT_FOUND, "Repository not found.".to_owned())
    );
    assert_eq!(app.get(&path, &reader).await.status, StatusCode::OK);
}
