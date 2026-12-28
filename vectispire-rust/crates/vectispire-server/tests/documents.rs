//! The documents the signing key unlocks, against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or
//! PostgreSQL): the in-toto statement of a scan (Java's `AttestationRoutesTest`, carried). Fails without the
//! URL: a suite that skips itself reports green having checked nothing.

#![expect(clippy::expect_used, clippy::too_many_lines, clippy::indexing_slicing)]

mod doc_app;

use axum::http::{Method, StatusCode};
use doc_app::{App, now};
use vectispire_domain::role::Role;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_server::signing::SigningSettings;
use vectispire_storage::fixtures::{self, HistoryScan, VerdictFixture};

const SBOM: &str = "{\"artifacts\":[{\"name\":\"lodash\",\"version\":\"4.17.21\"}]}";

fn encryption_key() -> vectispire_crypto::EncryptionKey {
    use base64::Engine as _;
    vectispire_crypto::EncryptionKey::derive(
        &base64::engine::general_purpose::STANDARD.encode([1_u8; 32]),
    )
    .expect("key")
}

async fn app(name: &str) -> App {
    App::build(
        &format!("vectispire_rust_documents_{name}"),
        vec![encryption_key()],
        SigningSettings::default(),
        |_| {},
    )
    .await
}

async fn scan(
    app: &App,
    repository: Option<i64>,
    container: Option<i64>,
    status: &str,
    sbom: Option<&str>,
    at: Instant,
) -> i64 {
    fixtures::history_scan(
        &app.db,
        &HistoryScan {
            repository,
            container,
            status,
            created_at: at,
            sbom,
            examined_types: None,
            plugin_steps: None,
            version: None,
            detected_languages: None,
        },
    )
    .await
    .expect("scan")
}

async fn finding(app: &App, scan: i64, kind: &str, severity: &str, kev: bool) {
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_finding (scan_id, type, severity, source, is_kev, created_at)
             values ({scan}, '{kind}', '{severity}', 'test', {kev}, '2026-06-01 12:00:00')"
        ),
    )
    .await
    .expect("finding");
}

#[tokio::test]
async fn the_attestation_names_the_sbom_and_the_verdict_of_its_window() {
    let app = app("attestation").await;
    let admin = app.signed_in("admin", Role::Admin).await;
    let repository = fixtures::repository(
        &app.db,
        "https://example.invalid/corp/payments.git",
        "corp/payments",
    )
    .await
    .expect("repository");
    let scanned = now() - Duration::hours(2);
    let id = scan(
        &app,
        Some(repository),
        None,
        "completed",
        Some(SBOM),
        scanned,
    )
    .await;
    let path = format!("/api/v1/attestations/scans/{id}");

    let statement = app.request(Method::GET, &path, Some(&admin), None).await;
    assert_eq!(statement.status, StatusCode::OK, "{}", statement.text);
    let body = &statement.body;
    assert_eq!(body["_type"], "https://in-toto.io/Statement/v0.1");
    assert_eq!(
        body["predicateType"],
        "https://vectispire.dev/attestation/v2"
    );
    assert_eq!(
        body["subject"][0]["name"],
        format!("corp/payments/sbom-scan-{id}.json")
    );
    assert_eq!(
        body["subject"][0]["digest"]["sha256"],
        vectispire_kernel::digest::sha256_hex(SBOM)
    );
    assert_eq!(
        body["predicate"]["builder"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    assert!(
        body["predicate"]["policy"].is_null(),
        "no verdict recorded: the gate was not asked"
    );
    assert!(body["predicate"]["invocation"]["commitSha"].is_null());
    assert_eq!(body["predicate"]["invocation"]["targetKind"], "repository");

    // A verdict in the window is carried as the gate recorded it.
    fixtures::verdict(
        &app.db,
        &VerdictFixture {
            id: "00000000-0000-0000-0000-000000000001",
            repository: Some(repository),
            container: None,
            passed: false,
            counts: [0, 1, 0, 0],
            decided_at: scanned + Duration::minutes(5),
            decided_by: None,
        },
    )
    .await
    .expect("verdict");
    let policy = app
        .request(Method::GET, &path, Some(&admin), None)
        .await
        .body["predicate"]["policy"]
        .clone();
    assert_eq!(policy["gatePassed"], false);
    assert_eq!(policy["enforcedPolicy"], "GLOBAL");
    assert_eq!(policy["policyVersion"], 3);
    assert_eq!(
        policy["violations"][0],
        "1 issue(s) over the policy out of 5 evaluated"
    );

    // Counted in findings: kev, secrets, severities, and a total that is every finding.
    finding(&app, id, "vulnerability", "critical", true).await;
    finding(&app, id, "vulnerability", "high", false).await;
    finding(&app, id, "secret", "high", false).await;
    finding(&app, id, "sast", "info", false).await;
    let counts = app
        .request(Method::GET, &path, Some(&admin), None)
        .await
        .body["predicate"]["findings"]
        .clone();
    assert_eq!(
        counts,
        serde_json::json!({"critical": 1, "high": 2, "medium": 0, "low": 0, "kev": 1, "secrets": 1, "total": 4})
    );

    // A later completed scan closes the window: a verdict after it judged another backlog.
    let first = scan(
        &app,
        Some(repository),
        None,
        "completed",
        Some(SBOM),
        now() - Duration::hours(10),
    )
    .await;
    scan(
        &app,
        Some(repository),
        None,
        "completed",
        Some(SBOM),
        now() - Duration::hours(9),
    )
    .await;
    let earlier = app
        .request(
            Method::GET,
            &format!("/api/v1/attestations/scans/{first}"),
            Some(&admin),
            None,
        )
        .await;
    assert!(earlier.body["predicate"]["policy"].is_null());
}

#[tokio::test]
async fn refused_rather_than_invented_and_hidden_like_absent() {
    let app = app("attestation_refusals").await;
    let admin = app.signed_in("admin", Role::Admin).await;
    let repository = fixtures::repository(&app.db, "https://example.invalid/a.git", "a")
        .await
        .expect("repository");
    let image = fixtures::container(&app.db, "registry.example.invalid/shop", "1.4.2")
        .await
        .expect("image");
    let failed = scan(&app, Some(repository), None, "failed", Some(SBOM), now()).await;
    let bare = scan(&app, Some(repository), None, "completed", None, now()).await;
    let shop = scan(&app, None, Some(image), "completed", Some(SBOM), now()).await;
    for (id, sentence) in [
        (
            failed,
            format!("Scan #{failed} did not complete; there is no result to attest."),
        ),
        (
            bare,
            format!("Scan #{bare} recorded no SBOM; there is no artefact to name by digest."),
        ),
    ] {
        let refused = app
            .request(
                Method::GET,
                &format!("/api/v1/attestations/scans/{id}"),
                Some(&admin),
                None,
            )
            .await;
        assert_eq!(refused.status, StatusCode::CONFLICT);
        assert_eq!(refused.body["code"], "not-attestable");
        assert_eq!(refused.detail(), sentence);
    }
    let container = app
        .request(
            Method::GET,
            &format!("/api/v1/attestations/scans/{shop}"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(
        container.body["predicate"]["invocation"]["targetName"],
        "registry.example.invalid/shop:1.4.2"
    );
    assert_eq!(
        container.body["predicate"]["invocation"]["targetKind"],
        "container"
    );

    // A reader restricted to its grants, granted nothing: the scan is absent, in the words an absent one gets.
    vectispire_storage::settings::put(&app.db, "target_visibility", "assigned")
        .await
        .expect("restrict");
    let reader = app.signed_in("reader", Role::User).await;
    let hidden = app
        .request(
            Method::GET,
            &format!("/api/v1/attestations/scans/{shop}"),
            Some(&reader),
            None,
        )
        .await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND);
    assert_eq!(hidden.detail(), "Scan not found.");
    let absent = app
        .request(
            Method::GET,
            "/api/v1/attestations/scans/999999",
            Some(&reader),
            None,
        )
        .await;
    assert_eq!(
        (absent.status, absent.detail()),
        (StatusCode::NOT_FOUND, "Scan not found.")
    );
    assert_eq!(
        app.anonymous(
            Method::GET,
            &format!("/api/v1/attestations/scans/{shop}"),
            None
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    let unreadable = app
        .request(
            Method::GET,
            "/api/v1/attestations/scans/abc",
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(unreadable.status, StatusCode::BAD_REQUEST);
}

/// A project of one repository (its URL carrying a token) and one image: a completed scan of each, an open
/// vulnerability triaged by an account with a display name and an open SAST finding, a verdict.
async fn exported_project(app: &App) -> (i64, i64, i64) {
    let project = fixtures::project(&app.db, "Payments", now())
        .await
        .expect("project");
    let repository = fixtures::repository(
        &app.db,
        "https://ci-token@git.example/payments.git",
        "payments",
    )
    .await
    .expect("repository");
    let image = fixtures::container(&app.db, "registry.example/pay", "2.0")
        .await
        .expect("image");
    fixtures::file_in_project(&app.db, true, repository, project)
        .await
        .expect("filed");
    fixtures::file_in_project(&app.db, false, image, project)
        .await
        .expect("filed");
    let scanned = scan(
        app,
        Some(repository),
        None,
        "completed",
        Some(SBOM),
        now() - Duration::hours(3),
    )
    .await;
    fixtures::execute(
        &app.db,
        &format!(
            "update t_scan set error = 'grype: timed out | semgrep: no rules' where id = {scanned}"
        ),
    )
    .await
    .expect("failures");
    scan(
        app,
        None,
        Some(image),
        "completed",
        Some(SBOM),
        now() - Duration::hours(2),
    )
    .await;
    let vulnerability = fixtures::backlog_issue(
        &app.db,
        &fixtures::BacklogIssue {
            repository: Some(repository),
            container: None,
            fingerprint: "fp-vuln",
            kind: "vulnerability",
            severity: Some("high"),
            identifier: "CVE-2026-0001",
            package_name: Some("lodash"),
            file_path: None,
            owasp_category: None,
            kev: true,
            direct: None,
            epss: Some(0.00043),
            triage_status: "affected",
            state: "open",
            first_seen_at: now() - Duration::days(40),
            last_seen_at: now() - Duration::hours(3),
            resolved_at: None,
        },
    )
    .await
    .expect("issue");
    fixtures::execute(
        &app.db,
        &format!(
            "update t_issue set description = 'Prototype pollution', triaged_by = 'triager', triaged_at = '2026-05-20 10:00:00' where id = {vulnerability}"
        ),
    )
    .await
    .expect("triaged");
    let sast = fixtures::backlog_issue(
        &app.db,
        &fixtures::BacklogIssue {
            repository: Some(repository),
            container: None,
            fingerprint: "fp-sast",
            kind: "sast",
            severity: Some("medium"),
            identifier: "java.lang.security.injection",
            package_name: None,
            file_path: Some("src/Main.java"),
            owasp_category: None,
            kev: false,
            direct: None,
            epss: None,
            triage_status: "under_review",
            state: "open",
            first_seen_at: now() - Duration::days(2),
            last_seen_at: now() - Duration::hours(3),
            resolved_at: None,
        },
    )
    .await
    .expect("issue");
    fixtures::execute(
        &app.db,
        &format!("update t_issue set description = 'password = \"hunter2\"' where id = {sast}"),
    )
    .await
    .expect("described");
    fixtures::verdict(
        &app.db,
        &VerdictFixture {
            id: "00000000-0000-0000-0000-0000000000aa",
            repository: Some(repository),
            container: None,
            passed: true,
            counts: [0, 1, 1, 0],
            decided_at: now() - Duration::hours(1),
            decided_by: None,
        },
    )
    .await
    .expect("verdict");
    (project, repository, image)
}

#[tokio::test]
async fn the_project_export_is_signed_bounded_and_for_whoever_sees_the_project_whole() {
    let app = app("project_export").await;
    let admin = app.signed_in("admin", Role::Admin).await;
    let triager = app.account("triager", Role::User).await;
    fixtures::execute(
        &app.db,
        &format!("update t_user set display_name = 'Tom Triager', email = 'tom@corp.example' where id = {triager}"),
    )
    .await
    .expect("named");
    let (project, repository, image) = exported_project(&app).await;
    let path = format!("/api/v1/projects/{project}/export");

    let reply = app
        .send(
            Method::GET,
            &path,
            Some(&admin),
            None,
            &[("accept-language", "fr-be,fr;q=0.9")],
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(
        reply.header(axum::http::header::CONTENT_TYPE),
        "application/zip"
    );
    assert_eq!(reply.named("x-content-type-options"), "nosniff");
    assert_eq!(
        reply.header(axum::http::header::CONTENT_DISPOSITION),
        format!(
            "attachment; filename=\"project-{project}-export.zip\"; filename*=UTF-8''project-{project}-export.zip"
        )
    );
    let parts = vectispire_domain::checklists::document_zip::entries(&reply.bytes).expect("a zip");
    let names: Vec<&str> = parts.iter().map(|p| p.0.as_str()).collect();
    assert_eq!(names, ["export.json", "export.json.sig"]);
    let json = &parts[0].1;
    let published = app
        .anonymous(Method::GET, "/api/v1/crypto/public-key.pub", None)
        .await;
    let key = vectispire_crypto::cosign::PublicKey::parse(&published.text).expect("key");
    assert!(
        key.verify(json, &String::from_utf8_lossy(&parts[1].1)),
        "export.json.sig verifies"
    );
    let offline = vectispire_verify::verify(
        "export.zip",
        &reply.bytes,
        &vectispire_verify::Inputs {
            public_key: Some(published.text.clone()),
            ..vectispire_verify::Inputs::default()
        },
    );
    assert_eq!(
        (offline.kind, offline.verdict),
        (
            vectispire_verify::Kind::ProjectExport,
            vectispire_verify::Verdict::Valid
        ),
        "{offline:#?}"
    );
    assert!(json.starts_with(
        b"{\n  \"schema\" : \"vectispire-project-export\",\n  \"schema_version\" : \"1.1\","
    ));

    let export: serde_json::Value = serde_json::from_slice(json).expect("json");
    assert_eq!(export["export"]["locale"], "fr-BE");
    assert_eq!(
        export["export"]["product_version"],
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(export["export"]["installation"]["name"], "Vectispire");
    assert_eq!(export["project"]["name"], "Payments");
    let url = export["project"]["repositories"][0]["url"]
        .as_str()
        .expect("url");
    assert!(!url.contains("ci-token"), "the token is masked: {url}");
    assert_eq!(
        export["project"]["containers"][0]["image"],
        "registry.example/pay"
    );
    assert_eq!(
        export["scans"][0]["scan"]["failures"],
        serde_json::json!(["grype: timed out", "semgrep: no rules"])
    );
    assert_eq!(
        export["scans"][0]["target"],
        serde_json::json!({"kind": "repository", "id": repository})
    );
    assert_eq!(
        export["scans"][1]["target"],
        serde_json::json!({"kind": "container", "id": image})
    );
    assert_eq!(export["gate"][0]["verdict"]["passed"], true);
    assert!(
        export["gate"][1]["verdict"].is_null(),
        "no verdict: null, not a pass"
    );
    let issues = export["issues"].as_array().expect("issues");
    assert_eq!(issues.len(), 2);
    assert_eq!(
        issues[0]["title"], "Prototype pollution",
        "an advisory's text is carried"
    );
    assert!(
        issues[1]["title"].is_null(),
        "a tool's message about the code is not"
    );
    assert_eq!(issues[0]["kev"], true);
    assert_eq!(
        issues[0]["triage"]["decided_by"]["display_name"],
        "Tom Triager"
    );
    assert_eq!(issues[0]["triage"]["decided_by"]["account_id"], triager);
    assert_eq!(issues[0]["remediation"]["state"], "overdue");
    assert!(
        issues[1]["triage"].is_null(),
        "nobody decided: no decision printed"
    );
    assert!(
        String::from_utf8_lossy(json).contains("\"epss\" : 4.3E-4"),
        "a double as Double.toString writes it"
    );
    assert_eq!(export["issue_counts"].as_array().map(Vec::len), Some(2));
    assert!(export["inventory"]["targets"].is_array());
    assert!(
        export["compliance"]["frameworks"]
            .as_array()
            .is_some_and(|f| !f.is_empty())
    );
    assert_eq!(export["checklists"], serde_json::json!([]));

    let audited = fixtures::texts(
        &app.db,
        "select description from t_audit_log where operation_type = 'PROJECT_EXPORTED'",
    )
    .await
    .expect("audit");
    assert_eq!(audited.len(), 1);
    assert!(
        audited[0].starts_with(&format!(
            "Project export downloaded, export.json SHA-256 {}: project \"Payments\", vectispire-project-export 1.1, 2 issue(s)",
            vectispire_kernel::digest::sha256_hex(json)
        )),
        "{}",
        audited[0]
    );

    // The schema, Java's file.
    let schema = app
        .request(
            Method::GET,
            "/api/v1/schemas/project-export/1",
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(schema.status, StatusCode::OK);
    assert_eq!(
        schema.header(axum::http::header::CONTENT_TYPE),
        "application/schema+json"
    );
    assert_eq!(schema.bytes, vectispire_domain::project_export::SCHEMA_V1);
    let retired = app
        .request(
            Method::GET,
            "/api/v1/schemas/project-export/2",
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(
        (retired.status, retired.detail()),
        (
            StatusCode::NOT_FOUND,
            "No project export schema of major 2: this installation produces major 1."
        )
    );
    assert_eq!(
        app.anonymous(Method::GET, "/api/v1/schemas/project-export/1", None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn the_export_is_refused_to_a_part_of_the_project_and_to_the_governor() {
    let app = app("project_export_refusals").await;
    let (project, repository, _) = exported_project(&app).await;
    let path = format!("/api/v1/projects/{project}/export");
    assert_eq!(
        app.anonymous(Method::GET, &path, None).await.status,
        StatusCode::UNAUTHORIZED
    );

    // The governor: 403 for a project that exists, the 404 anybody gets for one that does not.
    let governor = app.signed_in("governor", Role::Superuser).await;
    let refused = app.request(Method::GET, &path, Some(&governor), None).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(
        refused.detail(),
        "A project export is taken by a write account or an auditor; the platform governor's role acts on nothing a project holds."
    );
    let absent = app
        .request(
            Method::GET,
            "/api/v1/projects/999999/export",
            Some(&governor),
            None,
        )
        .await;
    assert_eq!(
        (absent.status, absent.detail()),
        (StatusCode::NOT_FOUND, "Project not found.")
    );
    let unreadable = app
        .request(
            Method::GET,
            "/api/v1/projects/abc/export",
            Some(&governor),
            None,
        )
        .await;
    assert_eq!(unreadable.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        unreadable.detail(),
        "Failed to convert 'projectId' with value: 'abc'"
    );

    // A reader who sees the repository but not the image: the project is not seen whole.
    vectispire_storage::settings::put(&app.db, "target_visibility", "assigned")
        .await
        .expect("restrict");
    let reader = app.account("reader", Role::User).await;
    fixtures::grant(&app.db, Some(reader), None, "repository", repository)
        .await
        .expect("grant");
    let token = app.token("reader").await;
    let partial = app.request(Method::GET, &path, Some(&token), None).await;
    assert_eq!(
        (partial.status, partial.detail()),
        (StatusCode::NOT_FOUND, "Project not found.")
    );

    // The auditor takes one; an export key does, a key narrowed to the repository does not, a read key does not.
    let auditor = app.signed_in("auditor", Role::Auditor).await;
    assert_eq!(
        app.request(Method::GET, &path, Some(&auditor), None)
            .await
            .status,
        StatusCode::OK
    );
    let owner = app.account("owner", Role::Admin).await;
    let export_key = app.key("exporter", owner, "export", None).await;
    assert_eq!(
        app.request(Method::GET, &path, Some(&export_key), None)
            .await
            .status,
        StatusCode::OK
    );
    let narrowed = app
        .key(
            "narrowed",
            owner,
            "export",
            Some(("repository", repository)),
        )
        .await;
    let narrowed_reply = app.request(Method::GET, &path, Some(&narrowed), None).await;
    assert_eq!(
        (narrowed_reply.status, narrowed_reply.detail()),
        (StatusCode::NOT_FOUND, "Project not found.")
    );
    let read_key = app.key("reader-key", owner, "read", None).await;
    assert_eq!(
        app.request(Method::GET, &path, Some(&read_key), None)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn the_checklist_document_route_refuses_as_java_does() {
    let app = app("checklist_document").await;
    let admin = app.signed_in("admin", Role::Admin).await;
    let (project, repository, _) = exported_project(&app).await;
    let path = format!("/api/v1/projects/{project}/checklists/1/document");
    assert_eq!(
        app.anonymous(Method::GET, &path, None).await.status,
        StatusCode::UNAUTHORIZED
    );
    let absent = app.request(Method::GET, &path, Some(&admin), None).await;
    assert_eq!(
        (absent.status, absent.detail()),
        (
            StatusCode::NOT_FOUND,
            "Project \"Payments\" has no checklist revision 1."
        )
    );
    let unreadable = app
        .request(
            Method::GET,
            &format!("/api/v1/projects/{project}/checklists/x/document"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(
        unreadable.detail(),
        "Failed to convert 'revision' with value: 'x'"
    );
    let owner = app.account("owner", Role::Admin).await;
    let narrowed = app
        .key(
            "narrowed",
            owner,
            "export",
            Some(("repository", repository)),
        )
        .await;
    let refused = app.request(Method::GET, &path, Some(&narrowed), None).await;
    assert_eq!(
        (refused.status, refused.detail()),
        (StatusCode::NOT_FOUND, "Project not found.")
    );
    let export_key = app.key("exporter", owner, "export", None).await;
    let keyed = app
        .request(Method::GET, &path, Some(&export_key), None)
        .await;
    assert_eq!(
        keyed.detail(),
        "Project \"Payments\" has no checklist revision 1.",
        "the key passes the guard"
    );
    let read_key = app.key("reader-key", owner, "read", None).await;
    assert_eq!(
        app.request(Method::GET, &path, Some(&read_key), None)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn an_export_over_a_bound_is_refused_rather_than_cut_short() {
    use vectispire_domain::project_export::Bounds;
    use vectispire_server::project_export::{Requester, build};
    let app = app("project_export_bounds").await;
    let admin = app.account("admin", Role::Admin).await;
    let (project, _, _) = exported_project(&app).await;
    let account =
        vectispire_storage::users::find_by_id(&app.db, vectispire_kernel::ids::UserId(admin))
            .await
            .expect("read")
            .expect("account");
    let everything = vectispire_domain::visibility::Visibility::Everything;
    let granted = std::collections::BTreeSet::new();
    let requester = Requester {
        account: &account,
        visibility: &everything,
        granted_projects: &granted,
        narrowed_by_credential: false,
    };
    let refused = |bounds: Bounds| {
        let state = app.state.clone();
        async move {
            build(&state, project, requester, None, bounds)
                .await
                .expect_err("over a bound")
        }
    };
    let issues = refused(Bounds {
        issues: 1,
        ..Bounds::STANDARD
    })
    .await;
    assert_eq!(issues.status, StatusCode::CONFLICT);
    assert_eq!(issues.code, "project-export-too-large");
    assert_eq!(
        (
            issues.members["part"].clone(),
            issues.members["found"].clone(),
            issues.members["limit"].clone()
        ),
        (
            serde_json::json!("issues"),
            serde_json::json!(2),
            serde_json::json!(1)
        )
    );
    assert_eq!(
        issues.detail,
        "The project's export is not built: its issues would hold 2, above the 1 an export may hold. An export is refused rather than cut short, since a document rendered from part of it would read as complete."
    );
    let json = refused(Bounds {
        json_bytes: 100,
        ..Bounds::STANDARD
    })
    .await;
    assert_eq!(json.members["part"], "json_bytes");
    assert!(
        build(&app.state, project, requester, None, Bounds::STANDARD)
            .await
            .is_ok()
    );
}

/// A run as a Java control plane leaves one: produced, its package kept, its export's targets recorded.
async fn run(app: &App, project: i64, state: &str, digest: &str, targets: &str) -> i64 {
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_report_run (project_id, project_name, plugin_id, state, requested_at, requested_by,
                    requested_by_id, finished_at, manifest_digest, output_sha256, package_sha256, export_sha256,
                    export_targets)
             values ({project}, 'Payments', 'acme-xlsx', '{state}', '2026-05-30 10:00:00', 'admin', 1,
                     '2026-05-30 10:05:00', '{digest}', '{}', '{}', '{}', '{targets}')",
            "1".repeat(64),
            "2".repeat(64),
            "3".repeat(64)
        ),
    )
    .await
    .expect("run");
    fixtures::scalar(&app.db, "select max(id) from t_report_run")
        .await
        .expect("id")
}

#[tokio::test]
async fn report_runs_are_read_as_java_left_them_and_none_is_queued_here() {
    let app = app("report_runs").await;
    let admin = app.signed_in("admin", Role::Admin).await;
    let (project, repository, image) = exported_project(&app).await;
    let base = format!("/api/v1/projects/{project}/reports");
    let manifest = "a".repeat(64);
    let produced = run(
        &app,
        project,
        "produced",
        &manifest,
        &format!("repo:{repository} container:{image}"),
    )
    .await;
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_report_document (run_id, content, sha256, size_bytes, created_at)
             values ({produced}, {bytes}, '{}', 4, '2026-05-30 10:05:00')",
            "2".repeat(64),
            bytes = match app.db.engine() {
                vectispire_storage::Engine::MySql => "X'504B0506'",
                vectispire_storage::Engine::Postgres => "decode('504B0506', 'hex')",
            }
        ),
    )
    .await
    .expect("document");
    let failed = run(&app, project, "failed", &manifest, "").await;

    // Nothing is queued: judged, then refused for want of an executor.
    let blank = app
        .request(
            Method::POST,
            &base,
            Some(&admin),
            Some(serde_json::json!({"pluginId": " "})),
        )
        .await;
    assert_eq!(blank.status, StatusCode::BAD_REQUEST);
    let asked = app
        .request(
            Method::POST,
            &base,
            Some(&admin),
            Some(serde_json::json!({"pluginId": "acme-xlsx"})),
        )
        .await;
    assert_eq!(
        (asked.status, asked.body["code"].clone()),
        (
            StatusCode::CONFLICT,
            serde_json::json!("report-executor-unavailable")
        )
    );
    let governor = app.signed_in("governor", Role::Superuser).await;
    let refused = app
        .request(
            Method::POST,
            &base,
            Some(&governor),
            Some(serde_json::json!({"pluginId": "acme-xlsx"})),
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);

    let listed = app.request(Method::GET, &base, Some(&admin), None).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text);
    assert_eq!(listed.body.as_array().map(Vec::len), Some(2));
    assert_eq!(listed.body[0]["id"], failed, "newest first, then by id");
    let one = app
        .request(
            Method::GET,
            &format!("{base}/{produced}"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(one.body["state"], "produced");
    assert!(one.body["withdrawnAt"].is_null());
    let elsewhere = app
        .request(Method::GET, &format!("{base}/999999"), Some(&admin), None)
        .await;
    assert_eq!(
        (elsewhere.status, elsewhere.detail()),
        (StatusCode::NOT_FOUND, "Report run 999999 not found.")
    );

    // The package as stored, to save, never to render.
    let document = app
        .request(
            Method::GET,
            &format!("{base}/{produced}/document"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(document.status, StatusCode::OK, "{}", document.text);
    assert_eq!(document.bytes, [0x50, 0x4B, 0x05, 0x06]);
    assert_eq!(document.named("content-security-policy"), "sandbox");
    assert_eq!(document.named("vectispire-document-status"), "upheld");
    assert_eq!(document.named("x-content-type-options"), "nosniff");
    let none = app
        .request(
            Method::GET,
            &format!("{base}/{failed}/document"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(
        none.detail(),
        format!(
            "Report run {failed} has no document: it is failed, and only a produced run has one."
        )
    );
    let governed = app
        .request(
            Method::GET,
            &format!("{base}/{produced}/document"),
            Some(&governor),
            None,
        )
        .await;
    assert_eq!(
        governed.status,
        StatusCode::OK,
        "the governor reads a document, signalled"
    );
    let downloads = fixtures::texts(
        &app.db,
        "select description from t_audit_log where operation_type = 'REPORT_DOWNLOADED' order by id",
    )
    .await
    .expect("audit");
    assert_eq!(downloads.len(), 2);
    // The audit's ids are not ordered: the governor's entry is one of the two.
    assert!(
        downloads
            .iter()
            .any(|d| d.starts_with("Governor's report download, export.json SHA-256 333")),
        "{downloads:?}"
    );

    // The standing, by either digest; unknown to a reader who does not see what the run carried.
    let status = app
        .request(
            Method::GET,
            &format!("/api/v1/report-documents/sha256:{}", "2".repeat(64)),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(status.body["standing"], "upheld", "{}", status.text);
    assert_eq!(status.body["productions"][0]["matched"], "package");
    assert_eq!(status.body["productions"][0]["documentKept"], true);
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_report_plugin_manifest (digest, plugin_id, manifest, status, registered_at, registered_by,
                    registered_by_id, withdrawn_at, withdrawn_by, withdrawal_justification)
             values ('{manifest}', 'acme-xlsx', '{{}}', 'withdrawn', '2026-05-01 00:00:00', 'admin', 1,
                     '2026-05-31 00:00:00', 'governor', 'The template renders totals wrong.')"
        ),
    )
    .await
    .expect("manifest");
    let withdrawn = app
        .request(
            Method::GET,
            &format!("/api/v1/report-documents/{}", "1".repeat(64)),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(withdrawn.body["standing"], "withdrawn");
    assert_eq!(withdrawn.body["productions"][0]["matched"], "output");
    let marked = app
        .request(
            Method::GET,
            &format!("{base}/{produced}/document"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(marked.named("vectispire-document-status"), "withdrawn");
    let malformed = app
        .request(
            Method::GET,
            "/api/v1/report-documents/abc",
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(malformed.status, StatusCode::BAD_REQUEST);

    vectispire_storage::settings::put(&app.db, "target_visibility", "assigned")
        .await
        .expect("restrict");
    let reader = app.account("reader", Role::User).await;
    fixtures::grant(&app.db, Some(reader), None, "repository", repository)
        .await
        .expect("grant");
    let token = app.token("reader").await;
    let hidden = app
        .request(
            Method::GET,
            &format!("/api/v1/report-documents/{}", "2".repeat(64)),
            Some(&token),
            None,
        )
        .await;
    assert_eq!(
        (
            hidden.body["standing"].clone(),
            hidden.body["productions"].clone()
        ),
        (serde_json::json!("unknown"), serde_json::json!([]))
    );
    let partial = app.request(Method::GET, &base, Some(&token), None).await;
    assert_eq!(
        (partial.status, partial.detail()),
        (StatusCode::NOT_FOUND, "Project not found.")
    );
    // Seen whole now, the image granted too: a run whose export carried a repository the reader never saw
    // stays hidden — its document and its standing — while the others are shown (decision 0042).
    fixtures::grant(&app.db, Some(reader), None, "container", image)
        .await
        .expect("grant");
    let carried = run(
        &app,
        project,
        "produced",
        &manifest,
        &format!("repo:{repository} repo:999999"),
    )
    .await;
    fixtures::execute(
        &app.db,
        &format!("update t_report_run set output_sha256 = '{}', package_sha256 = '{}' where id = {carried}", "4".repeat(64), "5".repeat(64)),
    )
    .await
    .expect("digests");
    let shown = app
        .request(
            Method::GET,
            &format!("/api/v1/report-documents/{}", "2".repeat(64)),
            Some(&token),
            None,
        )
        .await;
    assert_eq!(shown.body["standing"], "withdrawn", "{}", shown.text);
    let unseen = app
        .request(
            Method::GET,
            &format!("/api/v1/report-documents/{}", "4".repeat(64)),
            Some(&token),
            None,
        )
        .await;
    assert_eq!(unseen.body["standing"], "unknown");
    let hidden_document = app
        .request(
            Method::GET,
            &format!("{base}/{carried}/document"),
            Some(&token),
            None,
        )
        .await;
    assert_eq!(
        (hidden_document.status, hidden_document.detail()),
        (
            StatusCode::NOT_FOUND,
            format!("Report run {carried} not found.").as_str()
        )
    );
}
