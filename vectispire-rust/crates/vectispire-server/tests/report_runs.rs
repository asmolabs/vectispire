//! Report runs carried out, against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL) — Java's
//! `ReportRunsRoutesTest`, `ReportRunLeaseRoutesTest`, `ReportExportCeilingRoutesTest` and
//! `ReportRunQueueIntegrationTest`, carried: a request queued or refused before anything is queued, the claim
//! settling again what moved, each outcome recorded and audited, a produced file checked, signed and packaged,
//! the lease's two sweeps, the evidence window's purge. The container endpoint is a test executor here: the
//! real one runs in `report_docker_e2e.rs`. Every refusal fails on the guard it names. Fails without the URL,
//! never skips.

#![expect(clippy::expect_used, clippy::too_many_lines, clippy::indexing_slicing)]

use vectispire_domain::report_plugins::ReportPluginManifestExt;
mod doc_app;

use axum::http::{Method, StatusCode};
use doc_app::{App, now};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use vectispire_domain::report_plugins::ReportPluginManifest;
use vectispire_domain::report_runs::{Outcome, RunReason};
use vectispire_domain::role::Role;
use vectispire_kernel::digest::sha256_hex;
use vectispire_kernel::instant::Duration;
use vectispire_kernel::signing::DsseEnvelope;
use vectispire_server::reports::{self, Rendering, ReportExecutor, ReportSettings, Reports};
use vectispire_storage::{Database, fixtures};

const CSV: &[u8] = b"target,severity,count\nPayments,high,1\n";
const IMAGE: &str =
    "ghcr.io/acme/reports@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn encryption_key() -> vectispire_crypto::EncryptionKey {
    use base64::Engine as _;
    vectispire_crypto::EncryptionKey::derive(
        &base64::engine::general_purpose::STANDARD.encode([1_u8; 32]),
    )
    .expect("key")
}

/// The container endpoint, standing in: answers what it was told to, keeps what it was handed, and runs a
/// statement on the database while "the plugin runs" when asked to.
#[derive(Debug)]
struct Fake {
    answer: Mutex<Outcome>,
    handed: Mutex<Vec<(i64, Vec<u8>)>>,
    meanwhile: Mutex<Option<(Database, String)>>,
}

impl Fake {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            answer: Mutex::new(Outcome::Produced(CSV.to_vec())),
            handed: Mutex::new(Vec::new()),
            meanwhile: Mutex::new(None),
        })
    }

    fn answer(&self, outcome: Outcome) {
        *self.answer.lock().expect("lock") = outcome;
    }

    fn handed(&self) -> Vec<(i64, Vec<u8>)> {
        self.handed.lock().expect("lock").clone()
    }
}

impl ReportExecutor for Fake {
    fn render<'a>(&'a self, manifest: &'a ReportPluginManifest, export: &'a [u8]) -> Rendering<'a> {
        Box::pin(async move {
            self.handed
                .lock()
                .expect("lock")
                .push((manifest.max_output_bytes(), export.to_vec()));
            let meanwhile = self.meanwhile.lock().expect("lock").take();
            if let Some((db, sql)) = meanwhile {
                fixtures::execute(&db, &sql).await.expect("meanwhile");
            }
            self.answer.lock().expect("lock").clone()
        })
    }
}

async fn app(name: &str, fake: Option<&Arc<Fake>>) -> App {
    let executor = fake.map(|f| Arc::clone(f) as Arc<dyn ReportExecutor>);
    App::reporting(
        &format!("vectispire_rust_report_runs_{name}"),
        vec![encryption_key()],
        Reports::new(executor, &ReportSettings::default()).with_lease(Duration::minutes(17)),
    )
    .await
}

/// A project of one repository, scanned, with one open issue.
async fn project(app: &App) -> (i64, i64) {
    let project = fixtures::project(&app.db, "Payments", now())
        .await
        .expect("project");
    let repository = fixtures::repository(&app.db, "https://git.example/payments.git", "payments")
        .await
        .expect("repository");
    fixtures::file_in_project(&app.db, true, repository, project)
        .await
        .expect("filed");
    (project, repository)
}

fn manifest(id: &str, export_schema: i32) -> ReportPluginManifest {
    serde_json::from_value(json!({
        "id": id,
        "name": "Acme CSV",
        "image": IMAGE,
        "export_schema": export_schema,
        "arguments": ["{input}", "{output}"],
        "output": "summary.csv",
        "media_type": "text/csv",
        "max_output_bytes": 1_048_576,
        "timeout_seconds": 60,
        "signature": {
            "identity": "https://github.com/acme/reports/.github/workflows/release.yml@refs/tags/v1",
            "issuer": "https://token.actions.githubusercontent.com"
        }
    }))
    .expect("manifest")
}

/// A report plugin with an approved manifest, enabled and switched on for `project`: its manifest's digest.
async fn plugin(app: &App, id: &str, project: i64, export_schema: i32) -> String {
    let manifest = manifest(id, export_schema);
    manifest.validated().expect("valid");
    let digest = manifest.digest();
    let stored = serde_json::to_string(&manifest).expect("json");
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_report_plugin (id, name, approved_digest, pending_digest, enabled, revision, created_at,
                    created_by, updated_at, updated_by)
             values ('{id}', 'Acme CSV', '{digest}', null, true, 0, '2026-05-01 10:00:00', 'governor',
                     '2026-05-01 10:00:00', 'governor')"
        ),
    )
    .await
    .expect("plugin");
    // The stored JSON holds no backslash nor quote a literal would mangle.
    assert!(!stored.contains(['\\', '\'']));
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_report_plugin_manifest (digest, plugin_id, manifest, status, registered_at, registered_by,
                    registered_by_id, approved_at, approved_by, approved_by_id, approval_four_eyes)
             values ('{digest}', '{id}', '{stored}', 'approved', '2026-05-01 10:00:00', 'governor', 1,
                     '2026-05-01 11:00:00', 'ciso', 2, true)"
        ),
    )
    .await
    .expect("manifest");
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_report_plugin_activation (plugin_id, project_id, activated_at, activated_by)
             values ('{id}', {project}, '2026-05-01 12:00:00', 'ciso')"
        ),
    )
    .await
    .expect("activation");
    digest
}

async fn ask(app: &App, token: &str, project: i64, plugin: &str) -> doc_app::Reply {
    app.send(
        Method::POST,
        &format!("/api/v1/projects/{project}/reports"),
        Some(token),
        Some(json!({ "pluginId": plugin })),
        &[("accept-language", "fr-BE,fr;q=0.9")],
    )
    .await
}

async fn run(app: &App, token: &str, project: i64, run: i64) -> Value {
    let reply = app
        .request(
            Method::GET,
            &format!("/api/v1/projects/{project}/reports/{run}"),
            Some(token),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    reply.body
}

async fn audited(app: &App, operation: &str) -> Vec<String> {
    fixtures::texts(
        &app.db,
        &format!(
            "select description from t_audit_log where operation_type = '{operation}' order by id"
        ),
    )
    .await
    .expect("audit")
}

#[tokio::test]
async fn a_report_is_queued_rendered_checked_signed_and_downloaded() {
    let fake = Fake::new();
    let app = app("produced", Some(&fake)).await;
    let admin = app.signed_in("admin", Role::Admin).await;
    let (project, repository) = project(&app).await;
    let digest = plugin(&app, "acme-csv", project, 1).await;

    let asked = ask(&app, &admin, project, "acme-csv").await;
    assert_eq!(asked.status, StatusCode::ACCEPTED, "{}", asked.text);
    assert_eq!(asked.body["state"], "pending");
    assert_eq!(asked.body["requestedBy"], "admin");
    assert_eq!(asked.body["requestedAt"], "2026-06-01T12:00:00Z");
    let id = asked.body["id"].as_i64().expect("id");
    let again = ask(&app, &admin, project, "acme-csv").await;
    assert_eq!(
        (again.status, again.body["code"].as_str(), again.detail()),
        (
            StatusCode::CONFLICT,
            Some("report-run-in-progress"),
            format!(
                "A report of \"acme-csv\" for project {project} is already pending or running: it is the one to wait for."
            )
            .as_str()
        )
    );
    assert_eq!(
        audited(&app, "REPORT_REQUESTED").await,
        [format!(
            "Report requested of report plugin \"acme-csv\" for project \"Payments\" ({project}), run {id}: queued for the control plane's executor."
        )]
    );

    assert_eq!(reports::drain(&app.state).await.expect("drain"), 1);
    let handed = fake.handed();
    assert_eq!(handed.len(), 1, "the export reached the plugin once");
    let (ceiling, export) = &handed[0];
    let parsed: Value = serde_json::from_slice(export).expect("export");
    assert_eq!(parsed["schema"], "vectispire-project-export");
    assert!(parsed["export"]["requester"]["account_id"].is_number());
    assert_eq!(
        parsed["export"]["locale"], "fr-BE",
        "the requester's locale, kept with the run"
    );
    assert!(*ceiling <= 1_048_576);

    let produced = run(&app, &admin, project, id).await;
    assert_eq!(produced["state"], "produced", "{produced}");
    assert!(produced["reason"].is_null() && produced["detail"].is_null());
    assert_eq!(produced["manifestDigest"], digest.as_str());
    assert_eq!(
        produced["imageDigest"],
        format!("sha256:{}", "a".repeat(64))
    );
    assert_eq!(produced["outputSha256"], sha256_hex(CSV));
    assert_eq!(produced["outputSize"], CSV.len());
    assert_eq!(produced["outputMediaType"], "text/csv");
    assert_eq!(produced["exitCode"], 0);
    assert_eq!(produced["exportSha256"], sha256_hex(export));
    assert_eq!(produced["exportSchemaVersion"], "1.1");
    assert_eq!(
        produced["signerIdentity"],
        "https://github.com/acme/reports/.github/workflows/release.yml@refs/tags/v1"
    );
    assert_eq!(produced["startedAt"], "2026-06-01T12:00:00Z");
    let recorded = fixtures::texts(
        &app.db,
        &format!("select export_targets from t_report_run where id = {id}"),
    )
    .await
    .expect("targets");
    assert_eq!(recorded, [format!("repo:{repository}")]);
    assert_eq!(
        fixtures::scalar(
            &app.db,
            &format!("select count(*) from t_report_run where id = {id} and active_key is null and claimed_by is null")
        )
        .await
        .expect("count"),
        1,
        "the plugin's turn for the project released"
    );

    // The package: the file byte for byte and its provenance, signed by the platform's key inside DSSE.
    let document = app
        .request(
            Method::GET,
            &format!("/api/v1/projects/{project}/reports/{id}/document"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(document.status, StatusCode::OK, "{}", document.text);
    assert_eq!(sha256_hex(&document.bytes), produced["packageSha256"]);
    let entries =
        vectispire_domain::checklists::document_zip::entries(&document.bytes).expect("a zip");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0], ("summary.csv".to_owned(), CSV.to_vec()));
    assert_eq!(entries[1].0, "provenance.json");
    let envelope: DsseEnvelope = serde_json::from_slice(&entries[1].1).expect("envelope");
    let published = app
        .state
        .documents
        .signing
        .published(vectispire_server::signing::Store::from(&app.state))
        .await
        .expect("keys");
    let key = vectispire_crypto::cosign::PublicKey::parse(&published[0].public_key).expect("key");
    assert!(key.verify_dsse(&envelope), "signed by the platform's key");
    assert_eq!(produced["signingKeyId"], published[0].key_id.as_str());
    let statement: Value = {
        use base64::Engine as _;
        serde_json::from_slice(
            &base64::engine::general_purpose::STANDARD
                .decode(&envelope.payload)
                .expect("base64"),
        )
        .expect("statement")
    };
    assert_eq!(statement["subject"][0]["digest"]["sha256"], sha256_hex(CSV));
    assert_eq!(
        statement["predicateType"],
        "https://vectispire.dev/report-provenance/v1"
    );
    let predicate = &statement["predicate"];
    assert_eq!(predicate["run"]["id"], id);
    assert_eq!(predicate["run"]["exportedAt"], produced["exportedAt"]);
    assert_eq!(predicate["run"]["finishedAt"], produced["finishedAt"]);
    assert_eq!(predicate["export"]["sha256"], sha256_hex(export));
    assert_eq!(predicate["export"]["id"], parsed["export"]["id"]);
    assert_eq!(predicate["plugin"]["manifestDigest"], digest.as_str());
    assert_eq!(predicate["project"]["name"], "Payments");

    let exported = audited(&app, "PROJECT_EXPORTED").await;
    assert_eq!(exported.len(), 1);
    assert!(exported[0].starts_with(&format!(
        "Project export handed to report plugin \"acme-csv\", export.json SHA-256 {}: run {id}, manifest {digest}",
        sha256_hex(export)
    )), "{}", exported[0]);
    let production = audited(&app, "REPORT_PRODUCED").await;
    assert_eq!(production.len(), 1);
    assert!(production[0].starts_with(&format!(
        "Report run {id} produced: output {}, package {},",
        sha256_hex(CSV),
        produced["packageSha256"].as_str().expect("package")
    )));
    assert_eq!(
        fixtures::scalar(
            &app.db,
            &format!("select count(*) from t_report_export where run_id = {id}")
        )
        .await
        .expect("export"),
        1
    );

    // Ended: the plugin may be asked again.
    assert_eq!(
        ask(&app, &admin, project, "acme-csv").await.status,
        StatusCode::ACCEPTED
    );
}

#[tokio::test]
async fn a_request_is_refused_before_anything_is_queued() {
    let fake = Fake::new();
    let app = app("refusals", Some(&fake)).await;
    let admin = app.signed_in("admin", Role::Admin).await;
    let governor = app.signed_in("governor", Role::Superuser).await;
    let outsider = app.signed_in("outsider", Role::User).await;
    let (project, _) = project(&app).await;
    plugin(&app, "acme-csv", project, 1).await;
    let (other, _) = {
        let other = fixtures::project(&app.db, "Other", now())
            .await
            .expect("project");
        (other, ())
    };
    let count = || async {
        fixtures::scalar(&app.db, "select count(*) from t_report_run")
            .await
            .expect("count")
    };

    vectispire_storage::settings::put(&app.db, "target_visibility", "assigned")
        .await
        .expect("restrict");
    let hidden = ask(&app, &outsider, project, "acme-csv").await;
    assert_eq!(
        (hidden.status, hidden.detail()),
        (StatusCode::NOT_FOUND, "Project not found.")
    );
    vectispire_storage::settings::put(&app.db, "target_visibility", "everyone")
        .await
        .expect("open");
    assert_eq!(
        ask(&app, &outsider, project, "acme-csv").await.status,
        StatusCode::ACCEPTED,
        "the visibility, and nothing else, refused the outsider"
    );
    fixtures::execute(&app.db, "delete from t_report_run")
        .await
        .expect("cleared");
    assert_eq!(
        ask(&app, &governor, project, "acme-csv").await.status,
        StatusCode::FORBIDDEN
    );
    let blank = app
        .request(
            Method::POST,
            &format!("/api/v1/projects/{project}/reports"),
            Some(&admin),
            Some(json!({"pluginId": "  "})),
        )
        .await;
    assert_eq!(blank.status, StatusCode::BAD_REQUEST);
    let unknown = ask(&app, &admin, project, "nope").await;
    assert_eq!(
        (unknown.status, unknown.detail()),
        (
            StatusCode::NOT_FOUND,
            format!("Report plugin \"nope\" is not switched on for project {project}.").as_str()
        )
    );
    let elsewhere = ask(&app, &admin, other, "acme-csv").await;
    assert_eq!(
        elsewhere.detail(),
        format!("Report plugin \"acme-csv\" is not switched on for project {other}."),
        "registered, but not switched on there: the same words"
    );
    fixtures::execute(&app.db, "update t_report_plugin set enabled = false")
        .await
        .expect("disabled");
    let disabled = ask(&app, &admin, project, "acme-csv").await;
    assert_eq!(
        (disabled.status, disabled.body["code"].as_str()),
        (StatusCode::CONFLICT, Some("report-plugin-disabled"))
    );
    fixtures::execute(
        &app.db,
        "update t_report_plugin set enabled = true, approved_digest = null",
    )
    .await
    .expect("unapproved");
    let unapproved = ask(&app, &admin, project, "acme-csv").await;
    assert_eq!(
        (unapproved.status, unapproved.body["code"].as_str()),
        (StatusCode::CONFLICT, Some("report-plugin-not-approved"))
    );
    assert_eq!(count().await, 0, "nothing queued by a refusal");
    assert!(fake.handed().is_empty());

    // No container endpoint: judged, then refused — Java's answer where the built-in worker is off.
    let bare = app_without_executor(&app).await;
    let asked = ask(&bare, &admin, project, "acme-csv").await;
    assert_eq!(
        (asked.status, asked.body["code"].as_str()),
        (StatusCode::CONFLICT, Some("report-executor-unavailable"))
    );
}

/// Another instance over the same database, without an executor.
async fn app_without_executor(app: &App) -> App {
    App::over(
        &app.db,
        vec![encryption_key()],
        vectispire_server::signing::SigningSettings::default(),
    )
    .await
}

#[tokio::test]
async fn the_claim_settles_again_what_moved_since_the_request() {
    let fake = Fake::new();
    let app = app("claim", Some(&fake)).await;
    let admin = app.signed_in("admin", Role::Admin).await;
    let (project, _) = project(&app).await;
    plugin(&app, "acme-csv", project, 1).await;

    // Switched off since the request.
    let first = ask(&app, &admin, project, "acme-csv").await.body["id"]
        .as_i64()
        .expect("id");
    fixtures::execute(&app.db, "update t_report_plugin set enabled = false")
        .await
        .expect("disabled");
    reports::drain(&app.state).await.expect("drain");
    let failed = run(&app, &admin, project, first).await;
    assert_eq!(
        (failed["state"].as_str(), failed["reason"].as_str()),
        (Some("failed"), Some("plugin_unavailable"))
    );
    assert!(fake.handed().is_empty(), "nothing rendered");
    fixtures::execute(&app.db, "update t_report_plugin set enabled = true")
        .await
        .expect("enabled");

    // The requester deactivated since.
    let second = ask(&app, &admin, project, "acme-csv").await.body["id"]
        .as_i64()
        .expect("id");
    fixtures::execute(
        &app.db,
        "update t_user set is_active = false where username = 'admin'",
    )
    .await
    .expect("deactivated");
    reports::drain(&app.state).await.expect("drain");
    fixtures::execute(
        &app.db,
        "update t_user set is_active = true where username = 'admin'",
    )
    .await
    .expect("active");
    let refused = run(&app, &admin, project, second).await;
    assert_eq!(refused["reason"], "requester_not_allowed");
    assert_eq!(
        refused["detail"],
        "The account that requested it is no longer active. Nothing was run."
    );
    assert!(fake.handed().is_empty());

    // The requester demoted to a role that may not ask: the export is built for them alone.
    let third = ask(&app, &admin, project, "acme-csv").await.body["id"]
        .as_i64()
        .expect("id");
    fixtures::execute(
        &app.db,
        "update t_user set role = 'SUPERUSER' where username = 'admin'",
    )
    .await
    .expect("demoted");
    reports::drain(&app.state).await.expect("drain");
    fixtures::execute(
        &app.db,
        "update t_user set role = 'ADMIN' where username = 'admin'",
    )
    .await
    .expect("restored");
    assert_eq!(
        run(&app, &admin, project, third).await["reason"],
        "requester_not_allowed"
    );
    assert!(fake.handed().is_empty());

    // A manifest reading a major this build no longer produces: refused, never handed another.
    let (other, _) = {
        let other = fixtures::project(&app.db, "Other", now())
            .await
            .expect("project");
        let repository = fixtures::repository(&app.db, "https://git.example/other.git", "other")
            .await
            .expect("repository");
        fixtures::file_in_project(&app.db, true, repository, other)
            .await
            .expect("filed");
        (other, ())
    };
    plugin(&app, "acme-v2", other, 2).await;
    let fourth = ask(&app, &admin, other, "acme-v2").await.body["id"]
        .as_i64()
        .expect("id");
    reports::drain(&app.state).await.expect("drain");
    let refused = run(&app, &admin, other, fourth).await;
    assert_eq!(
        (refused["state"].as_str(), refused["reason"].as_str()),
        (Some("refused"), Some("export_schema_unavailable"))
    );
    assert!(fake.handed().is_empty());
    assert!(
        audited(&app, "PROJECT_EXPORTED").await.is_empty(),
        "nothing left the control plane"
    );
    assert_eq!(audited(&app, "REPORT_FAILED").await.len(), 3);
    assert_eq!(audited(&app, "REPORT_REFUSED").await.len(), 1);
}

#[tokio::test]
async fn each_outcome_is_recorded_as_its_state_and_audited() {
    let fake = Fake::new();
    let app = app("outcomes", Some(&fake)).await;
    let admin = app.signed_in("admin", Role::Admin).await;
    let (project, _) = project(&app).await;
    let digest = plugin(&app, "acme-csv", project, 1).await;
    let once = |outcome: Outcome| {
        let fake = Arc::clone(&fake);
        let app = &app;
        let admin = admin.clone();
        async move {
            fake.answer(outcome);
            let id = ask(app, &admin, project, "acme-csv").await.body["id"]
                .as_i64()
                .expect("id");
            reports::drain(&app.state).await.expect("drain");
            run(app, &admin, project, id).await
        }
    };

    // Refused by its provenance: nothing reached the plugin.
    let unverified = once(Outcome::refused(
        RunReason::SignatureUnverified,
        "Its image's signature was not verified.",
    ))
    .await;
    assert_eq!(
        (unverified["state"].as_str(), unverified["reason"].as_str()),
        (Some("refused"), Some("signature_unverified"))
    );
    assert!(unverified["outputSha256"].is_null() && unverified["signerIdentity"].is_null());
    assert!(audited(&app, "PROJECT_EXPORTED").await.is_empty());
    let refusal = audited(&app, "REPORT_REFUSED").await;
    assert_eq!(
        refusal,
        [format!(
            "Report run {} of report plugin \"acme-csv\" for project {project} refused, signature_unverified, manifest {digest}: Its image's signature was not verified.",
            unverified["id"]
        )]
    );

    // Failed once the export may have been read: audited as handed over.
    let exited = once(Outcome::failed(
        RunReason::ExitCode,
        "It exited with 3. template missing",
        true,
    ))
    .await;
    assert_eq!(
        (exited["state"].as_str(), exited["reason"].as_str()),
        (Some("failed"), Some("exit_code"))
    );
    assert_eq!(audited(&app, "PROJECT_EXPORTED").await.len(), 1);
    assert!(
        audited(&app, "REPORT_FAILED").await[0]
            .ends_with("failed, exit_code: It exited with 3. template missing")
    );

    // A page dressed as a CSV: refused, never signed, its digest and its signer kept.
    let page = b"<html><script>fetch('/api/v1/users')</script></html>\n";
    let disguised = once(Outcome::Produced(page.to_vec())).await;
    assert_eq!(
        (disguised["state"].as_str(), disguised["reason"].as_str()),
        (Some("refused"), Some("output_refused"))
    );
    assert_eq!(disguised["outputSha256"], sha256_hex(page));
    assert!(disguised["packageSha256"].is_null() && disguised["signingKeyId"].is_null());
    assert!(
        disguised["signerIdentity"].is_string(),
        "who vouched for the image is named"
    );
    assert!(
        disguised["detail"]
            .as_str()
            .expect("detail")
            .contains("HTML")
    );
    assert!(
        disguised["detail"]
            .as_str()
            .expect("detail")
            .ends_with("Nothing was signed, and the file was discarded.")
    );
    let none = app
        .request(
            Method::GET,
            &format!(
                "/api/v1/projects/{project}/reports/{}/document",
                disguised["id"]
            ),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(none.status, StatusCode::NOT_FOUND);

    // Withdrawn while it ran: the key does not sign what the governor has just disowned.
    *fake.meanwhile.lock().expect("lock") = Some((
        app.db.clone(),
        format!(
            "update t_report_plugin_manifest set status = 'withdrawn' where digest = '{digest}'"
        ),
    ));
    let withdrawn = once(Outcome::Produced(CSV.to_vec())).await;
    assert_eq!(
        (withdrawn["state"].as_str(), withdrawn["reason"].as_str()),
        (Some("failed"), Some("plugin_unavailable"))
    );
    assert_eq!(
        withdrawn["detail"],
        format!(
            "Its manifest {digest} was withdrawn while it ran: nothing was signed, and the file was discarded."
        )
    );
    assert!(withdrawn["packageSha256"].is_null());
    assert_eq!(
        fixtures::scalar(&app.db, "select count(*) from t_report_document")
            .await
            .expect("documents"),
        0
    );
}

#[tokio::test]
async fn a_run_no_longer_held_records_nothing_and_one_claim_wins() {
    let fake = Fake::new();
    let app = app("owner", Some(&fake)).await;
    let admin = app.signed_in("admin", Role::Admin).await;
    let (project, _) = project(&app).await;
    plugin(&app, "acme-csv", project, 1).await;
    let id = ask(&app, &admin, project, "acme-csv").await.body["id"]
        .as_i64()
        .expect("id");

    // Two executors racing on one run: exactly one takes it.
    let at = now();
    let (first, second) = tokio::join!(
        vectispire_storage::report_runs::take(&app.db, id, "one", at, at + Duration::minutes(17)),
        vectispire_storage::report_runs::take(&app.db, id, "two", at, at + Duration::minutes(17)),
    );
    assert_eq!(
        [first.expect("take"), second.expect("take")]
            .iter()
            .filter(|t| **t)
            .count(),
        1
    );
    let holder = fixtures::texts(
        &app.db,
        &format!("select claimed_by from t_report_run where id = {id}"),
    )
    .await
    .expect("holder");

    // Carried out by an executor that does not hold it: rendered, and nothing written.
    reports::execute(&app.state, id, "neither").await;
    let still = run(&app, &admin, project, id).await;
    assert_eq!(still["state"], "running");
    assert!(still["outputSha256"].is_null());
    assert_eq!(
        fixtures::scalar(&app.db, "select count(*) from t_report_document")
            .await
            .expect("documents"),
        0
    );
    assert!(audited(&app, "REPORT_PRODUCED").await.is_empty());
    // Its holder renews it; nobody else can.
    assert!(
        !vectispire_storage::report_runs::renew(&app.db, id, "neither", at + Duration::hours(1))
            .await
            .expect("renew")
    );
    assert!(
        vectispire_storage::report_runs::renew(&app.db, id, &holder[0], at + Duration::hours(1))
            .await
            .expect("renew")
    );
    // A run renewed between the sweep's read and its write keeps running: the write's own condition is the
    // lease, which is what holds in that race.
    assert!(
        !vectispire_storage::report_runs::fail_lapsed(
            &app.db,
            id,
            vectispire_domain::report_runs::sweep::LOST,
            at + Duration::minutes(30)
        )
        .await
        .expect("sweep")
    );
    assert_eq!(run(&app, &admin, project, id).await["state"], "running");
}

#[tokio::test]
async fn a_lapsed_lease_and_an_unclaimed_run_are_failed_by_every_instance() {
    let fake = Fake::new();
    let app = app("sweeps", Some(&fake)).await;
    let admin = app.signed_in("admin", Role::Admin).await;
    let (project, _) = project(&app).await;
    plugin(&app, "acme-csv", project, 1).await;
    let lost = ask(&app, &admin, project, "acme-csv").await.body["id"]
        .as_i64()
        .expect("id");
    assert_eq!(reports::claim(&app.state).await.expect("claim"), Some(lost));

    // An instance without an executor sweeps too — the worker's turn does not run there.
    let bare = app_without_executor(&app).await;
    assert_eq!(
        reports::sweep_once(&bare.state).await,
        (0, 0),
        "within its lease"
    );
    app.state.clock.advance(Duration::minutes(18));
    bare.state.clock.advance(Duration::minutes(18));
    assert_eq!(reports::sweep_once(&bare.state).await, (1, 0));
    let failed = run(&app, &admin, project, lost).await;
    assert_eq!(
        (failed["reason"].as_str(), failed["detail"].as_str()),
        (
            Some("executor_lost"),
            Some(
                "The executor that claimed this run stopped answering before it ended; nothing it produced is kept. Request the report again."
            )
        )
    );
    assert_eq!(
        audited(&app, "REPORT_FAILED").await,
        [format!(
            "Report run {lost} of report plugin \"acme-csv\" for project {project} failed, executor_lost: its executor stopped answering."
        )]
    );

    // Queued, and nothing at work for a whole lease: nobody is there to run it.
    let waiting = ask(&app, &admin, project, "acme-csv").await.body["id"]
        .as_i64()
        .expect("id");
    assert_eq!(
        reports::sweep_once(&bare.state).await,
        (0, 0),
        "asked within the lease"
    );
    bare.state.clock.advance(Duration::minutes(18));
    assert_eq!(reports::sweep_once(&bare.state).await, (0, 1));
    let unclaimed = run(&app, &admin, project, waiting).await;
    assert_eq!(unclaimed["reason"], "executor_unavailable");
    assert!(
        unclaimed["detail"]
            .as_str()
            .expect("detail")
            .starts_with("No executor claimed this run in the 17 minute(s)")
    );

    // A busy executor holds a run: one waiting is not failed for want of one.
    let held = ask(&app, &admin, project, "acme-csv").await.body["id"]
        .as_i64()
        .expect("id");
    fixtures::execute(&app.db, &format!("update t_report_run set state = 'running', claimed_by = 'busy', lease_expires_at = '2099-01-01 00:00:00' where id = {held}"))
        .await
        .expect("held");
    let (other, _) = {
        let other = fixtures::project(&app.db, "Other", now())
            .await
            .expect("project");
        (other, ())
    };
    plugin(&app, "acme-other", other, 1).await;
    let queued = fixtures::execute(
        &app.db,
        &format!("insert into t_report_run (project_id, plugin_id, state, active_key, requested_at, requested_by, requested_by_id)
                  values ({other}, 'acme-other', 'pending', 'acme-other@{other}', '2026-06-01 10:00:00', 'admin', 1)"),
    )
    .await;
    assert!(queued.is_ok());
    bare.state.clock.advance(Duration::minutes(18));
    assert_eq!(reports::sweep_once(&bare.state).await, (0, 0));
}

#[tokio::test]
async fn the_evidence_window_purges_the_bytes_and_keeps_the_run() {
    let fake = Fake::new();
    let app = app("retention", Some(&fake)).await;
    let admin = app.signed_in("admin", Role::Admin).await;
    let (project, _) = project(&app).await;
    plugin(&app, "acme-csv", project, 1).await;
    let id = ask(&app, &admin, project, "acme-csv").await.body["id"]
        .as_i64()
        .expect("id");
    reports::drain(&app.state).await.expect("drain");

    assert_eq!(
        reports::purge(&app.state).await,
        (0, 0),
        "within the 400 days"
    );
    fixtures::execute(
        &app.db,
        "delete from t_setting where `key` = 'evidence_retention_days'",
    )
    .await
    .expect("cleared");
    fixtures::execute(
        &app.db,
        "insert into t_setting (`key`, value) values ('evidence_retention_days', '0')",
    )
    .await
    .expect("unlimited");
    app.state.clock.advance(Duration::days(500));
    // The first session lapsed meanwhile.
    let admin = app.signed_in("later", Role::Admin).await;
    assert_eq!(
        reports::purge(&app.state).await,
        (0, 0),
        "zero keeps evidence for ever"
    );
    fixtures::execute(
        &app.db,
        "update t_setting set value = '30' where `key` = 'evidence_retention_days'",
    )
    .await
    .expect("thirty days");
    assert_eq!(reports::purge(&app.state).await, (1, 1));
    let kept = run(&app, &admin, project, id).await;
    assert_eq!(kept["state"], "produced");
    let purged = app
        .request(
            Method::GET,
            &format!("/api/v1/projects/{project}/reports/{id}/document"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(purged.status, StatusCode::NOT_FOUND);
    assert!(purged.detail().contains("purged past the evidence window"));
}

#[tokio::test]
async fn the_composition_starts_the_report_worker_and_its_sweeps() {
    let app = app("composition", None).await;
    let jobs = vectispire_server::maintenance::spawn(&app.state);
    let names: Vec<&str> = jobs.iter().map(|job| job.name).collect();
    for job in &jobs {
        job.handle.abort();
    }
    for expected in [
        "report-worker",
        "report-run-sweep",
        "report-evidence-retention",
    ] {
        assert!(
            names.contains(&expected),
            "{expected} is started: {names:?}"
        );
    }
}
