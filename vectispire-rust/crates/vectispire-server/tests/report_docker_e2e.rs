//! A report plugin run for real through the control plane (`--features agent-docker-tests`: the database
//! `VECTISPIRE_TEST_DB_URL` names and a Docker daemon — fails without either, never skips): a request queued,
//! claimed by the control plane's own container endpoint (`DockerExecutor`), the signed image verified by the
//! pinned cosign, the export handed to it closed, its file checked, signed and packaged, and the package
//! downloaded and verified against the platform's published key.
//!
//! The plugin is Java's container suite's: distroless, signed keyless by Google's distroless identity, its
//! program a shell script in its arguments. Java's demonstration image (`vectispire-report-demo`) is built by
//! Jib in CI and is not used here.

#![expect(clippy::expect_used, clippy::indexing_slicing)]

use vectispire_domain::report_plugins::ReportPluginManifestExt;
mod doc_app;

use axum::http::{Method, StatusCode};
use doc_app::{App, now};
use serde_json::json;
use std::sync::Arc;
use vectispire_domain::role::Role;
use vectispire_kernel::digest::sha256_hex;
use vectispire_kernel::instant::Duration;
use vectispire_kernel::signing::DsseEnvelope;
use vectispire_server::reports::{self, DockerExecutor, ReportExecutor, ReportSettings, Reports};
use vectispire_storage::fixtures;

const SIGNED: &str = "gcr.io/distroless/static-debian12@sha256:d5563cc7f2f44313f332e91138cc8c6a158899afeeeab2fce3b0f9ccdb3cf9ee";

fn encryption_key() -> vectispire_crypto::EncryptionKey {
    use base64::Engine as _;
    vectispire_crypto::EncryptionKey::derive(
        &base64::engine::general_purpose::STANDARD.encode([1_u8; 32]),
    )
    .expect("key")
}

#[tokio::test]
async fn a_report_is_rendered_by_a_signed_image_and_its_package_verifies() {
    let docker = DockerExecutor::from_env(&|name| std::env::var(name).ok(), None).expect("daemon");
    let executor: Arc<dyn ReportExecutor> = Arc::new(docker);
    let app = App::reporting(
        "vectispire_rust_report_docker_e2e",
        vec![encryption_key()],
        Reports::new(Some(executor), &ReportSettings::default()).with_lease(Duration::minutes(17)),
    )
    .await;
    let admin = app.signed_in("admin", Role::Admin).await;
    let project = fixtures::project(&app.db, "Payments", now())
        .await
        .expect("project");
    let repository = fixtures::repository(&app.db, "https://git.example/payments.git", "payments")
        .await
        .expect("repository");
    fixtures::file_in_project(&app.db, true, repository, project)
        .await
        .expect("filed");
    let manifest: vectispire_domain::report_plugins::ReportPluginManifest =
        serde_json::from_value(json!({
            "id": "vectispire-rust-agent-test-e2e",
            "name": "Digest",
            "image": SIGNED,
            "export_schema": 1,
            "arguments": ["-c", "printf 'export_sha256\\n%s\\n' \"$(sha256sum \"$1\" | cut -d ' ' -f 1)\" > \"$2\"",
                          "probe", "{input}", "{output}"],
            "output": "digest.csv",
            "media_type": "text/csv",
            "max_output_bytes": 1_048_576,
            "timeout_seconds": 120,
            "signature": {"identity": "keyless@distroless.iam.gserviceaccount.com",
                          "issuer": "https://accounts.google.com"},
        }))
        .expect("manifest");
    manifest.validated().expect("valid");
    let digest = manifest.digest();
    let stored = serde_json::to_string(&manifest).expect("json");
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_report_plugin (id, name, approved_digest, enabled, revision, created_at, created_by,
                    updated_at, updated_by)
             values ('vectispire-rust-agent-test-e2e', 'Digest', '{digest}', true, 0, '2026-05-01 10:00:00',
                     'governor', '2026-05-01 10:00:00', 'governor')"
        ),
    )
    .await
    .expect("plugin");
    fixtures::execute_bound(
        &app.db,
        "insert into t_report_plugin_manifest (digest, plugin_id, manifest, status, registered_at, registered_by,
                registered_by_id, approved_at, approved_by, approved_by_id, approval_four_eyes)
         values (?, 'vectispire-rust-agent-test-e2e', ?, 'approved', '2026-05-01 10:00:00', 'governor', 1,
                 '2026-05-01 11:00:00', 'ciso', 2, true)",
        &[&digest, &stored],
    )
    .await
    .expect("manifest");
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_report_plugin_activation (plugin_id, project_id, activated_at, activated_by)
             values ('vectispire-rust-agent-test-e2e', {project}, '2026-05-01 12:00:00', 'ciso')"
        ),
    )
    .await
    .expect("activation");

    let asked = app
        .request(
            Method::POST,
            &format!("/api/v1/projects/{project}/reports"),
            Some(&admin),
            Some(json!({"pluginId": "vectispire-rust-agent-test-e2e"})),
        )
        .await;
    assert_eq!(asked.status, StatusCode::ACCEPTED, "{}", asked.text);
    let id = asked.body["id"].as_i64().expect("id");
    assert_eq!(reports::drain(&app.state).await.expect("drain"), 1);

    let run = app
        .request(
            Method::GET,
            &format!("/api/v1/projects/{project}/reports/{id}"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(run.body["state"], "produced", "{}", run.text);
    let export = vectispire_storage::report_runs::export(&app.db, id)
        .await
        .expect("read")
        .expect("the export kept with the run");
    let expected = format!("export_sha256\n{}\n", sha256_hex(&export));
    assert_eq!(run.body["outputSha256"], sha256_hex(expected.as_bytes()));

    let document = app
        .request(
            Method::GET,
            &format!("/api/v1/projects/{project}/reports/{id}/document"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(document.status, StatusCode::OK);
    let entries =
        vectispire_domain::checklists::document_zip::entries(&document.bytes).expect("zip");
    assert_eq!(entries[0], ("digest.csv".to_owned(), expected.into_bytes()));
    let envelope: DsseEnvelope = serde_json::from_slice(&entries[1].1).expect("envelope");
    let published = app
        .state
        .documents
        .signing
        .published(vectispire_server::signing::Store::from(&app.state))
        .await
        .expect("keys");
    let key = vectispire_crypto::cosign::PublicKey::parse(&published[0].public_key).expect("key");
    assert!(key.verify_dsse(&envelope));
}
