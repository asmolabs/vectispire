//! `GET /api/v1/agent/plugins/{id}/{digest}` against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL
//! or PostgreSQL), through the router the binary serves — Java's `PluginsRoutesTest` cases for the
//! fetch. Fails without the URL: a suite that skips itself reports green having checked nothing.
//!
//! The stored rows are the JSON Java's registration writes (Jackson 2, nulls written), with the
//! digests the JVM computed for them (`parity/Plugins.java`).

#![allow(clippy::expect_used)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::Value;
use std::net::SocketAddr;
use tower::ServiceExt as _;
use vectispire_domain::instant::Instant;
use vectispire_domain::plugins::PluginManifest;
use vectispire_server::clock::Clock;
use vectispire_server::{AppState, router};
use vectispire_storage::{Database, fixtures, migrate};

/// `PluginsRoutesTest`'s signed manifest as Java's registration stores it; its digest, from the JVM.
const SIGNED: &str = r#"{"id":"acme-lint","name":"ACME house rules","image":"registry.acme.internal/sec/acme-lint@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","languages":["java","kotlin"],"arguments":["--sarif","{output}","{source}"],"output":"results.sarif","exit_codes":[0,1],"network":false,"network_justification":null,"timeout_seconds":600,"signature":{"identity":null,"issuer":null,"public_key":"-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEhm3H+258usrgldBUFUFN9WFtNT21\nIV1MQgw1S41uz9HTMzDeHNZ9+PsTOW6xznu1CIrVOSLBcsTdCfoM911hVg==\n-----END PUBLIC KEY-----\n"},"schema_version":"1.0"}"#;
const SIGNED_DIGEST: &str = "9ab38d17ec777087600f3127acc271f0f3284fd0556904e3cdf554f68881565c";

/// `PluginManifestTest.manifest()` as a release before `schema_version` stored it — the field absent.
const UNVERSIONED: &str = r#"{"id":"acme-lint","name":"ACME house rules","image":"registry.acme.internal/sec/acme-lint@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","languages":["java","kotlin"],"arguments":["--sarif","{output}","{source}"],"output":"results.sarif","exit_codes":[0],"network":false,"network_justification":null,"timeout_seconds":600,"signature":null}"#;
const UNVERSIONED_DIGEST: &str = "fcead9bd3036bf22242a315233a9b9328e4021d583110dafc55d46b9c1968010";

const AGENT: &str = "0f6a3c1e-5b2d-4e8f-9a7c-1d2e3f4a5b6c";

struct App {
    router: Router,
    db: Database,
    clock: Clock,
}

impl App {
    async fn new(name: &str) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::fresh_database(&url, &format!("vectispire_rust_plugins_{name}"))
            .await
            .expect("a fresh database");
        migrate::migrate(&db).await.expect("migrate");
        let clock = Clock::fixed(Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant"));
        let key = vectispire_crypto::EncryptionKey::derive(
            "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
        )
        .expect("key");
        let state = AppState::configured(
            db.clone(),
            clock.clone(),
            vec![key],
            Default::default(),
            vectispire_server::outbound::Outbound::unrestricted(),
        )
        .expect("state");
        let router =
            router(state, None).layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        Self { router, db, clock }
    }

    /// An integration key carrying `scopes`; the key itself, as it was shown once.
    async fn integration_key(&self, id: &str, scopes: &str) -> String {
        let key = format!("zsk_{}", id.replace('-', "").repeat(2));
        let hash = vectispire_crypto::hash_password_with(&key, 64, 1, 1).expect("hash");
        fixtures::api_key(
            &self.db,
            id,
            &key[..12],
            &hash,
            scopes,
            None,
            self.clock.now(),
        )
        .await
        .expect("key");
        key
    }

    /// An enabled agent whose key carries `scopes`; the key.
    async fn agent_with_scopes(&self, scopes: &str) -> String {
        let key_id = format!("{}k", &AGENT[..35]);
        let key = self.integration_key(&key_id, scopes).await;
        let agent = fixtures::AgentFixture {
            id: AGENT,
            name: "builder",
            key_id: &key_id,
            enabled: true,
            max_concurrent: Some(4),
            signing_public_key: None,
        };
        fixtures::agent(&self.db, &agent, self.clock.now())
            .await
            .expect("agent");
        key
    }

    async fn agent(&self) -> String {
        self.agent_with_scopes("agent").await
    }

    async fn store(&self, digest: &str, plugin: &str, manifest: &str) {
        fixtures::plugin_manifest(&self.db, digest, plugin, manifest, self.clock.now())
            .await
            .expect("manifest");
    }

    async fn fetch(
        &self,
        id: &str,
        digest: &str,
        key: Option<&str>,
    ) -> (StatusCode, String, Value) {
        let mut request = Request::builder()
            .method(Method::GET)
            .uri(format!("/api/v1/agent/plugins/{id}/{digest}"))
            .header(header::USER_AGENT, "agent-test");
        if let Some(key) = key {
            request = request.header(header::AUTHORIZATION, format!("Bearer {key}"));
        }
        let response = self
            .router
            .clone()
            .oneshot(request.body(Body::empty()).expect("request"))
            .await
            .expect("response");
        let status = response.status();
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        (
            status,
            content_type,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
}

#[tokio::test]
async fn the_agent_fetches_the_manifest_as_it_was_declared_digest_and_all() {
    let app = App::new("served").await;
    app.store(SIGNED_DIGEST, "acme-lint", SIGNED).await;
    let key = app.agent().await;

    let (status, content_type, served) = app.fetch("acme-lint", SIGNED_DIGEST, Some(&key)).await;

    assert_eq!(status, StatusCode::OK, "{served}");
    assert_eq!(content_type, "application/json");
    let declared: Value = serde_json::from_str(SIGNED).expect("json");
    assert_eq!(
        served, declared,
        "every field, every null, as Jackson writes them"
    );
    // What the agent reads is what it checks against the task's digest.
    let read = PluginManifest::read(&served.to_string()).expect("a manifest");
    assert_eq!(read.digest().as_str(), SIGNED_DIGEST);
}

#[tokio::test]
async fn an_older_manifest_a_queued_task_names_is_still_served() {
    let app = App::new("older").await;
    app.store(UNVERSIONED_DIGEST, "acme-lint", UNVERSIONED)
        .await;
    app.store(SIGNED_DIGEST, "acme-lint", SIGNED).await;
    let key = app.agent().await;

    let (status, _, served) = app.fetch("acme-lint", UNVERSIONED_DIGEST, Some(&key)).await;

    assert_eq!(status, StatusCode::OK, "{served}");
    assert_eq!(served["schema_version"], "1.0", "absent is read as 1.0");
    assert_eq!(served["exit_codes"], serde_json::json!([0]));
    assert_eq!(served["signature"], Value::Null);
    assert_eq!(
        app.fetch("acme-lint", SIGNED_DIGEST, Some(&key)).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_digest_under_another_plugins_id_is_not_that_plugin() {
    let app = App::new("other_id").await;
    // A row that hashes to its key: only the id is wrong.
    app.store(SIGNED_DIGEST, "acme-lint", SIGNED).await;
    let key = app.agent().await;

    let (status, content_type, problem) = app.fetch("dormant", SIGNED_DIGEST, Some(&key)).await;

    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(content_type, "application/problem+json");
    assert_eq!(problem["code"], "not-found");
    assert_eq!(
        problem["detail"],
        format!("No plugin dormant with manifest {SIGNED_DIGEST}.")
    );
    let (status, _, problem) = app.fetch("acme-lint", UNVERSIONED_DIGEST, Some(&key)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "a digest no plugin ever had");
    assert_eq!(
        problem["detail"],
        format!("No plugin acme-lint with manifest {UNVERSIONED_DIGEST}.")
    );
}

#[tokio::test]
async fn a_manifest_edited_in_the_database_is_served_to_nobody() {
    let app = App::new("tampered").await;
    app.store(SIGNED_DIGEST, "acme-lint", SIGNED).await;
    let key = app.agent().await;
    assert_eq!(
        app.fetch("acme-lint", SIGNED_DIGEST, Some(&key)).await.0,
        StatusCode::OK
    );

    // Somebody with the database edits the arguments in place, under the same key.
    fixtures::execute(
        &app.db,
        &format!("update t_plugin_manifest set manifest = replace(manifest, '--sarif', '--everything') where digest = '{SIGNED_DIGEST}'"),
    )
    .await
    .expect("tamper");

    let (status, _, problem) = app.fetch("acme-lint", SIGNED_DIGEST, Some(&key)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{problem}");
    assert_eq!(
        problem["detail"],
        format!("No plugin acme-lint with manifest {SIGNED_DIGEST}.")
    );
}

#[tokio::test]
async fn a_row_that_is_no_manifest_is_an_internal_failure_never_quoted() {
    let app = App::new("unreadable").await;
    app.store(SIGNED_DIGEST, "acme-lint", r#"{"languages":["cobol"]}"#)
        .await;
    let key = app.agent().await;

    let (status, _, problem) = app.fetch("acme-lint", SIGNED_DIGEST, Some(&key)).await;

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(problem["code"], "unexpected-failure");
    assert!(problem["correlationId"].is_string(), "{problem}");
    assert!(!problem.to_string().contains("cobol"), "{problem}");
}

#[tokio::test]
async fn only_an_agent_fetches_a_manifest() {
    let app = App::new("agents_only").await;
    app.store(SIGNED_DIGEST, "acme-lint", SIGNED).await;

    let (status, _, problem) = app.fetch("acme-lint", SIGNED_DIGEST, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        problem["detail"],
        "API key absent, invalid, or without the \"agent\" scope."
    );

    // An agent's key, enabled, but without the scope.
    let key = app.agent_with_scopes("scan").await;
    let (status, _, _) = app.fetch("acme-lint", SIGNED_DIGEST, Some(&key)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
