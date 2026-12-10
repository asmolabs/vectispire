//! A repository's API surface and the duplicate filings against a real server (`VECTISPIRE_TEST_DB_URL`,
//! MySQL or PostgreSQL) — Java's `ApiInventoryControllerTest`, `ApiInventoryServiceTest` (the overview's
//! deduplication and statuses, the purge's role, the export's bytes and name) and `RepositoryDuplicatesTest`.
//! Each refusal on the guard it names. Fails without the URL.

#![allow(clippy::expect_used, clippy::too_many_lines)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::SocketAddr;
use tower::ServiceExt as _;
use vectispire_domain::instant::Instant;
use vectispire_domain::role::Role;
use vectispire_server::clock::Clock;
use vectispire_server::{AppState, router};
use vectispire_storage::fixtures;
use vectispire_storage::{Database, settings, users};

const PASSWORD: &str = "a long enough passphrase";

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

struct App {
    router: Router,
    db: Database,
}

struct Raw {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: Vec<u8>,
}

impl App {
    async fn new(name: &str) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_apis_{name}"))
            .await
            .expect("a fresh database");
        settings::put(&db, "target_visibility", "assigned")
            .await
            .expect("visibility");
        let state = AppState::new(db.clone(), Clock::fixed(now()), Vec::new()).expect("state");
        let router =
            router(state, None).layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        Self { router, db }
    }

    async fn signed_in(&self, name: &str, role: Role) -> (i64, String) {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        let id = users::insert(&self.db, name, None, role, &hash, false, now())
            .await
            .expect("account");
        let raw = self
            .raw(
                Method::POST,
                "/api/v1/auth/login",
                None,
                Some(json!({"username": name, "password": PASSWORD})),
            )
            .await;
        let body: Value = serde_json::from_slice(&raw.body).expect("json");
        // An administrator administers only on a session that proved a second factor (ASVS V6.3.3).
        vectispire_storage::fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        (id, body["token"].as_str().expect("token").to_owned())
    }

    async fn raw(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> Raw {
        let mut request = Request::builder().method(method).uri(path);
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
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("response");
        let status = response.status();
        let headers = response.headers().clone();
        let body = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec();
        Raw {
            status,
            headers,
            body,
        }
    }

    async fn call(&self, method: Method, path: &str, token: &str) -> (StatusCode, Value) {
        let raw = self.raw(method, path, Some(token), None).await;
        (
            raw.status,
            serde_json::from_slice(&raw.body).unwrap_or(Value::Null),
        )
    }

    async fn repository(&self, url: &str) -> i64 {
        fixtures::repository(&self.db, url, "")
            .await
            .expect("repository")
    }

    /// A completed scan of the repository; its id.
    async fn scan(&self, repository: i64) -> i64 {
        fixtures::scan(&self.db, repository, "completed", now())
            .await
            .expect("scan");
        fixtures::scalar(
            &self.db,
            &format!("select max(id) from t_scan where repo_id = {repository}"),
        )
        .await
        .expect("scan id")
    }

    async fn endpoint(
        &self,
        scan: i64,
        repository: i64,
        method: &str,
        path: &str,
        auth: bool,
        summary: Option<&str>,
    ) {
        fixtures::execute(
            &self.db,
            &format!(
                "insert into t_api_endpoint (scan_id, repository_id, http_method, path, auth_required, visibility, file_path, summary, created_at)
                 values ({scan}, {repository}, '{method}', '{path}', {auth}, 'PUBLIC', 'src/app.py', {}, '2026-06-01 12:00:00')",
                summary.map_or("null".to_owned(), |s| format!("'{s}'"))
            ),
        )
        .await
        .expect("endpoint");
    }
}

#[tokio::test]
async fn the_overview_is_a_readers_and_the_purge_a_security_leads() {
    let app = App::new("overview").await;
    let (user_id, user) = app.signed_in("user", Role::User).await;
    let (_, ciso) = app.signed_in("ciso", Role::Ciso).await;
    let seen = app.repository("https://git.example.com/seen.git").await;
    let hidden = app.repository("https://git.example.com/hidden.git").await;
    fixtures::grant(&app.db, Some(user_id), None, "repository", seen)
        .await
        .expect("grant");
    let scan = app.scan(seen).await;
    app.endpoint(scan, seen, "GET", "/users", false, None).await;
    app.endpoint(scan, seen, "get", "/users", true, Some("later"))
        .await;
    app.endpoint(scan, seen, "POST", "/admin/reset", false, None)
        .await;
    let other = app.scan(hidden).await;
    app.endpoint(other, hidden, "GET", "/secret", false, None)
        .await;

    let (status, body) = app
        .call(
            Method::GET,
            &format!("/api/v1/repositories/{hidden}/apis"),
            &user,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["detail"], "Target not found.");
    let (status, _) = app
        .call(Method::GET, "/api/v1/repositories/999999/apis", &ciso)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, body) = app
        .call(
            Method::GET,
            &format!("/api/v1/repositories/{seen}/apis"),
            &user,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let endpoints = body["endpoints"].as_array().expect("endpoints");
    assert_eq!(endpoints.len(), 2, "{body}");
    // The later row of one method and path is the one kept.
    let users = endpoints
        .iter()
        .find(|e| e["path"] == "/users")
        .expect("users");
    assert_eq!(users["summary"], "later");
    assert_eq!(users["shadowStatus"], "UNDOCUMENTED");
    assert_eq!(body["summary"]["totalEndpoints"], 2);
    assert_eq!(body["summary"]["unauthenticatedEndpoints"], 1);
    assert_eq!(body["summary"]["sensitiveUnprotectedEndpoints"], 1);
    assert_eq!(body["contracts"], json!([]));

    // Reading is a reader's; destroying is not.
    let (status, _) = app
        .call(
            Method::DELETE,
            &format!("/api/v1/repositories/{seen}/apis"),
            &user,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = app
        .call(Method::DELETE, "/api/v1/repositories/999999/apis", &ciso)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = app
        .call(
            Method::DELETE,
            &format!("/api/v1/repositories/{seen}/apis"),
            &ciso,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        fixtures::scalar(
            &app.db,
            &format!("select count(*) from t_api_endpoint where repository_id = {seen}")
        )
        .await
        .expect("count"),
        0
    );
    // Another repository's inventory is untouched.
    assert_eq!(
        fixtures::scalar(
            &app.db,
            &format!("select count(*) from t_api_endpoint where repository_id = {hidden}")
        )
        .await
        .expect("count"),
        1
    );
}

#[tokio::test]
async fn a_declared_contract_makes_every_endpoint_a_shadow_one() {
    let app = App::new("contract").await;
    let (_, ciso) = app.signed_in("ciso", Role::Ciso).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    let scan = app.scan(repository).await;
    app.endpoint(scan, repository, "GET", "/users", true, None)
        .await;
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_api_contract (repository_id, scan_id, contract_path, format, endpoints_count, created_at)
             values ({repository}, {scan}, 'openapi.yaml', 'openapi', 1, '2026-06-01 12:00:00')"
        ),
    )
    .await
    .expect("contract");
    let (_, body) = app
        .call(
            Method::GET,
            &format!("/api/v1/repositories/{repository}/apis"),
            &ciso,
        )
        .await;
    assert_eq!(body["endpoints"][0]["shadowStatus"], "SHADOW_API");
    assert_eq!(body["contracts"][0]["contractPath"], "openapi.yaml");
    assert_eq!(body["summary"]["shadowEndpoints"], 1);
}

#[tokio::test]
async fn the_export_is_the_synthesized_document_as_an_attachment() {
    let app = App::new("export").await;
    let (user_id, user) = app.signed_in("user", Role::User).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    let hidden = app.repository("https://git.example.com/b.git").await;
    fixtures::grant(&app.db, Some(user_id), None, "repository", repository)
        .await
        .expect("grant");
    let scan = app.scan(repository).await;
    app.endpoint(scan, repository, "GET", "/users", true, Some("List users"))
        .await;

    let raw = app
        .raw(
            Method::GET,
            &format!("/api/v1/repositories/{hidden}/apis/export/openapi"),
            Some(&user),
            None,
        )
        .await;
    assert_eq!(raw.status, StatusCode::NOT_FOUND);
    let raw = app
        .raw(
            Method::GET,
            &format!("/api/v1/repositories/{repository}/apis/export/openapi"),
            Some(&user),
            None,
        )
        .await;
    assert_eq!(raw.status, StatusCode::OK);
    assert_eq!(raw.headers[header::CONTENT_TYPE], "application/json");
    assert_eq!(
        raw.headers[header::CONTENT_DISPOSITION],
        format!("attachment; filename=\"openapi-repository-{repository}.json\"").as_str()
    );
    let document = String::from_utf8(raw.body).expect("utf-8");
    assert!(
        document.starts_with("{\n  \"openapi\" : \"3.0.3\","),
        "{document}"
    );
    assert!(document.contains("\"/users\" : {\n      \"get\" : {\n        \"summary\" : \"List users\",\n        \"operationId\" : \"get__users\""), "{document}");
}

#[tokio::test]
async fn duplicates_are_grouped_by_identity_for_an_administrator() {
    let app = App::new("duplicates").await;
    let (_, user) = app.signed_in("user", Role::User).await;
    let (_, admin) = app.signed_in("admin", Role::Admin).await;
    let first = app.repository("https://GitHub.com/acme/api.git").await;
    let second = app.repository("git@github.com:acme/api").await;
    app.repository("https://github.com/acme/other").await;

    let (status, _) = app
        .call(Method::GET, "/api/v1/repositories/duplicates", &user)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = app
        .call(Method::GET, "/api/v1/repositories/duplicates", &admin)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let groups = body.as_array().expect("groups");
    assert_eq!(groups.len(), 1, "{body}");
    assert_eq!(groups[0]["repository"], "github.com/acme/api");
    assert_eq!(groups[0]["branch"], "main");
    assert_eq!(groups[0]["subPath"], "");
    let ids: Vec<i64> = groups[0]["targets"]
        .as_array()
        .expect("targets")
        .iter()
        .filter_map(|t| t["id"].as_i64())
        .collect();
    assert_eq!(ids, vec![first, second]);

    let (status, body) = app
        .call(
            Method::GET,
            "/api/v1/repositories/duplicates?limit=1&offset=1",
            &admin,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!([]));
    let (status, _) = app
        .call(
            Method::GET,
            "/api/v1/repositories/duplicates?limit=0",
            &admin,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
