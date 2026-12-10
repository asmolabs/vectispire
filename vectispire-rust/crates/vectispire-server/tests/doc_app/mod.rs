//! The harness of the signed-document suites (`signing.rs`, `documents.rs`): a router over a fresh database,
//! the state kept beside it so a test can sign through the service itself, and requests with or without a
//! session.

#![allow(dead_code, clippy::expect_used)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::SocketAddr;
use tower::ServiceExt as _;
use vectispire_crypto::EncryptionKey;
use vectispire_domain::instant::Instant;
use vectispire_domain::role::Role;
use vectispire_server::clock::Clock;
use vectispire_server::signing::SigningSettings;
use vectispire_server::state::Scanning;
use vectispire_server::{AppState, router};
use vectispire_storage::{Database, fixtures, users};

pub const PASSWORD: &str = "a long enough passphrase";

pub fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

pub struct App {
    pub router: Router,
    pub db: Database,
    pub state: AppState,
}

pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Value,
    pub text: String,
    pub bytes: Vec<u8>,
}

impl Reply {
    pub fn header(&self, name: header::HeaderName) -> &str {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    }

    pub fn named(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    }

    pub fn detail(&self) -> &str {
        self.body["detail"].as_str().unwrap_or_default()
    }
}

impl App {
    /// A fresh database `name`, migrated.
    pub async fn build(
        name: &str,
        keys: Vec<EncryptionKey>,
        signing: SigningSettings,
        scanning: impl FnOnce(&mut Scanning),
    ) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, name)
            .await
            .expect("a fresh database");
        let mut settings = Scanning::default();
        scanning(&mut settings);
        Self::on(db, keys, signing, settings, None)
    }

    /// [`Self::build`] with a report executor — a test's own, standing for the container endpoint.
    pub async fn reporting(
        name: &str,
        keys: Vec<EncryptionKey>,
        reports: vectispire_server::reports::Reports,
    ) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, name)
            .await
            .expect("a fresh database");
        Self::on(
            db,
            keys,
            SigningSettings::default(),
            Scanning::default(),
            Some(reports),
        )
    }

    /// Another instance over the same database — a restart, a second instance behind the balancer.
    pub async fn over(db: &Database, keys: Vec<EncryptionKey>, signing: SigningSettings) -> Self {
        Self::on(db.clone(), keys, signing, Scanning::default(), None)
    }

    fn on(
        db: Database,
        keys: Vec<EncryptionKey>,
        signing: SigningSettings,
        scanning: Scanning,
        reports: Option<vectispire_server::reports::Reports>,
    ) -> Self {
        let state = AppState::configured(
            db.clone(),
            Clock::fixed(now()),
            keys,
            scanning,
            vectispire_server::outbound::Outbound::unrestricted(),
        )
        .expect("state")
        .with_signing(signing)
        .expect("signing")
        .with_reports(reports.unwrap_or_default())
        .expect("reports");
        let router = router(state.clone(), None)
            .layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        Self { router, db, state }
    }

    pub async fn account(&self, name: &str, role: Role) -> i64 {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        users::insert(&self.db, name, None, role, &hash, false, now())
            .await
            .expect("account")
    }

    pub async fn token(&self, name: &str) -> String {
        let reply = self
            .anonymous(
                Method::POST,
                "/api/v1/auth/login",
                Some(json!({"username": name, "password": PASSWORD})),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
        // An administrator administers only on a session that proved a second factor (ASVS V6.3.3).
        vectispire_storage::fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        reply.body["token"].as_str().expect("token").to_owned()
    }

    pub async fn signed_in(&self, name: &str, role: Role) -> String {
        self.account(name, role).await;
        self.token(name).await
    }

    /// An integration key of `owner` with `scopes`, narrowed to `target` when given; its secret.
    pub async fn key(
        &self,
        name: &str,
        owner: i64,
        scopes: &str,
        target: Option<(&str, i64)>,
    ) -> String {
        let secret = format!("zsk_{name:x<43}");
        let hash = vectispire_crypto::hash_password_with(&secret, 64, 1, 1).expect("hash");
        let id = uuid::Uuid::new_v4().to_string();
        fixtures::owned_key(
            &self.db,
            &fixtures::OwnedKey {
                id: &id,
                name,
                prefix: &secret[..12],
                hash: &hash,
                scopes,
                owner: Some(owner),
                target,
                expires_at: None,
            },
            now(),
        )
        .await
        .expect("key");
        secret
    }

    pub async fn anonymous(&self, method: Method, path: &str, body: Option<Value>) -> Reply {
        self.request(method, path, None, body).await
    }

    pub async fn request(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> Reply {
        self.send(method, path, token, body, &[]).await
    }

    pub async fn send(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
        headers: &[(&str, &str)],
    ) -> Reply {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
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
            .to_bytes()
            .to_vec();
        Reply {
            status,
            headers,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            text: String::from_utf8_lossy(&bytes).into_owned(),
            bytes,
        }
    }
}
