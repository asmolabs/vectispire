//! The common-password list and the context words at every door that sets a password, against a real
//! server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL): an administrator's creation and reset, one's
//! own change, and the bootstrap account (ASVS 5.0 V6.2.4, V6.1.2, V6.2.11 — beyond Java, which accepts
//! these passwords). Each refusal is a 400 under its own `code`, leaves nothing written, and never repeats
//! the password. Fails without the URL: a suite that skips itself reports green having checked nothing.

#![allow(clippy::expect_used)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::SocketAddr;
use tower::ServiceExt as _;
use vectispire_domain::account::InvalidPassword;
use vectispire_domain::account_admin;
use vectispire_domain::instant::Instant;
use vectispire_domain::report::Brand;
use vectispire_domain::role::Role;
use vectispire_server::bootstrap::{self, BootstrapRefused, Bootstrapped};
use vectispire_server::clock::Clock;
use vectispire_server::{AppState, router};
use vectispire_storage::{Database, fixtures, settings, users};

const PASSWORD: &str = "a long enough passphrase";
const STRONG: &str = "tangerine lighthouse quarrel";

fn now() -> Instant {
    Instant::utc(2026, 12, 8, 12, 0, 0).expect("instant")
}

struct App {
    router: Router,
    state: AppState,
    db: Database,
}

struct Reply {
    status: StatusCode,
    body: Value,
    text: String,
}

impl Reply {
    fn code(&self) -> &str {
        self.body["code"].as_str().unwrap_or("")
    }
}

impl App {
    /// An installation named "Acme Security", four-eyes off so a creation applies at once.
    async fn new(name: &str) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_pwpolicy_{name}"))
            .await
            .expect("a fresh database");
        settings::put(&db, account_admin::FOUR_EYES_SETTING, "false")
            .await
            .expect("setting");
        let state = AppState::configured(
            db.clone(),
            Clock::fixed(now()),
            Vec::new(),
            Default::default(),
            vectispire_server::outbound::Outbound::unrestricted(),
        )
        .expect("state")
        .with_brand(Brand::new(Some("Acme Security")))
        .expect("brand");
        let router = router(state.clone(), None)
            .layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 9], 4242))));
        Self { router, state, db }
    }

    async fn account(&self, name: &str, role: Role) -> i64 {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        users::insert(&self.db, name, None, role, &hash, false, now())
            .await
            .expect("account")
    }

    async fn call(&self, method: Method, path: &str, token: Option<&str>, body: Value) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::USER_AGENT, "password-policy-test")
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let response = self
            .router
            .clone()
            .oneshot(request.body(Body::from(body.to_string())).expect("request"))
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
            text: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }

    async fn token(&self, name: &str, password: &str) -> String {
        let reply = self
            .call(
                Method::POST,
                "/api/v1/auth/login",
                None,
                json!({"username": name, "password": password}),
            )
            .await;
        assert_eq!(
            reply.status,
            StatusCode::OK,
            "sign-in of {name}: {}",
            reply.text
        );
        // An administrator administers only on a session that proved a second factor (ASVS V6.3.3).
        vectispire_storage::fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        reply.body["token"].as_str().expect("token").to_owned()
    }

    async fn hash_of(&self, id: i64) -> String {
        users::find_by_id(&self.db, id)
            .await
            .expect("read")
            .expect("account")
            .password_hash
            .expect("a password")
    }
}

/// A refusal under `code`, its detail not repeating `typed`.
fn refused(reply: &Reply, code: &str, typed: &str) {
    assert_eq!(
        reply.status,
        StatusCode::BAD_REQUEST,
        "{typed}: {}",
        reply.text
    );
    assert_eq!(reply.code(), code, "{typed}: {}", reply.text);
    assert!(
        !reply.text.contains(typed),
        "the answer repeats the password: {}",
        reply.text
    );
}

/// The refusals every door shares, for an account named `laurent.boucher` on "Acme Security".
const REFUSED: [(&str, &str); 6] = [
    ("Qwerty123456", "password-too-common"),
    ("PASSWORD1234", "password-too-common"),
    ("Laurent.Boucher-2026", "password-built-on-username"),
    ("boucher!!2026!!", "password-built-on-username"),
    ("ACME-Security-2026", "password-built-on-brand"),
    ("Vectispire2026!", "password-built-on-product"),
];

#[tokio::test]
async fn an_administrators_creation_refuses_common_and_context_passwords() {
    let app = App::new("create").await;
    app.account("root", Role::Admin).await;
    let token = app.token("root", PASSWORD).await;
    for (typed, code) in REFUSED {
        let reply = app
            .call(
                Method::POST,
                "/api/v1/users",
                Some(&token),
                json!({"username": "laurent.boucher", "password": typed}),
            )
            .await;
        refused(&reply, code, typed);
    }
    // The length rule still comes first: a short common word is too short, not common.
    let reply = app
        .call(
            Method::POST,
            "/api/v1/users",
            Some(&token),
            json!({"username": "laurent.boucher", "password": "vectispire"}),
        )
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(reply.code(), "password-too-short");
    assert_eq!(
        reply.body["detail"],
        "The password must be at least 12 characters."
    );
    assert!(
        users::find_by_username(&app.db, &"laurent.boucher".try_into().expect("name"))
            .await
            .expect("read")
            .is_none(),
        "nothing created by a refusal"
    );
    let reply = app
        .call(
            Method::POST,
            "/api/v1/users",
            Some(&token),
            json!({"username": "laurent.boucher", "password": STRONG}),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
}

#[tokio::test]
async fn an_administrators_reset_judges_the_account_it_resets() {
    let app = App::new("reset").await;
    app.account("root", Role::Admin).await;
    let target = app.account("laurent.boucher", Role::User).await;
    let token = app.token("root", PASSWORD).await;
    let before = app.hash_of(target).await;
    let path = format!("/api/v1/users/{target}");
    for (typed, code) in REFUSED {
        let reply = app
            .call(
                Method::PATCH,
                &path,
                Some(&token),
                json!({"password": typed}),
            )
            .await;
        refused(&reply, code, typed);
    }
    // The context is the account reset, not the administrator resetting it.
    let reply = app
        .call(
            Method::PATCH,
            &path,
            Some(&token),
            json!({"password": "root-root-2026"}),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_ne!(app.hash_of(target).await, before);
    let after = app.hash_of(target).await;
    let reply = app
        .call(
            Method::PATCH,
            &path,
            Some(&token),
            json!({"password": "laurent2026!!"}),
        )
        .await;
    refused(&reply, "password-built-on-username", "laurent2026!!");
    assert_eq!(
        app.hash_of(target).await,
        after,
        "a refused reset writes nothing"
    );
}

#[tokio::test]
async fn ones_own_change_refuses_common_and_context_passwords() {
    let app = App::new("change").await;
    let id = app.account("laurent.boucher", Role::User).await;
    let token = app.token("laurent.boucher", PASSWORD).await;
    let before = app.hash_of(id).await;
    for (typed, code) in REFUSED {
        let reply = app
            .call(
                Method::POST,
                "/api/v1/auth/change-password",
                Some(&token),
                json!({"currentPassword": PASSWORD, "newPassword": typed}),
            )
            .await;
        refused(&reply, code, typed);
    }
    assert_eq!(
        app.hash_of(id).await,
        before,
        "a refused change writes nothing"
    );
    let reply = app
        .call(
            Method::POST,
            "/api/v1/auth/change-password",
            Some(&token),
            json!({"currentPassword": PASSWORD, "newPassword": STRONG}),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    app.token("laurent.boucher", STRONG).await;
}

#[tokio::test]
async fn the_bootstrap_account_is_held_to_the_same_rules() {
    let app = App::new("bootstrap").await;
    for (typed, expected) in [
        ("short", InvalidPassword::TooShort),
        ("Qwerty123456", InvalidPassword::Common),
        ("admin-2026!!", InvalidPassword::BuiltOnUsername),
        ("acme-security-1", InvalidPassword::BuiltOnBrand),
        ("Vectispire2026!", InvalidPassword::BuiltOnProduct),
    ] {
        let error = bootstrap::first_account(&app.state, "admin", typed.to_owned())
            .await
            .expect_err(typed);
        assert!(
            matches!(error, BootstrapRefused::Password(refusal) if refusal == expected),
            "{typed}: {error}"
        );
        let said = error.to_string();
        assert!(
            said.starts_with("VECTISPIRE_BOOTSTRAP_PASSWORD: "),
            "{said}"
        );
        assert!(!said.contains(typed), "{said}");
    }
    assert_eq!(
        users::count(&app.db).await.expect("count"),
        0,
        "nothing created"
    );
    assert_eq!(
        bootstrap::first_account(&app.state, "admin", STRONG.to_owned())
            .await
            .expect("created"),
        Bootstrapped::Created
    );
    // Once an account exists the variables are not read: a password refused today stops nothing.
    assert_eq!(
        bootstrap::first_account(&app.state, "admin", "Qwerty123456".to_owned())
            .await
            .expect("ignored"),
        Bootstrapped::AccountsExist
    );
    assert_eq!(users::count(&app.db).await.expect("count"), 1);
}
