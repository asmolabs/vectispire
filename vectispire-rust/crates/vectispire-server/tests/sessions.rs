//! An administrator's second factor (ASVS V6.3.3) and a person's own sessions (ASVS V7.5.2), against a real
//! server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL). Both are Rust's: Java left the second factor to
//! each account and had no sessions screen. Fails without the URL: a suite that skips itself reports green
//! having checked nothing.

#![expect(clippy::expect_used, clippy::too_many_lines)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine as _;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::SocketAddr;
use tower::ServiceExt as _;
use vectispire_crypto::EncryptionKey;
use vectispire_crypto::totp::code_at;
use vectispire_domain::role::Role;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_server::clock::Clock;
use vectispire_server::{AppState, bootstrap, router};
use vectispire_storage::fixtures::{self, OwnedKey};
use vectispire_storage::{Database, users};

const PASSWORD: &str = "a long enough passphrase";

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

fn key() -> EncryptionKey {
    EncryptionKey::derive(&base64::engine::general_purpose::STANDARD.encode([5_u8; 32]))
        .expect("key")
}

fn code(secret: &str, offset_seconds: i64) -> String {
    code_at(secret, now() + Duration::seconds(offset_seconds)).expect("code")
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
    async fn new(name: &str) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_sessions_{name}"))
            .await
            .expect("a fresh database");
        let state = AppState::builder(db.clone(), Clock::fixed(now()), vec![key()])
            .sign_in_bucket(vectispire_server::sign_in_bucket::SignInBucket::new(
                10_000,
                Duration::minutes(1),
            ))
            .build()
            .expect("state");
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

    async fn send(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
        agent: &str,
    ) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::USER_AGENT, agent);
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

    async fn get(&self, path: &str, token: &str) -> Reply {
        self.send(Method::GET, path, Some(token), None, "sessions-test")
            .await
    }

    async fn post(&self, path: &str, token: Option<&str>, body: Value) -> Reply {
        self.send(Method::POST, path, token, Some(body), "sessions-test")
            .await
    }

    async fn delete(&self, path: &str, token: &str) -> Reply {
        self.send(Method::DELETE, path, Some(token), None, "sessions-test")
            .await
    }

    /// The password step, from a browser named `agent`.
    async fn login_from(&self, name: &str, password: &str, agent: &str) -> Reply {
        self.send(
            Method::POST,
            "/api/v1/auth/login",
            None,
            Some(json!({"username": name, "password": password})),
            agent,
        )
        .await
    }

    /// A session opened by the password alone.
    async fn token(&self, name: &str) -> String {
        self.token_from(name, "sessions-test").await
    }

    async fn token_from(&self, name: &str, agent: &str) -> String {
        let reply = self.login_from(name, PASSWORD, agent).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
        reply.body["token"].as_str().expect("token").to_owned()
    }

    /// The enrolment on `token`: the secret, and the answer to `/enable`.
    async fn enrol(&self, token: &str) -> (String, Reply) {
        let setup = self
            .post("/api/v1/auth/mfa/setup", Some(token), json!({}))
            .await;
        assert_eq!(setup.status, StatusCode::OK, "{}", setup.text);
        let secret = setup.body["secret"].as_str().expect("secret").to_owned();
        let enabled = self
            .post(
                "/api/v1/auth/mfa/enable",
                Some(token),
                json!({"password": PASSWORD, "secret": secret, "code": code(&secret, 0)}),
            )
            .await;
        (secret, enabled)
    }

    /// The two steps of a sign-in with the factor, the code `offset` seconds on.
    async fn token_with_code(&self, name: &str, secret: &str, offset: i64) -> Reply {
        let challenge = self.login_from(name, PASSWORD, "sessions-test").await;
        assert_eq!(challenge.body["mfa_required"], true, "{}", challenge.text);
        self.post(
            "/api/v1/auth/mfa/verify",
            None,
            json!({"mfa_token": challenge.body["mfa_token"], "code": code(secret, offset)}),
        )
        .await
    }

    async fn count(&self, sql: &str) -> i64 {
        fixtures::scalar(&self.db, sql).await.expect("count")
    }

    async fn audited(&self, operation: &str) -> Vec<String> {
        fixtures::texts(
            &self.db,
            &format!(
                "select description from t_audit_log where operation_type = '{operation}' order by `timestamp`, id"
            ),
        )
        .await
        .expect("audit")
    }
}

/// ASVS V6.3.3: an administrator's password opens a session that may enrol a second factor and sign out,
/// nothing else — refused on every other route by the extractor, a non-administrative one included; the
/// enrolment ends it, the factor opens the next one, and the factor is not removed by its holder.
#[tokio::test]
async fn an_administrator_without_a_second_factor_only_enrols() {
    let app = App::new("enrolment").await;
    let root = app.account("root", Role::Admin).await;
    app.account("bob", Role::User).await;

    let signed_in = app.login_from("root", PASSWORD, "sessions-test").await;
    assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.text);
    assert_eq!(signed_in.body["user"]["secondFactorRequired"], true);
    let restricted = signed_in.body["token"].as_str().expect("token").to_owned();

    // Refused everywhere else, with the code the screen recognises — the administration's routes and any
    // other account's route alike.
    for path in ["/api/v1/users", "/api/v1/me/sessions", "/api/v1/issues"] {
        let refused = app.get(path, &restricted).await;
        assert_eq!(
            (refused.status, refused.code()),
            (StatusCode::FORBIDDEN, "second-factor-required"),
            "{path}: {}",
            refused.text
        );
    }
    // Who am I and the sign-out stay open; so does the enrolment.
    let me = app.get("/api/v1/auth/me", &restricted).await;
    assert_eq!(me.status, StatusCode::OK, "{}", me.text);
    assert_eq!(me.body["secondFactorRequired"], true);
    // A plain account is not concerned.
    let bob = app.login_from("bob", PASSWORD, "sessions-test").await;
    assert_eq!(bob.body["user"]["secondFactorRequired"], false);
    let bob_token = bob.body["token"].as_str().expect("token").to_owned();
    assert_eq!(
        app.get("/api/v1/me/sessions", &bob_token).await.status,
        StatusCode::OK
    );

    // Every role but a plain account's owes one, not the administrators alone: a CISO's, an auditor's or a
    // champion's password opened everything their role holds.
    for role in Role::ALL.iter().copied() {
        // A developer owes one too since RC 1 (S-7): what it decides waits for an approver, but what it
        // writes carries its name.
        if matches!(role, Role::User | Role::Admin) {
            continue;
        }
        let name = format!("held-{}", role.wire_name().to_lowercase().replace('_', "-"));
        app.account(&name, role).await;
        let held = app.login_from(&name, PASSWORD, "sessions-test").await;
        assert_eq!(held.status, StatusCode::OK, "{role}: {}", held.text);
        assert_eq!(held.body["user"]["secondFactorRequired"], true, "{role}");
        let held_token = held.body["token"].as_str().expect("token").to_owned();
        for path in ["/api/v1/me/sessions", "/api/v1/issues", "/api/v1/audit-log"] {
            let refused = app.get(path, &held_token).await;
            assert_eq!(
                (refused.status, refused.code()),
                (StatusCode::FORBIDDEN, "second-factor-required"),
                "{role} {path}: {}",
                refused.text
            );
        }
        assert_eq!(
            app.get("/api/v1/auth/me", &held_token).await.status,
            StatusCode::OK,
            "{role}"
        );
    }

    let (secret, enabled) = app.enrol(&restricted).await;
    assert_eq!(enabled.status, StatusCode::OK, "{}", enabled.text);
    assert_eq!(enabled.body["signInAgain"], true);
    assert_eq!(
        enabled.body["backupCodes"].as_array().map(Vec::len),
        Some(8)
    );
    // The restricted session is not promoted: the enrolment itself ended it — the row is gone before anything
    // presents the token again —, and no other one is open.
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_session where user_id = {root}"
        ))
        .await,
        0
    );
    assert_eq!(
        app.get("/api/v1/auth/me", &restricted).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert!(
        app.audited("USER_UPDATED")
            .await
            .contains(&"MFA / TOTP enabled for user: root; the session it was enrolled from is ended, to sign in again with it".to_owned())
    );

    // Signing in again asks for the code, and the session it opens administers.
    let verified = app.token_with_code("root", &secret, 30).await;
    assert_eq!(verified.status, StatusCode::OK, "{}", verified.text);
    assert_eq!(verified.body["user"]["secondFactorRequired"], false);
    let full = verified.body["token"].as_str().expect("token").to_owned();
    assert_eq!(app.get("/api/v1/users", &full).await.status, StatusCode::OK);

    // An administrator does not remove its own factor — before any code is read.
    let removal = app
        .post(
            "/api/v1/auth/mfa/disable",
            Some(&full),
            json!({"code": code(&secret, 60)}),
        )
        .await;
    assert_eq!(
        (removal.status, removal.code()),
        (StatusCode::FORBIDDEN, "second-factor-required"),
        "{}",
        removal.text
    );
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_user where id = {root} and mfa_enabled = true"
        ))
        .await,
        1
    );
}

/// A session that never proved the factor, held by an administrator who has one — opened before the
/// enrolment, or before the switch — is over: there is nothing it may do, and the row goes.
#[tokio::test]
async fn an_administrators_session_without_the_factor_it_holds_lapses() {
    let app = App::new("lapsed").await;
    let root = app.account("root", Role::Admin).await;
    let first = app.token("root").await;
    let second = app.token("root").await;
    let (secret, enabled) = app.enrol(&first).await;
    assert_eq!(enabled.status, StatusCode::OK, "{}", enabled.text);
    let reply = app.get("/api/v1/auth/me", &second).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{}", reply.text);
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_session where user_id = {root}"
        ))
        .await,
        0
    );
    let verified = app.token_with_code("root", &secret, 30).await;
    assert_eq!(verified.status, StatusCode::OK, "{}", verified.text);
}

/// The bootstrap account is an administrator like any other: the password change first, then the factor.
#[tokio::test]
async fn the_bootstrap_account_changes_its_password_then_enrols() {
    let app = App::new("bootstrap").await;
    assert_eq!(
        bootstrap::first_account(&app.state, "admin", PASSWORD.into())
            .await
            .expect("created"),
        bootstrap::Bootstrapped::Created
    );
    let signed_in = app.login_from("admin", PASSWORD, "sessions-test").await;
    assert_eq!(signed_in.body["user"]["mustChangePassword"], true);
    assert_eq!(signed_in.body["user"]["secondFactorRequired"], true);
    let token = signed_in.body["token"].as_str().expect("token").to_owned();
    // The password change comes first: the enrolment waits for it.
    let early = app
        .post("/api/v1/auth/mfa/setup", Some(&token), json!({}))
        .await;
    assert_eq!(early.code(), "password-change-required", "{}", early.text);
    let changed = app
        .post(
            "/api/v1/auth/change-password",
            Some(&token),
            json!({"currentPassword": PASSWORD, "newPassword": "a brand new passphrase for the root"}),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.text);
    let refused = app.get("/api/v1/users", &token).await;
    assert_eq!(refused.code(), "second-factor-required", "{}", refused.text);
    let setup = app
        .post("/api/v1/auth/mfa/setup", Some(&token), json!({}))
        .await;
    assert_eq!(setup.status, StatusCode::OK, "{}", setup.text);
}

/// A promotion closes the account's sessions, and the promoted account enrols at its next sign-in; a factor
/// reset by another administrator closes them too, and is enrolled again at the next sign-in. An API key is
/// no session: the rule does not reach it, and no administrative route accepts one.
#[tokio::test]
async fn a_promotion_and_a_reset_lead_to_an_enrolment() {
    let app = App::new("promotion").await;
    let root = app.account("root", Role::Admin).await;
    let bob = app.account("bob", Role::User).await;
    // root's own session stands for one that proved its factor.
    let root_token = app.token("root").await;
    fixtures::second_factor_proved(&app.db, "root")
        .await
        .expect("proved");
    let bob_token = app.token("bob").await;

    let promoted = app
        .send(
            Method::PATCH,
            &format!("/api/v1/users/{bob}"),
            Some(&root_token),
            Some(json!({"role": "ADMIN"})),
            "sessions-test",
        )
        .await;
    assert_eq!(promoted.status, StatusCode::OK, "{}", promoted.text);
    assert_eq!(
        app.get("/api/v1/auth/me", &bob_token).await.status,
        StatusCode::UNAUTHORIZED,
        "a promotion closes the sessions"
    );
    let again = app.login_from("bob", PASSWORD, "sessions-test").await;
    assert_eq!(again.body["user"]["secondFactorRequired"], true);
    let restricted = again.body["token"].as_str().expect("token").to_owned();
    assert_eq!(
        app.get("/api/v1/users", &restricted).await.code(),
        "second-factor-required"
    );

    // bob enrols, signs in with the code; root resets the factor.
    let (secret, _) = app.enrol(&restricted).await;
    let with_code = app.token_with_code("bob", &secret, 30).await;
    let bob_full = with_code.body["token"].as_str().expect("token").to_owned();
    let reset = app
        .delete(&format!("/api/v1/users/{bob}/second-factor"), &root_token)
        .await;
    assert_eq!(reset.status, StatusCode::OK, "{}", reset.text);
    assert_eq!(
        app.get("/api/v1/auth/me", &bob_full).await.status,
        StatusCode::UNAUTHORIZED
    );
    let after_reset = app.login_from("bob", PASSWORD, "sessions-test").await;
    assert_eq!(after_reset.body["mfa_required"], false);
    assert_eq!(after_reset.body["user"]["secondFactorRequired"], true);

    // A read key of root's: no session, so not concerned — it reads what its scope reaches.
    let secret_key = format!("zsk_{:x<43}", "root");
    let hash = vectispire_crypto::hash_password_with(&secret_key, 64, 1, 1).expect("hash");
    fixtures::owned_key(
        &app.db,
        &OwnedKey {
            id: &uuid::Uuid::new_v4().to_string(),
            name: "root-ci",
            prefix: &secret_key[..12],
            hash: &hash,
            scopes: "read",
            owner: Some(root),
            target: None,
            expires_at: None,
        },
        now(),
    )
    .await
    .expect("key");
    fixtures::execute(
        &app.db,
        &format!("update t_session set second_factor = false where user_id = {root}"),
    )
    .await
    .expect("root's session unproved");
    let read = app.get("/api/v1/containers", &secret_key).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.text);
}

/// ASVS V7.5.2: a person lists their live sessions — when each began and was last used, from where, with
/// what, which one is asking — and ends one, or every other one; never by the token's hash, which no answer
/// carries; another account's session is an absence; each ending is audited.
#[tokio::test]
async fn a_person_lists_and_ends_their_own_sessions() {
    let app = App::new("own_sessions").await;
    let alice = app.account("alice", Role::User).await;
    app.account("mallory", Role::User).await;
    let laptop = app.token_from("alice", "Firefox on the laptop").await;
    let phone = app.token_from("alice", "Safari on the phone").await;
    let desk = app.token_from("alice", "Edge on the desk").await;
    let mallory = app.token("mallory").await;

    let listed = app.get("/api/v1/me/sessions", &laptop).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text);
    let sessions = listed.body.as_array().expect("a list").clone();
    assert_eq!(sessions.len(), 3, "{}", listed.text);
    let current: Vec<&Value> = sessions.iter().filter(|s| s["current"] == true).collect();
    assert_eq!(current.len(), 1);
    assert_eq!(current[0]["userAgent"], "Firefox on the laptop");
    assert_eq!(current[0]["clientAddress"], "10.0.0.9");
    for session in &sessions {
        for member in ["id", "createdAt", "lastSeenAt", "expiresAt"] {
            assert!(session[member].is_string(), "{member}: {session}");
        }
        assert_eq!(session["id"].as_str().map(str::len), Some(32));
    }
    // Never the hash, under any name.
    let hashes = fixtures::texts(
        &app.db,
        &format!("select token_hash from t_session where user_id = {alice}"),
    )
    .await
    .expect("hashes");
    assert_eq!(hashes.len(), 3);
    for hash in &hashes {
        assert!(!listed.text.contains(hash.as_str()), "the hash is out");
    }
    for token in [&laptop, &phone, &desk] {
        assert!(!listed.text.contains(token.as_str()), "the token is out");
    }
    let id_of = |agent: &str| -> String {
        sessions
            .iter()
            .find(|s| s["userAgent"] == agent)
            .and_then(|s| s["id"].as_str())
            .expect("listed")
            .to_owned()
    };

    // Another account's session, an unknown id: absent; a malformed id: refused.
    let theirs = app.get("/api/v1/me/sessions", &mallory).await.body[0]["id"]
        .as_str()
        .expect("mallory's")
        .to_owned();
    let foreign = app
        .delete(&format!("/api/v1/me/sessions/{theirs}"), &laptop)
        .await;
    assert_eq!(foreign.status, StatusCode::NOT_FOUND, "{}", foreign.text);
    assert_eq!(
        app.get("/api/v1/auth/me", &mallory).await.status,
        StatusCode::OK,
        "mallory's session stands"
    );
    assert_eq!(
        app.delete(&format!("/api/v1/me/sessions/{}", "0".repeat(32)), &laptop)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        app.delete("/api/v1/me/sessions/not-an-id", &laptop)
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    let hash_as_id = app
        .delete(&format!("/api/v1/me/sessions/{}", hashes[0]), &laptop)
        .await;
    assert_eq!(
        hash_as_id.status,
        StatusCode::BAD_REQUEST,
        "a hash names nothing"
    );

    // Another session is ended only after a recent sign-in: the laptop's began ten minutes ago, then now.
    let laptop_hash = vectispire_crypto::session_hash_of(&laptop);
    let opened = |at: &'static str| {
        let db = app.db.clone();
        let hash = laptop_hash.clone();
        async move {
            fixtures::execute(
                &db,
                &format!("update t_session set created_at = '{at}' where token_hash = '{hash}'"),
            )
            .await
            .expect("opened at");
        }
    };
    opened("2026-06-01 11:50:00").await;
    for path in [
        format!("/api/v1/me/sessions/{}", id_of("Safari on the phone")),
        "/api/v1/me/sessions?others=true".to_owned(),
    ] {
        let stale = app.delete(&path, &laptop).await;
        assert_eq!(
            (stale.status, stale.code()),
            (StatusCode::FORBIDDEN, "reauthentication-required"),
            "{path}: {}",
            stale.text
        );
    }
    assert_eq!(
        app.get("/api/v1/auth/me", &phone).await.status,
        StatusCode::OK,
        "nothing ended"
    );
    opened("2026-06-01 12:00:00").await;

    // One ended: the phone's.
    let ended = app
        .delete(
            &format!("/api/v1/me/sessions/{}", id_of("Safari on the phone")),
            &laptop,
        )
        .await;
    assert_eq!(ended.status, StatusCode::NO_CONTENT, "{}", ended.text);
    assert_eq!(
        app.get("/api/v1/auth/me", &phone).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.get("/api/v1/me/sessions", &laptop)
            .await
            .body
            .as_array()
            .map(Vec::len),
        Some(2)
    );

    // Every other one: the desk's; the laptop's stands.
    let bare = app.delete("/api/v1/me/sessions", &laptop).await;
    assert_eq!(bare.status, StatusCode::BAD_REQUEST, "others must be said");
    let others = app.delete("/api/v1/me/sessions?others=true", &laptop).await;
    assert_eq!(others.status, StatusCode::OK, "{}", others.text);
    assert_eq!(others.body, json!({"ended": 1}));
    assert_eq!(
        app.get("/api/v1/auth/me", &desk).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.get("/api/v1/auth/me", &laptop).await.status,
        StatusCode::OK
    );

    // This one: signing out.
    let own = id_of("Firefox on the laptop");
    assert_eq!(
        app.delete(&format!("/api/v1/me/sessions/{own}"), &laptop)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        app.get("/api/v1/auth/me", &laptop).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.audited("SESSION_ENDED").await,
        [
            "alice ended another of its sessions",
            "alice ended every other session (1)",
            "alice ended this session (signed out)",
        ]
    );
}
