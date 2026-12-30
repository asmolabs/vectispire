//! The administration against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL): accounts,
//! teams, integration API keys and the declared SARIF sources — Java's `AccountRulesTest`,
//! `AccountInputRoutesTest`, `AccountEmailRoutesTest`, `AccountRevocationAtomicityTest`,
//! `SecondFactorResetRoutesTest`, `GrantTargetsRoutesTest`, `TeamVisibilityTest`,
//! `GovernorKeyRevocationRoutesTest`, `ApiKeysTest` and `SarifSourceService`'s refusals, carried. Fails
//! without the URL: a suite that skips itself reports green having checked nothing.

#![expect(clippy::expect_used, clippy::too_many_lines)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::SocketAddr;
use tower::ServiceExt as _;
use vectispire_domain::account_admin::{
    self, AccountRefusal, DecidedChange, EmailOutcome, Lockout,
};
use vectispire_domain::role::Role;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_server::clock::Clock;
use vectispire_server::{AppState, router};
use vectispire_storage::accounts::{self, Locked};
use vectispire_storage::fixtures::{self, OwnedKey};
use vectispire_storage::{Database, imports, settings, users};

const PASSWORD: &str = "a long enough passphrase";
const NEW_PASSWORD: &str = "another long passphrase";

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

struct App {
    router: Router,
    db: Database,
}

struct Reply {
    status: StatusCode,
    body: Value,
    text: String,
}

impl Reply {
    fn detail(&self) -> &str {
        self.body["detail"].as_str().unwrap_or("")
    }

    fn code(&self) -> &str {
        self.body["code"].as_str().unwrap_or("")
    }
}

impl App {
    /// Four-eyes is switched off unless a test says otherwise: most of the administration is judged
    /// without it, and the suite that holds it says so.
    async fn new(name: &str) -> Self {
        let app = Self::with_four_eyes(name).await;
        settings::put(&app.db, account_admin::FOUR_EYES_SETTING, "false")
            .await
            .expect("setting");
        app
    }

    async fn with_four_eyes(name: &str) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_admin_{name}"))
            .await
            .expect("a fresh database");
        let state = AppState::builder(db.clone(), Clock::fixed(now()), Vec::new())
            .build()
            .expect("state");
        let router =
            router(state, None).layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        Self { router, db }
    }

    /// An account that owes no password change.
    async fn account(&self, name: &str, role: Role) -> i64 {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        users::insert(&self.db, name, None, role, &hash, false, now())
            .await
            .expect("account")
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::USER_AGENT, "admin-test");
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
        self.call(Method::GET, path, Some(token), None).await
    }

    async fn post(&self, path: &str, token: &str, body: Value) -> Reply {
        self.call(Method::POST, path, Some(token), Some(body)).await
    }

    async fn put(&self, path: &str, token: &str, body: Value) -> Reply {
        self.call(Method::PUT, path, Some(token), Some(body)).await
    }

    async fn patch(&self, path: &str, token: &str, body: Value) -> Reply {
        self.call(Method::PATCH, path, Some(token), Some(body))
            .await
    }

    async fn delete(&self, path: &str, token: &str) -> Reply {
        self.call(Method::DELETE, path, Some(token), None).await
    }

    async fn token_with(&self, name: &str, password: &str) -> String {
        let reply = self
            .call(
                Method::POST,
                "/api/v1/auth/login",
                None,
                Some(json!({"username": name, "password": password})),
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

    async fn token(&self, name: &str) -> String {
        self.token_with(name, PASSWORD).await
    }

    /// The audit entries of one operation, oldest first: (resource, description).
    async fn audited(&self, operation: &str) -> Vec<(String, String)> {
        fixtures::pairs(
            &self.db,
            &format!(
                "select coalesce(resource_id, ''), description from t_audit_log where operation_type = '{operation}'
                  order by `timestamp`, id"
            ),
        )
        .await
        .expect("audit")
    }

    async fn count(&self, sql: &str) -> i64 {
        fixtures::scalar(&self.db, sql).await.expect("count")
    }

    /// A key acting for `owner`, its secret.
    async fn key(&self, name: &str, owner: Option<i64>, scopes: &str) -> String {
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
                owner,
                target: None,
                expires_at: None,
            },
            now(),
        )
        .await
        .expect("key");
        secret
    }
}

/// Every administration route states its role: an ordinary account is refused 403 and the refusal is
/// audited; an integration key is refused whatever its scope — no administrative route names one.
#[tokio::test]
async fn every_route_states_its_requirement() {
    let app = App::new("requirements").await;
    let root = app.account("root", Role::Superuser).await;
    app.account("admin", Role::Admin).await;
    app.account("auditor", Role::Auditor).await;
    let user = app.account("user", Role::User).await;
    let user_token = app.token("user").await;
    let admin_token = app.token("admin").await;
    let auditor_token = app.token("auditor").await;
    let root_token = app.token("root").await;
    let key = app
        .key("ci", Some(root), "read,scan,export,sarif_import")
        .await;

    let administrators: &[(Method, String)] = &[
        (Method::GET, "/api/v1/users".to_owned()),
        (Method::POST, "/api/v1/users".to_owned()),
        (Method::PATCH, format!("/api/v1/users/{user}")),
        (Method::DELETE, format!("/api/v1/users/{root}")),
        (
            Method::DELETE,
            format!("/api/v1/users/{root}/password-change-requirement"),
        ),
        (
            Method::DELETE,
            format!("/api/v1/users/{root}/second-factor"),
        ),
        (Method::GET, format!("/api/v1/users/{user}/targets")),
        (Method::PUT, format!("/api/v1/users/{user}/targets")),
        (Method::GET, "/api/v1/teams".to_owned()),
        (Method::POST, "/api/v1/teams".to_owned()),
        (Method::PATCH, "/api/v1/teams/1".to_owned()),
        (Method::DELETE, "/api/v1/teams/1".to_owned()),
        (Method::GET, "/api/v1/teams/1/members".to_owned()),
        (Method::PUT, "/api/v1/teams/1/members".to_owned()),
        (Method::GET, "/api/v1/teams/1/targets".to_owned()),
        (Method::PUT, "/api/v1/teams/1/targets".to_owned()),
        (Method::GET, "/api/v1/api-keys".to_owned()),
        (Method::POST, "/api/v1/api-keys".to_owned()),
        (Method::GET, "/api/v1/api-keys/targets".to_owned()),
        (
            Method::DELETE,
            "/api/v1/api-keys/1b4e28ba-2fa1-11d2-883f-0016d3cca427".to_owned(),
        ),
    ];
    let governor: &[(Method, &str)] = &[
        (Method::POST, "/api/v1/sarif-sources"),
        (Method::PUT, "/api/v1/sarif-sources/1/enabled"),
        (Method::DELETE, "/api/v1/sarif-sources/1"),
    ];
    let body = |method: &Method| {
        matches!(*method, Method::POST | Method::PUT | Method::PATCH).then(|| json!({}))
    };
    let body_for = |method: &Method, path: &str| {
        if path.ends_with("/targets") || path.ends_with("/members") {
            (*method == Method::PUT).then(|| json!([]))
        } else {
            body(method)
        }
    };

    let refused_before = app.audited("ACCESS_DENIED").await.len();
    for (method, path) in administrators {
        let reply = app
            .call(
                method.clone(),
                path,
                Some(&user_token),
                body_for(method, path),
            )
            .await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::FORBIDDEN, "forbidden"),
            "{method} {path} by an ordinary account: {}",
            reply.text
        );
        let reply = app
            .call(
                method.clone(),
                path,
                Some(&auditor_token),
                body_for(method, path),
            )
            .await;
        assert_eq!(
            reply.status,
            StatusCode::FORBIDDEN,
            "{method} {path} by an auditor"
        );
        let reply = app
            .call(method.clone(), path, Some(&key), body_for(method, path))
            .await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::FORBIDDEN, "credential-not-accepted"),
            "{method} {path} with a key"
        );
        // An administrator passes the role: whatever it is answered, it is not the role's refusal.
        let reply = app
            .call(
                method.clone(),
                path,
                Some(&admin_token),
                body_for(method, path),
            )
            .await;
        assert_ne!(
            reply.code(),
            "forbidden",
            "{method} {path} by an administrator: {}",
            reply.text
        );
    }
    let denied = app.audited("ACCESS_DENIED").await;
    assert_eq!(denied.len() - refused_before, 2 * administrators.len());
    assert!(denied.iter().any(|(path, _)| path == "/api/v1/users"));

    // The sources: read by the governance readers, written by the governor alone.
    for token in [&auditor_token, &admin_token, &root_token] {
        let reply = app.get("/api/v1/sarif-sources", token).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    }
    assert_eq!(
        app.get("/api/v1/sarif-sources", &user_token).await.status,
        StatusCode::FORBIDDEN
    );
    for (method, path) in governor {
        for token in [&admin_token, &auditor_token, &user_token] {
            let reply = app
                .call(method.clone(), path, Some(token), body(method))
                .await;
            assert_eq!(
                (reply.status, reply.code()),
                (StatusCode::FORBIDDEN, "forbidden"),
                "{method} {path}: {}",
                reply.text
            );
        }
        let reply = app
            .call(method.clone(), path, Some(&root_token), body(method))
            .await;
        assert_ne!(
            reply.status,
            StatusCode::FORBIDDEN,
            "{method} {path} by the governor"
        );
    }
}

/// Create, list, change, delete — the refusals in Java's words, the audit entries Java writes, and what
/// each change revokes.
#[tokio::test]
async fn accounts_are_created_changed_and_deleted() {
    let app = App::new("accounts").await;
    let root = app.account("root", Role::Superuser).await;
    let token = app.token("root").await;

    let created = app
        .post(
            "/api/v1/users",
            &token,
            json!({"username": " bob ", "password": PASSWORD, "email": " Bob@Example.org ", "displayName": " Bob "}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let bob = created.body["id"].as_i64().expect("id");
    assert_eq!(created.body["username"], "bob");
    assert_eq!(created.body["role"], "USER");
    assert_eq!(created.body["email"], "Bob@Example.org");
    assert_eq!(created.body["displayName"], "Bob");
    assert_eq!(created.body["mustChangePassword"], true);
    assert_eq!(created.body["active"], true);
    assert_eq!(created.body["activeSessions"], 0);
    assert!(created.body.get("password").is_none() && !created.text.contains("$argon2"));
    assert_eq!(
        app.audited("USER_UPDATED")
            .await
            .last()
            .map(|(r, d)| (r.clone(), d.clone())),
        Some((bob.to_string(), "Account created: bob (USER)".to_owned()))
    );
    // Who created it is remembered, for four-eyes.
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_account_administration where account_id = {bob} and administrator_id = {root} and gesture = 'created'"
        ))
        .await,
        1
    );

    for (body, detail) in [
        (
            json!({"username": "bob", "password": PASSWORD}),
            "The username \"bob\" is already taken.",
        ),
        (
            json!({"username": "b", "password": PASSWORD}),
            "Invalid username: 2 to 64 characters, letters, digits, \". _ -\".",
        ),
        (json!({"password": PASSWORD}), "A username is required."),
        (
            json!({"username": "carol", "password": "short"}),
            "The password must be at least 12 characters.",
        ),
        (json!({"username": "carol"}), "A password is required."),
        (
            json!({"username": "carol", "password": PASSWORD, "role": "root"}),
            "Unknown role: ROOT.",
        ),
        (
            json!({"username": "carol", "password": PASSWORD, "email": "carol at corp"}),
            "The e-mail address must read like name@example.org.",
        ),
        (
            json!({"username": "carol", "password": PASSWORD, "email": "BOB@example.org"}),
            "The e-mail address BOB@example.org is already used by another account.",
        ),
        (
            json!({"username": "carol", "password": PASSWORD, "email": format!("{}@x.io", "a".repeat(251))}),
            "The e-mail address is longer than 255 characters.",
        ),
        (
            json!({"username": "carol", "password": PASSWORD, "displayName": "d".repeat(256)}),
            "The display name is longer than 255 characters.",
        ),
    ] {
        let reply = app.post("/api/v1/users", &token, body.clone()).await;
        assert_eq!(
            (reply.status, reply.detail()),
            (StatusCode::BAD_REQUEST, detail),
            "{body}"
        );
    }
    assert_eq!(
        app.count("select count(*) from t_user where username = 'carol'")
            .await,
        0
    );

    // The list: by username, the caller's own id, one paging rule.
    let listed = app.get("/api/v1/users", &token).await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.body["currentAccountId"], root);
    assert_eq!(listed.body["total"], 2);
    let names: Vec<&str> = listed.body["accounts"]
        .as_array()
        .expect("accounts")
        .iter()
        .filter_map(|a| a["username"].as_str())
        .collect();
    assert_eq!(names, ["bob", "root"]);
    let page = app.get("/api/v1/users?limit=1&offset=1", &token).await;
    assert_eq!(page.body["accounts"][0]["username"], "root");
    assert_eq!(page.body["total"], 2);
    assert_eq!(page.body["accounts"][0]["activeSessions"], 1);
    for query in ["limit=0", "limit=501", "limit=2&offset=1", "offset=2"] {
        assert_eq!(
            app.get(&format!("/api/v1/users?{query}"), &token)
                .await
                .status,
            StatusCode::BAD_REQUEST,
            "{query}"
        );
    }

    // A reset closes the account's sessions and revokes its keys, in one transaction.
    let bob_session = app.token("bob").await;
    let bob_key = app.key("bob-ci", Some(bob), "read").await;
    assert_eq!(
        app.get("/api/v1/auth/me", &bob_session).await.status,
        StatusCode::OK
    );
    let reset = app
        .patch(
            &format!("/api/v1/users/{bob}"),
            &token,
            json!({"password": NEW_PASSWORD}),
        )
        .await;
    assert_eq!(reset.status, StatusCode::OK, "{}", reset.text);
    assert_eq!(reset.body["mustChangePassword"], true);
    assert_eq!(reset.body["activeSessions"], 0);
    assert_eq!(
        app.get("/api/v1/auth/me", &bob_session).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.get("/api/v1/issues", &bob_key).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_api_key where owner_user_id = {bob}"
        ))
        .await,
        0
    );
    let entries = app.audited("USER_UPDATED").await;
    assert_eq!(
        entries.last().map(|(_, d)| d.as_str()),
        Some("Account bob: password reset, 1 API key revoked")
    );
    let revoked = app.audited("API_KEY_DELETED").await;
    assert_eq!(
        revoked.last().map(|(_, d)| d.as_str()),
        Some("API key revoked with its account's password reset: bob-ci (account bob)")
    );
    let stored = fixtures::texts(
        &app.db,
        &format!("select password from t_user where id = {bob}"),
    )
    .await
    .expect("hash");
    assert!(vectispire_crypto::verify_password(
        NEW_PASSWORD,
        stored.first().map(String::as_str)
    ));
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_account_administration where account_id = {bob} and gesture = 'password_reset' and held_role = 'USER'"
        ))
        .await,
        1
    );

    // A role change and a deactivation close the sessions too; an address set is said, never quoted.
    let bob_session = app.token_with("bob", NEW_PASSWORD).await;
    let changed = app
        .patch(
            &format!("/api/v1/users/{bob}"),
            &token,
            json!({"role": "ciso", "email": "bob@corp.example"}),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.text);
    assert_eq!(changed.body["role"], "CISO");
    assert_eq!(
        app.get("/api/v1/auth/me", &bob_session).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.audited("USER_UPDATED")
            .await
            .last()
            .map(|(_, d)| d.clone()),
        Some("Account bob: role USER → CISO, e-mail address changed".to_owned())
    );
    // Resending what it holds changes nothing and writes nothing.
    let before = app.audited("USER_UPDATED").await.len();
    let same = app
        .patch(
            &format!("/api/v1/users/{bob}"),
            &token,
            json!({"email": "bob@corp.example", "active": true}),
        )
        .await;
    assert_eq!(same.status, StatusCode::OK);
    assert_eq!(app.audited("USER_UPDATED").await.len(), before);

    let bob_session = app.token_with("bob", NEW_PASSWORD).await;
    let deactivated = app
        .patch(
            &format!("/api/v1/users/{bob}"),
            &token,
            json!({"active": false, "email": " "}),
        )
        .await;
    assert_eq!(deactivated.body["active"], false);
    assert_eq!(deactivated.body["email"], Value::Null);
    assert_eq!(
        app.get("/api/v1/auth/me", &bob_session).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.audited("USER_UPDATED")
            .await
            .last()
            .map(|(_, d)| d.clone()),
        Some("Account bob: deactivated, e-mail address cleared".to_owned())
    );

    for (body, detail) in [
        (json!({"role": ""}), "Unknown role: ."),
        (
            json!({"password": "short"}),
            "The password must be at least 12 characters.",
        ),
        (
            json!({"email": "nope"}),
            "The e-mail address must read like name@example.org.",
        ),
    ] {
        let reply = app
            .patch(&format!("/api/v1/users/{bob}"), &token, body.clone())
            .await;
        assert_eq!(
            (reply.status, reply.detail()),
            (StatusCode::BAD_REQUEST, detail),
            "{body}"
        );
    }
    // An account the directory writes keeps its address the directory's.
    fixtures::execute(
        &app.db,
        &format!("update t_user set scim_managed = true where id = {bob}"),
    )
    .await
    .expect("scim");
    let scim = app
        .patch(
            &format!("/api/v1/users/{bob}"),
            &token,
            json!({"email": "elsewhere@corp.example"}),
        )
        .await;
    assert_eq!(
        (scim.status, scim.code()),
        (StatusCode::CONFLICT, "managed-by-directory")
    );
    // A reset while a change waits for a second administrator is refused until it is decided.
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_account_request (kind, status, account_id, username, held_role, requested_role, requested_by_id,
                                            requested_by, requested_at)
             values ('change', 'pending', {bob}, 'bob', 'CISO', 'ADMIN', {root}, 'root', '2026-06-01 11:00:00')"
        ),
    )
    .await
    .expect("request");
    let held = app
        .patch(
            &format!("/api/v1/users/{bob}"),
            &token,
            json!({"password": PASSWORD}),
        )
        .await;
    assert_eq!(
        (held.status, held.detail()),
        (
            StatusCode::CONFLICT,
            "A change to bob is already waiting for approval: have it approved or rejected first."
        )
    );

    let absent = app.patch("/api/v1/users/999999", &token, json!({})).await;
    assert_eq!(
        (absent.status, absent.detail()),
        (StatusCode::NOT_FOUND, "Account not found.")
    );
    assert_eq!(
        app.patch("/api/v1/users/abc", &token, json!({}))
            .await
            .status,
        StatusCode::BAD_REQUEST
    );

    let deleted = app.delete(&format!("/api/v1/users/{bob}"), &token).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text);
    assert_eq!(
        app.count(&format!("select count(*) from t_user where id = {bob}"))
            .await,
        0
    );
    // `USER_DELETED`, naming the pseudonym only: the entry is the erasure the others now name.
    let recorded = app.audited("USER_DELETED").await;
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert_eq!(recorded[0].0, bob.to_string());
    assert!(
        recorded[0].1.starts_with(&format!(
            "Account deleted: erased:{bob} — personal data erased: "
        )),
        "{recorded:?}"
    );
    assert_eq!(
        app.delete(&format!("/api/v1/users/{bob}"), &token)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

/// **What closes an account's sessions takes its keys.** A key asks for no second factor and outlives every
/// session: lowering an administrator, or deactivating an account, while leaving its keys would leave the
/// longest-lived credential standing after the gesture meant to end the access — and hand it back on
/// reactivation. A change that closes nothing (an e-mail address) revokes nothing.
#[tokio::test]
async fn a_role_change_and_a_deactivation_revoke_the_account_s_keys() {
    let app = App::new("keys_follow").await;
    app.account("root", Role::Superuser).await;
    let token = app.token("root").await;
    let bob = app.account("bob", Role::Admin).await;
    let owned = format!("select count(*) from t_api_key where owner_user_id = {bob}");

    // An e-mail address changed: the sessions stay, and so does the key.
    let kept = app.key("bob-kept", Some(bob), "read").await;
    let reply = app
        .patch(
            &format!("/api/v1/users/{bob}"),
            &token,
            json!({"email": "bob@corp.example"}),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(app.count(&owned).await, 1);
    assert_eq!(
        app.get("/api/v1/issues", &kept).await.status,
        StatusCode::OK
    );

    // Lowered: the key that exported the estate as an administrator's is gone, not narrowed.
    let reply = app
        .patch(
            &format!("/api/v1/users/{bob}"),
            &token,
            json!({"role": "CISO"}),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(app.count(&owned).await, 0);
    assert_eq!(
        app.get("/api/v1/issues", &kept).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.audited("USER_UPDATED")
            .await
            .last()
            .map(|(_, d)| d.as_str()),
        Some("Account bob: role ADMIN → CISO, 1 API key revoked")
    );
    assert_eq!(
        app.audited("API_KEY_DELETED")
            .await
            .last()
            .map(|(_, d)| d.as_str()),
        Some("API key revoked with its account's role change: bob-kept (account bob)")
    );

    // Deactivated: its keys go, and reactivating the account does not bring them back.
    app.key("bob-ci", Some(bob), "read").await;
    app.key("bob-export", Some(bob), "read,export").await;
    let reply = app
        .patch(
            &format!("/api/v1/users/{bob}"),
            &token,
            json!({"active": false}),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(app.count(&owned).await, 0);
    assert_eq!(
        app.audited("USER_UPDATED")
            .await
            .last()
            .map(|(_, d)| d.as_str()),
        Some("Account bob: deactivated, 2 API keys revoked")
    );
    // Both keys were issued at the fixture's one instant: their order is their ids', which are random.
    let mut revoked: Vec<String> = app
        .audited("API_KEY_DELETED")
        .await
        .into_iter()
        .map(|(_, d)| d)
        .filter(|d| d.contains("deactivation"))
        .collect();
    revoked.sort();
    assert_eq!(
        revoked,
        [
            "API key revoked with its account's deactivation: bob-ci (account bob)",
            "API key revoked with its account's deactivation: bob-export (account bob)"
        ]
    );
    let reply = app
        .patch(
            &format!("/api/v1/users/{bob}"),
            &token,
            json!({"active": true}),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(app.count(&owned).await, 0);
}

/// The governor's role is a governor's to administer, nobody touches their own role or activation, and
/// the last active administrator stays — counted under the administrators' lock.
/// The deletion erases the person from what outlives the account, in its transaction: every audit entry
/// naming them pseudonymised — their own sign-ins without address or agent, an administrator's gesture on
/// them with the administrator's kept — the attributions rewritten, the known clients and contacts gone, and
/// the chain still verifying, the erased entries counted apart.
#[tokio::test]
async fn a_deleted_account_is_erased_and_the_chain_still_verifies() {
    let app = App::new("erasure").await;
    app.account("root", Role::Superuser).await;
    let token = app.token("root").await;
    let carol = app.account("carol", Role::User).await;
    let named = app
        .patch(
            &format!("/api/v1/users/{carol}"),
            &token,
            json!({"email": "Carol.Doe@example.org", "displayName": "Carol Doe"}),
        )
        .await;
    assert_eq!(named.status, StatusCode::OK, "{}", named.text);
    // Her own sign-in, from her address: an entry where she is the actor, and a known client.
    app.token("carol").await;
    fixtures::execute(
        &app.db,
        "insert into t_integration (integration_key, enabled, updated_at, updated_by)
         values ('jira', true, '2026-05-01 00:00:00', 'carol')",
    )
    .await
    .expect("an attribution");
    fixtures::execute(
        &app.db,
        "insert into t_integration (integration_key, enabled, updated_at, updated_by)
         values ('github', true, '2026-05-01 00:00:00', 'carol (API key ci)')",
    )
    .await
    .expect("a key's attribution");
    let naming = "(lower(user_id) like '%carol%' or lower(resource_id) like '%carol%' or lower(description) like '%carol%')";
    assert!(
        app.count(&format!("select count(*) from t_audit_log where {naming}"))
            .await
            > 1
    );

    let deleted = app.delete(&format!("/api/v1/users/{carol}"), &token).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text);

    assert_eq!(
        app.count(&format!("select count(*) from t_audit_log where {naming}"))
            .await,
        0,
        "no entry names her any more"
    );
    let pseudonym = format!("erased:{carol}");
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_audit_log where user_id = '{pseudonym}' and (ip_address is not null or user_agent is not null)"
        ))
        .await,
        0,
        "her own entries lost her client"
    );
    assert!(
        app.count(&format!(
            "select count(*) from t_audit_log where user_id = 'root' and description like '%{pseudonym}%' and ip_address is not null"
        ))
        .await
            >= 1,
        "the administrator's gesture on her keeps the administrator's client"
    );
    let erasure: String = fixtures::pairs(
        &app.db,
        "select id, description from t_audit_log where operation_type = 'USER_DELETED'",
    )
    .await
    .expect("erasure")
    .first()
    .map(|(id, _)| id.trim().to_owned())
    .expect("the deletion's entry");
    let erased = app
        .count(&format!(
            "select count(*) from t_audit_log where erased_by = '{erasure}'"
        ))
        .await;
    assert!(erased >= 2, "{erased}");
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_integration where updated_by = '{pseudonym}'"
        ))
        .await,
        2
    );
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_sign_in_client where account_id = {carol}"
        ))
        .await,
        0
    );

    let verified = app.get("/api/v1/audit-log/verify", &token).await;
    assert_eq!(verified.status, StatusCode::OK, "{}", verified.text);
    assert_eq!(verified.body["intact"], true, "{}", verified.text);
    assert_eq!(verified.body["erased"], erased, "{}", verified.text);
    // The compliance control that the newest entries still hash to what they store counts no erasure as a
    // modification: otherwise every account deletion would fail it.
    assert!(
        vectispire_storage::compliance::recent_entries_match_their_hashes(&app.db)
            .await
            .expect("integrity"),
        "an erasure read as a modification"
    );

    // The deletion's entry seals what it erased: naming a real erasure is not enough. An entry as written,
    // rewritten and hidden behind it, breaks the chain — it read as intact, any entry older than any
    // deletion could be rewritten that way.
    assert!(
        fixtures::pairs(
            &app.db,
            &format!("select id, description from t_audit_log where id = '{erasure}'"),
        )
        .await
        .expect("the erasure")[0]
            .1
            .contains(vectispire_domain::audit::ERASURE_SEAL_MARK),
        "the deletion's entry carries no seal"
    );
    let verify = async || app.get("/api/v1/audit-log/verify", &token).await.body["intact"].clone();
    let rewrite = async |filter: &str| {
        let (id, before) = fixtures::pairs(
            &app.db,
            &format!("select id, description from t_audit_log where {filter} order by id limit 1"),
        )
        .await
        .expect("an entry")
        .remove(0);
        let id = id.trim().to_owned();
        fixtures::execute(
            &app.db,
            &format!(
                "update t_audit_log set description = 'rewritten', erased_by = '{erasure}' where id = '{id}'"
            ),
        )
        .await
        .expect("a rewriting");
        (id, before.replace('\'', "''"))
    };
    let (hidden, before) = rewrite("operation_type = 'LOGIN_SUCCESS' and user_id = 'root'").await;
    assert_eq!(
        verify().await,
        false,
        "an entry hidden behind a real erasure"
    );
    fixtures::execute(
        &app.db,
        &format!("update t_audit_log set description = '{before}', erased_by = null where id = '{hidden}'"),
    )
    .await
    .expect("put back");
    assert_eq!(verify().await, true);
    // And an entry the deletion did pseudonymise, edited afterwards: its hash no longer speaks for it.
    let (edited, before) = rewrite(&format!("erased_by = '{erasure}'")).await;
    assert_eq!(
        verify().await,
        false,
        "an erased entry edited after its erasure"
    );
    fixtures::execute(
        &app.db,
        &format!("update t_audit_log set description = '{before}' where id = '{edited}'"),
    )
    .await
    .expect("put back");
    assert_eq!(verify().await, true);

    // A second deletion seals the state both left — it takes over the entries of the first that name its
    // account — and the chain verifies with two erasures in it.
    let dave = app.account("dave", Role::User).await;
    app.token("dave").await;
    let deleted = app.delete(&format!("/api/v1/users/{dave}"), &token).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text);
    let verified = app.get("/api/v1/audit-log/verify", &token).await;
    assert_eq!(verified.body["intact"], true, "{}", verified.text);
    assert!(
        verified.body["erased"].as_i64() > Some(erased),
        "{}",
        verified.text
    );

    // An entry marked erased by hand, with no erasure to name, breaks the chain.
    fixtures::execute(
        &app.db,
        "update t_audit_log set description = 'rewritten', erased_by = '00000000-0000-0000-0000-000000000000'
          where operation_type = 'LOGIN_SUCCESS' and user_id = 'root'",
    )
    .await
    .expect("a forged erasure");
    let forged = app.get("/api/v1/audit-log/verify", &token).await;
    assert_eq!(forged.body["intact"], false, "{}", forged.text);
}

#[tokio::test]
async fn the_governor_and_the_last_administrator() {
    let app = App::new("governor").await;
    let root = app.account("root", Role::Superuser).await;
    let alice = app.account("alice", Role::Admin).await;
    let root_token = app.token("root").await;
    let alice_token = app.token("alice").await;
    let governor_only = AccountRefusal::GovernorOnly.to_string();

    for body in [
        json!({"role": "ADMIN"}),
        json!({"active": false}),
        json!({"password": NEW_PASSWORD}),
    ] {
        let reply = app
            .patch(&format!("/api/v1/users/{root}"), &alice_token, body.clone())
            .await;
        assert_eq!(
            (reply.status, reply.detail()),
            (StatusCode::BAD_REQUEST, governor_only.as_str()),
            "{body}"
        );
    }
    for path in [
        format!("/api/v1/users/{root}"),
        format!("/api/v1/users/{root}/second-factor"),
        format!("/api/v1/users/{root}/password-change-requirement"),
    ] {
        let reply = app.delete(&path, &alice_token).await;
        assert_eq!(
            (reply.status, reply.detail()),
            (StatusCode::BAD_REQUEST, governor_only.as_str()),
            "{path}"
        );
    }
    let granted = app
        .post(
            "/api/v1/users",
            &alice_token,
            json!({"username": "gov2", "password": PASSWORD, "role": "SUPERUSER"}),
        )
        .await;
    assert_eq!(
        (granted.status, granted.detail()),
        (StatusCode::BAD_REQUEST, governor_only.as_str())
    );
    let raised = app
        .patch(
            &format!("/api/v1/users/{alice}"),
            &alice_token,
            json!({"role": "SUPERUSER"}),
        )
        .await;
    assert_eq!(raised.detail(), governor_only);
    assert_eq!(
        app.count("select count(*) from t_user where role = 'SUPERUSER'")
            .await,
        1
    );

    for (body, refusal) in [
        (json!({"role": "USER"}), AccountRefusal::OwnDemotion),
        (json!({"active": false}), AccountRefusal::OwnDeactivation),
        (json!({"role": "ADMIN"}), AccountRefusal::OwnRole),
    ] {
        let reply = app
            .patch(&format!("/api/v1/users/{root}"), &root_token, body.clone())
            .await;
        assert_eq!(
            (reply.status, reply.detail()),
            (StatusCode::BAD_REQUEST, refusal.to_string().as_str()),
            "{body}"
        );
    }
    let own = app
        .delete(&format!("/api/v1/users/{root}"), &root_token)
        .await;
    assert_eq!(own.detail(), AccountRefusal::OwnDeletion.to_string());
    let own = app
        .delete(&format!("/api/v1/users/{root}/second-factor"), &root_token)
        .await;
    assert_eq!(own.detail(), AccountRefusal::OwnSecondFactor.to_string());
    let own = app
        .delete(
            &format!("/api/v1/users/{root}/password-change-requirement"),
            &root_token,
        )
        .await;
    assert_eq!(
        own.detail(),
        AccountRefusal::OwnPasswordRequirement.to_string()
    );
    assert_eq!(
        app.count("select count(*) from t_user where role = 'SUPERUSER' and is_active = true")
            .await,
        1
    );

    // The governor may administer anybody else.
    let lowered = app
        .patch(
            &format!("/api/v1/users/{alice}"),
            &root_token,
            json!({"role": "USER"}),
        )
        .await;
    assert_eq!(lowered.status, StatusCode::OK, "{}", lowered.text);

    // **The last administrator, under the lock.** Over HTTP the caller is always another active
    // administrator, so the rule is reached by a race only: judged here on the rows the lock reads, with
    // alice an administrator again but deactivated — she does not count.
    fixtures::execute(
        &app.db,
        &format!("update t_user set role = 'ADMIN', is_active = false where id = {alice}"),
    )
    .await
    .expect("alice");
    let deactivate = |before: &account_admin::AdministeredAccount,
                      others: account_admin::Remaining| {
        account_admin::refuse_lockout(Lockout {
            is_self: false,
            was_administrator: before.administers(),
            will_administer: true,
            will_be_active: false,
            other_active_administrators: others.administrators,
        })
        .map(|()| DecidedChange {
            role: before.role,
            role_sent: false,
            active: false,
            password_hash: None,
            email: EmailOutcome::Kept,
        })
    };
    let refused = accounts::change(&app.db, root, alice, now(), deactivate, |_| Vec::new())
        .await
        .expect("change");
    assert!(
        matches!(refused, Locked::Refused(AccountRefusal::LastAdministrator)),
        "{refused:?}"
    );
    let removal = accounts::Removal {
        by: Some(alice),
        at: now(),
        erasure: uuid::Uuid::new_v4(),
    };
    let refused = accounts::delete(&app.db, root, removal, |account, others| {
        account_admin::refuse_deletion(false, account, others)
    })
    .await
    .expect("delete");
    assert!(
        matches!(
            refused,
            Locked::Refused(AccountRefusal::LastAdministratorDeleted)
        ),
        "{refused:?}"
    );
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_user where id = {root} and is_active = true"
        ))
        .await,
        1
    );
    // With alice active again, root is not the last.
    fixtures::execute(
        &app.db,
        &format!("update t_user set is_active = true where id = {alice}"),
    )
    .await
    .expect("alice");
    let allowed = accounts::change(&app.db, root, alice, now(), deactivate, |_| Vec::new())
        .await
        .expect("change");
    assert!(matches!(allowed, Locked::Done(_)));
}

/// While `four_eyes_champion_approves` keeps champions from approving everything, the last active
/// administrator or CISO stays — demoted, deactivated or deleted — under the administrators' lock; any
/// request switches the guard off, and another CISO lets the first one go.
#[tokio::test]
async fn the_last_administrator_or_ciso_stays_while_champions_are_held_back() {
    let app = App::new("last_senior").await;
    app.account("root", Role::Superuser).await;
    let ciso = app.account("ciso", Role::Ciso).await;
    app.account("champion", Role::SecurityChampion).await;
    let root = app.token("root").await;
    let user = |id: i64| format!("/api/v1/users/{id}");
    let stranded = |reply: &Reply| (reply.status, reply.code().to_owned());
    let refused = (StatusCode::CONFLICT, "last-senior-approver".to_owned());

    for scope in [
        "developers_only",
        "developers_endorsed",
        "a value nobody saved",
    ] {
        settings::put(&app.db, "four_eyes_champion_approves", scope)
            .await
            .expect("scope");
        for body in [
            json!({"role": "DEVELOPER"}),
            json!({"role": "SECURITY_CHAMPION"}),
            json!({"active": false}),
        ] {
            let reply = app.patch(&user(ciso), &root, body.clone()).await;
            assert_eq!(stranded(&reply), refused, "{scope} {body}: {}", reply.text);
            assert!(
                reply
                    .detail()
                    .starts_with("This is the last active administrator or CISO"),
                "{}",
                reply.text
            );
        }
        let reply = app.delete(&user(ciso), &root).await;
        assert_eq!(stranded(&reply), refused, "{scope}: {}", reply.text);
    }
    // Nothing written: still a CISO, still active.
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_user where id = {ciso} and role = 'CISO' and is_active = true"
        ))
        .await,
        1
    );
    // A second CISO: the first may go — and the second is then the last.
    settings::put(
        &app.db,
        "four_eyes_champion_approves",
        "developers_endorsed",
    )
    .await
    .expect("scope");
    let other = app.account("ciso2", Role::Ciso).await;
    let reply = app
        .patch(&user(ciso), &root, json!({"role": "DEVELOPER"}))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    let reply = app
        .patch(&user(other), &root, json!({"active": false}))
        .await;
    assert_eq!(stranded(&reply), refused, "{}", reply.text);
    // Any request needs nobody above the champions: the guard holds nothing back.
    settings::put(&app.db, "four_eyes_champion_approves", "any_request")
        .await
        .expect("scope");
    let reply = app.delete(&user(other), &root).await;
    assert!(reply.status.is_success(), "{}", reply.text);
}

/// Under four-eyes a change that makes an approver waits for a second administrator: it is filed as an
/// account request (202) and changes nothing yet — except when there is nobody else to approve. The
/// requests' own decisions are `tests/access.rs`'s.
#[tokio::test]
async fn four_eyes_files_what_makes_an_approver() {
    let app = App::with_four_eyes("foureyes").await;
    app.account("root", Role::Superuser).await;
    let token = app.token("root").await;

    // The governor alone: the first administrator is applied at once, and the entry says so.
    let alice = app
        .post(
            "/api/v1/users",
            &token,
            json!({"username": "alice", "password": PASSWORD, "role": "ADMIN"}),
        )
        .await;
    assert_eq!(alice.status, StatusCode::CREATED, "{}", alice.text);
    assert_eq!(
        app.audited("USER_UPDATED")
            .await
            .last()
            .map(|(_, d)| d.clone()),
        Some(format!(
            "Account created: alice (ADMIN){}",
            account_admin::APPLIED_ALONE
        ))
    );
    // Now there is another administrator: an approver waits, filed.
    let carol = app
        .post(
            "/api/v1/users",
            &token,
            json!({"username": "carol", "password": PASSWORD, "role": "CISO"}),
        )
        .await;
    assert_eq!(carol.status, StatusCode::ACCEPTED, "{}", carol.text);
    assert_eq!(carol.body["kind"], "create");
    assert_eq!(
        app.count("select count(*) from t_user where username = 'carol'")
            .await,
        0
    );
    // A role that approves nothing applies at once.
    let dave = app
        .post(
            "/api/v1/users",
            &token,
            json!({"username": "dave", "password": PASSWORD, "role": "AUDITOR"}),
        )
        .await;
    assert_eq!(dave.status, StatusCode::CREATED);
    let dave = dave.body["id"].as_i64().expect("id");
    let raise = app
        .patch(
            &format!("/api/v1/users/{dave}"),
            &token,
            json!({"role": "SECURITY_CHAMPION"}),
        )
        .await;
    // root created dave and may know its password: the raise is refused rather than filed (lower,
    // reset, raise would otherwise hand root an approver).
    assert_eq!(
        (raise.status, raise.code()),
        (StatusCode::CONFLICT, "password-known-to-administrator"),
        "{}",
        raise.text
    );
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_user where id = {dave} and role = 'AUDITOR'"
        ))
        .await,
        1
    );
    // The audit reader approves nothing either: created at once, and stored by its name.
    let ivy = app
        .post(
            "/api/v1/users",
            &token,
            json!({"username": "ivy", "password": PASSWORD, "role": "AUDIT_READER"}),
        )
        .await;
    assert_eq!(ivy.status, StatusCode::CREATED, "{}", ivy.text);
    assert_eq!(ivy.body["role"], "AUDIT_READER");
    // Taking a privilege away stays easy.
    let alice = alice.body["id"].as_i64().expect("id");
    let lowered = app
        .patch(
            &format!("/api/v1/users/{alice}"),
            &token,
            json!({"role": "USER"}),
        )
        .await;
    assert_eq!(lowered.status, StatusCode::OK, "{}", lowered.text);
    // Alice was lowered within the window: the governor is not "alone" for thirty days.
    let again = app
        .post(
            "/api/v1/users",
            &token,
            json!({"username": "erin", "password": PASSWORD, "role": "ADMIN"}),
        )
        .await;
    assert_eq!(again.status, StatusCode::ACCEPTED, "{}", again.text);
    // With four-eyes off, nothing waits.
    settings::put(&app.db, account_admin::FOUR_EYES_SETTING, "false")
        .await
        .expect("setting");
    let frank = app
        .post(
            "/api/v1/users",
            &token,
            json!({"username": "frank", "password": PASSWORD, "role": "CISO"}),
        )
        .await;
    assert_eq!(frank.status, StatusCode::CREATED);
}

/// Deleting the only other administrator does not leave the deleter "alone" under four-eyes: the deletion took
/// the account and every gesture recorded about it, so it is recorded on its own and counts like a lowering
/// within the independence window.
#[tokio::test]
async fn deleting_the_other_administrator_does_not_make_the_deleter_alone() {
    let app = App::with_four_eyes("foureyes_deleted").await;
    app.account("root", Role::Superuser).await;
    let token = app.token("root").await;
    let alice = app
        .post(
            "/api/v1/users",
            &token,
            json!({"username": "alice", "password": PASSWORD, "role": "ADMIN"}),
        )
        .await;
    assert_eq!(alice.status, StatusCode::CREATED, "{}", alice.text);
    let alice = alice.body["id"].as_i64().expect("id");
    let deleted = app.delete(&format!("/api/v1/users/{alice}"), &token).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text);
    assert_eq!(
        app.count("select count(*) from t_user where username = 'alice'")
            .await,
        0
    );
    // Nobody else holds an administrative role now, and no gesture names alice any more: the deletion is
    // what keeps the next approver waiting for a second administrator.
    let erin = app
        .post(
            "/api/v1/users",
            &token,
            json!({"username": "erin", "password": PASSWORD, "role": "ADMIN"}),
        )
        .await;
    assert_eq!(erin.status, StatusCode::ACCEPTED, "{}", erin.text);
    assert_eq!(
        app.count("select count(*) from t_user where username = 'erin'")
            .await,
        0
    );
    // A deletion older than the window counts no more: the governor is alone again, and says so.
    fixtures::execute(
        &app.db,
        "update t_administrator_removal set occurred_at = occurred_at - interval '31' day",
    )
    .await
    .expect("aged");
    let frank = app
        .post(
            "/api/v1/users",
            &token,
            json!({"username": "frank", "password": PASSWORD, "role": "ADMIN"}),
        )
        .await;
    assert_eq!(frank.status, StatusCode::CREATED, "{}", frank.text);
    assert!(
        app.audited("USER_UPDATED")
            .await
            .iter()
            .any(|(_, d)| d.as_str()
                == format!(
                    "Account created: frank (ADMIN){}",
                    account_admin::APPLIED_ALONE
                )),
        "the creation says it was applied alone"
    );
}

/// The two lifts of another account's obligation: the password-change requirement of an account that
/// signs in through its provider, and a second factor it lost.
#[tokio::test]
async fn the_password_requirement_and_the_second_factor() {
    let app = App::new("lifts").await;
    app.account("root", Role::Superuser).await;
    let token = app.token("root").await;
    let local = app.account("local", Role::User).await;
    let federated = app.account("fed", Role::User).await;
    fixtures::execute(
        &app.db,
        &format!(
            "update t_user set must_change_password = true where id in ({local}, {federated})"
        ),
    )
    .await
    .expect("owed");
    // Its session first: once bound, its password opens none.
    let fed_session = app.token("fed").await;
    // A pending MFA challenge created before lifting must be discarded in the same transaction.
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_mfa_challenge (token_hash, user_id, expires_at, attempts) \
             values ('{}', {federated}, '2026-06-01 12:05:00', 0)",
            "c".repeat(64)
        ),
    )
    .await
    .expect("pending challenge");
    fixtures::execute(
        &app.db,
        &format!("update t_user set keycloak_id = 'sub-1' where id = {federated}"),
    )
    .await
    .expect("bound");

    let refused = app
        .delete(
            &format!("/api/v1/users/{local}/password-change-requirement"),
            &token,
        )
        .await;
    assert_eq!(
        (refused.status, refused.detail()),
        (
            StatusCode::BAD_REQUEST,
            AccountRefusal::SignsInWithItsPassword.to_string().as_str()
        )
    );
    let lifted = app
        .delete(
            &format!("/api/v1/users/{federated}/password-change-requirement"),
            &token,
        )
        .await;
    assert_eq!(lifted.status, StatusCode::OK, "{}", lifted.text);
    assert_eq!(lifted.body["mustChangePassword"], false);
    assert_eq!(lifted.body["federated"], true);
    let remaining_challenges = fixtures::scalar(
        &app.db,
        &format!("select count(*) from t_mfa_challenge where user_id = {federated}"),
    )
    .await
    .expect("count challenges");
    assert_eq!(
        remaining_challenges, 0,
        "pending MFA challenge survived lift"
    );
    assert_eq!(
        app.get("/api/v1/auth/me", &fed_session).await.status,
        StatusCode::UNAUTHORIZED
    );
    // The password somebody else chose no longer opens it.
    let signed = app
        .call(
            Method::POST,
            "/api/v1/auth/login",
            None,
            Some(json!({"username": "fed", "password": PASSWORD})),
        )
        .await;
    assert_eq!(signed.status, StatusCode::UNAUTHORIZED);
    let entries = app.audited("USER_UPDATED").await.len();
    let again = app
        .delete(
            &format!("/api/v1/users/{federated}/password-change-requirement"),
            &token,
        )
        .await;
    assert_eq!(again.status, StatusCode::OK);
    assert_eq!(
        app.audited("USER_UPDATED").await.len(),
        entries,
        "idempotent: no second entry"
    );

    fixtures::execute(
        &app.db,
        &format!("update t_user set mfa_enabled = true, totp_secret = 'v2:x', mfa_backup_codes = 'x' where id = {local}"),
    )
    .await
    .expect("mfa");
    let reset = app
        .delete(&format!("/api/v1/users/{local}/second-factor"), &token)
        .await;
    assert_eq!(reset.status, StatusCode::OK, "{}", reset.text);
    assert_eq!(reset.body["mfaEnabled"], false);
    assert_eq!(
        app.count(&format!("select count(*) from t_user where id = {local} and totp_secret is null and mfa_backup_codes is null")).await,
        1
    );
    assert_eq!(
        app.audited("USER_UPDATED")
            .await
            .last()
            .map(|(_, d)| d.clone()),
        Some("Account local: second factor reset by an administrator, sessions closed and API keys revoked".to_owned())
    );
}

/// An account's grants and a team's change what its members see; a grant names a target that exists
/// and that the granter sees; the team's rules and sentences are Java's.
#[tokio::test]
async fn grants_and_teams_change_what_a_member_sees() {
    let app = App::new("grants").await;
    app.account("root", Role::Superuser).await;
    let token = app.token("root").await;
    let bob = app.account("bob", Role::User).await;
    let bob_token = app.token("bob").await;
    settings::put(&app.db, "target_visibility", "assigned")
        .await
        .expect("partitioned");
    let first = fixtures::repository(&app.db, "https://git.example/org/first.git", "first")
        .await
        .expect("repo");
    let second = fixtures::repository(&app.db, "https://git.example/org/second.git", "second")
        .await
        .expect("repo");
    let project = fixtures::project(&app.db, "Payments", now())
        .await
        .expect("project");
    let seen = |reply: &Reply| -> Vec<i64> {
        let mut ids: Vec<i64> = reply
            .body
            .as_array()
            .expect("list")
            .iter()
            .filter_map(|r| r["id"].as_i64())
            .collect();
        ids.sort_unstable();
        ids
    };
    assert!(seen(&app.get("/api/v1/repositories", &bob_token).await).is_empty());

    let path = format!("/api/v1/users/{bob}/targets");
    let granted = app
        .put(
            &path,
            &token,
            json!([null, {"kind": "Repository", "id": first}, {"kind": "repository", "id": first}, {"kind": "project", "id": project}, {"kind": "folder"}]),
        )
        .await;
    assert_eq!(granted.status, StatusCode::OK, "{}", granted.text);
    assert_eq!(
        granted.body,
        json!([{"kind": "repository", "id": first, "name": "first"}, {"kind": "project", "id": project, "name": "Payments / Payments"}])
    );
    assert_eq!(
        seen(&app.get("/api/v1/repositories", &bob_token).await),
        [first]
    );
    assert_eq!(
        app.audited("USER_UPDATED")
            .await
            .last()
            .map(|(_, d)| d.clone()),
        Some("Visible targets of bob: 2 assigned".to_owned())
    );
    let listed = app.get(&path, &token).await;
    assert_eq!(
        listed.body[0]["kind"], "project",
        "by the kind's text, then id"
    );
    for (body, status, detail) in [
        (
            json!([{"kind": "folder", "id": 2}]),
            StatusCode::BAD_REQUEST,
            "Unknown target kind \"folder\". Expected: repository, container, project.",
        ),
        (
            json!([{"id": 2}]),
            StatusCode::BAD_REQUEST,
            "Unknown target kind \"null\". Expected: repository, container, project.",
        ),
        (
            json!([{"kind": "repository", "id": 999_999}]),
            StatusCode::NOT_FOUND,
            "No repository with id 999999.",
        ),
        (
            json!([{"kind": "project", "id": 999_999}]),
            StatusCode::NOT_FOUND,
            "No project with id 999999.",
        ),
    ] {
        let reply = app.put(&path, &token, body.clone()).await;
        assert_eq!((reply.status, reply.detail()), (status, detail), "{body}");
    }
    assert_eq!(
        app.get(&path, &token).await.body.as_array().map(Vec::len),
        Some(2),
        "nothing half applied"
    );
    assert_eq!(
        app.get("/api/v1/users/999999/targets", &token).await.status,
        StatusCode::NOT_FOUND
    );

    // A team: created, named once whatever the casing, its members and grants replaced wholesale.
    let created = app
        .post(
            "/api/v1/teams",
            &token,
            json!({"name": "  Backend ", "description": " the platform "}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    assert_eq!(
        (
            created.body["name"].as_str(),
            created.body["description"].as_str()
        ),
        (Some("Backend"), Some("the platform"))
    );
    let team = created.body["id"].as_i64().expect("id");
    for (body, detail) in [
        (
            json!({"name": "backend"}),
            "A team named \"backend\" already exists.",
        ),
        (json!({"name": "  "}), "A team name is required."),
        (json!({}), "A team name is required."),
        (
            json!({"name": "x".repeat(101)}),
            "A team name is at most 100 characters.",
        ),
    ] {
        let reply = app.post("/api/v1/teams", &token, body.clone()).await;
        assert_eq!(
            (reply.status, reply.detail()),
            (StatusCode::BAD_REQUEST, detail),
            "{body}"
        );
    }
    let renamed = app
        .patch(
            &format!("/api/v1/teams/{team}"),
            &token,
            json!({"name": "Platform"}),
        )
        .await;
    assert_eq!(
        (renamed.status, renamed.body["description"].as_str()),
        (StatusCode::OK, Some("the platform"))
    );
    assert_eq!(
        app.audited("TEAM_UPDATED")
            .await
            .iter()
            .map(|(_, d)| d.as_str())
            .collect::<Vec<_>>(),
        ["Team created: Backend", "Team Backend updated → Platform"]
    );

    let members = format!("/api/v1/teams/{team}/members");
    let unknown = app
        .put(&members, &token, json!([bob, 999_998, 999_999]))
        .await;
    assert_eq!(
        (unknown.status, unknown.detail()),
        (
            StatusCode::BAD_REQUEST,
            "No such account(s): [999998, 999999]"
        )
    );
    let set = app.put(&members, &token, json!([bob, null, bob])).await;
    assert_eq!(set.body, json!([bob]));
    let owned = app
        .put(
            &format!("/api/v1/teams/{team}/targets"),
            &token,
            json!([{"kind": "repository", "id": second}]),
        )
        .await;
    assert_eq!(owned.status, StatusCode::OK, "{}", owned.text);
    // The team's grant and bob's own are unioned.
    assert_eq!(
        seen(&app.get("/api/v1/repositories", &bob_token).await),
        [first, second]
    );
    let teams = app.get("/api/v1/teams", &token).await;
    assert_eq!(
        (
            teams.body[0]["memberCount"].as_i64(),
            teams.body[0]["targetCount"].as_i64()
        ),
        (Some(1), Some(1))
    );
    assert_eq!(teams.body[0]["notified"], false);
    assert_eq!(
        app.audited("TEAM_ACCESS_CHANGED")
            .await
            .iter()
            .map(|(_, d)| d.as_str())
            .collect::<Vec<_>>(),
        ["Members of Platform: 1", "Targets of Platform: 1"]
    );
    // Removing bob from the team takes the team's grant away; bob's own stays.
    assert_eq!(app.put(&members, &token, json!([])).await.body, json!([]));
    assert_eq!(
        seen(&app.get("/api/v1/repositories", &bob_token).await),
        [first]
    );
    app.put(&members, &token, json!([bob])).await;

    let removed = app.delete(&format!("/api/v1/teams/{team}"), &token).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    assert_eq!(
        seen(&app.get("/api/v1/repositories", &bob_token).await),
        [first]
    );
    assert_eq!(
        app.audited("TEAM_UPDATED")
            .await
            .last()
            .map(|(_, d)| d.clone()),
        Some("Team deleted: Platform (1 member(s), 1 target(s))".to_owned())
    );
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_team_member where team_id = {team}"
        ))
        .await,
        0
    );
    let absent = app
        .get(&format!("/api/v1/teams/{team}/members"), &token)
        .await;
    assert_eq!(
        (absent.status, absent.detail()),
        (StatusCode::NOT_FOUND, "Team not found.")
    );

    // An empty set revokes everything bob was granted himself.
    app.put(&path, &token, json!([])).await;
    assert!(seen(&app.get("/api/v1/repositories", &bob_token).await).is_empty());
    assert_eq!(
        app.audited("USER_UPDATED")
            .await
            .last()
            .map(|(_, d)| d.clone()),
        Some("Visible targets of bob: none".to_owned())
    );
}

/// **`GET /api-keys` pages in the statement** — the agents' keys left out before `limit`/`offset`, so no page
/// comes back short — and names the targets of the page's keys only. More keys than a page, agents' keys
/// among them: every page is the slice of the whole list it was before, every member of each row as it was.
#[tokio::test]
async fn the_key_list_pages_past_the_agents_keys_as_one_list() {
    let app = App::new("keys_paged").await;
    let root = app.account("root", Role::Superuser).await;
    let token = app.token("root").await;
    let repository = fixtures::repository(&app.db, "https://git.example/org/app.git", "app")
        .await
        .expect("repo");
    let container = fixtures::container(&app.db, "registry.example/app", "2.1")
        .await
        .expect("image");
    for index in 0..13_i64 {
        // One key in three an agent's, interleaved, so that a cut made before leaving them out would shift
        // every page after the first.
        let scopes = match index % 3 {
            0 => "agent",
            1 => "read,scan",
            _ => " read , agent ",
        };
        let target = match index % 4 {
            0 => Some(("repository", repository)),
            1 => Some(("container", container)),
            2 => Some(("repository", 999_999)),
            _ => None,
        };
        let id = uuid::Uuid::new_v4().to_string();
        let name = format!("key-{index:02}");
        fixtures::owned_key(
            &app.db,
            &OwnedKey {
                id: &id,
                name: &name,
                prefix: "zsk_xxxxxxxx",
                hash: "x",
                scopes,
                owner: (index % 2 == 0).then_some(root),
                target,
                expires_at: (index == 4).then(|| now() - Duration::days(1)),
            },
            now() + Duration::minutes(index),
        )
        .await
        .expect("key");
    }
    let whole = app.get("/api/v1/api-keys", &token).await;
    assert_eq!(whole.status, StatusCode::OK, "{}", whole.text);
    let rows = whole.body.as_array().expect("a list").clone();
    let names: Vec<&str> = rows.iter().filter_map(|r| r["name"].as_str()).collect();
    assert_eq!(
        names,
        ["key-10", "key-07", "key-04", "key-01"],
        "newest first, no agent's key"
    );
    // The shape the screen reads, member for member.
    let members: std::collections::BTreeSet<&str> = rows[0]
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        members,
        [
            "createdAt",
            "expired",
            "expiresAt",
            "id",
            "lastUsedAt",
            "name",
            "owner",
            "prefix",
            "scopes",
            "targetId",
            "targetKind",
            "targetLabel"
        ]
        .into_iter()
        .collect()
    );
    let by_name = |name: &str| {
        rows.iter()
            .find(|r| r["name"] == name)
            .expect("row")
            .clone()
    };
    assert_eq!(
        (
            by_name("key-04")["targetKind"].clone(),
            by_name("key-04")["targetLabel"].clone()
        ),
        (json!("repository"), json!("app"))
    );
    assert_eq!(by_name("key-04")["expired"], true);
    assert_eq!(by_name("key-04")["owner"], "root");
    assert_eq!(by_name("key-01")["targetLabel"], "registry.example/app:2.1");
    assert_eq!(by_name("key-01")["owner"], Value::Null);
    assert_eq!(
        by_name("key-10")["targetLabel"],
        "repository 999999 (deleted)"
    );
    assert_eq!(by_name("key-07")["targetKind"], Value::Null);
    assert_eq!(by_name("key-07")["scopes"], json!(["read", "scan"]));

    for limit in [1_usize, 2, 3] {
        let mut paged = Vec::new();
        for page in 0..=rows.len() / limit {
            let reply = app
                .get(
                    &format!("/api/v1/api-keys?limit={limit}&offset={}", page * limit),
                    &token,
                )
                .await;
            assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
            let got = reply.body.as_array().expect("a page").clone();
            let expected: Vec<Value> = rows
                .iter()
                .skip(page * limit)
                .take(limit)
                .cloned()
                .collect();
            assert_eq!(got, expected, "limit {limit}, page {page}");
            paged.extend(got);
        }
        assert_eq!(paged, rows, "the pages, end to end, are the list");
    }
}

/// A key is shown once, stored as its hash alone, works with its scopes for its account, and stops the
/// moment it is revoked.
#[tokio::test]
async fn an_issued_key_is_shown_once_and_works_until_revoked() {
    let app = App::new("keys").await;
    let root = app.account("root", Role::Superuser).await;
    app.account("alice", Role::Admin).await;
    let token = app.token("root").await;
    let alice_token = app.token("alice").await;
    let repository = fixtures::repository(&app.db, "https://git.example/org/app.git", "app")
        .await
        .expect("repo");

    let issued = app
        .post(
            "/api/v1/api-keys",
            &token,
            json!({"name": " ci ", "scopes": ["read"], "expiresInDays": 30}),
        )
        .await;
    assert_eq!(issued.status, StatusCode::CREATED, "{}", issued.text);
    let secret = issued.body["secret"].as_str().expect("secret").to_owned();
    let id = issued.body["key"]["id"].as_str().expect("id").to_owned();
    assert!(secret.starts_with("zsk_") && secret.len() == 47, "{secret}");
    assert_eq!(issued.body["key"]["prefix"], &secret[..12]);
    assert_eq!(issued.body["key"]["name"], "ci");
    assert_eq!(issued.body["key"]["scopes"], json!(["read"]));
    assert_eq!(issued.body["key"]["owner"], "root");
    assert_eq!(issued.body["key"]["expired"], false);
    assert_eq!(
        issued.body["key"]["expiresAt"],
        json!((now() + Duration::days(30)).to_string())
    );
    // Only the hash is stored; it verifies the secret, and no column holds the secret.
    let stored = fixtures::pairs(
        &app.db,
        &format!("select key_hash, prefix from t_api_key where id = '{id}'"),
    )
    .await
    .expect("row");
    let (hash, prefix) = stored.first().expect("stored").clone();
    assert!(hash.starts_with("$argon2id$") && hash != secret);
    assert!(vectispire_crypto::verify_password(&secret, Some(&hash)));
    assert_eq!(prefix, secret[..12]);
    assert_eq!(
        app.count(&format!("select count(*) from t_api_key where key_hash = '{secret}' or name = '{secret}' or scopes = '{secret}'")).await,
        0
    );
    // The list never shows it again, nor the hash.
    let listed = app.get("/api/v1/api-keys", &token).await;
    assert_eq!(listed.body.as_array().map(Vec::len), Some(1));
    assert!(!listed.text.contains(&secret) && !listed.text.contains("argon2"));
    assert_eq!(
        app.audited("API_KEY_CREATED").await,
        [(id.clone(), "API key issued: ci (read)".to_owned())]
    );

    // It acts for its account, with its scopes.
    assert_eq!(
        app.get("/api/v1/issues", &secret).await.status,
        StatusCode::OK
    );
    let scan = app
        .call(
            Method::POST,
            &format!("/api/v1/repositories/{repository}/scan"),
            Some(&secret),
            None,
        )
        .await;
    assert_eq!(
        (scan.status, scan.detail()),
        (StatusCode::FORBIDDEN, "This API key lacks the scan scope.")
    );
    assert_eq!(
        app.get("/api/v1/users", &secret).await.code(),
        "credential-not-accepted"
    );

    // A restricted key: its target must exist and be seen.
    let restricted = app
        .post("/api/v1/api-keys", &token, json!({"name": "one", "scopes": ["read"], "targetKind": "repository", "targetId": repository}))
        .await;
    assert_eq!(
        restricted.status,
        StatusCode::CREATED,
        "{}",
        restricted.text
    );
    assert_eq!(restricted.body["key"]["targetLabel"], "app");
    let one = restricted.body["secret"]
        .as_str()
        .expect("secret")
        .to_owned();
    let other = fixtures::repository(&app.db, "https://git.example/org/other.git", "other")
        .await
        .expect("repo");
    let visible: Vec<i64> = app
        .get("/api/v1/repositories", &one)
        .await
        .body
        .as_array()
        .expect("list")
        .iter()
        .filter_map(|r| r["id"].as_i64())
        .collect();
    assert_eq!(visible, [repository], "narrowed to its target, not {other}");

    for (body, detail) in [
        (json!({"name": " "}), "A name is required."),
        (
            json!({"name": "x".repeat(101)}),
            "A key's name is at most 100 characters.",
        ),
        (
            json!({"name": "k", "scopes": ["read", "admin"]}),
            "Unknown scope(s): admin",
        ),
        (
            json!({"name": "k", "scopes": ["  ", ""]}),
            "A key with no scope at all could do nothing.",
        ),
        (
            json!({"name": "k", "expiresInDays": 0}),
            "Invalid lifetime: a number of days between 1 and 3650, or nothing.",
        ),
        (
            json!({"name": "k", "expiresInDays": 3651}),
            "Invalid lifetime: a number of days between 1 and 3650, or nothing.",
        ),
        (
            json!({"name": "k", "scopes": ["agent"]}),
            "The agent scope is not issued here: declare the agent, which creates its key.",
        ),
        (
            json!({"name": "k", "targetKind": "repository"}),
            "A restricted key needs both a target kind and a target id.",
        ),
        (
            json!({"name": "k", "targetKind": "project", "targetId": 1}),
            "Unknown target kind: \"project\".",
        ),
        (
            json!({"name": "k", "targetKind": "repository", "targetId": 999_999}),
            "No repository 999999 to restrict the key to.",
        ),
    ] {
        let reply = app.post("/api/v1/api-keys", &token, body.clone()).await;
        assert_eq!(
            (reply.status, reply.detail()),
            (StatusCode::BAD_REQUEST, detail),
            "{body}"
        );
    }
    let targets = app.get("/api/v1/api-keys/targets", &token).await;
    assert_eq!(
        targets.body["repositories"],
        json!([{"id": repository, "label": "app"}, {"id": other, "label": "other"}])
    );

    // An agent's key is the agents' administration's: not listed, not revocable here.
    let agent_key = uuid::Uuid::new_v4().to_string();
    fixtures::owned_key(
        &app.db,
        &OwnedKey {
            id: &agent_key,
            name: "agent-edge",
            prefix: "zsk_agentxxx",
            hash: "x",
            scopes: "agent",
            owner: None,
            target: None,
            expires_at: None,
        },
        now(),
    )
    .await
    .expect("agent key");
    assert!(
        !app.get("/api/v1/api-keys", &token)
            .await
            .text
            .contains("agent-edge")
    );
    assert_eq!(
        app.delete(&format!("/api/v1/api-keys/{agent_key}"), &token)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_api_key where id = '{agent_key}'"
        ))
        .await,
        1
    );

    // A governor's key is a governor's to revoke.
    let refused = app
        .delete(&format!("/api/v1/api-keys/{id}"), &alice_token)
        .await;
    assert_eq!(
        (refused.status, refused.detail()),
        (
            StatusCode::BAD_REQUEST,
            AccountRefusal::GovernorOnly.to_string().as_str()
        )
    );
    assert_eq!(
        app.get("/api/v1/issues", &secret).await.status,
        StatusCode::OK
    );

    let revoked = app.delete(&format!("/api/v1/api-keys/{id}"), &token).await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT);
    assert_eq!(
        app.get("/api/v1/issues", &secret).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.audited("API_KEY_DELETED").await,
        [(id.clone(), "API key revoked: ci".to_owned())]
    );
    assert_eq!(
        app.delete(&format!("/api/v1/api-keys/{id}"), &token)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        app.delete("/api/v1/api-keys/not-a-uuid", &token)
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    let _ = root;
}

/// The declared sources: the governor's to declare, suspend and remove, refused in Java's words, and
/// read by the imports exactly as written.
#[tokio::test]
async fn sarif_sources_are_the_governors() {
    let app = App::new("sources").await;
    let root = app.account("root", Role::Superuser).await;
    app.account("auditor", Role::Auditor).await;
    let token = app.token("root").await;
    let auditor = app.token("auditor").await;
    let project = fixtures::project(&app.db, "Payments", now())
        .await
        .expect("project");
    let repository = fixtures::repository(&app.db, "https://git.example/org/app.git", "app")
        .await
        .expect("repo");

    let issued = app
        .post(
            "/api/v1/api-keys",
            &token,
            json!({"name": "team-ci", "scopes": ["sarif_import"]}),
        )
        .await;
    let key = issued.body["key"]["id"].as_str().expect("key").to_owned();
    let reader = app
        .post(
            "/api/v1/api-keys",
            &token,
            json!({"name": "reader", "scopes": ["read"]}),
        )
        .await;
    let reader = reader.body["key"]["id"].as_str().expect("key").to_owned();

    let declared = app
        .post(
            "/api/v1/sarif-sources",
            &token,
            json!({"slug": " team-ci ", "name": "Team CI", "apiKeyId": key, "projectId": project, "tools": [" Semgrep OSS ", "SonarQube"]}),
        )
        .await;
    assert_eq!(declared.status, StatusCode::CREATED, "{}", declared.text);
    let id = declared.body["id"].as_i64().expect("id");
    assert_eq!(declared.body["slug"], "team-ci");
    assert_eq!(declared.body["tools"], json!(["semgrep oss", "sonarqube"]));
    assert_eq!(declared.body["kinds"], json!(["sarif"]));
    assert_eq!(declared.body["enabled"], true);
    assert_eq!(declared.body["createdBy"], "root");
    assert_eq!(declared.body["apiKeyName"], "team-ci");
    assert_eq!(
        app.audited("SARIF_SOURCE_CHANGED").await,
        [(
            "team-ci".to_owned(),
            format!(
                "Source \"team-ci\" declared for project \"Payments\" ({project}), key {key}, delivering sarif, tools semgrep oss,sonarqube."
            )
        )]
    );
    // The imports read what was written.
    let source = imports::source_for_key(&app.db, &key)
        .await
        .expect("read")
        .expect("declared");
    assert!(source.enabled && source.declares_tool("Semgrep OSS"));

    for (body, status, code, detail) in [
        (json!({"slug": "team-ci", "name": "n", "apiKeyId": reader, "repositoryId": repository, "tools": ["t"]}), StatusCode::BAD_REQUEST, "invalid-request",
            "The key \"reader\" does not hold the sarif_import scope a sarif source uploads with; issue one that does.".to_owned()),
        (json!({"slug": "team-ci", "name": "n", "apiKeyId": key, "repositoryId": repository, "tools": ["t"]}), StatusCode::CONFLICT, "plugin-conflict",
            "A SARIF source \"team-ci\" is already declared.".to_owned()),
        (json!({"slug": "other", "name": "n", "apiKeyId": key, "repositoryId": repository, "tools": ["t"]}), StatusCode::CONFLICT, "plugin-conflict",
            "This key is already declared for another source: one key, one source.".to_owned()),
        (json!({"slug": "other", "name": "n", "apiKeyId": key, "projectId": 999_999, "tools": ["t"]}), StatusCode::NOT_FOUND, "not-found",
            "No project 999999.".to_owned()),
        (json!({"slug": "other", "name": "n", "apiKeyId": key, "repositoryId": 999_999, "tools": ["t"]}), StatusCode::NOT_FOUND, "not-found",
            "No repository 999999.".to_owned()),
        (json!({"slug": "other", "name": "n", "apiKeyId": "1b4e28ba-2fa1-11d2-883f-0016d3cca427", "repositoryId": repository, "tools": ["t"]}), StatusCode::BAD_REQUEST, "invalid-request",
            "No API key 1b4e28ba-2fa1-11d2-883f-0016d3cca427.".to_owned()),
        (json!({"slug": "other", "name": "n", "apiKeyId": key, "repositoryId": repository, "kinds": ["coverage"]}), StatusCode::BAD_REQUEST, "invalid-request",
            "The key \"team-ci\" does not hold the report_import scope a coverage source uploads with; issue one that does.".to_owned()),
        (json!({"slug": "Other", "name": "n"}), StatusCode::BAD_REQUEST, "invalid-request",
            "A source's slug is 2 to 40 lowercase letters, digits and inner hyphens: it names every issue the source imports, and is never renamed.".to_owned()),
        (json!({"slug": "other", "name": "n", "tools": ["t"], "projectId": project, "repositoryId": repository}), StatusCode::BAD_REQUEST, "invalid-request",
            "A source delivers for exactly one project or one repository — never the whole estate, and not both.".to_owned()),
    ] {
        let reply = app.post("/api/v1/sarif-sources", &token, body.clone()).await;
        assert_eq!((reply.status, reply.code(), reply.detail()), (status, code, detail.as_str()), "{body}");
    }

    let path = format!("/api/v1/sarif-sources/{id}/enabled");
    let disabled = app.put(&path, &token, json!({"enabled": false})).await;
    assert_eq!(
        (disabled.status, &disabled.body["enabled"]),
        (StatusCode::OK, &json!(false))
    );
    app.put(&path, &token, json!({"enabled": false})).await;
    assert!(
        !imports::source_for_key(&app.db, &key)
            .await
            .expect("read")
            .expect("declared")
            .enabled
    );
    let missing = app.put(&path, &token, json!({})).await;
    assert_eq!(missing.detail(), "Say whether the source is enabled.");
    let listed = app.get("/api/v1/sarif-sources", &auditor).await;
    assert_eq!(listed.body[0]["slug"], "team-ci");
    let removed = app
        .delete(&format!("/api/v1/sarif-sources/{id}"), &token)
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    assert!(
        imports::source_for_key(&app.db, &key)
            .await
            .expect("read")
            .is_none()
    );
    assert_eq!(
        app.audited("SARIF_SOURCE_CHANGED")
            .await
            .iter()
            .skip(1)
            .map(|(_, d)| d.as_str())
            .collect::<Vec<_>>(),
        [
            "SARIF source \"team-ci\" disabled.",
            "SARIF source \"team-ci\" removed; its key imports nothing any more."
        ]
    );
    let absent = app
        .delete(&format!("/api/v1/sarif-sources/{id}"), &token)
        .await;
    assert_eq!(
        (absent.status, absent.detail()),
        (
            StatusCode::NOT_FOUND,
            format!("No SARIF source {id}.").as_str()
        )
    );
    let _ = root;
}
