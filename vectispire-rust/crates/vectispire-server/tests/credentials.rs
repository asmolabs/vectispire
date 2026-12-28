//! The clone credentials' administration and the filing of targets into projects, against a real server
//! (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL) — Java's `GitTokensRoutesTest`, `GitTokenHostTest`, the
//! SSH keys' cases of `IntegrationInputBoundsTest` and `SolutionsRoutesTest`'s filing carried. Fails without
//! the URL: a suite that skips itself reports green having checked nothing.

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
use vectispire_crypto::{Context, EncryptionKey, Keyring, open};
use vectispire_domain::role::Role;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::RepositoryId;
use vectispire_kernel::instant::Instant;
use vectispire_server::clock::Clock;
use vectispire_server::{AppState, router};
use vectispire_storage::fixtures;
use vectispire_storage::projects::{self, Filing, Unfiling};
use vectispire_storage::{Database, settings, users};

const PASSWORD: &str = "a long enough passphrase";
const PEM: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----";

fn now() -> Instant {
    Instant::utc(2026, 9, 1, 10, 0, 0).expect("instant")
}

fn key(seed: u8) -> EncryptionKey {
    EncryptionKey::derive(&base64::engine::general_purpose::STANDARD.encode([seed; 32]))
        .expect("key")
}

struct App {
    router: Router,
    db: Database,
    admin: String,
    reader: String,
    reader_id: i64,
}

struct Reply {
    status: StatusCode,
    body: Value,
}

impl Reply {
    fn detail(&self) -> &str {
        self.body["detail"].as_str().unwrap_or("")
    }
}

impl App {
    async fn new(name: &str) -> Self {
        Self::with_keys(name, vec![key(1)]).await
    }

    async fn with_keys(name: &str, keys: impl Into<vectispire_server::kms::Kms>) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_credentials_{name}"))
            .await
            .expect("a fresh database");
        let state = AppState::builder(db.clone(), Clock::fixed(now()), keys)
            .build()
            .expect("state");
        let router =
            router(state, None).layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        users::insert(&db, "admin", None, Role::Admin, &hash, false, now())
            .await
            .expect("admin");
        let reader_id = users::insert(&db, "reader", None, Role::User, &hash, false, now())
            .await
            .expect("reader");
        let mut app = Self {
            router,
            db,
            admin: String::new(),
            reader: String::new(),
            reader_id,
        };
        app.admin = app.login("admin").await;
        app.reader = app.login("reader").await;
        app
    }

    async fn login(&self, name: &str) -> String {
        let reply = self
            .call(
                Method::POST,
                "/api/v1/auth/login",
                None,
                Some(json!({"username": name, "password": PASSWORD})),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        // An administrator administers only on a session that proved a second factor (ASVS V6.3.3).
        vectispire_storage::fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        reply.body["token"].as_str().expect("token").to_owned()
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
            .header(header::USER_AGENT, "credentials-test");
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
        }
    }

    async fn admin(&self, method: Method, path: &str, body: Option<Value>) -> Reply {
        self.call(method, path, Some(&self.admin), body).await
    }

    async fn created(&self, path: &str, body: Value) -> Value {
        let reply = self.admin(Method::POST, path, Some(body)).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
        reply.body
    }

    async fn text(&self, sql: &str) -> String {
        fixtures::texts(&self.db, sql)
            .await
            .expect("text")
            .into_iter()
            .next()
            .expect("a row")
    }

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

    async fn repositories_seen_by_reader(&self) -> Vec<i64> {
        let reply = self
            .call(
                Method::GET,
                "/api/v1/repositories",
                Some(&self.reader),
                None,
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        reply.body["content"]
            .as_array()
            .or_else(|| reply.body.as_array())
            .expect("rows")
            .iter()
            .map(|row| row["id"].as_i64().expect("id"))
            .collect()
    }
}

#[tokio::test]
async fn a_deployment_key_is_sealed_for_its_row_and_never_answered() {
    let app = App::new("ssh_key").await;
    let body = app
        .created(
            "/api/v1/ssh-keys",
            json!({"name": " deploy ", "privateKey": format!("  {PEM}\n"), "publicKey": "ssh-ed25519 AAAA deploy"}),
        )
        .await;
    let id = body["id"].as_str().expect("id").to_owned();
    assert_eq!(body["name"], "deploy");
    assert_eq!(body["publicKey"], "ssh-ed25519 AAAA deploy");
    assert_eq!(body["encryptionState"], "current");
    assert_eq!(body["usedByRepositories"], 0);
    assert!(!body.to_string().contains("OPENSSH"), "{body}");

    // Stored sealed, under the context naming this row — and the trimmed key is what it holds.
    let stored = app
        .text(&format!(
            "select private_key from t_ssh_key where id = '{id}'"
        ))
        .await;
    assert!(stored.starts_with("v2:"), "{stored}");
    assert!(!stored.contains("OPENSSH"));
    assert_eq!(
        open(&key(1), &stored, &Context::ssh_private_key(&id))
            .as_ref()
            .map(vectispire_kernel::secret::Secret::expose),
        Some(PEM)
    );
    assert_eq!(
        open(&key(1), &stored, &Context::git_token(&id, "github.com")),
        None
    );

    let listed = app.admin(Method::GET, "/api/v1/ssh-keys", None).await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.body[0]["id"], id.as_str());
    assert_eq!(listed.body[0]["encryptionState"], "current");
    assert!(!listed.body.to_string().contains("v2:"), "{}", listed.body);
    assert_eq!(
        app.audited("SETTING_UPDATED").await,
        vec![(id.clone(), "SSH key added: deploy".to_owned())]
    );

    // In use: refused, nothing deleted; detached: deleted, audited; gone: 404.
    let repository = app
        .created(
            "/api/v1/repositories",
            json!({"url": "git@github.com:org/app.git", "sshKeyId": id}),
        )
        .await["id"]
        .as_i64()
        .expect("repository");
    let listed = app.admin(Method::GET, "/api/v1/ssh-keys", None).await;
    assert_eq!(listed.body[0]["usedByRepositories"], 1);
    let refused = app
        .admin(Method::DELETE, &format!("/api/v1/ssh-keys/{id}"), None)
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(
        refused.detail(),
        "This key is used by 1 repository(ies). Detach it from them first."
    );
    let detached = app
        .admin(
            Method::PATCH,
            &format!("/api/v1/repositories/{repository}"),
            Some(json!({"sshKeyId": ""})),
        )
        .await;
    assert_eq!(detached.status, StatusCode::OK, "{}", detached.body);
    let deleted = app
        .admin(Method::DELETE, &format!("/api/v1/ssh-keys/{id}"), None)
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.body);
    assert!(
        app.audited("SETTING_UPDATED")
            .await
            .contains(&(id.clone(), "SSH key deleted: deploy".to_owned()))
    );
    let again = app
        .admin(Method::DELETE, &format!("/api/v1/ssh-keys/{id}"), None)
        .await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    assert_eq!(again.detail(), "Key not found.");
}

#[tokio::test]
async fn an_https_token_is_bound_to_its_host_and_never_answered() {
    let app = App::new("git_token").await;
    let body = app
        .created(
            "/api/v1/git-tokens",
            json!({"name": "forge", "host": " GitHub.com. ", "username": "  ", "token": " glpat-secret-token "}),
        )
        .await;
    let id = body["id"].as_str().expect("id").to_owned();
    assert_eq!(body["host"], "github.com");
    assert_eq!(body["username"], Value::Null);
    let stored = app
        .text(&format!("select token from t_git_token where id = '{id}'"))
        .await;
    assert!(stored.starts_with("v2:") && !stored.contains("glpat"));
    assert_eq!(
        open(&key(1), &stored, &Context::git_token(&id, "github.com"))
            .as_ref()
            .map(vectispire_kernel::secret::Secret::expose),
        Some("glpat-secret-token")
    );
    let listed = app.admin(Method::GET, "/api/v1/git-tokens", None).await;
    assert!(listed.body.to_string().contains("github.com"));
    assert!(
        !listed.body.to_string().contains("glpat"),
        "{}",
        listed.body
    );
    assert_eq!(
        app.audited("SETTING_UPDATED").await,
        vec![(
            id.clone(),
            "HTTPS token added: forge (github.com)".to_owned()
        )]
    );

    // Attached only to an https URL on its own host — the repository form's rule, reading this token.
    let elsewhere = app
        .admin(
            Method::POST,
            "/api/v1/repositories",
            Some(json!({"url": "https://gitlab.com/org/app.git", "httpsTokenId": id})),
        )
        .await;
    assert_eq!(elsewhere.status, StatusCode::BAD_REQUEST);
    let repository = app
        .created(
            "/api/v1/repositories",
            json!({"url": "https://github.com/org/app.git", "httpsTokenId": id}),
        )
        .await["id"]
        .as_i64()
        .expect("repository");
    let refused = app
        .admin(Method::DELETE, &format!("/api/v1/git-tokens/{id}"), None)
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(
        refused.detail(),
        "This token is used by 1 repository(ies). Detach it from them first."
    );
    app.admin(
        Method::PATCH,
        &format!("/api/v1/repositories/{repository}"),
        Some(json!({"httpsTokenId": ""})),
    )
    .await;
    let deleted = app
        .admin(Method::DELETE, &format!("/api/v1/git-tokens/{id}"), None)
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    assert!(
        app.audited("SETTING_UPDATED")
            .await
            .contains(&(id.clone(), "HTTPS token deleted: forge".to_owned()))
    );
    let again = app
        .admin(Method::DELETE, &format!("/api/v1/git-tokens/{id}"), None)
        .await;
    assert_eq!(
        (again.status, again.detail()),
        (StatusCode::NOT_FOUND, "Token not found.")
    );
}

#[tokio::test]
async fn a_credential_form_is_refused_in_javas_words() {
    let app = App::new("refusals").await;
    for (path, body, detail) in [
        (
            "/api/v1/ssh-keys",
            json!({"privateKey": PEM}),
            "A name is required.",
        ),
        (
            "/api/v1/ssh-keys",
            json!({"name": "k", "privateKey": "  "}),
            "The private key is required.",
        ),
        (
            "/api/v1/ssh-keys",
            json!({"name": "k", "privateKey": "ssh-ed25519 AAAA"}),
            "This does not look like a private key: expected a \"-----BEGIN … PRIVATE KEY-----\" block.",
        ),
        (
            "/api/v1/ssh-keys",
            json!({"name": "k", "privateKey": format!("{PEM}{}", "A".repeat(16_000))}),
            "The private key is longer than 16000 characters.",
        ),
        (
            "/api/v1/git-tokens",
            json!({"name": "t", "host": "github.com"}),
            "The token is required.",
        ),
        (
            "/api/v1/git-tokens",
            json!({"name": "t", "host": "github.com", "token": "Bearer abc"}),
            "The token contains spaces or line breaks: paste the token alone.",
        ),
        (
            "/api/v1/git-tokens",
            json!({"name": "t", "host": "https://github.com/", "token": "abc"}),
            "Expected a host name such as gitlab.example.com — no scheme, port or path.",
        ),
        (
            "/api/v1/git-tokens",
            json!({"name": "t".repeat(256), "host": "github.com", "token": "abc"}),
            "The name is longer than 255 characters.",
        ),
    ] {
        let reply = app.admin(Method::POST, path, Some(body)).await;
        assert_eq!(
            reply.status,
            StatusCode::BAD_REQUEST,
            "{path}: {}",
            reply.body
        );
        assert_eq!(reply.detail(), detail);
    }
    // A misspelt member is a client bug, not a silent no-op; Java's snake_case is one.
    let misspelt = app
        .admin(
            Method::POST,
            "/api/v1/ssh-keys",
            Some(json!({"name": "k", "private_key": PEM})),
        )
        .await;
    assert_eq!(misspelt.status, StatusCode::BAD_REQUEST);
    let malformed = app
        .admin(Method::DELETE, "/api/v1/git-tokens/not-an-id", None)
        .await;
    assert_eq!(
        (malformed.status, malformed.detail()),
        (
            StatusCode::BAD_REQUEST,
            "\"not-an-id\" is not a valid HTTPS token identifier."
        )
    );
    assert_eq!(
        app.admin(Method::GET, "/api/v1/ssh-keys?limit=0", None)
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    assert!(app.audited("SETTING_UPDATED").await.is_empty());
    assert_eq!(
        fixtures::scalar(&app.db, "select count(*) from t_ssh_key")
            .await
            .expect("count"),
        0
    );

    // Administrators only: a reader is refused by role, before anything is read or written.
    for (method, path, body) in [
        (Method::GET, "/api/v1/ssh-keys", None),
        (
            Method::POST,
            "/api/v1/ssh-keys",
            Some(json!({"name": "k", "privateKey": PEM})),
        ),
        (
            Method::DELETE,
            "/api/v1/ssh-keys/1b4e28ba-2fa1-11d2-883f-0016d3cca427",
            None,
        ),
        (Method::GET, "/api/v1/git-tokens", None),
        (
            Method::POST,
            "/api/v1/git-tokens",
            Some(json!({"name": "t", "host": "github.com", "token": "abc"})),
        ),
        (
            Method::DELETE,
            "/api/v1/git-tokens/1b4e28ba-2fa1-11d2-883f-0016d3cca427",
            None,
        ),
    ] {
        let reply = app
            .call(method.clone(), path, Some(&app.reader), body)
            .await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{method} {path}");
    }
    assert_eq!(
        fixtures::scalar(&app.db, "select count(*) from t_git_token")
            .await
            .expect("count"),
        0
    );
}

#[tokio::test]
async fn without_an_encryption_key_no_secret_is_stored() {
    let app = App::with_keys("no_key", Vec::new()).await;
    for (path, body) in [
        ("/api/v1/ssh-keys", json!({"name": "k", "privateKey": PEM})),
        (
            "/api/v1/git-tokens",
            json!({"name": "t", "host": "github.com", "token": "abc"}),
        ),
    ] {
        let reply = app.admin(Method::POST, path, Some(body)).await;
        assert_eq!(
            reply.status,
            StatusCode::PRECONDITION_FAILED,
            "{}",
            reply.body
        );
        assert_eq!(reply.body["code"], "encryption-key-missing");
    }
    assert_eq!(
        fixtures::scalar(&app.db, "select count(*) from t_ssh_key")
            .await
            .expect("count"),
        0
    );
}

/// `ENCRYPTION_KEY` unset, a previous key set: what that key sealed opens — and reads as sealed under a
/// previous key, not the current one — but nothing new is sealed under it. A key list whose first entry
/// sealed made the retiring key the sealing one.
#[tokio::test]
async fn previous_keys_alone_open_but_never_seal() {
    let app = App::with_keys("previous_only", Keyring::new(None, [key(2)])).await;
    let id = "22222222-2222-4222-8222-222222222222";
    let sealed = vectispire_crypto::Keyring::from(key(2))
        .seal(PEM, &Context::ssh_private_key(id))
        .expect("seal");
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_ssh_key (id, name, private_key, public_key, created_at)
             values ('{id}', 'rotating', '{sealed}', null, '2026-09-01 09:00:00')"
        ),
    )
    .await
    .expect("key");
    let listed = app.admin(Method::GET, "/api/v1/ssh-keys", None).await;
    assert_eq!(
        listed.body[0]["encryptionState"], "previous_key",
        "{}",
        listed.body
    );

    let refused = app
        .admin(
            Method::POST,
            "/api/v1/ssh-keys",
            Some(json!({"name": "k", "privateKey": PEM})),
        )
        .await;
    assert_eq!(
        (refused.status, refused.body["code"].as_str()),
        (
            StatusCode::PRECONDITION_FAILED,
            Some("encryption-key-missing")
        ),
        "{}",
        refused.body
    );
    assert_eq!(
        fixtures::scalar(&app.db, "select count(*) from t_ssh_key")
            .await
            .expect("count"),
        1
    );
}

#[tokio::test]
async fn the_list_says_which_key_opens_each_secret_and_pages() {
    // The current key, then the previous one a rotation is moving away from.
    let app = App::with_keys("states", vec![key(1), key(2)]).await;
    for (id, name, sealed, at) in [
        (
            "11111111-1111-4111-8111-111111111111",
            "current",
            vectispire_crypto::Keyring::from(key(1))
                .seal(
                    PEM,
                    &Context::ssh_private_key("11111111-1111-4111-8111-111111111111"),
                )
                .expect("seal"),
            "2026-09-01 08:00:00",
        ),
        (
            "22222222-2222-4222-8222-222222222222",
            "rotating",
            vectispire_crypto::Keyring::from(key(2))
                .seal(
                    PEM,
                    &Context::ssh_private_key("22222222-2222-4222-8222-222222222222"),
                )
                .expect("seal"),
            "2026-09-01 09:00:00",
        ),
        (
            "33333333-3333-4333-8333-333333333333",
            "lost",
            vectispire_crypto::Keyring::from(key(3))
                .seal(
                    PEM,
                    &Context::ssh_private_key("33333333-3333-4333-8333-333333333333"),
                )
                .expect("seal"),
            "2026-09-01 07:00:00",
        ),
        (
            "44444444-4444-4444-8444-444444444444",
            "moved",
            // Another row's ciphertext, copied here: its context names the other row.
            vectispire_crypto::Keyring::from(key(1))
                .seal(
                    PEM,
                    &Context::ssh_private_key("11111111-1111-4111-8111-111111111111"),
                )
                .expect("seal"),
            "2026-09-01 06:00:00",
        ),
    ] {
        fixtures::execute(
            &app.db,
            &format!(
                "insert into t_ssh_key (id, name, private_key, public_key, created_at)
                 values ('{id}', '{name}', '{sealed}', null, '{at}')"
            ),
        )
        .await
        .expect("key");
    }
    let listed = app.admin(Method::GET, "/api/v1/ssh-keys", None).await;
    let states: Vec<(&str, &str)> = listed
        .body
        .as_array()
        .expect("rows")
        .iter()
        .map(|row| {
            (
                row["name"].as_str().expect("name"),
                row["encryptionState"].as_str().expect("state"),
            )
        })
        .collect();
    assert_eq!(
        states,
        vec![
            ("rotating", "previous_key"),
            ("current", "current"),
            ("lost", "unreadable"),
            ("moved", "unreadable"),
        ]
    );
    let page = app
        .admin(Method::GET, "/api/v1/ssh-keys?limit=2&offset=2", None)
        .await;
    assert_eq!(page.body[0]["name"], "lost");
    assert_eq!(page.body.as_array().map(Vec::len), Some(2));
}

#[tokio::test]
async fn filing_into_a_project_moves_who_sees_the_target() {
    let app = App::new("filing").await;
    settings::put(&app.db, "target_visibility", "assigned")
        .await
        .expect("assigned");
    let payments = fixtures::project(&app.db, "Payments", now())
        .await
        .expect("project");
    let billing = fixtures::project(&app.db, "Billing", now())
        .await
        .expect("project");
    let repository = fixtures::repository(&app.db, "https://github.com/org/app.git", "App")
        .await
        .expect("repository");
    let image = fixtures::container(&app.db, "nginx", "1.27")
        .await
        .expect("image");
    fixtures::grant(&app.db, Some(app.reader_id), None, "project", payments)
        .await
        .expect("grant");
    assert!(app.repositories_seen_by_reader().await.is_empty());

    let listed = app.admin(Method::GET, "/api/v1/projects", None).await;
    assert_eq!(
        listed.body,
        json!([{"id": billing, "name": "Billing / Billing"}, {"id": payments, "name": "Payments / Payments"}])
    );

    let path = |project: i64| format!("/api/v1/projects/{project}/repositories/{repository}");
    let filed = app.admin(Method::PUT, &path(payments), None).await;
    assert_eq!(filed.status, StatusCode::NO_CONTENT, "{}", filed.body);
    assert_eq!(app.repositories_seen_by_reader().await, vec![repository]);
    // Filed where it already is: nothing written, nothing recorded.
    assert_eq!(
        app.admin(Method::PUT, &path(payments), None).await.status,
        StatusCode::NO_CONTENT
    );
    let moved = app.admin(Method::PUT, &path(billing), None).await;
    assert_eq!(moved.status, StatusCode::NO_CONTENT);
    assert!(app.repositories_seen_by_reader().await.is_empty());
    let not_there = app.admin(Method::DELETE, &path(payments), None).await;
    assert_eq!(
        (not_there.status, not_there.detail()),
        (
            StatusCode::NOT_FOUND,
            "This repository is not in that project."
        )
    );
    let removed = app.admin(Method::DELETE, &path(billing), None).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    assert_eq!(
        app.audited("PROJECT_REPOSITORIES_CHANGED").await,
        vec![
            (
                repository.to_string(),
                "Repository App filed into project Payments: holders of that project's grant now see it".to_owned()
            ),
            (
                repository.to_string(),
                "Repository App moved from project Payments to Billing: visibility moves with it — holders of the first project's grant no longer see it through that grant, holders of the second now do".to_owned()
            ),
            (
                repository.to_string(),
                "Repository App removed from project Billing: holders of that project's grant no longer see it through that grant".to_owned()
            ),
        ]
    );
    // An access change, for the SOC: the operation signals it by itself.
    assert_eq!(
        fixtures::scalar(
            &app.db,
            "select count(*) from t_audit_log where operation_type = 'PROJECT_REPOSITORIES_CHANGED'"
        )
        .await
        .expect("count"),
        3
    );

    // An image, the same rule.
    let image_path = format!("/api/v1/projects/{payments}/containers/{image}");
    assert_eq!(
        app.admin(Method::PUT, &image_path, None).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        app.admin(Method::DELETE, &image_path, None).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        app.admin(Method::DELETE, &image_path, None).await.detail(),
        "This image is not in that project."
    );
    assert_eq!(
        app.audited("PROJECT_CONTAINERS_CHANGED").await,
        vec![
            (
                image.to_string(),
                "Image nginx:1.27 filed into project Payments: holders of that project's grant now see it".to_owned()
            ),
            (
                image.to_string(),
                "Image nginx:1.27 removed from project Payments: holders of that project's grant no longer see it through that grant".to_owned()
            ),
        ]
    );

    // The project first, then the target — absent and hidden alike.
    let no_project = app
        .admin(
            Method::PUT,
            &format!("/api/v1/projects/999999/repositories/{repository}"),
            None,
        )
        .await;
    assert_eq!(
        (no_project.status, no_project.detail()),
        (StatusCode::NOT_FOUND, "Project not found.")
    );
    let no_target = app
        .admin(
            Method::PUT,
            &format!("/api/v1/projects/{payments}/repositories/999999"),
            None,
        )
        .await;
    assert_eq!(
        (no_target.status, no_target.detail()),
        (StatusCode::NOT_FOUND, "Target not found.")
    );
    assert_eq!(
        app.admin(
            Method::PUT,
            &format!("/api/v1/projects/x/repositories/{repository}"),
            None
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );
    for method in [Method::PUT, Method::DELETE] {
        let reply = app
            .call(method.clone(), &path(payments), Some(&app.reader), None)
            .await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{method}");
    }
    assert_eq!(
        app.call(Method::GET, "/api/v1/projects", Some(&app.reader), None)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
}

/// The write's own guard, which no administrator reaches through HTTP (an administrator sees everything):
/// a target hidden from the caller is refused as absent, and nothing moves.
#[tokio::test]
async fn a_hidden_target_is_neither_filed_nor_removed() {
    let app = App::new("hidden").await;
    let project = fixtures::project(&app.db, "Payments", now())
        .await
        .expect("project");
    let repository = fixtures::repository(&app.db, "https://github.com/org/app.git", "App")
        .await
        .expect("repository");
    let target = ScanTarget::Repository(RepositoryId(repository));
    let nothing = Visibility::Only(Default::default());
    assert_eq!(
        projects::file(
            &app.db,
            &nothing,
            vectispire_kernel::ids::ProjectId(project),
            target
        )
        .await
        .expect("file"),
        Filing::NoTarget
    );
    fixtures::file_in_project(&app.db, true, repository, project)
        .await
        .expect("filed");
    assert_eq!(
        projects::unfile(
            &app.db,
            &nothing,
            vectispire_kernel::ids::ProjectId(project),
            target
        )
        .await
        .expect("unfile"),
        Unfiling::NoTarget
    );
    assert_eq!(
        fixtures::scalar(
            &app.db,
            &format!("select project_id from t_repository where id = {repository}")
        )
        .await
        .expect("project"),
        project
    );
}
