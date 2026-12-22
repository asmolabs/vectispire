//! The targets' administration against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL):
//! filing, changing and deleting repositories and images — Java's `RepositoryUpdateTest`,
//! `ContainerUpdateTest`, `RepositoryCredentialsTest`, `TargetInputBoundsTest`, `TargetScheduleRoutesTest`,
//! `RepositoriesTieringTest`, `RepositoryDuplicatesRoutesTest` and `TargetDeletionTest` carried. Fails
//! without the URL: a suite that skips itself reports green having checked nothing.

#![expect(clippy::panic, clippy::expect_used, clippy::too_many_lines)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use tower::ServiceExt as _;
use vectispire_domain::role::Role;
use vectispire_kernel::instant::Instant;
use vectispire_server::clock::Clock;
use vectispire_server::outbound::Outbound;
use vectispire_server::{AppState, router};
use vectispire_storage::fixtures::{self, BacklogIssue, HistoryScan, OwnedKey, SourceFixture};
use vectispire_storage::{Database, users};

const PASSWORD: &str = "a long enough passphrase";
const KEY_ID: &str = "11111111-1111-4111-8111-111111111111";
const TOKEN_ID: &str = "22222222-2222-4222-8222-222222222222";
const NOBODY: &str = "33333333-3333-4333-8333-333333333333";

fn now() -> Instant {
    Instant::utc(2026, 9, 1, 10, 0, 0).expect("instant")
}

struct App {
    router: Router,
    db: Database,
    admin: String,
    reader: String,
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
        Self::with_outbound(name, Outbound::unrestricted()).await
    }

    async fn with_outbound(name: &str, outbound: Outbound) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_targets_{name}"))
            .await
            .expect("a fresh database");
        let state = AppState::builder(db.clone(), Clock::fixed(now()), Vec::new())
            .outbound(outbound)
            .build()
            .expect("state");
        let router =
            router(state, None).layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        for (account, role) in [("admin", Role::Admin), ("reader", Role::User)] {
            users::insert(&db, account, None, role, &hash, false, now())
                .await
                .expect("account");
        }
        fixtures::execute(
            &db,
            &format!(
                "insert into t_ssh_key (id, name, private_key, public_key, created_at)
                 values ('{KEY_ID}', 'deploy', 'v2:not-read-here', null, '2026-09-01 10:00:00')"
            ),
        )
        .await
        .expect("key");
        fixtures::execute(
            &db,
            &format!(
                "insert into t_git_token (id, name, host, username, token, created_at)
                 values ('{TOKEN_ID}', 'forge', 'github.com', null, 'v2:not-read-here', '2026-09-01 10:00:00')"
            ),
        )
        .await
        .expect("token");
        let mut app = Self {
            router,
            db,
            admin: String::new(),
            reader: String::new(),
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
            .header(header::USER_AGENT, "targets-test");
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

    async fn file(&self, body: Value) -> Reply {
        self.admin(Method::POST, "/api/v1/repositories", Some(body))
            .await
    }

    async fn filed(&self, body: Value) -> i64 {
        let reply = self.file(body).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
        reply.body["id"].as_i64().expect("id")
    }

    async fn change(&self, id: i64, body: Value) -> Reply {
        self.admin(
            Method::PATCH,
            &format!("/api/v1/repositories/{id}"),
            Some(body),
        )
        .await
    }

    async fn image(&self, body: Value) -> Reply {
        self.admin(Method::POST, "/api/v1/containers", Some(body))
            .await
    }

    async fn count(&self, sql: &str) -> i64 {
        fixtures::scalar(&self.db, sql).await.expect("count")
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
}

#[tokio::test]
async fn only_an_administrator_files_changes_and_deletes() {
    let app = App::new("roles").await;
    let id = app
        .filed(json!({"url": "https://github.com/org/app.git"}))
        .await;
    let image = app.image(json!({"imageName": "nginx"})).await.body["id"]
        .as_i64()
        .expect("image");
    for (method, path, body) in [
        (
            Method::POST,
            "/api/v1/repositories".to_owned(),
            Some(json!({"url": "https://github.com/org/b.git"})),
        ),
        (
            Method::PATCH,
            format!("/api/v1/repositories/{id}"),
            Some(json!({"name": "x"})),
        ),
        (Method::DELETE, format!("/api/v1/repositories/{id}"), None),
        (
            Method::GET,
            "/api/v1/repositories/credentials".to_owned(),
            None,
        ),
        (
            Method::POST,
            "/api/v1/containers".to_owned(),
            Some(json!({"imageName": "redis"})),
        ),
        (
            Method::PATCH,
            format!("/api/v1/containers/{image}"),
            Some(json!({"tag": "2"})),
        ),
        (Method::DELETE, format!("/api/v1/containers/{image}"), None),
    ] {
        let reply = app
            .call(method.clone(), &path, Some(&app.reader), body.clone())
            .await;
        assert_eq!(
            reply.status,
            StatusCode::FORBIDDEN,
            "{method} {path}: {}",
            reply.body
        );
        assert_eq!(reply.body["code"], "forbidden");
        let anonymous = app.call(method.clone(), &path, None, body).await;
        assert_eq!(
            anonymous.status,
            StatusCode::UNAUTHORIZED,
            "{method} {path}"
        );
    }
    // An integration key, even an administrator's with every scope: these are the screen's routes.
    let secret = format!("zsk_{:x<43}", "pipeline");
    let hash = vectispire_crypto::hash_password_with(&secret, 64, 1, 1).expect("hash");
    let owner = app
        .count("select id from t_user where username = 'admin'")
        .await;
    fixtures::owned_key(
        &app.db,
        &OwnedKey {
            id: "44444444-4444-4444-8444-444444444444",
            name: "pipeline",
            prefix: &secret[..12],
            hash: &hash,
            scopes: "read,scan,export",
            owner: Some(owner),
            target: None,
            expires_at: None,
        },
        now(),
    )
    .await
    .expect("key");
    let keyed = app
        .call(
            Method::DELETE,
            &format!("/api/v1/repositories/{id}"),
            Some(&secret),
            None,
        )
        .await;
    assert_eq!(keyed.status, StatusCode::FORBIDDEN, "{}", keyed.body);
    assert_eq!(keyed.body["code"], "credential-not-accepted");
    // Nothing went.
    assert_eq!(app.count("select count(*) from t_repository").await, 1);
    assert_eq!(app.count("select count(*) from t_container").await, 1);
}

#[tokio::test]
async fn a_repository_is_filed_with_the_defaults_and_audited() {
    let app = App::new("file").await;
    let reply = app
        .file(json!({
            "url": " https://github.com/asmolabs/payment-gateway.git ",
            "name": "Payment Gateway",
            "tier": "tier_1_mission_critical",
        }))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    let body = &reply.body;
    assert_eq!(
        body["url"],
        "https://github.com/asmolabs/payment-gateway.git"
    );
    assert_eq!(body["branch"], "main");
    assert_eq!(body["name"], "Payment Gateway");
    assert_eq!(body["tier"], "TIER_1_MISSION_CRITICAL");
    assert_eq!(body["scanManualOnly"], false);
    assert_eq!(body["schedule"]["mode"], "default");
    assert_eq!(body["subPath"], Value::Null);
    assert_eq!(body["sshKeyId"], Value::Null);
    let id = body["id"].as_i64().expect("id");
    assert_eq!(
        app.audited("SETTING_UPDATED").await,
        vec![(
            id.to_string(),
            "Repository added: https://github.com/asmolabs/payment-gateway.git".to_owned()
        )]
    );
    // The identity and its guard are stamped, as Java stamps them.
    let stamped = fixtures::pairs(
        &app.db,
        &format!("select url_identity, identity_guard from t_repository where id = {id}"),
    )
    .await
    .expect("row");
    assert_eq!(stamped[0].0, "github.com/asmolabs/payment-gateway");
    assert_eq!(stamped[0].1.len(), 64);
    // And it is in the list the pipelines read.
    let list = app.admin(Method::GET, "/api/v1/repositories", None).await;
    assert_eq!(list.body[0]["tier"], "TIER_1_MISSION_CRITICAL");
}

#[tokio::test]
async fn each_refusal_is_a_400_in_words_and_writes_nothing() {
    let app = App::new("refusals").await;
    let long = "a".repeat(256);
    let cases = [
        (json!({}), "The repository URL is required."),
        (
            json!({"url": "ext::sh -c whoami"}),
            "Invalid URL. Expected \"https://…\", \"ssh://…\" or \"git@host:path\".",
        ),
        (
            json!({"url": "file:///etc/passwd"}),
            "Scheme \"file\" is not allowed. Expected https, ssh or git.",
        ),
        (
            json!({"url": "https://alice:ghp_secret@github.com/org/private.git"}),
            "The URL carries a credential. Remove it from the URL and attach an HTTPS token instead: it is stored encrypted and sent only to its own host.",
        ),
        (
            json!({"url": "https://169.254.169.254/x.git"}),
            "The URL points at a link-local or cloud metadata address, where the instance metadata lives. Clone from the forge's own address.",
        ),
        (
            json!({"url": "ssh://git@example.com/a.git", "branch": long}),
            "The branch is longer than 255 characters.",
        ),
        (
            json!({"url": "ssh://git@example.com/a.git", "name": long}),
            "The repository name is longer than 255 characters.",
        ),
        (
            json!({"url": "ssh://git@example.com/a.git", "requiredAgentLabel": long}),
            "The required agent label is longer than 255 characters.",
        ),
        (
            json!({"url": "ssh://git@example.com/a.git", "subPath": "../.."}),
            "The sub-path may only name directories inside the repository: letters, digits and . _ - @ + — no empty, \".\" or \"..\" segment.",
        ),
        (
            json!({"url": "ssh://git@example.com/a.git", "subPath": "/"}),
            "The sub-path must be relative to the repository root, like services/api.",
        ),
        (
            json!({"url": "ssh://git@example.com/a.git", "tier": "TIER_1"}),
            "Unknown asset tier \"TIER_1\". Expected one of: TIER_1_MISSION_CRITICAL, TIER_2_BUSINESS_OPERATIONAL, TIER_3_INTERNAL.",
        ),
        (
            json!({"url": "ssh://git@example.com/a.git", "scanCron": "nightly"}),
            "Unusable cron expression: \"nightly\". Expected five fields, for example \"0 2 * * *\" (every day at 02:00) or \"0 */6 * * *\" (every six hours).",
        ),
        (
            json!({"url": "ssh://git@example.com/a.git", "scanIntervalMinutes": -5}),
            "The rescan interval is a number of minutes, zero or more; zero clears it.",
        ),
        (
            json!({"url": "ssh://git@example.com/a.git", "scanManualOnly": true, "scanIntervalMinutes": 30}),
            "A target set to manual only takes no interval and no cron expression: choose one or the other.",
        ),
        (
            json!({"url": "ssh://git@example.com/a.git", "sshKeyId": "not-a-uuid"}),
            "\"not-a-uuid\" is not a valid SSH key identifier.",
        ),
        (
            json!({"url": "ssh://git@example.com/a.git", "sshKeyId": NOBODY}),
            &*format!("No SSH key with id {NOBODY}."),
        ),
        (
            json!({"url": "https://github.com/org/a.git", "sshKeyId": KEY_ID}),
            "An SSH key is not used over HTTPS. Use an ssh:// or git@ URL, or attach an HTTPS token.",
        ),
        (
            json!({"url": "git@github.com:org/a.git", "httpsTokenId": TOKEN_ID}),
            "An HTTPS token only works with an https:// URL.",
        ),
        (
            json!({"url": "https://gitlab.com/org/a.git", "httpsTokenId": TOKEN_ID}),
            "This token is issued for github.com and would be sent to no other host; the URL names another one.",
        ),
        (
            json!({"url": "https://github.com/org/a.git", "httpsTokenId": NOBODY}),
            &*format!("No HTTPS token with id {NOBODY}."),
        ),
        (
            json!({"url": "https://github.com/org/a.git", "httpsTokenId": TOKEN_ID, "sshKeyId": KEY_ID}),
            "A repository uses an SSH key or an HTTPS token, not both.",
        ),
        // A field this route does not read is a client bug, not something to drop silently.
        (
            json!({"url": "ssh://git@example.com/a.git", "required_agent_label": "x"}),
            "The request body could not be read: it is not JSON, or not the shape this route expects.",
        ),
        (
            json!({"url": "ssh://git@example.com/a.git", "scanIntervalMinutes": "60"}),
            "The request body could not be read: it is not JSON, or not the shape this route expects.",
        ),
    ];
    for (body, detail) in cases {
        let reply = app.file(body.clone()).await;
        assert_eq!(
            (reply.status, reply.detail()),
            (StatusCode::BAD_REQUEST, detail),
            "{body}"
        );
        assert_eq!(reply.body["code"], "invalid-request");
    }
    let images = [
        (
            json!({"imageName": "Team/Service"}),
            "Invalid image name \"Team/Service\". Lower case, digits, \". _ -\" and \"/\".",
        ),
        (
            json!({"imageName": "nginx", "tier": "gold"}),
            "Unknown asset tier \"gold\". Expected one of: TIER_1_MISSION_CRITICAL, TIER_2_BUSINESS_OPERATIONAL, TIER_3_INTERNAL.",
        ),
        (
            json!({"imageName": "a".repeat(256)}),
            "The image name is longer than 255 characters.",
        ),
        (
            json!({"imageName": "nginx", "registry": "r".repeat(256)}),
            "The registry is longer than 255 characters.",
        ),
        (
            json!({"imageName": "nginx", "registry": "-bad"}),
            "Invalid registry \"-bad\". Expected a host, optionally followed by \":port\".",
        ),
        (
            json!({"imageName": "nginx", "tag": "la test"}),
            "Invalid tag \"la test\". Expected a tag or a \"sha256:…\" digest.",
        ),
        (
            json!({"imageName": "team/service", "scanIntervalMinutes": -5}),
            "The rescan interval is a number of minutes, zero or more; zero clears it.",
        ),
        (json!({}), "The image name is required."),
    ];
    for (body, detail) in images {
        let reply = app.image(body.clone()).await;
        assert_eq!(
            (reply.status, reply.detail()),
            (StatusCode::BAD_REQUEST, detail),
            "{body}"
        );
    }
    assert_eq!(app.count("select count(*) from t_repository").await, 0);
    assert_eq!(app.count("select count(*) from t_container").await, 0);
    assert!(app.audited("SETTING_UPDATED").await.is_empty());
}

#[tokio::test]
async fn the_host_list_and_vectispire_s_own_endpoints_are_refused_on_entry() {
    use vectispire_domain::git_hosts::GitHostAllowlist;
    use vectispire_server::outbound::OutboundSettings;
    let outbound = Outbound::new(
        OutboundSettings {
            reserved: vectispire_domain::outbound::of_datasource(
                "jdbc:mysql://db.internal:3306/vectispire",
            )
            .expect("reserved"),
            git_hosts: GitHostAllowlist::parse("git.example, db.internal").expect("hosts"),
        },
        std::sync::Arc::new(vectispire_domain::outbound::NoResolution),
    );
    let app = App::with_outbound("hosts", outbound).await;
    let unlisted = app.file(json!({"url": "https://github.com/a/b.git"})).await;
    assert_eq!(
        (unlisted.status, unlisted.detail()),
        (
            StatusCode::BAD_REQUEST,
            "Cloning from github.com is not allowed on this instance; allowed hosts: git.example, db.internal."
        )
    );
    let database = app
        .file(json!({"url": "https://db.internal:3306/x.git"}))
        .await;
    assert_eq!(
        database.status,
        StatusCode::BAD_REQUEST,
        "{}",
        database.body
    );
    assert!(
        database.detail().contains("db.internal:3306"),
        "{}",
        database.detail()
    );
    let listed = app
        .filed(json!({"url": "https://git.example/team/api.git"}))
        .await;
    // On a change too: a row edited later is no safer than a row added.
    let moved = app
        .change(listed, json!({"url": "https://github.com/a/b.git"}))
        .await;
    assert_eq!(moved.status, StatusCode::BAD_REQUEST);
    assert_eq!(app.count("select count(*) from t_repository").await, 1);
}

#[tokio::test]
async fn a_change_leaves_what_it_does_not_name_and_clears_what_it_empties() {
    let app = App::new("change").await;
    let id = app
        .filed(json!({
            "url": "ssh://git@example.invalid/team/billing.git",
            "subPath": "services/billing",
            "requiredAgentLabel": " Linux-X64 ",
            "sshKeyId": KEY_ID,
        }))
        .await;
    let kept = app.change(id, json!({"branch": "develop"})).await;
    assert_eq!(kept.status, StatusCode::OK, "{}", kept.body);
    assert_eq!(kept.body["branch"], "develop");
    assert_eq!(kept.body["subPath"], "services/billing");
    assert_eq!(kept.body["requiredAgentLabel"], "linux-x64");
    assert_eq!(kept.body["sshKeyId"], KEY_ID);

    let cleared = app
        .change(
            id,
            json!({"requiredAgentLabel": "", "subPath": "", "sshKeyId": ""}),
        )
        .await;
    assert_eq!(cleared.status, StatusCode::OK, "{}", cleared.body);
    assert_eq!(cleared.body["requiredAgentLabel"], Value::Null);
    assert_eq!(cleared.body["subPath"], Value::Null);
    assert_eq!(cleared.body["sshKeyId"], Value::Null);

    // A refused change changes nothing.
    let refused = app
        .change(id, json!({"subPath": "../..", "branch": "main"}))
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    let unchanged = app.change(id, json!({"url": "ext::sh -c whoami"})).await;
    assert_eq!(unchanged.status, StatusCode::BAD_REQUEST);
    let list = app.admin(Method::GET, "/api/v1/repositories", None).await;
    assert_eq!(list.body[0]["branch"], "develop");
    assert_eq!(
        list.body[0]["url"],
        "ssh://git@example.invalid/team/billing.git"
    );

    // Switching to SSH's short form is a change of URL that keeps the row, audited with both.
    let moved = app
        .change(id, json!({"url": "git@example.invalid:team/billing.git"}))
        .await;
    assert_eq!(
        (moved.status, moved.body["id"].as_i64()),
        (StatusCode::OK, Some(id))
    );
    assert_eq!(
        app.audited("SETTING_UPDATED").await.last().map(|(_, d)| d.clone()),
        Some("Repository updated: git@example.invalid:team/billing.git (was ssh://git@example.invalid/team/billing.git)".to_owned())
    );
    // An HTTPS token, on its own host.
    let https = app
        .change(
            id,
            json!({"url": "https://github.com/team/billing.git", "httpsTokenId": TOKEN_ID}),
        )
        .await;
    assert_eq!(https.status, StatusCode::OK, "{}", https.body);
    assert_eq!(https.body["httpsTokenId"], TOKEN_ID);
    // Pointing the URL elsewhere keeps the token, and so is refused.
    let elsewhere = app
        .change(id, json!({"url": "https://gitlab.com/team/billing.git"}))
        .await;
    assert_eq!(elsewhere.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn an_absent_or_malformed_id_is_refused_like_a_hidden_one() {
    let app = App::new("absent").await;
    for (method, path) in [
        (Method::DELETE, "/api/v1/repositories/999"),
        (Method::PATCH, "/api/v1/containers/999"),
        (Method::DELETE, "/api/v1/containers/999"),
    ] {
        let body = (method == Method::PATCH).then(|| json!({"tag": "2"}));
        let reply = app.admin(method.clone(), path, body).await;
        assert_eq!(
            (reply.status, reply.detail()),
            (StatusCode::NOT_FOUND, "Target not found."),
            "{method} {path}"
        );
    }
    let absent = app.change(999, json!({"name": "x"})).await;
    assert_eq!(
        (absent.status, absent.detail()),
        (StatusCode::NOT_FOUND, "Target not found.")
    );
    let malformed = app.change_raw("abc").await;
    assert_eq!(malformed.status, StatusCode::BAD_REQUEST);
}

impl App {
    async fn change_raw(&self, raw: &str) -> Reply {
        self.admin(
            Method::PATCH,
            &format!("/api/v1/repositories/{raw}"),
            Some(json!({})),
        )
        .await
    }
}

#[tokio::test]
async fn a_credential_in_a_stored_url_is_kept_whole_and_never_shown() {
    let app = App::new("credential").await;
    let id = fixtures::repository(
        &app.db,
        "https://alice:ghp_secret@github.com/org/private.git",
        "private",
    )
    .await
    .expect("legacy row");
    let masked = "https://***@github.com/org/private.git";
    let list = app.admin(Method::GET, "/api/v1/repositories", None).await;
    assert_eq!(list.body[0]["url"], masked);
    // The form saved with the masked URL untouched keeps the stored one, credential included.
    let saved = app
        .change(id, json!({"url": masked, "branch": "develop"}))
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
    assert_eq!(saved.body["url"], masked);
    assert_eq!(
        fixtures::texts(
            &app.db,
            &format!("select url from t_repository where id = {id}")
        )
        .await
        .expect("url"),
        vec!["https://alice:ghp_secret@github.com/org/private.git".to_owned()]
    );
    // Neither the answer nor the log shows it.
    for (_, description) in app.audited("SETTING_UPDATED").await {
        assert!(!description.contains("ghp_secret"), "{description}");
    }
    // The credential choices list names and hosts — never a secret.
    let choices = app
        .admin(Method::GET, "/api/v1/repositories/credentials", None)
        .await;
    assert_eq!(choices.status, StatusCode::OK);
    assert_eq!(
        choices.body,
        json!({
            "sshKeys": [{"id": KEY_ID, "name": "deploy"}],
            "httpsTokens": [{"id": TOKEN_ID, "name": "forge", "host": "github.com"}],
        })
    );
}

#[tokio::test]
async fn the_schedule_through_the_routes() {
    let app = App::new("schedule").await;
    let id = app
        .filed(json!({"url": "https://github.com/example/s.git", "scanIntervalMinutes": 360}))
        .await;
    let cron = app.change(id, json!({"scanCron": "0 2 * * *"})).await;
    assert_eq!(cron.body["schedule"]["mode"], "cron");
    let manual = app
        .change(
            id,
            json!({"scanManualOnly": true, "scanIntervalMinutes": 0, "scanCron": ""}),
        )
        .await;
    assert_eq!(manual.status, StatusCode::OK, "{}", manual.body);
    assert_eq!(manual.body["scanManualOnly"], true);
    assert_eq!(manual.body["scanIntervalMinutes"], Value::Null);
    assert_eq!(manual.body["scanCron"], Value::Null);
    assert_eq!(manual.body["schedule"]["mode"], "manual");
    let renamed = app.change(id, json!({"name": "renamed"})).await;
    assert_eq!(renamed.body["schedule"]["mode"], "manual");
    let interval = app.change(id, json!({"scanIntervalMinutes": 120})).await;
    assert_eq!(interval.body["scanManualOnly"], false);
    assert_eq!(interval.body["schedule"]["mode"], "interval");
    let both = app
        .change(id, json!({"scanManualOnly": true, "scanCron": "0 2 * * *"}))
        .await;
    assert_eq!(both.status, StatusCode::BAD_REQUEST);

    let image = app
        .image(json!({"imageName": "team/service", "tag": "1.0.0"}))
        .await;
    assert_eq!(image.status, StatusCode::CREATED, "{}", image.body);
    let image = image.body["id"].as_i64().expect("image");
    let changed = app
        .admin(
            Method::PATCH,
            &format!("/api/v1/containers/{image}"),
            Some(json!({"scanIntervalMinutes": 1440, "scanCron": "0 0 3 * * *"})),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(changed.body["scanCron"], "0 0 3 * * *");
    let cleared = app
        .admin(
            Method::PATCH,
            &format!("/api/v1/containers/{image}"),
            Some(json!({"scanIntervalMinutes": 0, "scanCron": ""})),
        )
        .await;
    assert_eq!(cleared.body["scanCron"], Value::Null);
    assert_eq!(cleared.body["scanIntervalMinutes"], Value::Null);
    assert_eq!(cleared.body["schedule"]["mode"], "default");
}

#[tokio::test]
async fn an_image_is_filed_changed_and_audited() {
    let app = App::new("image").await;
    let filed = app
        .image(
            json!({"registry": " ghcr.io ", "imageName": "org/app", "requiredAgentLabel": "Linux"}),
        )
        .await;
    assert_eq!(filed.status, StatusCode::CREATED, "{}", filed.body);
    assert_eq!(filed.body["reference"], "ghcr.io/org/app:latest");
    assert_eq!(filed.body["requiredAgentLabel"], "linux");
    let id = filed.body["id"].as_i64().expect("id");
    let kept = app
        .admin(
            Method::PATCH,
            &format!("/api/v1/containers/{id}"),
            Some(json!({"tag": "1.2.3"})),
        )
        .await;
    assert_eq!(kept.body["tag"], "1.2.3");
    assert_eq!(kept.body["requiredAgentLabel"], "linux");
    let refused = app
        .admin(
            Method::PATCH,
            &format!("/api/v1/containers/{id}"),
            Some(json!({"imageName": "Team/Service"})),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        app.audited("SETTING_UPDATED").await,
        vec![
            (
                id.to_string(),
                "Image added: ghcr.io/org/app:latest".to_owned()
            ),
            (
                id.to_string(),
                "Image updated: ghcr.io/org/app:1.2.3 (was ghcr.io/org/app:latest)".to_owned()
            ),
        ]
    );
}

#[tokio::test]
async fn the_same_repository_branch_and_sub_path_is_refused_as_a_twin() {
    let app = App::new("duplicates").await;
    let first = app
        .filed(json!({"url": "https://github.com/Org/API.git", "name": "API"}))
        .await;
    // The SSH URL of the same repository: one target.
    let twin = app.file(json!({"url": "git@github.com:org/api"})).await;
    assert_eq!(twin.status, StatusCode::CONFLICT, "{}", twin.body);
    assert_eq!(twin.body["code"], "target-already-registered");
    assert_eq!(twin.body["existingRepositoryId"], first);
    assert_eq!(
        twin.detail(),
        format!(
            "This repository is already registered as \"API\" (id {first}), on branch main, at its root. Edit that target, or choose another branch or sub-path."
        )
    );
    // Another branch, another sub-path: other targets.
    let release = app
        .filed(json!({"url": "git@github.com:org/api", "branch": "release/2.x"}))
        .await;
    let service = app
        .filed(json!({"url": "git@github.com:org/api", "subPath": "services/a"}))
        .await;
    // A change making a row the twin of another is refused like a filing.
    let collide = app.change(release, json!({"branch": "main"})).await;
    assert_eq!(collide.status, StatusCode::CONFLICT);
    assert_eq!(collide.body["existingRepositoryId"], first);
    let under = app
        .change(release, json!({"branch": "main", "subPath": "services/a/"}))
        .await;
    assert_eq!(under.body["existingRepositoryId"], service);
    assert!(
        under.detail().contains("under services/a"),
        "{}",
        under.detail()
    );
    // A row filed twice before the rule keeps its settings editable; it holds no guard.
    fixtures::execute(
        &app.db,
        "insert into t_repository (url, branch, name, url_identity) values ('https://github.com/org/api.git', 'main', 'old twin', 'github.com/org/api')",
    )
    .await
    .expect("legacy twin");
    let legacy = app.count("select max(id) from t_repository").await;
    let renamed = app.change(legacy, json!({"name": "renamed"})).await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.body);
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_repository where id = {legacy} and identity_guard is null"
        ))
        .await,
        1
    );
}

/// One row in every table naming the target, directly or through its scans and issues — Java's
/// `TargetRowsFixture`, with the OWASP weekly coverage and the forge links it lacked.
async fn populate(app: &App, kind: &str, id: i64, tag: &str) {
    let (repository, container) = if kind == "repository" {
        (Some(id), None)
    } else {
        (None, Some(id))
    };
    let user = users::insert(
        &app.db,
        &format!("grantee-{tag}"),
        None,
        Role::User,
        "x",
        false,
        now(),
    )
    .await
    .expect("grantee");
    fixtures::grant(&app.db, Some(user), None, kind, id)
        .await
        .expect("grant");
    let team = fixtures::team(&app.db, &format!("team-{tag}"), now())
        .await
        .expect("team");
    fixtures::grant(&app.db, None, Some(team), kind, id)
        .await
        .expect("team grant");
    fixtures::owned_key(
        &app.db,
        &OwnedKey {
            id: &uuid::Uuid::new_v4().to_string(),
            name: &format!("pipeline-{tag}"),
            prefix: &format!("p{tag:x<11}")[..12],
            hash: "not a real hash",
            scopes: "read",
            owner: Some(user),
            target: Some((kind, id)),
            expires_at: None,
        },
        now(),
    )
    .await
    .expect("restricted key");
    let scan = fixtures::history_scan(
        &app.db,
        &HistoryScan {
            repository,
            container,
            status: "completed",
            created_at: now(),
            sbom: None,
            examined_types: None,
            plugin_steps: None,
            version: None,
            detected_languages: None,
        },
    )
    .await
    .expect("scan");
    let issue = fixtures::backlog_issue(
        &app.db,
        &BacklogIssue {
            repository,
            container,
            fingerprint: &format!("{tag:0<64}"),
            kind: "vulnerability",
            severity: Some("high"),
            identifier: "CVE-2021-44228",
            package_name: Some("log4j-core"),
            file_path: None,
            owasp_category: None,
            kev: false,
            direct: None,
            epss: None,
            triage_status: "under_review",
            state: "open",
            first_seen_at: now(),
            last_seen_at: now(),
            resolved_at: None,
        },
    )
    .await
    .expect("issue");
    fixtures::triage_event(&app.db, issue, "system", "under_review", now(), None)
        .await
        .expect("event");
    fixtures::finding(&app.db, scan, Some(issue), "high", "CVE-2021-44228", now())
        .await
        .expect("finding");
    let target_columns = format!(
        "{}, {}",
        repository.map_or("null".to_owned(), |r| r.to_string()),
        container.map_or("null".to_owned(), |c| c.to_string())
    );
    let at = "'2026-09-01 10:00:00'";
    let mut statements = vec![
        format!(
            "insert into t_gate_policy (target_kind, target_id, version, fail_on_kev, fixable_only, include_triaged, include_ai_review, is_active, created_at) values ('{kind}', {id}, 1, false, false, false, false, true, {at})"
        ),
        format!(
            "insert into t_issue_ticket (issue_id, provider, ticket_key, ticket_url, status, created_at, updated_at) values ({issue}, 'jira', 'SEC-1', 'https://tracker.invalid/SEC-1', 'open', {at}, {at})"
        ),
        format!(
            "insert into t_component (scan_id, repo_id, container_id, name, version) values ({scan}, {target_columns}, 'log4j-core', '2.14.1')"
        ),
        format!(
            "insert into t_ai_review_result (scan_id, repo_id, model, prompt, status, created_at) values ({scan}, {}, 'model', 'prompt', 'completed', {at})",
            repository.map_or("null".to_owned(), |r| r.to_string())
        ),
        format!(
            "insert into t_owasp_weekly_coverage (week_start, target_kind, target_id, category, state, open_count, settled_count, captured_at) values ({at}, '{kind}', {id}, 'A01', 'open', 1, 0, {at})"
        ),
        format!(
            "insert into t_gate_verdict (id, repo_id, container_id, passed, evaluated, violations, critical_count, high_count, medium_count, low_count, fail_on_severity, policy_source, policy_version, relaxations_ignored, decided_at) values ('{}', {target_columns}, true, 1, 0, 0, 0, 0, 0, 'high', 'default', 1, false, {at})",
            uuid::Uuid::new_v4()
        ),
    ];
    if let Some(repository) = repository {
        let source = fixtures::sarif_source(
            &app.db,
            &SourceFixture {
                slug: &format!("ci-{tag}"),
                api_key_id: &uuid::Uuid::new_v4().to_string(),
                project: None,
                repository: Some(repository),
                tools: "semgrep",
                kinds: "sarif,coverage,test_report",
                enabled: true,
            },
            now(),
        )
        .await
        .expect("source");
        let key = uuid::Uuid::new_v4();
        let sha = "0".repeat(64);
        let import = |table: &str, extra_columns: &str, extra_values: &str| {
            format!(
                "insert into {table} (source_id, source_slug, repo_id, document_sha256, imported_at, imported_by, api_key_id{extra_columns}) values ({source}, 'ci-{tag}', {repository}, '{sha}', {at}, 'pipeline', '{key}'{extra_values})"
            )
        };
        statements.extend([
            import("t_sarif_import", ", tools, results_count, created_count, resolved_count, reopened_count", ", 'semgrep 1.0', 0, 0, 0, 0"),
            import("t_coverage_import", ", format, lines_covered, lines_total", ", 'jacoco', 1, 2"),
            format!("insert into t_coverage_package (import_id, path, lines_covered, lines_total) select max(id), 'com/example', 1, 2 from t_coverage_import where repo_id = {repository}"),
            import("t_test_report_import", ", format, documents_count, suites_count, tests_count, failures_count, errors_count, skipped_count", ", 'junit', 1, 1, 1, 0, 0, 0"),
            format!("insert into t_test_suite_result (import_id, name, tests_count, failures_count, errors_count, skipped_count) select max(id), 'AppTest', 1, 0, 0, 0 from t_test_report_import where repo_id = {repository}"),
            format!("insert into t_api_endpoint (scan_id, repository_id, http_method, path, auth_required, visibility, created_at) values ({scan}, {repository}, 'GET', '/orders', false, 'PUBLIC', {at})"),
            format!("insert into t_api_contract (repository_id, scan_id, contract_path, endpoints_count, created_at) values ({repository}, {scan}, 'openapi.yaml', 1, {at})"),
            format!("insert into t_forge_import_link (repository_id, connection_id, forge_id, discovery_id, imported_at, imported_by) values ({repository}, '{key}', 'forge-{tag}', 1, {at}, 'admin')"),
            format!("insert into t_forge_review_reading (repository_id, wanted_branch, state, window_days) values ({repository}, 'main', 'pending', 30)"),
        ]);
        fixtures::build_sbom(
            &app.db,
            repository,
            Some("main"),
            &[vectispire_domain::inventory::completion::Stated {
                name: "spring-jcl".to_owned(),
                version: Some("6.1.14".to_owned()),
                purl: Some("pkg:maven/org.springframework/spring-jcl@6.1.14".to_owned()),
                kind: None,
                license: None,
            }],
            now(),
        )
        .await
        .expect("build sbom");
    }
    for statement in statements {
        fixtures::execute(&app.db, &statement)
            .await
            .unwrap_or_else(|e| panic!("{statement}: {e}"));
    }
}

/// How many rows each dependent table holds for the target, reached as the schema reaches them — and,
/// for the children, the orphans whose parent went without them.
async fn rows_naming(app: &App, kind: &str, id: i64) -> BTreeMap<&'static str, i64> {
    let column = if kind == "repository" {
        "repo_id"
    } else {
        "container_id"
    };
    let issues = format!("select i.id from t_issue i where i.{column} = {id}");
    let scans = format!("select s.id from t_scan s where s.{column} = {id}");
    let mut queries: Vec<(&'static str, String)> = vec![
        (
            "t_user_target",
            format!("t_user_target where target_kind = '{kind}' and target_id = {id}"),
        ),
        (
            "t_team_target",
            format!("t_team_target where target_kind = '{kind}' and target_id = {id}"),
        ),
        (
            "t_api_key",
            format!("t_api_key where target_kind = '{kind}' and target_id = {id}"),
        ),
        (
            "t_gate_policy",
            format!("t_gate_policy where target_kind = '{kind}' and target_id = {id}"),
        ),
        (
            "t_owasp_weekly_coverage",
            format!("t_owasp_weekly_coverage where target_kind = '{kind}' and target_id = {id}"),
        ),
        ("t_scan", format!("t_scan where {column} = {id}")),
        ("t_issue", format!("t_issue where {column} = {id}")),
        (
            "t_gate_verdict",
            format!("t_gate_verdict where {column} = {id}"),
        ),
        (
            "t_issue_triage_event",
            format!(
                "t_issue_triage_event where issue_id in ({issues}) or issue_id not in (select id from t_issue)"
            ),
        ),
        (
            "t_issue_ticket",
            format!(
                "t_issue_ticket where issue_id in ({issues}) or issue_id not in (select id from t_issue)"
            ),
        ),
        (
            "t_finding",
            format!(
                "t_finding where scan_id in ({scans}) or issue_id in ({issues}) or scan_id not in (select id from t_scan)"
            ),
        ),
        (
            "t_component",
            format!(
                "t_component where scan_id in ({scans}) or scan_id not in (select id from t_scan)"
            ),
        ),
        (
            "t_ai_review_result",
            format!(
                "t_ai_review_result where scan_id in ({scans}) or scan_id not in (select id from t_scan)"
            ),
        ),
    ];
    if kind == "repository" {
        queries.extend([
            ("t_api_endpoint", format!("t_api_endpoint where repository_id = {id} or scan_id in ({scans})")),
            ("t_api_contract", format!("t_api_contract where repository_id = {id} or scan_id in ({scans})")),
            ("t_sarif_source", format!("t_sarif_source where repository_id = {id}")),
            ("t_sarif_import", format!("t_sarif_import where repo_id = {id}")),
            ("t_coverage_import", format!("t_coverage_import where repo_id = {id}")),
            ("t_coverage_package", format!("t_coverage_package where import_id in (select c.id from t_coverage_import c where c.repo_id = {id}) or import_id not in (select id from t_coverage_import)")),
            ("t_test_report_import", format!("t_test_report_import where repo_id = {id}")),
            ("t_test_suite_result", format!("t_test_suite_result where import_id in (select t.id from t_test_report_import t where t.repo_id = {id}) or import_id not in (select id from t_test_report_import)")),
            ("t_build_sbom", format!("t_build_sbom where repo_id = {id}")),
            ("t_build_sbom_component", format!("t_build_sbom_component where import_id in (select b.id from t_build_sbom b where b.repo_id = {id}) or import_id not in (select id from t_build_sbom)")),
            ("t_forge_import_link", format!("t_forge_import_link where repository_id = {id}")),
            ("t_forge_review_reading", format!("t_forge_review_reading where repository_id = {id}")),
        ]);
    }
    let mut rows = BTreeMap::new();
    for (table, from_where) in queries {
        rows.insert(
            table,
            app.count(&format!("select count(*) from {from_where}"))
                .await,
        );
    }
    rows
}

#[tokio::test]
async fn deleting_a_repository_takes_every_row_naming_it_and_nobody_else_s() {
    let app = App::new("delete_repository").await;
    let doomed = app
        .filed(json!({"url": "https://example.invalid/doomed.git"}))
        .await;
    let survivor = app
        .filed(json!({"url": "https://example.invalid/survivor.git"}))
        .await;
    populate(&app, "repository", doomed, "d").await;
    populate(&app, "repository", survivor, "s").await;
    let before = rows_naming(&app, "repository", survivor).await;
    let populated = rows_naming(&app, "repository", doomed).await;
    assert!(
        populated.values().all(|&rows| rows > 0),
        "the fixture wrote a row everywhere: {populated:?}"
    );
    let key = fixtures::texts(
        &app.db,
        &format!(
            "select id from t_api_key where target_id = {doomed} and target_kind = 'repository'"
        ),
    )
    .await
    .expect("key")
    .remove(0);

    let reply = app
        .admin(
            Method::DELETE,
            &format!("/api/v1/repositories/{doomed}"),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);

    let after = rows_naming(&app, "repository", doomed).await;
    assert!(
        after.values().all(|&rows| rows == 0),
        "nothing naming it remains: {after:?}"
    );
    assert_eq!(
        rows_naming(&app, "repository", survivor).await,
        before,
        "the other keeps every row"
    );
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_repository where id = {doomed}"
        ))
        .await,
        0
    );
    // Audited: the deletion with what went, signalled as an access change; the key under its own id.
    let settings = app.audited("SETTING_UPDATED").await;
    assert_eq!(
        settings.last(),
        Some(&(doomed.to_string(), "Repository deleted: https://example.invalid/doomed.git (2 grant(s) and 1 API key(s) revoked)".to_owned()))
    );
    assert_eq!(
        app.audited("API_KEY_DELETED").await,
        vec![(
            key.trim().to_owned(),
            format!(
                "API key revoked with its target: pipeline-d (restricted to repository {doomed}, deleted)"
            )
        )]
    );
    // Gone is gone: a second deletion is a 404.
    let again = app
        .admin(
            Method::DELETE,
            &format!("/api/v1/repositories/{doomed}"),
            None,
        )
        .await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn deleting_an_image_takes_its_rows_the_same_way() {
    let app = App::new("delete_image").await;
    let image = |name: &'static str| {
        let app = &app;
        async move {
            app.image(json!({"imageName": name, "tag": "1.0"}))
                .await
                .body["id"]
                .as_i64()
                .expect("image")
        }
    };
    let doomed = image("example/doomed").await;
    let survivor = image("example/survivor").await;
    populate(&app, "container", doomed, "d").await;
    populate(&app, "container", survivor, "s").await;
    let before = rows_naming(&app, "container", survivor).await;
    let reply = app
        .admin(
            Method::DELETE,
            &format!("/api/v1/containers/{doomed}"),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);
    let after = rows_naming(&app, "container", doomed).await;
    assert!(after.values().all(|&rows| rows == 0), "{after:?}");
    assert_eq!(rows_naming(&app, "container", survivor).await, before);
    assert_eq!(
        app.audited("SETTING_UPDATED")
            .await
            .last()
            .map(|(_, d)| d.clone()),
        Some("Image deleted: example/doomed:1.0 (2 grant(s) and 1 API key(s) revoked)".to_owned())
    );
}

#[tokio::test]
async fn triaged_issues_whose_scans_retention_purged_go_with_their_target() {
    let app = App::new("retained").await;
    let id = app
        .filed(json!({"url": "https://example.invalid/retained.git"}))
        .await;
    let issue = fixtures::backlog_issue(
        &app.db,
        &BacklogIssue {
            repository: Some(id),
            container: None,
            fingerprint: &format!("retained{:0<56}", id),
            kind: "vulnerability",
            severity: Some("high"),
            identifier: "CVE-1",
            package_name: None,
            file_path: None,
            owasp_category: None,
            kev: false,
            direct: None,
            epss: None,
            triage_status: "not_affected",
            state: "open",
            first_seen_at: now(),
            last_seen_at: now(),
            resolved_at: None,
        },
    )
    .await
    .expect("issue");
    fixtures::triage_event(&app.db, issue, "user", "not_affected", now(), None)
        .await
        .expect("event");
    let reply = app
        .admin(Method::DELETE, &format!("/api/v1/repositories/{id}"), None)
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);
    assert_eq!(
        app.count("select count(*) from t_issue_triage_event").await,
        0
    );
    assert_eq!(app.count("select count(*) from t_issue").await, 0);
}

#[tokio::test]
async fn filings_racing_for_one_target_are_one_target_and_conflicts() {
    let app = App::new("race").await;
    // Eight filings at once pass the check before the write together; the unique guard lets one commit,
    // and the others are read back as the conflict they are — never a 500.
    let filings = (0..8).map(|n| {
        let url = if n % 2 == 0 {
            "https://github.com/org/raced.git"
        } else {
            "git@github.com:org/raced"
        };
        app.file(json!({"url": url}))
    });
    let replies = futures_join(filings).await;
    let created = replies
        .iter()
        .filter(|r| r.status == StatusCode::CREATED)
        .count();
    let conflicts = replies
        .iter()
        .filter(|r| {
            r.status == StatusCode::CONFLICT && r.body["code"] == "target-already-registered"
        })
        .count();
    assert_eq!(
        (created, conflicts),
        (1, 7),
        "{:?}",
        replies
            .iter()
            .map(|r| (r.status, r.body.clone()))
            .collect::<Vec<_>>()
    );
    assert_eq!(app.count("select count(*) from t_repository").await, 1);
}

/// Runs every future at once on this task.
async fn futures_join<F: std::future::Future<Output = Reply>>(
    futures: impl Iterator<Item = F>,
) -> Vec<Reply> {
    let mut pinned: Vec<_> = futures.map(Box::pin).collect();
    let mut done: Vec<Option<Reply>> = (0..pinned.len()).map(|_| None).collect();
    std::future::poll_fn(|cx| {
        for (slot, future) in done.iter_mut().zip(pinned.iter_mut()) {
            if slot.is_none()
                && let std::task::Poll::Ready(reply) = future.as_mut().poll(cx)
            {
                *slot = Some(reply);
            }
        }
        if done.iter().all(Option::is_some) {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
    done.into_iter().flatten().collect()
}

/// The inventory pages in the statement after the visibility (`storage::targets`): for a reader who sees
/// part of the estate, every page — repositories and images, more of each than one page — is the slice of
/// the estate's list as an administrator reads it, filtered to the reader's grants, then cut; and the
/// whole list is that filtered list, its length the reader's total. A page cut before the visibility
/// would come back short and start among targets the reader may not see.
#[tokio::test]
async fn a_restricted_reader_pages_through_what_it_sees_and_nothing_else() {
    let app = App::new("visible_pages").await;
    let reader = fixtures::scalar(&app.db, "select id from t_user where username = 'reader'")
        .await
        .expect("reader");
    vectispire_storage::settings::put(&app.db, "target_visibility", "assigned")
        .await
        .expect("assigned");
    let mut repositories = Vec::new();
    for i in 0..7 {
        repositories.push(
            app.filed(json!({"url": format!("https://git.example/org/page{i}.git")}))
                .await,
        );
    }
    let mut images = Vec::new();
    for i in 0..5 {
        images.push(
            fixtures::container(&app.db, &format!("registry.example/page{i}"), "1.0")
                .await
                .expect("image"),
        );
    }
    for (n, (repository, container)) in repositories
        .iter()
        .map(|r| (Some(*r), None))
        .chain(images.iter().map(|c| (None, Some(*c))))
        .enumerate()
    {
        for k in 0..(n % 3) {
            let fingerprint = format!("page-{n}-{k}");
            fixtures::backlog_issue(
                &app.db,
                &BacklogIssue {
                    repository,
                    container,
                    fingerprint: &fingerprint,
                    kind: "vulnerability",
                    severity: Some("high"),
                    identifier: "CVE-2026-0002",
                    package_name: None,
                    file_path: None,
                    owasp_category: None,
                    kev: false,
                    direct: None,
                    epss: None,
                    triage_status: "to_review",
                    state: "open",
                    first_seen_at: now(),
                    last_seen_at: now(),
                    resolved_at: None,
                },
            )
            .await
            .expect("issue");
            fixtures::history_scan(
                &app.db,
                &HistoryScan {
                    repository,
                    container,
                    status: "completed",
                    created_at: now(),
                    sbom: None,
                    examined_types: None,
                    plugin_steps: None,
                    version: None,
                    detected_languages: Some("java,rust"),
                },
            )
            .await
            .expect("scan");
        }
    }
    let granted_repositories = [0, 2, 3, 5, 6].map(|i| repositories[i]);
    let granted_images = [1, 3, 4].map(|i| images[i]);
    for id in granted_repositories {
        fixtures::grant(&app.db, Some(reader), None, "repository", id)
            .await
            .expect("grant");
    }
    for id in granted_images {
        fixtures::grant(&app.db, Some(reader), None, "container", id)
            .await
            .expect("grant");
    }

    for (path, granted) in [
        ("/api/v1/repositories", &granted_repositories[..]),
        ("/api/v1/containers", &granted_images[..]),
    ] {
        let estate = app.admin(Method::GET, path, None).await;
        assert_eq!(estate.status, StatusCode::OK, "{}", estate.body);
        let filtered: Vec<Value> = estate
            .body
            .as_array()
            .expect("a list")
            .iter()
            .filter(|row| granted.contains(&row["id"].as_i64().expect("id")))
            .cloned()
            .collect();
        assert_eq!(
            filtered.len(),
            granted.len(),
            "{path}: the estate holds every grant"
        );
        assert!(
            filtered
                .iter()
                .any(|row| row["openIssues"].as_i64() > Some(0))
                && filtered.iter().any(|row| !row["lastScan"].is_null()),
            "{path}: the rows carry their aggregates"
        );

        let whole = app.call(Method::GET, path, Some(&app.reader), None).await;
        assert_eq!(whole.status, StatusCode::OK, "{}", whole.body);
        assert_eq!(
            whole.body,
            Value::Array(filtered.clone()),
            "{path}: the whole list"
        );

        for limit in [1, 2] {
            let mut offset = 0;
            loop {
                let page = app
                    .call(
                        Method::GET,
                        &format!("{path}?limit={limit}&offset={offset}"),
                        Some(&app.reader),
                        None,
                    )
                    .await;
                assert_eq!(page.status, StatusCode::OK, "{}", page.body);
                let expected: Vec<Value> =
                    filtered.iter().skip(offset).take(limit).cloned().collect();
                assert_eq!(
                    page.body,
                    Value::Array(expected.clone()),
                    "{path}?limit={limit}&offset={offset}"
                );
                if expected.is_empty() {
                    break;
                }
                offset += limit;
            }
        }
    }
}
