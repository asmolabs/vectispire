//! SCIM 2.0 provisioning against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL) — Java's
//! `ScimUsersRoutesTest`, `ScimGroupsRoutesTest`, `ScimPagingRoutesTest`, `ScimTokenScopeTest` and
//! `ScimTokenDisabledTest`, carried case by case, with what Spring's mapping refuses before the routes (415,
//! 406, an unreadable body, an id that is not one) and the ceiling on refused bearer tokens
//! (`BearerRateLimitFilter`). Fails without the URL: a suite that skips itself reports green having checked
//! nothing.

#![expect(clippy::expect_used, clippy::too_many_lines)]

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::SocketAddr;
use tower::ServiceExt as _;
use vectispire_domain::bearer_ceiling::FailureCeiling;
use vectispire_domain::role::Role;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_server::clock::Clock;
use vectispire_server::scim_auth::{ScimSettings, ScimToken};
use vectispire_server::{AppState, router};
use vectispire_storage::fixtures::{self, AgentFixture, OwnedKey};
use vectispire_storage::{Database, users};

const PASSWORD: &str = "a long enough passphrase";
/// As `application-apitest.yaml` sets it.
const SCIM: &str = "apitest-scim-token-0123456789abcdef";
const MEDIA: &str = "application/scim+json";
const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
const LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const PATCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

fn now() -> Instant {
    Instant::utc(2026, 9, 1, 10, 0, 0).expect("instant")
}

struct App {
    router: Router,
    db: Database,
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
    text: String,
}

impl Reply {
    fn detail(&self) -> &str {
        self.body["detail"].as_str().unwrap_or("")
    }

    fn content_type(&self) -> &str {
        self.headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    }

    /// A SCIM error: its status as a string, its schema, its media type.
    fn assert_scim_error(&self, status: u16, scim_type: Option<&str>, detail: Option<&str>) {
        assert_eq!(self.status.as_u16(), status, "{}", self.text);
        assert_eq!(self.content_type(), MEDIA, "{}", self.text);
        assert_eq!(self.body["schemas"][0], ERROR_SCHEMA, "{}", self.text);
        assert_eq!(self.body["status"], status.to_string(), "{}", self.text);
        assert_eq!(self.body["scimType"].as_str(), scim_type, "{}", self.text);
        if let Some(detail) = detail {
            assert_eq!(self.detail(), detail);
        }
    }
}

impl App {
    async fn new(name: &str) -> Self {
        Self::configured(
            name,
            ScimSettings {
                token: Some(ScimToken::new(SCIM.to_owned()).expect("long enough")),
                link_privileged_accounts: false,
            },
            FailureCeiling::default(),
        )
        .await
    }

    async fn configured(name: &str, scim: ScimSettings, ceiling: FailureCeiling) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_scim_{name}"))
            .await
            .expect("a fresh database");
        vectispire_storage::settings::put(&db, "four_eyes_enabled", "false")
            .await
            .expect("setting");
        let state = AppState::builder(db.clone(), Clock::fixed(now()), Vec::new())
            .access(scim, ceiling)
            .build()
            .expect("state");
        Self {
            router: router(state, None),
            db,
        }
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
        headers: &[(&str, &str)],
        body: Option<String>,
    ) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .extension(ConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))))
            .header(header::USER_AGENT, "directory-test");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let has_type = headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("content-type"));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = match body {
            Some(body) => {
                if !has_type {
                    request = request.header(header::CONTENT_TYPE, MEDIA);
                }
                request.body(Body::from(body))
            }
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
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        Reply {
            status,
            headers,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            text: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }

    async fn scim(&self, method: Method, path: &str, body: Option<Value>) -> Reply {
        self.send(method, path, Some(SCIM), &[], body.map(|b| b.to_string()))
            .await
    }

    async fn get(&self, path: &str) -> Reply {
        self.scim(Method::GET, path, None).await
    }

    async fn post(&self, path: &str, body: Value) -> Reply {
        self.scim(Method::POST, path, Some(body)).await
    }

    async fn put(&self, path: &str, body: Value) -> Reply {
        self.scim(Method::PUT, path, Some(body)).await
    }

    async fn patch(&self, path: &str, operations: Value) -> Reply {
        self.scim(
            Method::PATCH,
            path,
            Some(json!({"schemas": [PATCH_SCHEMA], "Operations": operations})),
        )
        .await
    }

    async fn delete(&self, path: &str) -> Reply {
        self.scim(Method::DELETE, path, None).await
    }

    async fn token(&self, name: &str) -> String {
        let reply = self
            .send(
                Method::POST,
                "/api/v1/auth/login",
                None,
                &[("content-type", "application/json")],
                Some(json!({"username": name, "password": PASSWORD}).to_string()),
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

    async fn me(&self, token: &str) -> StatusCode {
        self.send(Method::GET, "/api/v1/auth/me", Some(token), &[], None)
            .await
            .status
    }

    async fn texts(&self, sql: &str) -> Vec<String> {
        fixtures::texts(&self.db, sql).await.expect("texts")
    }

    async fn text(&self, sql: &str) -> Option<String> {
        self.texts(sql).await.into_iter().next()
    }

    async fn count(&self, sql: &str) -> i64 {
        fixtures::scalar(&self.db, sql).await.expect("count")
    }

    /// The audit entries of one operation, oldest first: `actor|resource|description|address|agent`.
    async fn audited(&self, operation: &str) -> Vec<String> {
        self.texts(&format!(
            "select concat(coalesce(user_id, '-'), '|', coalesce(resource_id, ''), '|', description, '|',
                    coalesce(ip_address, '-'), '|', coalesce(user_agent, '-'))
               from t_audit_log where operation_type = '{operation}' order by `timestamp`, id"
        ))
        .await
    }

    async fn role_of(&self, id: i64) -> String {
        self.text(&format!("select role from t_user where id = {id}"))
            .await
            .expect("role")
    }

    async fn subject_of(&self, id: i64) -> Option<String> {
        self.text(&format!(
            "select coalesce(keycloak_id, '<none>') from t_user where id = {id}"
        ))
        .await
        .filter(|s| s != "<none>")
    }

    async fn team(&self, name: &str) -> i64 {
        fixtures::team(&self.db, name, now()).await.expect("team")
    }

    async fn member(&self, team: i64, user: i64, origin: &str) {
        fixtures::execute(
            &self.db,
            &format!("insert into t_team_member (team_id, user_id, origin) values ({team}, {user}, '{origin}')"),
        )
        .await
        .expect("member");
    }

    /// The team's members, `user:origin`, by account id.
    async fn members(&self, team: i64) -> Vec<String> {
        self.texts(&format!(
            "select concat(user_id, ':', origin) from t_team_member where team_id = {team} order by user_id"
        ))
        .await
    }

    async fn team_name(&self, team: i64) -> Option<String> {
        self.text(&format!("select name from t_team where id = {team}"))
            .await
    }
}

fn path(kind: &str, id: i64) -> String {
    format!("/scim/v2/{kind}/{id}")
}

// --- Who may call ---------------------------------------------------------------------------------

/// `/scim` takes the SCIM token and nothing else (the converse of `ScimTokenScopeTest`): an administrator's
/// session provisioned through it once, outside the account screens' rules, SCIM enabled or not.
#[tokio::test]
async fn scim_takes_the_token_and_nothing_else() {
    let app = App::new("scope").await;
    let admin = app.account("admin", Role::Admin).await;
    let session = app.token("admin").await;
    let before = app.count("select count(*) from t_user").await;

    let refused = app
        .send(Method::GET, "/scim/v2/Users", Some(&session), &[], None)
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.content_type(), "application/problem+json");
    assert_eq!(refused.body["code"], "forbidden");
    assert_eq!(
        refused.detail(),
        "This credential is not allowed to call this route."
    );
    let created = app
        .send(
            Method::POST,
            "/scim/v2/Users",
            Some(&session),
            &[],
            Some(json!({"userName": "scim-via-session"}).to_string()),
        )
        .await;
    assert_eq!(created.status, StatusCode::FORBIDDEN);
    assert_eq!(
        app.send(Method::GET, "/scim/v2/Groups", Some(&session), &[], None)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    // Nobody: 401, Java's sentence.
    let anonymous = app
        .send(Method::GET, "/scim/v2/Users", None, &[], None)
        .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert_eq!(anonymous.body["code"], "authentication-required");
    assert_eq!(app.count("select count(*) from t_user").await, before);

    // An integration key and an agent's key are somebody too: refused, and named in the entry.
    let secret = format!("zsk_{:x<43}", "ci");
    fixtures::owned_key(
        &app.db,
        &OwnedKey {
            id: "1b4e28ba-2fa1-11d2-883f-0016d3cca427",
            name: "ci",
            prefix: &secret[..12],
            hash: &vectispire_crypto::hash_password_with(&secret, 64, 1, 1).expect("hash"),
            scopes: "read,scan,export",
            owner: Some(admin),
            target: None,
            expires_at: None,
        },
        now(),
    )
    .await
    .expect("key");
    assert_eq!(
        app.send(Method::GET, "/scim/v2/Users", Some(&secret), &[], None)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let agent_secret = format!("zsk_{:y<43}", "agent");
    fixtures::owned_key(
        &app.db,
        &OwnedKey {
            id: "2b4e28ba-2fa1-11d2-883f-0016d3cca427",
            name: "agent key",
            prefix: &agent_secret[..12],
            hash: &vectispire_crypto::hash_password_with(&agent_secret, 64, 1, 1).expect("hash"),
            scopes: "agent",
            owner: None,
            target: None,
            expires_at: None,
        },
        now(),
    )
    .await
    .expect("agent key");
    fixtures::agent(
        &app.db,
        &AgentFixture {
            id: "3b4e28ba-2fa1-11d2-883f-0016d3cca427",
            name: "runner",
            key_id: "2b4e28ba-2fa1-11d2-883f-0016d3cca427",
            enabled: true,
            max_concurrent: None,
            signing_public_key: None,
        },
        now(),
    )
    .await
    .expect("agent");
    assert_eq!(
        app.send(
            Method::DELETE,
            "/scim/v2/Users/1",
            Some(&agent_secret),
            &[],
            None
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.audited("ACCESS_DENIED").await,
        vec![
            "admin|/scim/v2/Users|Access denied: Access Denied|10.0.0.7|directory-test",
            "admin|/scim/v2/Users|Access denied: Access Denied|10.0.0.7|directory-test",
            "admin|/scim/v2/Groups|Access denied: Access Denied|10.0.0.7|directory-test",
            "admin (API key ci)|/scim/v2/Users|Access denied: Access Denied|10.0.0.7|directory-test",
            "agent:runner|/scim/v2/Users/1|Access denied: Access Denied|10.0.0.7|directory-test",
        ]
    );

    // The token provisions through /scim (ScimTokenScopeTest.reachesScim), and is nobody elsewhere,
    // however administrative the route.
    assert_eq!(app.get("/scim/v2/Users").await.status, StatusCode::OK);
    for route in [
        "/api/v1/users",
        "/api/v1/audit-log",
        "/api/v1/api-keys",
        "/api/v1/teams",
    ] {
        assert_eq!(
            app.send(Method::GET, route, Some(SCIM), &[], None)
                .await
                .status,
            StatusCode::UNAUTHORIZED,
            "{route}"
        );
    }
}

/// `ScimTokenDisabledTest`: a token left in the environment of an installation that switched SCIM off
/// authenticates nobody, even on `/scim`.
#[tokio::test]
async fn scim_switched_off_authenticates_nobody() {
    let app = App::configured(
        "disabled",
        ScimSettings::default(),
        FailureCeiling::default(),
    )
    .await;
    let reply = app.get("/scim/v2/Users").await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.body["code"], "authentication-required");
}

// --- Users ----------------------------------------------------------------------------------------

/// A creation, as the directory sends it and as Java answers it: 201, `Location`, the user document, the
/// directory as the actor and the account as the resource; no password anybody knows, none owed.
#[tokio::test]
async fn a_creation_is_answered_and_recorded_as_java_does() {
    let app = App::new("create").await;
    let reply = app
        .post(
            "/scim/v2/Users",
            json!({
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
                "userName": "  Scim-Audited ",
                "name": {"formatted": "Formatted Name", "givenName": "Ada"},
                "emails": [{"value": "ada@example.org", "type": "work", "primary": true}],
                "externalId": "subject-provisioned",
                "roles": [{"value": "user"}],
                "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {"department": "R&D"}
            }),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
    assert_eq!(reply.content_type(), MEDIA);
    let id: i64 = reply.body["id"]
        .as_str()
        .expect("id")
        .parse()
        .expect("number");
    assert_eq!(
        reply.headers[header::LOCATION],
        format!("/scim/v2/Users/{id}").as_str()
    );
    assert_eq!(
        reply.body,
        json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "id": id.to_string(),
            "externalId": "subject-provisioned",
            "userName": "scim-audited",
            "name": {"formatted": "Formatted Name"},
            "displayName": "Formatted Name",
            "emails": [{"value": "ada@example.org", "type": "work", "primary": true}],
            "roles": [{"value": "USER", "primary": true}],
            "active": true,
            "meta": {
                "resourceType": "User",
                "created": "2026-09-01T10:00:00Z",
                "lastModified": "2026-09-01T10:00:00Z",
                "location": format!("/scim/v2/Users/{id}")
            }
        })
    );
    assert_eq!(
        app.audited("USER_CREATED").await,
        vec![format!(
            "SCIM provisioning|{id}|SCIM provisioned account: scim-audited|10.0.0.7|directory-test"
        )]
    );
    // Not held on the change-password screen; the directory's from now on; a password hash nobody knows.
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_user where id = {id} and must_change_password = false and scim_managed = true
                and password like '$argon2id$%'"
        ))
        .await,
        1
    );
    // A creation that names no address, no role, no name.
    let bare = app
        .post("/scim/v2/Users", json!({"userName": "bare"}))
        .await;
    assert_eq!(bare.status, StatusCode::CREATED);
    assert_eq!(bare.body["name"], json!({}));
    assert_eq!(bare.body["emails"], json!([]));
    assert_eq!(bare.body.get("displayName"), None);
    assert_eq!(bare.body.get("externalId"), None);
    assert_eq!(
        bare.body["roles"],
        json!([{"value": "USER", "primary": true}])
    );
    // `active: false` creates an inactive account.
    let inactive = app
        .post(
            "/scim/v2/Users",
            json!({"userName": "inactive", "active": "false"}),
        )
        .await;
    assert_eq!(inactive.body["active"], false);
}

/// Deprovisioning by PATCH — the gesture a directory makes when somebody leaves — and a role change by PUT:
/// both close the account's sessions; a role change from the directory says so.
#[tokio::test]
async fn a_deactivation_and_a_role_change_close_the_sessions() {
    let app = App::new("revoke").await;
    let leaver = app.account("scim-leaver", Role::User).await;
    let session = app.token("scim-leaver").await;
    assert_eq!(app.me(&session).await, StatusCode::OK);
    // A key the leaver owns: it asks for no second factor and has no session's lifetime, so it goes too.
    fixtures::owned_key(
        &app.db,
        &OwnedKey {
            id: "2c5f39cb-30b2-11d2-883f-0016d3cca427",
            name: "leaver-ci",
            prefix: "zsk_leaver00",
            hash: "unused",
            scopes: "read",
            owner: Some(leaver),
            target: None,
            expires_at: None,
        },
        now(),
    )
    .await
    .expect("key");
    let reply = app
        .patch(
            &path("Users", leaver),
            json!([{"op": "replace", "path": "active", "value": false}]),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(reply.body["active"], false);
    assert_eq!(app.me(&session).await, StatusCode::UNAUTHORIZED);
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_api_key where owner_user_id = {leaver}"
        ))
        .await,
        0,
        "the directory's deactivation takes the account's keys with its sessions"
    );
    assert!(
        app.audited("API_KEY_DELETED").await.iter().any(|e| e.contains(
            "API key revoked with its account's change by the directory: leaver-ci (account scim-leaver)"
        )),
        "{:?}",
        app.audited("API_KEY_DELETED").await
    );
    assert_eq!(
        app.audited("USER_UPDATED").await,
        vec![format!(
            "SCIM provisioning|{leaver}|SCIM deactivated account and revoked active sessions for scim-leaver|10.0.0.7|directory-test"
        )]
    );
    // A patch that deactivates nothing records nothing.
    app.patch(
        &path("Users", leaver),
        json!([{"op": "replace", "value": {"displayName": "Gone"}}]),
    )
    .await;
    assert_eq!(app.audited("USER_UPDATED").await.len(), 1);

    // The one role change left to the directory is a lowering: it makes no approver (`what_the_directory_may_not_do`).
    let promoted = app.account("scim-promoted", Role::SecurityChampion).await;
    let session = app.token("scim-promoted").await;
    let reply = app
        .put(
            &path("Users", promoted),
            json!({"userName": "scim-promoted", "roles": [{"value": "USER"}]}),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(app.role_of(promoted).await, "USER");
    assert_eq!(app.me(&session).await, StatusCode::UNAUTHORIZED);
    let entries = app.audited("USER_UPDATED").await;
    assert_eq!(
        entries.last().map(String::as_str),
        Some(format!("SCIM provisioning|{promoted}|SCIM changed the role of scim-promoted from SECURITY_CHAMPION to USER and revoked its sessions|10.0.0.7|directory-test").as_str())
    );
    // A replacement that changes nothing closes nothing, and is recorded as an update.
    let session = app.token("scim-promoted").await;
    app.put(
        &path("Users", promoted),
        json!({"userName": "scim-promoted", "displayName": "Renamed"}),
    )
    .await;
    assert_eq!(app.me(&session).await, StatusCode::OK);
    assert_eq!(
        app.audited("USER_UPDATED").await.last().map(String::as_str),
        Some(format!("SCIM provisioning|{promoted}|SCIM updated account: scim-promoted|10.0.0.7|directory-test").as_str())
    );
    // A replacement's deactivation.
    app.put(
        &path("Users", promoted),
        json!({"userName": "scim-promoted", "active": false}),
    )
    .await;
    assert_eq!(app.me(&session).await, StatusCode::UNAUTHORIZED);
    assert!(app.audited("USER_UPDATED").await.last().is_some_and(|e| {
        e.contains("SCIM deactivated account and revoked all active sessions for scim-promoted")
    }));
}

/// The directory cannot take away the last CISO a narrower champion scope needs either — deactivated,
/// demoted or deleted: 409 in SCIM's schema, nothing written.
#[tokio::test]
async fn the_directory_leaves_the_last_ciso_while_champions_are_held_back() {
    let app = App::new("last_senior").await;
    let ciso = app.account("scim-ciso", Role::Ciso).await;
    vectispire_storage::settings::put(
        &app.db,
        "four_eyes_champion_approves",
        "developers_endorsed",
    )
    .await
    .expect("scope");
    let deactivated = app
        .patch(
            &path("Users", ciso),
            json!([{"op": "replace", "path": "active", "value": false}]),
        )
        .await;
    let demoted = app
        .put(
            &path("Users", ciso),
            json!({"userName": "scim-ciso", "roles": [{"value": "DEVELOPER"}]}),
        )
        .await;
    let deleted = app.delete(&path("Users", ciso)).await;
    for reply in [&deactivated, &demoted, &deleted] {
        assert_eq!(reply.status, StatusCode::CONFLICT, "{}", reply.text);
        assert!(
            reply.text.contains("last active administrator or CISO"),
            "{}",
            reply.text
        );
    }
    assert_eq!(app.role_of(ciso).await, "CISO");
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_user where id = {ciso} and is_active = true"
        ))
        .await,
        1
    );
    // Back to any request, the directory deactivates it as any other account.
    vectispire_storage::settings::put(&app.db, "four_eyes_champion_approves", "any_request")
        .await
        .expect("scope");
    let reply = app
        .patch(
            &path("Users", ciso),
            json!([{"op": "replace", "path": "active", "value": false}]),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
}

/// What the directory may not do: an administrative account is not its to change, it grants no
/// privileged role, an absent role is no demotion — each refusal in SCIM's error schema.
#[tokio::test]
async fn what_the_directory_may_not_do() {
    let app = App::new("limits").await;
    let admin = app.account("scim-admin", Role::Admin).await;
    let session = app.token("scim-admin").await;
    let protected = "The account \"scim-admin\" holds an administrative role and is administered in Vectispire, not through SCIM.";
    app.put(
        &path("Users", admin),
        json!({"userName": "scim-admin", "externalId": "attacker-subject"}),
    )
    .await
    .assert_scim_error(403, None, Some(protected));
    app.patch(
        &path("Users", admin),
        json!([{"op": "replace", "path": "active", "value": false}]),
    )
    .await
    .assert_scim_error(403, None, Some(protected));
    app.delete(&path("Users", admin))
        .await
        .assert_scim_error(403, None, Some(protected));
    let governor = app.account("scim-governor", Role::Superuser).await;
    app.delete(&path("Users", governor))
        .await
        .assert_scim_error(403, None, None);
    assert_eq!(app.subject_of(admin).await, None);
    assert_eq!(app.role_of(admin).await, "ADMIN");
    assert_eq!(
        app.me(&session).await,
        StatusCode::OK,
        "still active, sessions open"
    );

    // A PATCH past a column: 400 in SCIM's schema, nothing written.
    let patched = app.account("scim-patched", Role::User).await;
    app.patch(
        &path("Users", patched),
        json!([{"op": "replace", "value": {"displayName": "d".repeat(256)}}]),
    )
    .await
    .assert_scim_error(
        400,
        None,
        Some("The SCIM attribute displayName is longer than 255 characters."),
    );
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_user where id = {patched} and display_name is null"
        ))
        .await,
        1
    );

    // No administrative grant, on creation or replacement.
    let plain = app.account("scim-plain", Role::User).await;
    app.put(&path("Users", plain), json!({"userName": "scim-plain", "roles": [{"value": "SUPERUSER"}]}))
        .await
        .assert_scim_error(400, None, Some("SCIM cannot grant the SUPERUSER role: roles that administer, approve or see the whole estate are granted in Vectispire."));
    app.post(
        "/scim/v2/Users",
        json!({"userName": "scim-new-admin", "roles": [{"value": "admin"}]}),
    )
    .await
    .assert_scim_error(400, None, None);
    assert_eq!(app.role_of(plain).await, "USER");
    assert_eq!(
        app.count("select count(*) from t_user where username = 'scim-new-admin'")
            .await,
        0
    );

    // Only a plain account is made: every other role is granted in Vectispire, an approver's under four-eyes.
    for role in Role::ALL {
        let name = format!(
            "scim-role-{}",
            role.wire_name().to_lowercase().replace('_', "-")
        );
        let status = app
            .post(
                "/scim/v2/Users",
                json!({"userName": name, "roles": [{"value": role.wire_name()}]}),
            )
            .await
            .status;
        // The developer with the plain account: it approves nothing, so the directory may make one.
        let scoped = matches!(role, Role::User | Role::Developer);
        assert_eq!(
            status,
            if scoped {
                StatusCode::CREATED
            } else {
                StatusCode::BAD_REQUEST
            },
            "{role}"
        );
        let stored = app
            .text(&format!(
                "select role from t_user where username = '{name}'"
            ))
            .await;
        assert_eq!(
            stored,
            scoped.then(|| role.wire_name().to_owned()),
            "{role}"
        );
    }

    // Naming the role an account holds is not a grant.
    let auditor = app.account("scim-auditor", Role::Auditor).await;
    assert_eq!(
        app.put(
            &path("Users", auditor),
            json!({"userName": "scim-auditor", "roles": [{"value": "AUDITOR"}]})
        )
        .await
        .status,
        StatusCode::OK
    );
    app.put(
        &path("Users", auditor),
        json!({"userName": "scim-auditor", "roles": [{"value": "CISO"}]}),
    )
    .await
    .assert_scim_error(400, None, None);
    assert_eq!(app.role_of(auditor).await, "AUDITOR");

    // Nor an approver: under four-eyes that grant waits for a second administrator, and the directory's
    // token is one hand. The account keeps its role and its session.
    let plain = app.account("scim-no-approver", Role::User).await;
    let plain_session = app.token("scim-no-approver").await;
    app.put(
        &path("Users", plain),
        json!({"userName": "scim-no-approver", "roles": [{"value": "SECURITY_CHAMPION"}]}),
    )
    .await
    .assert_scim_error(400, None, Some("SCIM cannot grant the SECURITY_CHAMPION role: roles that administer, approve or see the whole estate are granted in Vectispire."));
    assert_eq!(app.role_of(plain).await, "USER");
    assert_eq!(app.me(&plain_session).await, StatusCode::OK);

    // A replacement naming no role leaves it as it is.
    let ciso = app.account("scim-ciso", Role::Ciso).await;
    assert_eq!(
        app.put(
            &path("Users", ciso),
            json!({"userName": "scim-ciso", "displayName": "Renamed"})
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(app.role_of(ciso).await, "CISO");
}

/// `externalId`: bound once, never rebound, never to another account's subject (409 `uniqueness`), never to
/// a privileged account, one with a local second factor, or one the directory lowered out of a privileged
/// role until an administrator sets its role.
#[tokio::test]
async fn the_subject_is_bound_once_and_only_to_a_plain_account() {
    let app = App::new("binding").await;
    let bound = app.account("scim-bound", Role::User).await;
    assert_eq!(
        app.put(
            &path("Users", bound),
            json!({"userName": "scim-bound", "externalId": "subject-1"})
        )
        .await
        .status,
        StatusCode::OK
    );
    app.put(&path("Users", bound), json!({"userName": "scim-bound", "externalId": "attacker-subject"}))
        .await
        .assert_scim_error(400, None, Some("externalId is immutable once set: this account is already bound to another identity-provider subject."));
    assert_eq!(app.subject_of(bound).await.as_deref(), Some("subject-1"));

    // Taken: on creation and on a first binding; the holder's own subject again is no conflict.
    let holder = app
        .post(
            "/scim/v2/Users",
            json!({"userName": "scim-subject-holder", "externalId": "subject-held"}),
        )
        .await;
    assert_eq!(holder.status, StatusCode::CREATED);
    app.post(
        "/scim/v2/Users",
        json!({"userName": "scim-subject-second", "externalId": "subject-held"}),
    )
    .await
    .assert_scim_error(
        409,
        Some("uniqueness"),
        Some("An account with this externalId already exists."),
    );
    assert_eq!(
        app.count("select count(*) from t_user where username = 'scim-subject-second'")
            .await,
        0
    );
    let unbound = app.account("scim-subject-unbound", Role::User).await;
    app.put(
        &path("Users", unbound),
        json!({"userName": "scim-subject-unbound", "externalId": "subject-held", "displayName": "Not Written"}),
    )
    .await
    .assert_scim_error(409, Some("uniqueness"), Some("An account with this externalId already exists."));
    assert_eq!(app.subject_of(unbound).await, None);
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_user where id = {unbound} and display_name is null"
        ))
        .await,
        1
    );
    let holder_id = holder.body["id"].as_str().expect("id");
    assert_eq!(
        app.put(
            &format!("/scim/v2/Users/{holder_id}"),
            json!({"userName": "scim-subject-holder", "externalId": "subject-held"})
        )
        .await
        .status,
        StatusCode::OK
    );

    // A privileged account: refused, the refusal naming what does work.
    let ciso = app.account("scim-ciso-unbound", Role::Ciso).await;
    let refused = app
        .put(
            &path("Users", ciso),
            json!({"userName": "scim-ciso-unbound", "externalId": "attacker-subject"}),
        )
        .await;
    refused.assert_scim_error(400, None, None);
    assert!(refused.detail().contains("Provision a new account"));
    assert!(refused.detail().contains("link-privileged-accounts"));
    assert_eq!(app.subject_of(ciso).await, None);

    // A local second factor.
    let totp = app.account("scim-totp-unbound", Role::User).await;
    fixtures::execute(
        &app.db,
        &format!("update t_user set mfa_enabled = true where id = {totp}"),
    )
    .await
    .expect("mfa");
    let refused = app
        .put(
            &path("Users", totp),
            json!({"userName": "scim-totp-unbound", "externalId": "attacker-subject"}),
        )
        .await;
    refused.assert_scim_error(400, None, None);
    assert!(refused.detail().contains("turns the second factor off"));
    assert_eq!(app.subject_of(totp).await, None);

    // Lowered by one request, bound by the next: refused until an administrator sets the role.
    let lowered = app.account("scim-ciso-lowered", Role::Ciso).await;
    assert_eq!(
        app.put(
            &path("Users", lowered),
            json!({"userName": "scim-ciso-lowered", "roles": [{"value": "USER"}]})
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(app.role_of(lowered).await, "USER");
    app.put(&path("Users", lowered), json!({"userName": "scim-ciso-lowered", "externalId": "attacker-subject"}))
        .await
        .assert_scim_error(400, None, Some("This account held the CISO role until the directory lowered it, so the directory does not bind it to an identity-provider subject until an administrator sets its role in Vectispire."));
    assert_eq!(app.subject_of(lowered).await, None);
    app.account("root", Role::Admin).await;
    let admin = app.token("root").await;
    let set = app
        .send(
            Method::PATCH,
            &format!("/api/v1/users/{lowered}"),
            Some(&admin),
            &[("content-type", "application/json")],
            Some(json!({"role": "USER"}).to_string()),
        )
        .await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.text);
    assert_eq!(
        app.put(
            &path("Users", lowered),
            json!({"userName": "scim-ciso-lowered", "externalId": "directory-subject"})
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(
        app.subject_of(lowered).await.as_deref(),
        Some("directory-subject")
    );
}

/// With `vectispire.oidc.link-privileged-accounts`, a privileged account is bound; a second factor never.
#[tokio::test]
async fn privileged_linking_allowed_binds_a_privileged_account() {
    let app = App::configured(
        "linking",
        ScimSettings {
            token: Some(ScimToken::new(SCIM.to_owned()).expect("long enough")),
            link_privileged_accounts: true,
        },
        FailureCeiling::default(),
    )
    .await;
    let ciso = app.account("scim-ciso", Role::Ciso).await;
    assert_eq!(
        app.put(
            &path("Users", ciso),
            json!({"userName": "scim-ciso", "externalId": "subject"})
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(app.subject_of(ciso).await.as_deref(), Some("subject"));
}

/// An absent account, a taken userName: SCIM's error schema, never an empty body; deleting an absent one
/// is a 204.
#[tokio::test]
async fn absent_and_taken_are_scim_errors() {
    let app = App::new("absent").await;
    let absent = 9_000_000;
    let not_found = format!("User {absent} not found.");
    app.get(&path("Users", absent))
        .await
        .assert_scim_error(404, None, Some(&not_found));
    app.put(&path("Users", absent), json!({"userName": "scim-nobody"}))
        .await
        .assert_scim_error(404, None, Some(&not_found));
    app.patch(
        &path("Users", absent),
        json!([{"op": "replace", "path": "active", "value": false}]),
    )
    .await
    .assert_scim_error(404, None, Some(&not_found));
    let deleted = app.delete(&path("Users", absent)).await;
    assert_eq!(
        (deleted.status, deleted.text.as_str()),
        (StatusCode::NO_CONTENT, "")
    );

    app.account("scim-taken", Role::User).await;
    app.post("/scim/v2/Users", json!({"userName": "scim-taken"}))
        .await
        .assert_scim_error(
            409,
            Some("uniqueness"),
            Some("An account with this userName already exists."),
        );
    // The account rules' refusal of a name, as the directory sees it.
    app.post("/scim/v2/Users", json!({"userName": "o'brien"}))
        .await
        .assert_scim_error(
            400,
            None,
            Some("Invalid username: 2 to 64 characters, letters, digits, \". _ -\"."),
        );
    app.post("/scim/v2/Users", json!({}))
        .await
        .assert_scim_error(400, None, Some("A username is required."));
}

/// A deletion takes the account with what names it, and records it; an account read back is the row.
#[tokio::test]
async fn a_deletion_takes_the_account_and_is_recorded() {
    let app = App::new("delete").await;
    let leaving = app.account("scim-deleted", Role::User).await;
    let session = app.token("scim-deleted").await;
    let team = app.team("Team").await;
    app.member(team, leaving, "manual").await;
    let read = app.get(&path("Users", leaving)).await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(read.body["userName"], "scim-deleted");
    assert_eq!(read.body["meta"]["created"], "2026-09-01T10:00:00Z");

    let reply = app.delete(&path("Users", leaving)).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(reply.headers.get(header::CONTENT_TYPE).is_none());
    assert_eq!(app.me(&session).await, StatusCode::UNAUTHORIZED);
    assert_eq!(
        app.count(&format!("select count(*) from t_user where id = {leaving}"))
            .await,
        0
    );
    assert_eq!(app.members(team).await, Vec::<String>::new());
    // Named by its pseudonym only: the entry is the erasure the entries naming the account now point to.
    let recorded = app.audited("USER_DELETED").await;
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert!(
        recorded[0].starts_with(&format!(
            "SCIM provisioning|{leaving}|SCIM deleted account: erased:{leaving} — personal data erased: "
        )) && recorded[0].ends_with("|10.0.0.7|directory-test"),
        "{recorded:?}"
    );
}

/// RFC 7644 §3.4.2.2: only `userName eq` and `externalId eq` are evaluated; anything else is `400
/// invalidFilter`, never the whole list.
#[tokio::test]
async fn filters_are_evaluated_or_refused() {
    let app = App::new("filters").await;
    app.account("scim-filtered", Role::User).await;
    app.account("scim-other", Role::User).await;
    app.post(
        "/scim/v2/Users",
        json!({"userName": "scim-bound-filter", "externalId": "subject \"quoted\""}),
    )
    .await;
    let list = |filter: &str| format!("/scim/v2/Users?filter={}", urlencode(filter));
    for filter in [
        "displayName eq \"Filter Person\"",
        "userName eq \"scim-filtered\" and active eq true",
        "emails[value eq \"filtered@example.org\"]",
        "userName co \"scim\"",
        "userName eq scim-filtered",
        "userName eq \"scim-filtered\" or userName eq \"scim-other\"",
        "(userName eq \"scim-filtered\")",
    ] {
        let reply = app.get(&list(filter)).await;
        reply.assert_scim_error(400, Some("invalidFilter"), None);
        assert!(reply.body.get("Resources").is_none(), "{filter}");
    }
    assert_eq!(
        app.get(&list("displayName eq \"x\"")).await.detail(),
        "Unsupported filter \"displayName eq \"x\"\": only userName eq \"…\" and externalId eq \"…\" are evaluated."
    );
    for filter in [
        "userName eq \"scim-filtered\"",
        "USERNAME EQ \"Scim-Filtered\"",
    ] {
        let reply = app.get(&list(filter)).await;
        assert_eq!(reply.status, StatusCode::OK, "{filter}");
        assert_eq!(
            (
                reply.body["totalResults"].as_i64(),
                reply.body["Resources"][0]["userName"].as_str()
            ),
            (Some(1), Some("scim-filtered"))
        );
    }
    let quoted = app
        .get(&list("externalId eq \"subject \\\"quoted\\\"\""))
        .await;
    assert_eq!(quoted.body["Resources"][0]["userName"], "scim-bound-filter");
    assert_eq!(
        app.get(&list("userName eq \"nobody-here\"")).await.body["totalResults"],
        0
    );
    // No filter, or a blank one: every account.
    let accounts = app.count("select count(*) from t_user").await;
    assert_eq!(
        app.get("/scim/v2/Users").await.body["totalResults"],
        accounts
    );
    assert_eq!(
        app.get("/scim/v2/Users?filter=%20%20").await.body["totalResults"],
        accounts
    );
}

fn urlencode(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            other => format!("%{other:02X}"),
        })
        .collect()
}

// --- Groups ---------------------------------------------------------------------------------------

#[tokio::test]
async fn groups_are_read_created_and_refused_as_java_does() {
    let app = App::new("groups").await;
    let member = app.account("scim-member", Role::User).await;
    let platform = app.team("Platform").await;
    app.member(platform, member, "scim").await;
    let read = app.get(&path("Groups", platform)).await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(read.content_type(), MEDIA);
    assert_eq!(
        read.body,
        json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "id": platform.to_string(),
            "displayName": "Platform",
            "members": [{"value": member.to_string(), "display": "scim-member", "ref": format!("/scim/v2/Users/{member}")}],
            "meta": {"resourceType": "Group", "created": "2026-09-01T10:00:00Z", "location": format!("/scim/v2/Groups/{platform}")}
        })
    );
    assert_eq!(app.get("/scim/v2/Groups").await.body["totalResults"], 1);
    app.get(&path("Groups", platform + 1000))
        .await
        .assert_scim_error(
            404,
            None,
            Some(&format!("Group {} not found.", platform + 1000)),
        );

    // Created with its members, marked as SCIM's; a name taken whatever its case; a blank name.
    let alice = app.account("scim-alice", Role::User).await;
    let created = app
        .post(
            "/scim/v2/Groups",
            json!({"displayName": "Payments", "members": [{"value": "scim-alice"}]}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let id: i64 = created.body["id"]
        .as_str()
        .expect("id")
        .parse()
        .expect("number");
    assert_eq!(
        created.headers[header::LOCATION],
        format!("/scim/v2/Groups/{id}").as_str()
    );
    assert_eq!(created.body["members"][0]["value"], alice.to_string());
    assert_eq!(app.members(id).await, vec![format!("{alice}:scim")]);
    assert_eq!(
        app.text(&format!("select description from t_team where id = {id}"))
            .await
            .as_deref(),
        Some("Created via SCIM")
    );
    assert_eq!(
        app.audited("TEAM_UPDATED").await,
        vec!["SCIM provisioning|Payments|SCIM created team: Payments|10.0.0.7|directory-test"]
    );
    app.post("/scim/v2/Groups", json!({"displayName": "payments"}))
        .await
        .assert_scim_error(
            409,
            Some("uniqueness"),
            Some("A group with this displayName already exists."),
        );
    app.post("/scim/v2/Groups", json!({"displayName": " "}))
        .await
        .assert_scim_error(400, None, Some("Group displayName cannot be blank."));
    // An id no account holds and an unknown name are skipped, never the foreign key's 500.
    let skipped = app
        .post("/scim/v2/Groups", json!({"displayName": "Skips", "members": [{"value": "9000000"}, {"value": "nobody-at-all"}, {}]}))
        .await;
    assert_eq!(
        (skipped.status, skipped.body["members"].clone()),
        (StatusCode::CREATED, json!([]))
    );

    // Deleted with its memberships, recorded once; again, a 204 with nothing more recorded.
    let deleted = app.delete(&path("Groups", platform)).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    assert_eq!(app.team_name(platform).await, None);
    assert_eq!(app.members(platform).await, Vec::<String>::new());
    let entries = app.audited("TEAM_UPDATED").await;
    assert_eq!(
        entries.last().map(String::as_str),
        Some("SCIM provisioning|Platform|SCIM deleted team: Platform|10.0.0.7|directory-test")
    );
    assert_eq!(
        app.delete(&path("Groups", platform)).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(app.audited("TEAM_UPDATED").await.len(), entries.len());
}

#[tokio::test]
async fn a_replacement_and_a_rename_follow_java() {
    let app = App::new("replace").await;
    let leaving = app.account("scim-leaving", Role::User).await;
    let joining = app.account("scim-joining", Role::User).await;
    let platform = app.team("Platform").await;
    app.member(platform, leaving, "scim").await;
    let reply = app
        .put(&path("Groups", platform), json!({"displayName": "Platform Engineering", "members": [{"value": joining.to_string()}]}))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(reply.body["displayName"], "Platform Engineering");
    assert_eq!(reply.body["members"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        app.team_name(platform).await.as_deref(),
        Some("Platform Engineering")
    );
    assert_eq!(app.members(platform).await, vec![format!("{joining}:scim")]);
    assert!(app.audited("TEAM_UPDATED").await.contains(&"SCIM provisioning|Platform Engineering|SCIM updated team: Platform Engineering|10.0.0.7|directory-test".to_owned()));
    app.put(
        &path("Groups", platform + 1000),
        json!({"displayName": "Nobody"}),
    )
    .await
    .assert_scim_error(404, None, None);
    // A replacement without members empties the team; one without a name keeps it.
    app.put(&path("Groups", platform), json!({"displayName": "  "}))
        .await;
    assert_eq!(app.members(platform).await, Vec::<String>::new());
    assert_eq!(
        app.team_name(platform).await.as_deref(),
        Some("Platform Engineering")
    );

    // A rename to a name another team holds: 409, by PUT or PATCH, nothing changed, nothing recorded.
    let staying = app.account("scim-staying", Role::User).await;
    let team = app.team("Ops").await;
    app.team("Payments").await;
    app.member(team, staying, "scim").await;
    let entries = app.audited("TEAM_UPDATED").await.len();
    app.put(
        &path("Groups", team),
        json!({"displayName": "payments", "members": []}),
    )
    .await
    .assert_scim_error(
        409,
        Some("uniqueness"),
        Some("A group with this displayName already exists."),
    );
    for operation in [
        json!({"op": "replace", "path": "displayName", "value": "Payments"}),
        json!({"op": "Replace", "value": {"displayName": "PAYMENTS"}}),
    ] {
        app.patch(
            &path("Groups", team),
            json!([{"op": "remove", "path": "members"}, operation]),
        )
        .await
        .assert_scim_error(409, Some("uniqueness"), None);
    }
    assert_eq!(app.team_name(team).await.as_deref(), Some("Ops"));
    assert_eq!(app.members(team).await, vec![format!("{staying}:scim")]);
    assert_eq!(app.audited("TEAM_UPDATED").await.len(), entries);

    // A PATCH renames in either form; its own name in another case is no conflict.
    let renamed = app
        .patch(
            &path("Groups", team),
            json!([{"op": "replace", "path": "displayName", "value": "Operations"}]),
        )
        .await;
    assert_eq!(renamed.body["displayName"], "Operations");
    assert!(
        app.audited("TEAM_UPDATED")
            .await
            .last()
            .is_some_and(|e| e.ends_with("SCIM patched team: Operations|10.0.0.7|directory-test"))
    );
    let recased = app
        .patch(
            &path("Groups", team),
            json!([{"op": "Replace", "value": {"displayName": "operations"}}]),
        )
        .await;
    assert_eq!(recased.status, StatusCode::OK);
    assert_eq!(app.team_name(team).await.as_deref(), Some("operations"));

    // Past the column, or not a text: a SCIM 400 on creation, replacement and patch; nothing written.
    let long = "g".repeat(101);
    let too_long = "The SCIM attribute displayName is longer than 100 characters.";
    app.post("/scim/v2/Groups", json!({"displayName": long}))
        .await
        .assert_scim_error(400, None, Some(too_long));
    app.put(&path("Groups", team), json!({"displayName": long}))
        .await
        .assert_scim_error(400, None, Some(too_long));
    app.patch(
        &path("Groups", team),
        json!([{"op": "replace", "path": "displayName", "value": long}]),
    )
    .await
    .assert_scim_error(400, None, Some(too_long));
    app.patch(
        &path("Groups", team),
        json!([{"op": "replace", "path": "displayName", "value": 42}]),
    )
    .await
    .assert_scim_error(400, None, Some("Group displayName must be a string."));
    assert_eq!(app.team_name(team).await.as_deref(), Some("operations"));
}

#[tokio::test]
async fn a_patch_adds_replaces_and_removes_members() {
    let app = App::new("members").await;
    let former = app.account("scim-former", Role::User).await;
    let kept = app.account("scim-kept-by-hand", Role::User).await;
    let newcomer = app.account("scim-newcomer", Role::User).await;
    let team = app.team("Payments").await;
    app.member(team, former, "scim").await;
    app.member(team, kept, "manual").await;

    // A replace of the members replaces them: the listed member keeps its row and channel, the newcomer
    // joins as SCIM's, the others go; unknown ids and names are skipped.
    let reply = app
        .patch(
            &path("Groups", team),
            json!([{"op": "replace", "path": "members", "value": [
                {"value": kept.to_string()}, {"value": "scim-newcomer"}, {"value": "9000000"}, {"value": "nobody-at-all"}
            ]}]),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(reply.body["members"].as_array().map(Vec::len), Some(2));
    assert_eq!(
        app.members(team).await,
        vec![format!("{kept}:manual"), format!("{newcomer}:scim")]
    );
    assert_eq!(
        app.audited("TEAM_UPDATED").await,
        vec!["SCIM provisioning|Payments|SCIM patched team: Payments|10.0.0.7|directory-test"]
    );
    app.patch(
        &path("Groups", team),
        json!([{"op": "Replace", "value": {"members": [{"value": former.to_string()}]}}]),
    )
    .await;
    assert_eq!(app.members(team).await, vec![format!("{former}:scim")]);
    // A replacement, a removal of everybody, a replacement, in one PATCH.
    let reply = app
        .patch(
            &path("Groups", team),
            json!([
                {"op": "replace", "path": "members", "value": [{"value": newcomer.to_string()}]},
                {"op": "remove", "path": "members"},
                {"op": "replace", "path": "members", "value": [{"value": former.to_string()}]}
            ]),
        )
        .await;
    assert_eq!(reply.body["members"].as_array().map(Vec::len), Some(1));
    assert_eq!(app.members(team).await, vec![format!("{former}:scim")]);
    app.patch(
        &path("Groups", team),
        json!([{"op": "replace", "path": "members", "value": []}]),
    )
    .await;
    assert_eq!(app.members(team).await, Vec::<String>::new());

    // An add, then a removal by `members[value eq …]`; an add of a manual member marks it SCIM's.
    app.member(team, kept, "manual").await;
    let added = app
        .patch(&path("Groups", team), json!([{"op": "add", "path": "members", "value": [{"value": newcomer.to_string()}, {"value": kept.to_string()}, {"value": "9000000"}]}]))
        .await;
    assert_eq!(added.body["members"].as_array().map(Vec::len), Some(2));
    assert_eq!(
        app.members(team).await,
        vec![format!("{kept}:scim"), format!("{newcomer}:scim")]
    );
    let removed = app
        .patch(
            &path("Groups", team),
            json!([{"op": "remove", "path": format!("members[value eq \"{kept}\"]")}]),
        )
        .await;
    assert_eq!(removed.body["members"].as_array().map(Vec::len), Some(1));
    assert_eq!(app.members(team).await, vec![format!("{newcomer}:scim")]);

    // A member named by an object or an array names nobody, in an add and in a replacement.
    for op in ["add", "replace"] {
        assert_eq!(
            app.patch(&path("Groups", team), json!([{"op": op, "path": "members", "value": [{"value": {"id": "1"}}, {"value": ["1"]}, {"value": newcomer.to_string()}]}]))
                .await
                .status,
            StatusCode::OK
        );
        assert_eq!(app.members(team).await, vec![format!("{newcomer}:scim")]);
    }

    // A replacement beside a refused rename is rolled back with it; members that are not a list: 400.
    app.team("Taken").await;
    app.patch(
        &path("Groups", team),
        json!([{"op": "replace", "path": "members", "value": [{"value": former.to_string()}]}, {"op": "replace", "path": "displayName", "value": "Taken"}]),
    )
    .await
    .assert_scim_error(409, Some("uniqueness"), None);
    app.patch(
        &path("Groups", team),
        json!([{"op": "replace", "path": "members", "value": "nobody"}]),
    )
    .await
    .assert_scim_error(400, None, Some("Group members must be a list."));
    assert_eq!(app.members(team).await, vec![format!("{newcomer}:scim")]);
    assert_eq!(app.team_name(team).await.as_deref(), Some("Payments"));
}

// --- Paging ---------------------------------------------------------------------------------------

#[tokio::test]
async fn the_lists_page_as_rfc_7644_says() {
    let app = App::new("paging").await;
    let mut filed = Vec::new();
    for name in ["Gamma", "Alpha", "Beta", "Delta", "Epsilon"] {
        filed.push(app.team(name).await.to_string());
    }
    let ids = |reply: &Reply| -> Vec<String> {
        reply.body["Resources"]
            .as_array()
            .map(|all| {
                all.iter()
                    .map(|r| r["id"].as_str().unwrap_or("").to_owned())
                    .collect()
            })
            .unwrap_or_default()
    };
    let listing = |reply: &Reply| {
        (
            reply.body["schemas"][0].clone(),
            reply.body["totalResults"].clone(),
            reply.body["startIndex"].clone(),
            reply.body["itemsPerPage"].clone(),
        )
    };
    let every = app.get("/scim/v2/Groups").await;
    assert_eq!(ids(&every), filed);
    assert_eq!(
        listing(&every),
        (json!(LIST_SCHEMA), json!(5), json!(1), json!(5))
    );
    let second = app.get("/scim/v2/Groups?startIndex=2&count=2").await;
    assert_eq!(ids(&second), filed[1..3]);
    assert_eq!(
        listing(&second),
        (json!(LIST_SCHEMA), json!(5), json!(2), json!(2))
    );
    assert_eq!(second.body["Resources"][0], every.body["Resources"][1]);
    assert_eq!(
        ids(&app.get("/scim/v2/Groups?startIndex=4").await),
        filed[3..]
    );
    let past = app.get("/scim/v2/Groups?startIndex=9&count=2").await;
    assert_eq!(
        listing(&past),
        (json!(LIST_SCHEMA), json!(5), json!(9), json!(0))
    );
    // Read as the RFC says, never refused.
    for (query, start, size) in [
        ("startIndex=0&count=1", 1, 1),
        ("startIndex=-5&count=1", 1, 1),
        ("count=0", 1, 0),
        ("count=-1", 1, 0),
        ("count=100000", 1, 5),
    ] {
        let reply = app.get(&format!("/scim/v2/Groups?{query}")).await;
        assert_eq!(
            (
                reply.body["startIndex"].clone(),
                reply.body["itemsPerPage"].clone()
            ),
            (json!(start), json!(size)),
            "{query}"
        );
    }

    for i in 0..4 {
        app.account(&format!("scim-pager-{i}"), Role::User).await;
    }
    let accounts = app.count("select count(*) from t_user").await;
    let every = app.get("/scim/v2/Users").await;
    let names = |reply: &Reply| -> Vec<String> {
        reply.body["Resources"]
            .as_array()
            .map(|all| {
                all.iter()
                    .map(|r| r["userName"].as_str().unwrap_or("").to_owned())
                    .collect()
            })
            .unwrap_or_default()
    };
    assert_eq!(every.body["totalResults"], accounts);
    let mut paged = Vec::new();
    for start in (1..=accounts).step_by(2) {
        let page = app
            .get(&format!("/scim/v2/Users?startIndex={start}&count=2"))
            .await;
        assert_eq!(
            (
                page.body["totalResults"].clone(),
                page.body["startIndex"].clone()
            ),
            (json!(accounts), json!(start))
        );
        paged.extend(names(&page));
    }
    assert_eq!(paged, names(&every));
    let one = &names(&every)[1];
    let filtered = app
        .get(&format!(
            "/scim/v2/Users?filter=userName%20eq%20%22{one}%22&startIndex=1&count=5"
        ))
        .await;
    assert_eq!(
        (filtered.body["totalResults"].clone(), names(&filtered)),
        (json!(1), vec![one.clone()])
    );
    let beyond = app
        .get(&format!(
            "/scim/v2/Users?filter=userName%20eq%20%22{one}%22&startIndex=2&count=5"
        ))
        .await;
    assert_eq!(
        (
            beyond.body["startIndex"].clone(),
            beyond.body["itemsPerPage"].clone()
        ),
        (json!(2), json!(0))
    );
    let users = app.get("/scim/v2/Users?startIndex=0&count=-1").await;
    assert_eq!(
        (
            users.body["totalResults"].clone(),
            users.body["startIndex"].clone(),
            users.body["itemsPerPage"].clone()
        ),
        (json!(accounts), json!(1), json!(0))
    );
}

// --- What Spring's mapping refuses ------------------------------------------------------------------

#[tokio::test]
async fn the_framework_refusals_are_problems_in_springs_order() {
    let app = App::new("framework").await;
    let user = app.account("scim-person", Role::User).await;
    let problem = |reply: &Reply, status: u16, code: &str, detail: &str| {
        assert_eq!(reply.status.as_u16(), status, "{}", reply.text);
        assert_eq!(reply.content_type(), "application/problem+json");
        assert_eq!(
            (reply.body["code"].as_str(), reply.detail()),
            (Some(code), detail)
        );
    };
    // A body in another media type: 415, before the Accept (406), before anything is read.
    let body = Some(json!({"userName": "x"}).to_string());
    problem(
        &app.send(
            Method::POST,
            "/scim/v2/Users",
            Some(SCIM),
            &[("content-type", "text/plain"), ("accept", "text/html")],
            body.clone(),
        )
        .await,
        415,
        "unsupported-media-type",
        "Content-Type 'text/plain' is not supported.",
    );
    for accepted in [
        "application/json",
        "application/scim+json",
        "application/json; charset=utf-8",
    ] {
        let reply = app
            .send(
                Method::POST,
                "/scim/v2/Users",
                Some(SCIM),
                &[("content-type", accepted)],
                Some(json!({"userName": format!("t{}", accepted.len())}).to_string()),
            )
            .await;
        assert_eq!(
            reply.status,
            StatusCode::CREATED,
            "{accepted}: {}",
            reply.text
        );
    }
    problem(
        &app.send(
            Method::GET,
            "/scim/v2/Users",
            Some(SCIM),
            &[("accept", "application/json")],
            None,
        )
        .await,
        406,
        "not-acceptable",
        "Acceptable representations: [application/scim+json].",
    );
    problem(
        &app.send(
            Method::DELETE,
            &path("Users", user),
            Some(SCIM),
            &[("accept", "text/plain")],
            None,
        )
        .await,
        406,
        "not-acceptable",
        "Acceptable representations: [application/scim+json].",
    );
    for accepted in [
        "*/*",
        "application/*",
        "application/scim+json",
        "text/html, application/*+json;q=0.5",
    ] {
        assert_eq!(
            app.send(
                Method::GET,
                "/scim/v2/Users",
                Some(SCIM),
                &[("accept", accepted)],
                None
            )
            .await
            .status,
            StatusCode::OK,
            "{accepted}"
        );
    }
    // An unreadable body, an id or a number that is not one: the problem every route answers.
    let unreadable =
        "The request body could not be read: it is not JSON, or not the shape this route expects.";
    problem(
        &app.send(
            Method::POST,
            "/scim/v2/Users",
            Some(SCIM),
            &[],
            Some("{".to_owned()),
        )
        .await,
        400,
        "invalid-request",
        unreadable,
    );
    problem(
        &app.send(
            Method::POST,
            "/scim/v2/Users",
            Some(SCIM),
            &[],
            Some(json!({"userName": {}}).to_string()),
        )
        .await,
        400,
        "invalid-request",
        unreadable,
    );
    problem(
        &app.send(
            Method::POST,
            "/scim/v2/Users",
            Some(SCIM),
            &[],
            Some("{\"userName\":\"a\"} {}".to_owned()),
        )
        .await,
        400,
        "invalid-request",
        unreadable,
    );
    problem(
        &app.patch(&path("Users", user), json!([null])).await,
        400,
        "invalid-request",
        unreadable,
    );
    problem(
        &app.get("/scim/v2/Users/abc").await,
        400,
        "invalid-request",
        "Failed to convert 'id' with value: 'abc'",
    );
    problem(
        &app.put("/scim/v2/Groups/abc", json!({"displayName": {}}))
            .await,
        400,
        "invalid-request",
        "Failed to convert 'id' with value: 'abc'",
    );
    problem(
        &app.get("/scim/v2/Groups?startIndex=x").await,
        400,
        "invalid-request",
        "Failed to convert 'startIndex' with value: 'x'",
    );
    // `operations` is not `Operations`: an unknown member, ignored — the patch changes nothing.
    let ignored = app
        .scim(
            Method::PATCH,
            &path("Users", user),
            Some(json!({"operations": [{"op": "replace", "path": "active", "value": false}]})),
        )
        .await;
    assert_eq!(
        (ignored.status, ignored.body["active"].clone()),
        (StatusCode::OK, json!(true))
    );
}

// --- The bearer ceiling -----------------------------------------------------------------------------

/// `BearerRateLimitFilter`: refused credentials from one address are counted, the one that empties the budget
/// is audited `ACCESS_DENIED`, and past it every credentialed request from that address is a 429 — a working
/// one included — until the window refills. A working credential spends nothing, and neither does a request
/// without one.
#[tokio::test]
async fn refused_bearer_tokens_are_counted_and_capped() {
    let app = App::configured(
        "ceiling",
        ScimSettings {
            token: Some(ScimToken::new(SCIM.to_owned()).expect("long enough")),
            link_privileged_accounts: false,
        },
        FailureCeiling::new(3, Duration::minutes(5)),
    )
    .await;
    // Working credentials and anonymous requests, many times: nothing spent.
    for _ in 0..5 {
        assert_eq!(app.get("/scim/v2/Users").await.status, StatusCode::OK);
        assert_eq!(
            app.send(Method::GET, "/api/v1/auth/methods", None, &[], None)
                .await
                .status,
            StatusCode::OK
        );
    }
    // Three refusals: on /scim, on a route that wanted a session, and on an anonymous route a stale token
    // was sent to — resolved after the route, as Java resolves every request's.
    let wrong = "not-the-scim-token-0123456789abcdef";
    assert_eq!(
        app.send(Method::GET, "/scim/v2/Users", Some(wrong), &[], None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.send(Method::GET, "/api/v1/users", Some(wrong), &[], None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.send(Method::GET, "/api/v1/auth/methods", Some(wrong), &[], None)
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        app.audited("ACCESS_DENIED").await,
        vec![
            "-|/api/v1/auth/methods|3 bearer tokens refused from this address within PT5M. Further credentialed requests from it are answered 429 until the window refills.|10.0.0.7|directory-test"
        ]
    );
    // Past the ceiling: 429 with how long to wait — the SCIM token included; a request without a credential
    // still passes.
    let refused = app.get("/scim/v2/Users").await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.body["code"], "rate-limited");
    assert_eq!(
        refused.detail(),
        "Too many refused credentials from this address. Try again in 100 seconds."
    );
    assert_eq!(refused.headers[header::RETRY_AFTER], "100");
    assert_eq!(refused.body["retryAfterSeconds"], 100);
    assert_eq!(
        app.send(Method::GET, "/scim/v2/Users", None, &[], None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    // An API key in `X-API-Key` is a credential too.
    assert_eq!(
        app.send(
            Method::GET,
            "/api/v1/users",
            None,
            &[("x-api-key", "zsk_whatever0000000000000000000000000000000")],
            None
        )
        .await
        .status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        app.audited("ACCESS_DENIED").await.len(),
        1,
        "one entry, not one per refusal"
    );
}
