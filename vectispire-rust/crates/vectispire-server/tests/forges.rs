//! Forge connections, discoveries, the selection and the import against a real server
//! (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL) and a forge over TLS on 127.0.0.1 — Java's
//! `ForgeConnectionServiceTest`, `ForgeConnectionsControllerTest`, `GitLabClientTest`, `GitHubClientTest`,
//! `DiscoveryExecutionTest`, `GitLabListerTest`, `GitHubListerTest`, `OutboundPagerTest`,
//! `ForgeSelectionServiceTest` and `ForgeImportServiceTest`, carried: each refusal on the guard it names, the two
//! that are recorded and signalled, the token sealed and never answered, the run's ends, the next page held to
//! the forge's origin, the snapshot's comparison, and the import's one transaction. Fails without the URL.

#![expect(clippy::expect_used, clippy::too_many_lines)]

mod common;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use common::{Answer, FakeServer, Seen};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use tower::ServiceExt as _;
use vectispire_crypto::{Context, EncryptionKey, open};
use vectispire_domain::role::Role;
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_server::clock::Clock;
use vectispire_server::outbound::Outbound;
use vectispire_server::pinned::OutboundHttp;
use vectispire_server::{AppState, router};
use vectispire_storage::fixtures;
use vectispire_storage::{Database, users};

const PASSWORD: &str = "a long enough passphrase";
const TOKEN: &str = "glpat-read-only-token";

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

fn key() -> EncryptionKey {
    EncryptionKey::derive("AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=").expect("key")
}

struct App {
    router: Router,
    db: Database,
    state: AppState,
    admin: String,
}

impl App {
    async fn new(name: &str) -> Self {
        Self::trusting(name, true).await
    }

    /// `test_authority`: the door trusts the test CA for every call — a forge's TLS reached as a public one would
    /// be; `false`, the webpki roots alone, so that only a connection's pinned CA reaches the test servers.
    async fn trusting(name: &str, test_authority: bool) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_forges_{name}"))
            .await
            .expect("a fresh database");
        let outbound = Outbound::unrestricted();
        let calls = if test_authority {
            OutboundHttp::trusting(Arc::clone(&outbound.guard), common::CA).expect("the test CA")
        } else {
            OutboundHttp::new(Arc::clone(&outbound.guard))
        };
        let state = AppState::builder(db.clone(), Clock::fixed(now()), vec![key()])
            .outbound(outbound)
            .calls(calls)
            .build()
            .expect("state");
        let router = router(state.clone(), None)
            .layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        let mut app = Self {
            router,
            db,
            state,
            admin: String::new(),
        };
        app.admin = app.signed_in("admin", Role::Admin).await;
        app
    }

    async fn signed_in(&self, name: &str, role: Role) -> String {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        users::insert(&self.db, name, None, role, &hash, false, now())
            .await
            .expect("account");
        let (status, body) = self
            .call_as(
                None,
                Method::POST,
                "/api/v1/auth/login",
                Some(json!({"username": name, "password": PASSWORD})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        // An administrator administers only on a session that proved a second factor (ASVS V6.3.3).
        vectispire_storage::fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        body["token"].as_str().expect("token").to_owned()
    }

    async fn call_as(
        &self,
        token: Option<&str>,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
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
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        self.call_as(Some(&self.admin.clone()), method, path, body)
            .await
    }

    async fn audited(&self, operation: &str) -> Vec<String> {
        fixtures::texts(
            &self.db,
            &format!("select description from t_audit_log where operation_type = '{operation}' order by timestamp, id"),
        )
        .await
        .expect("audit")
    }

    async fn count(&self, sql: &str) -> i64 {
        fixtures::scalar(&self.db, sql).await.expect("count")
    }

    /// A GitLab connection to `forge`, created through the route.
    async fn connect(&self, forge: &FakeServer, name: &str) -> String {
        let (status, body) = self
            .call(
                Method::POST,
                "/api/v1/forge-connections",
                Some(json!({"name": name, "kind": "gitlab", "baseUrl": forge.secure_origin(), "internalNetwork": true, "token": TOKEN})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["id"].as_str().expect("id").to_owned()
    }

    async fn discover(&self, connection: &str) -> Value {
        let (status, body) = self
            .call(
                Method::POST,
                &format!("/api/v1/forge-connections/{connection}/discoveries"),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        let id = body["id"].as_i64().expect("id");
        vectispire_server::forges::worker::drain(&self.state).await;
        let (_, run) = self
            .call(
                Method::GET,
                &format!("/api/v1/forge-connections/{connection}/discoveries/{id}"),
                None,
            )
            .await;
        run
    }
}

fn project(id: i64, path: &str, personal: bool) -> Value {
    let namespace = path.rsplit_once('/').map_or("", |(ns, _)| ns);
    json!({
        "id": id,
        "path_with_namespace": path,
        "name": path.rsplit('/').next().expect("name"),
        "namespace": {"full_path": namespace, "kind": if personal { "user" } else { "group" }},
        "default_branch": "main",
        "archived": false,
        "visibility": "private",
        "last_activity_at": "2026-05-30T10:00:00Z",
        "http_url_to_repo": format!("https://127.0.0.1/{path}.git"),
        "ssh_url_to_repo": format!("git@127.0.0.1:{path}.git"),
        "web_url": format!("https://127.0.0.1/{path}")
    })
}

/// A GitLab 17 answering a read_api bot token, two groups and three projects over two pages.
fn gitlab(seen: &Seen) -> Answer {
    let target = seen.target.as_str();
    match target {
        "/api/v4/personal_access_tokens/self" => Answer::json(
            200,
            json!({"scopes": ["read_api"], "active": true, "expires_at": "2027-01-01"}),
        ),
        "/api/v4/version" => Answer::json(200, json!({"version": "17.2.0"})),
        "/api/v4/user" => Answer::json(200, json!({"username": "bot", "bot": true})),
        t if t.starts_with("/api/v4/groups?") => Answer::json(
            200,
            json!([{"full_path": "acme"}, {"full_path": "acme/backend"}]),
        ),
        t if t.starts_with("/api/v4/projects?") && !t.contains("page_two") => Answer::json(
            200,
            json!([
                project(1, "acme/backend/api", false),
                project(2, "acme/web", false)
            ]),
        )
        .with_header(
            "Link",
            "</api/v4/projects?page_two=1&per_page=100>; rel=\"next\"",
        ),
        t if t.starts_with("/api/v4/projects?") => {
            Answer::json(200, json!([project(3, "alice/dotfiles", true)]))
        }
        t if t.starts_with("/api/v4/projects/") && t.ends_with("/languages") => {
            Answer::json(200, json!({"Rust": 70.5, "Shell": 29.5}))
        }
        _ => Answer::json(404, json!({"message": "404 Not found"})),
    }
}

#[tokio::test]
async fn a_connection_is_probed_kept_sealed_and_never_answered_with_its_token() {
    let app = App::new("create").await;
    let forge = FakeServer::start_tls(gitlab).await;
    let (status, body) = app
        .call(
            Method::POST,
            "/api/v1/forge-connections",
            Some(json!({"name": "Corp GitLab", "kind": "gitlab", "baseUrl": format!("{}/", forge.secure_origin()), "internalNetwork": true, "token": TOKEN})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["edition"], "gitlab_self_managed");
    assert_eq!(body["credentialKind"], "gitlab_bot");
    assert_eq!(body["scopes"], json!(["read_api"]));
    assert_eq!(body["canWrite"], false);
    assert_eq!(body["forgeVersion"], "17.2.0");
    assert_eq!(body["tokenExpiresAt"], "2027-01-01T00:00:00Z");
    assert_eq!(body["encryptionState"], "current");
    assert_eq!(body["state"], "active");
    assert!(!body.to_string().contains(TOKEN));
    let requests = forge.requests();
    assert_eq!(requests.len(), 3, "{requests:?}");
    assert!(
        requests
            .iter()
            .all(|r| r.header("private-token") == Some(TOKEN))
    );
    // Sealed under the connection's own context, as the JVM seals it.
    let id = body["id"].as_str().expect("id");
    let sealed = fixtures::texts(
        &app.db,
        &format!("select token from t_forge_connection where id = '{id}'"),
    )
    .await
    .expect("token")
    .pop()
    .expect("row");
    assert_ne!(sealed, TOKEN);
    assert_eq!(
        open(&key(), &sealed, &Context::forge_connection(id))
            .as_ref()
            .map(vectispire_kernel::secret::Secret::expose),
        Some(TOKEN)
    );
    assert_eq!(
        open(&key(), &sealed, &Context::forge_connection("another")),
        None
    );
    let changed = app.audited("FORGE_CONNECTION_CHANGED").await;
    assert_eq!(changed.len(), 1);
    assert!(changed[0].starts_with("Forge connection created: Corp GitLab (GitLab self-managed or Dedicated at https://127.0.0.1:"), "{}", changed[0]);
    assert!(
        changed[0].ends_with("internal network; gitlab bot token, scopes read_api)"),
        "{}",
        changed[0]
    );

    let (_, list) = app
        .call(Method::GET, "/api/v1/forge-connections", None)
        .await;
    assert_eq!(list[0]["name"], "Corp GitLab");
    assert!(!list.to_string().contains(TOKEN));
    // The name is unique, case aside.
    let (status, body) = app
        .call(
            Method::POST,
            "/api/v1/forge-connections",
            Some(json!({"name": "corp gitlab", "kind": "gitlab", "baseUrl": forge.secure_origin(), "internalNetwork": true, "token": TOKEN})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body["detail"],
        "A forge connection named \"corp gitlab\" already exists."
    );
}

#[tokio::test]
async fn each_refusal_is_on_the_guard_it_names_and_two_are_recorded() {
    let app = App::new("refusals").await;
    let user = app.signed_in("user", Role::User).await;
    let forge = FakeServer::start_tls(|seen| match seen.target.as_str() {
        "/api/v4/personal_access_tokens/self" => {
            Answer::json(200, json!({"scopes": ["read_api", "api"], "active": true}))
        }
        _ => Answer::json(404, json!({})),
    })
    .await;
    let form = |overrides: Value| {
        let mut body = json!({"name": "c", "kind": "gitlab", "baseUrl": forge.secure_origin(), "internalNetwork": true, "token": TOKEN});
        if let (Some(body), Some(overrides)) = (body.as_object_mut(), overrides.as_object()) {
            for (k, v) in overrides {
                body.insert(k.clone(), v.clone());
            }
        }
        body
    };
    let (status, _) = app
        .call_as(
            Some(&user),
            Method::POST,
            "/api/v1/forge-connections",
            Some(form(json!({}))),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    for (overrides, detail) in [
        (
            json!({"kind": "bitbucket"}),
            "The forge must be one of github, gitlab.",
        ),
        (
            json!({"baseUrl": "http://gitlab.corp"}),
            "The address must start with https:// — the token would otherwise cross the network in the clear.",
        ),
        (
            json!({"owner": "acme"}),
            "A GitLab connection names no owner: the groups its token can read are discovered.",
        ),
        (
            json!({"token": "Bearer x"}),
            "The token contains spaces or line breaks: paste the token alone.",
        ),
        (
            json!({"baseUrl": "", "internalNetwork": true}),
            "gitlab.com is not on your internal network: the statement is for a server you host.",
        ),
    ] {
        let (status, body) = app
            .call(
                Method::POST,
                "/api/v1/forge-connections",
                Some(form(overrides)),
            )
            .await;
        assert_eq!(
            (status, body["detail"].as_str()),
            (StatusCode::BAD_REQUEST, Some(detail))
        );
    }
    let (status, body) = app
        .call(
            Method::POST,
            "/api/v1/forge-connections",
            Some(form(
                json!({"caPem": "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----"}),
            )),
        )
        .await;
    assert_eq!(
        (status, body["detail"].as_str()),
        (
            StatusCode::BAD_REQUEST,
            Some("The forge's CA is not a readable PEM certificate.")
        )
    );
    assert!(
        forge.requests().is_empty(),
        "nothing is presented before the form holds"
    );

    // A token broader than read-only: refused, recorded, signalled.
    let (status, body) = app
        .call(
            Method::POST,
            "/api/v1/forge-connections",
            Some(form(json!({}))),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body["detail"]
            .as_str()
            .expect("detail")
            .starts_with("GitLab reports this token with the scope(s) api")
    );
    let refused = app.audited("FORGE_CONNECTION_REFUSED").await;
    assert_eq!(refused.len(), 1);
    assert!(refused[0].starts_with("Forge connection c refused (scope_refused, GitLab self-managed or Dedicated at https://127.0.0.1:"), "{}", refused[0]);
    assert_eq!(
        app.count("select count(*) from t_forge_connection").await,
        0
    );

    // An internal address under the public policy: the guard refuses it, recorded, with the hint.
    let (status, body) = app
        .call(
            Method::POST,
            "/api/v1/forge-connections",
            Some(form(json!({"internalNetwork": false}))),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body["detail"]
            .as_str()
            .expect("detail")
            .ends_with("If this server is on your internal network, say so on the connection."),
        "{body}"
    );
    assert_eq!(app.audited("FORGE_CONNECTION_REFUSED").await.len(), 2);

    // A disabled forge: refused before anything is presented, nothing recorded — and before the form's other
    // words, so a form that would be refused otherwise is told the forge is off first.
    let asked = forge.requests().len();
    fixtures::execute(
        &app.db,
        "update t_integration set enabled = false where integration_key = 'forge.gitlab'",
    )
    .await
    .expect("switch");
    let (status, body) = app
        .call(
            Method::POST,
            "/api/v1/forge-connections",
            Some(form(json!({}))),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["integration"], "forge.gitlab");
    let (status, body) = app
        .call(
            Method::POST,
            "/api/v1/forge-connections",
            Some(form(json!({"owner": "acme"}))),
        )
        .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("integration-disabled")),
        "{body}"
    );
    assert_eq!(forge.requests().len(), asked);
}

#[tokio::test]
async fn a_rejected_token_is_the_administrators_to_fix_and_nobody_elses_business() {
    let app = App::new("rejected").await;
    let forge =
        FakeServer::start_tls(|_| Answer::json(401, json!({"message": "401 Unauthorized"}))).await;
    let (status, body) = app
        .call(
            Method::POST,
            "/api/v1/forge-connections",
            Some(json!({"name": "c", "kind": "gitlab", "baseUrl": forge.secure_origin(), "internalNetwork": true, "token": TOKEN})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body["detail"],
        "GitLab rejected this token (HTTP 401): it is wrong, expired or revoked."
    );
    assert!(app.audited("FORGE_CONNECTION_REFUSED").await.is_empty());
}

#[tokio::test]
async fn a_connection_is_renamed_rotated_and_deleted_without_its_targets() {
    let app = App::new("lifecycle").await;
    let forge = FakeServer::start_tls(gitlab).await;
    let id = app.connect(&forge, "first").await;
    let (status, body) = app
        .call(
            Method::PATCH,
            &format!("/api/v1/forge-connections/{id}"),
            Some(json!({"name": "second"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["name"], "second");
    let probed = forge.requests().len();
    assert_eq!(probed, 3, "a rename presents nothing");
    let (status, _) = app
        .call(
            Method::PUT,
            &format!("/api/v1/forge-connections/{id}/token"),
            Some(json!({"token": "glpat-new"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        forge
            .requests()
            .last()
            .and_then(|r| r.header("private-token").map(str::to_owned))
            .as_deref(),
        Some("glpat-new")
    );
    let (status, _) = app
        .call(
            Method::GET,
            "/api/v1/forge-connections/00000000-0000-0000-0000-000000000000",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = app
        .call(
            Method::DELETE,
            &format!("/api/v1/forge-connections/{id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let changed = app.audited("FORGE_CONNECTION_CHANGED").await;
    assert_eq!(changed.len(), 4, "{changed:?}");
    assert!(
        changed[1].starts_with("Forge connection updated: renamed from first; second ("),
        "{}",
        changed[1]
    );
    assert!(changed[3].starts_with("Forge connection deleted: second ("));
}

#[tokio::test]
async fn a_discovery_lists_into_the_snapshot_and_a_second_compares_with_it() {
    let app = App::new("discovery").await;
    // The second listing of the projects ends after its first page: the personal project is no longer listed,
    // and `acme/web` was renamed.
    let listings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = Arc::clone(&listings);
    let forge = FakeServer::start_tls(move |seen| {
        if seen.target.starts_with("/api/v4/projects?")
            && !seen.target.contains("page_two")
            && counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0
        {
            return Answer::json(
                200,
                json!([
                    project(1, "acme/backend/api", false),
                    project(2, "acme/website", false)
                ]),
            );
        }
        gitlab(seen)
    })
    .await;
    let id = app.connect(&forge, "corp").await;
    let (status, queued) = app
        .call(
            Method::POST,
            &format!("/api/v1/forge-connections/{id}/discoveries"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(queued["state"], "pending");
    // One at a time: the second request is answered with the first.
    let (status, body) = app
        .call(
            Method::POST,
            &format!("/api/v1/forge-connections/{id}/discoveries"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "forge-discovery-in-progress");
    assert_eq!(body["discoveryId"], queued["id"]);
    assert_eq!(app.audited("FORGE_DISCOVERY_REQUESTED").await.len(), 1);

    assert_eq!(
        vectispire_server::forges::worker::drain(&app.state).await,
        1
    );
    let (_, run) = app
        .call(
            Method::GET,
            &format!(
                "/api/v1/forge-connections/{id}/discoveries/{}",
                queued["id"]
            ),
            None,
        )
        .await;
    assert_eq!(run["state"], "completed", "{run}");
    assert_eq!(run["repositoriesSeen"], 3);
    assert_eq!(run["newCount"], 3);
    assert_eq!(run["goneCount"], 0);
    // The listings carry what keeps gitlab.com from listing the whole service.
    let projects = forge
        .requests()
        .into_iter()
        .find(|r| r.target.starts_with("/api/v4/projects?"))
        .expect("listed");
    assert!(
        projects.target.contains("membership=true")
            && projects.target.contains("min_access_level=10"),
        "{}",
        projects.target
    );
    let (_, page) = app
        .call(
            Method::GET,
            &format!(
                "/api/v1/forge-connections/{id}/discoveries/{}/repositories",
                queued["id"]
            ),
            None,
        )
        .await;
    assert_eq!(page["total"], 3);
    let api = page["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|r| r["fullPath"] == "acme/backend/api")
        .cloned()
        .expect("api");
    assert_eq!(api["language"], "Rust");
    assert_eq!(api["fork"], Value::Null, "unknown is not \"not a fork\"");
    let (status, _) = app
        .call(
            Method::GET,
            &format!(
                "/api/v1/forge-connections/{id}/discoveries/{}/repositories?change=bogus",
                queued["id"]
            ),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A second run that no longer lists the personal project: gone, once completed; the rename is a change.
    let second = app.discover(&id).await;
    assert_eq!(second["state"], "completed", "{second}");
    assert_eq!(second["newCount"], 0);
    assert_eq!(second["changedCount"], 1);
    assert_eq!(second["goneCount"], 1);
    let (_, gone) = app
        .call(
            Method::GET,
            &format!(
                "/api/v1/forge-connections/{id}/discoveries/{}/repositories?change=gone",
                second["id"]
            ),
            None,
        )
        .await;
    assert_eq!(gone["items"][0]["fullPath"], "alice/dotfiles");
    let (_, changed) = app
        .call(
            Method::GET,
            &format!(
                "/api/v1/forge-connections/{id}/discoveries/{}/repositories?change=changed",
                second["id"]
            ),
            None,
        )
        .await;
    assert_eq!(
        changed["items"][0]["changeSummary"],
        "renamed or moved from acme/web"
    );
    // Gone is a completed run's word only.
    let (status, body) = app
        .call(
            Method::GET,
            &format!(
                "/api/v1/forge-connections/{id}/discoveries/{}/repositories?change=gone",
                queued["id"]
            ),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_next_page_elsewhere_is_never_followed_and_is_recorded() {
    let app = App::new("cross_origin").await;
    let forge = FakeServer::start_tls(|seen| match seen.target.as_str() {
        t if t.starts_with("/api/v4/groups?") => Answer::json(200, json!([])).with_header(
            "Link",
            "<https://evil.example/api/v4/groups?page=2>; rel=\"next\"",
        ),
        _ => gitlab(seen),
    })
    .await;
    let id = app.connect(&forge, "corp").await;
    let run = app.discover(&id).await;
    assert_eq!(run["state"], "failed", "{run}");
    assert_eq!(run["reason"], "cross_origin_page");
    assert!(
        run["detail"]
            .as_str()
            .expect("detail")
            .contains("nothing was sent there"),
        "{run}"
    );
    let refused = app.audited("FORGE_CONNECTION_REFUSED").await;
    assert_eq!(refused.len(), 1);
    assert!(
        refused[0].starts_with(&format!(
            "Forge discovery {} stopped (cross_origin_page, ",
            run["id"]
        )),
        "{}",
        refused[0]
    );
}

#[tokio::test]
async fn a_long_rate_limit_ends_the_run_partial_and_says_when_it_lifts() {
    let app = App::new("rate_limit").await;
    let forge = FakeServer::start_tls(|seen| match seen.target.as_str() {
        t if t.starts_with("/api/v4/groups?") => {
            Answer::json(429, json!({})).with_header("Retry-After", "3600")
        }
        _ => gitlab(seen),
    })
    .await;
    let id = app.connect(&forge, "corp").await;
    let run = app.discover(&id).await;
    assert_eq!(run["state"], "partial", "{run}");
    assert_eq!(run["reason"], "rate_limited");
    assert_eq!(run["rateLimitResetAt"], "2026-06-01T13:00:00Z");
    assert_eq!(run["goneCount"], Value::Null);
}

#[tokio::test]
async fn a_suspended_connection_is_not_discovered_and_its_waiting_run_is_left_waiting() {
    let app = App::new("suspended").await;
    let forge = FakeServer::start_tls(gitlab).await;
    let id = app.connect(&forge, "corp").await;
    let (status, queued) = app
        .call(
            Method::POST,
            &format!("/api/v1/forge-connections/{id}/discoveries"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    fixtures::execute(
        &app.db,
        "update t_integration set enabled = false where integration_key = 'forge.gitlab'",
    )
    .await
    .expect("switch");
    let asked = forge.requests().len();
    assert_eq!(
        vectispire_server::forges::worker::drain(&app.state).await,
        0
    );
    assert_eq!(forge.requests().len(), asked);
    let (_, run) = app
        .call(
            Method::GET,
            &format!(
                "/api/v1/forge-connections/{id}/discoveries/{}",
                queued["id"]
            ),
            None,
        )
        .await;
    assert_eq!(run["state"], "pending");
    assert_eq!(run["attempts"], 0);
    let (status, _) = app
        .call(
            Method::GET,
            &format!("/api/v1/forge-connections/{id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn the_selection_proposes_previews_and_imports_once() {
    let app = App::new("import").await;
    let forge = FakeServer::start_tls(gitlab).await;
    let id = app.connect(&forge, "corp").await;
    let run = app.discover(&id).await;
    let discovery = run["id"].as_i64().expect("id");
    let base = format!("/api/v1/forge-connections/{id}");

    let (status, page) = app
        .call(
            Method::GET,
            &format!("{base}/discoveries/{discovery}/selection"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["listed"], 3);
    let personal = page["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|c| c["repository"]["personal"] == true)
        .cloned()
        .expect("personal");
    assert_eq!(
        personal["offered"], false,
        "a personal namespace is offered unticked"
    );
    let (status, selection) = app
        .call(
            Method::POST,
            &format!("{base}/discoveries/{discovery}/selection"),
            Some(json!({"operation": "proposed"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{selection}");
    assert_eq!(selection["count"], 2);
    let request = json!({"discoveryId": discovery, "forgeIds": selection["selected"], "firstScan": true, "spacingSeconds": 30});

    let (status, preview) = app
        .call(
            Method::POST,
            &format!("{base}/imports/preview"),
            Some(request.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["targets"].as_array().expect("targets").len(), 2);
    assert_eq!(preview["defaultIntervalDays"], 7);
    assert_eq!(
        preview["scheduleIntervalMinutes"],
        Value::Null,
        "no schedule named: the default"
    );
    assert_eq!(
        preview["solutions"],
        json!([{"name": "acme", "existingId": null}])
    );
    assert_eq!(
        app.count("select count(*) from t_repository").await,
        0,
        "a preview writes nothing"
    );

    let (status, result) = app
        .call(
            Method::POST,
            &format!("{base}/imports"),
            Some(request.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result["created"].as_array().expect("created").len(), 2);
    assert_eq!(result["solutionsCreated"], json!(["acme"]));
    assert_eq!(
        app.count("select count(*) from t_repository where project_id is not null")
            .await,
        2
    );
    assert_eq!(
        app.count("select count(*) from t_forge_import_link").await,
        2
    );
    assert_eq!(
        app.count(
            "select count(*) from t_scan where not_before is not null and status = 'pending'"
        )
        .await,
        2
    );
    let applied = app.audited("FORGE_IMPORT_APPLIED").await;
    assert_eq!(applied.len(), 1);
    assert!(applied[0].starts_with(&format!("Forge import, connection corp, discovery {discovery}: 2 target(s) created, schedule default, 0 skipped, 1 solution(s) and 2 project(s) created, first scans 2 30 s apart, no grant")), "{}", applied[0]);

    // Replayed: everything is already imported, nothing created.
    let (status, again) = app
        .call(Method::POST, &format!("{base}/imports"), Some(request))
        .await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["created"], json!([]));
    assert_eq!(again["skipped"][0]["reason"], "already_imported");
    assert_eq!(app.count("select count(*) from t_repository").await, 2);
}

/// Every repository's `(interval, cron, manual only, stamp)`, in id order.
async fn schedules(db: &Database) -> Vec<(Option<i32>, Option<String>, bool, Option<Instant>)> {
    vectispire_storage::scheduler::schedules(db)
        .await
        .expect("schedules")
        .into_iter()
        .filter(|row| matches!(row.target, ScanTarget::Repository(_)))
        .map(|row| {
            (
                row.interval_minutes,
                row.cron,
                row.manual_only,
                row.last_scheduled_at,
            )
        })
        .collect()
}

#[tokio::test]
async fn a_weekly_import_spreads_its_targets_first_rounds_over_the_week() {
    let app = App::new("weekly").await;
    let forge = FakeServer::start_tls(gitlab).await;
    let id = app.connect(&forge, "corp").await;
    let discovery = app.discover(&id).await["id"].as_i64().expect("id");
    let base = format!("/api/v1/forge-connections/{id}");
    let request =
        json!({"discoveryId": discovery, "forgeIds": ["1", "2", "3"], "schedule": " Weekly "});

    let (status, preview) = app
        .call(
            Method::POST,
            &format!("{base}/imports/preview"),
            Some(request.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["scheduleIntervalMinutes"], 10_080);
    assert_eq!(
        preview["defaultIntervalDays"], 7,
        "still said, for the targets it no longer applies to"
    );

    let (status, result) = app
        .call(Method::POST, &format!("{base}/imports"), Some(request))
        .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result["created"].as_array().expect("created").len(), 3);
    // The k-th of three comes due at (k + 1) / 3 of the week: stamped that far before the week's end, so that
    // three targets stamped with one instant do not come due in the same minute at every round.
    let week = Duration::days(7);
    let slot = Duration::hours(56);
    let mut stamps = Vec::new();
    for (interval, cron, manual_only, stamp) in schedules(&app.db).await {
        assert_eq!((interval, cron, manual_only), (Some(10_080), None, false));
        stamps.push(stamp.expect("stamped"));
    }
    stamps.sort();
    assert_eq!(
        stamps,
        [
            now() - week + slot,
            now() - week + slot + slot,
            now() - week + slot + slot + slot
        ]
    );
    let applied = app.audited("FORGE_IMPORT_APPLIED").await;
    assert!(
        applied[0].contains("3 target(s) created, schedule weekly, 0 skipped"),
        "{}",
        applied[0]
    );

    // The scheduler counts from those stamps: nothing at the import, then one target at each slot.
    let tick = |at: Instant| vectispire_server::scheduler::run_once(&app.state, "weekly", at);
    assert_eq!(tick(now()).await, 0, "no first scan was asked: none now");
    assert_eq!(tick(now() + slot - Duration::minutes(1)).await, 0);
    assert_eq!(tick(now() + slot).await, 1);
    assert_eq!(tick(now() + slot + slot).await, 1);
    assert_eq!(tick(now() + week).await, 1);
    assert_eq!(app.count("select count(*) from t_scan").await, 3);
}

#[tokio::test]
async fn a_daily_import_with_first_scans_counts_from_each_first_scan() {
    let app = App::new("daily").await;
    let forge = FakeServer::start_tls(gitlab).await;
    let id = app.connect(&forge, "corp").await;
    let discovery = app.discover(&id).await["id"].as_i64().expect("id");
    let base = format!("/api/v1/forge-connections/{id}");
    let request = json!({"discoveryId": discovery, "forgeIds": ["1", "2"], "schedule": "daily", "firstScan": true});

    let (status, preview) = app
        .call(
            Method::POST,
            &format!("{base}/imports/preview"),
            Some(request.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["scheduleIntervalMinutes"], 1_440);
    let (status, result) = app
        .call(Method::POST, &format!("{base}/imports"), Some(request))
        .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let mut first_scans: Vec<Instant> = result["created"]
        .as_array()
        .expect("created")
        .iter()
        .map(|c| {
            Instant::parse(c["firstScanNotBefore"].as_str().expect("not before")).expect("instant")
        })
        .collect();
    first_scans.sort();
    assert_eq!(first_scans, [now(), now() + Duration::seconds(60)]);
    let mut stamps = Vec::new();
    for (interval, _, _, stamp) in schedules(&app.db).await {
        assert_eq!(interval, Some(1_440));
        stamps.push(stamp.expect("stamped"));
    }
    stamps.sort();
    assert_eq!(
        stamps, first_scans,
        "the interval counts from each first scan"
    );
}

#[tokio::test]
async fn a_schedule_of_no_known_word_is_refused_and_default_is_the_default() {
    let app = App::new("schedule words").await;
    let forge = FakeServer::start_tls(gitlab).await;
    let id = app.connect(&forge, "corp").await;
    let discovery = app.discover(&id).await["id"].as_i64().expect("id");
    let base = format!("/api/v1/forge-connections/{id}");
    let with =
        |schedule: &str| json!({"discoveryId": discovery, "forgeIds": ["1"], "schedule": schedule});

    let (status, preview) = app
        .call(
            Method::POST,
            &format!("{base}/imports/preview"),
            Some(with("monthly")),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["scheduleIntervalMinutes"], 43_200);

    for path in ["imports/preview", "imports"] {
        let (status, body) = app
            .call(
                Method::POST,
                &format!("{base}/{path}"),
                Some(with("0 2 * * *")),
            )
            .await;
        assert_eq!(
            (status, body["detail"].as_str()),
            (
                StatusCode::BAD_REQUEST,
                Some(
                    "The schedule of the imported targets is one of default, daily, weekly, monthly; \"0 2 * * *\" is none of them."
                )
            )
        );
    }
    assert_eq!(app.count("select count(*) from t_repository").await, 0);

    let (status, preview) = app
        .call(
            Method::POST,
            &format!("{base}/imports/preview"),
            Some(with("default")),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["scheduleIntervalMinutes"], Value::Null);
    let (status, result) = app
        .call(
            Method::POST,
            &format!("{base}/imports"),
            Some(with("default")),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(
        schedules(&app.db).await,
        [(None, None, false, Some(now()))],
        "no interval of its own, stamped at the import: the default spreads it by itself"
    );
}

/// `gitlab`, each project's tracked branches answered: `acme/backend/api` has `develop`, `acme/web`'s are refused
/// to the token (403, a Guest), `alice/dotfiles` has none but its default — `main`, never asked.
fn gitlab_with_branches(seen: &Seen) -> Answer {
    match seen.target.as_str() {
        "/api/v4/projects/1/repository/branches/develop" => {
            Answer::json(200, json!({"name": "develop"}))
        }
        "/api/v4/projects/2/repository/branches/develop" => {
            Answer::json(403, json!({"message": "403 Forbidden"}))
        }
        t if t.contains("/repository/branches/") => {
            Answer::json(404, json!({"message": "404 Branch Not Found"}))
        }
        _ => gitlab(seen),
    }
}

fn branch_requests(forge: &FakeServer) -> Vec<String> {
    forge
        .requests()
        .into_iter()
        .filter(|r| r.target.contains("/repository/branches/"))
        .map(|r| r.target)
        .collect()
}

#[tokio::test]
#[expect(clippy::too_many_lines)]
async fn a_discovery_reads_the_tracked_branches_and_an_import_makes_one_target_per_branch() {
    let app = App::new("branches").await;
    let forge = FakeServer::start_tls(gitlab_with_branches).await;
    let id = app.connect(&forge, "corp").await;
    let run = app.discover(&id).await;
    assert_eq!(run["state"], "completed", "{run}");
    assert_eq!(run["detail"], Value::Null, "{run}");
    let discovery = run["id"].as_i64().expect("id");
    let base = format!("/api/v1/forge-connections/{id}");
    // The default branch is never asked; an unknown answer stops the project's reading.
    let mut asked = branch_requests(&forge);
    asked.sort();
    assert_eq!(
        asked,
        [
            "/api/v4/projects/1/repository/branches/develop",
            "/api/v4/projects/1/repository/branches/master",
            "/api/v4/projects/2/repository/branches/develop",
            "/api/v4/projects/2/repository/branches/master",
            "/api/v4/projects/3/repository/branches/develop",
            "/api/v4/projects/3/repository/branches/master",
        ]
    );
    let (_, page) = app
        .call(
            Method::GET,
            &format!("{base}/discoveries/{discovery}/repositories"),
            None,
        )
        .await;
    let read = |path: &str| {
        page["items"]
            .as_array()
            .expect("items")
            .iter()
            .find(|r| r["fullPath"] == path)
            .map(|r| r["trackedBranches"].clone())
            .expect("listed")
    };
    assert_eq!(read("acme/backend/api"), json!(["develop", "main"]));
    assert_eq!(
        read("acme/web"),
        Value::Null,
        "a refusal is unknown, never none"
    );
    assert_eq!(read("alice/dotfiles"), json!(["main"]));
    assert!(
        page["items"][0].get("branchesAsked").is_none(),
        "the bookkeeping is not published: {}",
        page["items"][0]
    );

    // A second run asks nothing: no repository was active since its reading.
    let second = app.discover(&id).await;
    assert_eq!(second["state"], "completed", "{second}");
    assert_eq!(branch_requests(&forge).len(), 6);
    let discovery = second["id"].as_i64().expect("id");

    // The filter: any one of the names; the unread counted apart; repeated or comma-separated.
    for query in [
        "branches=develop",
        "branches=develop&branches=master",
        "branches=develop,master",
    ] {
        let (status, page) = app
            .call(
                Method::GET,
                &format!("{base}/discoveries/{discovery}/selection?{query}"),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(page["total"], 1, "{query}: {page}");
        assert_eq!(
            page["items"][0]["repository"]["fullPath"],
            "acme/backend/api"
        );
        assert_eq!(
            page["unjudged"]["branch"], 1,
            "acme/web's branches unsaid: {page}"
        );
        assert_eq!(
            page["trackedBranches"],
            json!(["main", "master", "develop"])
        );
    }
    let (status, refused) = app
        .call(
            Method::GET,
            &format!("{base}/discoveries/{discovery}/selection?branches=trunk"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    let (status, refused) = app
        .call(
            Method::GET,
            &format!("{base}/discoveries/{discovery}/selection?forks=show&forks=hide"),
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "another parameter twice is still refused: {refused}"
    );
    let (status, selection) = app
        .call(
            Method::POST,
            &format!("{base}/discoveries/{discovery}/selection"),
            Some(json!({"operation": "all", "filters": {"branches": ["develop"]}})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{selection}");
    assert_eq!(selection["selected"], json!(["1"]));

    let request = json!({"discoveryId": discovery, "forgeIds": ["1", "2"], "branches": ["default", "develop"]});
    let (status, preview) = app
        .call(
            Method::POST,
            &format!("{base}/imports/preview"),
            Some(request.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    let planned: Vec<(String, String)> = preview["targets"]
        .as_array()
        .expect("targets")
        .iter()
        .map(|t| {
            (
                t["fullPath"].as_str().expect("path").to_owned(),
                t["branch"].as_str().expect("branch").to_owned(),
            )
        })
        .collect();
    assert_eq!(
        planned,
        [
            ("acme/backend/api".to_owned(), "main".to_owned()),
            ("acme/backend/api".to_owned(), "develop".to_owned()),
            ("acme/web".to_owned(), "main".to_owned()),
        ]
    );
    assert_eq!(
        preview["skipped"],
        json!([{"forgeId": "2", "fullPath": "acme/web", "reason": "branch_unknown", "repositoryIds": [], "branch": "develop"}])
    );

    let (status, result) = app
        .call(
            Method::POST,
            &format!("{base}/imports"),
            Some(request.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let created: Vec<&str> = result["created"]
        .as_array()
        .expect("created")
        .iter()
        .map(|t| t["branch"].as_str().expect("branch"))
        .collect();
    assert_eq!(created, ["main", "develop", "main"]);
    assert_eq!(
        app.count("select count(*) from t_forge_import_link where forge_id = '1'")
            .await,
        2,
        "one repository, two targets"
    );
    assert_eq!(
        app.count("select count(*) from t_repository where branch = 'develop' and name = 'acme/backend/api (develop)'")
            .await,
        1
    );
    assert!(
        app.audited("SETTING_UPDATED")
            .await
            .iter()
            .any(|d| d.contains("forge id 1, branch develop")),
        "the provenance names the branch"
    );

    // Replayed: every branch already imported, the unknown one still unknown.
    let (status, again) = app
        .call(Method::POST, &format!("{base}/imports"), Some(request))
        .await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["created"], json!([]));
    let reasons: Vec<(&str, &str)> = again["skipped"]
        .as_array()
        .expect("skipped")
        .iter()
        .map(|s| {
            (
                s["reason"].as_str().expect("reason"),
                s["branch"].as_str().expect("branch"),
            )
        })
        .collect();
    assert_eq!(
        reasons,
        [
            ("already_imported", "main"),
            ("already_imported", "develop"),
            ("already_imported", "main"),
            ("branch_unknown", "develop"),
        ]
    );
    let (_, page) = app
        .call(
            Method::GET,
            &format!("{base}/discoveries/{discovery}/selection"),
            None,
        )
        .await;
    let api = page["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|c| c["repository"]["fullPath"] == "acme/backend/api")
        .cloned()
        .expect("api");
    assert_eq!(
        api["importedTargets"].as_array().map(Vec::len),
        Some(2),
        "{api}"
    );
    assert_eq!(api["importedAs"], api["importedTargets"][0]);
}

#[tokio::test]
async fn a_rate_limit_on_the_branches_ends_their_reading_not_the_run() {
    let app = App::new("branches_limited").await;
    let forge = FakeServer::start_tls(|seen| {
        if seen.target.contains("/repository/branches/") {
            return Answer::json(429, json!({})).with_header("Retry-After", "3600");
        }
        gitlab(seen)
    })
    .await;
    let id = app.connect(&forge, "corp").await;
    let run = app.discover(&id).await;
    assert_eq!(run["state"], "completed", "{run}");
    assert_eq!(
        run["detail"],
        "The tracked branches of 3 repositories were not read (a rate limit longer than the run waits); the next discovery asks them."
    );
    let (_, page) = app
        .call(
            Method::GET,
            &format!(
                "/api/v1/forge-connections/{id}/discoveries/{}/repositories",
                run["id"]
            ),
            None,
        )
        .await;
    assert!(
        page["items"]
            .as_array()
            .expect("items")
            .iter()
            .all(|r| r["trackedBranches"].is_null()),
        "nothing written of a reading that did not happen: {page}"
    );
    // Left unread, so asked again by the next run.
    let before = branch_requests(&forge).len();
    app.discover(&id).await;
    assert!(branch_requests(&forge).len() > before);
}

#[tokio::test]
async fn a_selection_is_read_from_the_latest_ended_discovery_only() {
    let app = App::new("superseded").await;
    let forge = FakeServer::start_tls(gitlab).await;
    let id = app.connect(&forge, "corp").await;
    let first = app.discover(&id).await["id"].as_i64().expect("id");
    let second = app.discover(&id).await["id"].as_i64().expect("id");
    let (status, body) = app
        .call(
            Method::GET,
            &format!("/api/v1/forge-connections/{id}/discoveries/{first}/selection"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "forge-discovery-superseded");
    assert_eq!(body["latestDiscoveryId"], second);
    let (status, body) = app
        .call(
            Method::POST,
            &format!("/api/v1/forge-connections/{id}/imports/preview"),
            Some(json!({"forgeIds": ["1"]})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body["detail"],
        "Name the discovery to import from: discoveryId."
    );
}

/// The race the claim's filter cannot see: a forge switched off between the claim and the run's start. The run
/// is given back as it was taken — pending, the attempt not counted — and nothing is presented.
#[tokio::test]
async fn a_run_claimed_just_before_its_forge_was_switched_off_is_given_back() {
    let app = App::new("given_back").await;
    let forge = FakeServer::start_tls(gitlab).await;
    let id = app.connect(&forge, "corp").await;
    let (_, queued) = app
        .call(
            Method::POST,
            &format!("/api/v1/forge-connections/{id}/discoveries"),
            None,
        )
        .await;
    let discovery = queued["id"].as_i64().expect("id");
    let at = now();
    assert!(
        vectispire_storage::forges::take(
            &app.db,
            discovery,
            "instance-a",
            at,
            at + vectispire_kernel::instant::Duration::minutes(3)
        )
        .await
        .expect("take")
    );
    fixtures::execute(
        &app.db,
        "update t_integration set enabled = false where integration_key = 'forge.gitlab'",
    )
    .await
    .expect("switch");
    let asked = forge.requests().len();
    vectispire_server::forges::worker::execute(&app.state, discovery, "instance-a").await;
    assert_eq!(forge.requests().len(), asked);
    let (_, run) = app
        .call(
            Method::GET,
            &format!("/api/v1/forge-connections/{id}/discoveries/{discovery}"),
            None,
        )
        .await;
    assert_eq!(run["state"], "pending", "{run}");
    assert_eq!(run["attempts"], 0);
}

#[tokio::test]
async fn a_pinned_ca_is_the_only_authority_a_connection_is_presented_through() {
    let mut app = App::trusting("pinned", false).await;
    // After the test authority's first valid day: a pinned CA is checked current at every use. Signed in again,
    // the first session having lapsed meanwhile.
    app.state
        .clock
        .advance(vectispire_kernel::instant::Duration::days(191));
    app.admin = app.signed_in("later", Role::Admin).await;
    let forge = FakeServer::start_tls(gitlab).await;
    let create = |ca: Option<&str>| {
        let mut form = json!({"name": "Corp GitLab", "kind": "gitlab", "baseUrl": forge.secure_origin(),
                              "internalNetwork": true, "token": TOKEN});
        if let Some(ca) = ca {
            form["caPem"] = json!(ca);
        }
        app.call(Method::POST, "/api/v1/forge-connections", Some(form))
    };
    // The public roots do not vouch for the forge's private CA, nor does another CA pinned in their place:
    // the handshake fails, so the token never left.
    for ca in [None, Some(common::OTHER_CA)] {
        let (status, body) = create(ca).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(forge.requests().is_empty());
    }
    // A CA that has lapsed is refused at the paste, in its words.
    let (status, body) = create(Some(common::EXPIRED_CA)).await;
    assert_eq!(
        (status, body["detail"].as_str()),
        (
            StatusCode::BAD_REQUEST,
            Some("The forge's CA \"CN=Expired CA\" expired on 2026-12-08T10:00:00Z.")
        )
    );

    // The forge's own CA: probed through it, kept, described.
    let (status, body) = create(Some(&format!("{}\n", common::CA))).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["caPinned"], true);
    assert_eq!(body["caSubject"], "CN=Vectispire test collector CA");
    assert_eq!(body["caNotAfter"], "2126-11-10T16:09:41Z");
    assert_eq!(forge.requests().len(), 3);
    let id = body["id"].as_str().expect("id").to_owned();
    assert_eq!(
        fixtures::texts(
            &app.db,
            &format!("select ca_pem from t_forge_connection where id = '{id}'")
        )
        .await
        .expect("pem"),
        vec![common::CA.to_owned()]
    );
    assert!(app.audited("FORGE_CONNECTION_CHANGED").await[0].contains(", CA pinned;"));
    // Discovered through it too.
    let run = app.discover(&id).await;
    assert_eq!(run["state"], "completed", "{run}");

    // Unpinned, it is presented through the public roots again — probed first, and refused.
    let (status, _) = app
        .call(
            Method::PATCH,
            &format!("/api/v1/forge-connections/{id}"),
            Some(json!({"caPem": ""})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // A stored CA that lapsed since its save stops every use until it is replaced: the discovery ends unusable,
    // and a change that keeps it is refused in its words.
    fixtures::execute(
        &app.db,
        &format!(
            "update t_forge_connection set ca_pem = '{}' where id = '{id}'",
            common::EXPIRED_CA
        ),
    )
    .await
    .expect("lapsed");
    let asked = forge.requests().len();
    let run = app.discover(&id).await;
    assert_eq!(run["state"], "failed", "{run}");
    assert_eq!(run["reason"], "connection_unusable", "{run}");
    assert!(
        run.to_string()
            .contains("expired on 2026-12-08T10:00:00Z. Replace the CA on the connection."),
        "{run}"
    );
    assert_eq!(forge.requests().len(), asked);
    let (status, body) = app
        .call(
            Method::PATCH,
            &format!("/api/v1/forge-connections/{id}"),
            Some(json!({"name": "Renamed"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    // Still shown, to be replaced.
    let (_, view) = app
        .call(
            Method::GET,
            &format!("/api/v1/forge-connections/{id}"),
            None,
        )
        .await;
    assert_eq!(view["caSubject"], "CN=Expired CA");
}

/// `ForgeTokenWatchTest`: a connection's token expiry announced fourteen days ahead and when it passes, once per
/// change and not again after a restart; a token replaced is said to work again; an unknown expiry is never
/// announced; the alert names the connection and its server, never the token; the record goes with the
/// connection; and the composition starts the watch.
#[tokio::test]
async fn a_forge_token_s_expiry_is_announced_once_per_change() {
    use vectispire_server::forges::token_watch;
    let mut app = App::new("token_watch").await;
    let forge = FakeServer::start_tls(gitlab).await;
    let id = app.connect(&forge, "Platform GitLab").await;
    let unknown = app.connect(&forge, "Zeta GitLab").await;
    fixtures::execute(
        &app.db,
        &format!("update t_forge_connection set token_expires_at = null where id = '{unknown}'"),
    )
    .await
    .expect("unknown expiry");
    let row = |app: &App| {
        let db = app.db.clone();
        let key = format!("forge_token_announced:{id}");
        async move {
            fixtures::texts(
                &db,
                &format!("select coalesce(value, '') from t_setting where `key` = '{key}'"),
            )
            .await
            .expect("row")
        }
    };

    // Seven months ahead: nothing to say, the row created "nothing said".
    assert_eq!(token_watch::watch(&app.state).await, 0);
    assert_eq!(row(&app).await, [""]);
    // Twelve days ahead of 2027-01-01: announced, once — not at the next hour, nor by a restarted instance.
    app.state
        .clock
        .advance(vectispire_kernel::instant::Duration::days(201));
    assert_eq!(token_watch::watch(&app.state).await, 1);
    assert_eq!(token_watch::watch(&app.state).await, 0);
    assert_eq!(row(&app).await, ["expires_soon"]);
    vectispire_server::relay::relay(&app.state, 20).await;
    let expiring = app.audited("INTEGRATION_TOKEN_EXPIRING").await;
    assert_eq!(expiring.len(), 1, "{expiring:?}");
    assert!(
        expiring[0].contains("\"Platform GitLab\"")
            && expiring[0].contains(&format!(
                "GitLab self-managed or Dedicated at {}",
                forge.secure_origin()
            )),
        "{}",
        expiring[0]
    );
    assert!(!expiring[0].contains(TOKEN) && !expiring[0].contains("glpat"));
    assert!(expiring[0].contains("expires on 2027-01-01T00:00:00Z"));

    // Past it: said to have stopped working, once.
    app.state
        .clock
        .advance(vectispire_kernel::instant::Duration::days(13));
    assert_eq!(token_watch::watch(&app.state).await, 1);
    assert_eq!(token_watch::watch(&app.state).await, 0);
    vectispire_server::relay::relay(&app.state, 20).await;
    assert_eq!(app.audited("INTEGRATION_TOKEN_STOPPED").await.len(), 1);

    // Another instance that read "expires_soon" before this one moved the row: its update finds no row to move.
    let key = format!("forge_token_announced:{id}");
    assert!(
        !vectispire_storage::tracker_token::announce_under(
            &app.db,
            &key,
            "expires_soon",
            "expired",
            &[],
            app.state.clock.now()
        )
        .await
        .expect("announce")
    );

    // Replaced: said to work again, once.
    fixtures::execute(
        &app.db,
        &format!(
            "update t_forge_connection set token_expires_at = '2028-01-01 00:00:00' where id = '{id}'"
        ),
    )
    .await
    .expect("replaced");
    assert_eq!(token_watch::watch(&app.state).await, 1);
    vectispire_server::relay::relay(&app.state, 20).await;
    let restored = app.audited("INTEGRATION_TOKEN_RESTORED").await;
    assert_eq!(restored.len(), 1);
    assert!(
        restored[0].contains(") works again. Delivery "),
        "{}",
        restored[0]
    );
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_setting where `key` = 'forge_token_announced:{unknown}' and value <> ''"
        ))
        .await,
        0,
        "an unknown expiry is never announced"
    );

    // The record goes with its connection.
    app.admin = app.signed_in("later", Role::Admin).await;
    let (status, _) = app
        .call(
            Method::DELETE,
            &format!("/api/v1/forge-connections/{id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(row(&app).await.is_empty());

    let jobs = vectispire_server::maintenance::spawn(&app.state);
    let names: Vec<&str> = jobs.iter().map(|job| job.name).collect();
    for job in &jobs {
        job.handle.abort();
    }
    assert!(names.contains(&"forge-token-watch"), "{names:?}");
}
