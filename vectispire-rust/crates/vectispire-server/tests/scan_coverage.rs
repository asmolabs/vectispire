//! The scan coverage report (lot I §2) against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL)
//! and, for the forges' inventory, a GitLab over TLS on 127.0.0.1 listed by the connection's own worker: each
//! scanner judged apart from the columns every finished scan stores, a failed step never read as "ran, found
//! nothing", the reader's visibility in the statement and a hidden target answered 404, the audit reader over
//! every target, and a forge that did not answer reported unknown — never "nothing missing". Fails without the
//! URL: a suite that skips itself reports green having checked nothing.

#![expect(
    clippy::panic,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::indexing_slicing
)]

mod common;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use common::{Answer, FakeServer, Seen};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use tower::ServiceExt as _;
use vectispire_crypto::EncryptionKey;
use vectispire_domain::role::Role;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_server::clock::Clock;
use vectispire_server::outbound::Outbound;
use vectispire_server::pinned::OutboundHttp;
use vectispire_server::{AppState, router};
use vectispire_storage::fixtures::{self, HistoryScan};
use vectispire_storage::{Database, settings, users};

const PASSWORD: &str = "a long enough passphrase";
const TOKEN: &str = "glpat-read-only-token";

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

fn days_ago(days: i64) -> Instant {
    now() - Duration::days(days)
}

fn key() -> EncryptionKey {
    EncryptionKey::derive("AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=").expect("key")
}

struct App {
    router: Router,
    db: Database,
    state: AppState,
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
    text: String,
}

impl App {
    async fn new(name: &str) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_coverage_{name}"))
            .await
            .expect("a fresh database");
        let outbound = Outbound::unrestricted();
        let calls =
            OutboundHttp::trusting(Arc::clone(&outbound.guard), common::CA).expect("the test CA");
        let state = AppState::builder(db.clone(), Clock::fixed(now()), vec![key()])
            .outbound(outbound)
            .calls(calls)
            .build()
            .expect("state");
        let router = router(state.clone(), None)
            .layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        Self { router, db, state }
    }

    async fn signed_in(&self, name: &str, role: Role) -> String {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        users::insert(&self.db, name, None, role, &hash, false, now())
            .await
            .expect("account");
        let reply = self
            .call(
                None,
                Method::POST,
                "/api/v1/auth/login",
                Some(json!({"username": name, "password": PASSWORD})),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
        // An administrator administers only on a session that proved a second factor (ASVS V6.3.3).
        fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        reply.body["token"].as_str().expect("token").to_owned()
    }

    async fn call(
        &self,
        token: Option<&str>,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Reply {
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
        let (status, headers) = (response.status(), response.headers().clone());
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

    async fn get(&self, token: &str, path: &str) -> Reply {
        self.call(Some(token), Method::GET, path, None).await
    }

    /// A finished scan; its failures written as the result writes them.
    async fn scan(
        &self,
        target: (Option<i64>, Option<i64>),
        status: &str,
        days: i64,
        examined: Option<&str>,
        error: Option<&str>,
    ) {
        let id = fixtures::history_scan(
            &self.db,
            &HistoryScan {
                repository: target.0,
                container: target.1,
                status,
                created_at: days_ago(days),
                sbom: None,
                examined_types: examined,
                plugin_steps: None,
                version: None,
                detected_languages: None,
            },
        )
        .await
        .expect("scan");
        if let Some(error) = error {
            fixtures::execute_bound(
                &self.db,
                &format!("update t_scan set error = ? where id = {id}"),
                &[error],
            )
            .await
            .expect("error");
        }
    }
}

fn scanner<'a>(target: &'a Value, name: &str) -> &'a Value {
    target["scanners"]
        .as_array()
        .expect("scanners")
        .iter()
        .find(|s| s["scanner"] == name)
        .unwrap_or_else(|| panic!("{name} in {target}"))
}

fn item<'a>(report: &'a Value, id: i64, kind: &str) -> &'a Value {
    report["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|t| t["id"] == id && t["kind"] == kind)
        .unwrap_or_else(|| panic!("{kind} {id} in {report}"))
}

/// Four targets: `api`, scanned by every scanner but the IaC one, whose secret and code steps then failed;
/// `idle`, never scanned; `old`, fully scanned seven weeks ago; and an image whose last scan failed whole.
struct Estate {
    api: i64,
    idle: i64,
    old: i64,
    image: i64,
}

async fn estate(app: &App) -> Estate {
    let api = fixtures::repository(&app.db, "https://git.example/api.git", "api")
        .await
        .expect("api");
    let idle = fixtures::repository(&app.db, "https://git.example/idle.git", "idle")
        .await
        .expect("idle");
    let old = fixtures::repository(&app.db, "https://git.example/old.git", "old")
        .await
        .expect("old");
    let image = fixtures::container(&app.db, "registry.example/shop", "1.4")
        .await
        .expect("image");
    // Ten days ago every step but IaC produced — a secret detector that found nothing among them: a success.
    app.scan(
        (Some(api), None),
        "completed",
        10,
        Some("license,sast,secret,vulnerability"),
        None,
    )
    .await;
    // Two days ago the secret detector and the code analyser failed: absent, and named among the failures.
    app.scan(
        (Some(api), None),
        "completed",
        2,
        Some("license,vulnerability"),
        Some("secrets: gitleaks exited with 2 | SAST: the rules could not be read"),
    )
    .await;
    // A pending scan proves nothing.
    app.scan((Some(idle), None), "pending", 1, None, None).await;
    app.scan(
        (Some(old), None),
        "completed",
        50,
        Some("iac,license,sast,secret,vulnerability"),
        None,
    )
    .await;
    app.scan(
        (None, Some(image)),
        "failed",
        1,
        Some(""),
        Some("dependencies: the image could not be pulled"),
    )
    .await;
    Estate {
        api,
        idle,
        old,
        image,
    }
}

#[tokio::test]
async fn each_scanner_is_judged_apart_and_a_failure_is_never_read_as_a_success() {
    let app = App::new("scanners").await;
    let estate = estate(&app).await;
    let admin = app.signed_in("admin", Role::Admin).await;

    let reply = app
        .get(&admin, "/api/v1/scan-coverage?staleAfterDays=5")
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    let report = &reply.body;
    assert_eq!(report["staleAfterDays"], 5);
    assert_eq!(
        report["counts"],
        json!({"targets": 4, "covered": 0, "neverScanned": 1, "scannerNeverRun": 1, "failing": 2, "stale": 1}),
        "{report}"
    );

    let api = item(report, estate.api, "repository");
    assert_eq!(api["name"], "api");
    assert_eq!(api["flags"], json!(["scanner_never_run", "failing"]));
    assert_eq!(api["lastScanAt"], json!(days_ago(2)));
    let grype = scanner(api, "grype");
    assert_eq!(grype["state"], "current");
    assert_eq!(grype["lastOutcome"], "succeeded");
    assert_eq!(grype["lastSuccessAt"], json!(days_ago(2)));
    // The cataloguer proved by the matcher's result, no SBOM kept.
    assert_eq!(scanner(api, "syft")["state"], "current");
    for failed in ["gitleaks", "semgrep"] {
        let failed = scanner(api, failed);
        assert_eq!(failed["state"], "failing", "{failed}");
        assert_eq!(failed["lastOutcome"], "failed");
        assert_eq!(failed["lastSuccessAt"], json!(days_ago(10)));
        assert_eq!(failed["lastFailureAt"], json!(days_ago(2)));
    }
    let checkov = scanner(api, "checkov");
    assert_eq!(checkov["state"], "never_run");
    assert_eq!(checkov["lastOutcome"], Value::Null);
    assert_eq!(checkov["lastFailureAt"], Value::Null);

    let idle = item(report, estate.idle, "repository");
    assert_eq!(idle["flags"], json!(["never_scanned"]));
    assert_eq!(idle["lastScanAt"], Value::Null);

    let old = item(report, estate.old, "repository");
    assert_eq!(old["flags"], json!(["stale"]));
    assert_eq!(scanner(old, "checkov")["state"], "stale");

    // A scan that failed whole failed every scanner it carried; an image is judged on two of them.
    let image = item(report, estate.image, "container");
    assert_eq!(image["location"], "registry.example/shop:1.4");
    assert_eq!(image["scanners"].as_array().map(Vec::len), Some(2));
    assert_eq!(scanner(image, "grype")["state"], "failing");
    assert_eq!(scanner(image, "syft")["lastOutcome"], "failed");

    // Within thirty days the earlier success still stands, and the failure after it still shows.
    let reply = app.get(&admin, "/api/v1/scan-coverage").await;
    let gitleaks = scanner(item(&reply.body, estate.api, "repository"), "gitleaks").clone();
    assert_eq!(gitleaks["state"], "current");
    assert_eq!(gitleaks["lastOutcome"], "failed");

    // The filters: a state, a kind, and a page counted on the targets admitted.
    let reply = app
        .get(
            &admin,
            "/api/v1/scan-coverage?staleAfterDays=5&state=failing",
        )
        .await;
    assert_eq!(reply.body["total"], 2, "{}", reply.text);
    let reply = app
        .get(
            &admin,
            "/api/v1/scan-coverage?state=never_scanned&kind=repository",
        )
        .await;
    assert_eq!(reply.body["total"], 1);
    assert_eq!(reply.body["items"][0]["id"], estate.idle);
    let reply = app.get(&admin, "/api/v1/scan-coverage?state=covered").await;
    assert_eq!(reply.body["total"], 0, "{}", reply.text);
    for refused in [
        "/api/v1/scan-coverage?staleAfterDays=0",
        "/api/v1/scan-coverage?state=green",
        "/api/v1/scan-coverage?kind=cluster",
        "/api/v1/scan-coverage?colour=blue",
    ] {
        let reply = app.get(&admin, refused).await;
        assert_eq!(
            reply.status,
            StatusCode::BAD_REQUEST,
            "{refused}: {}",
            reply.text
        );
    }

    // The CSV: a row per target and scanner, five for a repository and two for the image.
    let reply = app
        .get(&admin, "/api/v1/scan-coverage.csv?staleAfterDays=5")
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        reply.headers[header::CONTENT_TYPE],
        "text/csv;charset=utf-8"
    );
    let lines: Vec<&str> = reply.text.split("\r\n").filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 1 + 5 * 3 + 2, "{}", reply.text);
    assert!(
        lines
            .iter()
            .any(|l| l.contains(",gitleaks,failing,failed,")),
        "{}",
        reply.text
    );

    // One target's own route.
    let reply = app
        .get(
            &admin,
            &format!("/api/v1/targets/container/{}/scan-coverage", estate.image),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(reply.body["flags"], json!(["failing"]));
    let reply = app
        .get(&admin, "/api/v1/targets/repository/999999/scan-coverage")
        .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_reader_sees_its_targets_only_and_the_audit_reader_every_one() {
    let app = App::new("visibility").await;
    let estate = estate(&app).await;
    settings::put(&app.db, "target_visibility", "assigned")
        .await
        .expect("restrict");
    let reader = app.signed_in("reader", Role::User).await;
    let user = fixtures::scalar(&app.db, "select id from t_user where username = 'reader'")
        .await
        .expect("id");
    fixtures::grant(&app.db, Some(user), None, "repository", estate.api)
        .await
        .expect("grant");

    let reply = app.get(&reader, "/api/v1/scan-coverage").await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(reply.body["counts"]["targets"], 1, "{}", reply.text);
    assert_eq!(reply.body["items"][0]["id"], estate.api);
    let reply = app.get(&reader, "/api/v1/scan-coverage.csv").await;
    assert_eq!(
        reply.text.split("\r\n").filter(|l| !l.is_empty()).count(),
        1 + 5,
        "{}",
        reply.text
    );
    // A target it does not see is answered as one that does not exist.
    let hidden = app
        .get(
            &reader,
            &format!("/api/v1/targets/repository/{}/scan-coverage", estate.old),
        )
        .await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND, "{}", hidden.text);
    let absent = app
        .get(&reader, "/api/v1/targets/repository/999999/scan-coverage")
        .await;
    assert_eq!(absent.status, StatusCode::NOT_FOUND);
    assert_eq!(hidden.body["detail"], absent.body["detail"]);
    let seen = app
        .get(
            &reader,
            &format!("/api/v1/targets/repository/{}/scan-coverage", estate.api),
        )
        .await;
    assert_eq!(seen.status, StatusCode::OK);
    // The forges' inventory lists what no grant covers: a matter of role.
    let reply = app.get(&reader, "/api/v1/scan-coverage/forges").await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN, "{}", reply.text);

    // The audit reader, granted nothing, reads every target's coverage and the inventory.
    let auditor = app.signed_in("auditor", Role::AuditReader).await;
    let reply = app.get(&auditor, "/api/v1/scan-coverage").await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(reply.body["counts"]["targets"], 4);
    let reply = app
        .get(
            &auditor,
            &format!("/api/v1/targets/repository/{}/scan-coverage", estate.old),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    let reply = app.get(&auditor, "/api/v1/scan-coverage/forges").await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(reply.body["forges"], json!([]));
}

fn project(id: i64, path: &str) -> Value {
    let namespace = path.rsplit_once('/').map_or("", |(ns, _)| ns);
    json!({
        "id": id,
        "path_with_namespace": path,
        "name": path.rsplit('/').next().expect("name"),
        "namespace": {"full_path": namespace, "kind": "group"},
        "default_branch": "main",
        "archived": false,
        "visibility": "private",
        "last_activity_at": "2026-05-30T10:00:00Z",
        "http_url_to_repo": format!("https://127.0.0.1/{path}.git"),
        "ssh_url_to_repo": format!("git@127.0.0.1:{path}.git"),
        "web_url": format!("https://127.0.0.1/{path}")
    })
}

/// A GitLab answering a read_api bot token; `listing` says whether it answers the listing of its projects.
fn gitlab(seen: &Seen, listing: bool) -> Answer {
    match seen.target.as_str() {
        "/api/v4/personal_access_tokens/self" => Answer::json(
            200,
            json!({"scopes": ["read_api"], "active": true, "expires_at": "2027-01-01"}),
        ),
        "/api/v4/version" => Answer::json(200, json!({"version": "17.2.0"})),
        "/api/v4/user" => Answer::json(200, json!({"username": "bot", "bot": true})),
        _ if !listing => Answer::json(503, json!({"message": "503 Service Unavailable"})),
        t if t.starts_with("/api/v4/groups?") => Answer::json(200, json!([{"full_path": "acme"}])),
        t if t.starts_with("/api/v4/projects?") => Answer::json(
            200,
            json!([
                project(1, "acme/api"),
                project(2, "acme/web"),
                project(3, "acme/legacy")
            ]),
        ),
        t if t.starts_with("/api/v4/projects/") && t.ends_with("/languages") => {
            Answer::json(200, json!({"Rust": 100.0}))
        }
        _ => Answer::json(404, json!({"message": "404 Not found"})),
    }
}

#[tokio::test]
async fn a_forge_s_unimported_repositories_are_named_and_a_silent_forge_is_unknown() {
    let app = App::new("forges").await;
    let admin = app.signed_in("admin", Role::Admin).await;
    let answering = FakeServer::start_tls(|seen| gitlab(seen, true)).await;
    let silent = FakeServer::start_tls(|seen| gitlab(seen, false)).await;
    let connect = |forge: &FakeServer, name: &str| {
        let body = json!({"name": name, "kind": "gitlab", "baseUrl": forge.secure_origin(), "internalNetwork": true, "token": TOKEN});
        let admin = admin.clone();
        let app = &app;
        async move {
            let reply = app
                .call(
                    Some(&admin),
                    Method::POST,
                    "/api/v1/forge-connections",
                    Some(body),
                )
                .await;
            assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
            reply.body["id"].as_str().expect("id").to_owned()
        }
    };
    let corp = connect(&answering, "corp").await;
    let down = connect(&silent, "down").await;
    let _never = connect(&answering, "never-listed").await;
    for id in [&corp, &down] {
        let reply = app
            .call(
                Some(&admin),
                Method::POST,
                &format!("/api/v1/forge-connections/{id}/discoveries"),
                None,
            )
            .await;
        assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.text);
    }
    vectispire_server::forges::worker::drain(&app.state).await;
    // `acme/web` is a target, added by hand at its clone address: filed, whether imported or not.
    fixtures::repository(&app.db, "https://127.0.0.1/acme/web.git", "web")
        .await
        .expect("web");

    let reply = app.get(&admin, "/api/v1/scan-coverage/forges").await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    let forges = reply.body["forges"].as_array().expect("forges");
    assert_eq!(forges.len(), 3, "{}", reply.text);
    let named = |name: &str| {
        forges
            .iter()
            .find(|f| f["name"] == name)
            .unwrap_or_else(|| panic!("{name}"))
    };
    let corp = named("corp");
    assert_eq!(corp["status"], "complete", "{corp}");
    assert_eq!(corp["listed"], 3);
    assert_eq!(corp["listingStale"], false);
    let missing: Vec<&str> = corp["missing"]
        .as_array()
        .expect("missing")
        .iter()
        .map(|m| m["fullPath"].as_str().expect("path"))
        .collect();
    assert_eq!(missing, vec!["acme/api", "acme/legacy"]);

    // A forge that did not answer its listing says nothing about what is missing — absent, not empty.
    let down = named("down");
    assert_eq!(down["status"], "unknown", "{down}");
    assert_eq!(down["missing"], Value::Null);
    assert!(
        down["reason"].as_str().is_some_and(|r| !r.is_empty()),
        "{down}"
    );
    let never = named("never-listed");
    assert_eq!(never["status"], "unknown");
    assert_eq!(never["missing"], Value::Null);
    assert_eq!(never["discoveryId"], Value::Null);

    let reply = app.get(&admin, "/api/v1/scan-coverage/forges.csv").await;
    assert_eq!(reply.status, StatusCode::OK);
    let lines: Vec<&str> = reply.text.split("\r\n").filter(|l| !l.is_empty()).collect();
    // The header, two missing repositories, and one row for each unknown forge.
    assert_eq!(lines.len(), 1 + 2 + 2, "{}", reply.text);
    assert_eq!(
        lines.iter().filter(|l| l.contains(",unknown,")).count(),
        2,
        "{}",
        reply.text
    );

    // Imported later, a repository is no longer missing.
    fixtures::repository(&app.db, "https://127.0.0.1/acme/api.git", "api")
        .await
        .expect("api");
    let reply = app.get(&admin, "/api/v1/scan-coverage/forges").await;
    let corp = reply.body["forges"]
        .as_array()
        .expect("forges")
        .iter()
        .find(|f| f["name"] == "corp")
        .cloned()
        .expect("corp");
    assert_eq!(corp["missing"].as_array().map(Vec::len), Some(1), "{corp}");
}
