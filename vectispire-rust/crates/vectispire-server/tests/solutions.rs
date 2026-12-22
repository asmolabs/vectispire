//! Solutions and projects against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL) — Java's
//! `SolutionsRoutesTest`, `ProjectAggregatesRoutesTest` and `ProjectContainersRoutesTest` carried: the tree
//! and a project as each reader may see them (external contracts, a read key's), the components, and the
//! administration of both levels (the screen's). Fails without the URL: a suite that skips itself reports
//! green having checked nothing.

#![expect(clippy::expect_used, clippy::panic, clippy::too_many_lines)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::SocketAddr;
use tower::ServiceExt as _;
use vectispire_domain::role::Role;
use vectispire_kernel::instant::Instant;
use vectispire_server::clock::Clock;
use vectispire_server::{AppState, router};
use vectispire_storage::fixtures::{self, BacklogIssue, HistoryScan, OwnedKey, SourceFixture};
use vectispire_storage::{Database, settings, users};

const PASSWORD: &str = "a long enough passphrase";

fn now() -> Instant {
    Instant::utc(2026, 9, 1, 10, 0, 0).expect("instant")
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

    fn code(&self) -> &str {
        self.body["code"].as_str().unwrap_or("")
    }
}

impl App {
    async fn new(name: &str) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_solutions_{name}"))
            .await
            .expect("a fresh database");
        let state = AppState::new(db.clone(), Clock::fixed(now()), Vec::new()).expect("state");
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
        Reply {
            status,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }
    }

    async fn admin(&self, method: Method, path: &str, body: Option<Value>) -> Reply {
        self.call(method, path, Some(&self.admin), body).await
    }

    async fn tree(&self, token: &str) -> Value {
        let reply = self
            .call(Method::GET, "/api/v1/solutions", Some(token), None)
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        reply.body
    }

    async fn solution(&self, name: &str) -> i64 {
        let reply = self
            .admin(
                Method::POST,
                "/api/v1/solutions",
                Some(json!({"name": name})),
            )
            .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
        reply.body["id"].as_i64().expect("id")
    }

    async fn project(&self, solution: i64, name: &str) -> i64 {
        let reply = self
            .admin(
                Method::POST,
                &format!("/api/v1/solutions/{solution}/projects"),
                Some(json!({"name": name})),
            )
            .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
        reply.body["id"].as_i64().expect("id")
    }

    async fn repository(&self, url: &str, name: &str) -> i64 {
        fixtures::repository(&self.db, url, name)
            .await
            .expect("repository")
    }

    async fn file(&self, project: i64, repository: i64) {
        fixtures::file_in_project(&self.db, true, repository, project)
            .await
            .expect("filed");
    }

    async fn issue(
        &self,
        repository: Option<i64>,
        image: Option<i64>,
        severity: &str,
        triage: &str,
    ) {
        let fingerprint = format!("fp-{}", uuid::Uuid::new_v4());
        fixtures::backlog_issue(
            &self.db,
            &BacklogIssue {
                repository,
                container: image,
                fingerprint: &fingerprint,
                kind: "vulnerability",
                severity: Some(severity),
                identifier: "CVE-2026-0001",
                package_name: Some("lib"),
                file_path: None,
                owasp_category: None,
                kev: false,
                direct: None,
                epss: None,
                triage_status: triage,
                state: "open",
                first_seen_at: now(),
                last_seen_at: now(),
                resolved_at: None,
            },
        )
        .await
        .expect("issue");
    }

    async fn restrict(&self) {
        settings::put(&self.db, "target_visibility", "assigned")
            .await
            .expect("assigned");
    }

    async fn grant(&self, kind: &str, id: i64) {
        fixtures::grant(&self.db, Some(self.reader_id), None, kind, id)
            .await
            .expect("grant");
    }

    /// An integration key of the reader's, with `scopes`, restricted to `target` when given; its secret.
    async fn key(&self, name: &str, scopes: &str, target: Option<(&str, i64)>) -> String {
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
                owner: Some(self.reader_id),
                target,
                expires_at: None,
            },
            now(),
        )
        .await
        .expect("key");
        secret
    }

    /// The entries of `operation`, sorted: a fixed clock dates them all alike, and nothing else orders
    /// them.
    async fn audited(&self, operation: &str) -> Vec<(String, String)> {
        let mut entries = fixtures::pairs(
            &self.db,
            &format!("select resource_id, description from t_audit_log where operation_type = '{operation}'"),
        )
        .await
        .expect("audit");
        entries.sort();
        entries
    }

    async fn count(&self, sql: &str) -> i64 {
        fixtures::scalar(&self.db, sql).await.expect("count")
    }
}

fn solution_node(tree: &Value, id: i64) -> &Value {
    tree["solutions"]
        .as_array()
        .and_then(|all| all.iter().find(|s| s["id"] == id))
        .unwrap_or_else(|| panic!("solution {id} not in {tree}"))
}

fn project_node(tree: &Value, id: i64) -> &Value {
    tree["solutions"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|s| s["projects"].as_array().into_iter().flatten())
        .find(|p| p["id"] == id)
        .unwrap_or_else(|| panic!("project {id} not in {tree}"))
}

fn ids(nodes: &Value) -> Vec<i64> {
    nodes
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| n["id"].as_i64())
        .collect()
}

// ---- the tree --------------------------------------------------------------------------------------

#[tokio::test]
async fn an_administrator_sees_the_whole_tree_with_javas_fields_and_figures() {
    let app = App::new("whole").await;
    let empty = app.solution("empty").await;
    let filled = app.solution("Filled").await;
    let project = app.project(filled, "API").await;
    let filed = app
        .repository("https://example.invalid/filed.git", "filed")
        .await;
    let unfiled = app
        .repository("https://example.invalid/unfiled.git", "unfiled")
        .await;
    let image = fixtures::container(&app.db, "nginx", "1.27")
        .await
        .expect("image");
    app.file(project, filed).await;
    fixtures::file_in_project(&app.db, false, image, project)
        .await
        .expect("filed");
    app.issue(Some(filed), None, "critical", "under_review")
        .await;
    app.issue(Some(filed), None, "high", "affected").await;
    // Settled triage is left out of a figure of risk, like everywhere else.
    app.issue(Some(filed), None, "high", "not_affected").await;
    app.issue(None, Some(image), "medium", "under_review").await;
    app.issue(Some(unfiled), None, "low", "under_review").await;
    fixtures::history_scan(
        &app.db,
        &HistoryScan {
            repository: Some(filed),
            container: None,
            status: "completed",
            created_at: now(),
            sbom: None,
            examined_types: None,
            plugin_steps: None,
            version: None,
            detected_languages: Some("rust,Java"),
        },
    )
    .await
    .expect("scan");

    let tree = app.tree(&app.admin).await;
    // By name, case aside: "empty" before "Filled".
    assert_eq!(ids(&tree["solutions"]), vec![empty, filled]);
    let node = project_node(&tree, project);
    assert_eq!(
        node,
        &json!({
            "id": project, "solutionId": filled, "name": "API", "description": null,
            "createdAt": "2026-09-01T10:00:00Z", "partial": false, "checklistsVisible": true,
            "repositoryCount": 1,
            "openIssues": {"critical": 1, "high": 1, "medium": 1, "low": 0, "negligible": 0, "unknown": 0, "total": 3},
            "repositories": [{"id": filed, "name": "filed"}],
            "detectedLanguages": ["java", "rust"], "languagesUnknownFor": [],
            "containerCount": 1, "containers": [{"id": image, "name": "nginx:1.27"}]
        })
    );
    let solution = solution_node(&tree, filled);
    assert_eq!(solution["openIssues"]["total"], 3);
    assert_eq!(solution["partial"], false);
    assert_eq!(solution["containerCount"], 1);
    let keys: Vec<&str> = solution
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "id",
            "name",
            "description",
            "createdAt",
            "partial",
            "repositoryCount",
            "openIssues",
            "projects",
            "containerCount"
        ]
    );
    assert_eq!(solution_node(&tree, empty)["projects"], json!([]));
    assert_eq!(
        tree["unfiled"],
        json!({
            "repositoryCount": 1,
            "openIssues": {"critical": 0, "high": 0, "medium": 0, "low": 1, "negligible": 0, "unknown": 0, "total": 1},
            "repositories": [{"id": unfiled, "name": "unfiled"}],
            "containerCount": 0, "containers": []
        })
    );
}

#[tokio::test]
async fn each_reader_sees_what_its_grants_resolve_to_at_the_request() {
    let app = App::new("grants").await;
    app.restrict().await;
    let solution = app.solution("Shop").await;
    let web = app.project(solution, "Web").await;
    let api = app.project(solution, "Api").await;
    let empty = app.project(solution, "Empty").await;
    let before = app
        .repository("https://example.invalid/before.git", "before")
        .await;
    let other = app
        .repository("https://example.invalid/other.git", "other")
        .await;
    app.file(web, before).await;
    app.file(api, other).await;
    app.issue(Some(other), None, "high", "under_review").await;

    // No grant: no project, no solution.
    assert_eq!(app.tree(&app.reader).await["solutions"], json!([]));

    // A project grant shows every repository of it, one filed after the grant included, and an empty
    // granted project appears to its holder.
    app.grant("project", web).await;
    app.grant("project", empty).await;
    let after = app
        .repository("https://example.invalid/after.git", "after")
        .await;
    app.file(web, after).await;
    let tree = app.tree(&app.reader).await;
    let node = project_node(&tree, web);
    assert_eq!(ids(&node["repositories"]), vec![after, before]);
    assert_eq!(node["partial"], false);
    assert_eq!(node["checklistsVisible"], true);
    assert_eq!(project_node(&tree, empty)["repositoryCount"], 0);
    // Api shows nothing of this reader's; the solution holds its hidden repository.
    assert_eq!(
        ids(&solution_node(&tree, solution)["projects"]),
        vec![empty, web]
    );
    assert_eq!(solution_node(&tree, solution)["partial"], true);

    // A repository grant alone shows its project partially, says so, and counts only what it sees.
    let shared = app
        .repository("https://example.invalid/shared.git", "shared")
        .await;
    app.file(api, shared).await;
    app.grant("repository", shared).await;
    let tree = app.tree(&app.reader).await;
    let node = project_node(&tree, api);
    assert_eq!(node["partial"], true);
    assert_eq!(node["checklistsVisible"], false);
    assert_eq!(ids(&node["repositories"]), vec![shared]);
    assert_eq!(node["openIssues"]["total"], 0);
}

#[tokio::test]
async fn a_team_project_grant_works_like_one_held_directly() {
    let app = App::new("team").await;
    app.restrict().await;
    let project = app.project(app.solution("Team").await, "P").await;
    let repository = app
        .repository("https://example.invalid/team.git", "team")
        .await;
    app.file(project, repository).await;
    let team = fixtures::team(&app.db, "Backend", now())
        .await
        .expect("team");
    fixtures::member(&app.db, team, app.reader_id)
        .await
        .expect("member");
    fixtures::grant(&app.db, None, Some(team), "project", project)
        .await
        .expect("grant");
    let tree = app.tree(&app.reader).await;
    assert_eq!(
        ids(&project_node(&tree, project)["repositories"]),
        vec![repository]
    );
}

#[tokio::test]
async fn a_read_key_reads_the_tree_narrowed_to_its_restriction() {
    let app = App::new("keys").await;
    app.restrict().await;
    let solution = app.solution("Keys").await;
    let project = app.project(solution, "P").await;
    let granted = app.project(solution, "Granted").await;
    let repository = app
        .repository("https://example.invalid/key.git", "key")
        .await;
    app.file(project, repository).await;
    app.grant("repository", repository).await;
    app.grant("project", granted).await;

    let read = app.key("read", "read", None).await;
    let tree = app.tree(&read).await;
    assert_eq!(project_node(&tree, project)["checklistsVisible"], true);
    assert_eq!(project_node(&tree, granted)["repositoryCount"], 0);

    // Narrowed to the repository: its project, and no project through the account's grants — and never
    // the checklists, even of the project whose only repository it is.
    let narrowed = app
        .key("narrowed", "read", Some(("repository", repository)))
        .await;
    let tree = app.tree(&narrowed).await;
    assert_eq!(
        ids(&solution_node(&tree, solution)["projects"]),
        vec![project]
    );
    assert_eq!(project_node(&tree, project)["checklistsVisible"], false);

    // Without the read scope, the key is refused for that and nothing else.
    let scanning = app.key("scan", "scan", None).await;
    let refused = app
        .call(Method::GET, "/api/v1/solutions", Some(&scanning), None)
        .await;
    assert_eq!(
        (refused.status, refused.code(), refused.detail()),
        (
            StatusCode::FORBIDDEN,
            "credential-not-accepted",
            "This API key lacks the read scope."
        )
    );
    // The writes take no key at all.
    let write = app
        .call(
            Method::POST,
            "/api/v1/solutions",
            Some(&read),
            Some(json!({"name": "nope"})),
        )
        .await;
    assert_eq!(
        (write.status, write.code()),
        (StatusCode::FORBIDDEN, "credential-not-accepted")
    );
}

// ---- a project on its own ------------------------------------------------------------------------------

#[tokio::test]
async fn a_project_is_read_as_its_node_says_and_hidden_as_if_absent() {
    let app = App::new("one").await;
    app.restrict().await;
    let solution = app.solution("Payments").await;
    let project = app.project(solution, "Core").await;
    let seen = app
        .repository("https://example.invalid/seen.git", "seen")
        .await;
    let hidden = app
        .repository("https://example.invalid/hidden.git", "hidden")
        .await;
    app.file(project, seen).await;
    app.file(project, hidden).await;
    app.issue(Some(seen), None, "high", "under_review").await;
    app.issue(Some(hidden), None, "critical", "under_review")
        .await;

    let whole = app
        .admin(Method::GET, &format!("/api/v1/projects/{project}"), None)
        .await;
    assert_eq!(whole.status, StatusCode::OK, "{}", whole.body);
    assert_eq!(
        whole.body["solution"],
        json!({"id": solution, "name": "Payments"})
    );
    assert_eq!(whole.body["solutionId"], solution);
    assert_eq!(whole.body["openIssues"]["total"], 2);
    assert_eq!(whole.body["languagesUnknownFor"], json!([seen, hidden]));
    let tree = app.tree(&app.admin).await;
    let node = project_node(&tree, project).clone();
    let mut alone = whole.body.clone();
    alone.as_object_mut().expect("object").remove("solution");
    assert_eq!(
        alone, node,
        "a figure read here and in the tree cannot disagree"
    );

    // A project the reader sees nothing of is refused in the words of an absent one.
    let hidden_reply = app
        .call(
            Method::GET,
            &format!("/api/v1/projects/{project}"),
            Some(&app.reader),
            None,
        )
        .await;
    let absent = app
        .call(
            Method::GET,
            "/api/v1/projects/987654",
            Some(&app.reader),
            None,
        )
        .await;
    for reply in [&hidden_reply, &absent] {
        assert_eq!(
            (reply.status, reply.code(), reply.detail()),
            (StatusCode::NOT_FOUND, "not-found", "Project not found.")
        );
    }
    // One repository seen: the project, partially, with that repository's figures only.
    app.grant("repository", seen).await;
    let partial = app
        .call(
            Method::GET,
            &format!("/api/v1/projects/{project}"),
            Some(&app.reader),
            None,
        )
        .await;
    assert_eq!(partial.status, StatusCode::OK);
    assert_eq!(partial.body["partial"], true);
    assert_eq!(partial.body["checklistsVisible"], false);
    assert_eq!(partial.body["openIssues"]["total"], 1);
    assert_eq!(ids(&partial.body["repositories"]), vec![seen]);
    // Spring's conversion refusal, word for word.
    let malformed = app.admin(Method::GET, "/api/v1/projects/abc", None).await;
    assert_eq!(
        (malformed.status, malformed.detail()),
        (
            StatusCode::BAD_REQUEST,
            "Failed to convert 'id' with value: 'abc'"
        )
    );
    // A granted empty project is read by its holder; a read key reaches the route.
    let empty = app.project(solution, "Empty").await;
    app.grant("project", empty).await;
    let read = app.key("reader", "read", None).await;
    let granted = app
        .call(
            Method::GET,
            &format!("/api/v1/projects/{empty}"),
            Some(&read),
            None,
        )
        .await;
    assert_eq!(granted.status, StatusCode::OK, "{}", granted.body);
    assert_eq!(granted.body["checklistsVisible"], true);
}

#[tokio::test]
async fn a_projects_components_are_merged_over_what_the_caller_sees() {
    let app = App::new("components").await;
    app.restrict().await;
    let project = app.project(app.solution("Inv").await, "P").await;
    let seen = app.repository("https://example.invalid/a.git", "a").await;
    let hidden = app.repository("https://example.invalid/b.git", "b").await;
    let never = app.repository("https://example.invalid/c.git", "c").await;
    for repository in [seen, hidden, never] {
        app.file(project, repository).await;
    }
    let mut scans = Vec::new();
    for repository in [seen, hidden] {
        let scan = fixtures::history_scan(
            &app.db,
            &HistoryScan {
                repository: Some(repository),
                container: None,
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
        fixtures::execute(
            &app.db,
            &format!(
                "insert into t_component (scan_id, name, version, purl, type, origin)
                 values ({scan}, 'log4j-core', '2.14.1', 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', 'library', 'build')"
            ),
        )
        .await
        .expect("component");
        scans.push(scan);
    }
    app.grant("repository", seen).await;
    app.grant("repository", never).await;
    let reply = app
        .call(
            Method::GET,
            &format!("/api/v1/projects/{project}/components"),
            Some(&app.reader),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(
        reply.body,
        json!({
            "kind": "project", "id": project, "name": "P", "partial": true, "complete": false,
            "targets": [
                {"kind": "repository", "id": seen, "name": "a", "scanId": scans[0],
                 "scannedAt": "2026-09-01T10:00:00Z", "inventory": "listed", "componentCount": 1},
                {"kind": "repository", "id": never, "name": "c", "scanId": null, "scannedAt": null,
                 "inventory": "never_scanned", "componentCount": 0}
            ],
            "components": [
                {"name": "log4j-core", "version": "2.14.1",
                 "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "type": "library",
                 "targets": [{"kind": "repository", "id": seen, "name": "a"}], "sources": ["build"]}
            ]
        })
    );
    let other = app.project(app.solution("Other").await, "Q").await;
    let hidden_reply = app
        .call(
            Method::GET,
            &format!("/api/v1/projects/{other}/components"),
            Some(&app.reader),
            None,
        )
        .await;
    assert_eq!(
        (hidden_reply.status, hidden_reply.detail()),
        (StatusCode::NOT_FOUND, "Project not found.")
    );
}

// ---- administration --------------------------------------------------------------------------------

#[tokio::test]
async fn names_are_unique_case_aside_bounded_and_a_change_keeps_what_was_not_sent() {
    let app = App::new("names").await;
    let solution = app.solution("Dup").await;
    let taken = app
        .admin(
            Method::POST,
            "/api/v1/solutions",
            Some(json!({"name": "DUP"})),
        )
        .await;
    assert_eq!(
        (taken.status, taken.code(), taken.detail()),
        (
            StatusCode::CONFLICT,
            "solution-name-taken",
            "A solution named \"DUP\" already exists."
        )
    );
    let second = app.solution("Second").await;
    let renamed = app
        .admin(
            Method::PATCH,
            &format!("/api/v1/solutions/{second}"),
            Some(json!({"name": "dup"})),
        )
        .await;
    assert_eq!(
        (renamed.status, renamed.code()),
        (StatusCode::CONFLICT, "solution-name-taken")
    );
    // Its own name, case changed, is no conflict with itself.
    let own = app
        .admin(
            Method::PATCH,
            &format!("/api/v1/solutions/{solution}"),
            Some(json!({"name": "DUP", "description": " what it holds "})),
        )
        .await;
    assert_eq!(own.status, StatusCode::OK, "{}", own.body);
    assert_eq!(own.body["description"], "what it holds");
    let kept = app
        .admin(
            Method::PATCH,
            &format!("/api/v1/solutions/{solution}"),
            Some(json!({})),
        )
        .await;
    assert_eq!(
        (
            kept.body["name"].as_str(),
            kept.body["description"].as_str()
        ),
        (Some("DUP"), Some("what it holds"))
    );

    app.project(solution, "Same").await;
    let held = app
        .admin(
            Method::POST,
            &format!("/api/v1/solutions/{solution}/projects"),
            Some(json!({"name": "SAME"})),
        )
        .await;
    assert_eq!(
        (held.status, held.code(), held.detail()),
        (
            StatusCode::CONFLICT,
            "project-name-taken",
            "This solution already holds a project named \"SAME\"."
        )
    );
    let other = app.project(solution, "Other").await;
    let rename = app
        .admin(
            Method::PATCH,
            &format!("/api/v1/projects/{other}"),
            Some(json!({"name": "same"})),
        )
        .await;
    assert_eq!(
        (rename.status, rename.code(), rename.detail()),
        (
            StatusCode::CONFLICT,
            "project-name-taken",
            "This solution already holds a project named \"same\"."
        )
    );
    // Another solution may hold its own "Same".
    app.project(second, "Same").await;

    let long = app
        .admin(
            Method::POST,
            "/api/v1/solutions",
            Some(json!({"name": "s".repeat(101)})),
        )
        .await;
    assert_eq!(
        (long.status, long.detail()),
        (
            StatusCode::BAD_REQUEST,
            "A solution name is longer than 100 characters."
        )
    );
    let described = app
        .admin(
            Method::POST,
            &format!("/api/v1/solutions/{solution}/projects"),
            Some(json!({"name": "p", "description": "d".repeat(256)})),
        )
        .await;
    assert_eq!(
        (described.status, described.detail()),
        (
            StatusCode::BAD_REQUEST,
            "The description is longer than 255 characters."
        )
    );
    let blank = app
        .admin(
            Method::POST,
            "/api/v1/solutions",
            Some(json!({"name": "  "})),
        )
        .await;
    assert_eq!(
        (blank.status, blank.detail()),
        (StatusCode::BAD_REQUEST, "A solution name is required.")
    );

    // A rename keeps the description; a description change keeps the name.
    let described = app
        .admin(
            Method::PATCH,
            &format!("/api/v1/projects/{other}"),
            Some(json!({"description": "what it does"})),
        )
        .await;
    assert_eq!(described.body["name"], "Other");
    let renamed = app
        .admin(
            Method::PATCH,
            &format!("/api/v1/projects/{other}"),
            Some(json!({"name": "New"})),
        )
        .await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.body);
    assert_eq!(renamed.body["description"], "what it does");
    assert_eq!(renamed.body["solutionId"], solution);
    let cleared = app
        .admin(
            Method::PATCH,
            &format!("/api/v1/projects/{other}"),
            Some(json!({"description": ""})),
        )
        .await;
    assert_eq!(cleared.body["description"], Value::Null);

    assert_eq!(
        app.audited("SOLUTION_UPDATED").await,
        vec![
            (solution.to_string(), "Solution DUP updated".to_owned()),
            (
                solution.to_string(),
                "Solution Dup updated → DUP".to_owned()
            ),
            (solution.to_string(), "Solution created: Dup".to_owned()),
            (second.to_string(), "Solution created: Second".to_owned()),
        ]
    );
    let projects = app.audited("PROJECT_UPDATED").await;
    assert!(
        projects
            .iter()
            .any(|(_, description)| description == "Project created: DUP / Same")
    );
    assert!(projects.contains(&(other.to_string(), "Project Other updated → New".to_owned())));
}

#[tokio::test]
async fn a_solution_is_deleted_only_empty() {
    let app = App::new("delete_solution").await;
    let solution = app.solution("Full").await;
    let project = app.project(solution, "Kept").await;
    let refused = app
        .admin(
            Method::DELETE,
            &format!("/api/v1/solutions/{solution}"),
            None,
        )
        .await;
    assert_eq!(
        (refused.status, refused.code(), refused.detail()),
        (
            StatusCode::CONFLICT,
            "solution-not-empty",
            "The solution Full still holds 1 project(s). Move them to another solution or delete them first."
        )
    );
    assert_eq!(
        ids(&app.tree(&app.admin).await["solutions"]),
        vec![solution]
    );
    assert_eq!(
        app.admin(Method::DELETE, &format!("/api/v1/projects/{project}"), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        app.admin(
            Method::DELETE,
            &format!("/api/v1/solutions/{solution}"),
            None
        )
        .await
        .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(app.tree(&app.admin).await["solutions"], json!([]));
    let absent = app
        .admin(
            Method::DELETE,
            &format!("/api/v1/solutions/{solution}"),
            None,
        )
        .await;
    assert_eq!(
        (absent.status, absent.detail()),
        (StatusCode::NOT_FOUND, "Solution not found.")
    );
    let absent = app
        .admin(
            Method::POST,
            "/api/v1/solutions/987654/projects",
            Some(json!({"name": "P"})),
        )
        .await;
    assert_eq!(
        (absent.status, absent.detail()),
        (StatusCode::NOT_FOUND, "Solution not found.")
    );
    assert!(
        app.audited("SOLUTION_UPDATED")
            .await
            .contains(&(solution.to_string(), "Solution deleted: Full".to_owned()))
    );
}

#[tokio::test]
async fn deleting_a_project_detaches_its_targets_revokes_its_grants_and_drops_what_names_it() {
    let app = App::new("delete_project").await;
    let project = app.project(app.solution("Doomed").await, "Doomed").await;
    let survivor = app
        .repository("https://example.invalid/survivor.git", "survivor")
        .await;
    let image = fixtures::container(&app.db, "redis", "7")
        .await
        .expect("image");
    app.file(project, survivor).await;
    fixtures::file_in_project(&app.db, false, image, project)
        .await
        .expect("filed");
    app.issue(Some(survivor), None, "high", "under_review")
        .await;
    app.grant("project", project).await;
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_plugin_activation (plugin_id, project_id, activated_at, activated_by)
             values ('semgrep-extra', {project}, '2026-09-01 10:00:00', 'governor')"
        ),
    )
    .await
    .expect("activation");
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_report_plugin_activation (plugin_id, project_id, activated_at, activated_by)
             values ('report', {project}, '2026-09-01 10:00:00', 'governor')"
        ),
    )
    .await
    .expect("report activation");
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_checklist_contact (project_id, profile, account_id, linked_by, linked_at)
             values ({project}, 'owner', {}, 'admin', '2026-09-01 10:00:00')",
            app.reader_id
        ),
    )
    .await
    .expect("contact");
    fixtures::sarif_source(
        &app.db,
        &SourceFixture {
            slug: "team-ci",
            api_key_id: "44444444-4444-4444-8444-444444444444",
            project: Some(project),
            repository: None,
            tools: "semgrep",
            kinds: "sarif",
            enabled: true,
        },
        now(),
    )
    .await
    .expect("source");

    let deleted = app
        .admin(Method::DELETE, &format!("/api/v1/projects/{project}"), None)
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.body);
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_repository where id = {survivor} and project_id is null"
        ))
        .await,
        1,
        "back to no project, and still there"
    );
    assert_eq!(app.count("select count(*) from t_issue").await, 1);
    assert_eq!(
        ids(&app.tree(&app.admin).await["unfiled"]["repositories"]),
        vec![survivor]
    );
    for table in [
        "t_user_target",
        "t_plugin_activation",
        "t_report_plugin_activation",
        "t_checklist_contact",
        "t_sarif_source",
        "t_project",
    ] {
        assert_eq!(
            app.count(&format!("select count(*) from {table}")).await,
            0,
            "{table}"
        );
    }
    assert!(app.audited("PROJECT_UPDATED").await.contains(&(
        project.to_string(),
        "Project deleted: Doomed (1 repository(ies) and 1 image(s) returned to no project, 1 grant(s) revoked)"
            .to_owned()
    )));
    let again = app
        .admin(Method::DELETE, &format!("/api/v1/projects/{project}"), None)
        .await;
    assert_eq!(
        (again.status, again.detail()),
        (StatusCode::NOT_FOUND, "Project not found.")
    );
}

#[tokio::test]
async fn a_project_moves_with_everything_it_names_and_is_refused_in_words() {
    let app = App::new("move").await;
    app.restrict().await;
    let from = app.solution("From").await;
    let to = app.solution("To").await;
    let project = app.project(from, "Moving").await;
    app.project(to, "kept").await;
    let repository = app
        .repository("https://example.invalid/moving.git", "moving")
        .await;
    app.file(project, repository).await;
    app.grant("project", project).await;

    let moved = app
        .admin(
            Method::PATCH,
            &format!("/api/v1/projects/{project}"),
            Some(json!({"solutionId": to})),
        )
        .await;
    assert_eq!(moved.status, StatusCode::OK, "{}", moved.body);
    assert_eq!(
        (
            moved.body["solutionId"].as_i64(),
            moved.body["name"].as_str()
        ),
        (Some(to), Some("Moving"))
    );
    let tree = app.tree(&app.admin).await;
    assert_eq!(
        ids(&solution_node(&tree, from)["projects"]),
        Vec::<i64>::new()
    );
    assert!(ids(&solution_node(&tree, to)["projects"]).contains(&project));
    // The grant names the project, not the solution: its holder still sees it, under the other solution.
    let seen = app.tree(&app.reader).await;
    assert_eq!(ids(&seen["solutions"]), vec![to]);
    assert_eq!(
        ids(&project_node(&seen, project)["repositories"]),
        vec![repository]
    );
    assert!(app.audited("PROJECT_UPDATED").await.contains(&(
        project.to_string(),
        "Project Moving updated; moved from solution From to To (its repositories, images, grants and checklists follow it)"
            .to_owned()
    )));

    let absent = app
        .admin(
            Method::PATCH,
            &format!("/api/v1/projects/{project}"),
            Some(json!({"solutionId": 987_654})),
        )
        .await;
    assert_eq!(
        (absent.status, absent.detail()),
        (StatusCode::NOT_FOUND, "Solution not found.")
    );
    // A move into a solution holding the name, case aside — with a rename beside it, the name it would
    // carry there.
    let back = app.project(from, "Kept").await;
    for body in [
        json!({"solutionId": to}),
        json!({"solutionId": to, "name": "KEPT"}),
    ] {
        let refused = app
            .admin(
                Method::PATCH,
                &format!("/api/v1/projects/{back}"),
                Some(body),
            )
            .await;
        assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
        assert_eq!(refused.code(), "project-name-taken");
        assert!(
            refused
                .detail()
                .starts_with("The solution To already holds a project named")
        );
    }
    // Its own solution is the state it is in: answered, recorded as no move.
    let stay = app
        .admin(
            Method::PATCH,
            &format!("/api/v1/projects/{back}"),
            Some(json!({"solutionId": from})),
        )
        .await;
    assert_eq!(stay.status, StatusCode::OK);
    assert!(
        app.audited("PROJECT_UPDATED")
            .await
            .contains(&(back.to_string(), "Project Kept updated".to_owned()))
    );
    let absent = app
        .admin(
            Method::PATCH,
            "/api/v1/projects/987654",
            Some(json!({"name": "x"})),
        )
        .await;
    assert_eq!(
        (absent.status, absent.detail()),
        (StatusCode::NOT_FOUND, "Project not found.")
    );
}

#[tokio::test]
async fn a_reader_reads_the_tree_and_changes_nothing() {
    let app = App::new("readers").await;
    let solution = app.solution("Readonly").await;
    let project = app.project(solution, "P").await;
    let elsewhere = app.solution("Elsewhere").await;
    let reader = app.reader.clone();
    assert_eq!(
        app.call(Method::GET, "/api/v1/solutions", Some(&reader), None)
            .await
            .status,
        StatusCode::OK
    );
    for (method, path, body) in [
        (
            Method::POST,
            "/api/v1/solutions".to_owned(),
            Some(json!({"name": "nope"})),
        ),
        (
            Method::PATCH,
            format!("/api/v1/solutions/{solution}"),
            Some(json!({"name": "nope"})),
        ),
        (
            Method::DELETE,
            format!("/api/v1/solutions/{elsewhere}"),
            None,
        ),
        (
            Method::POST,
            format!("/api/v1/solutions/{solution}/projects"),
            Some(json!({"name": "nope"})),
        ),
        (
            Method::PATCH,
            format!("/api/v1/projects/{project}"),
            Some(json!({"solutionId": elsewhere})),
        ),
        (Method::DELETE, format!("/api/v1/projects/{project}"), None),
    ] {
        let refused = app.call(method.clone(), &path, Some(&reader), body).await;
        assert_eq!(
            (refused.status, refused.code()),
            (StatusCode::FORBIDDEN, "forbidden"),
            "{method} {path}"
        );
    }
    assert_eq!(app.count("select count(*) from t_solution").await, 2);
    assert_eq!(app.count("select count(*) from t_project").await, 1);
}
