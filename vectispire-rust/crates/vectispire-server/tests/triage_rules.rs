//! Standing triage rules against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL) — decision
//! 0050: proposing, the four-eyes answers on approval (the proposer 400, a role that approves nothing 403, an
//! approver the proposer administered 409), a scope the caller does not see answering 404 and never 403, the
//! rule settling the issues a scan creates and nothing else, its history entry without an actor, revocation
//! returning its issues to review, retirement leaving them, the lapse, and the exceptions register naming it.
//! Java's `TriageRuleServiceTest`, `TriageRulesRoutesTest` and `IssueSyncTriageRuleTest`, carried. Fails
//! without the URL: a suite that skips itself checks nothing.

#![expect(clippy::expect_used, clippy::too_many_lines)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use tower::ServiceExt as _;
use vectispire_domain::issue::{FindingType, Severity};
use vectispire_domain::observation::{Observation, ObservedFinding};
use vectispire_domain::role::Role;
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::ids::RepositoryId;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_server::clock::Clock;
use vectispire_server::{AppState, router};
use vectispire_storage::backlog;
use vectispire_storage::fixtures::{self, PendingScan};
use vectispire_storage::{Database, settings, users};

const PASSWORD: &str = "a long enough passphrase";

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

struct App {
    router: Router,
    db: Database,
}

impl App {
    async fn new(name: &str) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_rules_{name}"))
            .await
            .expect("a fresh database");
        settings::put(&db, "target_visibility", "assigned")
            .await
            .expect("visibility");
        let state = AppState::new(db.clone(), Clock::fixed(now()), Vec::new()).expect("state");
        let router =
            router(state, None).layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        Self { router, db }
    }

    async fn signed_in(&self, name: &str, role: Role) -> (i64, String) {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        let id = users::insert(&self.db, name, None, role, &hash, false, now())
            .await
            .expect("account");
        let (status, body) = self
            .call(
                Method::POST,
                "/api/v1/auth/login",
                None,
                Some(json!({"username": name, "password": PASSWORD})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        (id, body["token"].as_str().expect("token").to_owned())
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::USER_AGENT, "rules-test");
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

    async fn get(&self, token: &str, path: &str) -> (StatusCode, Value) {
        self.call(Method::GET, path, Some(token), None).await
    }

    async fn post(&self, token: &str, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        self.call(Method::POST, path, Some(token), body).await
    }

    async fn propose(&self, token: &str, body: Value) -> (StatusCode, Value) {
        self.post(token, "/api/v1/triage-rules", Some(body)).await
    }

    async fn gesture(&self, token: &str, rule: i64, verb: &str) -> (StatusCode, Value) {
        self.post(token, &format!("/api/v1/triage-rules/{rule}/{verb}"), None)
            .await
    }

    async fn repository(&self, url: &str) -> i64 {
        fixtures::repository(&self.db, url, "")
            .await
            .expect("repository")
    }

    /// A scan of `repository` that saw `findings`, folded as the agent's results would fold it.
    async fn scan(&self, repository: i64, findings: Vec<ObservedFinding>) -> i64 {
        let scan_id = fixtures::pending_scan(
            &self.db,
            &PendingScan {
                repository: Some(repository),
                container: None,
                required_label: None,
                created_at: now(),
                not_before: None,
            },
        )
        .await
        .expect("scan");
        let types = findings.iter().map(|f| f.kind).collect::<BTreeSet<_>>();
        let observation = Observation {
            scan_id,
            target: ScanTarget::Repository(RepositoryId(repository)),
            findings,
            scanned_types: types,
            scanned_tools: BTreeSet::new(),
            descriptions: BTreeMap::new(),
        };
        backlog::fold(&self.db, &observation, now())
            .await
            .expect("the fold");
        scan_id
    }

    /// `(id, triage status, rule id or -)` of every issue of `repository` naming `identifier`, by id.
    async fn issues(&self, repository: i64, identifier: &str) -> Vec<(i64, String, String)> {
        fixtures::pairs(
            &self.db,
            &format!(
                "select concat(id, ''), concat(triage_status, ' ', case when triage_rule_id is null then '-' else concat(triage_rule_id, '') end)
                   from t_issue where repo_id = {repository} and identifier = '{identifier}' order by id"
            ),
        )
        .await
        .expect("issues")
        .into_iter()
        .map(|(id, rest)| {
            let (status, rule) = rest.split_once(' ').expect("two words");
            (
                id.parse().expect("id"),
                status.to_owned(),
                rule.to_owned(),
            )
        })
        .collect()
    }

    /// Every `TRIAGE_RULE_*` audit entry: operation, author and sentence.
    async fn audited(&self) -> Vec<String> {
        fixtures::texts(
            &self.db,
            "select concat(operation_type, ' | ', coalesce(user_id, '-'), ' | ', description) from t_audit_log
              where operation_type like 'TRIAGE_RULE_%' order by `timestamp`, id",
        )
        .await
        .expect("audit")
    }

    async fn count(&self, sql: &str) -> i64 {
        fixtures::scalar(&self.db, sql).await.expect("count")
    }
}

fn secret(rule: &str, path: &str) -> ObservedFinding {
    ObservedFinding {
        kind: FindingType::Secret,
        source: "gitleaks".to_owned(),
        identifier: Some(rule.to_owned()),
        severity: Severity::High,
        package_name: None,
        package_version: None,
        purl: None,
        file_path: Some(path.to_owned()),
        line: None,
        direct_dependency: None,
        owasp_category: None,
        cwes: None,
        asvs_refs: None,
        epss_score: None,
        cvss_score: None,
        cvss_vector: None,
        fix_state: None,
        fix_versions: None,
        link: None,
        kev: false,
        description: None,
        tool: None,
        tool_name: None,
        tool_version: None,
        suppressed_in_source: None,
    }
}

fn vulnerability(identifier: &str, package: &str) -> ObservedFinding {
    ObservedFinding {
        kind: FindingType::Vulnerability,
        source: "grype".to_owned(),
        package_name: Some(package.to_owned()),
        package_version: Some("1.0.0".to_owned()),
        file_path: None,
        ..secret(identifier, "")
    }
}

fn cve_rule(repository: i64) -> Value {
    json!({"type": "vulnerability", "identifier": "CVE-2026-9", "path": "**", "status": "not_affected",
           "justification": "component_not_present", "comment": "Shaded out of the image.",
           "expiresAt": "2026-09-01T00:00:00Z", "repositoryId": repository})
}

#[tokio::test]
async fn four_eyes_on_approval_and_a_hidden_scope_answer_as_java_does() {
    let app = App::new("four_eyes").await;
    let (_, admin) = app.signed_in("admin", Role::Admin).await;
    let (dev_id, dev) = app.signed_in("dev", Role::Developer).await;
    let (champion_id, champion) = app.signed_in("champion", Role::SecurityChampion).await;
    let (_, auditor) = app.signed_in("auditor", Role::Auditor).await;
    let (_, outsider) = app.signed_in("outsider", Role::Developer).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    let hidden = app.repository("https://git.example.com/hidden.git").await;
    for account in [dev_id, champion_id] {
        fixtures::grant(&app.db, Some(account), None, "repository", repository)
            .await
            .expect("grant");
    }

    // A scope the caller does not see is absent: 404, as for one that does not exist.
    for target in [hidden, 999_999] {
        let (status, problem) = app.propose(&dev, cve_rule(target)).await;
        assert_eq!(
            (status, problem["detail"].as_str()),
            (StatusCode::NOT_FOUND, Some("Repository not found.")),
            "{problem}"
        );
    }
    // A reader that writes nothing never reaches the rule.
    let (status, _) = app.propose(&auditor, cve_rule(repository)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // What a rule may not say is refused before anything is written.
    let (status, problem) = app
        .propose(
            &dev,
            json!({"type": "vulnerability", "identifier": "CVE-1", "path": "**", "status": "fixed",
                   "comment": "x", "expiresAt": "2026-09-01T00:00:00Z", "repositoryId": repository}),
        )
        .await;
    assert_eq!(
        (status, problem["detail"].as_str()),
        (
            StatusCode::BAD_REQUEST,
            Some(
                "A rule cannot declare fixed: it cannot know that a finding not yet seen has been repaired."
            )
        )
    );
    assert_eq!(app.count("select count(*) from t_triage_rule").await, 0);

    // Four-eyes is on: the developer's rule waits for a second person.
    let (status, rule) = app.propose(&dev, cve_rule(repository)).await;
    assert_eq!(status, StatusCode::OK, "{rule}");
    assert_eq!(rule["state"], "pending_approval");
    assert_eq!(rule["proposedBy"], "dev");
    assert_eq!(rule["approvedBy"], Value::Null);
    let id = rule["id"].as_i64().expect("id");

    // Hidden from whoever does not see its scope: 404 on every route, never 403.
    for path in [
        format!("/api/v1/triage-rules/{id}"),
        format!("/api/v1/triage-rules/{id}/matches"),
    ] {
        let (status, _) = app.get(&outsider, &path).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
    let (status, problem) = app.gesture(&outsider, id, "refuse").await;
    assert_eq!(
        (status, problem["detail"].as_str()),
        (StatusCode::NOT_FOUND, Some("Triage rule not found.")),
    );
    let (status, listed) = app.get(&outsider, "/api/v1/triage-rules").await;
    assert_eq!((status, listed), (StatusCode::OK, json!([])));
    let (status, listed) = app
        .get(&dev, "/api/v1/triage-rules?state=pending_approval")
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed.as_array().map(Vec::len), Some(1));
    let (status, _) = app.get(&dev, "/api/v1/triage-rules?state=asleep").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A role that approves nothing: 403, whoever proposed.
    let (status, _) = app.gesture(&dev, id, "approve").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // An approver the proposer created a week ago is no second pair of eyes.
    fixtures::account_gesture(
        &app.db,
        champion_id,
        dev_id,
        "created",
        now() - Duration::days(7),
    )
    .await
    .expect("gesture");
    let (status, problem) = app.gesture(&champion, id, "approve").await;
    assert_eq!(
        (status, problem["code"].as_str()),
        (StatusCode::CONFLICT, Some("approver-not-independent")),
        "{problem}"
    );
    settings::put(&app.db, "four_eyes_independence_days", "5")
        .await
        .expect("window");

    // Granted by a second person: active, and named.
    let (status, approved) = app.gesture(&champion, id, "approve").await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert_eq!(approved["state"], "active");
    assert_eq!(approved["approvedBy"], "champion");
    assert_eq!(approved["approvedAt"], "2026-06-01T12:00:00Z");
    // Approved once: a second approval finds it in the wrong state.
    let (status, problem) = app.gesture(&admin, id, "approve").await;
    assert_eq!(
        (status, problem["code"].as_str()),
        (StatusCode::CONFLICT, Some("triage-rule-state"))
    );

    // The proposer cannot approve their own rule, whatever their role.
    let (status, own) = app
        .propose(
            &admin,
            json!({"type": "secret", "identifier": "generic-api-key", "path": "src/test/**",
                   "status": "not_affected", "justification": "component_not_present", "comment": "Fixtures.",
                   "expiresAt": "2026-08-01T00:00:00Z", "repositoryId": repository}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{own}");
    // A secret rule always takes two people, whoever proposes and whatever the setting.
    assert_eq!(own["state"], "pending_approval");
    let own_id = own["id"].as_i64().expect("id");
    let (status, problem) = app.gesture(&admin, own_id, "approve").await;
    assert_eq!(
        (status, problem["detail"].as_str()),
        (
            StatusCode::BAD_REQUEST,
            Some(
                "Four-eyes approval: this rule was proposed by admin, so it has to be approved by somebody else."
            )
        )
    );
    // Its proposer may withdraw it; nobody else who approves nothing may.
    let (status, _) = app.gesture(&dev, own_id, "refuse").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, refused) = app.gesture(&admin, own_id, "refuse").await;
    assert_eq!(status, StatusCode::OK, "{refused}");
    assert_eq!(refused["state"], "refused");
    assert_eq!(refused["endedBy"], "admin");

    assert_eq!(
        app.audited().await,
        vec![
            format!(
                "TRIAGE_RULE_PROPOSED | dev | Standing triage rule {id} proposed: on repository {repository}, vulnerability CVE-2026-9 at ** -> not_affected (component_not_present), review on 2026-09-01 — waiting for a second person"
            ),
            format!(
                "TRIAGE_RULE_APPROVED | champion | Standing triage rule {id} approved as proposed by dev: on repository {repository}, vulnerability CVE-2026-9 at ** -> not_affected (component_not_present), review on 2026-09-01"
            ),
            format!(
                "TRIAGE_RULE_PROPOSED | admin | Standing triage rule {own_id} proposed: on repository {repository}, secret generic-api-key at src/test/** -> not_affected (component_not_present), review on 2026-08-01 — waiting for a second person"
            ),
            format!(
                "TRIAGE_RULE_REFUSED | admin | Standing triage rule {own_id} refused: on repository {repository}, secret generic-api-key at src/test/** -> not_affected (component_not_present), review on 2026-08-01"
            ),
        ]
    );
}

/// `four_eyes_champion_approves` on standing rules: a rule is an exception standing for every issue it will
/// settle, so a champion held to developers' requests approves a developer's rule and no peer's — 409
/// `approver-out-of-scope`, the rule still waiting, the queue naming it beforehand — and an administrator
/// approves it. The refused approval satisfies every other condition: another person, no gesture between the
/// two accounts, a review date ahead, a scope the champion sees.
#[tokio::test]
async fn a_champion_held_to_developers_requests_approves_no_peer_s_rule() {
    let app = App::new("champion_scope").await;
    let (_, admin) = app.signed_in("admin", Role::Admin).await;
    let (dev_id, dev) = app.signed_in("dev", Role::Developer).await;
    let (champion_id, champion) = app.signed_in("champion", Role::SecurityChampion).await;
    let (peer_id, peer) = app.signed_in("peer", Role::SecurityChampion).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    for account in [dev_id, champion_id, peer_id] {
        fixtures::grant(&app.db, Some(account), None, "repository", repository)
            .await
            .expect("grant");
    }
    let rule_for = |identifier: &str| {
        let mut rule = cve_rule(repository);
        rule["identifier"] = json!(identifier);
        rule
    };
    let waiting = |rule: Value| {
        assert_eq!(rule["state"], "pending_approval", "{rule}");
        rule["id"].as_i64().expect("id")
    };

    // No row: a peer's rule is the champion's to approve, as before the setting existed.
    let before = waiting(app.propose(&peer, rule_for("CVE-2026-1")).await.1);
    let (status, pending) = app.get(&champion, "/api/v1/exceptions/pending").await;
    assert_eq!(
        (status, &pending["reservedRules"]),
        (StatusCode::OK, &json!([])),
        "{pending}"
    );
    let (status, approved) = app.gesture(&champion, before, "approve").await;
    assert_eq!(
        (status, approved["state"].as_str()),
        (StatusCode::OK, Some("active")),
        "{approved}"
    );

    settings::put(&app.db, "four_eyes_champion_approves", "developers_only")
        .await
        .expect("scope");
    let by_dev = waiting(app.propose(&dev, rule_for("CVE-2026-2")).await.1);
    let by_peer = waiting(app.propose(&peer, rule_for("CVE-2026-3")).await.1);

    // Named beforehand, to the champion alone.
    let (_, pending) = app.get(&champion, "/api/v1/exceptions/pending").await;
    assert_eq!(
        pending["rules"].as_array().map(Vec::len),
        Some(2),
        "{pending}"
    );
    assert_eq!(pending["reservedRules"], json!([by_peer]), "{pending}");
    let (_, pending) = app.get(&admin, "/api/v1/exceptions/pending").await;
    assert_eq!(pending["reservedRules"], json!([]), "{pending}");

    let (status, problem) = app.gesture(&champion, by_peer, "approve").await;
    assert_eq!(
        (status, problem["code"].as_str()),
        (StatusCode::CONFLICT, Some("approver-out-of-scope")),
        "{problem}"
    );
    assert!(
        problem["detail"]
            .as_str()
            .is_some_and(|d| d.contains("asked by peer, whose account is not a developer's")),
        "{problem}"
    );
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_triage_rule where id = {by_peer} and state = 'pending_approval' and approved_by is null"
        ))
        .await,
        1
    );
    // The developer's rule, and the peer's by somebody above.
    let (status, approved) = app.gesture(&champion, by_dev, "approve").await;
    assert_eq!(
        (status, approved["approvedBy"].as_str()),
        (StatusCode::OK, Some("champion")),
        "{approved}"
    );
    let (status, approved) = app.gesture(&admin, by_peer, "approve").await;
    assert_eq!(
        (status, approved["approvedBy"].as_str()),
        (StatusCode::OK, Some("admin")),
        "{approved}"
    );

    // A proposer whose account is gone is nobody's developer; turning the rule down stays the champion's.
    let (gone_id, gone) = app.signed_in("gone", Role::Developer).await;
    fixtures::grant(&app.db, Some(gone_id), None, "repository", repository)
        .await
        .expect("grant");
    let by_gone = waiting(app.propose(&gone, rule_for("CVE-2026-4")).await.1);
    fixtures::execute(&app.db, "delete from t_user where username = 'gone'")
        .await
        .expect("deleted");
    let (status, problem) = app.gesture(&champion, by_gone, "approve").await;
    assert_eq!(
        (status, problem["code"].as_str()),
        (StatusCode::CONFLICT, Some("approver-out-of-scope")),
        "{problem}"
    );
    assert!(
        problem["detail"]
            .as_str()
            .is_some_and(|d| d.contains("which is no account today")),
        "{problem}"
    );
    let (status, refused) = app.gesture(&champion, by_gone, "refuse").await;
    assert_eq!(
        (status, refused["state"].as_str()),
        (StatusCode::OK, Some("refused")),
        "{refused}"
    );

    // Endorsing: a rule is an exception granted ahead, so no champion approves one — a developer's included —
    // and the queue says so beforehand; the administrator approves it.
    settings::put(
        &app.db,
        "four_eyes_champion_approves",
        "developers_endorsed",
    )
    .await
    .expect("scope");
    let by_dev = waiting(app.propose(&dev, rule_for("CVE-2026-6")).await.1);
    let (_, pending) = app.get(&champion, "/api/v1/exceptions/pending").await;
    assert_eq!(pending["reservedRules"], json!([by_dev]), "{pending}");
    assert_eq!(pending["endorses"], true, "{pending}");
    let (status, problem) = app.gesture(&champion, by_dev, "approve").await;
    assert_eq!(
        (status, problem["code"].as_str()),
        (StatusCode::CONFLICT, Some("approver-out-of-scope")),
        "{problem}"
    );
    assert!(
        problem["detail"]
            .as_str()
            .is_some_and(|d| d.starts_with("Four-eyes approval: a security champion endorses")),
        "{problem}"
    );
    let (status, approved) = app.gesture(&admin, by_dev, "approve").await;
    assert_eq!(
        (status, approved["approvedBy"].as_str()),
        (StatusCode::OK, Some("admin")),
        "{approved}"
    );
}

#[tokio::test]
async fn an_active_rule_settles_the_issues_a_scan_creates_and_nothing_else() {
    let app = App::new("apply").await;
    let (_, admin) = app.signed_in("admin", Role::Admin).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    let neighbour = app.repository("https://git.example.com/b.git").await;

    // An issue that exists before the rule keeps its triage: a rule decides only what is new.
    app.scan(repository, vec![vulnerability("CVE-2026-9", "old")])
        .await;
    // Four-eyes off and an administrator: still a proposal — a standing acceptance of risk always waits for
    // a second person (lot I §4); the setting governs `fixed` alone.
    settings::put(&app.db, "triage_four_eyes_required", "false")
        .await
        .expect("off");
    let (status, rule) = app.propose(&admin, cve_rule(repository)).await;
    assert_eq!(status, StatusCode::OK, "{rule}");
    assert_eq!(rule["state"], "pending_approval");
    assert_eq!(rule["approvedBy"], Value::Null);
    assert_eq!(rule["approval"], Value::Null);
    let id = rule["id"].as_i64().expect("id");
    let (status, problem) = app.gesture(&admin, id, "approve").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
    let (champion_id, champion) = app.signed_in("champion", Role::SecurityChampion).await;
    fixtures::grant(&app.db, Some(champion_id), None, "repository", repository)
        .await
        .expect("grant");
    let (status, rule) = app.gesture(&champion, id, "approve").await;
    assert_eq!(status, StatusCode::OK, "{rule}");
    assert_eq!(rule["state"], "active");
    assert_eq!(rule["approvedBy"], "champion");
    assert_eq!(rule["approval"], "four_eyes");

    // The existing issue is among the matches, to settle by hand if anybody wants to.
    let (status, matches) = app
        .get(&admin, &format!("/api/v1/triage-rules/{id}/matches"))
        .await;
    assert_eq!(status, StatusCode::OK, "{matches}");
    assert_eq!(matches["ruleId"], id);
    assert_eq!(matches["truncated"], false);
    assert_eq!(matches["issues"].as_array().map(Vec::len), Some(1));

    let scan = app
        .scan(
            repository,
            vec![
                vulnerability("CVE-2026-9", "old"),
                vulnerability("CVE-2026-9", "fresh"),
                vulnerability("CVE-2026-1", "other"),
            ],
        )
        .await;
    app.scan(neighbour, vec![vulnerability("CVE-2026-9", "fresh")])
        .await;
    let ruled = app.issues(repository, "CVE-2026-9").await;
    assert_eq!(ruled.len(), 2);
    assert_eq!(
        (ruled[0].1.as_str(), ruled[0].2.as_str()),
        ("under_review", "-")
    );
    assert_eq!(
        (ruled[1].1.as_str(), ruled[1].2.clone()),
        ("not_affected", id.to_string())
    );
    // Another identifier, and another repository, are outside the rule.
    assert_eq!(
        app.issues(repository, "CVE-2026-1").await[0].1,
        "under_review"
    );
    assert_eq!(
        app.issues(neighbour, "CVE-2026-9").await[0].1,
        "under_review"
    );

    // The issue names its rule, and its history says nobody looked: no actor, origin `rule`.
    let fresh = ruled[1].0;
    let (status, detail) = app.get(&admin, &format!("/api/v1/issues/{fresh}")).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["triageRuleId"], id);
    assert_eq!(detail["triageExpiresAt"], "2026-09-01T00:00:00Z");
    assert_eq!(detail["decisions"][0]["origin"], "rule");
    assert_eq!(detail["decisions"][0]["actor"], Value::Null);
    assert_eq!(detail["decisions"][0]["ruleId"], id);
    assert_eq!(detail["decisions"][0]["scanId"], scan);
    // One audit entry per scan and rule, through the outbox.
    assert_eq!(
        app.count("select count(*) from t_outbox_message where message_type = 'triage_rule_audit'")
            .await,
        1
    );

    // The register lists the rule as one exception, and the issue naming it.
    let (status, register) = app.get(&admin, "/api/v1/exceptions").await;
    assert_eq!(status, StatusCode::OK, "{register}");
    assert_eq!(register["rules"][0]["ruleId"], id);
    assert_eq!(register["rules"][0]["issues"], 1);
    assert_eq!(register["rules"][0]["decision"], "not_affected");
    let entry = register["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .find(|entry| entry["issueId"] == fresh)
        .expect("the ruled issue listed");
    assert_eq!(entry["ruleId"], id);
    // A later page sends no rule: it would list them again.
    let (status, later) = app.get(&admin, "/api/v1/exceptions?limit=1&offset=1").await;
    assert_eq!(status, StatusCode::OK, "{later}");
    assert_eq!(later["rules"], json!([]));

    // Retired: nothing new is settled, and what it settled keeps its decision.
    let (status, retired) = app.gesture(&admin, id, "retire").await;
    assert_eq!(
        (status, retired["state"].as_str()),
        (StatusCode::OK, Some("retired"))
    );
    app.scan(
        repository,
        vec![
            vulnerability("CVE-2026-9", "old"),
            vulnerability("CVE-2026-9", "fresh"),
            vulnerability("CVE-2026-9", "newest"),
        ],
    )
    .await;
    let after = app.issues(repository, "CVE-2026-9").await;
    assert_eq!(
        after.iter().map(|i| i.1.as_str()).collect::<Vec<_>>(),
        vec!["under_review", "not_affected", "under_review"]
    );
    // Still an exception while an issue carries its decision.
    let (_, register) = app.get(&admin, "/api/v1/exceptions").await;
    assert_eq!(register["rules"][0]["state"], "retired");

    // Revoked: every issue still carrying its decision goes back under review, with an entry naming it.
    let (status, revoked) = app.gesture(&admin, id, "revoke").await;
    assert_eq!(
        (status, revoked["state"].as_str()),
        (StatusCode::OK, Some("revoked"))
    );
    assert_eq!(
        app.issues(repository, "CVE-2026-9").await[1],
        (fresh, "under_review".to_owned(), "-".to_owned())
    );
    let (_, detail) = app.get(&admin, &format!("/api/v1/issues/{fresh}")).await;
    let last = detail["decisions"]
        .as_array()
        .and_then(|d| d.last())
        .cloned()
        .expect("an entry");
    assert_eq!(
        (
            last["origin"].as_str(),
            last["actor"].as_str(),
            &last["ruleId"]
        ),
        (Some("review"), Some("admin"), &json!(id))
    );
    let (_, register) = app.get(&admin, "/api/v1/exceptions").await;
    assert_eq!(register["rules"], json!([]));
    // Revoked once: nothing left to revoke.
    let (status, problem) = app.gesture(&admin, id, "revoke").await;
    assert_eq!(
        (status, problem["code"].as_str()),
        (StatusCode::CONFLICT, Some("triage-rule-state"))
    );
    let operations: Vec<String> = app
        .audited()
        .await
        .iter()
        .map(|line| line.split(" | ").next().expect("operation").to_owned())
        .collect();
    assert_eq!(
        operations,
        vec![
            "TRIAGE_RULE_PROPOSED",
            "TRIAGE_RULE_APPROVED",
            "TRIAGE_RULE_RETIRED",
            "TRIAGE_RULE_REVOKED"
        ]
    );
    assert!(
        app.audited().await[3].contains("; 1 issue back under review:"),
        "{:?}",
        app.audited().await
    );
}

#[tokio::test]
async fn a_secret_rule_settles_only_its_directory_and_the_leak_names_it() {
    let app = App::new("secret").await;
    let (_, admin) = app.signed_in("admin", Role::Admin).await;
    let (champion_id, champion) = app.signed_in("champion", Role::SecurityChampion).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    fixtures::grant(&app.db, Some(champion_id), None, "repository", repository)
        .await
        .expect("grant");
    let (status, rule) = app
        .propose(
            &admin,
            json!({"type": "secret", "identifier": "generic-api-key", "path": "src/test/**",
                   "status": "not_affected", "justification": "component_not_present", "comment": "Fixtures.",
                   "expiresAt": "2026-08-01T00:00:00Z", "repositoryId": repository}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rule}");
    let id = rule["id"].as_i64().expect("id");
    // A secret rule reviewed beyond ninety days is refused.
    let (status, _) = app
        .propose(
            &admin,
            json!({"type": "secret", "identifier": "generic-api-key", "path": "src/test/**",
                   "status": "not_affected", "justification": "component_not_present", "comment": "Fixtures.",
                   "expiresAt": "2026-12-01T00:00:00Z", "repositoryId": repository}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Waiting, it settles nothing.
    app.scan(
        repository,
        vec![secret("generic-api-key", "src/test/a.env")],
    )
    .await;
    assert_eq!(
        app.issues(repository, "generic-api-key").await[0].1,
        "under_review"
    );
    let (status, _) = app.gesture(&champion, id, "approve").await;
    assert_eq!(status, StatusCode::OK);
    app.scan(
        repository,
        vec![
            secret("generic-api-key", "src/test/a.env"),
            secret("generic-api-key", "src/test/b.env"),
            secret("generic-api-key", "src/main/c.env"),
        ],
    )
    .await;
    assert_eq!(
        app.issues(repository, "generic-api-key")
            .await
            .iter()
            .map(|i| i.1.as_str())
            .collect::<Vec<_>>(),
        vec!["under_review", "not_affected", "under_review"]
    );
}

#[tokio::test]
async fn a_rule_past_its_date_lapses_and_can_no_longer_be_approved() {
    let app = App::new("lapse").await;
    let (_, dev) = app.signed_in("dev", Role::Admin).await;
    let (champion_id, champion) = app.signed_in("champion", Role::SecurityChampion).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    fixtures::grant(&app.db, Some(champion_id), None, "repository", repository)
        .await
        .expect("grant");
    let (status, rule) = app
        .propose(
            &dev,
            json!({"type": "secret", "identifier": "jwt", "path": "fixtures/**", "status": "will_not_fix",
                   "comment": "Test tokens.", "expiresAt": "2026-06-10T00:00:00Z", "repositoryId": repository}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rule}");
    let id = rule["id"].as_i64().expect("id");
    fixtures::execute(
        &app.db,
        &format!("update t_triage_rule set expires_at = '2026-06-01 11:00:00' where id = {id}"),
    )
    .await
    .expect("past");
    let (status, problem) = app.gesture(&champion, id, "approve").await;
    assert_eq!(
        (status, problem["code"].as_str()),
        (StatusCode::CONFLICT, Some("triage-rule-state"))
    );
    let lapsed = vectispire_storage::triage_rules::lapse_due(&app.db, now(), |_| Vec::new())
        .await
        .expect("lapse");
    assert_eq!(lapsed.len(), 1);
    let (_, read) = app.get(&dev, &format!("/api/v1/triage-rules/{id}")).await;
    assert_eq!(read["state"], "lapsed");
    assert_eq!(read["endedBy"], Value::Null);
    assert_eq!(read["endedReason"], "Its review date passed.");
    // Run again, it finds nothing more.
    assert!(
        vectispire_storage::triage_rules::lapse_due(&app.db, now(), |_| Vec::new())
            .await
            .expect("lapse")
            .is_empty()
    );
}

/// The list is narrowed in the statement (A-9), and it lists exactly the rules each reader may read one by
/// one: a rule over a repository to who sees the repository; a rule over a project to who holds the project,
/// or sees one target filed in it — a repository or an image — and to nobody else.
#[tokio::test]
async fn the_list_shows_each_reader_the_rules_whose_scope_it_sees() {
    let app = App::new("listed").await;
    let (_, admin) = app.signed_in("admin", Role::Admin).await;
    let filed = app.repository("https://git.example.com/filed.git").await;
    let apart = app.repository("https://git.example.com/apart.git").await;
    let image = fixtures::container(&app.db, "registry.example.com/app", "1.0")
        .await
        .expect("image");
    let project = fixtures::project(&app.db, "payments", now())
        .await
        .expect("project");
    fixtures::file_in_project(&app.db, true, filed, project)
        .await
        .expect("filed");
    fixtures::file_in_project(&app.db, false, image, project)
        .await
        .expect("filed");

    let mut rule_over = Vec::new();
    for scope in [
        json!({"repositoryId": filed}),
        json!({"projectId": project}),
        json!({"repositoryId": apart}),
    ] {
        let mut body = cve_rule(0);
        let fields = body.as_object_mut().expect("object");
        fields.remove("repositoryId");
        fields.extend(scope.as_object().expect("object").clone());
        let (status, rule) = app.propose(&admin, body).await;
        assert_eq!(status, StatusCode::OK, "{rule}");
        rule_over.push(rule["id"].as_i64().expect("id"));
    }
    let [on_filed, on_project, on_apart] = rule_over[..] else {
        panic!("three rules");
    };

    // Newest first, for each reader: who it is, what it is granted (a kind and an id), what it lists.
    type Reader<'a> = (&'a str, Option<(&'a str, i64)>, Vec<i64>);
    let readers: [Reader<'_>; 5] = [
        (
            "sees-filed",
            Some(("repository", filed)),
            vec![on_project, on_filed],
        ),
        ("sees-image", Some(("container", image)), vec![on_project]),
        // A project granted as such shows its rule, and the targets filed in it with theirs.
        (
            "holds-project",
            Some(("project", project)),
            vec![on_project, on_filed],
        ),
        ("sees-apart", Some(("repository", apart)), vec![on_apart]),
        ("sees-nothing", None, vec![]),
    ];
    for (name, grant, expected) in readers {
        let (id, token) = app.signed_in(name, Role::Developer).await;
        if let Some((kind, target)) = grant {
            fixtures::grant(&app.db, Some(id), None, kind, target)
                .await
                .expect("grant");
        }
        let (status, listed) = app.get(&token, "/api/v1/triage-rules").await;
        assert_eq!(status, StatusCode::OK, "{name}");
        let ids: Vec<i64> = listed
            .as_array()
            .expect("a list")
            .iter()
            .map(|rule| rule["id"].as_i64().expect("id"))
            .collect();
        assert_eq!(ids, expected, "{name}");
        // The list and the single read agree, rule by rule: what is not listed is a 404.
        for rule in [on_filed, on_project, on_apart] {
            let (status, _) = app
                .get(&token, &format!("/api/v1/triage-rules/{rule}"))
                .await;
            let listed = if expected.contains(&rule) {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            };
            assert_eq!(status, listed, "{name}, rule {rule}");
        }
        // The state is part of the same statement: narrowed by both, never by one.
        let (_, waiting) = app
            .get(&token, "/api/v1/triage-rules?state=pending_approval")
            .await;
        assert_eq!(
            waiting.as_array().map(Vec::len),
            Some(expected.len()),
            "{name}"
        );
        let (_, active) = app.get(&token, "/api/v1/triage-rules?state=active").await;
        assert_eq!(active, json!([]), "{name}");
    }

    // A reader of everything lists every rule, in one state or all.
    let (_, every) = app.get(&admin, "/api/v1/triage-rules").await;
    assert_eq!(every.as_array().map(Vec::len), Some(3));
    let (_, refused) = app.get(&admin, "/api/v1/triage-rules?state=refused").await;
    assert_eq!(refused, json!([]));
}
