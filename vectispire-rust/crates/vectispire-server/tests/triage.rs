//! Triage against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL): one decision and the
//! same decision on several, each refusal on the guard it names — 401 without a session, 403 for a role
//! that causes nothing, 404 for an issue outside the caller's estate, 400 for a decision VEX refuses,
//! 409 for a write over an issue somebody changed meanwhile and for the four-eyes answers — the history
//! row, the audit entry and its SOC signal, and the expiry the maintenance tick runs. Java's
//! `IssueTriageServiceTest`, `IssuesTriageRoutesTest`, `FourEyesApprovalTest`, `TriageExpiryTaskTest`
//! and `IssueRevisionTest`, carried. Fails without the URL: a suite that skips itself checks nothing.

#![expect(clippy::expect_used, clippy::too_many_lines)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::SocketAddr;
use tower::ServiceExt as _;
use vectispire_domain::role::Role;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_server::clock::Clock;
use vectispire_server::{AppState, router};
use vectispire_storage::fixtures::{self, BacklogIssue};
use vectispire_storage::{Database, settings, users};

const PASSWORD: &str = "a long enough passphrase";

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

struct App {
    router: Router,
    db: Database,
    state: AppState,
}

impl App {
    async fn new(name: &str) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_triage_{name}"))
            .await
            .expect("a fresh database");
        // A partitioned estate, as a new installation is seeded: an account sees what it was granted.
        settings::put(&db, "target_visibility", "assigned")
            .await
            .expect("visibility");
        let state = AppState::new(db.clone(), Clock::fixed(now()), Vec::new()).expect("state");
        let router = router(state.clone(), None)
            .layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        Self { router, db, state }
    }

    async fn account(&self, name: &str, role: Role) -> i64 {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        users::insert(&self.db, name, None, role, &hash, false, now())
            .await
            .expect("account")
    }

    /// An account of `role`, signed in; its id and its token.
    async fn signed_in(&self, name: &str, role: Role) -> (i64, String) {
        let id = self.account(name, role).await;
        (id, self.login(name).await)
    }

    async fn login(&self, name: &str) -> String {
        let (status, body) = self
            .call(
                Method::POST,
                "/api/v1/auth/login",
                None,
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
            .header(header::USER_AGENT, "triage-test");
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

    async fn triage(&self, token: &str, id: i64, body: Value) -> (StatusCode, Value) {
        self.call(
            Method::POST,
            &format!("/api/v1/issues/{id}/triage"),
            Some(token),
            Some(body),
        )
        .await
    }

    async fn bulk(&self, token: &str, body: Value) -> (StatusCode, Value) {
        self.call(
            Method::POST,
            "/api/v1/issues/triage",
            Some(token),
            Some(body),
        )
        .await
    }

    async fn detail(&self, token: &str, id: i64) -> Value {
        let (status, body) = self
            .call(
                Method::GET,
                &format!("/api/v1/issues/{id}"),
                Some(token),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn repository(&self, url: &str) -> i64 {
        fixtures::repository(&self.db, url, "")
            .await
            .expect("repository")
    }

    /// An open, untriaged vulnerability on `repository`.
    async fn issue(&self, repository: i64, fingerprint: &str) -> i64 {
        fixtures::backlog_issue(
            &self.db,
            &BacklogIssue {
                repository: Some(repository),
                container: None,
                fingerprint,
                kind: "vulnerability",
                severity: Some("high"),
                identifier: "CVE-2026-1",
                package_name: Some("openssl"),
                file_path: None,
                owasp_category: None,
                kev: false,
                direct: None,
                epss: None,
                triage_status: "under_review",
                state: "open",
                first_seen_at: now() - Duration::days(3),
                last_seen_at: now(),
                resolved_at: None,
            },
        )
        .await
        .expect("issue")
    }

    async fn status_of(&self, id: i64) -> (String, String) {
        fixtures::pairs(
            &self.db,
            &format!(
                "select triage_status, coalesce(triage_requested_status, '-') from t_issue where id = {id}"
            ),
        )
        .await
        .expect("status")
        .pop()
        .expect("issue")
    }

    async fn events(&self, id: i64) -> i64 {
        fixtures::scalar(
            &self.db,
            &format!("select count(*) from t_issue_triage_event where issue_id = {id}"),
        )
        .await
        .expect("events")
    }

    /// Every `ISSUE_TRIAGED` entry: resource, author and sentence.
    async fn audited(&self) -> Vec<String> {
        fixtures::texts(
            &self.db,
            "select concat(resource_id, ' | ', user_id, ' | ', description) from t_audit_log
              where operation_type = 'ISSUE_TRIAGED' order by `timestamp`, id",
        )
        .await
        .expect("audit")
    }

    /// The SIEM export on, at every severity: each signalled decision queues its event.
    async fn siem_on(&self, token: &str) {
        let (status, saved) = self
            .call(
                Method::PUT,
                "/api/v1/siem/config",
                Some(token),
                Some(json!({"enabled": true, "protocol": "WEBHOOK", "endpoint": "https://siem.example.com/e",
                            "minSeverity": "LOW"})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{saved}");
    }

    /// The triage events queued for the SOC, by type, in order.
    async fn signals(&self) -> Vec<String> {
        fixtures::texts(
            &self.db,
            "select payload from t_outbox_message where message_type = 'siem_event' order by created_at, id",
        )
        .await
        .expect("signals")
        .iter()
        .map(|payload| serde_json::from_str::<Value>(payload).expect("payload"))
        .filter_map(|event| event["eventType"].as_str().map(str::to_owned))
        .filter(|kind| kind.starts_with("TRIAGE"))
        .collect()
    }
}

fn hash(n: u32) -> String {
    format!("{n:064x}")
}

#[tokio::test]
async fn a_decision_is_written_with_its_history_its_audit_and_its_signal() {
    let app = App::new("decision").await;
    let (_, admin) = app.signed_in("admin", Role::Admin).await;
    app.siem_on(&admin).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    let issue = app.issue(repository, &hash(1)).await;
    let scan = fixtures::history_scan(
        &app.db,
        &fixtures::HistoryScan {
            repository: Some(repository),
            container: None,
            status: "completed",
            created_at: now(),
            sbom: None,
            examined_types: None,
            plugin_steps: None,
            version: Some("2.4.1"),
            detected_languages: None,
        },
    )
    .await
    .expect("scan");
    fixtures::execute(
        &app.db,
        &format!("update t_issue set last_seen_scan_id = {scan} where id = {issue}"),
    )
    .await
    .expect("seen");

    // An accepted risk waits for a second person whoever asks, an administrator included (lot I §4): the
    // request leaves the issue open, the requester named; the approval by somebody else settles it.
    let body = json!({"status": "not_affected", "justification": "vulnerable_code_not_in_execute_path",
                      "comment": "Behind the gateway.", "expiresInDays": 30});
    let (status, view) = app.triage(&admin, issue, body.clone()).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["triageStatus"], "pending_approval");
    assert_eq!(view["triageRequestedStatus"], "not_affected");
    assert_eq!(view["triageRequestedBy"], "admin");
    assert_eq!(view["triageApproval"], Value::Null);
    // Asked again by the same person, it is still a request: four eyes are two people.
    let (status, again) = app.triage(&admin, issue, body.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{again}");
    let (_, ciso) = app.signed_in("ciso", Role::Ciso).await;
    let (status, view) = app.triage(&ciso, issue, body).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["triageRequestedBy"], "admin");
    assert_eq!(view["triageApprovedBy"], "ciso");
    assert_eq!(view["triageApprovedAt"], "2026-06-01T12:00:00Z");
    assert_eq!(view["triageApproval"], "four_eyes");
    // The issue as the decision left it, in the backlog's own shape.
    assert_eq!(view["id"], issue);
    assert_eq!(view["triageStatus"], "not_affected");
    assert_eq!(
        view["triageJustification"],
        "vulnerable_code_not_in_execute_path"
    );
    assert_eq!(view["triageComment"], "Behind the gateway.");
    assert_eq!(view["triagedBy"], "ciso");
    assert_eq!(view["triagedAt"], "2026-06-01T12:00:00Z");
    assert_eq!(view["triageExpiresAt"], "2026-07-01T12:00:00Z");
    assert_eq!(view["triageRequestedStatus"], Value::Null);

    // The history rows: the request, then the approval — what each left, who, why, until when, against
    // which scan.
    let detail = app.detail(&admin, issue).await;
    assert_eq!(
        detail["decisions"],
        json!([{"fromStatus": "under_review", "toStatus": "pending_approval",
                "justification": "vulnerable_code_not_in_execute_path", "comment": "Behind the gateway.",
                "actor": "admin", "origin": "manual", "occurredAt": "2026-06-01T12:00:00Z",
                "expiresAt": "2026-07-01T12:00:00Z", "scanId": scan, "version": null,
                "previousResolvedAt": null, "requestedStatus": "not_affected", "ruleId": null},
               {"fromStatus": "pending_approval", "toStatus": "not_affected",
                "justification": "vulnerable_code_not_in_execute_path", "comment": "Behind the gateway.",
                "actor": "ciso", "origin": "approval", "occurredAt": "2026-06-01T12:00:00Z",
                "expiresAt": "2026-07-01T12:00:00Z", "scanId": scan, "version": null,
                "previousResolvedAt": null, "requestedStatus": null, "ruleId": null}])
    );
    assert_eq!(
        app.audited().await,
        vec![
            format!(
                "{issue} | admin | Triage \"pending_approval\" asking for \"not_affected\" (vulnerable_code_not_in_execute_path)"
            ),
            format!(
                "{issue} | ciso | Triage \"not_affected\" (vulnerable_code_not_in_execute_path)"
            ),
        ]
    );
    let signals = app.signals().await;
    // The request signals nothing; the approval is what the SOC hears, as an approval.
    assert_eq!(signals, vec!["TRIAGE_APPROVED".to_owned()]);

    // Back under review: no signal — housekeeping, not a settlement — and the date cleared.
    let (status, view) = app
        .triage(
            &admin,
            issue,
            json!({"status": "under_review", "expiresInDays": 9}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["triageExpiresAt"], Value::Null);
    assert_eq!(view["triageJustification"], Value::Null);
    assert_eq!(app.signals().await.len(), 1);
    assert_eq!(app.events(issue).await, 3);
}

#[tokio::test]
async fn each_refusal_falls_on_the_guard_it_names() {
    let app = App::new("refusals").await;
    let (_, admin) = app.signed_in("admin", Role::Admin).await;
    let (_, auditor) = app.signed_in("auditor", Role::Auditor).await;
    let (_, governor) = app.signed_in("governor", Role::Superuser).await;
    let (dev_id, dev) = app.signed_in("dev", Role::Developer).await;
    let granted = app.repository("https://git.example.com/granted.git").await;
    let hidden = app.repository("https://git.example.com/hidden.git").await;
    fixtures::grant(&app.db, Some(dev_id), None, "repository", granted)
        .await
        .expect("grant");
    let mine = app.issue(granted, &hash(1)).await;
    let theirs = app.issue(hidden, &hash(2)).await;
    let affected = json!({"status": "affected"});

    // 401: no session.
    for (path, body) in [
        (format!("/api/v1/issues/{mine}/triage"), affected.clone()),
        (
            "/api/v1/issues/triage".to_owned(),
            json!({"ids": [mine], "status": "affected"}),
        ),
    ] {
        let (status, problem) = app.call(Method::POST, &path, None, Some(body)).await;
        assert_eq!(
            (status, problem["code"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("authentication-required"))
        );
    }
    // 403: roles that cause nothing, on an issue they may see (both see every target) with a valid body.
    for token in [&auditor, &governor] {
        let (status, problem) = app.triage(token, mine, affected.clone()).await;
        assert_eq!(
            (status, problem["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("forbidden"))
        );
        let (status, _) = app
            .bulk(token, json!({"ids": [mine], "status": "affected"}))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    assert_eq!(app.status_of(mine).await.0, "under_review");

    // 404: an issue outside the estate answers as one that does not exist — the same sentence.
    let (status, problem) = app.triage(&dev, theirs, affected.clone()).await;
    assert_eq!(
        (status, problem["code"].as_str(), problem["detail"].as_str()),
        (
            StatusCode::NOT_FOUND,
            Some("not-found"),
            Some("Issue not found.")
        )
    );
    let (status, absent) = app.triage(&dev, 999_999, affected.clone()).await;
    assert_eq!(
        (status, &absent["detail"]),
        (StatusCode::NOT_FOUND, &problem["detail"])
    );
    assert_eq!(app.status_of(theirs).await.0, "under_review");
    // The same decision on an issue the account sees is written: the refusal above was visibility's.
    let (status, view) = app.triage(&dev, mine, affected.clone()).await;
    assert_eq!(
        (status, view["triageStatus"].as_str()),
        (StatusCode::OK, Some("affected"))
    );

    // 400: what VEX refuses, and what is no decision at all — nothing written.
    for (body, detail) in [
        (json!({}), "A triage decision needs a status."),
        (
            json!({"status": "dismissed"}),
            "\"dismissed\" is not a triage status: under_review, affected, pending_approval, not_affected, will_not_fix or fixed.",
        ),
        (
            json!({"status": "not_affected"}),
            "A justification is required for this triage status (VEX requirement).",
        ),
        (
            json!({"status": "will_not_fix"}),
            "A risk accepted needs a review date.",
        ),
        (
            json!({"status": "will_not_fix", "justification": "component_not_present", "expiresInDays": 5}),
            "A risk accepted carries no VEX justification: it is not an argument that the product is not affected.",
        ),
        (
            json!({"status": "affected", "expiresInDays": 0}),
            "The review delay must be at least one day.",
        ),
        (
            json!({"status": "affected", "expiresInDays": 3651}),
            "The review delay is at most 3650 days. Leave it empty for no review date.",
        ),
    ] {
        let (status, problem) = app.triage(&admin, mine, body.clone()).await;
        assert_eq!(
            (status, problem["code"].as_str(), problem["detail"].as_str()),
            (
                StatusCode::BAD_REQUEST,
                Some("invalid-request"),
                Some(detail)
            ),
            "{body}"
        );
    }
    let (status, problem) = app.triage(&admin, mine, json!({"status": 3})).await;
    assert_eq!(
        (status, problem["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid-request"))
    );
    let (status, _) = app
        .call(
            Method::POST,
            "/api/v1/issues/abc/triage",
            Some(&admin),
            Some(affected.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, problem) = app
        .bulk(&admin, json!({"ids": [], "status": "affected"}))
        .await;
    assert_eq!(
        (status, problem["detail"].as_str()),
        (
            StatusCode::BAD_REQUEST,
            Some("Select at least one issue to triage.")
        )
    );
    let too_many: Vec<i64> = (1..=501).collect();
    let (status, problem) = app
        .bulk(&admin, json!({"ids": too_many, "status": "affected"}))
        .await;
    assert_eq!(
        (status, problem["detail"].as_str()),
        (
            StatusCode::BAD_REQUEST,
            Some("Too many issues at once: 501, the limit is 500.")
        )
    );
    // One decision by the developer, none by the refusals.
    assert_eq!(app.events(mine).await, 1);
    assert_eq!(app.events(theirs).await, 0);
}

#[tokio::test]
async fn a_bulk_decision_is_all_or_nothing_and_one_audit_entry() {
    let app = App::new("bulk").await;
    let (_, admin) = app.signed_in("admin", Role::Admin).await;
    let (dev_id, dev) = app.signed_in("dev", Role::Developer).await;
    let granted = app.repository("https://git.example.com/granted.git").await;
    let hidden = app.repository("https://git.example.com/hidden.git").await;
    fixtures::grant(&app.db, Some(dev_id), None, "repository", granted)
        .await
        .expect("grant");
    let (a, b) = (
        app.issue(granted, &hash(1)).await,
        app.issue(granted, &hash(2)).await,
    );
    let theirs = app.issue(hidden, &hash(3)).await;

    // One hidden issue in the batch: refused as absent, and the visible ones before it untouched.
    let (status, problem) = app
        .bulk(&dev, json!({"ids": [a, b, theirs], "status": "affected"}))
        .await;
    assert_eq!(
        (status, problem["detail"].as_str()),
        (StatusCode::NOT_FOUND, Some("Issue not found."))
    );
    for id in [a, b, theirs] {
        assert_eq!(app.status_of(id).await.0, "under_review");
        assert_eq!(app.events(id).await, 0);
    }

    // The visible ones, one named twice: decided once each, answered in the order named.
    let (status, views) = app
        .bulk(
            &admin,
            json!({"ids": [b, a, b], "status": "fixed", "comment": "Patched in 2.5."}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{views}");
    let ids: Vec<i64> = views
        .as_array()
        .expect("views")
        .iter()
        .map(|v| v["id"].as_i64().expect("id"))
        .collect();
    assert_eq!(ids, vec![b, a]);
    assert!(
        views
            .as_array()
            .expect("views")
            .iter()
            .all(|v| v["triageStatus"] == "fixed")
    );
    assert_eq!((app.events(a).await, app.events(b).await), (1, 1));
    assert_eq!(
        app.audited().await,
        vec!["2 issues | admin | Bulk triage \"fixed\" on 2 issues — per-issue transitions are in each issue's triage history".to_owned()]
    );
}

#[tokio::test]
async fn a_decision_over_an_issue_written_meanwhile_is_refused_whole() {
    let app = App::new("revision").await;
    let (_, admin) = app.signed_in("admin", Role::Admin).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    let issue = app.issue(repository, &hash(1)).await;

    // Another writer holds the row, its revision raised and not yet committed: the decision reads the
    // issue as it was, its write waits on the lock, and finds the revision moved once the other commits.
    let held = fixtures::triage_held(&app.db, issue, "affected", "bob")
        .await
        .expect("held");
    let racing = {
        let router = app.router.clone();
        let token = admin.clone();
        tokio::spawn(async move {
            let request = Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/issues/{issue}/triage"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"status": "fixed"}).to_string()))
                .expect("request");
            let response = router.oneshot(request).await.expect("response");
            let status = response.status();
            let bytes = response
                .into_body()
                .collect()
                .await
                .expect("body")
                .to_bytes();
            (
                status,
                serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
            )
        })
    };
    let mut waited = 0;
    while fixtures::lock_waits(&app.db).await.expect("lock waits") == 0 {
        waited += 1;
        assert!(waited < 400, "the decision never waited on the held row");
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    held.commit().await.expect("commit");
    let (status, problem) = racing.await.expect("joined");
    assert_eq!(
        (status, problem["code"].as_str()),
        (StatusCode::CONFLICT, Some("issue-changed-meanwhile")),
        "{problem}"
    );
    assert_eq!(
        problem["detail"],
        "The issue changed while this decision was being recorded — a scan or another person wrote it first. Nothing was recorded: read the issue again and repeat the decision."
    );
    // The other writer's decision stands; this one left nothing, not even its history row.
    assert_eq!(app.status_of(issue).await.0, "affected");
    assert_eq!(app.events(issue).await, 0);
    assert!(app.audited().await.is_empty());
    // Read again, decided again: it goes through.
    let (status, _) = app.triage(&admin, issue, json!({"status": "fixed"})).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn four_eyes_queues_a_settlement_and_an_approval_grants_what_was_asked() {
    let app = App::new("four_eyes").await;
    let (_, admin) = app.signed_in("admin", Role::Admin).await;
    let (_, ciso) = app.signed_in("ciso", Role::Ciso).await;
    let (champion_id, champion) = app.signed_in("champion", Role::SecurityChampion).await;
    let (dev_id, dev) = app.signed_in("dev", Role::Developer).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    for account in [dev_id, champion_id] {
        fixtures::grant(&app.db, Some(account), None, "repository", repository)
            .await
            .expect("grant");
    }
    let issue = app.issue(repository, &hash(1)).await;
    app.siem_on(&admin).await;

    // Four-eyes is on unless a row says otherwise: the developer's acceptance waits, what it asked kept.
    let (status, view) = app
        .triage(
            &dev,
            issue,
            json!({"status": "will_not_fix", "expiresInDays": 90}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(
        (
            view["triageStatus"].as_str(),
            view["triageRequestedStatus"].as_str()
        ),
        (Some("pending_approval"), Some("will_not_fix"))
    );
    assert_eq!(
        app.audited().await.last().map(String::as_str),
        Some(
            format!("{issue} | dev | Triage \"pending_approval\" asking for \"will_not_fix\"")
                .as_str()
        )
    );

    // Granted as something else: refused, nothing written.
    let (status, problem) = app
        .triage(
            &ciso,
            issue,
            json!({"status": "not_affected", "justification": "component_not_present"}),
        )
        .await;
    assert_eq!(
        (status, problem["code"].as_str()),
        (StatusCode::CONFLICT, Some("triage-approval-differs")),
        "{problem}"
    );
    assert_eq!(
        app.status_of(issue).await,
        ("pending_approval".into(), "will_not_fix".into())
    );

    // An approver the requester made is no second pair of eyes: the developer created the champion's
    // account a week ago (the window is thirty days).
    fixtures::account_gesture(
        &app.db,
        champion_id,
        dev_id,
        "created",
        now() - Duration::days(7),
    )
    .await
    .expect("gesture");
    let (status, problem) = app
        .triage(
            &champion,
            issue,
            json!({"status": "will_not_fix", "expiresInDays": 90}),
        )
        .await;
    assert_eq!(
        (status, problem["code"].as_str(), problem["detail"].as_str()),
        (
            StatusCode::CONFLICT,
            Some("approver-not-independent"),
            Some(
                "dev created your account within the last 30 days, so you cannot approve what dev asked for: four-eyes needs an approver dev did not administer. Somebody else has to approve it."
            )
        )
    );
    // Outside the window it is not held against the champion.
    settings::put(&app.db, "four_eyes_independence_days", "5")
        .await
        .expect("window");

    // Granted as asked, by a second person: an approval, and the SOC is told it was one.
    let (status, view) = app
        .triage(
            &champion,
            issue,
            json!({"status": "will_not_fix", "expiresInDays": 90}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(
        (
            view["triageStatus"].as_str(),
            &view["triageRequestedStatus"]
        ),
        (Some("will_not_fix"), &Value::Null)
    );
    let decisions = app.detail(&admin, issue).await["decisions"].clone();
    // A request queued is the control working, and signals nothing; its approval does.
    assert_eq!(app.signals().await, vec!["TRIAGE_APPROVED".to_owned()]);
    assert_eq!(decisions[1]["origin"], "approval");
    assert_eq!(decisions[1]["fromStatus"], "pending_approval");
    assert_eq!(decisions[0]["requestedStatus"], "will_not_fix");

    // The requester cannot approve their own request, whatever their role.
    let second = app.issue(repository, &hash(2)).await;
    let (status, _) = app
        .triage(
            &admin,
            second,
            json!({"status": "pending_approval", "justification": "component_not_present"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, problem) = app
        .triage(
            &admin,
            second,
            json!({"status": "not_affected", "justification": "component_not_present"}),
        )
        .await;
    assert_eq!(
        (status, problem["detail"].as_str()),
        (
            StatusCode::BAD_REQUEST,
            Some(
                "Four-eyes approval: this exemption was requested by admin, so it has to be approved by somebody else."
            )
        )
    );

    // With four-eyes off, the developer settles directly.
    settings::put(&app.db, "triage_four_eyes_required", "false")
        .await
        .expect("off");
    let third = app.issue(repository, &hash(3)).await;
    let (status, view) = app.triage(&dev, third, json!({"status": "fixed"})).await;
    assert_eq!(
        (status, view["triageStatus"].as_str()),
        (StatusCode::OK, Some("fixed"))
    );
}

#[tokio::test]
async fn a_decision_past_its_review_date_returns_under_review_on_the_tick() {
    let app = App::new("expiry").await;
    let (_, admin) = app.signed_in("admin", Role::Admin).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    let lapsing = app.issue(repository, &hash(1)).await;
    let lasting = app.issue(repository, &hash(2)).await;
    let reviewing = app.issue(repository, &hash(3)).await;
    // Each exception asked by one person and approved by another: an approved acceptance is what lapses.
    let (_, ciso) = app.signed_in("ciso", Role::Ciso).await;
    for (id, body) in [
        (
            lapsing,
            json!({"status": "not_affected", "justification": "component_not_present",
                   "comment": "Not shipped.", "expiresInDays": 1}),
        ),
        (
            lasting,
            json!({"status": "will_not_fix", "expiresInDays": 2}),
        ),
    ] {
        for token in [&admin, &ciso] {
            let (status, view) = app.triage(token, id, body.clone()).await;
            assert_eq!(status, StatusCode::OK, "{view}");
        }
    }
    assert_eq!(app.status_of(lapsing).await.0, "not_affected");
    // Under review with a date written by hand: nothing to expire, and rewriting it would erase who decided.
    fixtures::set_instant(
        &app.db,
        "t_issue",
        "triage_expires_at",
        reviewing,
        Some(now()),
    )
    .await
    .expect("dated");

    // Before the date, nothing.
    assert!(
        vectispire_server::triage::expire_stale(&app.state)
            .await
            .is_empty()
    );
    // At the date, exactly the lapsed decision.
    app.state.clock.advance(Duration::days(1));
    assert_eq!(
        vectispire_server::triage::expire_stale(&app.state).await,
        vec![lapsing]
    );
    // A day later the session has lapsed: signed in again to read.
    let admin = app.login("admin").await;
    let detail = app.detail(&admin, lapsing).await;
    assert_eq!(detail["triageStatus"], "under_review");
    assert_eq!(detail["triageExpiresAt"], Value::Null);
    // The reason and its author are kept: whoever re-examines needs them.
    assert_eq!(detail["triageJustification"], "component_not_present");
    assert_eq!(detail["triageComment"], "Not shipped.");
    assert_eq!(detail["triagedBy"], "ciso");
    // The acceptance went with the exception: the issue is open again, nobody's approval standing.
    assert_eq!(detail["triageApproval"], Value::Null);
    assert_eq!(detail["triageApprovedBy"], Value::Null);
    assert_eq!(
        detail["decisions"][2],
        json!({"fromStatus": "not_affected", "toStatus": "under_review",
               "justification": "component_not_present", "comment": null, "actor": null, "origin": "expiry",
               "occurredAt": "2026-06-02T12:00:00Z", "expiresAt": null, "scanId": null, "version": null,
               "previousResolvedAt": null, "requestedStatus": null, "ruleId": null})
    );
    assert_eq!(app.status_of(lasting).await.0, "will_not_fix");
    assert_eq!(app.events(reviewing).await, 0);
    // Run again: nothing left to expire.
    assert!(
        vectispire_server::triage::expire_stale(&app.state)
            .await
            .is_empty()
    );
    app.state.clock.advance(Duration::days(1));
    assert_eq!(
        vectispire_server::triage::expire_stale(&app.state).await,
        vec![lasting]
    );
}

/// The composition, not the function: what `main` starts expires a lapsed decision. Java's expiry was
/// called by nothing while every test of it passed — only starting the tasks can see that.
#[tokio::test]
async fn the_maintenance_the_binary_starts_expires_lapsed_decisions() {
    let app = App::new("maintenance").await;
    let (_, admin) = app.signed_in("admin", Role::Admin).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    let (_, ciso) = app.signed_in("ciso", Role::Ciso).await;
    let lapsing = app.issue(repository, &hash(1)).await;
    // A four-eyes acceptance — asked by one, approved by another — is what must come back on its date.
    for token in [&admin, &ciso] {
        let (status, view) = app
            .triage(
                token,
                lapsing,
                json!({"status": "will_not_fix", "expiresInDays": 1}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{view}");
    }
    assert_eq!(app.status_of(lapsing).await.0, "will_not_fix");
    app.state.clock.advance(Duration::days(1));

    let jobs = vectispire_server::maintenance::spawn(&app.state);
    // The expiry commits the status, then writes the audit entry: wait for both, or the entry is read in between
    // (seen once on PostgreSQL 17, the status changed and the trail still empty).
    let audited = || async {
        fixtures::texts(
            &app.db,
            "select concat(coalesce(user_id, '-'), ' | ', resource_id, ' | ', description) from t_audit_log
              where operation_type = 'ISSUE_TRIAGE_EXPIRED'",
        )
        .await
        .expect("audit")
    };
    let mut expired = false;
    let mut lapses = Vec::new();
    for _ in 0..100 {
        if app.status_of(lapsing).await.0 == "under_review" {
            expired = true;
            lapses = audited().await;
            if !lapses.is_empty() {
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    for job in jobs {
        job.handle.abort();
    }
    assert!(
        expired,
        "the started tasks never returned the decision under review"
    );
    // And said so in the audit trail, by nobody: the lapse is the calendar's, not a person's decision.
    assert_eq!(lapses.len(), 1, "{lapses:?}");
    assert!(
        lapses[0].ends_with(&format!("issues {lapsing}")),
        "{lapses:?}"
    );
}
