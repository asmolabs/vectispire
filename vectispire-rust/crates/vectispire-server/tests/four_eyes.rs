//! Four-eyes risk acceptance and the audit dossier against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or
//! PostgreSQL), lot I §4: an accepted risk asked by one person and approved by another — never by its author,
//! whatever their role — the request hiding nothing while it waits, the queue, the refusal and the withdrawal,
//! the extension a second person's too; and the signed dossier of a period, served to the governance readers
//! and the audit reader only. Each refusal on the guard it names. Fails without the URL.

#![expect(clippy::expect_used, clippy::too_many_lines)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::SocketAddr;
use tower::ServiceExt as _;
use vectispire_domain::role::Role;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::digest::sha256_hex;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_server::clock::Clock;
use vectispire_server::{AppState, router};
use vectispire_storage::fixtures::{self, BacklogIssue};
use vectispire_storage::{Database, posture, settings, users};

const PASSWORD: &str = "a long enough passphrase";

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

fn hash(n: u32) -> String {
    format!("{n:064x}")
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    bytes: Vec<u8>,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.bytes).unwrap_or(Value::Null)
    }

    fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    }
}

struct App {
    router: Router,
    db: Database,
}

impl App {
    async fn new(name: &str) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_four_eyes_{name}"))
            .await
            .expect("a fresh database");
        settings::put(&db, "target_visibility", "assigned")
            .await
            .expect("visibility");
        // A key to seal the platform's signing key with: the dossier is signed as the exports are.
        let key = {
            use base64::Engine as _;
            vectispire_crypto::EncryptionKey::derive(
                &base64::engine::general_purpose::STANDARD.encode([1_u8; 32]),
            )
            .expect("key")
        };
        let state = AppState::new(db.clone(), Clock::fixed(now()), vec![key]).expect("state");
        let router =
            router(state, None).layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        Self { router, db }
    }

    async fn signed_in(&self, name: &str, role: Role) -> (i64, String) {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        let id = users::insert(&self.db, name, None, role, &hash, false, now())
            .await
            .expect("account");
        let reply = self
            .call(
                Method::POST,
                "/api/v1/auth/login",
                None,
                Some(json!({"username": name, "password": PASSWORD})),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
        fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        (
            id,
            reply.json()["token"].as_str().expect("token").to_owned(),
        )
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
            .header(header::USER_AGENT, "four-eyes-test");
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
        let response = self.router.clone().oneshot(request).await.expect("answer");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec();
        Reply {
            status,
            headers,
            bytes,
        }
    }

    async fn post(&self, token: &str, path: &str, body: Option<Value>) -> Reply {
        self.call(Method::POST, path, Some(token), body).await
    }

    async fn get(&self, token: &str, path: &str) -> Reply {
        self.call(Method::GET, path, Some(token), None).await
    }

    async fn triage(&self, token: &str, id: i64, body: Value) -> Reply {
        self.post(token, &format!("/api/v1/issues/{id}/triage"), Some(body))
            .await
    }

    async fn repository(&self, url: &str) -> i64 {
        fixtures::repository(&self.db, url, "")
            .await
            .expect("repository")
    }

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

    /// The open backlog as the dashboard counts it: what an exception hides is not in it.
    async fn open_high(&self) -> i64 {
        posture::backlog_by_severity(&self.db, &Visibility::Everything)
            .await
            .expect("counts")
            .get("high")
            .copied()
            .unwrap_or(0)
    }

    async fn audited(&self, operation: &str) -> Vec<String> {
        fixtures::texts(
            &self.db,
            &format!(
                "select concat(coalesce(user_id, '-'), ' | ', description) from t_audit_log
                  where operation_type = '{operation}' order by `timestamp`, id"
            ),
        )
        .await
        .expect("audit")
    }
}

const ACCEPT: &str = r#"{"status": "not_affected", "justification": "component_not_present", "comment": "Not shipped.", "expiresInDays": 90}"#;

fn accept() -> Value {
    serde_json::from_str(ACCEPT).expect("body")
}

#[tokio::test]
async fn an_exception_waits_for_a_second_person_and_hides_nothing_meanwhile() {
    let app = App::new("waits").await;
    let (dev_id, dev) = app.signed_in("dev", Role::Developer).await;
    let (_, ciso) = app.signed_in("ciso", Role::Ciso).await;
    let (_, auditor) = app.signed_in("auditor", Role::Auditor).await;
    let granted = app.repository("https://git.example.com/granted.git").await;
    let hidden = app.repository("https://git.example.com/hidden.git").await;
    fixtures::grant(&app.db, Some(dev_id), None, "repository", granted)
        .await
        .expect("grant");
    let issue = app.issue(granted, &hash(1)).await;
    let theirs = app.issue(hidden, &hash(2)).await;
    assert_eq!(app.open_high().await, 2);

    // Asked: the issue waits, its requester named, and it is still in the open backlog.
    let reply = app.triage(&dev, issue, accept()).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
    let view = reply.json();
    assert_eq!(view["triageStatus"], "pending_approval");
    assert_eq!(view["triageRequestedStatus"], "not_affected");
    assert_eq!(view["triageRequestedBy"], "dev");
    assert_eq!(view["triageRequestedAt"], "2026-06-01T12:00:00Z");
    assert_eq!(app.open_high().await, 2, "a request hides nothing");

    // The queue lists it to whoever sees the issue — to its author as to an approver — and to nobody else.
    for token in [&dev, &ciso] {
        let reply = app.get(token, "/api/v1/exceptions/pending").await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
        let pending = reply.json();
        assert_eq!(pending["issues"][0]["issueId"], issue);
        assert_eq!(pending["issues"][0]["requestedBy"], "dev");
        assert_eq!(pending["issues"][0]["requestedStatus"], "not_affected");
        assert_eq!(pending["truncated"], false);
    }

    // 403: a role that approves nothing; 404: an issue outside the caller's estate, as one that does not exist.
    let reply = app
        .post(&dev, &format!("/api/v1/exceptions/{issue}/approve"), None)
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN, "{}", reply.json());
    let reply = app
        .post(
            &auditor,
            &format!("/api/v1/exceptions/{issue}/approve"),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN, "{}", reply.json());
    for path in [
        format!("/api/v1/exceptions/{theirs}/refuse"),
        "/api/v1/exceptions/999999/refuse".to_owned(),
    ] {
        let reply = app.post(&dev, &path, None).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{}", reply.json());
    }
    // 409: an issue that waits for nothing.
    let reply = app
        .post(&ciso, &format!("/api/v1/exceptions/{theirs}/approve"), None)
        .await;
    assert_eq!(
        (reply.status, reply.json()["code"].as_str()),
        (StatusCode::CONFLICT, Some("exception-not-pending"))
    );

    // Approved by somebody else: granted as asked — the reason and the date the request carried.
    let reply = app
        .post(&ciso, &format!("/api/v1/exceptions/{issue}/approve"), None)
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
    let view = reply.json();
    assert_eq!(view["triageStatus"], "not_affected");
    assert_eq!(view["triageJustification"], "component_not_present");
    assert_eq!(view["triageComment"], "Not shipped.");
    assert_eq!(view["triageExpiresAt"], "2026-08-30T12:00:00Z");
    assert_eq!(view["triageRequestedBy"], "dev");
    assert_eq!(view["triageApprovedBy"], "ciso");
    assert_eq!(view["triageApprovedAt"], "2026-06-01T12:00:00Z");
    assert_eq!(view["triageApproval"], "four_eyes");
    assert_eq!(app.open_high().await, 1, "the approval is what settles it");
    // The register names both people; the queue is empty; approving again finds nothing waiting.
    let register = app.get(&ciso, "/api/v1/exceptions").await.json();
    let entry = register["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .find(|e| e["issueId"] == issue)
        .expect("listed")
        .clone();
    assert_eq!(
        (
            &entry["requestedBy"],
            &entry["approvedBy"],
            &entry["approval"]
        ),
        (&json!("dev"), &json!("ciso"), &json!("four_eyes"))
    );
    assert_eq!(
        app.get(&ciso, "/api/v1/exceptions/pending").await.json()["issues"],
        json!([])
    );
    let reply = app
        .post(&ciso, &format!("/api/v1/exceptions/{issue}/approve"), None)
        .await;
    assert_eq!(reply.status, StatusCode::CONFLICT, "{}", reply.json());
    let approvals = app.audited("ISSUE_TRIAGED").await;
    assert_eq!(approvals.len(), 2, "{approvals:?}");
    assert!(
        approvals[1].starts_with(
            "ciso | Exception approved: \"not_affected\" asked by dev on 2026-06-01T12:00:00Z, approved as asked"
        ),
        "{approvals:?}"
    );
}

#[tokio::test]
async fn the_author_of_a_request_never_approves_it_nor_extends_it_alone() {
    let app = App::new("author").await;
    // The author an administrator — the strongest role that triages — and the second person a CISO.
    let (_, author) = app.signed_in("admin", Role::Admin).await;
    let (_, second) = app.signed_in("ciso", Role::Ciso).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    let issue = app.issue(repository, &hash(1)).await;
    // With the four-eyes setting off too: the setting governs `fixed`, never an accepted risk.
    settings::put(&app.db, "triage_four_eyes_required", "false")
        .await
        .expect("off");

    let reply = app.triage(&author, issue, accept()).await;
    assert_eq!(reply.json()["triageStatus"], "pending_approval");
    // Neither through the queue nor by deciding the issue again: four eyes are two people, whatever the role.
    let reply = app
        .post(
            &author,
            &format!("/api/v1/exceptions/{issue}/approve"),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.json());
    assert!(
        reply.json()["detail"]
            .as_str()
            .is_some_and(|d| d.contains("admin")),
        "{}",
        reply.json()
    );
    let reply = app.triage(&author, issue, accept()).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.json());
    let reply = app
        .post(
            &second,
            &format!("/api/v1/exceptions/{issue}/approve"),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());

    // The extension is a new term for the risk: its author does not grant it alone, another approver does.
    let extend = json!({"outcome": "EXTENDED", "comment": "Still not shipped.",
                        "newExpiry": "2026-12-01T00:00:00Z"});
    let reply = app
        .post(
            &author,
            &format!("/api/v1/exceptions/{issue}/reviews"),
            Some(extend.clone()),
        )
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.json());
    let reply = app
        .post(
            &second,
            &format!("/api/v1/exceptions/{issue}/reviews"),
            Some(extend),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
}

/// **Two names are not two people when one made the other.** An administrator creates a developer's account —
/// no second administrator asked, no second factor owed by it — or resets its password, signs in under it,
/// asks for an exception and approves it under their own name. Refused 409 `approver-not-independent`,
/// nothing written, whichever of the three gestures it was and with the four-eyes setting off too: an
/// exception takes two people under every setting. A gesture older than the window is not held against the
/// approver, and another approver grants the request all along.
#[tokio::test]
async fn an_approver_who_made_the_requester_s_account_does_not_approve_its_request() {
    let app = App::new("made_requester").await;
    let (admin_id, admin) = app.signed_in("admin", Role::Admin).await;
    let (dev_id, dev) = app.signed_in("dev", Role::Developer).await;
    let (_, ciso) = app.signed_in("ciso", Role::Ciso).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    fixtures::grant(&app.db, Some(dev_id), None, "repository", repository)
        .await
        .expect("grant");
    let approve = |issue: i64| format!("/api/v1/exceptions/{issue}/approve");

    for (n, (gesture, done, four_eyes)) in [
        ("created", "created dev", "true"),
        ("password_reset", "reset the password of dev", "true"),
        ("role_changed", "changed the role of dev", "false"),
    ]
    .into_iter()
    .enumerate()
    {
        let n = u32::try_from(n).expect("small");
        settings::put(&app.db, "triage_four_eyes_required", four_eyes)
            .await
            .expect("setting");
        let issue = app.issue(repository, &hash(10 + n)).await;
        let reply = app.triage(&dev, issue, accept()).await;
        assert_eq!(
            reply.json()["triageStatus"],
            "pending_approval",
            "{gesture}"
        );
        // Days ago, each gesture more recent than the last: the refusal names the newest, and the window is
        // thirty days.
        fixtures::account_gesture(
            &app.db,
            dev_id,
            admin_id,
            gesture,
            now() - Duration::days(7 - i64::from(n)),
        )
        .await
        .expect("gesture");

        let reply = app.post(&admin, &approve(issue), None).await;
        assert_eq!(
            (reply.status, reply.json()["code"].as_str()),
            (StatusCode::CONFLICT, Some("approver-not-independent")),
            "{gesture}: {}",
            reply.json()
        );
        let detail = reply.json()["detail"].as_str().expect("detail").to_owned();
        assert!(
            detail.starts_with(&format!("You {done} within the last 30 days")),
            "{gesture}: {detail}"
        );
        let view = app.get(&ciso, &format!("/api/v1/issues/{issue}")).await;
        assert_eq!(
            view.json()["triageStatus"],
            "pending_approval",
            "{gesture}: a refused approval writes nothing"
        );
        // Deciding the issue again is the same approval, refused the same.
        let reply = app.triage(&admin, issue, accept()).await;
        assert_eq!(
            reply.status,
            StatusCode::CONFLICT,
            "{gesture}: {}",
            reply.json()
        );
        // Somebody who made neither account is the second person.
        let reply = app.post(&ciso, &approve(issue), None).await;
        assert_eq!(reply.status, StatusCode::OK, "{gesture}: {}", reply.json());
    }

    // Past the window the gestures are history — the newest is five days old: the administrator approves.
    settings::put(&app.db, "four_eyes_independence_days", "4")
        .await
        .expect("window");
    let issue = app.issue(repository, &hash(20)).await;
    let reply = app.triage(&dev, issue, accept()).await;
    assert_eq!(reply.json()["triageStatus"], "pending_approval");
    let reply = app.post(&admin, &approve(issue), None).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
}

/// `four_eyes_champion_approves`: by default a champion approves a peer's request, as before the setting
/// existed; held to developers' requests, a champion approves what an account that is a developer **now**
/// asked for and nothing else — a peer's, a tracker's, a deleted account's, an account promoted since — each
/// refused 409 `approver-out-of-scope` with nothing written, the queue naming them beforehand; a CISO
/// approves them all. Every refused approval satisfies every other condition: another person, no gesture
/// between the two accounts, the status as asked, a review date ahead.
#[tokio::test]
async fn a_champion_held_to_developers_requests_approves_nobody_else_s() {
    let app = App::new("champion_scope").await;
    let (champion_id, champion) = app.signed_in("champion", Role::SecurityChampion).await;
    let (peer_id, peer) = app.signed_in("peer", Role::SecurityChampion).await;
    let (dev_id, dev) = app.signed_in("dev", Role::Developer).await;
    let (gone_id, gone) = app.signed_in("gone", Role::Developer).await;
    let (promoted_id, promoted) = app.signed_in("promoted", Role::Developer).await;
    let (demoted_id, demoted) = app.signed_in("demoted", Role::SecurityChampion).await;
    let (_, ciso) = app.signed_in("ciso", Role::Ciso).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    for account in [
        champion_id,
        peer_id,
        dev_id,
        gone_id,
        promoted_id,
        demoted_id,
    ] {
        fixtures::grant(&app.db, Some(account), None, "repository", repository)
            .await
            .expect("grant");
    }
    let approve = |issue: i64| format!("/api/v1/exceptions/{issue}/approve");
    let scope_refusal = |reply: &Reply| {
        (
            reply.status,
            reply.json()["code"].as_str().map(str::to_owned),
        )
    };
    let out_of_scope = (
        StatusCode::CONFLICT,
        Some("approver-out-of-scope".to_owned()),
    );

    // No row: any request but the champion's own — an upgrade changes nothing, and nothing is reserved.
    let before = app.issue(repository, &hash(1)).await;
    assert_eq!(
        app.triage(&peer, before, accept()).await.json()["triageStatus"],
        "pending_approval"
    );
    let pending = app
        .get(&champion, "/api/v1/exceptions/pending")
        .await
        .json();
    assert_eq!(pending["reservedIssues"], json!([]), "{pending}");
    let reply = app.post(&champion, &approve(before), None).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
    assert_eq!(reply.json()["triageApprovedBy"], "champion");

    settings::put(&app.db, "four_eyes_champion_approves", "developers_only")
        .await
        .expect("scope");

    // One request of each kind, every one waiting as asked.
    let by_dev = app.issue(repository, &hash(2)).await;
    let by_peer = app.issue(repository, &hash(3)).await;
    let by_gone = app.issue(repository, &hash(4)).await;
    let by_promoted = app.issue(repository, &hash(5)).await;
    let by_demoted = app.issue(repository, &hash(6)).await;
    let by_tracker = app.issue(repository, &hash(7)).await;
    for (token, issue) in [
        (&dev, by_dev),
        (&peer, by_peer),
        (&gone, by_gone),
        (&promoted, by_promoted),
        (&demoted, by_demoted),
    ] {
        let reply = app.triage(token, issue, accept()).await;
        assert_eq!(
            reply.json()["triageStatus"],
            "pending_approval",
            "{}",
            reply.json()
        );
    }
    // A tracker's word, as its webhook records it: a `fixed` asked by no account.
    let asked = vectispire_storage::triage::request(
        &app.db,
        by_tracker,
        &vectispire_domain::triage::Decision {
            status: vectispire_domain::issue::TriageStatus::Fixed,
            justification: None,
            comment: None,
            triaged_by: "JIRA_webhook".to_owned(),
            triaged_at: now(),
            expires_at: None,
        },
    )
    .await
    .expect("the tracker's request");
    assert_eq!(
        asked.requested,
        Some(vectispire_domain::issue::TriageStatus::Fixed)
    );
    // Since they asked: one account deleted, one promoted to champion, one champion brought back to developer.
    // (A plain USER account raises no request: it cannot triage at all.)
    for statement in [
        "delete from t_user where username = 'gone'",
        "update t_user set role = 'SECURITY_CHAMPION' where username = 'promoted'",
        "update t_user set role = 'DEVELOPER' where username = 'demoted'",
    ] {
        fixtures::execute(&app.db, statement)
            .await
            .expect(statement);
    }

    // The queue says beforehand what the champion may not approve — and says it to the champion alone.
    let reserved = |pending: &Value| {
        let mut ids: Vec<i64> = pending["reservedIssues"]
            .as_array()
            .expect("reservedIssues")
            .iter()
            .filter_map(Value::as_i64)
            .collect();
        ids.sort_unstable();
        ids
    };
    let pending = app
        .get(&champion, "/api/v1/exceptions/pending")
        .await
        .json();
    assert_eq!(
        pending["issues"].as_array().map(Vec::len),
        Some(6),
        "{pending}"
    );
    assert_eq!(
        reserved(&pending),
        vec![by_peer, by_gone, by_promoted, by_tracker],
        "{pending}"
    );
    for token in [&ciso, &dev] {
        let pending = app.get(token, "/api/v1/exceptions/pending").await.json();
        assert_eq!(reserved(&pending), Vec::<i64>::new(), "{pending}");
    }

    // Refused on the scope, by either door, each in its own words — and nothing written: the request still
    // waits under its author's name, not re-queued under the champion's.
    let reply = app.post(&champion, &approve(by_peer), None).await;
    assert_eq!(scope_refusal(&reply), out_of_scope, "{}", reply.json());
    assert_eq!(
        reply.json()["detail"],
        "Four-eyes approval: a security champion approves only what a developer asked for (setting four_eyes_champion_approves). This one was asked by peer, whose account is not a developer's, so a CISO or an administrator has to approve it. You may still turn it down."
    );
    let reply = app.triage(&champion, by_peer, accept()).await;
    assert_eq!(scope_refusal(&reply), out_of_scope, "{}", reply.json());
    // The same decision on several issues is refused whole: the developer's request beside it is not approved.
    let reply = app
        .post(
            &champion,
            "/api/v1/issues/triage",
            Some(json!({"ids": [by_dev, by_peer], "status": "not_affected",
                        "justification": "component_not_present", "comment": "Not shipped.", "expiresInDays": 90})),
        )
        .await;
    assert_eq!(scope_refusal(&reply), out_of_scope, "{}", reply.json());
    for (issue, detail) in [
        (by_gone, "asked by gone, which is no account today"),
        (
            by_tracker,
            "asked by JIRA_webhook, which is no account today",
        ),
        (
            by_promoted,
            "asked by promoted, whose account is not a developer's",
        ),
    ] {
        let reply = app.post(&champion, &approve(issue), None).await;
        assert_eq!(scope_refusal(&reply), out_of_scope, "{}", reply.json());
        assert!(
            reply.json()["detail"]
                .as_str()
                .is_some_and(|d| d.contains(detail)),
            "{}",
            reply.json()
        );
    }
    let waiting = fixtures::pairs(
        &app.db,
        "select triage_status, coalesce(triage_requested_by, '-') from t_issue
          where triage_status = 'pending_approval' order by id",
    )
    .await
    .expect("issues");
    assert_eq!(
        waiting,
        ["dev", "peer", "gone", "promoted", "demoted", "JIRA_webhook"]
            .map(|by| ("pending_approval".to_owned(), by.to_owned()))
            .to_vec()
    );

    // What a developer asked for — one who is a developer today, whatever they were — the champion approves.
    for issue in [by_dev, by_demoted] {
        let reply = app.post(&champion, &approve(issue), None).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
        assert_eq!(reply.json()["triageStatus"], "not_affected");
        assert_eq!(reply.json()["triageApprovedBy"], "champion");
    }
    // Turning down approves nothing, so the scope has no say: the tracker's request goes back under review.
    let reply = app
        .post(
            &champion,
            &format!("/api/v1/exceptions/{by_tracker}/refuse"),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
    assert_eq!(reply.json()["triageStatus"], "under_review");
    // And the CISO approves what the champion could not, the unknown requester's included.
    for issue in [by_peer, by_gone, by_promoted] {
        let reply = app.post(&ciso, &approve(issue), None).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
        assert_eq!(reply.json()["triageApprovedBy"], "ciso");
    }

    // Back to any request: the peer's next one is the champion's to approve again.
    settings::put(&app.db, "four_eyes_champion_approves", "any_request")
        .await
        .expect("scope");
    let after = app.issue(repository, &hash(8)).await;
    app.triage(&peer, after, accept()).await;
    let reply = app.post(&champion, &approve(after), None).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
    // A value no save accepts, written by hand, is read as the narrower scope — never as the wider one.
    settings::put(&app.db, "four_eyes_champion_approves", "everyone")
        .await
        .expect("scope");
    let strange = app.issue(repository, &hash(9)).await;
    app.triage(&peer, strange, accept()).await;
    let reply = app.post(&champion, &approve(strange), None).await;
    assert_eq!(scope_refusal(&reply), out_of_scope, "{}", reply.json());
}

#[tokio::test]
async fn a_champion_who_endorses_leaves_a_developer_s_exception_to_a_ciso_or_an_administrator() {
    let app = App::new("endorsed").await;
    let (champion_id, champion) = app.signed_in("champion", Role::SecurityChampion).await;
    let (peer_id, peer) = app.signed_in("peer", Role::SecurityChampion).await;
    let (dev_id, dev) = app.signed_in("dev", Role::Developer).await;
    let (_, ciso) = app.signed_in("ciso", Role::Ciso).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    for account in [champion_id, peer_id, dev_id] {
        fixtures::grant(&app.db, Some(account), None, "repository", repository)
            .await
            .expect("grant");
    }
    settings::put(
        &app.db,
        "four_eyes_champion_approves",
        "developers_endorsed",
    )
    .await
    .expect("scope");
    let approve = |issue: i64| format!("/api/v1/exceptions/{issue}/approve");
    let pending = |token: &str| {
        let token = token.to_owned();
        let app = &app;
        async move { app.get(&token, "/api/v1/exceptions/pending").await.json() }
    };

    // The champion's approval of a developer's exception endorses it: the issue still waits, still the
    // developer's request, nobody named as its approver — and its history says who vouched for it.
    let endorsed = app.issue(repository, &hash(1)).await;
    app.triage(&dev, endorsed, accept()).await;
    let reply = app.post(&champion, &approve(endorsed), None).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
    let view = reply.json();
    assert_eq!(view["triageStatus"], "pending_approval", "{view}");
    assert_eq!(view["triageRequestedBy"], "dev");
    assert_eq!(view["triageApprovedBy"], Value::Null);
    assert_eq!(
        fixtures::pairs(
            &app.db,
            &format!(
                "select origin, actor from t_issue_triage_event where issue_id = {endorsed} order by id"
            ),
        )
        .await
        .expect("history"),
        vec![
            ("manual".to_owned(), "dev".to_owned()),
            ("endorsement".to_owned(), "champion".to_owned()),
        ]
    );

    // One endorsement is the step: another champion's is refused, and the queue said so beforehand.
    let queue = pending(&peer).await;
    assert_eq!(queue["endorses"], true, "{queue}");
    assert_eq!(queue["reservedIssues"], json!([endorsed]), "{queue}");
    assert_eq!(queue["issues"][0]["endorsedBy"], "champion", "{queue}");
    let reply = app.post(&peer, &approve(endorsed), None).await;
    assert_eq!(
        (
            reply.status,
            reply.json()["code"].as_str().map(str::to_owned)
        ),
        (
            StatusCode::CONFLICT,
            Some("exception-already-endorsed".to_owned())
        ),
        "{}",
        reply.json()
    );
    // The CISO reads the endorsement, is held back by nothing, and grants it: two names on the exception.
    let queue = pending(&ciso).await;
    assert_eq!(
        (&queue["endorses"], &queue["reservedIssues"]),
        (&json!(false), &json!([])),
        "{queue}"
    );
    assert_eq!(queue["issues"][0]["endorsedBy"], "champion", "{queue}");
    let reply = app.post(&ciso, &approve(endorsed), None).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
    let view = reply.json();
    assert_eq!(
        (
            &view["triageStatus"],
            &view["triageRequestedBy"],
            &view["triageApprovedBy"]
        ),
        (&json!("not_affected"), &json!("dev"), &json!("ciso")),
        "{view}"
    );

    // The CISO may grant without an endorsement; a developer's `fixed` is still the champion's to settle.
    let direct = app.issue(repository, &hash(2)).await;
    app.triage(&dev, direct, accept()).await;
    let reply = app.post(&ciso, &approve(direct), None).await;
    assert_eq!(
        reply.json()["triageStatus"],
        "not_affected",
        "{}",
        reply.json()
    );
    let fixed = app.issue(repository, &hash(3)).await;
    let asked = app.triage(&dev, fixed, json!({"status": "fixed"})).await;
    assert_eq!(
        asked.json()["triageStatus"],
        "pending_approval",
        "{}",
        asked.json()
    );
    let reply = app.post(&champion, &approve(fixed), None).await;
    assert_eq!(
        (
            &reply.json()["triageStatus"],
            &reply.json()["triageApprovedBy"]
        ),
        (&json!("fixed"), &json!("champion")),
        "{}",
        reply.json()
    );

    // Several at once, through the bulk door: each endorsed, nothing granted, said in the one audit entry.
    let first = app.issue(repository, &hash(4)).await;
    let second = app.issue(repository, &hash(5)).await;
    for issue in [first, second] {
        app.triage(&dev, issue, accept()).await;
    }
    let reply = app
        .post(
            &champion,
            "/api/v1/issues/triage",
            Some(json!({"ids": [first, second], "status": "not_affected",
                        "justification": "component_not_present", "comment": "Not shipped.", "expiresInDays": 90})),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
    assert!(
        reply
            .json()
            .as_array()
            .expect("issues")
            .iter()
            .all(|issue| issue["triageStatus"] == "pending_approval"),
        "{}",
        reply.json()
    );
    let sentences = app.audited("ISSUE_TRIAGED").await;
    assert!(
        sentences.iter().any(|s| s.starts_with(
            "champion | Exception endorsed: \"not_affected\" asked by dev on 2026-06-01T12:00:00Z, endorsed as asked — it waits for a CISO or an administrator to grant it"
        )),
        "{sentences:?}"
    );
    assert!(
        sentences
            .iter()
            .any(|s| s
                .ends_with("; 2 endorsed, waiting for a CISO or an administrator to grant them")),
        "{sentences:?}"
    );
}

#[tokio::test]
async fn a_request_turned_down_or_withdrawn_returns_under_review_with_its_reason() {
    let app = App::new("refused").await;
    let (dev_id, dev) = app.signed_in("dev", Role::Developer).await;
    let (other_id, other) = app.signed_in("other", Role::Developer).await;
    let (_, ciso) = app.signed_in("ciso", Role::Ciso).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    for id in [dev_id, other_id] {
        fixtures::grant(&app.db, Some(id), None, "repository", repository)
            .await
            .expect("grant");
    }
    let refused = app.issue(repository, &hash(1)).await;
    let withdrawn = app.issue(repository, &hash(2)).await;
    for id in [refused, withdrawn] {
        assert_eq!(app.triage(&dev, id, accept()).await.status, StatusCode::OK);
    }
    // 403: somebody who neither approves nor asked.
    let reply = app
        .post(
            &other,
            &format!("/api/v1/exceptions/{refused}/refuse"),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN, "{}", reply.json());

    let reply = app
        .post(
            &ciso,
            &format!("/api/v1/exceptions/{refused}/refuse"),
            Some(json!({"reason": "The package is shipped in the image."})),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
    assert_eq!(reply.json()["triageStatus"], "under_review");
    assert_eq!(
        reply.json()["triageComment"],
        "The package is shipped in the image."
    );
    assert_eq!(reply.json()["triageRequestedBy"], Value::Null);
    let reply = app
        .post(
            &dev,
            &format!("/api/v1/exceptions/{withdrawn}/refuse"),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
    assert_eq!(reply.json()["triageStatus"], "under_review");
    let sentences = app.audited("ISSUE_TRIAGED").await;
    assert!(
        sentences
            .iter()
            .any(|s| s.starts_with("ciso | Exception turned down: \"not_affected\" asked by dev")),
        "{sentences:?}"
    );
    assert!(
        sentences
            .iter()
            .any(|s| s.starts_with("dev | Exception withdrawn by its author:")),
        "{sentences:?}"
    );
}

#[tokio::test]
async fn the_audit_dossier_is_signed_and_served_to_the_audit_readers_only() {
    let app = App::new("dossier").await;
    let (_, reader) = app.signed_in("reader", Role::AuditReader).await;
    let (_, ciso) = app.signed_in("ciso", Role::Ciso).await;
    let (_, admin) = app.signed_in("admin", Role::Admin).await;
    let (_, dev) = app.signed_in("dev", Role::User).await;
    let repository = app.repository("https://git.example.com/a.git").await;
    let issue = app.issue(repository, &hash(1)).await;
    for token in [&admin, &ciso] {
        assert_eq!(
            app.triage(token, issue, accept()).await.status,
            StatusCode::OK
        );
    }
    let path = "/api/v1/audit-log/dossier.zip?from=2026-05-01&to=2026-06-30";

    // 401 without a session, 403 for a role outside the audit trail's readers, 400 for a period it refuses.
    assert_eq!(
        app.call(Method::GET, path, None, None).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(app.get(&dev, path).await.status, StatusCode::FORBIDDEN);
    for bad in [
        "/api/v1/audit-log/dossier.zip",
        "/api/v1/audit-log/dossier.zip?from=2026-06-30&to=2026-05-01",
        "/api/v1/audit-log/dossier.zip?from=2026-5-1&to=2026-06-30",
        "/api/v1/audit-log/dossier.zip?from=2010-01-01&to=2026-06-30",
    ] {
        let reply = app.get(&reader, bad).await;
        assert_eq!(
            reply.status,
            StatusCode::BAD_REQUEST,
            "{bad}: {}",
            reply.json()
        );
    }

    for token in [&reader, &ciso] {
        let reply = app.get(token, path).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
        assert_eq!(reply.header("content-type"), "application/zip");
        assert!(
            reply
                .header("content-disposition")
                .contains("vectispire-audit-dossier-2026-05-01-2026-06-30.zip"),
            "{}",
            reply.header("content-disposition")
        );
        let files =
            vectispire_domain::checklists::document_zip::entries(&reply.bytes).expect("a zip");
        let names: Vec<&str> = files.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            [
                "dossier.json",
                "dossier.json.sig",
                "exceptions.json",
                "triage_rules.json",
                "triage_decisions.json",
                "audit_log.json",
                "audit_verification.json",
                "coverage.json",
                "scanner_versions.json",
                "VERIFY.txt",
            ]
        );
        // One signature over a manifest that pins every file.
        let published = app
            .call(Method::GET, "/api/v1/crypto/public-key.pub", None, None)
            .await;
        let key =
            vectispire_crypto::cosign::PublicKey::parse(&String::from_utf8_lossy(&published.bytes))
                .expect("key");
        let manifest = &files[0].1;
        assert!(
            key.verify(manifest, &String::from_utf8_lossy(&files[1].1)),
            "dossier.json.sig verifies"
        );
        // The offline verifier knows this document as the control plane writes it (S-14).
        let offline = vectispire_verify::verify(
            "dossier.zip",
            &reply.bytes,
            &vectispire_verify::Inputs {
                public_key: Some(String::from_utf8_lossy(&published.bytes).into_owned()),
                ..vectispire_verify::Inputs::default()
            },
        );
        assert_eq!(
            (offline.kind, offline.verdict),
            (
                vectispire_verify::Kind::AuditDossier,
                vectispire_verify::Verdict::Valid
            ),
            "{offline:#?}"
        );
        for (name, _) in &files[2..9] {
            assert!(
                offline.checks.iter().any(|c| c.ok && &c.name == name),
                "{name} was not checked: {offline:#?}"
            );
        }
        let document: Value = serde_json::from_slice(manifest).expect("manifest");
        assert_eq!(document["schema"], "vectispire-audit-dossier");
        assert_eq!(document["signing_key_id"], key.key_id());
        assert_eq!(document["period"]["from"], "2026-05-01");
        assert_eq!(
            document["period"]["until_exclusive"],
            "2026-07-01T00:00:00Z"
        );
        for (listed, (name, bytes)) in document["files"]
            .as_array()
            .expect("files")
            .iter()
            .zip(&files[2..9])
        {
            assert_eq!(listed["path"], name.as_str());
            assert_eq!(listed["sha256"], sha256_hex(bytes), "{name}");
        }
        // The exception with its two people, the decisions of the period, the chain verified.
        let exceptions: Value = serde_json::from_slice(&files[2].1).expect("exceptions");
        let entry = &exceptions[0];
        assert_eq!(
            (
                &entry["issueId"],
                &entry["requestedBy"],
                &entry["approvedBy"],
                &entry["approval"]
            ),
            (
                &json!(issue),
                &json!("admin"),
                &json!("ciso"),
                &json!("four_eyes")
            )
        );
        let decisions: Value = serde_json::from_slice(&files[4].1).expect("decisions");
        assert_eq!(decisions.as_array().map(Vec::len), Some(2), "{decisions}");
        let verification: Value = serde_json::from_slice(&files[6].1).expect("verification");
        assert_eq!(verification["intact"], true, "{verification}");
        let coverage: Value = serde_json::from_slice(&files[7].1).expect("coverage");
        assert_eq!(coverage["source"], "last-scan-per-target", "{coverage}");
    }
    // Each one taken is in the trail, with the manifest's digest.
    let taken = app.audited("AUDIT_DOSSIER_EXPORTED").await;
    assert_eq!(taken.len(), 2, "{taken:?}");
    assert!(taken[0].starts_with("reader | "), "{taken:?}");
}
