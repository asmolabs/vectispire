//! The integrations that call in, against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL):
//! the tracker webhook and the published badge — Java's `TicketWebhookAuthRoutesTest`,
//! `TicketWebhookCannotSettleTest`, `TicketWebhookInputTest`, `TicketingRoutesTest` (its webhook cases),
//! `TrackerRefusalRoutesTest`, `TrackerWebhookSuspensionRoutesTest`, `BadgeRoutesTest`,
//! `ScorecardRoutesTest` and `SecurityHeadersRoutesTest`'s badge case, carried. Fails without the URL:
//! a suite that skips itself reports green having checked nothing.

#![allow(clippy::expect_used, clippy::too_many_lines)]

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::SocketAddr;
use tower::ServiceExt as _;
use vectispire_crypto::{Context, EncryptionKey};
use vectispire_domain::role::Role;
use vectispire_domain::scorecard::{self, SecurityGrade};
use vectispire_kernel::instant::Instant;
use vectispire_server::clock::Clock;
use vectispire_server::{AppState, router};
use vectispire_storage::fixtures::{self, BacklogIssue, HistoryScan};
use vectispire_storage::{Database, settings, users};

const PASSWORD: &str = "a long enough passphrase";
const WEBHOOK: &str = "/api/v1/tickets/webhook";
const SECRET: &str = "s3cr3t-partage";

/// `TicketWebhookAuthRoutesTest.BODY`, and its signature under `shared-with-gitlab` as the JVM computed it
/// (`parity/Inbound.java`).
const GITLAB_BODY: &str =
    "{\"object_attributes\":{\"iid\":42,\"state\":\"closed\"},\"event_type\":\"issue\"}";
const GITLAB_BODY_SIGNATURE: &str =
    "sha256=78284ca676f02708a975e2ae025bfc512fbae32b2e325181420ccac4b5a45367";

fn now() -> Instant {
    Instant::utc(2026, 9, 1, 10, 0, 0).expect("instant")
}

fn key() -> EncryptionKey {
    EncryptionKey::derive("BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU=").expect("key")
}

fn false_positive(key: &str, who: &str) -> String {
    format!(
        r#"{{"issue":{{"key":"{key}","fields":{{"status":{{"name":"Closed"}},"resolution":{{"name":"False Positive"}}}}}},
            "user":{{"displayName":"{who}"}},"webhookEvent":"jira:issue_updated"}}"#
    )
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
}

impl App {
    async fn new(name: &str) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_inbound_{name}"))
            .await
            .expect("a fresh database");
        Self::on(db)
    }

    /// Another control plane on the same database — the instance a balancer would send to next, with
    /// its own memory.
    fn instance(&self) -> Self {
        Self::on(self.db.clone())
    }

    fn on(db: Database) -> Self {
        Self::with_controls(db, vectispire_server::controls::Controls::default())
    }

    /// An instance with the deployment's controls — its webhook ceiling among them.
    fn with_controls(db: Database, controls: vectispire_server::controls::Controls) -> Self {
        let state = AppState::builder(db.clone(), Clock::fixed(now()), vec![key()])
            .controls(controls)
            .build()
            .expect("state");
        let router =
            router(state, None).layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        Self { router, db }
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: impl Into<Body>,
    ) -> Reply {
        // The peer as a socket hands it: `MockConnectInfo` only feeds axum's own extractor.
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .extension(ConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))))
            .header(header::USER_AGENT, "tracker-test");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let response = self
            .router
            .clone()
            .oneshot(request.body(body.into()).expect("request"))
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

    async fn deliver(&self, provider: &str, headers: &[(&str, &str)], body: &str) -> Reply {
        let mut all = vec![("content-type", "application/json")];
        all.extend_from_slice(headers);
        self.send(
            Method::POST,
            &format!("{WEBHOOK}/{provider}"),
            &all,
            body.to_owned(),
        )
        .await
    }

    async fn jira(&self, body: &str) -> Reply {
        self.deliver("jira", &[("x-vectispire-token", SECRET)], body)
            .await
    }

    /// The column as given: a ciphertext of another key, a value in the clear.
    async fn stored_secret(&self, value: &str) {
        settings::put(&self.db, "ticket_webhook_secret", value)
            .await
            .expect("secret");
    }

    /// The secret as the settings route stores it: sealed for its setting.
    async fn secret(&self, value: &str) {
        let sealed = vectispire_crypto::Keyring::from(key())
            .seal(value, &Context::ticket_webhook_secret())
            .expect("seal");
        self.stored_secret(&sealed).await;
    }

    async fn switch(&self, integration: &str, enabled: bool) {
        fixtures::execute(
            &self.db,
            &format!("delete from t_integration where integration_key = '{integration}'"),
        )
        .await
        .expect("switch");
        fixtures::execute(
            &self.db,
            &format!(
                "insert into t_integration (integration_key, enabled, updated_by) values ('{integration}', {}, 'test')",
                if enabled { "true" } else { "false" }
            ),
        )
        .await
        .expect("switch");
    }

    async fn repository(&self, name: &str) -> i64 {
        fixtures::repository(
            &self.db,
            &format!("https://example.invalid/{name}.git"),
            name,
        )
        .await
        .expect("repository")
    }

    /// An open critical under review on a repository of its own, carrying `ticket_ref`.
    async fn ticketed(&self, fingerprint: &str, ticket_ref: &str, ticket_url: Option<&str>) -> i64 {
        let repository = self.repository(fingerprint).await;
        let id = fixtures::backlog_issue(
            &self.db,
            &BacklogIssue {
                repository: Some(repository),
                container: None,
                fingerprint,
                kind: "vulnerability",
                severity: Some("CRITICAL"),
                identifier: "CVE-2021-44228",
                package_name: None,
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
        let url = ticket_url.map_or_else(|| "null".to_owned(), |u| format!("'{u}'"));
        fixtures::execute(
            &self.db,
            &format!(
                "update t_issue set ticket_ref = '{ticket_ref}', ticket_url = {url} where id = {id}"
            ),
        )
        .await
        .expect("ticket");
        id
    }

    async fn column(&self, id: i64, column: &str) -> Option<String> {
        fixtures::texts(
            &self.db,
            &format!("select coalesce({column}, '<null>') from t_issue where id = {id}"),
        )
        .await
        .expect("column")
        .pop()
        .filter(|value| value != "<null>")
    }

    /// The audit entries of one operation, in no particular order — an entry's id is a UUID and the
    /// clock is fixed: (resource, "actor | address | description").
    async fn audited(&self, operation: &str) -> Vec<(String, String)> {
        fixtures::pairs(
            &self.db,
            &format!(
                "select coalesce(resource_id, ''), concat(coalesce(user_id, ''), ' | ', coalesce(ip_address, ''), ' | ', description)
                   from t_audit_log where operation_type = '{operation}' order by id"
            ),
        )
        .await
        .expect("audit")
    }

    async fn count(&self, sql: &str) -> i64 {
        fixtures::scalar(&self.db, sql).await.expect("count")
    }

    async fn token(&self, name: &str, role: Role) -> (i64, String) {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        let id = users::insert(&self.db, name, None, role, &hash, false, now())
            .await
            .expect("account");
        let reply = self
            .send(
                Method::POST,
                "/api/v1/auth/login",
                &[("content-type", "application/json")],
                json!({"username": name, "password": PASSWORD}).to_string(),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
        // An administrator administers only on a session that proved a second factor (ASVS V6.3.3).
        vectispire_storage::fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        (id, reply.body["token"].as_str().expect("token").to_owned())
    }

    async fn as_caller(&self, method: Method, path: &str, token: &str) -> Reply {
        let bearer = format!("Bearer {token}");
        self.send(
            method,
            path,
            &[("authorization", bearer.as_str())],
            Body::empty(),
        )
        .await
    }
}

// ---------------------------------------------------------------- the webhook's authentication

#[tokio::test]
async fn with_no_secret_the_route_accepts_nothing_and_says_why() {
    let app = App::new("webhook_unset").await;
    let issue = app.ticketed("fp-webhook-settle", "SEC-1234", None).await;
    let reply = app
        .jira(&false_positive("SEC-1234", "Responsable Securite"))
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(
        reply.headers[header::CONTENT_TYPE],
        "application/problem+json"
    );
    assert_eq!(
        reply.detail(),
        "The ticket webhook is not configured on this instance: an administrator has to set its secret first"
    );
    assert_eq!(reply.body["code"], "forbidden");
    assert!(reply.body.get("actionTaken").is_none());
    assert_eq!(
        app.column(issue, "triage_status").await.as_deref(),
        Some("under_review")
    );
    assert_eq!(
        app.audited("LOGIN_BLOCKED").await,
        vec![(
            "ticket_webhook".to_owned(),
            "anonymous |  | Refused JIRA webhook from 10.0.0.7: no webhook secret is configured (first in 10 min from this address; more are counted, not recorded)".to_owned()
        )]
    );
}

#[tokio::test]
async fn a_secret_no_key_opens_refuses_the_tracker_rather_than_reopening() {
    let app = App::new("webhook_unreadable").await;
    app.stored_secret("v2:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        .await;
    let reply = app.deliver("gitlab", &[], GITLAB_BODY).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{}", reply.text);
    assert_eq!(reply.detail(), "Webhook authentication failed");
    let audited = app.audited("LOGIN_BLOCKED").await;
    assert!(
        audited[0].1.contains(
            "Refused GITLAB webhook: the stored secret cannot be decrypted, from 10.0.0.7"
        ),
        "{audited:?}"
    );
}

/// A secret in the clear is what a hand on the database writes without the key: presenting it opens nothing,
/// and the issue keeps its status. Java took it for a secret stored before encryption, so writing the setting
/// was enough to move triage statuses through an anonymous route.
#[tokio::test]
async fn a_secret_stored_in_the_clear_is_refused_even_presented() {
    let app = App::new("webhook_clear").await;
    let issue = app.ticketed("fp-webhook-clear", "SEC-1234", None).await;
    app.stored_secret(SECRET).await;
    let reply = app
        .jira(&false_positive("SEC-1234", "Responsable Securite"))
        .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{}", reply.text);
    assert_eq!(reply.detail(), "Webhook authentication failed");
    assert_eq!(
        app.column(issue, "triage_status").await.as_deref(),
        Some("under_review")
    );
    // Sealed, the same secret settles it: the refusal was the clear storage, nothing else.
    app.secret(SECRET).await;
    let reply = app
        .jira(&false_positive("SEC-1234", "Responsable Securite"))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
}

#[tokio::test]
async fn with_a_secret_an_unsigned_or_wrongly_signed_call_is_refused() {
    let app = App::new("webhook_unsigned").await;
    app.secret("shared-with-gitlab").await;
    for headers in [
        vec![],
        vec![("x-gitlab-token", "guessed")],
        vec![("x-vectispire-token", "shared-with-gitlab")],
    ] {
        let reply = app.deliver("gitlab", &headers, GITLAB_BODY).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{headers:?}");
        assert_eq!(
            reply.headers[header::CONTENT_TYPE],
            "application/problem+json"
        );
        assert_eq!(reply.body["status"], 401);
        assert_eq!(reply.body["code"], "authentication-required");
        assert_eq!(reply.detail(), "Webhook authentication failed");
        assert!(reply.body.get("matched").is_none());
    }
    // The secret verbatim is not GitHub's signature.
    let verbatim = app
        .deliver(
            "github",
            &[("x-hub-signature-256", "shared-with-gitlab")],
            GITLAB_BODY,
        )
        .await;
    assert_eq!(verbatim.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn each_trackers_own_token_is_accepted() {
    let app = App::new("webhook_accepted").await;
    app.secret("shared-with-gitlab").await;
    let gitlab = app
        .deliver(
            "gitlab",
            &[("x-gitlab-token", "shared-with-gitlab")],
            GITLAB_BODY,
        )
        .await;
    assert_eq!(gitlab.status, StatusCode::OK, "{}", gitlab.text);
    assert_eq!(
        gitlab.body,
        json!({"matched": false, "issueId": null, "issueIds": [], "ticketRef": "42",
               "actionTaken": "No matching Vectispire issue found"})
    );
    // The signature the JVM computed over the exact bytes posted.
    let github = app
        .deliver(
            "github",
            &[("x-hub-signature-256", GITLAB_BODY_SIGNATURE)],
            GITLAB_BODY,
        )
        .await;
    assert_eq!(github.status, StatusCode::OK, "{}", github.text);
    assert_eq!(
        github.body["actionTaken"],
        "No ticket reference extracted from payload"
    );
    // A sealed secret, as the settings screen stores it, opens the same way.
    app.secret(SECRET).await;
    let sealed = app
        .jira(r#"{"issue":{"key":"SEC-404","fields":{"status":{"name":"Open"}}}}"#)
        .await;
    assert_eq!(sealed.status, StatusCode::OK, "{}", sealed.text);
    assert_eq!(sealed.body["ticketRef"], "SEC-404");
}

#[tokio::test]
async fn a_provider_it_does_not_know_and_a_body_that_is_not_json_are_400_problems() {
    let app = App::new("webhook_malformed").await;
    app.secret("shared-with-gitlab").await;
    let unknown = app
        .deliver(
            "bitbucket",
            &[("x-vectispire-token", "shared-with-gitlab")],
            GITLAB_BODY,
        )
        .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        unknown.headers[header::CONTENT_TYPE],
        "application/problem+json"
    );
    assert_eq!(unknown.detail(), "Unsupported provider: bitbucket");
    let not_json = app
        .deliver(
            "gitlab",
            &[("x-gitlab-token", "shared-with-gitlab")],
            "{not json",
        )
        .await;
    assert_eq!(not_json.status, StatusCode::BAD_REQUEST);
    assert_eq!(not_json.detail(), "Malformed JSON body");
    let empty = app
        .deliver("gitlab", &[("x-gitlab-token", "shared-with-gitlab")], "")
        .await;
    assert_eq!(empty.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        empty.detail(),
        "The request body could not be read: it is not JSON, or not the shape this route expects."
    );
    // Jackson ignores what follows the first value.
    let trailing = app
        .deliver(
            "gitlab",
            &[("x-gitlab-token", "shared-with-gitlab")],
            "{\"object_attributes\":{\"iid\":7}} trailing",
        )
        .await;
    assert_eq!(trailing.status, StatusCode::OK, "{}", trailing.text);
    assert_eq!(trailing.body["ticketRef"], "7");
}

#[tokio::test]
async fn the_none_provider_fails_as_java_fails_it_after_remembering_the_body() {
    let app = App::new("webhook_none").await;
    app.secret(SECRET).await;
    let reply = app
        .deliver("none", &[("x-vectispire-token", SECRET)], "{\"a\":1}")
        .await;
    assert_eq!(
        reply.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        reply.text
    );
    assert_eq!(reply.body["code"], "unexpected-failure");
    assert_eq!(
        app.count("select count(*) from t_webhook_delivery").await,
        1
    );
}

// ---------------------------------------------------------------- what an authenticated tracker may do

#[tokio::test]
async fn a_tracker_is_not_an_approver_and_its_claimed_author_stays_reported_data() {
    let app = App::new("webhook_queue").await;
    app.secret(SECRET).await;
    let issue = app.ticketed("fp-webhook-author", "SEC-1235", None).await;
    let reply = app
        .jira(&false_positive("SEC-1235", "Responsable Securite"))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    let action = "Queued as pending_approval (not_affected, vulnerable_code_not_in_execute_path) from JIRA_webhook";
    assert_eq!(
        reply.body,
        json!({"matched": true, "issueId": issue, "issueIds": [issue], "ticketRef": "SEC-1235", "actionTaken": action})
    );
    assert_eq!(
        app.column(issue, "triage_status").await.as_deref(),
        Some("pending_approval")
    );
    assert_eq!(
        app.column(issue, "triage_requested_status")
            .await
            .as_deref(),
        Some("not_affected")
    );
    assert_eq!(
        app.column(issue, "triage_justification").await.as_deref(),
        Some("vulnerable_code_not_in_execute_path")
    );
    assert_eq!(
        app.column(issue, "triaged_by").await.as_deref(),
        Some("JIRA_webhook")
    );
    assert_eq!(
        app.column(issue, "triage_comment").await.as_deref(),
        Some(
            "Status updated from JIRA ticket SEC-1235 (reported by the tracker as: Responsable Securite)"
        )
    );
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_issue where id = {issue} and triage_expires_at is null"
        ))
        .await,
        1
    );
    assert_eq!(
        app.audited("TICKET_SYNCED").await,
        vec![(
            issue.to_string(),
            format!(
                "JIRA_webhook | 10.0.0.7 | Issue triage automatically synchronized from JIRA ticket SEC-1235: {action}"
            )
        )]
    );
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_issue_triage_event where issue_id = {issue} and actor = 'JIRA_webhook' and to_status = 'pending_approval'"
        ))
        .await,
        1
    );
}

#[tokio::test]
async fn a_refusal_is_an_accepted_exposure_queued_with_a_proposed_review() {
    let app = App::new("webhook_refusal").await;
    app.secret(SECRET).await;
    let issue = app
        .ticketed(
            "refusal-github",
            "123456",
            Some("https://github.com/owner/repo/issues/123456"),
        )
        .await;
    let body = r#"{"action":"closed","issue":{"number":123456,"state":"closed","state_reason":"not_planned",
                   "html_url":"https://github.com/owner/repo/issues/123456","body":"We will not schedule this."},
                   "sender":{"login":"maintainer"}}"#;
    let signature = format!(
        "sha256={}",
        vectispire_kernel::digest::hmac_sha256_hex(SECRET.as_bytes(), body)
    );
    let reply = app
        .deliver(
            "github",
            &[("x-hub-signature-256", signature.as_str())],
            body,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(
        reply.body["actionTaken"],
        "Queued as pending_approval (will_not_fix) from GITHUB_webhook"
    );
    assert_eq!(
        app.column(issue, "triage_status").await.as_deref(),
        Some("pending_approval")
    );
    assert_eq!(app.column(issue, "triage_justification").await, None);
    assert_eq!(
        app.column(issue, "triage_requested_status")
            .await
            .as_deref(),
        Some("will_not_fix")
    );
    // Ninety days proposed, from the delivery's instant.
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_issue where id = {issue} and triage_expires_at >= '2026-11-30 10:00:00' and triage_expires_at < '2026-11-30 10:00:01'"
        ))
        .await,
        1
    );
}

#[tokio::test]
async fn a_settled_decision_is_not_moved_and_a_contradiction_is_recorded() {
    let app = App::new("webhook_settled").await;
    app.secret(SECRET).await;
    let issue = app.ticketed("settled", "SEC-777", None).await;
    fixtures::execute(
        &app.db,
        &format!("update t_issue set triage_status = 'will_not_fix' where id = {issue}"),
    )
    .await
    .expect("settle");
    let reply = app.jira(&false_positive("SEC-777", "Team lead")).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(
        reply.body["actionTaken"],
        "Tracker says not_affected, the issue stays will_not_fix; nothing changed"
    );
    assert_eq!(
        app.column(issue, "triage_status").await.as_deref(),
        Some("will_not_fix")
    );
    assert_eq!(
        app.audited("TRIAGE_CONTRADICTED_BY_TRACKER").await,
        vec![(
            issue.to_string(),
            "JIRA_webhook | 10.0.0.7 | JIRA ticket SEC-777: Tracker says not_affected, the issue stays will_not_fix; nothing changed — Status updated from JIRA ticket SEC-777 (reported by the tracker as: Team lead)".to_owned()
        )]
    );
    // Agreeing is a plain sync, no contradiction.
    let agrees = app
        .jira(
            r#"{"issue":{"key":"SEC-777","fields":{"resolution":{"name":"Won't Fix"}}},"comment":{"body":"again"}}"#,
        )
        .await;
    assert_eq!(
        agrees.body["actionTaken"],
        "Tracker agrees with the settled decision will_not_fix; nothing changed"
    );
    assert_eq!(app.audited("TRIAGE_CONTRADICTED_BY_TRACKER").await.len(), 1);
    assert_eq!(app.audited("TICKET_SYNCED").await.len(), 1);
}

#[tokio::test]
async fn a_plain_update_names_the_integration_as_its_actor() {
    let app = App::new("webhook_update").await;
    app.secret(SECRET).await;
    let issue = app.ticketed("plain", "SEC-1236", None).await;
    let reply = app
        .jira(
            r#"{"issue":{"key":"SEC-1236","fields":{"status":{"name":"In Progress"}}},
                "user":{"displayName":"Somebody Else"},"webhookEvent":"jira:issue_updated"}"#,
        )
        .await;
    assert_eq!(
        reply.body["actionTaken"],
        "Ticket updated on JIRA (status: In Progress)"
    );
    assert_eq!(
        app.audited("TICKET_SYNCED").await,
        vec![(
            issue.to_string(),
            "JIRA_webhook | 10.0.0.7 | Ticket update received from JIRA for SEC-1236 (status: In Progress) (reported by the tracker as: Somebody Else)".to_owned()
        )]
    );
    assert_eq!(
        app.column(issue, "triage_status").await.as_deref(),
        Some("under_review")
    );
}

#[tokio::test]
async fn a_delivery_replayed_later_is_not_acted_on_twice() {
    let app = App::new("webhook_replay").await;
    app.secret(SECRET).await;
    let issue = app.ticketed("fp-webhook-replay", "SEC-5555", None).await;
    let body = false_positive("SEC-5555", "Lead");
    assert_eq!(app.jira(&body).await.status, StatusCode::OK);
    // An approver turns it down.
    fixtures::execute(
        &app.db,
        &format!("update t_issue set triage_status = 'under_review' where id = {issue}"),
    )
    .await
    .expect("turned down");
    let replay = app.jira(&body).await;
    assert_eq!(replay.status, StatusCode::OK);
    assert_eq!(
        replay.body,
        json!({"matched": false, "issueId": null, "issueIds": [], "ticketRef": null,
               "actionTaken": "Delivery already processed"})
    );
    assert_eq!(
        app.column(issue, "triage_status").await.as_deref(),
        Some("under_review")
    );
    // Remembered under the JVM's hash of `jira:<body>`.
    let hash = vectispire_domain::tickets::delivery_hash(
        vectispire_domain::ticket_provider::TicketProvider::Jira,
        &body,
    );
    assert_eq!(
        app.count(&format!("select count(*) from t_webhook_delivery where body_hash = '{hash}' and provider = 'jira'"))
            .await,
        1
    );
}

#[tokio::test]
async fn every_issue_carrying_the_ticket_is_synced_and_a_forge_number_is_scoped() {
    let app = App::new("webhook_many").await;
    app.secret(SECRET).await;
    let first = app.ticketed("shared-1", "SEC-77", None).await;
    let second = app.ticketed("shared-2", "SEC-77", None).await;
    let reply = app.jira(&false_positive("SEC-77", "Lead")).await;
    assert_eq!(reply.body["issueId"], first);
    assert_eq!(reply.body["issueIds"], json!([first, second]));
    let action = "Queued as pending_approval (not_affected, vulnerable_code_not_in_execute_path) from JIRA_webhook";
    assert_eq!(
        reply.body["actionTaken"],
        format!("issue {first}: {action}; issue {second}: {action}")
    );

    // A GitLab iid matches the reference stored with and without its `#`, in the configured repository.
    let hashed = app.ticketed("iid-hashed", "#205", None).await;
    let bare = app.ticketed("iid-bare", "205", None).await;
    settings::put(&app.db, "ticket_provider", "gitlab")
        .await
        .expect("provider");
    settings::put(&app.db, "ticket_project", " group/proj ")
        .await
        .expect("project");
    app.switch("tracker.gitlab", true).await;
    let gitlab = |iid: u32, project: &str, url: &str| {
        format!(
            r#"{{"object_kind":"issue","user":{{"username":"dev"}},"project":{{"path_with_namespace":"{project}"}},
                "object_attributes":{{"iid":{iid},"state":"closed","title":"False positive: not used","description":"","url":"{url}"}}}}"#
        )
    };
    let matched = app
        .deliver(
            "gitlab",
            &[("x-gitlab-token", SECRET)],
            &gitlab(
                205,
                "Group/Proj",
                "https://gitlab.com/group/proj/-/issues/205",
            ),
        )
        .await;
    assert_eq!(matched.status, StatusCode::OK, "{}", matched.text);
    assert_eq!(matched.body["issueIds"], json!([hashed, bare]));

    // Another repository's issue 306 moves nothing.
    let with_url = app
        .ticketed(
            "other-url",
            "#306",
            Some("https://gitlab.com/group/proj/-/issues/306"),
        )
        .await;
    let without_url = app.ticketed("other-bare", "306", None).await;
    let other = app
        .deliver(
            "gitlab",
            &[("x-gitlab-token", SECRET)],
            &gitlab(
                306,
                "someone/else",
                "https://gitlab.com/someone/else/-/issues/306",
            ),
        )
        .await;
    assert_eq!(other.body["matched"], false);
    for id in [with_url, without_url] {
        assert_eq!(
            app.column(id, "triage_status").await.as_deref(),
            Some("under_review")
        );
    }
}

#[tokio::test]
async fn a_long_comment_is_clipped_and_the_decision_still_queued() {
    let app = App::new("webhook_long").await;
    app.secret(SECRET).await;
    let issue = app.ticketed("fp-webhook-long", "SEC-4242", None).await;
    let body = format!(
        r#"{{"issue":{{"key":"SEC-4242","fields":{{"status":{{"name":"Closed"}},"resolution":{{"name":"False Positive"}}}}}},
            "comment":{{"body":"{}"}}}}"#,
        "w".repeat(16_100)
    );
    assert_eq!(app.jira(&body).await.status, StatusCode::OK);
    assert_eq!(
        app.column(issue, "triage_status").await.as_deref(),
        Some("pending_approval")
    );
    assert_eq!(
        app.column(issue, "triage_comment").await.map(|c| c.len()),
        Some(16_000)
    );
}

// ---------------------------------------------------------------- a suspended tracker

#[tokio::test]
async fn a_suspended_trackers_delivery_is_ignored_remembered_and_never_applied_later() {
    let app = App::new("webhook_suspended").await;
    app.secret(SECRET).await;
    let issue = app.ticketed("fp-suspended", "SEC-4401", None).await;
    let body = false_positive("SEC-4401", "Security lead");
    app.switch("tracker.jira", false).await;
    let ignored = app.jira(&body).await;
    assert_eq!(ignored.status, StatusCode::OK);
    assert_eq!(ignored.body["matched"], false);
    assert_eq!(
        ignored.body["actionTaken"],
        "ignored_integration_disabled: the tracker.jira integration is disabled on this installation and nothing was applied; a platform governor enables it with PUT /api/v1/integrations/tracker.jira/enabled"
    );
    assert_eq!(
        app.column(issue, "triage_status").await.as_deref(),
        Some("under_review")
    );
    assert_eq!(
        app.count("select count(*) from t_webhook_delivery").await,
        1
    );

    app.switch("tracker.jira", true).await;
    assert_eq!(
        app.jira(&body).await.body["actionTaken"],
        "Delivery already processed"
    );
    assert_eq!(
        app.column(issue, "triage_status").await.as_deref(),
        Some("under_review")
    );
    let fresh = app
        .jira(&false_positive("SEC-4401", "Security lead, again"))
        .await;
    assert_eq!(fresh.body["matched"], true);
    assert_eq!(
        app.column(issue, "triage_status").await.as_deref(),
        Some("pending_approval")
    );

    // A delivery without the secret is still refused, and learns nothing of the switch.
    app.switch("tracker.jira", false).await;
    let refused = app
        .deliver("jira", &[("x-vectispire-token", "not-the-secret")], &body)
        .await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_configured_trackers_suspension_holds_on_another_providers_path() {
    let app = App::new("webhook_other_path").await;
    app.secret(SECRET).await;
    let issue = app.ticketed("fp-other-path", "SEC-4403", None).await;
    settings::put(&app.db, "ticket_provider", "gitlab")
        .await
        .expect("provider");
    app.switch("tracker.gitlab", false).await;
    app.switch("tracker.jira", true).await;
    let reply = app.jira(&false_positive("SEC-4403", "Lead")).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(
        reply.body["actionTaken"]
            .as_str()
            .is_some_and(|a| a.starts_with("ignored_integration_disabled: the tracker.gitlab")),
        "{}",
        reply.text
    );
    assert_eq!(
        app.column(issue, "triage_status").await.as_deref(),
        Some("under_review")
    );
    // No row for a tracker is off, as for every integration (decision 0040 §5).
    settings::put(&app.db, "ticket_provider", "none")
        .await
        .expect("provider");
    fixtures::execute(
        &app.db,
        "delete from t_integration where integration_key = 'tracker.jira'",
    )
    .await
    .expect("no row");
    let unswitched = app.jira(&false_positive("SEC-4403", "Lead, later")).await;
    assert!(
        unswitched.body["actionTaken"]
            .as_str()
            .is_some_and(|a| a.starts_with("ignored_integration_disabled: the tracker.jira"))
    );
}

// ---------------------------------------------------------------- the ceilings

#[tokio::test]
async fn thirty_refused_deliveries_from_one_address_write_two_audit_entries() {
    let app = App::new("webhook_sparse").await;
    app.secret(SECRET).await;
    for attempt in 0..30 {
        let wrong = format!("wrong-{attempt}");
        let reply = app
            .deliver(
                "jira",
                &[("x-vectispire-token", wrong.as_str())],
                &format!("{{\"attempt\":{attempt}}}"),
            )
            .await;
        assert_eq!(
            reply.status,
            StatusCode::UNAUTHORIZED,
            "each refusal is still answered"
        );
    }
    let audited = app.audited("LOGIN_BLOCKED").await;
    assert_eq!(audited.len(), 2, "{audited:?}");
    // The first refusal and the one reaching the ceiling.
    for note in [
        "(first in 10 min from this address; more are counted, not recorded)",
        "(20 refusals from this address in 10 min)",
    ] {
        assert!(
            audited.iter().any(|(_, d)| d.ends_with(note)),
            "{note}: {audited:?}"
        );
    }
}

#[tokio::test]
async fn past_the_per_address_ceiling_a_delivery_is_answered_429_before_any_work() {
    let app = App::new("webhook_flood").await;
    for _ in 0..300 {
        assert_eq!(
            app.deliver("github", &[], "{}").await.status,
            StatusCode::FORBIDDEN
        );
    }
    let audited = app.audited("LOGIN_BLOCKED").await.len();
    let refused = app.deliver("github", &[], "{}").await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.headers[header::RETRY_AFTER], "1");
    assert_eq!(refused.body["retryAfterSeconds"], 1);
    assert_eq!(refused.body["code"], "rate-limited");
    assert_eq!(
        refused.detail(),
        "Too many webhook deliveries from this address. Try again in 1 seconds."
    );
    // Before any work: the flood's refusal is not audited — only the secret's first and twentieth were.
    assert_eq!((audited, app.audited("LOGIN_BLOCKED").await.len()), (2, 2));
}

#[tokio::test]
async fn the_ceiling_is_the_deployments_not_each_instances() {
    // Two instances behind a balancer: each one's memory has seen fewer than 300 deliveries, and
    // neither would refuse on its own.
    let first = App::new("webhook_shared").await;
    let second = first.instance();
    for _ in 0..200 {
        assert_eq!(
            first.deliver("github", &[], "{}").await.status,
            StatusCode::FORBIDDEN
        );
    }
    for _ in 0..100 {
        assert_eq!(
            second.deliver("github", &[], "{}").await.status,
            StatusCode::FORBIDDEN
        );
    }
    let audited = first.audited("LOGIN_BLOCKED").await.len();
    // The 301st of the minute, wherever it lands, is refused by the shared count — until the window
    // closes, a minute after 10:00:00, which the in-memory budget (one second here) would not say.
    for app in [&second, &first] {
        let refused = app.deliver("github", &[], "{}").await;
        assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(refused.headers[header::RETRY_AFTER], "60");
        assert_eq!(refused.body["retryAfterSeconds"], 60);
        assert_eq!(refused.body["code"], "rate-limited");
    }
    assert_eq!(first.audited("LOGIN_BLOCKED").await.len(), audited);
    assert_eq!(
        fixtures::scalar(&first.db, "select count(*) from t_rate_window")
            .await
            .expect("windows"),
        1
    );
}

/// `VECTISPIRE_WEBHOOK_REQUESTS_PER_WINDOW` read once, held by both layers: this instance's budget refuses
/// the fourth delivery it sees, and the count the instances share refuses the fourth of the window wherever it
/// lands — the same three, not the shipped 300 in either.
#[tokio::test]
async fn the_configured_ceiling_is_the_one_both_layers_count_against() {
    use vectispire_domain::rate_window::Ceiling;
    use vectispire_kernel::instant::Duration;
    use vectispire_server::controls::Controls;
    let controls = || Controls {
        webhook: Ceiling::webhook(3, Duration::minutes(1)).expect("ceiling"),
        ..Controls::default()
    };
    let lone = App::new("webhook_configured").await;
    let first = App::with_controls(lone.db.clone(), controls());
    for _ in 0..3 {
        assert_eq!(
            first.deliver("github", &[], "{}").await.status,
            StatusCode::FORBIDDEN
        );
    }
    // This instance's budget: three a minute refill one every twenty seconds.
    let refused = first.deliver("github", &[], "{}").await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.headers[header::RETRY_AFTER], "20");

    // Another instance, its own budget untouched: the shared count already holds three, so the window's
    // fourth is refused until the window closes.
    let second = App::with_controls(lone.db.clone(), controls());
    let refused = second.deliver("github", &[], "{}").await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.headers[header::RETRY_AFTER], "60");
}

#[tokio::test]
async fn a_body_past_a_megabyte_is_answered_413() {
    let app = App::new("webhook_oversized").await;
    app.secret(SECRET).await;
    let reply = app
        .deliver(
            "jira",
            &[("x-vectispire-token", SECRET)],
            &" ".repeat(1024 * 1024 + 1),
        )
        .await;
    assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(reply.body["code"], "content-too-large");
}

// ---------------------------------------------------------------- the published badge

#[tokio::test]
async fn nothing_is_published_until_somebody_publishes_it_and_then_anyone_reads_it() {
    let app = App::new("badge_publish").await;
    let (_, admin) = app.token("admin", Role::Admin).await;
    let id = app.repository("corp-order-service").await;
    let path = format!("/api/v1/scorecards/repositories/{id}/badge");

    let state = app.as_caller(Method::GET, &path, &admin).await;
    assert_eq!(state.status, StatusCode::OK);
    assert_eq!(
        state.body,
        json!({"published": false, "token": null, "url": null})
    );

    let published = app.as_caller(Method::POST, &path, &admin).await;
    assert_eq!(published.status, StatusCode::OK, "{}", published.text);
    let token = published.body["token"].as_str().expect("token").to_owned();
    assert_eq!(token.len(), 43);
    assert!(
        token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    );
    assert_ne!(token, id.to_string());
    let url = format!("/api/v1/scorecards/badges/{token}.svg");
    assert_eq!(
        published.body,
        json!({"published": true, "token": token, "url": url})
    );

    // Publishing again keeps the URL; one audit entry for one decision.
    let again = app.as_caller(Method::POST, &path, &admin).await;
    assert_eq!(again.body["token"], token);
    assert_eq!(
        app.audited("BADGE_PUBLISHED").await,
        vec![(
            format!("repository:{id}:badge"),
            format!(
                "admin | 10.0.0.7 | Security badge published for repository {id}: its grade is now readable by anyone holding the badge URL."
            )
        )]
    );

    // Anonymous, the Java bytes: never scanned is no data, not A+.
    let badge = app.send(Method::GET, &url, &[], Body::empty()).await;
    assert_eq!(badge.status, StatusCode::OK);
    assert_eq!(badge.headers[header::CONTENT_TYPE], "image/svg+xml");
    assert_eq!(badge.headers[header::CACHE_CONTROL], "max-age=300, public");
    assert_eq!(
        badge.headers["cross-origin-resource-policy"],
        "cross-origin"
    );
    assert!(!badge.headers.contains_key(header::PRAGMA));
    assert!(badge.headers.contains_key(header::CONTENT_SECURITY_POLICY));
    assert_eq!(badge.text, scorecard::badge(Some(SecurityGrade::NoData)));

    // Revoked: every README carrying the URL answers 404, as a token nobody issued does.
    let revoked = app.as_caller(Method::DELETE, &path, &admin).await;
    assert_eq!(
        revoked.body,
        json!({"published": false, "token": null, "url": null})
    );
    for gone in [
        url.as_str(),
        "/api/v1/scorecards/badges/aTokenNobodyEverIssued.svg",
    ] {
        let reply = app.send(Method::GET, gone, &[], Body::empty()).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND);
        assert_eq!(reply.detail(), "No badge under this token.");
    }
    assert_eq!(app.audited("BADGE_PUBLISHED").await.len(), 2);
    let revocation = format!("Security badge revoked for repository {id}.");
    assert!(
        app.audited("BADGE_PUBLISHED")
            .await
            .iter()
            .any(|(_, description)| description.ends_with(&revocation))
    );
    // The id-addressed route is gone.
    let enumerable = app
        .as_caller(
            Method::GET,
            &format!("/api/v1/scorecards/repositories/{id}/badge.svg"),
            &admin,
        )
        .await;
    assert_eq!(enumerable.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_badge_carries_the_grade_the_card_computes() {
    let app = App::new("badge_grade").await;
    let (_, admin) = app.token("admin", Role::Admin).await;
    let id = app.repository("corp-payment-service").await;
    let published = app
        .as_caller(
            Method::POST,
            &format!("/api/v1/scorecards/repositories/{id}/badge"),
            &admin,
        )
        .await;
    let url = published.body["url"].as_str().expect("url").to_owned();
    let read = || async { app.send(Method::GET, &url, &[], Body::empty()).await.text };

    let scan = |status: &'static str, sbom: Option<&'static str>| HistoryScan {
        repository: Some(id),
        container: None,
        status,
        created_at: now(),
        sbom,
        examined_types: None,
        plugin_steps: None,
        version: None,
        detected_languages: None,
    };
    // A scan in flight is not a grade.
    fixtures::history_scan(&app.db, &scan("running", None))
        .await
        .expect("scan");
    assert_eq!(read().await, scorecard::badge(Some(SecurityGrade::NoData)));
    fixtures::history_scan(&app.db, &scan("COMPLETED", None))
        .await
        .expect("scan");
    assert_eq!(read().await, scorecard::badge(Some(SecurityGrade::APlus)));

    let issue = |fingerprint: &'static str,
                 severity: &'static str,
                 kev: bool,
                 triage: &'static str,
                 state: &'static str| BacklogIssue {
        repository: Some(id),
        container: None,
        fingerprint,
        kind: "vulnerability",
        severity: Some(severity),
        identifier: "CVE-2026-1",
        package_name: None,
        file_path: None,
        owasp_category: None,
        kev,
        direct: None,
        epss: None,
        triage_status: triage,
        state,
        first_seen_at: now(),
        last_seen_at: now(),
        resolved_at: None,
    };
    // A settled triage and a resolved issue weigh nothing; an exploited one caps the grade at D.
    fixtures::backlog_issue(
        &app.db,
        &issue("settled", "critical", true, "not_affected", "open"),
    )
    .await
    .expect("issue");
    fixtures::backlog_issue(
        &app.db,
        &issue("resolved", "critical", true, "under_review", "resolved"),
    )
    .await
    .expect("issue");
    assert_eq!(read().await, scorecard::badge(Some(SecurityGrade::APlus)));
    fixtures::backlog_issue(
        &app.db,
        &issue("fp-kev-1", "critical", true, "untriaged", "open"),
    )
    .await
    .expect("issue");
    let badge = read().await;
    assert_eq!(badge, scorecard::badge(Some(SecurityGrade::D)));
    assert!(badge.contains("aria-label=\"security grade: D\""));
}

#[tokio::test]
async fn a_disallowed_licence_weighs_a_high_on_the_badge() {
    let app = App::new("badge_licence").await;
    let (_, admin) = app.token("admin", Role::Admin).await;
    let id = app.repository("corp-licensed").await;
    let published = app
        .as_caller(
            Method::POST,
            &format!("/api/v1/scorecards/repositories/{id}/badge"),
            &admin,
        )
        .await;
    let url = published.body["url"].as_str().expect("url").to_owned();
    fixtures::history_scan(
        &app.db,
        &HistoryScan {
            repository: Some(id),
            container: None,
            status: "completed",
            created_at: now(),
            sbom: Some(r#"{"artifacts":[{"name":"gpl-lib","version":"1","licenses":["GPL-3.0"]},{"name":"mit-lib","version":"1","licenses":["MIT"]}]}"#),
            examined_types: None,
            plugin_steps: None,
            version: None,
            detected_languages: None,
        },
    )
    .await
    .expect("scan");
    // One refused entry under the default policy: 93, A.
    let badge = app.send(Method::GET, &url, &[], Body::empty()).await.text;
    assert_eq!(badge, scorecard::badge(Some(SecurityGrade::A)));
    // The policy in force decides: allowed by name, nothing is refused.
    fixtures::execute(
        &app.db,
        "update t_license_policy set allowed_licenses = 'gpl-3.0' where id = 1",
    )
    .await
    .expect("policy");
    let badge = app.send(Method::GET, &url, &[], Body::empty()).await.text;
    assert_eq!(badge, scorecard::badge(Some(SecurityGrade::APlus)));
}

#[tokio::test]
async fn publishing_is_a_writers_decision_on_a_repository_in_sight() {
    let app = App::new("badge_refusals").await;
    let (_, admin) = app.token("admin", Role::Admin).await;
    let (_, auditor) = app.token("auditor", Role::Auditor).await;
    let (user_id, user) = app.token("user", Role::Developer).await;
    let id = app.repository("corp-hidden").await;
    let path = format!("/api/v1/scorecards/repositories/{id}/badge");
    // Each account sees what it was granted.
    settings::put(&app.db, "target_visibility", "assigned")
        .await
        .expect("partitioned");

    // Reading the state is any account's; deciding is a writer's.
    assert_eq!(
        app.as_caller(Method::GET, &path, &auditor).await.status,
        StatusCode::OK
    );
    for method in [Method::POST, Method::DELETE] {
        let refused = app.as_caller(method, &path, &auditor).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.text);
    }
    // Outside the caller's estate: absent, never forbidden — before the row is read.
    for method in [Method::GET, Method::POST, Method::DELETE] {
        let hidden = app.as_caller(method, &path, &user).await;
        assert_eq!(hidden.status, StatusCode::NOT_FOUND);
        assert_eq!(hidden.detail(), "Target not found.");
    }
    assert_eq!(app.audited("BADGE_PUBLISHED").await.len(), 0);
    fixtures::grant(&app.db, Some(user_id), None, "repository", id)
        .await
        .expect("grant");
    assert_eq!(
        app.as_caller(Method::POST, &path, &user).await.status,
        StatusCode::OK
    );
    // A repository that does not exist, to a caller who sees everything.
    let missing = app
        .as_caller(
            Method::GET,
            "/api/v1/scorecards/repositories/999999/badge",
            &admin,
        )
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.detail(), "Repository not found.");
    let unreadable = app
        .as_caller(
            Method::GET,
            "/api/v1/scorecards/repositories/seven/badge",
            &admin,
        )
        .await;
    assert_eq!(unreadable.status, StatusCode::BAD_REQUEST);
}
