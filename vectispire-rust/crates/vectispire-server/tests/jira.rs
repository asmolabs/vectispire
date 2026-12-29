//! Automatic Jira Cloud ticketing end to end against a real Jira Cloud instance (`VECTISPIRE_TEST_JIRA_URL`,
//! `VECTISPIRE_TEST_JIRA_PROJECT`, `VECTISPIRE_TEST_JIRA_USER`, `VECTISPIRE_TEST_JIRA_TOKEN`; optional
//! `VECTISPIRE_TEST_JIRA_ISSUE_TYPE`, defaulting to `Bug`; `scripts/test-jira.sh` checks them and runs the suite
//! on MySQL 9.4) and a real database (`VECTISPIRE_TEST_DB_URL`). Fails without any of them: a suite that skips
//! itself reports green having checked nothing.
//!
//! Vectispire speaks Jira Cloud REST API v3 (`/rest/api/3/issue`, ADF descriptions, Basic auth), which Jira
//! Server / Data Center Docker images do not serve (they expose v2 only and require a license). `tests/trackers.rs`
//! covers the v3 contract offline against an in-process HTTP server; this suite proves a real Jira Cloud accepts
//! what Vectispire sends — `critical` and `high` detections open real issues (`medium` and `low` open none), a
//! second sweep opens no duplicate, and resolving both transitions the real issues to a `done` status.

#![expect(clippy::expect_used)]

use base64::Engine as _;
use serde_json::Value;
use vectispire_crypto::{Context, EncryptionKey, Keyring};
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_server::AppState;
use vectispire_server::clock::Clock;
use vectispire_storage::fixtures::{self, BacklogIssue};
use vectispire_storage::{Database, settings};

fn env(name: &str) -> String {
    std::env::var(name).expect(
        "missing required env var: this suite runs against a real Jira Cloud (scripts/test-jira.sh) and fails without one",
    )
}

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

fn key() -> EncryptionKey {
    EncryptionKey::derive("AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=").expect("key")
}

fn basic_auth(user: &str, token: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{token}"))
    )
}

async fn jira_issue(
    client: &reqwest::Client,
    base_url: &str,
    auth: &str,
    issue_key: &str,
) -> Value {
    let url = format!(
        "{}/rest/api/3/issue/{issue_key}?fields=summary,description,labels,status,issuetype",
        base_url.trim_end_matches('/')
    );
    let response = client
        .get(&url)
        .header("Accept", "application/json")
        .header("Authorization", auth)
        .send()
        .await
        .expect("Jira answers issue lookup");
    let status = response.status();
    let body = response.text().await.expect("response body");
    assert!(status.is_success(), "GET {url} returned {status}: {body}");
    serde_json::from_str(&body).expect("JSON issue document")
}

fn adf_text(node: &Value) -> String {
    let mut out = String::new();
    if let Some(text) = node.get("text").and_then(Value::as_str) {
        out.push_str(text);
        out.push('\n');
    }
    if let Some(content) = node.get("content").and_then(Value::as_array) {
        for child in content {
            out.push_str(&adf_text(child));
        }
    }
    out
}

async fn insert_issue(
    db: &Database,
    repository: i64,
    fingerprint: &str,
    severity: &str,
    identifier: &str,
) -> i64 {
    fixtures::backlog_issue(
        db,
        &BacklogIssue {
            repository: Some(repository),
            container: None,
            fingerprint,
            kind: "vulnerability",
            severity: Some(severity),
            identifier,
            package_name: Some("openssl"),
            file_path: None,
            owasp_category: None,
            kev: false,
            direct: None,
            epss: Some(0.0625),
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

async fn text(db: &Database, sql: &str) -> String {
    fixtures::texts(db, sql)
        .await
        .expect("query")
        .pop()
        .unwrap_or_default()
}

async fn audited(db: &Database, operation: &str) -> Vec<String> {
    fixtures::texts(
        db,
        &format!(
            "select description from t_audit_log where operation_type = '{operation}' order by timestamp, id"
        ),
    )
    .await
    .expect("audit")
}

#[tokio::test]
async fn critical_and_high_open_real_jira_issues_once_and_close_when_resolved() {
    let db_url = env("VECTISPIRE_TEST_DB_URL");
    let jira_url = env("VECTISPIRE_TEST_JIRA_URL");
    let project = env("VECTISPIRE_TEST_JIRA_PROJECT");
    let user = env("VECTISPIRE_TEST_JIRA_USER");
    let token = env("VECTISPIRE_TEST_JIRA_TOKEN");
    let issue_type =
        std::env::var("VECTISPIRE_TEST_JIRA_ISSUE_TYPE").unwrap_or_else(|_| "Bug".to_owned());
    let allow_private =
        std::env::var("VECTISPIRE_TEST_JIRA_ALLOW_PRIVATE").unwrap_or_else(|_| "false".to_owned());

    let run = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let db = fixtures::migrated_database(&db_url, &format!("vectispire_rust_jira_{run}"))
        .await
        .expect("a fresh database");
    let state = AppState::new(db.clone(), Clock::fixed(now()), vec![key()]).expect("state");

    let base = jira_url.trim_end_matches('/');
    for (setting, value) in [
        ("ticket_provider", "jira".to_owned()),
        ("ticket_base_url", format!("{base}/")),
        ("ticket_project", project.clone()),
        ("ticket_user", user.clone()),
        ("ticket_issue_type", issue_type.clone()),
        ("ticket_allow_private_url", allow_private),
        (
            "ticket_token",
            Keyring::from(key())
                .seal(&token, &Context::ticket_token())
                .expect("seal token"),
        ),
    ] {
        settings::put(&db, setting, &value).await.expect("setting");
    }

    let repository =
        fixtures::repository(&db, &format!("https://git.example.com/jira-{run}.git"), "")
            .await
            .expect("repository");
    let cve_crit = format!("CVE-2026-{run}-crit");
    let cve_high = format!("CVE-2026-{run}-high");
    let cve_med = format!("CVE-2026-{run}-med");
    let cve_low = format!("CVE-2026-{run}-low");

    let critical = insert_issue(
        &db,
        repository,
        &format!("1{run}{}", "a".repeat(55)),
        "critical",
        &cve_crit,
    )
    .await;
    let high = insert_issue(
        &db,
        repository,
        &format!("2{run}{}", "b".repeat(55)),
        "high",
        &cve_high,
    )
    .await;
    let medium = insert_issue(
        &db,
        repository,
        &format!("3{run}{}", "c".repeat(55)),
        "medium",
        &cve_med,
    )
    .await;
    let low = insert_issue(
        &db,
        repository,
        &format!("4{run}{}", "d".repeat(55)),
        "low",
        &cve_low,
    )
    .await;

    let client = reqwest::Client::new();
    let auth = basic_auth(&user, &token);

    // First sweep: only critical and high breach the default policy and open real Jira issues.
    let first = vectispire_server::tracker::sweep(&state).await;
    assert_eq!(
        first.opened, 2,
        "critical and high should open 2 issues: {first:?}"
    );
    assert_eq!(first.closed, 0, "{first:?}");

    let mut opened_keys = Vec::new();
    for (issue_id, label, cve) in [(critical, "CRITICAL", &cve_crit), (high, "HIGH", &cve_high)] {
        let issue_key = text(
            &db,
            &format!("select ticket_ref from t_issue where id = {issue_id}"),
        )
        .await;
        assert!(
            issue_key.starts_with(&format!("{project}-")),
            "unexpected Jira key {issue_key:?} for project {project}"
        );
        assert_eq!(
            text(
                &db,
                &format!("select ticket_url from t_issue where id = {issue_id}")
            )
            .await,
            format!("{base}/browse/{issue_key}")
        );

        let remote = jira_issue(&client, base, &auth, &issue_key).await;
        let fields = &remote["fields"];
        let summary = fields["summary"].as_str().expect("Jira summary");
        let description = adf_text(&fields["description"]);
        let labels: Vec<&str> = fields["labels"]
            .as_array()
            .expect("Jira labels")
            .iter()
            .filter_map(Value::as_str)
            .collect();

        assert!(
            summary.starts_with(&format!("[Vectispire][{label}] {cve} — openssl (")),
            "unexpected summary: {summary}"
        );
        assert_eq!(
            fields["issuetype"]["name"].as_str(),
            Some(issue_type.as_str()),
            "{remote}"
        );
        assert_eq!(fields["description"]["type"].as_str(), Some("doc"));
        assert!(
            description.contains("- Exploitation probability (EPSS): 6.3%"),
            "missing EPSS in description: {description}"
        );
        assert!(
            labels.contains(&"vectispire") && labels.contains(&"security"),
            "{labels:?}"
        );
        assert_ne!(
            fields["status"]["statusCategory"]["key"].as_str(),
            Some("done"),
            "newly opened Jira issue must not start in done status: {remote}"
        );
        opened_keys.push((issue_id, issue_key));
    }

    assert_eq!(
        fixtures::scalar(
            &db,
            &format!(
                "select count(*) from t_issue where id in ({medium}, {low}) and ticket_ref is null"
            )
        )
        .await
        .expect("count"),
        2
    );
    assert_eq!(audited(&db, "TICKET_CREATED").await.len(), 2);

    // Second sweep: idempotent — the stored Jira keys prevent duplicates.
    let second = vectispire_server::tracker::sweep(&state).await;
    assert_eq!(second, vectispire_server::tracker::Swept::default());

    // Resolve both issues: the next sweep transitions both real Jira issues to a done status.
    fixtures::execute(
        &db,
        &format!("update t_issue set state = 'resolved' where id in ({critical}, {high})"),
    )
    .await
    .expect("resolve issues");
    let third = vectispire_server::tracker::sweep(&state).await;
    assert_eq!(third.opened, 0, "{third:?}");
    assert_eq!(third.closed, 2, "{third:?}");

    for (issue_id, issue_key) in opened_keys {
        let remote = jira_issue(&client, base, &auth, &issue_key).await;
        assert_eq!(
            remote["fields"]["status"]["statusCategory"]["key"].as_str(),
            Some("done"),
            "resolved issue {issue_key} should be in a done status category: {remote}"
        );
        assert_eq!(
            text(
                &db,
                &format!("select ticket_ref from t_issue where id = {issue_id}")
            )
            .await,
            format!("CLOSED:{issue_key}")
        );
    }
    assert_eq!(audited(&db, "TICKET_CLOSED").await.len(), 2);
}
