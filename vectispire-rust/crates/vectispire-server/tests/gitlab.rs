//! Automatic GitLab ticketing end to end against a real GitLab CE (`VECTISPIRE_TEST_GITLAB_URL`,
//! `VECTISPIRE_TEST_GITLAB_PROJECT`, `VECTISPIRE_TEST_GITLAB_TOKEN`; `scripts/test-gitlab.sh` starts the pinned
//! `gitlab/gitlab-ce` image and provisions a project and token) and a real database (`VECTISPIRE_TEST_DB_URL`).
//! Fails without any of them: a suite that skips itself reports green having checked nothing.
//!
//! `tests/trackers.rs` exercises every refusal and edge case against an in-process HTTP server mimicking GitLab;
//! this suite proves the real GitLab API accepts what Vectispire sends — `critical` and `high` detections open
//! real issues (`medium` and `low` open none), a second sweep opens no duplicate, and resolving both closes the
//! real GitLab issues.

#![expect(clippy::expect_used)]

use serde_json::Value;
use vectispire_crypto::{Context, EncryptionKey, Keyring};
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_server::AppState;
use vectispire_server::clock::Clock;
use vectispire_storage::fixtures::{self, BacklogIssue};
use vectispire_storage::{Database, settings};

fn env(name: &str) -> String {
    std::env::var(name).expect(
        "missing required env var: this suite runs against a real GitLab CE (scripts/test-gitlab.sh) and fails without one",
    )
}

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

fn key() -> EncryptionKey {
    EncryptionKey::derive("AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=").expect("key")
}

/// URL-encodes a GitLab project path (`group/project` -> `group%2Fproject`) for `/api/v4/projects/:id`.
fn encode_project(path: &str) -> String {
    path.replace('/', "%2F")
}

async fn gitlab_issues(
    client: &reqwest::Client,
    base_url: &str,
    project: &str,
    token: &str,
    run: &str,
) -> Vec<Value> {
    // Filter client-side on the unique run marker rather than GitLab's `search=` tokenizer, which can split
    // hyphenated CVE identifiers inconsistently.
    let url = format!(
        "{}/api/v4/projects/{}/issues?labels=vectispire&per_page=100",
        base_url.trim_end_matches('/'),
        encode_project(project)
    );
    let response = client
        .get(&url)
        .header("PRIVATE-TOKEN", token)
        .send()
        .await
        .expect("GitLab answers issue listing");
    let status = response.status();
    let body = response.text().await.expect("response body");
    assert!(status.is_success(), "GET {url} returned {status}: {body}");
    let all: Vec<Value> = serde_json::from_str(&body).expect("JSON array of issues");
    all.into_iter()
        .filter(|issue| {
            issue["title"]
                .as_str()
                .is_some_and(|title| title.contains(run))
        })
        .collect()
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
async fn critical_and_high_open_real_gitlab_issues_once_and_close_when_resolved() {
    let db_url = env("VECTISPIRE_TEST_DB_URL");
    let gitlab_url = env("VECTISPIRE_TEST_GITLAB_URL");
    let project = env("VECTISPIRE_TEST_GITLAB_PROJECT");
    let token = env("VECTISPIRE_TEST_GITLAB_TOKEN");

    let run = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let db = fixtures::migrated_database(&db_url, &format!("vectispire_rust_gitlab_{run}"))
        .await
        .expect("a fresh database");
    let state = AppState::new(db.clone(), Clock::fixed(now()), vec![key()]).expect("state");

    // Configure GitLab exactly as the settings route stores it (self-hosted HTTP requires internal URL opt-in).
    for (setting, value) in [
        ("ticket_provider", "gitlab".to_owned()),
        (
            "ticket_base_url",
            format!("{}/", gitlab_url.trim_end_matches('/')),
        ),
        ("ticket_project", project.clone()),
        ("ticket_allow_private_url", "true".to_owned()),
        (
            "ticket_token",
            Keyring::from(key())
                .seal(&token, &Context::ticket_token())
                .expect("seal token"),
        ),
    ] {
        settings::put(&db, setting, &value).await.expect("setting");
    }

    let repository = fixtures::repository(
        &db,
        &format!("https://git.example.com/gitlab-{run}.git"),
        "",
    )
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

    // First sweep: only critical and high breach the default policy and open real GitLab issues.
    let first = vectispire_server::tracker::sweep(&state).await;
    assert_eq!(
        first.opened, 2,
        "critical and high should open 2 issues: {first:?}"
    );
    assert_eq!(first.closed, 0, "{first:?}");

    let opened = gitlab_issues(&client, &gitlab_url, &project, &token, run).await;
    assert_eq!(
        opened.len(),
        2,
        "expected exactly 2 issues in GitLab for run {run}: {opened:?}"
    );

    fn find_by_cve<'a>(issues: &'a [Value], cve: &str) -> &'a Value {
        issues
            .iter()
            .find(|i| i["title"].as_str().is_some_and(|t| t.contains(cve)))
            .expect("GitLab issue for CVE should exist")
    }

    for (issue_id, label, cve) in [(critical, "CRITICAL", &cve_crit), (high, "HIGH", &cve_high)] {
        let remote = find_by_cve(&opened, cve);
        let iid = remote["iid"].as_i64().expect("GitLab iid");
        let web_url = remote["web_url"].as_str().expect("GitLab web_url");
        let title = remote["title"].as_str().expect("GitLab title");
        let description = remote["description"].as_str().expect("GitLab description");
        let labels: Vec<&str> = remote["labels"]
            .as_array()
            .expect("GitLab labels")
            .iter()
            .filter_map(Value::as_str)
            .collect();

        assert_eq!(remote["state"].as_str(), Some("opened"), "{remote}");
        assert!(
            title.starts_with(&format!("[Vectispire][{label}] {cve} — openssl (")),
            "unexpected title: {title}"
        );
        assert!(
            description.contains("- Exploitation probability (EPSS): 6.3%"),
            "missing EPSS in description: {description}"
        );
        assert!(
            labels.contains(&"vectispire") && labels.contains(&"security"),
            "{labels:?}"
        );

        assert_eq!(
            text(
                &db,
                &format!("select ticket_ref from t_issue where id = {issue_id}")
            )
            .await,
            format!("#{iid}")
        );
        assert_eq!(
            text(
                &db,
                &format!("select ticket_url from t_issue where id = {issue_id}")
            )
            .await,
            web_url
        );
    }

    assert!(
        opened.iter().all(|i| {
            let title = i["title"].as_str().unwrap_or_default();
            !title.contains(&cve_med) && !title.contains(&cve_low)
        }),
        "medium/low must not open issues: {opened:?}"
    );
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

    // Second sweep: idempotent — the stored ticket reference prevents duplicates.
    let second = vectispire_server::tracker::sweep(&state).await;
    assert_eq!(second, vectispire_server::tracker::Swept::default());
    assert_eq!(
        gitlab_issues(&client, &gitlab_url, &project, &token, run)
            .await
            .len(),
        2
    );

    // Resolve both issues: the next sweep closes both real issues on GitLab.
    fixtures::execute(
        &db,
        &format!("update t_issue set state = 'resolved' where id in ({critical}, {high})"),
    )
    .await
    .expect("resolve issues");
    let third = vectispire_server::tracker::sweep(&state).await;
    assert_eq!(third.opened, 0, "{third:?}");
    assert_eq!(third.closed, 2, "{third:?}");

    let after_close = gitlab_issues(&client, &gitlab_url, &project, &token, run).await;
    assert_eq!(after_close.len(), 2, "{after_close:?}");
    for (issue_id, cve) in [(critical, &cve_crit), (high, &cve_high)] {
        let remote = find_by_cve(&after_close, cve);
        let iid = remote["iid"].as_i64().expect("GitLab iid");
        assert_eq!(remote["state"].as_str(), Some("closed"), "{remote}");
        assert_eq!(
            text(
                &db,
                &format!("select ticket_ref from t_issue where id = {issue_id}")
            )
            .await,
            format!("CLOSED:#{iid}")
        );
    }
    assert_eq!(audited(&db, "TICKET_CLOSED").await.len(), 2);
}
