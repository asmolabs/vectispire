//! Automatic GitLab ticketing end to end against a real GitLab CE (`VECTISPIRE_TEST_GITLAB_URL`,
//! `VECTISPIRE_TEST_GITLAB_PROJECT`, `VECTISPIRE_TEST_GITLAB_TOKEN`; `scripts/test-gitlab.sh` starts the pinned
//! `gitlab/gitlab-ce` image and provisions a project and token) and a real database (`VECTISPIRE_TEST_DB_URL`).
//! Fails without any of them: a suite that skips itself reports green having checked nothing.
//!
//! `tests/trackers.rs` exercises every refusal and edge case against an in-process HTTP server mimicking GitLab;
//! this suite proves the real GitLab API accepts what Vectispire sends across the full scan lifecycle:
//! `backlog::fold` -> `tracker::sweep` opens `critical` and `high` (`medium` and `low` open none) -> second sweep
//! deduplicates -> clean scan resolves and closes the real GitLab issues -> regression reopens in DB without
//! creating a duplicate issue; plus a real `401 Unauthorized` token refusal relayed to the audit log once.

#![expect(clippy::expect_used)]

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use vectispire_crypto::{Context, EncryptionKey, Keyring};
use vectispire_domain::issue::{FindingType, Severity};
use vectispire_domain::observation::{Observation, ObservedFinding};
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::ids::RepositoryId;
use vectispire_kernel::instant::Instant;
use vectispire_server::AppState;
use vectispire_server::clock::Clock;
use vectispire_storage::backlog;
use vectispire_storage::fixtures::{self, PendingScan};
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

async fn configure_gitlab(db: &Database, base_url: &str, project: &str, token: &str) {
    for (setting, value) in [
        ("ticket_provider", "gitlab".to_owned()),
        (
            "ticket_base_url",
            format!("{}/", base_url.trim_end_matches('/')),
        ),
        ("ticket_project", project.to_owned()),
        ("ticket_allow_private_url", "true".to_owned()),
        (
            "ticket_token",
            Keyring::from(key())
                .seal(token, &Context::ticket_token())
                .expect("seal token"),
        ),
    ] {
        settings::put(db, setting, &value).await.expect("setting");
    }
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

fn observed(identifier: &str, severity: Severity) -> ObservedFinding {
    ObservedFinding {
        kind: FindingType::Vulnerability,
        source: "grype".to_owned(),
        identifier: Some(identifier.to_owned()),
        severity,
        package_name: Some("openssl".to_owned()),
        package_version: Some("3.0.0".to_owned()),
        purl: None,
        file_path: Some(format!("{identifier}.lock")),
        line: None,
        direct_dependency: None,
        owasp_category: None,
        cwes: None,
        asvs_refs: None,
        epss_score: Some(0.0625),
        cvss_score: None,
        cvss_vector: None,
        fix_state: None,
        fix_versions: Some("3.0.14".to_owned()),
        link: None,
        kev: false,
        description: None,
        tool: None,
        tool_name: None,
        tool_version: None,
        suppressed_in_source: None,
    }
}

async fn fold_scan(db: &Database, repository: i64, findings: Vec<ObservedFinding>) {
    let scan_id = fixtures::pending_scan(
        db,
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
    let observation = Observation {
        scan_id,
        target: ScanTarget::Repository(RepositoryId(repository)),
        findings,
        scanned_types: BTreeSet::from([FindingType::Vulnerability]),
        scanned_tools: BTreeSet::new(),
        descriptions: BTreeMap::new(),
    };
    backlog::fold(db, &observation, now()).await.expect("fold");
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
async fn scan_fold_opens_real_gitlab_issues_once_closes_on_clean_scan_and_tracks_reopen() {
    let db_url = env("VECTISPIRE_TEST_DB_URL");
    let gitlab_url = env("VECTISPIRE_TEST_GITLAB_URL");
    let project = env("VECTISPIRE_TEST_GITLAB_PROJECT");
    let token = env("VECTISPIRE_TEST_GITLAB_TOKEN");

    let run = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let db = fixtures::migrated_database(&db_url, &format!("vectispire_rust_gitlab_{run}"))
        .await
        .expect("a fresh database");
    let state = AppState::new(db.clone(), Clock::fixed(now()), vec![key()]).expect("state");
    configure_gitlab(&db, &gitlab_url, &project, &token).await;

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

    // Scan #1: real fold records 4 vulnerabilities.
    fold_scan(
        &db,
        repository,
        vec![
            observed(&cve_crit, Severity::Critical),
            observed(&cve_high, Severity::High),
            observed(&cve_med, Severity::Medium),
            observed(&cve_low, Severity::Low),
        ],
    )
    .await;

    let issue_id = |cve: &str| {
        let db = db.clone();
        let cve = cve.to_owned();
        async move {
            fixtures::scalar(
                &db,
                &format!("select id from t_issue where identifier = '{cve}'"),
            )
            .await
            .expect("issue id")
        }
    };
    let critical = issue_id(&cve_crit).await;
    let high = issue_id(&cve_high).await;
    let medium = issue_id(&cve_med).await;
    let low = issue_id(&cve_low).await;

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

    for (id, label, cve) in [(critical, "CRITICAL", &cve_crit), (high, "HIGH", &cve_high)] {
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
                &format!("select ticket_ref from t_issue where id = {id}")
            )
            .await,
            format!("#{iid}")
        );
        assert_eq!(
            text(
                &db,
                &format!("select ticket_url from t_issue where id = {id}")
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

    // Scan #2: clean scan resolves all 4 findings; sweep closes both real GitLab issues.
    fold_scan(&db, repository, Vec::new()).await;
    let third = vectispire_server::tracker::sweep(&state).await;
    assert_eq!(third.opened, 0, "{third:?}");
    assert_eq!(third.closed, 2, "{third:?}");

    let after_close = gitlab_issues(&client, &gitlab_url, &project, &token, run).await;
    assert_eq!(after_close.len(), 2, "{after_close:?}");
    for (id, cve) in [(critical, &cve_crit), (high, &cve_high)] {
        let remote = find_by_cve(&after_close, cve);
        let iid = remote["iid"].as_i64().expect("GitLab iid");
        assert_eq!(remote["state"].as_str(), Some("closed"), "{remote}");
        assert_eq!(
            text(
                &db,
                &format!("select ticket_ref from t_issue where id = {id}")
            )
            .await,
            format!("CLOSED:#{iid}")
        );
    }
    assert_eq!(audited(&db, "TICKET_CLOSED").await.len(), 2);

    // Scan #3: critical reappears (regression) -> state reopens, and sweep must not spawn a duplicate issue.
    fold_scan(
        &db,
        repository,
        vec![observed(&cve_crit, Severity::Critical)],
    )
    .await;
    assert_eq!(
        text(
            &db,
            &format!("select state from t_issue where id = {critical}")
        )
        .await,
        "open"
    );
    assert!(
        text(
            &db,
            &format!("select ticket_ref from t_issue where id = {critical}")
        )
        .await
        .starts_with("CLOSED:#")
    );
    let fourth = vectispire_server::tracker::sweep(&state).await;
    assert_eq!(fourth, vectispire_server::tracker::Swept::default());
    assert_eq!(
        gitlab_issues(&client, &gitlab_url, &project, &token, run)
            .await
            .len(),
        2
    );
}

#[tokio::test]
async fn refused_gitlab_token_records_failure_and_relays_audit_once() {
    let db_url = env("VECTISPIRE_TEST_DB_URL");
    let gitlab_url = env("VECTISPIRE_TEST_GITLAB_URL");
    let project = env("VECTISPIRE_TEST_GITLAB_PROJECT");

    let run = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let db = fixtures::migrated_database(&db_url, &format!("vectispire_rust_gitlab_401_{run}"))
        .await
        .expect("a fresh database");
    let state = AppState::new(db.clone(), Clock::fixed(now()), vec![key()]).expect("state");
    configure_gitlab(&db, &gitlab_url, &project, "glpat-invalid-token").await;

    let repository = fixtures::repository(
        &db,
        &format!("https://git.example.com/gitlab-401-{run}.git"),
        "",
    )
    .await
    .expect("repository");
    fold_scan(
        &db,
        repository,
        vec![observed(&format!("CVE-2026-{run}-401"), Severity::Critical)],
    )
    .await;

    let swept = vectispire_server::tracker::sweep(&state).await;
    assert_eq!(swept.opened, 0, "{swept:?}");
    let refused = settings::get(&db, "ticket_token_refused")
        .await
        .expect("setting")
        .unwrap_or_default();
    assert!(refused.starts_with("401 "), "unexpected refusal: {refused}");
    assert_eq!(
        fixtures::scalar(
            &db,
            "select count(*) from t_issue where ticket_claimed_by is null and ticket_ref is null"
        )
        .await
        .expect("count"),
        1
    );

    vectispire_server::tracker::sweep(&state).await;
    vectispire_server::relay::relay(&state, 20).await;
    let entries = audited(&db, "INTEGRATION_TOKEN_STOPPED").await;
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert!(
        entries[0]
            .starts_with("The tracker token (GitLab) is refused by the server (HTTP 401) since "),
        "{}",
        entries[0]
    );
}
