//! The compliance routes against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL) — Java's
//! `ComplianceRoutesTest`, `ComplianceNoDataRoutesTest` (the summary's half) and
//! `ComplianceTargetCountsTest`, carried, with the visibility and the credential refusals each route
//! owes. The assessment itself is proven against the JVM in `vectispire-domain/tests/java_parity_compliance.rs`.
//! Fails without the URL: a suite that skips itself reports green having checked nothing.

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
use vectispire_storage::fixtures::{self, IssueFixture, OwnedKey};
use vectispire_storage::{Database, users};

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
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_compliance_{name}"))
            .await
            .expect("a fresh database");
        let state = AppState::builder(db.clone(), Clock::fixed(now()), Vec::new())
            .build()
            .expect("state");
        let router =
            router(state, None).layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        Self { router, db }
    }

    /// An account of `role`, signed in; its id and its session token.
    async fn account(&self, name: &str, role: Role) -> (i64, String) {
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
        // An administrator administers only on a session that proved a second factor (ASVS V6.3.3).
        vectispire_storage::fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        (id, body["token"].as_str().expect("token").to_owned())
    }

    /// An integration key acting for `owner`, with `scopes`.
    async fn key(&self, name: &str, owner: i64, scopes: &str) -> String {
        let secret = format!("zsk_{name:x<43}");
        let hash = vectispire_crypto::hash_password_with(&secret, 64, 1, 1).expect("hash");
        fixtures::owned_key(
            &self.db,
            &OwnedKey {
                id: &uuid::Uuid::new_v4().to_string(),
                name,
                prefix: &secret[..12],
                hash: &hash,
                scopes,
                owner: Some(owner),
                target: None,
                expires_at: None,
            },
            now(),
        )
        .await
        .expect("key");
        secret
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let body = match body {
            Some(json) => {
                request = request.header(header::CONTENT_TYPE, "application/json");
                Body::from(json.to_string())
            }
            None => Body::empty(),
        };
        let response = self
            .router
            .clone()
            .oneshot(request.body(body).expect("request"))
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

    async fn get(&self, path: &str, token: &str) -> (StatusCode, Value) {
        self.call(Method::GET, path, Some(token), None).await
    }

    async fn repository(&self, name: &str) -> i64 {
        fixtures::repository(
            &self.db,
            &format!("https://git.example/team/{name}.git"),
            name,
        )
        .await
        .expect("repository")
    }

    /// A completed scan of the repository, with one component in its inventory.
    async fn scanned(&self, repository: i64, at: Instant) {
        fixtures::scan(&self.db, repository, "completed", at)
            .await
            .expect("scan");
        let scan = fixtures::scalar(&self.db, "select max(id) from t_scan")
            .await
            .expect("scan id");
        fixtures::execute(
            &self.db,
            &format!(
                "insert into t_component (scan_id, name, version, type, repo_id) values ({scan}, 'lib', '1.0', 'library', {repository})"
            ),
        )
        .await
        .expect("component");
    }

    async fn issue(
        &self,
        repository: i64,
        identifier: &str,
        severity: &str,
        kind: &str,
        kev: bool,
    ) {
        self.issue_in(
            repository,
            identifier,
            severity,
            kind,
            kev,
            "under_review",
            "open",
        )
        .await;
    }

    #[expect(clippy::too_many_arguments)]
    async fn issue_in(
        &self,
        repository: i64,
        identifier: &str,
        severity: &str,
        kind: &str,
        kev: bool,
        triage: &str,
        state: &str,
    ) {
        fixtures::issue(
            &self.db,
            &IssueFixture {
                repository,
                fingerprint: &format!("{repository}-{identifier}"),
                kind,
                severity,
                identifier,
                kev,
                fix_versions: None,
                triage_status: triage,
                state,
            },
            now(),
        )
        .await
        .expect("issue");
    }
}

fn texts<'a>(values: &'a Value, field: &str) -> Vec<&'a str> {
    values
        .as_array()
        .expect("an array")
        .iter()
        .map(|v| v[field].as_str().expect("a text"))
        .collect()
}

fn target(summary: &Value, id: i64) -> &Value {
    summary["targets"]
        .as_array()
        .expect("targets")
        .iter()
        .find(|t| t["targetId"] == json!(format!("repo:{id}")))
        .expect("the target's row")
}

#[tokio::test]
async fn the_routes_need_a_credential_and_a_key_needs_the_read_scope() {
    let app = App::new("refusals").await;
    for path in [
        "/api/v1/compliance/summary",
        "/api/v1/compliance/frameworks/dora",
    ] {
        let (status, body) = app.call(Method::GET, path, None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {body}");
    }
    let (owner, _) = app.account("owner", Role::Admin).await;
    let scan_only = app.key("scan-only", owner, "scan").await;
    let reader = app.key("reader", owner, "read").await;
    for path in [
        "/api/v1/compliance/summary",
        "/api/v1/compliance/frameworks/dora",
    ] {
        assert_eq!(
            app.get(path, &scan_only).await.0,
            StatusCode::FORBIDDEN,
            "{path}"
        );
        assert_eq!(app.get(path, &reader).await.0, StatusCode::OK, "{path}");
    }
}

#[tokio::test]
async fn the_summary_evaluates_every_framework_and_measures_nothing_on_an_unscanned_estate() {
    let app = App::new("no_data").await;
    let (_, admin) = app.account("admin", Role::Admin).await;
    let repository = app.repository("api").await;

    let (status, summary) = app.get("/api/v1/compliance/summary", &admin).await;
    assert_eq!(status, StatusCode::OK, "{summary}");
    let evaluations = &summary["evaluations"];
    assert_eq!(
        texts(evaluations, "framework"),
        ["NIS_2", "ISO_27001", "EU_CRA", "DORA", "PCI_DSS", "SOC_2"]
    );
    assert_eq!(
        texts(evaluations, "overallStatus"),
        ["NO_DATA"; 6],
        "nothing was scanned"
    );
    assert_eq!(
        summary["mttr"],
        json!({"mttrBySeverityDays": {}, "overallMttrDays": null, "resolvedCount": 0})
    );
    for (field, value) in [
        ("overdueCount", 0),
        ("dueSoonCount", 0),
        ("totalMonitoredTargets", 1),
        ("passingGateTargets", 0),
        ("observedTargets", 0),
        ("freshTargets", 0),
    ] {
        assert_eq!(summary[field], json!(value), "{field}");
    }
    let row = target(&summary, repository);
    assert_eq!(row["overallStatus"], "NO_DATA");
    assert_eq!(row["gateStatus"], "NEVER_SCANNED");
    assert_eq!(row["type"], "REPOSITORY");
    assert_eq!(row["name"], "api");
    assert_eq!(row["frameworkScores"], json!({}));
    assert_eq!(row["overallScore"], 0);
}

#[tokio::test]
async fn a_framework_is_named_as_people_spell_it_and_an_unknown_one_is_refused_in_words() {
    let app = App::new("framework").await;
    let (_, admin) = app.account("admin", Role::Admin).await;
    for (asked, framework) in [
        ("dora", "DORA"),
        ("soc-2", "SOC_2"),
        ("NIS2", "NIS_2"),
        ("iso_27001", "ISO_27001"),
    ] {
        let (status, body) = app
            .get(&format!("/api/v1/compliance/frameworks/{asked}"), &admin)
            .await;
        assert_eq!(status, StatusCode::OK, "{asked}: {body}");
        assert_eq!(body["framework"], framework);
        assert_eq!(body["controls"].as_array().expect("controls").len(), 4);
    }
    let (status, body) = app.get("/api/v1/compliance/frameworks/gdpr", &admin).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body["detail"],
        "Unknown framework \"gdpr\". Expected one of: NIS_2, ISO_27001, EU_CRA, DORA, PCI_DSS, SOC_2."
    );
}

/// Without a provider, the audit trail's ceiling counts the password accounts with no second factor —
/// read from the database, which the engine's own test cannot see.
#[tokio::test]
async fn the_identity_ceiling_reads_the_accounts() {
    let app = App::new("identity").await;
    let (_, admin) = app.account("admin", Role::Admin).await;
    app.account("second", Role::User).await;
    fixtures::execute(
        &app.db,
        "update t_user set mfa_enabled = true where username = 'second'",
    )
    .await
    .expect("enrolled");
    let (status, body) = app.get("/api/v1/compliance/frameworks/dora", &admin).await;
    assert_eq!(status, StatusCode::OK);
    let audit = body["controls"]
        .as_array()
        .expect("controls")
        .iter()
        .find(|c| c["control"]["id"] == "DORA-ART16-INCIDENT")
        .expect("the audit control");
    assert!(
        audit["details"].as_str().expect("details").contains(
            "1 of the 2 active account(s) holding a local password have no second factor"
        ),
        "{audit}"
    );
}

#[tokio::test]
async fn a_target_written_with_neither_prefix_is_refused_and_the_estate_has_several_spellings() {
    let app = App::new("target_id").await;
    let (_, admin) = app.account("admin", Role::Admin).await;
    for bad in ["42", "foo", "repo:", "repo:x", "Repo:1", "container:1.5"] {
        let (status, body) = app
            .get(
                &format!("/api/v1/compliance/summary?targetId={bad}"),
                &admin,
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(
            body["detail"],
            "A target is written repository:<id> or container:<id>."
        );
    }
    app.repository("a").await;
    app.repository("b").await;
    for estate in ["ALL", "all", "null", "undefined", "%20"] {
        let (status, body) = app
            .get(
                &format!("/api/v1/compliance/summary?targetId={estate}"),
                &admin,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{estate}");
        assert_eq!(body["totalMonitoredTargets"], 2, "{estate}");
    }
}

/// Java's `ComplianceTargetCountsTest`: each row counts its own target's open issues — not a resolved
/// one, not a settled triage — and the fleet figures add them up.
#[tokio::test]
async fn counts_do_not_leak_between_targets_and_exclude_the_resolved_and_the_settled() {
    let app = App::new("counts").await;
    let (_, admin) = app.account("admin", Role::Admin).await;
    let busy = app.repository("busy").await;
    let quiet = app.repository("quiet").await;
    app.scanned(busy, now() - Duration::days(1)).await;
    app.scanned(quiet, now() - Duration::days(1)).await;
    app.issue(busy, "CVE-1", "critical", "vulnerability", true)
        .await;
    app.issue(busy, "CVE-2", "high", "vulnerability", false)
        .await;
    app.issue(busy, "leak", "high", "secret", false).await;
    app.issue(quiet, "CVE-3", "low", "vulnerability", false)
        .await;
    app.issue_in(
        quiet,
        "CVE-4",
        "critical",
        "vulnerability",
        false,
        "under_review",
        "resolved",
    )
    .await;
    app.issue_in(
        quiet,
        "CVE-5",
        "critical",
        "vulnerability",
        false,
        "not_affected",
        "open",
    )
    .await;

    fixtures::execute(
        &app.db,
        "update t_issue set resolved_at = '2026-06-04 12:30:00' where identifier = 'CVE-4'",
    )
    .await
    .expect("resolved");
    let (status, summary) = app.get("/api/v1/compliance/summary", &admin).await;
    assert_eq!(status, StatusCode::OK, "{summary}");
    assert_eq!(target(&summary, busy)["openIssuesCount"], 3);
    assert_eq!(target(&summary, quiet)["openIssuesCount"], 1);
    assert_eq!(
        target(&summary, busy)["gateStatus"],
        "FAILED",
        "a critical fails the built-in policy"
    );
    assert_eq!(target(&summary, quiet)["gateStatus"], "PASSED");
    assert_eq!(summary["observedTargets"], 2);
    assert_eq!(summary["freshTargets"], 2);
    assert_eq!(summary["passingGateTargets"], 1);
    let nis2 = &summary["evaluations"][0];
    let vulnerabilities = &nis2["controls"][0];
    assert_eq!(
        vulnerabilities["details"],
        "1 critical CVE(s) detected, 1 actively exploited CISA KEV vulnerability(ies)."
    );
    let secrets = &nis2["controls"][2];
    assert!(
        secrets["details"]
            .as_str()
            .expect("details")
            .starts_with("1 plaintext secret(s)")
    );
    assert_eq!(
        summary["mttr"],
        json!({"mttrBySeverityDays": {"CRITICAL": 3.0}, "overallMttrDays": 3.0, "resolvedCount": 1}),
        "the resolved issue is averaged, in whole days"
    );

    // A summary of one target counts that target alone; the matrix stays whole.
    let (status, one) = app
        .get(
            &format!("/api/v1/compliance/summary?targetId=repository:{quiet}"),
            &admin,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{one}");
    assert_eq!(one["totalMonitoredTargets"], 1);
    assert_eq!(one["passingGateTargets"], 1);
    assert_eq!(one["targets"].as_array().expect("matrix").len(), 2);
    assert_eq!(
        one["evaluations"][0]["controls"][0]["details"],
        "All vulnerabilities are within SLA thresholds with zero unmitigated criticals."
    );
}

/// A restricted reader's summary is the summary of what they see: the hidden target is in no row and
/// no count. A hidden target named by `targetId` reads as one with nothing, as Java answers it.
#[tokio::test]
async fn a_restricted_reader_is_summarised_over_their_own_estate() {
    let app = App::new("visibility").await;
    let mine = app.repository("mine").await;
    let hidden = app.repository("hidden").await;
    app.scanned(mine, now() - Duration::days(1)).await;
    app.scanned(hidden, now() - Duration::days(1)).await;
    app.issue(hidden, "CVE-9", "critical", "vulnerability", true)
        .await;
    fixtures::execute(
        &app.db,
        "insert into t_setting (`key`, value) values ('target_visibility', 'restricted')",
    )
    .await
    .expect("restricted");
    let (developer, token) = app.account("dev", Role::User).await;
    fixtures::grant(&app.db, Some(developer), None, "repository", mine)
        .await
        .expect("grant");

    let (status, summary) = app.get("/api/v1/compliance/summary", &token).await;
    assert_eq!(status, StatusCode::OK, "{summary}");
    assert_eq!(summary["totalMonitoredTargets"], 1);
    assert_eq!(
        texts(&summary["targets"], "targetId"),
        [format!("repo:{mine}")]
    );
    assert_eq!(
        summary["evaluations"][0]["controls"][0]["details"],
        "All vulnerabilities are within SLA thresholds with zero unmitigated criticals."
    );
    let (status, named) = app
        .get(
            &format!("/api/v1/compliance/summary?targetId=repo:{hidden}"),
            &token,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(named["observedTargets"], 0);
    assert_eq!(
        texts(&named["evaluations"], "overallStatus"),
        ["NO_DATA"; 6]
    );
}

/// A gate policy asking for the coverage rule is judged as Java judges it: a target whose inventory holds an
/// ecosystem no installed rule reads fails its gate in the summary — once rules beyond the shipped one are
/// installed — and one whose ecosystems are covered passes.
#[tokio::test]
async fn a_policy_asking_for_the_coverage_rule_judges_each_target_by_its_inventory() {
    let app = App::new("coverage").await;
    let (_, admin) = app.account("admin", Role::Admin).await;
    let uncovered = app.repository("web").await;
    let covered = app.repository("api").await;
    for (repository, purl) in [
        (uncovered, "pkg:npm/left-pad@1.3.0"),
        (covered, "pkg:maven/org.example/lib@1.0"),
    ] {
        fixtures::scan(&app.db, repository, "completed", now() - Duration::days(1))
            .await
            .expect("scan");
        fixtures::execute(
            &app.db,
            &format!(
                "insert into t_component (scan_id, repo_id, name, version, purl, type)
                 select max(id), {repository}, 'lib', '1.0', '{purl}', 'library' from t_scan where repo_id = {repository}"
            ),
        )
        .await
        .expect("component");
    }
    fixtures::execute(
        &app.db,
        "insert into t_gate_policy (target_kind, target_id, version, fail_on_kev, fixable_only, include_triaged,
                                    include_ai_review, fail_on_uncovered_languages, include_plugins, is_active, created_at)
         values ('global', 0, 1, false, false, false, false, true, false, true, '2026-06-01 00:00:00')",
    )
    .await
    .expect("policy");

    // Only the shipped rule installed: nothing is said to be missing, both pass.
    let (status, summary) = app.get("/api/v1/compliance/summary", &admin).await;
    assert_eq!(status, StatusCode::OK, "{summary}");
    assert_eq!(target(&summary, uncovered)["gateStatus"], "PASSED");

    fixtures::execute(
        &app.db,
        r#"insert into t_semgrep_rule_set (name, files, content_hash, rule_count, file_count, size_bytes, is_active, uploaded_at)
           values ('team rules', '[{"path":"rule-0001.yaml","originalName":"java/sqli.yaml","content":"rules: []"}]', 'abc123', 1, 1, 9, true, '2026-06-01 12:00:00')"#,
    )
    .await
    .expect("rules");
    let (status, summary) = app.get("/api/v1/compliance/summary", &admin).await;
    assert_eq!(status, StatusCode::OK, "{summary}");
    assert_eq!(target(&summary, uncovered)["gateStatus"], "FAILED");
    assert_eq!(target(&summary, covered)["gateStatus"], "PASSED");
    let (status, _) = app.get("/api/v1/compliance/frameworks/nis2", &admin).await;
    assert_eq!(status, StatusCode::OK);
}

/// A scanned, clean, current estate with an inventory is measured: the supply chain and governance
/// controls read its ratios, the freshness window its scan's age.
#[tokio::test]
async fn a_scanned_estate_is_measured_and_a_stale_scan_is_capped() {
    let app = App::new("measured").await;
    let (_, admin) = app.account("admin", Role::Admin).await;
    let current = app.repository("current").await;
    let stale = app.repository("stale").await;
    app.scanned(current, now() - Duration::days(2)).await;
    fixtures::scan(&app.db, stale, "completed", now() - Duration::days(45))
        .await
        .expect("old scan");

    let (status, summary) = app.get("/api/v1/compliance/summary", &admin).await;
    assert_eq!(status, StatusCode::OK, "{summary}");
    assert_eq!(summary["observedTargets"], 2);
    assert_eq!(summary["freshTargets"], 1);
    let nis2 = &summary["evaluations"][0];
    assert_eq!(
        nis2["controls"][1]["details"],
        "1/2 monitored targets have an active Software Bill of Materials (SBOM)."
    );
    assert_eq!(
        nis2["controls"][0]["details"],
        "All vulnerabilities are within SLA thresholds with zero unmitigated criticals. Assessment covers 1/2 target(s) observed within 30 days — 1 target(s) were last scanned more than 30 days ago."
    );
    assert_eq!(target(&summary, current)["gateStatus"], "PASSED");
    assert_ne!(target(&summary, current)["overallStatus"], "NO_DATA");
    // Scanned once, but its success is older than the window: the row itself is not measured.
    assert_eq!(target(&summary, stale)["observed"], false);
    assert_eq!(target(&summary, stale)["overallStatus"], "NO_DATA");
    assert_eq!(
        target(&summary, current)["frameworkScores"]
            .as_object()
            .expect("scores")
            .len(),
        6
    );

    // Zero disables the cap: every observed target counts as current.
    fixtures::execute(
        &app.db,
        "insert into t_setting (`key`, value) values ('compliance_freshness_days', '0')",
    )
    .await
    .expect("setting");
    let (_, summary) = app.get("/api/v1/compliance/summary", &admin).await;
    assert_eq!(summary["freshTargets"], 2);
    assert_eq!(
        summary["evaluations"][0]["controls"][0]["details"],
        "All vulnerabilities are within SLA thresholds with zero unmitigated criticals."
    );
}

/// The rule decided on 2026-12-16, on a real server: a target is observed from its last successful scan
/// within the window. A scan that failed or has not finished after it does not erase the observation —
/// and is told beside it — while a success older than the window, or none at all, is no observation.
#[tokio::test]
async fn a_target_is_observed_from_its_last_success_in_the_window_whatever_followed_it() {
    let app = App::new("last_success").await;
    let (_, admin) = app.account("admin", Role::Admin).await;
    let days = |n: i64| now() - Duration::days(n);
    let scan = |repository: i64, status: &'static str, at: Instant| {
        let db = app.db.clone();
        async move {
            fixtures::scan(&db, repository, status, at)
                .await
                .expect("scan");
        }
    };

    let then_failed = app.repository("then-failed").await;
    app.scanned(then_failed, days(4)).await;
    scan(then_failed, "failed", days(0)).await;

    let then_running = app.repository("then-running").await;
    app.scanned(then_running, days(3)).await;
    scan(then_running, "scanning", days(0)).await;

    // A newer success wins over an older one, and an older failure between them changes nothing.
    let rescanned = app.repository("rescanned").await;
    app.scanned(rescanned, days(50)).await;
    scan(rescanned, "failed", days(20)).await;
    app.scanned(rescanned, days(10)).await;
    scan(rescanned, "pending", days(0)).await;

    let too_old = app.repository("too-old").await;
    app.scanned(too_old, days(45)).await;
    scan(too_old, "failed", days(1)).await;

    let only_failed = app.repository("only-failed").await;
    scan(only_failed, "failed", days(2)).await;
    scan(only_failed, "failed", days(1)).await;

    // An open critical on an observed target: observed is not passing.
    let breaking = app.repository("breaking").await;
    app.scanned(breaking, days(2)).await;
    scan(breaking, "failed", days(0)).await;
    app.issue(
        breaking,
        "CVE-2026-9000",
        "critical",
        "vulnerability",
        false,
    )
    .await;

    let (status, summary) = app.get("/api/v1/compliance/summary", &admin).await;
    assert_eq!(status, StatusCode::OK, "{summary}");
    for (field, value) in [
        ("totalMonitoredTargets", 6),
        // Scanned successfully at least once.
        ("observedTargets", 5),
        // Observed: the last success is within the thirty days.
        ("freshTargets", 4),
        ("passingGateTargets", 3),
    ] {
        assert_eq!(summary[field], json!(value), "{field}");
    }

    let row = target(&summary, then_failed);
    assert_eq!(row["observed"], true);
    // The gate's own answer is unchanged: it refuses a verdict on a failed scan.
    assert_eq!(row["gateStatus"], "FAILED");
    assert_ne!(row["overallStatus"], "NO_DATA");
    assert_eq!(row["frameworkScores"].as_object().expect("scores").len(), 6);
    assert_eq!(row["lastScanStatus"], "failed");
    assert_eq!(row["lastSuccessAt"], json!(days(4)));
    assert_eq!(row["lastScanAt"], json!(days(0)));

    let row = target(&summary, then_running);
    assert_eq!(row["observed"], true);
    assert_eq!(row["gateStatus"], "SCANNING");
    assert_eq!(row["lastScanStatus"], "scanning");
    assert_ne!(row["overallStatus"], "NO_DATA");

    let row = target(&summary, rescanned);
    assert_eq!(row["observed"], true);
    assert_eq!(row["lastSuccessAt"], json!(days(10)));
    assert_eq!(row["lastScanStatus"], "pending");

    let row = target(&summary, too_old);
    assert_eq!(row["observed"], false);
    assert_eq!(row["overallStatus"], "NO_DATA");
    assert_eq!(row["frameworkScores"], json!({}));
    assert_eq!(row["lastSuccessAt"], json!(days(45)));

    let row = target(&summary, only_failed);
    assert_eq!(row["observed"], false);
    assert_eq!(row["overallStatus"], "NO_DATA");
    assert_eq!(row["lastSuccessAt"], Value::Null);
    assert_eq!(row["lastScanStatus"], "failed");

    assert_eq!(target(&summary, breaking)["observed"], true);

    // One target's summary reads that target's own observation, not the estate's count.
    let (_, one) = app
        .get(
            &format!("/api/v1/compliance/summary?targetId=repo:{too_old}"),
            &admin,
        )
        .await;
    assert_eq!(one["observedTargets"], 1);
    assert_eq!(one["freshTargets"], 0);
    assert_eq!(texts(&one["evaluations"], "overallStatus"), ["NO_DATA"; 6]);
    assert_eq!(
        one["evaluations"][0]["controls"][0]["details"],
        "None of the 1 target(s) has a successful scan within the last 30 days: nothing here measures this control as it stands."
    );
    let (_, one) = app
        .get(
            &format!("/api/v1/compliance/summary?targetId=repo:{then_failed}"),
            &admin,
        )
        .await;
    assert_eq!(one["freshTargets"], 1);
    assert_eq!(one["passingGateTargets"], 1);
    assert!(
        !texts(&one["evaluations"], "overallStatus").contains(&"NO_DATA"),
        "{one}"
    );

    // Zero disables the window: any success, however old, is the observation.
    fixtures::execute(
        &app.db,
        "insert into t_setting (`key`, value) values ('compliance_freshness_days', '0')",
    )
    .await
    .expect("setting");
    let (_, summary) = app.get("/api/v1/compliance/summary", &admin).await;
    assert_eq!(summary["freshTargets"], 5);
    assert_eq!(target(&summary, too_old)["observed"], true);
    assert_eq!(target(&summary, only_failed)["observed"], false);
}

/// The Statement of Applicability: governance readers read it, a security lead writes it, each line
/// audited; the measurement it is set against is the caller's.
#[tokio::test]
async fn the_statement_of_applicability_is_read_by_governance_and_written_by_a_security_lead() {
    let app = App::new("soa").await;
    let (_, user) = app.account("user", Role::User).await;
    let (_, auditor) = app.account("auditor", Role::Auditor).await;
    let (_, ciso) = app.account("ciso", Role::Ciso).await;
    let repository = app.repository("api").await;
    app.scanned(repository, now() - Duration::days(1)).await;
    app.issue(repository, "leak", "high", "secret", false).await;

    for path in [
        "/api/v1/compliance/soa",
        "/api/v1/compliance/soa/ISO_27001",
        "/api/v1/compliance/soa/reviews/overdue",
    ] {
        assert_eq!(
            app.call(Method::GET, path, None, None).await.0,
            StatusCode::UNAUTHORIZED,
            "{path}"
        );
        assert_eq!(
            app.get(path, &user).await.0,
            StatusCode::FORBIDDEN,
            "{path}"
        );
        assert_eq!(app.get(path, &auditor).await.0, StatusCode::OK, "{path}");
    }
    let (_, all) = app.get("/api/v1/compliance/soa", &auditor).await;
    assert_eq!(
        texts(&all, "framework"),
        ["NIS_2", "ISO_27001", "EU_CRA", "DORA", "PCI_DSS", "SOC_2"]
    );
    assert_eq!(all[1]["title"], "ISO/IEC 27001:2022");
    assert_eq!(all[1]["complete"], false);
    assert_eq!(all[1]["findings"], 4, "every control undeclared");

    let line = json!({"applicability": "APPLICABLE", "implementation": "IMPLEMENTED", "evidenceSource": "VECTISPIRE",
                      "owner": "Head of security", "reviewDueAt": "2026-05-01T00:00:00Z"});
    let path = "/api/v1/compliance/soa/ISO_27001/ISO-A.5.15";
    assert_eq!(
        app.call(Method::PUT, path, Some(&auditor), Some(line.clone()))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let (status, declared) = app
        .call(Method::PUT, path, Some(&ciso), Some(line.clone()))
        .await;
    assert_eq!(status, StatusCode::OK, "{declared}");
    assert_eq!(declared["controlId"], "ISO-A.5.15");
    assert_eq!(declared["decidedBy"], "ciso");
    assert_eq!(declared["implementation"], "IMPLEMENTED");
    assert_eq!(declared["reviewedAt"], declared["decidedAt"]);
    let audited = fixtures::texts(
        &app.db,
        "select description from t_audit_log where operation_type = 'CONTROL_DECLARED'",
    )
    .await
    .expect("audit");
    assert_eq!(
        audited,
        ["Declared ISO-A.5.15 of ISO/IEC 27001:2022 applicable, IMPLEMENTED, evidenced VECTISPIRE"]
    );

    // Declared implemented, measured non-compliant: the finding. Its review lapsed a month ago.
    let (_, iso) = app.get("/api/v1/compliance/soa/iso-27001", &auditor).await;
    let access = &iso["lines"][3];
    assert_eq!(access["control"]["id"], "ISO-A.5.15");
    assert_eq!(access["measured"], "NON_COMPLIANT");
    assert_eq!(access["divergence"], "CONTRADICTED");
    assert_eq!(access["reviewOverdue"], true);
    assert_eq!(iso["declared"], 1);
    let (_, overdue) = app
        .get("/api/v1/compliance/soa/reviews/overdue", &auditor)
        .await;
    assert_eq!(texts(&overdue, "controlId"), ["ISO-A.5.15"]);

    // A revision replaces the line; an exclusion keeps no implementation.
    let excluded = json!({"applicability": "EXCLUDED", "implementation": "IMPLEMENTED", "justification": "No secrets here",
                          "evidenceSource": "EXTERNAL", "externalEvidence": "ISMS register §4"});
    let (status, revised) = app
        .call(Method::PUT, path, Some(&ciso), Some(excluded))
        .await;
    assert_eq!(status, StatusCode::OK, "{revised}");
    assert_eq!(revised["implementation"], Value::Null);
    assert_eq!(revised["reviewDueAt"], Value::Null);
    assert_eq!(
        fixtures::scalar(&app.db, "select count(*) from t_control_declaration")
            .await
            .expect("count"),
        1
    );

    // Refusals: a control the framework does not have, a framework nobody has, a line that is no
    // declaration, a member the form does not have.
    let (status, body) = app
        .call(
            Method::PUT,
            "/api/v1/compliance/soa/ISO_27001/ISO-A.9.9",
            Some(&ciso),
            Some(line.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        body["detail"],
        "ISO-A.9.9 is not a control of ISO/IEC 27001:2022."
    );
    let (status, _) = app
        .call(
            Method::PUT,
            "/api/v1/compliance/soa/GDPR/ISO-A.5.15",
            Some(&ciso),
            Some(line.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = app
        .call(
            Method::PUT,
            path,
            Some(&ciso),
            Some(json!({"applicability": "EXCLUDED", "evidenceSource": "VECTISPIRE"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body["detail"],
        "An excluded control needs a justification: ISO 27001 clause 6.1.3 d requires one."
    );
    let (status, _) = app
        .call(
            Method::PUT,
            path,
            Some(&ciso),
            Some(json!({"applicability": "APPLICABLE", "evidence_source": "VECTISPIRE"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        fixtures::scalar(
            &app.db,
            "select count(*) from t_audit_log where operation_type = 'CONTROL_DECLARED'"
        )
        .await
        .expect("count"),
        2,
        "a refusal records no declaration"
    );
}

/// The certified scope: read by the governance readers, changed by a security lead — audited
/// once per change — and dated against each target's newest scan. (The visibility check before a change
/// is defence in depth: every role that may change the scope sees the whole estate, so only an absent
/// target reaches its 404 through HTTP.)
#[tokio::test]
async fn the_certified_scope_is_marked_by_a_security_lead_and_its_coverage_counted() {
    let app = App::new("scope").await;
    let (_, auditor) = app.account("auditor", Role::Auditor).await;
    let (_, ciso) = app.account("ciso", Role::Ciso).await;
    let scanned = app.repository("scanned").await;
    let never = app.repository("never").await;
    let outside = app.repository("outside").await;
    app.scanned(scanned, now() - Duration::days(3)).await;
    fixtures::execute(
        &app.db,
        "insert into t_setting (`key`, value) values ('isms_scope_assets', '4'), ('isms_scope_statement', 'Payments platform')",
    )
    .await
    .expect("settings");
    fixtures::execute(
        &app.db,
        "insert into t_setting (`key`, value) values ('target_visibility', 'restricted')",
    )
    .await
    .expect("restricted");
    let (user_id, user) = app.account("user", Role::User).await;
    fixtures::grant(&app.db, Some(user_id), None, "repository", never)
        .await
        .expect("grant");

    let into = json!({"inScope": true});
    let path = |id: i64| format!("/api/v1/compliance/scope/repositories/{id}");
    assert_eq!(
        app.call(Method::GET, "/api/v1/compliance/scope", None, None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.call(
            Method::PUT,
            &path(scanned),
            Some(&auditor),
            Some(into.clone())
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    for id in [scanned, never, scanned] {
        let (status, body) = app
            .call(Method::PUT, &path(id), Some(&ciso), Some(into.clone()))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let (status, view) = app.get("/api/v1/compliance/scope", &auditor).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["statement"], "Payments platform");
    assert_eq!(
        view["coverage"],
        json!({"declaredAssets": 4, "inScope": 2, "scannedRecently": 1, "stale": 0, "neverScanned": 1, "unaccountedFor": 2})
    );
    assert_eq!(
        view["targets"],
        json!([{"kind": "REPOSITORY", "id": scanned}, {"kind": "REPOSITORY", "id": never}])
    );
    let audited = fixtures::texts(
        &app.db,
        "select description from t_audit_log where operation_type = 'CERTIFIED_SCOPE_CHANGED' order by `timestamp`, id",
    )
    .await
    .expect("audit");
    assert_eq!(
        audited.len(),
        2,
        "the second identical change changed nothing: {audited:?}"
    );
    assert!(audited.contains(&format!("Repository {scanned} put in the certified scope")));

    // Governance readers only: an ordinary account is refused even over a target it was granted, a
    // security champion too — the role decides before the estate does. Java served both.
    for (name, role, expected) in [
        ("admin", Role::Admin, StatusCode::OK),
        ("root", Role::Superuser, StatusCode::OK),
        ("champion", Role::SecurityChampion, StatusCode::FORBIDDEN),
    ] {
        let (_, token) = app.account(name, role).await;
        assert_eq!(
            app.get("/api/v1/compliance/scope", &token).await.0,
            expected,
            "{role}"
        );
    }
    let (status, refused) = app.get("/api/v1/compliance/scope", &user).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert!(
        refused.get("targets").is_none(),
        "a refusal carries nothing of the scope: {refused}"
    );

    // Out again, an absent target, a body that is no membership.
    let (_, out) = app
        .call(
            Method::PUT,
            &path(scanned),
            Some(&ciso),
            Some(json!({"inScope": false})),
        )
        .await;
    assert_eq!(out["coverage"]["inScope"], 1);
    let (status, body) = app
        .call(
            Method::PUT,
            "/api/v1/compliance/scope/containers/999",
            Some(&ciso),
            Some(into.clone()),
        )
        .await;
    assert_eq!(
        (status, body["detail"].as_str()),
        (StatusCode::NOT_FOUND, Some("Target not found."))
    );
    let (status, _) = app
        .call(
            Method::PUT,
            &path(outside),
            Some(&ciso),
            Some(json!({"in_scope": true})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
