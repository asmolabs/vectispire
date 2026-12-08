//! The change-review readers (decision 0037, lot G3) against a forge over TLS on 127.0.0.1 — Java's
//! `ReviewReadersTest`, carried case by case, through the real door: the pager, the guard, the connection's pinned
//! CA as the only authority. What each answer made of the evidence, and the URLs asked. The turn itself — the
//! demand, the claim, the links, the suspension, the sweep — is `checklists.rs`'s, from a bound line to its
//! measurement. Against a real server (`VECTISPIRE_TEST_DB_URL`) only because the state holds one: the readers
//! write nothing.

#![allow(clippy::expect_used, clippy::too_many_lines)]

mod common;

use common::{Answer, FakeServer, Seen};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use vectispire_domain::checklists::measurement::MergedChange;
use vectispire_domain::forges::{ForgeAddress, ForgeKind};
use vectispire_domain::instant::{Duration, Instant};
use vectispire_domain::outbound::Policy;
use vectispire_domain::pinned_ca::{PinnedCa, Subject};
use vectispire_server::AppState;
use vectispire_server::clock::Clock;
use vectispire_server::forges::PagerFailure;
use vectispire_server::forges::probe::Target;
use vectispire_server::forges::reviews::{Failed, Reading, Window, read_project};
use vectispire_server::outbound::Outbound;
use vectispire_server::pinned::OutboundHttp;

fn now() -> Instant {
    Instant::utc(2026, 12, 8, 12, 0, 0).expect("instant")
}

fn since() -> Instant {
    now() - Duration::days(30)
}

fn days(before: i64) -> String {
    (now() - Duration::days(before)).to_string()
}

/// A state whose door trusts **no** test authority: only the connection's pinned CA reaches the fake forge.
async fn state() -> AppState {
    let url = std::env::var("VECTISPIRE_TEST_DB_URL")
        .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
    let name = format!(
        "vectispire_rust_reviews_{}",
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    );
    let db = vectispire_storage::fixtures::migrated_database(&url, &name)
        .await
        .expect("a fresh database");
    let outbound = Outbound::unrestricted();
    let calls = OutboundHttp::new(Arc::clone(&outbound.guard));
    AppState::configured(
        db,
        Clock::fixed(now()),
        Vec::new(),
        Default::default(),
        outbound,
    )
    .expect("state")
    .with_calls(calls)
    .expect("calls")
}

/// A forge answering each request target by the table, 404 otherwise.
async fn forge(answers: Vec<(String, Answer)>) -> FakeServer {
    let table: Arc<HashMap<String, Answer>> = Arc::new(answers.into_iter().collect());
    FakeServer::start_tls(move |seen: &Seen| {
        table
            .get(&seen.target)
            .cloned()
            .unwrap_or_else(|| Answer::json(404, json!({"message": "404 Not found"})))
    })
    .await
}

fn target(forge: &FakeServer, kind: ForgeKind) -> Target {
    Target {
        address: ForgeAddress::of(kind, Some(&forge.secure_origin())).expect("address"),
        owner: None,
        policy: Policy::InternalAllowed,
        trust: Some(PinnedCa::parse(common::CA, now(), Subject::FORGE).expect("the test CA")),
    }
}

fn window(max_changes: usize) -> Window {
    Window {
        since: since(),
        days: 30,
        max_changes,
        deadline: now() + Duration::minutes(2),
        max_rate_limit_wait: Duration::seconds(60),
    }
}

async fn read(
    forge: &FakeServer,
    kind: ForgeKind,
    token: &str,
    id: &str,
    branch: Option<&str>,
    max_changes: usize,
) -> Result<Reading, Failed> {
    read_project(
        &state().await,
        &target(forge, kind),
        token.to_owned(),
        id,
        branch,
        window(max_changes),
    )
    .await
}

fn targets(forge: &FakeServer) -> Vec<String> {
    forge.requests().into_iter().map(|s| s.target).collect()
}

fn read_evidence(
    reading: Result<Reading, Failed>,
) -> vectispire_domain::checklists::measurement::ChangeReviewEvidence {
    match reading {
        Ok(Reading::Read(evidence)) => evidence,
        other => panic!("not read: {other:?}"),
    }
}

fn change(reference: &str, merged_days_ago: i64, peers: i64, author: bool) -> MergedChange {
    MergedChange {
        reference: reference.into(),
        merged_at: now() - Duration::days(merged_days_ago),
        peer_approvals: peers,
        author_approved: author,
    }
}

// ---------------------------------------------------------------- GitLab

const PROJECT: &str = "/api/v4/projects/42";

fn merge_requests(branch: &str) -> String {
    format!(
        "{PROJECT}/merge_requests?state=merged&target_branch={branch}&updated_after={}&order_by=updated_at&sort=desc&per_page=100",
        since()
    )
}

fn merge_request(iid: i64, merged_days_ago: i64, author: i64) -> Value {
    json!({"iid": iid, "state": "merged", "merged_at": days(merged_days_ago), "updated_at": days(merged_days_ago),
           "author": {"id": author, "username": format!("u{author}")}})
}

/// The Community Edition's answer: `approved_by`, and none of the paid tiers' fields.
fn approvals(iid: i64, approvers: &[i64]) -> Answer {
    let by: Vec<Value> = approvers
        .iter()
        .map(|a| json!({"user": {"id": a, "username": format!("u{a}")}}))
        .collect();
    Answer::json(
        200,
        json!({"id": 1, "iid": iid, "project_id": 42, "state": "merged", "approved": !approvers.is_empty(),
               "user_has_approved": false, "user_can_approve": false, "approved_by": by}),
    )
}

fn project() -> (String, Answer) {
    (
        PROJECT.to_owned(),
        Answer::json(
            200,
            json!({"id": 42, "path_with_namespace": "group/app", "default_branch": "main"}),
        ),
    )
}

fn status(code: u16) -> Answer {
    Answer::json(code, json!({"message": code.to_string()}))
}

#[tokio::test]
async fn community_edition_no_settings_the_history_read_the_author_s_own_approval_excluded() {
    let forge = forge(vec![
        project(),
        (format!("{PROJECT}/approvals"), status(404)),
        (
            merge_requests("main"),
            Answer::json(
                200,
                json!([
                    merge_request(3, 1, 7),
                    merge_request(2, 5, 7),
                    merge_request(1, 31, 7)
                ]),
            ),
        ),
        (
            format!("{PROJECT}/merge_requests/3/approvals"),
            approvals(3, &[8, 9]),
        ),
        (
            format!("{PROJECT}/merge_requests/2/approvals"),
            approvals(2, &[7]),
        ),
    ])
    .await;
    let evidence =
        read_evidence(read(&forge, ForgeKind::Gitlab, "glpat-review", "42", None, 500).await);
    assert_eq!(evidence.forge, "gitlab");
    assert_eq!(evidence.project, "group/app");
    assert_eq!(evidence.branch, "main", "the default branch GitLab names");
    assert_eq!(evidence.settings, None);
    let unread = evidence.settings_unread.as_deref().expect("why");
    assert!(
        unread.contains("HTTP 404") && unread.contains("Community Edition"),
        "{unread}"
    );
    let history = evidence.history.expect("read");
    assert!(history.complete);
    assert_eq!(
        history.changes,
        vec![change("!3", 1, 2, false), change("!2", 5, 0, true)],
        "!1 merged before the window, though updated in it: left out"
    );
    assert_eq!(
        targets(&forge),
        vec![
            PROJECT.to_owned(),
            format!("{PROJECT}/approvals"),
            merge_requests("main"),
            format!("{PROJECT}/merge_requests/3/approvals"),
            format!("{PROJECT}/merge_requests/2/approvals"),
        ],
        "one listing, one approvals request per change in the window, no rule asked"
    );
    assert!(
        forge
            .requests()
            .iter()
            .all(|r| r.header("private-token") == Some("glpat-review"))
    );
}

#[tokio::test]
async fn premium_rules_author_approval_prevented_and_nobody_pushing_make_the_settings() {
    let forge = forge(vec![
        project(),
        (format!("{PROJECT}/approvals"), Answer::json(200, json!({"approvals_before_merge": 0, "reset_approvals_on_push": true, "merge_requests_author_approval": false, "merge_requests_disable_committers_approval": true}))),
        (format!("{PROJECT}/protected_branches/main"), Answer::json(200, json!({"id": 1, "name": "main", "push_access_levels": [{"id": 1, "access_level": 0, "access_level_description": "No one", "user_id": null, "group_id": null, "deploy_key_id": null}], "merge_access_levels": [{"access_level": 40}]}))),
        (format!("{PROJECT}/approval_rules?per_page=100"), Answer::json(200, json!([
            {"id": 1, "name": "All members", "rule_type": "any_approver", "approvals_required": 1, "protected_branches": [], "applies_to_all_protected_branches": false},
            {"id": 2, "name": "Release", "rule_type": "regular", "approvals_required": 3, "protected_branches": [{"id": 9, "name": "release/*"}], "applies_to_all_protected_branches": false},
            {"id": 3, "name": "Security", "rule_type": "regular", "approvals_required": 2, "protected_branches": [], "applies_to_all_protected_branches": true},
            {"id": 4, "name": "Owners", "rule_type": "code_owner", "approvals_required": 5}
        ]))),
        (merge_requests("main"), Answer::json(200, json!([]))),
    ])
    .await;
    let evidence =
        read_evidence(read(&forge, ForgeKind::Gitlab, "glpat-review", "42", None, 500).await);
    let settings = evidence.settings.expect("read");
    assert_eq!(settings.required_approvals, 2);
    assert!(settings.author_approval_prevented && settings.direct_push_refused);
    assert!(settings.proves(2));
    assert_eq!(
        settings.described,
        "GitLab approval rules require 2 approvals on main, author approval prevented, direct push refused"
    );
    assert_eq!(evidence.history.expect("read").changes, Vec::new());
}

#[tokio::test]
async fn premium_settings_letting_the_author_approve_or_a_developer_push_prove_nothing() {
    let forge = forge(vec![
        project(),
        (
            format!("{PROJECT}/approvals"),
            Answer::json(200, json!({"merge_requests_author_approval": true})),
        ),
        (
            format!("{PROJECT}/protected_branches/main"),
            Answer::json(
                200,
                json!({"name": "main", "push_access_levels": [{"access_level": 30, "user_id": null, "group_id": null}]}),
            ),
        ),
        (
            format!("{PROJECT}/approval_rules?per_page=100"),
            Answer::json(
                200,
                json!([{"rule_type": "regular", "approvals_required": 1, "protected_branches": []}]),
            ),
        ),
        (merge_requests("main"), Answer::json(200, json!([]))),
    ])
    .await;
    let settings = read_evidence(read(&forge, ForgeKind::Gitlab, "t", "42", None, 500).await)
        .settings
        .expect("read");
    assert!(!settings.author_approval_prevented && !settings.direct_push_refused);
    assert!(!settings.proves(1));
}

#[tokio::test]
async fn a_token_refused_the_merge_requests_says_so_and_a_project_not_shown_is_unreadable() {
    let refused = forge(vec![
        project(),
        (format!("{PROJECT}/approvals"), status(404)),
        (merge_requests("main"), status(403)),
    ])
    .await;
    let evidence = read_evidence(read(&refused, ForgeKind::Gitlab, "t", "42", None, 500).await);
    assert_eq!(evidence.history, None);
    let why = evidence.history_unread.expect("why");
    assert!(
        why.contains("HTTP 403") && why.contains("read_api") && why.contains("Reporter"),
        "{why}"
    );

    let absent = forge(vec![(PROJECT.to_owned(), status(404))]).await;
    match read(&absent, ForgeKind::Gitlab, "t", "42", None, 500).await {
        Ok(Reading::Unreadable(why)) => assert_eq!(
            why,
            "GitLab does not show project 42 to the connection's token (HTTP 404): deleted, moved out of the token's reach, or its access revoked."
        ),
        other => panic!("{other:?}"),
    }
    let rejected = forge(vec![(PROJECT.to_owned(), status(401))]).await;
    match read(&rejected, ForgeKind::Gitlab, "t", "42", None, 500).await {
        Ok(Reading::Unreadable(why)) => assert!(why.contains("HTTP 401"), "{why}"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn the_rule_s_branch_is_path_encoded_and_past_the_bound_the_history_is_cut_short() {
    let release = merge_requests("release%2F2026");
    let forge = forge(vec![
        project(),
        (format!("{PROJECT}/approvals"), status(404)),
        (
            release.clone(),
            Answer::json(
                200,
                json!([
                    merge_request(3, 1, 7),
                    merge_request(2, 2, 7),
                    merge_request(1, 3, 7)
                ]),
            )
            .with_header("X-Next-Page", "2"),
        ),
        (
            format!("{PROJECT}/merge_requests/3/approvals"),
            approvals(3, &[8]),
        ),
        (
            format!("{PROJECT}/merge_requests/2/approvals"),
            approvals(2, &[8]),
        ),
    ])
    .await;
    let evidence = read_evidence(
        read(
            &forge,
            ForgeKind::Gitlab,
            "t",
            "42",
            Some("release/2026"),
            2,
        )
        .await,
    );
    assert_eq!(evidence.branch, "release/2026");
    let history = evidence.history.expect("read");
    assert!(!history.complete);
    assert_eq!(history.changes.len(), 2);
    let asked = targets(&forge);
    assert!(
        !asked.contains(&format!("{PROJECT}/merge_requests/1/approvals"))
            && !asked.iter().any(|t| t.contains("page=2")),
        "no second page and no third approvals once the bound is reached: {asked:?}"
    );
}

#[tokio::test]
async fn a_next_page_elsewhere_is_refused_before_it_is_sent() {
    let forge = forge(vec![
        project(),
        (format!("{PROJECT}/approvals"), status(404)),
        (
            merge_requests("main"),
            Answer::json(200, json!([])).with_header(
                "Link",
                "<https://elsewhere.example/api/v4/next>; rel=\"next\"",
            ),
        ),
    ])
    .await;
    match read(&forge, ForgeKind::Gitlab, "t", "42", None, 500).await {
        Err(Failed::Pager(PagerFailure::CrossOrigin(why))) => {
            assert!(why.contains("nothing was sent there"), "{why}");
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn without_the_connection_s_pinned_ca_the_forge_is_not_reached() {
    let forge = forge(vec![project()]).await;
    let mut unpinned = target(&forge, ForgeKind::Gitlab);
    unpinned.trust = None;
    let reading = read_project(
        &state().await,
        &unpinned,
        "t".into(),
        "42",
        None,
        window(500),
    )
    .await;
    assert!(
        matches!(reading, Err(Failed::Pager(PagerFailure::Unavailable(_)))),
        "{reading:?}"
    );
    assert!(forge.requests().is_empty(), "no request completed over TLS");
}

// ---------------------------------------------------------------- GitHub

const REPO: &str = "/api/v3/repos/acme/api";

fn repository() -> (String, Answer) {
    (
        "/api/v3/repositories/101".to_owned(),
        Answer::json(
            200,
            json!({"id": 101, "full_name": "acme/api", "default_branch": "main"}),
        ),
    )
}

fn pulls() -> String {
    format!("{REPO}/pulls?state=closed&base=main&sort=updated&direction=desc&per_page=100")
}

fn pull(number: i64, merged_days_ago: Option<i64>, updated_days_ago: i64, author: i64) -> Value {
    json!({"number": number, "user": {"id": author}, "updated_at": days(updated_days_ago),
           "merged_at": merged_days_ago.map(days)})
}

fn review(user: i64, state: &str) -> Value {
    json!({"user": {"id": user}, "state": state})
}

#[tokio::test]
async fn github_rulesets_requiring_a_review_prove_it_a_protection_exempting_administrators_does_not()
 {
    let forge = forge(vec![
        repository(),
        (format!("{REPO}/rules/branches/main?per_page=100"), Answer::json(200, json!([{"type": "deletion"}, {"type": "pull_request", "parameters": {"required_approving_review_count": 1, "dismiss_stale_reviews_on_push": true}}]))),
        (format!("{REPO}/branches/main/protection"), Answer::json(200, json!({"required_pull_request_reviews": {"required_approving_review_count": 2}, "enforce_admins": {"enabled": false}}))),
        (pulls(), Answer::json(200, json!([]))),
    ])
    .await;
    let evidence = read_evidence(
        read(
            &forge,
            ForgeKind::Github,
            "github_pat_review",
            "101",
            None,
            500,
        )
        .await,
    );
    assert_eq!(evidence.forge, "github");
    assert_eq!(evidence.project, "acme/api");
    let settings = evidence.settings.expect("read");
    assert_eq!(
        settings.required_approvals, 1,
        "the protection's 2 binds no administrator"
    );
    assert!(settings.proves(1) && !settings.proves(2));
    assert_eq!(
        settings.described,
        "rulesets require 1 approval, branch protection requires 2 approvals, administrators exempt on main, author approval prevented by GitHub"
    );
    let requests = forge.requests();
    assert!(
        requests
            .iter()
            .all(|r| r.header("x-github-api-version") == Some("2022-11-28")
                && r.header("authorization") == Some("Bearer github_pat_review"))
    );
}

#[tokio::test]
async fn github_history_merged_in_the_window_a_reviewer_s_latest_decision_the_author_excluded() {
    let forge = forge(vec![
        repository(),
        (
            format!("{REPO}/rules/branches/main?per_page=100"),
            Answer::json(200, json!([])),
        ),
        (format!("{REPO}/branches/main/protection"), status(404)),
        (
            pulls(),
            Answer::json(
                200,
                json!([
                    pull(12, Some(1), 1, 7),
                    pull(11, None, 2, 7),
                    pull(10, Some(3), 3, 7),
                    pull(9, Some(4), 4, 7),
                    pull(8, Some(60), 45, 7),
                    pull(7, Some(2), 2, 7)
                ]),
            ),
        ),
        (
            format!("{REPO}/pulls/12/reviews?per_page=100"),
            Answer::json(
                200,
                json!([
                    review(8, "COMMENTED"),
                    review(8, "APPROVED"),
                    review(9, "APPROVED")
                ]),
            ),
        ),
        (
            format!("{REPO}/pulls/10/reviews?per_page=100"),
            Answer::json(
                200,
                json!([review(8, "APPROVED"), review(8, "CHANGES_REQUESTED")]),
            ),
        ),
        (
            format!("{REPO}/pulls/9/reviews?per_page=100"),
            Answer::json(200, json!([review(7, "APPROVED")])),
        ),
    ])
    .await;
    let evidence = read_evidence(read(&forge, ForgeKind::Github, "t", "101", None, 500).await);
    assert!(!evidence.settings.expect("read").proves(1));
    assert_eq!(
        evidence.history.expect("read").changes,
        vec![
            change("#12", 1, 2, false),
            change("#10", 3, 0, false),
            change("#9", 4, 0, true)
        ]
    );
    let asked = targets(&forge);
    assert!(
        !asked.contains(&format!("{REPO}/pulls/11/reviews?per_page=100"))
            && !asked.contains(&format!("{REPO}/pulls/7/reviews?per_page=100")),
        "#11 closed unmerged; #8 updated before the window ends the listing, #7 after it is never asked: {asked:?}"
    );
}

#[tokio::test]
async fn github_without_pull_requests_read_says_which_permission_is_missing() {
    let forge = forge(vec![
        repository(),
        (
            format!("{REPO}/rules/branches/main?per_page=100"),
            Answer::json(200, json!([])),
        ),
        (format!("{REPO}/branches/main/protection"), status(403)),
        (pulls(), status(403)),
    ])
    .await;
    let evidence = read_evidence(read(&forge, ForgeKind::Github, "t", "101", None, 500).await);
    assert_eq!(evidence.history, None);
    assert!(
        evidence
            .history_unread
            .as_deref()
            .is_some_and(|w| w.contains("Pull requests: read"))
    );
    assert!(
        evidence
            .settings
            .expect("rules read")
            .described
            .contains("Administration: read")
    );
}
