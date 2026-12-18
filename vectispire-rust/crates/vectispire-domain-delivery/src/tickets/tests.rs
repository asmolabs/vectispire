//! Java's `WebhookAuthenticityTest`, `TicketingWebhookService`'s reading of each tracker and its
//! sentences, and `WebhookRefusalsTest`, carried. The JVM-computed values are in `tests/java_parity_inbound.rs`.

use super::*;
use crate::json_tree::JsonNode;
use vectispire_kernel::instant::{Duration, Instant};

fn event(provider: TicketProvider, body: &str) -> TicketEvent {
    TicketEvent::extract(provider, &JsonNode::read(body).expect("json")).expect("event")
}

fn at(seconds: i64) -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant") + Duration::seconds(seconds)
}

#[test]
fn a_provider_is_read_from_the_path_as_from_wire_name_reads_it() {
    assert_eq!(TicketProvider::lenient("jira"), Some(TicketProvider::Jira));
    assert_eq!(
        TicketProvider::lenient(" GitLab\t"),
        Some(TicketProvider::Gitlab)
    );
    assert_eq!(TicketProvider::lenient("none"), Some(TicketProvider::None));
    assert_eq!(TicketProvider::lenient("bitbucket"), None);
    assert_eq!(TicketProvider::lenient("   "), None);
    assert_eq!(TicketProvider::configured(None), TicketProvider::None);
    assert_eq!(
        TicketProvider::configured(Some("  JIRA ")),
        TicketProvider::Jira
    );
    assert_eq!(TicketProvider::Jira.actor(), "JIRA_webhook");
    assert_eq!(TicketProvider::None.integration_key(), None);
    assert_eq!(
        TicketProvider::Servicenow.integration_key().as_deref(),
        Some("tracker.servicenow")
    );
}

#[test]
fn each_tracker_presents_its_own_header_and_no_other() {
    let body = "{\"a\":1}";
    let gitlab = Presented {
        gitlab_token: Some("s3cret".into()),
        ..Presented::default()
    };
    let shared = Presented {
        shared_token: Some("s3cret".into()),
        ..Presented::default()
    };
    assert!(authentic(TicketProvider::Gitlab, "s3cret", &gitlab, body));
    // GitLab's header opens GitLab's path, and only it.
    assert!(!authentic(TicketProvider::Jira, "s3cret", &gitlab, body));
    assert!(!authentic(TicketProvider::Github, "s3cret", &gitlab, body));
    assert!(authentic(TicketProvider::Jira, "s3cret", &shared, body));
    assert!(authentic(
        TicketProvider::Servicenow,
        "s3cret",
        &shared,
        body
    ));
    assert!(authentic(TicketProvider::None, "s3cret", &shared, body));
    assert!(!authentic(TicketProvider::Gitlab, "s3cret", &shared, body));
    // The secret verbatim is not a GitHub signature; a signature over another body is not this one's.
    let github = |signature: &str| Presented {
        github_signature: Some(signature.to_owned()),
        ..Presented::default()
    };
    let signed = format!("sha256={}", hmac_sha256_hex(b"s3cret", body));
    assert!(authentic(
        TicketProvider::Github,
        "s3cret",
        &github(&signed),
        body
    ));
    assert!(!authentic(
        TicketProvider::Github,
        "s3cret",
        &github(&signed),
        "{\"a\":2}"
    ));
    assert!(!authentic(
        TicketProvider::Github,
        "s3cret",
        &github("s3cret"),
        body
    ));
    assert!(!authentic(
        TicketProvider::Github,
        "s3cret",
        &github(&signed.to_uppercase()),
        body
    ));
    // A prefix, a longer guess and no header at all are refused alike.
    for guess in ["s3cre", "s3crets", "", "S3CRET"] {
        let presented = Presented {
            shared_token: Some(guess.into()),
            ..Presented::default()
        };
        assert!(
            !authentic(TicketProvider::Jira, "s3cret", &presented, body),
            "{guess:?}"
        );
    }
    assert!(!authentic(
        TicketProvider::Jira,
        "s3cret",
        &Presented::default(),
        body
    ));
    // A blank secret accepts nothing, even a blank token.
    let blank = Presented {
        shared_token: Some("  ".into()),
        ..Presented::default()
    };
    assert!(!authentic(TicketProvider::Jira, "  ", &blank, body));
}

#[test]
fn the_body_is_decoded_by_the_charset_the_request_names() {
    let bytes = [0xC3, 0xA9];
    assert_eq!(decoded_body(None, &bytes), "é");
    assert_eq!(decoded_body(Some("application/json"), &bytes), "é");
    assert_eq!(
        decoded_body(Some("text/plain; charset=\"ISO-8859-1\""), &bytes),
        "\u{c3}\u{a9}"
    );
    assert_eq!(
        decoded_body(Some("text/plain;charset=us-ascii"), &bytes),
        "\u{FFFD}\u{FFFD}"
    );
}

#[test]
fn a_gitlab_close_is_read_with_its_number_its_url_and_its_project() {
    let read = event(
        TicketProvider::Gitlab,
        r#"{"object_kind":"issue","user":{"username":"lead_sec"},"project":{"path_with_namespace":"group/proj"},
            "object_attributes":{"iid":105,"title":"CVE-2026-8888 (wontfix)","state":"closed",
            "description":"Won't fix because risk accepted.","url":"https://gitlab.com/group/proj/-/issues/105"}}"#,
    );
    assert_eq!(read.ticket_ref, "105");
    assert_eq!(read.status, "closed");
    assert_eq!(read.author, "lead_sec");
    assert!(read.refused && !read.false_positive);
    assert_eq!(
        read.url.as_deref(),
        Some("https://gitlab.com/group/proj/-/issues/105")
    );
    assert_eq!(read.project.as_deref(), Some("group/proj"));
    // "wontfix" in an open issue's title is not a refusal; "false positive" anywhere is one.
    let open = event(
        TicketProvider::Gitlab,
        r#"{"object_attributes":{"iid":1,"state":"opened","title":"wontfix later"}}"#,
    );
    assert!(!open.refused);
    let fp = event(
        TicketProvider::Gitlab,
        r#"{"object_attributes":{"iid":1,"state":"opened","description":"A False Positive"}}"#,
    );
    assert!(fp.refused && fp.false_positive);
}

#[test]
fn githubs_not_planned_is_a_refusal_and_only_the_words_make_a_false_positive() {
    let not_planned = event(
        TicketProvider::Github,
        r#"{"issue":{"number":7,"state":"closed","state_reason":"not_planned","body":"We will not schedule this.",
            "html_url":"https://github.com/o/r/issues/7"},"repository":{"full_name":"o/r"},"sender":{"login":"m"}}"#,
    );
    assert!(not_planned.refused && !not_planned.false_positive);
    assert_eq!(not_planned.ticket_ref, "7");
    let completed = event(
        TicketProvider::Github,
        r#"{"issue":{"number":7,"state":"closed","state_reason":"completed"}}"#,
    );
    assert!(!completed.refused);
}

#[test]
fn jira_and_servicenow_read_their_resolutions() {
    for (resolution, refused, false_positive) in [
        ("False Positive", true, true),
        ("Cannot Reproduce", true, true),
        ("Won't Fix", true, false),
        ("Declined", true, false),
        ("Done", false, false),
    ] {
        let read = event(
            TicketProvider::Jira,
            &format!(
                r#"{{"issue":{{"key":"SEC-1","fields":{{"status":{{"name":"Closed"}},"resolution":{{"name":"{resolution}"}}}}}}}}"#
            ),
        );
        assert_eq!(
            (read.refused, read.false_positive),
            (refused, false_positive),
            "{resolution}"
        );
    }
    let by_id = event(
        TicketProvider::Servicenow,
        r#"{"sys_id":"abc","close_code":"Risk Accepted","closed_by":"ops"}"#,
    );
    assert_eq!(by_id.ticket_ref, "abc");
    assert!(by_id.refused && !by_id.false_positive);
    assert!(TicketEvent::extract(TicketProvider::None, &JsonNode::Missing).is_none());
}

#[test]
fn a_false_positive_is_queued_with_its_justification_and_a_refusal_with_a_proposed_review() {
    let fp = event(
        TicketProvider::Jira,
        r#"{"issue":{"key":"SEC-9","fields":{"resolution":{"name":"False Positive"}}},"user":{"displayName":"Lead"}}"#,
    );
    let Sync::Queue { request } = plan(&fp, TicketProvider::Jira, Some("under_review")) else {
        panic!("queued");
    };
    assert_eq!(request.status.as_deref(), Some("not_affected"));
    assert_eq!(
        request.justification.as_deref(),
        Some("vulnerable_code_not_in_execute_path")
    );
    assert_eq!(request.expires_in_days, None);
    assert_eq!(
        request.comment.as_deref(),
        Some("Status updated from JIRA ticket SEC-9 (reported by the tracker as: Lead)")
    );
    let (action, description) = queued(
        TicketProvider::Jira,
        "SEC-9",
        TriageStatus::PendingApproval,
        &request,
    );
    assert_eq!(
        action,
        "Queued as pending_approval (not_affected, vulnerable_code_not_in_execute_path) from JIRA_webhook"
    );
    assert_eq!(
        description,
        format!("Issue triage automatically synchronized from JIRA ticket SEC-9: {action}")
    );

    let wont = event(
        TicketProvider::Jira,
        r#"{"issue":{"key":"SEC-9","fields":{"resolution":{"name":"Won't Fix"}}},"comment":{"body":"Retired."}}"#,
    );
    let Sync::Queue { request } = plan(&wont, TicketProvider::Jira, None) else {
        panic!("queued");
    };
    assert_eq!(request.status.as_deref(), Some("will_not_fix"));
    assert_eq!(request.justification, None);
    assert_eq!(request.expires_in_days, Some(PROPOSED_REVIEW_DAYS));
    assert_eq!(request.comment.as_deref(), Some("Retired."));
    let (action, _) = queued(
        TicketProvider::Jira,
        "SEC-9",
        TriageStatus::PendingApproval,
        &request,
    );
    assert_eq!(
        action,
        "Queued as pending_approval (will_not_fix) from JIRA_webhook"
    );
}

#[test]
fn a_long_comment_is_clipped_with_the_claim_and_not_refused() {
    let long = event(
        TicketProvider::Jira,
        &format!(
            r#"{{"issue":{{"key":"SEC-4","fields":{{"resolution":{{"name":"False Positive"}}}}}},"comment":{{"body":"{}"}}}}"#,
            "w".repeat(MAX_COMMENT_LENGTH + 100)
        ),
    );
    let Sync::Queue { request } = plan(&long, TicketProvider::Jira, None) else {
        panic!("queued");
    };
    assert_eq!(
        request.comment.as_deref().map(|c| c.encode_utf16().count()),
        Some(MAX_COMMENT_LENGTH)
    );
}

#[test]
fn a_settled_decision_is_not_moved_and_a_disagreement_is_a_contradiction() {
    let fp = event(
        TicketProvider::Jira,
        r#"{"issue":{"key":"SEC-2","fields":{"resolution":{"name":"False Positive"}}}}"#,
    );
    let Sync::Settled {
        action,
        operation,
        description,
    } = plan(&fp, TicketProvider::Jira, Some("will_not_fix"))
    else {
        panic!("settled");
    };
    assert_eq!(
        action,
        "Tracker says not_affected, the issue stays will_not_fix; nothing changed"
    );
    assert_eq!(operation, AuditOperation::TriageContradictedByTracker);
    assert_eq!(
        description,
        format!("JIRA ticket SEC-2: {action} — Status updated from JIRA ticket SEC-2")
    );
    let Sync::Settled {
        action, operation, ..
    } = plan(&fp, TicketProvider::Jira, Some(" NOT_AFFECTED "))
    else {
        panic!("settled");
    };
    assert_eq!(
        action,
        "Tracker agrees with the settled decision not_affected; nothing changed"
    );
    assert_eq!(operation, AuditOperation::TicketSynced);
    // A request waiting for approval is not settled: the tracker's word queues again.
    assert!(matches!(
        plan(&fp, TicketProvider::Jira, Some("pending_approval")),
        Sync::Queue { .. }
    ));
}

#[test]
fn a_plain_update_names_the_integration_and_bounds_the_claimed_name() {
    let update = event(
        TicketProvider::Jira,
        &format!(
            r#"{{"issue":{{"key":"SEC-6","fields":{{"status":{{"name":"In Progress"}}}}}},"user":{{"displayName":"{}"}}}}"#,
            "n".repeat(300)
        ),
    );
    let Sync::Update {
        action,
        description,
    } = plan(&update, TicketProvider::Jira, None)
    else {
        panic!("update");
    };
    assert_eq!(action, "Ticket updated on JIRA (status: In Progress)");
    assert_eq!(
        description,
        format!(
            "Ticket update received from JIRA for SEC-6 (status: In Progress) (reported by the tracker as: {})",
            "n".repeat(200)
        )
    );
}

#[test]
fn a_forge_number_matches_its_own_url_or_the_configured_repository() {
    let read = event(
        TicketProvider::Gitlab,
        r#"{"project":{"path_with_namespace":"Group/Proj"},
            "object_attributes":{"iid":306,"url":"https://gitlab.com/group/proj/-/issues/306/"}}"#,
    );
    let tracker = Tracker {
        provider: TicketProvider::Gitlab,
        project: "group/proj".to_owned(),
    };
    let issue = |url: Option<&str>| TicketedIssue {
        id: 1,
        ticket_url: url.map(str::to_owned),
        triage_status: None,
    };
    assert!(same_ticket(
        &issue(Some(" HTTPS://gitlab.com/group/proj/-/issues/306 ")),
        &read,
        TicketProvider::Gitlab,
        &tracker
    ));
    assert!(!same_ticket(
        &issue(Some("https://gitlab.com/someone/else/-/issues/306")),
        &read,
        TicketProvider::Gitlab,
        &tracker
    ));
    assert!(same_ticket(
        &issue(None),
        &read,
        TicketProvider::Gitlab,
        &tracker
    ));
    assert!(!same_ticket(
        &issue(None),
        &read,
        TicketProvider::Gitlab,
        &Tracker {
            provider: TicketProvider::Github,
            project: "group/proj".to_owned()
        }
    ));
    assert!(!same_ticket(
        &issue(None),
        &read,
        TicketProvider::Gitlab,
        &Tracker {
            provider: TicketProvider::Gitlab,
            project: " ".to_owned()
        }
    ));
    // A Jira key carries its namespace.
    assert!(same_ticket(
        &issue(Some("x")),
        &read,
        TicketProvider::Jira,
        &tracker
    ));
}

#[test]
fn the_answers_carry_javas_names_and_nulls() {
    let ignored = serde_json::to_value(WebhookSyncResult::ignored("tracker.jira")).expect("json");
    assert_eq!(ignored["matched"], false);
    assert!(ignored["issueId"].is_null() && ignored["ticketRef"].is_null());
    assert_eq!(ignored["issueIds"], serde_json::json!([]));
    assert_eq!(
        ignored["actionTaken"],
        "ignored_integration_disabled: the tracker.jira integration is disabled on this installation and nothing was applied; a platform governor enables it with PUT /api/v1/integrations/tracker.jira/enabled"
    );
    let two = WebhookSyncResult::synced("SEC-77", &[(4, "a".to_owned()), (9, "b".to_owned())]);
    assert_eq!(two.issue_id, Some(4));
    assert_eq!(two.issue_ids, vec![4, 9]);
    assert_eq!(two.action_taken, "issue 4: a; issue 9: b");
    assert_eq!(
        WebhookSyncResult::synced("SEC-1", &[(4, "only".to_owned())]).action_taken,
        "only"
    );
}

#[test]
fn refusals_are_audited_first_at_the_ceiling_and_within_a_budget() {
    let mut tally = RefusalTally::default();
    let notes: Vec<Option<String>> = (0..30).map(|i| tally.refused("10.0.0.7", at(i))).collect();
    assert_eq!(
        notes[0].as_deref(),
        Some(" (first in 10 min from this address; more are counted, not recorded)")
    );
    assert_eq!(
        notes[19].as_deref(),
        Some(" (20 refusals from this address in 10 min)")
    );
    assert_eq!(notes.iter().flatten().count(), 2);
    // A new window counts afresh.
    assert!(tally.refused("10.0.0.7", at(600)).is_some());

    // A hundred entries a window across every address, the last one saying so.
    let mut tally = RefusalTally::default();
    let written: Vec<String> = (0..150)
        .filter_map(|i| tally.refused(&format!("10.1.0.{i}"), at(1)))
        .collect();
    assert_eq!(written.len(), 100);
    assert!(written[99].ends_with("; webhook refusals are not recorded again for 10 min"));
    assert!(!written[98].contains("not recorded again"));
}

/// The sign-in form's tallies say whose refusals they count, and are the webhook's rule otherwise.
#[test]
fn a_tally_names_what_it_counts() {
    let mut clients = RefusalTally::new(RefusalWording::SIGN_IN_CLIENT);
    assert_eq!(
        clients
            .refused("login:client:203.0.113.9", at(0))
            .as_deref(),
        Some(" (first in 10 min from this client; more are counted, not recorded)")
    );
    assert_eq!(clients.refused("login:client:203.0.113.9", at(1)), None);
    let mut accounts = RefusalTally::new(RefusalWording::SIGN_IN_ACCOUNT);
    let written: Vec<String> = (0..150)
        .filter_map(|i| accounts.refused(&format!("login:account:{i}"), at(1)))
        .collect();
    assert_eq!(written.len(), 100);
    assert!(
        written[99].ends_with("; sign-in refusals by account are not recorded again for 10 min"),
        "{}",
        written[99]
    );
}

#[test]
fn an_address_spends_three_hundred_deliveries_a_minute() {
    let mut budget = DeliveryBudget::default();
    for _ in 0..300 {
        assert_eq!(budget.spend("10.0.0.7", at(0)), Ok(()));
    }
    assert_eq!(budget.spend("10.0.0.7", at(0)), Err(1));
    assert_eq!(budget.spend("10.0.0.8", at(0)), Ok(()));
    // Five a second come back.
    assert_eq!(budget.spend("10.0.0.7", at(1)), Ok(()));
    let mut slow = DeliveryBudget::new(2, Duration::minutes(10));
    assert_eq!(slow.spend("a", at(0)), Ok(()));
    assert_eq!(slow.spend("a", at(0)), Ok(()));
    assert_eq!(slow.spend("a", at(0)), Err(300));
}
