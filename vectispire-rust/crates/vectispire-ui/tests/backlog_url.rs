//! The backlog's filter carried by its address (`pages::backlog_url`): written by the screens' links, read back
//! by the router exactly as a pasted or reloaded address is — through `Route`'s own `Display` and `FromStr`, so
//! the router's decoding of the query is part of what is checked —, and what a link may not ask dropped without
//! breaking the screen.

#![expect(clippy::panic, clippy::unwrap_used)]
#![recursion_limit = "256"]

use std::str::FromStr;
use vectispire_domain::advisor::Advice;
use vectispire_domain::issue_view::IssueView;
use vectispire_ui::api::BacklogFilter;
use vectispire_ui::app::Route;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{
    TriageDraft, View, address, backlog_address, iso_day, owasp_category, sunday_of,
};

/// The filter a route's address reads back as, through the router.
fn read(address: &str) -> BacklogFilter {
    match Route::from_str(address).unwrap() {
        Route::Issues { query } => query,
        other => panic!("{address} is {other:?}, not the backlog"),
    }
}

/// Every filter the screen knows, each away from its default.
fn everything() -> BacklogFilter {
    BacklogFilter {
        state: "resolved".to_owned(),
        severity: Some("high".to_owned()),
        kind: Some("vulnerability".to_owned()),
        triage_status: Some("will_not_fix".to_owned()),
        tool: Some("grype".to_owned()),
        search: "log4j".to_owned(),
        only_kev: true,
        overdue: true,
        unsettled: true,
        only_direct: true,
        repository_id: Some(12),
        container_id: None,
        project_id: Some(7),
        solution_id: Some(2),
        identifier: Some("CVE-2021-44228".to_owned()),
        owasp_category: Some("A06".to_owned()),
        open_at: Some("2026-09-27".to_owned()),
        first_seen_from: Some("2026-09-21".to_owned()),
        first_seen_to: Some("2026-09-27".to_owned()),
        resolved_from: Some("2026-09-21".to_owned()),
        resolved_to: Some("2026-09-27".to_owned()),
        reopened_from: Some("2026-09-21".to_owned()),
        reopened_to: Some("2026-09-27".to_owned()),
        sort: Some("-first_seen".to_owned()),
    }
}

#[test]
fn every_filter_goes_into_the_address_and_comes_back_unchanged() {
    let filter = everything();
    let route = Route::issues(filter.clone());
    assert_eq!(read(&route.to_string()), filter);
    assert_eq!(Route::from_str(&address(&route)).unwrap(), route);
    // An image instead of a repository travels as well.
    let image = BacklogFilter {
        repository_id: None,
        container_id: Some(3),
        ..everything()
    };
    assert_eq!(read(&backlog_address(&image)), image);
}

#[test]
fn a_plain_visit_stays_slash_issues_and_opens_the_open_backlog() {
    assert_eq!(backlog_address(&BacklogFilter::default()), "/issues");
    let opened = read("/issues");
    assert_eq!(opened.state, "open");
    assert_eq!(opened, BacklogFilter::default().normalized());
    // The menu's entry, the address read back and the route built here are one value.
    assert_eq!(
        Route::from_str("/issues").unwrap(),
        Route::issues(BacklogFilter::default())
    );
}

#[test]
fn the_dashboards_link_is_the_short_address_it_always_was() {
    let high = BacklogFilter {
        severity: Some("high".to_owned()),
        unsettled: true,
        ..BacklogFilter::default()
    };
    assert_eq!(
        backlog_address(&high),
        "/issues?severity=high&unsettled=true"
    );
    assert_eq!(
        read("/issues?severity=high&unsettled=true"),
        high.normalized()
    );
}

#[test]
fn a_value_holding_the_query_strings_own_characters_survives_the_routers_decoding() {
    for text in [
        "a&b=c",
        "100% sure",
        "x+y",
        "#fragment?",
        "été / naïve",
        "%41",
        "<script>",
    ] {
        let filter = BacklogFilter {
            search: text.to_owned(),
            identifier: Some(text.to_owned()),
            tool: Some(text.to_owned()),
            ..BacklogFilter::default()
        }
        .normalized();
        let address = backlog_address(&filter);
        assert!(
            !address.contains(' ') && !address.contains('<'),
            "{address}"
        );
        assert_eq!(read(&address), filter, "{text} through {address}");
    }
}

#[test]
fn what_a_link_may_not_ask_is_dropped_and_the_rest_is_kept() {
    let garbled = "/issues?state=closed&severity=extreme&type=rumour&triage_status=maybe\
        &repository_id=abc&container_id=-3&project_id=0&solution_id=99999999999999999999\
        &is_kev=yes&overdue=1&unsettled=&only_direct=TRUE\
        &owasp_category=A11&open_at=2026-02-30&first_seen_from=2026-13-01&first_seen_to=26-09-27\
        &resolved_from=1969-12-31&reopened_to=9999-01-01&limit=9000&offset=-5&nonsense=1&=&&lonely\
        &sort=id";
    let read = read(garbled);
    // Only `only_direct=TRUE` was something this screen reads: a switch is on by `true`, case aside.
    assert_eq!(
        read,
        BacklogFilter {
            only_direct: true,
            ..BacklogFilter::default()
        }
        .normalized()
    );
    // And it is written back canonically: what was dropped does not come back.
    assert_eq!(backlog_address(&read), "/issues?only_direct=true");
}

#[test]
fn a_known_value_in_another_case_or_with_spaces_is_read_as_the_server_reads_it() {
    let read = read(
        "/issues?severity=HIGH&type=%20Vulnerability%20&state=All&owasp_category=a06&triage_status=Fixed",
    );
    assert_eq!(read.severity.as_deref(), Some("high"));
    assert_eq!(read.kind.as_deref(), Some("vulnerability"));
    assert_eq!(read.state, "all");
    assert_eq!(read.owasp_category.as_deref(), Some("A06"));
    assert_eq!(read.triage_status.as_deref(), Some("fixed"));
}

#[test]
fn a_repository_and_an_image_at_once_keep_the_repository() {
    let read = read("/issues?container_id=3&repository_id=12");
    assert_eq!((read.repository_id, read.container_id), (Some(12), None));
}

#[test]
fn a_range_whose_end_comes_before_its_start_is_dropped_whole_and_the_others_kept() {
    let read = read(
        "/issues?first_seen_from=2026-09-27&first_seen_to=2026-09-21&resolved_from=2026-09-21&resolved_to=2026-09-21",
    );
    assert_eq!((read.first_seen_from, read.first_seen_to), (None, None));
    assert_eq!(read.resolved_from.as_deref(), Some("2026-09-21"));
    assert_eq!(read.resolved_to.as_deref(), Some("2026-09-21"));
}

#[test]
fn a_date_asks_every_state_unless_one_is_named() {
    // "Open on that Sunday" is mostly issues resolved since: the server's own default with a date is `all`.
    let dated = read("/issues?owasp_category=any&open_at=2026-09-27");
    assert_eq!(dated.state, "all");
    assert_eq!(
        backlog_address(&dated),
        "/issues?owasp_category=any&open_at=2026-09-27"
    );
    // Named, a state other than the default is written; with a date, `open` is no default.
    let open = BacklogFilter {
        state: "open".to_owned(),
        ..dated
    };
    assert_eq!(
        backlog_address(&open),
        "/issues?state=open&owasp_category=any&open_at=2026-09-27"
    );
    assert_eq!(read(&backlog_address(&open)), open);
}

#[test]
fn the_new_filters_reach_the_servers_query() {
    let pairs = everything().pairs(50, 100);
    for (name, value) in [
        ("repository_id", "12"),
        ("project_id", "7"),
        ("solution_id", "2"),
        ("identifier", "CVE-2021-44228"),
        ("owasp_category", "A06"),
        ("open_at", "2026-09-27"),
        ("first_seen_from", "2026-09-21"),
        ("first_seen_to", "2026-09-27"),
        ("resolved_from", "2026-09-21"),
        ("resolved_to", "2026-09-27"),
        ("reopened_from", "2026-09-21"),
        ("reopened_to", "2026-09-27"),
        ("limit", "50"),
        ("offset", "100"),
    ] {
        assert!(
            pairs.iter().any(|(n, v)| *n == name && v == value),
            "{name}={value} missing from {pairs:?}"
        );
    }
    assert!(!pairs.iter().any(|(n, _)| *n == "container_id"));
}

#[test]
fn days_are_calendar_days_the_server_accepts() {
    assert_eq!(iso_day("2028-02-29").as_deref(), Some("2028-02-29"));
    for wrong in [
        "2027-02-29",
        "2026-04-31",
        "2026-9-27",
        "2026/09/27",
        "1969-12-31",
        "9999-01-01",
        " 2026-09-27",
        "",
    ] {
        assert_eq!(iso_day(wrong), None, "{wrong}");
    }
    assert_eq!(sunday_of("2026-09-21").as_deref(), Some("2026-09-27"));
    assert_eq!(sunday_of("2026-12-28").as_deref(), Some("2027-01-03"));
    assert_eq!(sunday_of("garbage"), None);
    assert_eq!(owasp_category("ANY").as_deref(), Some("any"));
    assert_eq!(owasp_category("A10").as_deref(), Some("A10"));
    assert_eq!(owasp_category("A00"), None);
}

#[test]
fn a_view_keeps_the_scope_it_is_pressed_in_and_is_recognised_there() {
    let project = BacklogFilter {
        project_id: Some(7),
        repository_id: Some(12),
        ..BacklogFilter::default()
    };
    let exploited = View::Exploited.within(&project);
    assert!(exploited.only_kev);
    assert_eq!(
        (exploited.project_id, exploited.repository_id),
        (Some(7), Some(12))
    );
    assert_eq!(View::of(&exploited), Some(View::Exploited));
    // A drill-down is no view: a date or an identifier is a filter changed by hand.
    let dated = BacklogFilter {
        identifier: Some("CVE-1".to_owned()),
        ..exploited
    };
    assert_eq!(View::of(&dated), None);
}

#[test]
fn a_filter_change_is_not_a_new_screen() {
    let narrowed = Route::issues(everything());
    assert_ne!(narrowed, Route::issues(BacklogFilter::default()));
    assert_eq!(narrowed.screen(), Route::issues(BacklogFilter::default()));
    assert_eq!(
        Route::IssueDetail { id: 3 }.screen(),
        Route::IssueDetail { id: 3 }
    );
}

fn issue(overrides: serde_json::Value) -> IssueView {
    let mut issue = serde_json::json!({
        "id": 7, "repoId": 1, "containerId": null, "fingerprint": "f", "type": "vulnerability",
        "identifier": "CVE-2026-1", "packageName": "openssl", "packageVersion": "3.0.1", "purl": null,
        "filePath": "go.sum", "owaspCategory": null, "source": "grype", "tool": null, "toolName": null,
        "toolVersion": null, "importSource": null, "severity": "high", "epssScore": null, "isKev": false,
        "cvssScore": 7.5, "cvssVector": null, "fixState": null, "fixVersions": null, "link": null,
        "description": "A flaw.", "state": "open", "firstSeenAt": "2026-05-01T08:00:00Z",
        "lastSeenAt": "2026-06-01T08:00:00Z", "resolvedAt": null, "resolutionSeconds": null,
        "firstSeenScanId": 1, "lastSeenScanId": 2, "timesSeen": 3, "triageStatus": "under_review",
        "triageJustification": null, "triageComment": "earlier", "triagedBy": null, "triagedAt": null,
        "triageExpiresAt": null, "triageRequestedStatus": null, "isDirectDependency": null, "line": null,
        "ticketRef": null, "ticketAttachedBy": null, "ticketUrl": null
    });
    if let (Some(base), Some(more)) = (issue.as_object_mut(), overrides.as_object()) {
        for (key, value) in more {
            base.insert(key.clone(), value.clone());
        }
    }
    serde_json::from_value(issue).unwrap()
}

fn advice(status: &str, justification: Option<&str>, impact: &str) -> Advice {
    serde_json::from_value(serde_json::json!({
        "identifier": "CVE-2026-1", "title": "t", "summaryExplanation": "The summary.",
        "exploitMechanics": "", "exposureAssessment": "",
        "remediation": { "fixAction": "", "suggestedVersion": null, "codeSnippetOrDiff": "", "cliCommand": "" },
        "vexSuggestion": { "status": status, "justification": justification,
            "impactStatement": impact, "actionStatement": "" },
        "references": [], "deterministic": null
    }))
    .unwrap()
}

#[test]
fn the_advisors_suggestion_fills_the_form_and_decides_nothing() {
    let issue = issue(serde_json::json!({}));
    // `under_investigation` is no triage status: an investigation is a review.
    let investigating = TriageDraft::suggested(
        &issue,
        &advice(
            "under_investigation",
            None,
            "Reachable from the login form.",
        ),
        Lang::En,
    );
    assert_eq!(investigating.status.to_string(), "under_review");
    assert_eq!(
        investigating.comment,
        "[AI suggestion] Reachable from the login form."
    );
    assert!(investigating.submittable());

    let affected = TriageDraft::suggested(
        &issue,
        &advice("affected", Some("component_not_present"), "  "),
        Lang::Fr,
    );
    assert_eq!(affected.status.to_string(), "affected");
    // A justification riding along a status that refuses it would be refused.
    assert_eq!(affected.justification, None);
    // No impact stated: the summary stands in, marked in the reader's language.
    assert_eq!(affected.comment, "[Suggestion IA] The summary.");

    let not_affected = TriageDraft::suggested(
        &issue,
        &advice(
            "not_affected",
            Some("vulnerable_code_not_present"),
            "Dead code.",
        ),
        Lang::En,
    );
    assert_eq!(
        not_affected
            .justification
            .as_ref()
            .map(ToString::to_string)
            .as_deref(),
        Some("vulnerable_code_not_present")
    );
    assert!(not_affected.submittable());
    // Whatever the model says, nothing stronger than a review comes out of a word this screen does not know.
    let unknown = TriageDraft::suggested(&issue, &advice("exploited", None, "x"), Lang::En);
    assert_eq!(unknown.status.to_string(), "under_review");
}
