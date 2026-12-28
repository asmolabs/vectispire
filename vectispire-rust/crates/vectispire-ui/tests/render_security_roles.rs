//! The security roles' simplified pages render in both languages with no browser (`dioxus-ssr`): "State of
//! security" says the worst thing first and only what the estate's series show got worse; "One decision at a time"
//! asks an approver about others' requests, oldest first, never offers what the server reserves to someone else, and
//! wants the reason before a refusal.

#![expect(clippy::expect_used)]
#![recursion_limit = "256"]

use dioxus::prelude::*;
use serde_json::{Value, json};
use vectispire_domain::exceptions::{ExceptionEntry, PendingApprovals};
use vectispire_domain::posture::analytics::PostureTrendAnalytics;
use vectispire_domain::posture::dashboard::DashboardOverview;
use vectispire_kernel::instant::Instant;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{
    DecisionCard, DecisionsState, StateFigures, Worse, decidable, to_decide, verdict, worse,
};

fn overview(
    failing: usize,
    total: usize,
    kev: usize,
    overdue: i64,
    never: usize,
) -> DashboardOverview {
    serde_json::from_value(json!({
        "posture": {"failingCount": failing, "totalCount": total, "kevCount": kev, "neverScannedCount": never,
            "lastScanFailedCount": 1, "overdueCount": overdue},
        "backlogBySeverity": {"critical": 7, "high": 20}, "qualityTotal": 3, "failing": [], "recentScans": []
    }))
    .expect("an overview")
}

#[test]
fn the_verdict_says_the_worst_thing_first() {
    let said = |o: DashboardOverview| verdict(Lang::En, &o);
    assert_eq!(
        said(overview(0, 0, 0, 0, 0)),
        "Nothing is scanned yet: there is no state to tell."
    );
    assert_eq!(
        said(overview(3, 12, 2, 5, 0)),
        "At risk: 2 actively exploited flaws are open."
    );
    assert_eq!(
        said(overview(3, 12, 1, 5, 0)),
        "At risk: 1 actively exploited flaw is open."
    );
    assert_eq!(
        said(overview(3, 12, 0, 5, 0)),
        "3 of 12 repositories and images cannot be released."
    );
    assert_eq!(
        said(overview(0, 12, 0, 5, 0)),
        "Everything can be released, but 5 findings are past their deadline."
    );
    assert_eq!(
        said(overview(0, 12, 0, 0, 0)),
        "Under control: everything can be released and nothing is late."
    );
}

#[derive(Props, Clone, PartialEq)]
struct FiguresProps {
    lang: Lang,
}

#[expect(non_snake_case)]
fn Figures(props: FiguresProps) -> Element {
    rsx! { StateFigures { lang: props.lang, overview: overview(3, 12, 2, 5, 2) } }
}

#[test]
fn five_figures_each_lead_to_their_detail() {
    let render = |lang| {
        let mut dom = VirtualDom::new_with_props(Figures, FiguresProps { lang });
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom).replace("&#39;", "'")
    };
    let en = render(Lang::En);
    for expected in [
        "9 / 12",
        "can be released",
        "href=\"/security\"",
        "actively exploited",
        "is_kev=true",
        "past their deadline",
        "overdue",
        ">7<",
        "critical findings open",
        "severity=critical",
        ">3<",
        "not scanned or last scan failed",
        "href=\"/scan-coverage\"",
        "verdict-banner danger",
    ] {
        assert!(en.contains(expected), "{expected}: {en}");
    }
    assert_eq!(en.matches("<li").count(), 5, "{en}");
    let fr = render(Lang::Fr);
    assert!(
        fr.contains("À risque : 2 failles activement exploitées sont ouvertes.")
            && fr.contains("peuvent être livrés"),
        "{fr}"
    );
}

fn point(day: &str, open: u64, mttr: Option<f64>) -> Value {
    json!({"date": day, "openBacklog": open, "newlyDiscovered": 0, "newlyResolved": 0, "rollingMttrDays": mttr})
}

fn analytics(series: Vec<Value>, opened: u64, resolved: u64) -> PostureTrendAnalytics {
    serde_json::from_value(json!({
        "windowDays": 30, "overallMttrDays": null, "mttrBySeverity": {}, "totalOpenedInWindow": opened,
        "totalResolvedInWindow": resolved, "netResolutionRatePercentage": 0.0, "dailySeries": series,
        "targetScoreboard": []
    }))
    .expect("analytics")
}

/// Only what the series show: a mean that moved by less than a whole day, a backlog that fell, more fixed than
/// found — none is news; a window that starts before anything was fixed compares from the first day measured.
#[test]
fn only_what_the_series_show_got_worse_is_said() {
    let bad = analytics(
        vec![
            point("2026-11-19", 120, None),
            point("2026-11-20", 118, Some(9.4)),
            point("2026-12-19", 141, Some(12.2)),
        ],
        40,
        25,
    );
    assert_eq!(
        worse(&bad),
        vec![
            Worse::Backlog { from: 120, to: 141 },
            Worse::SlowerFixes { from: 9, to: 12 },
            Worse::Outpaced {
                found: 40,
                fixed: 25
            },
        ]
    );
    let fine = analytics(
        vec![
            point("2026-11-19", 141, Some(12.2)),
            point("2026-12-19", 120, Some(12.4)),
        ],
        25,
        40,
    );
    assert!(worse(&fine).is_empty());
    assert!(worse(&analytics(Vec::new(), 0, 0)).is_empty());
}

fn entry(issue: i64, by: Option<&str>, at_day: u8) -> Value {
    json!({
        "issueId": issue, "identifier": format!("CVE-2026-{issue:04}"), "severity": "HIGH",
        "targetKind": "repository", "targetId": 1, "targetName": "billing-api", "decision": "pending_approval",
        "requestedStatus": "accepted_risk", "justification": null, "comment": "Fixed in the next release",
        "actor": by, "origin": null, "decidedAt": null, "expiresAt": null, "lapsed": false,
        "lastReviewedAt": null, "lastReviewedBy": null, "requestedBy": by,
        "requestedAt": Instant::utc(2026, 12, at_day, 9, 0, 0).expect("instant")
    })
}

fn pending(reserved: Vec<i64>) -> PendingApprovals {
    serde_json::from_value(json!({
        "issues": [entry(3, Some("dana"), 12), entry(1, Some("Erin "), 10), entry(2, Some("ME"), 8), entry(4, None, 11)],
        "rules": [], "truncated": false, "reservedIssues": reserved, "reservedRules": [], "endorses": false
    }))
    .expect("pending")
}

#[test]
fn the_decisions_are_others_requests_oldest_first() {
    let ids: Vec<i64> = to_decide(&pending(Vec::new()), "me")
        .iter()
        .map(|e| e.issue_id)
        .collect();
    assert_eq!(
        ids,
        vec![1, 4, 3],
        "the reader's own request is theirs to withdraw, never to approve"
    );
    assert_eq!(
        decidable(&pending(vec![4]), " Me"),
        2,
        "a reserved request is not counted as the reader's to decide"
    );
}

#[derive(Props, Clone, PartialEq)]
struct CardProps {
    lang: Lang,
    entry: ExceptionEntry,
    reserved: bool,
    endorses: bool,
    reason: String,
}

#[expect(non_snake_case)]
fn Card(props: CardProps) -> Element {
    rsx! {
        DecisionCard { lang: props.lang, entry: props.entry, at: 0, total: 3, reserved: props.reserved, endorses: props.endorses,
            reason: props.reason, busy: false, refusal: None, now: Instant::utc(2026, 12, 12, 9, 0, 0), on_act: |_| {} }
    }
}

fn card(lang: Lang, reserved: bool, endorses: bool, reason: &str) -> String {
    let entry: ExceptionEntry =
        serde_json::from_value(entry(3, Some("dana"), 10)).expect("an entry");
    let mut dom = VirtualDom::new_with_props(
        Card,
        CardProps {
            lang,
            entry,
            reserved,
            endorses,
            reason: reason.into(),
        },
    );
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom).replace("&#39;", "'")
}

fn button<'a>(html: &'a str, label: &str) -> Option<&'a str> {
    let end = html.find(&format!(">{label}</button>"))?;
    Some(&html[html[..end].rfind("<button")?..end])
}

#[test]
fn a_card_shows_the_request_the_reason_and_the_finding() {
    let en = card(Lang::En, false, false, "");
    for expected in [
        "Decision 1 of 3",
        "dana asks to mark CVE-2026-0003 as",
        "Fixed in the next release",
        "billing-api",
        "/issues/3",
        "Say why first",
    ] {
        assert!(en.contains(expected), "{expected}: {en}");
    }
    assert!(
        !button(&en, "Approve")
            .expect("approve")
            .contains("disabled"),
        "{en}"
    );
    assert!(
        button(&en, "Turn down")
            .expect("refuse")
            .contains("disabled"),
        "a refusal waits for its reason: {en}"
    );
    let argued = card(Lang::En, false, false, "The fix is already merged");
    assert!(
        !button(&argued, "Turn down")
            .expect("refuse")
            .contains("disabled"),
        "{argued}"
    );

    let reserved = card(Lang::En, true, false, "x");
    assert!(
        button(&reserved, "Approve").is_none() && reserved.contains("Reserved to a CISO"),
        "{reserved}"
    );
    assert!(
        button(&reserved, "Turn down").is_some(),
        "a refusal approves nothing: {reserved}"
    );
    assert!(button(&card(Lang::Fr, false, true, ""), "Viser").is_some());
}

#[derive(Props, Clone, PartialEq)]
struct StateProps {
    remaining: usize,
    decided: usize,
}

#[expect(non_snake_case)]
fn State(props: StateProps) -> Element {
    rsx! { DecisionsState { lang: Lang::En, remaining: props.remaining, decided: props.decided, on_restart: |()| {} } }
}

#[test]
fn the_end_says_done_only_when_nothing_was_left_for_later() {
    let state = |remaining, decided| {
        let mut dom = VirtualDom::new_with_props(State, StateProps { remaining, decided });
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    };
    assert!(
        state(2, 3).contains("2 requests are left for later.") && !state(2, 3).contains("Done")
    );
    assert!(state(0, 3).contains("Done: every request is decided."));
    assert!(state(0, 0).contains("Nothing waits for your decision."));
}
