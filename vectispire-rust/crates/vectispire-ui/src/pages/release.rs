//! "Can I release?" — one repository's or image's verdict in plain words with what to fix, the rules it is judged by
//! ("What blocks a release here") and whether its last scan worked ("Did my scan work?").
//!
//! **A check that did not run is "not checked", never "nothing found"**: a scan whose secrets step failed found no
//! secret because it looked for none, and the page that says "no secret" there is the one that lets a key ship.

use super::dashboard::{reason_words, rule_word};
use super::glossary::TermButton;
use super::words;
use super::{Loaded, LoadedValue, RouteLink, use_api, use_api_when};
use crate::app::{Route, use_lang};
use crate::i18n::glossary::Term;
use crate::i18n::release::Words;
use crate::i18n::{Lang, fill};
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::issue::FindingType;
use vectispire_contracts::posture::release::ReleaseRules;
use vectispire_contracts::posture::security::{ObservationView, TargetView};
use vectispire_contracts::scan::ScanStatus;
use vectispire_contracts::scan_view::ScanDetail;
use vectispire_contracts::target::TargetKind;

/// The checks a scan runs on a repository, in the order the page lists them, each by the finding type it records
/// as examined.
pub const CHECKS: [(FindingType, Words); 4] = [
    (FindingType::Sast, Words::CheckCode),
    (FindingType::Vulnerability, Words::CheckLibraries),
    (FindingType::Secret, Words::CheckSecrets),
    (FindingType::Iac, Words::CheckInfrastructure),
];

/// What became of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckState {
    /// It ran; the findings it recorded when the scan's list holds them all, `None` when the list was cut.
    Ran(Option<usize>),
    NotRun,
}

/// Whether a scan worked, as the page says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanReading {
    Running,
    Failed,
    /// Completed, but which checks ran was never recorded (a scan from before it was).
    Unrecorded,
    Checked(Vec<(FindingType, CheckState)>),
}

impl ScanReading {
    /// How many of the checks did not run.
    #[must_use]
    pub fn missing(&self) -> usize {
        match self {
            Self::Checked(checks) => checks
                .iter()
                .filter(|(_, state)| *state == CheckState::NotRun)
                .count(),
            _ => 0,
        }
    }
}

/// Reads a scan: running, failed, or each check ran or not — from what the scan recorded as examined, never from
/// the findings it holds, which say nothing about a check that found nothing.
#[must_use]
pub fn read_scan(scan: &ScanDetail) -> ScanReading {
    match scan.scan.status.known() {
        Some(ScanStatus::Pending | ScanStatus::Scanning) => return ScanReading::Running,
        Some(ScanStatus::Failed) | None => return ScanReading::Failed,
        Some(ScanStatus::Completed) => {}
    }
    let Some(examined) = &scan.examined_types else {
        return ScanReading::Unrecorded;
    };
    ScanReading::Checked(
        CHECKS
            .iter()
            .map(|(kind, _)| {
                let state = if examined.iter().any(|e| e == kind.wire_name()) {
                    CheckState::Ran(
                        (!scan.findings_truncated)
                            .then(|| scan.findings.iter().filter(|f| f.kind.is(*kind)).count()),
                    )
                } else {
                    CheckState::NotRun
                };
                (*kind, state)
            })
            .collect(),
    )
}

/// The verdict, said first, and each thing to fix with how — a pure component.
#[component]
pub fn ReleaseVerdict(lang: Lang, target: TargetView) -> Element {
    let l = lang;
    // The observation is said as a sentence of its own: listed as a "thing to fix", a failed scan read as a flaw
    // in the code.
    let to_fix: Vec<_> = target
        .verdict
        .violations
        .iter()
        .filter(|v| v.rule != "observation")
        .cloned()
        .collect();
    let (tint, head, detail) = match (target.observation, target.verdict.passed) {
        (ObservationView::NeverScanned, _) => (
            "warn",
            Words::Unknown.get(l),
            Words::NeverScanned.get(l).to_owned(),
        ),
        (ObservationView::LastScanFailed, _) if to_fix.is_empty() => (
            "danger",
            Words::NotYet.get(l),
            Words::LastScanFailed.get(l).to_owned(),
        ),
        (_, true) => ("ok", Words::Yes.get(l), Words::YesDetail.get(l).to_owned()),
        (_, false) => (
            "danger",
            Words::NotYet.get(l),
            if to_fix.len() == 1 {
                Words::NotYetOne.get(l).to_owned()
            } else {
                fill(
                    Words::NotYetMany.get(l),
                    &[("count", &to_fix.len().to_string())],
                )
            },
        ),
    };
    rsx! {
        div { class: "verdict-banner {tint}", role: "status",
            strong { class: "verdict-head", "{head}" }
            span { "{detail}" }
            if let Some(at) = target.last_scan_at {
                small { class: "muted", " \u{b7} " {fill(Words::CheckedAt.get(l), &[("when", &words::minute(at))])} }
            }
        }
        if target.observation == ObservationView::InProgress {
            p { class: "hint", {Words::InProgress.get(l)} }
        }
        if target.observation == ObservationView::LastScanFailed && !to_fix.is_empty() {
            p { class: "hint", {Words::LastScanFailed.get(l)} }
        }
        if !to_fix.is_empty() {
            ul { class: "work-list",
                for (i, violation) in to_fix.iter().enumerate() {
                    li { key: "{i}",
                        strong { {rule_word(l, violation)} }
                        if let Some(id) = violation.identifier.clone() { " " code { "{id}" } }
                        p { class: "why", {reason_words(l, violation)} }
                        p { class: "fix",
                            span { class: "visually-hidden", {Words::HowToFix.get(l)} ": " }
                            if let (Some(package), Some(version)) = (violation.package_name.clone(), violation.fix_versions.clone()) {
                                {fill(Words::UpdateTo.get(l), &[("package", &package), ("version", &version)])}
                                " "
                            }
                            if let Some(issue) = violation.issue_id {
                                RouteLink { to: Route::IssueDetail { id: issue }, class: "more-link".to_owned(),
                                    {Words::SeeFinding.get(l)} " \u{2192}" }
                            }
                        }
                    }
                }
            }
            p { class: "hint", {Words::PassedChecks.get(l)} }
        }
        if target.verdict.evaluated > 0 {
            p { class: "muted", {fill(Words::Evaluated.get(l), &[("count", &target.verdict.evaluated.to_string())])} }
        }
    }
}

/// The rules as sentences, each what it does to a release — a pure component. `source` is the overview's
/// `policy.source`: `target`, `global` or `built-in`.
#[component]
pub fn ReleaseRulesList(lang: Lang, rules: ReleaseRules, source: String) -> Element {
    let l = lang;
    let whose = match source.as_str() {
        "target" => Words::RulesTarget,
        "global" => Words::RulesGlobal,
        _ => Words::RulesBuiltIn,
    };
    let severity = rules
        .fail_on_severity
        .as_deref()
        .map(|s| words::severity(l, Some(s)).to_lowercase());
    rsx! {
        ul { class: "rule-list",
            li {
                if let Some(severity) = severity {
                    {fill(Words::RuleSeverity.get(l), &[("severity", &severity)])}
                } else {
                    {Words::RuleNoSeverity.get(l)}
                }
            }
            if rules.fail_on_kev {
                li { {Words::RuleKevBefore.get(l)} TermButton { lang: l, term: Term::Exploited } {Words::RuleKevAfter.get(l)} }
            }
            if rules.fail_on_uncovered_languages {
                li { {Words::RuleUncovered.get(l)} }
            }
            li { {Words::RuleObservation.get(l)} }
        }
        ul { class: "rule-list rule-notes",
            if rules.include_triaged {
                li { {Words::RuleTriagedCounts.get(l)} }
            } else {
                li { {Words::RuleTriagedBefore.get(l)} TermButton { lang: l, term: Term::AcceptedRisk } {Words::RuleTriagedAfter.get(l)} }
            }
            if rules.fixable_only {
                li { {Words::RuleFixable.get(l)} }
            }
            if rules.include_ai_review {
                li { {Words::RuleAiReview.get(l)} }
            }
            if rules.include_plugins {
                li { {Words::RulePlugins.get(l)} }
            }
        }
        p { class: "muted", {whose.get(l)} }
    }
}

/// Whether the last scan worked, check by check — a pure component.
#[component]
pub fn ScanChecks(lang: Lang, scan: Option<ScanDetail>) -> Element {
    let l = lang;
    let Some(scan) = scan else {
        return rsx! { p { class: "empty", {Words::ScanNone.get(l)} } };
    };
    let reading = read_scan(&scan);
    let missing = reading.missing();
    let (tint, head, detail) = match &reading {
        ScanReading::Running => (
            "info",
            Words::ScanRunning,
            Words::ScanRunningDetail.get(l).to_owned(),
        ),
        ScanReading::Failed => (
            "danger",
            Words::ScanFailed,
            Words::ScanFailedDetail.get(l).to_owned(),
        ),
        ScanReading::Unrecorded => (
            "info",
            Words::ScanWorked,
            Words::ScanChecksUnknown.get(l).to_owned(),
        ),
        ScanReading::Checked(_) if missing == 0 => (
            "ok",
            Words::ScanWorked,
            Words::ScanWorkedDetail.get(l).to_owned(),
        ),
        ScanReading::Checked(_) => (
            "warn",
            Words::ScanPartly,
            if missing == 1 {
                Words::ScanPartlyOne.get(l).to_owned()
            } else {
                fill(
                    Words::ScanPartlyMany.get(l),
                    &[("count", &missing.to_string())],
                )
            },
        ),
    };
    let error = scan.scan.error.clone();
    rsx! {
        div { class: "verdict-banner {tint}", role: "status",
            strong { class: "verdict-head", {head.get(l)} }
            span { "{detail}" }
            small { class: "muted", " \u{b7} " {words::minute(scan.scan.created_at)} }
        }
        if let ScanReading::Checked(checks) = &reading {
            ul { class: "check-list",
                for (kind, state) in checks.iter().copied() {
                    li { key: "{kind.wire_name()}", class: if state == CheckState::NotRun { "not-run" } else { "ran" },
                        span { class: "check-name",
                            {CHECKS.iter().find(|(k, _)| *k == kind).map(|(_, w)| w.get(l)).unwrap_or_default()}
                        }
                        span { class: "check-state",
                            {match state {
                                CheckState::NotRun => Words::NotChecked.get(l).to_owned(),
                                CheckState::Ran(None) => Words::Checked.get(l).to_owned(),
                                CheckState::Ran(Some(0)) => Words::CheckedNone.get(l).to_owned(),
                                CheckState::Ran(Some(1)) => Words::CheckedOne.get(l).to_owned(),
                                CheckState::Ran(Some(n)) => fill(Words::CheckedMany.get(l), &[("count", &n.to_string())]),
                            }}
                        }
                    }
                }
            }
        }
        if let Some(error) = error {
            details { class: "scanner-said",
                summary { {Words::ScannerSaid.get(l)} }
                p { {words::scan_error(l, &error)} }
            }
        }
        p { RouteLink { to: Route::ScanDetail { id: scan.scan.id }, class: "more-link".to_owned(),
            {Words::ScanDetail.get(l)} " \u{2192}" } }
    }
}

#[component]
pub fn CanIRelease(kind: String, id: i64) -> Element {
    let l = use_lang()();
    let session = use_session();
    let administers = session.read().as_ref().is_some_and(|s| s.can_administer());
    // An address naming no kind reads as no such target, as the server would answer it.
    let target_kind = TargetKind::from_wire(&kind);
    let check = use_api(move |api, token| async move {
        match target_kind {
            Some(kind) => api.release(&token, kind, id).await,
            None => Err(crate::api::ApiFailure::plain(404, "No such target.")),
        }
    });
    let scan = use_api_when(move |api, token| {
        check
            .loaded()
            .and_then(|c| c.target.last_scan_id)
            .map(|scan| async move { api.scan(&token, scan).await })
    });
    let mut queued = use_signal(|| None::<bool>);
    let api = use_context::<crate::api::Api>();
    let scan_again = move |_| {
        let api = api.clone();
        let token = crate::session::Bearer::of(&session.peek());
        spawn(async move {
            queued.set(Some(api.scan_repository(&token, id).await.is_ok()));
        });
    };
    let repository = target_kind == Some(TargetKind::Repository);
    rsx! {
        section { class: "release",
            div { class: "page-head",
                h1 { {Words::Title.get(l)} }
                {Loaded::of(l, check).show(|c| rsx! { p { class: "subtitle", "{c.target.name}" } })}
            }
            {Loaded::of(l, check).lead(Words::LoadFailed.get(l)).show(|c| {
                rsx! {
                    div { class: "card",
                        ReleaseVerdict { lang: l, target: c.target.clone() }
                    }
                    div { class: "card",
                        h2 { {Words::RulesTitle.get(l)} }
                        ReleaseRulesList { lang: l, rules: c.rules.clone(), source: c.target.policy.source.clone() }
                    }
                    div { class: "card",
                        h2 { {Words::ScanTitle.get(l)} }
                        // No scan to read is said by the component; a scan that could not be read, by `Loaded`.
                        {Loaded::asked(l, scan)
                            .unasked(rsx! { ScanChecks { lang: l, scan: None } })
                            .show(|detail| rsx! { ScanChecks { lang: l, scan: Some(detail.clone()) } })}
                        if repository && administers {
                            button { r#type: "button", class: "button", onclick: scan_again, {Words::ScanAgain.get(l)} }
                            match queued() {
                                Some(true) => rsx! { p { role: "status", {Words::ScanQueued.get(l)} } },
                                Some(false) => rsx! { p { role: "alert", class: "error", {Words::ScanRefused.get(l)} } },
                                None => rsx! {},
                            }
                        } else {
                            p { class: "hint", {Words::AskForScan.get(l)}
                                RouteLink { to: Route::WhoToAsk {}, {crate::i18n::my_work::Words::MenuWho.get(l)} } }
                        }
                    }
                }
            })}
        }
    }
}
