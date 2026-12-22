//! What the gate answered, newest first (Angular's `gate-verdicts`) — the register `GET /api/v1/gate/verdicts`
//! serves a page at a time, behind a cursor.
//!
//! **A refusal is the only proof that a control runs.** "Every target passes" does not tell a clean estate from a
//! gate that has never stopped anything; hence "refusals only", the view one opens in front of an auditor.
//!
//! **The issues examined sit beside every verdict.** A pass over four hundred issues and a pass over none are the
//! same row without it, and only the first proves anything.
//!
//! **A cursor can come with an empty page, and the next page is still offered.** Visibility is applied after the
//! read: a whole window can belong to other people's targets, and stopping there would leave a restricted reader
//! just short of their own rows. The route still narrows by the credential (a pipeline's key given one
//! target), so the screen keeps following the cursor rather than trusting the page.
//!
//! **The governance readers' screen**, as the route is: the menu offers it to those roles alone, and anyone else
//! reaching the address reads the server's 403 in the page's error line.

use super::words::{minute, severity};
use super::{Loaded, failure_text, use_api};
use crate::api::{Api, Verdict, VerdictPage};
use crate::app::use_lang;
use crate::i18n::evidence::Words;
use crate::i18n::{Lang, fill};
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;

/// The refusal rate of the rows loaded, to a tenth of a per cent — `None` with no row: no verdict is no rate, and
/// a zero would read as "the gate refuses nothing" where the truth is "the gate has not answered yet".
#[must_use]
pub fn refusal_rate(rows: &[Verdict]) -> Option<f64> {
    if rows.is_empty() {
        return None;
    }
    let refused = rows.iter().filter(|row| !row.passed).count();
    #[expect(clippy::cast_precision_loss)]
    let rate = refused as f64 * 100.0 / rows.len() as f64;
    Some((rate * 10.0).round() / 10.0)
}

/// The policy's source in words, under both spellings the register has stored.
fn source(l: Lang, value: &str) -> String {
    match value.to_ascii_lowercase().as_str() {
        "target" => Words::SourceTarget.get(l).to_owned(),
        "global" => Words::SourceGlobal.get(l).to_owned(),
        "built_in" | "built-in" => Words::SourceBuiltIn.get(l).to_owned(),
        "" => "—".to_owned(),
        _ => value.to_owned(),
    }
}

#[component]
pub fn GateVerdicts() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let first = use_api(move |api, token| async move { api.gate_verdicts(&token, None).await });
    // The pages asked after the first, in order, and the cursor the last one answered.
    let mut later = use_signal(Vec::<Verdict>::new);
    let mut cursor = use_signal(|| None::<Option<String>>);
    let mut loading = use_signal(|| false);
    let mut more_failed = use_signal(|| None::<String>);
    let mut refusals_only = use_signal(|| false);
    let more = move |next: String| {
        loading.set(true);
        more_failed.set(None);
        let api = api.clone();
        let token = Bearer::of(&session());
        spawn(async move {
            match api.gate_verdicts(&token, Some(&next)).await {
                Ok(VerdictPage {
                    verdicts,
                    next_cursor,
                    ..
                }) => {
                    later.with_mut(|rows| rows.extend(verdicts));
                    cursor.set(Some(next_cursor));
                }
                Err(failure) => more_failed.set(Some(failure_text(l, &failure))),
            }
            loading.set(false);
        });
    };
    rsx! {
        section {
            h1 { {Words::VerdictsTitle.get(l)} }
            p { class: "subtitle", {Words::VerdictsSubtitle.get(l)} }
            {Loaded::of(l, first).lead(Words::VerdictsLoadFailed.get(l)).show(|page| {
                let rows: Vec<Verdict> = page.verdicts.iter().cloned().chain(later()).collect();
                let next = cursor().unwrap_or_else(|| page.next_cursor.clone());
                rsx! {
                    VerdictFigures { lang: l, rows: rows.clone() }
                    label {
                        input { r#type: "checkbox", checked: refusals_only(),
                            onchange: move |event: FormEvent| refusals_only.set(event.checked()) }
                        " " {Words::VerdictsRefusalsOnly.get(l)}
                    }
                    VerdictTable { lang: l, rows, refusals_only: refusals_only() }
                    if let Some(message) = more_failed() {
                        p { class: "error", role: "alert", {Words::VerdictsMoreFailed.get(l)} " {message}" }
                    }
                    if let Some(next) = next {
                        div { class: "pager",
                            button { r#type: "button", disabled: loading(),
                                onclick: { let mut more = more.clone(); move |_| more(next.clone()) },
                                {Words::VerdictsMore.get(l)} }
                        }
                    }
                    p { class: "hint", {Words::VerdictsFootnote.get(l)} }
                }
            })}
        }
    }
}

/// How many verdicts are loaded, how many refused, and the rate — a pure component. All three are of the rows
/// loaded: a total that grows as one reads would be the total of nothing.
#[component]
pub fn VerdictFigures(lang: Lang, rows: Vec<Verdict>) -> Element {
    let l = lang;
    let refused = rows.iter().filter(|row| !row.passed).count();
    let rate = refusal_rate(&rows).map_or_else(|| "—".to_owned(), |rate| format!("{rate} %"));
    rsx! {
        dl { class: "scan-figures",
            div { dt { {Words::VerdictsLoaded.get(l)} } dd { "{rows.len()}" } }
            div { dt { {Words::VerdictsRefused.get(l)} } dd { "{refused}" } }
            div { dt { {Words::VerdictsRate.get(l)} } dd { "{rate}" } }
        }
    }
}

/// The register's rows — a pure component.
#[component]
pub fn VerdictTable(lang: Lang, rows: Vec<Verdict>, refusals_only: bool) -> Element {
    let l = lang;
    let shown: Vec<Verdict> = rows
        .into_iter()
        .filter(|row| !refusals_only || !row.passed)
        .collect();
    let kind = |value: &str| match value {
        "REPOSITORY" => Words::KindRepository.get(l),
        _ => Words::KindContainer.get(l),
    };
    rsx! {
        if shown.is_empty() {
            p { class: "muted",
                {if refusals_only { Words::VerdictsEmptyRefusals.get(l) } else { Words::VerdictsEmpty.get(l) }} }
        } else {
            div { class: "table-scroll",
            table {
                thead { tr {
                    th { {Words::ColTarget.get(l)} }
                    th { {Words::ColVerdict.get(l)} }
                    th { {Words::ColExamined.get(l)} }
                    th { {Words::ColPolicy.get(l)} }
                    th { {Words::ColAskedBy.get(l)} }
                    th { {Words::ColWhen.get(l)} }
                } }
                tbody {
                    for row in shown.iter() {
                        tr { key: "{row.id}",
                            td {
                                match (&row.target_kind, &row.target_name) {
                                    (None, _) => rsx! { "—" },
                                    (Some(k), Some(name)) => rsx! { strong { title: "{name}", {super::targets::short_image(name)} } br {} small { class: "muted", {kind(k)} } },
                                    // A target the reader may not see is named by its kind and number, never by name.
                                    (Some(k), None) => rsx! { {kind(k)} " {row.target_id.unwrap_or_default()}" },
                                }
                            }
                            td {
                                if row.passed {
                                    span { class: "tag passed", {Words::Passed.get(l)} }
                                } else {
                                    span { class: "tag danger", {Words::Refused.get(l)} }
                                }
                            }
                            td {
                                "{row.evaluated}"
                                br {}
                                if row.evaluated == 0 {
                                    small { class: "muted", {Words::NothingToJudge.get(l)} }
                                } else if row.violations > 0 {
                                    small { class: "danger", {fill(Words::InViolation.get(l), &[("count", &row.violations.to_string())])} }
                                } else {
                                    small { class: "muted", {Words::NoViolation.get(l)} }
                                }
                            }
                            td {
                                // A verdict that recorded no threshold (a built-in pass) says none, not "unknown".
                                if let Some(threshold) = row.fail_on_severity.as_deref() {
                                    {Words::FailsAt.get(l)} " "
                                    span { class: "tag severity-{threshold.to_ascii_lowercase()}", {severity(l, Some(&threshold.to_ascii_lowercase()))} }
                                    br {}
                                }
                                small { class: "muted",
                                    {source(l, &row.policy_source)}
                                    if let Some(version) = row.policy_version { " · v{version}" }
                                }
                                if row.relaxations_ignored {
                                    br {}
                                    small { class: "warning", {Words::RelaxationRefused.get(l)} }
                                }
                                {
                                    let c = row.counts_by_severity;
                                    let counts: Vec<String> = [("critical", c.critical), ("high", c.high), ("medium", c.medium), ("low", c.low)]
                                        .into_iter()
                                        .filter(|(_, n)| *n > 0)
                                        .map(|(s, n)| format!("{} {n}", severity(l, Some(s))))
                                        .collect();
                                    rsx! { if !counts.is_empty() { br {} small { class: "muted", {counts.join(" · ")} } } }
                                }
                            }
                            td { code { {row.decided_by.clone().unwrap_or_else(|| Words::Unattributed.get(l).to_owned())} } }
                            td { {minute(row.decided_at)} }
                        }
                    }
                }
            }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::refusal_rate;
    use crate::api::{Verdict, VerdictCounts};
    use vectispire_kernel::instant::Instant;

    fn row(passed: bool) -> Verdict {
        Verdict {
            id: "v".to_owned(),
            target_kind: None,
            target_id: None,
            target_name: None,
            passed,
            evaluated: 1,
            violations: 0,
            counts_by_severity: VerdictCounts::default(),
            fail_on_severity: None,
            policy_source: "global".to_owned(),
            policy_version: None,
            relaxations_ignored: false,
            decided_at: Instant::EPOCH,
            decided_by: None,
        }
    }

    /// No verdict, no rate; otherwise the refused share of the rows loaded, to a tenth.
    #[test]
    fn the_rate_is_of_the_rows_loaded_and_none_without_a_row() {
        assert_eq!(refusal_rate(&[]), None);
        assert_eq!(refusal_rate(&[row(true)]), Some(0.0));
        assert_eq!(
            refusal_rate(&[row(false), row(true), row(true)]),
            Some(33.3)
        );
        assert_eq!(refusal_rate(&[row(false)]), Some(100.0));
    }
}
