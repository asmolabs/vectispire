//! The compliance progression: each framework's verdict month by month, every month said with what
//! plausibly moved it — in the reader's language, from the movement and the figures rather than from the
//! server's English sentence. **Comparable or not is said before the line**: a series whose estate kept
//! changing has a shape, not a trend. A governance reader's screen.

use super::compliance::status_word;
use super::failure_text;
use crate::api::Api;
use crate::app::use_lang;
use crate::i18n::posture::{self as words, Words};
use crate::i18n::{Lang, fill};
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_domain::compliance::history::{Movement, Series, Step};

/// One month's reason, in the reader's language.
#[must_use]
pub fn because(lang: Lang, step: &Step, previous: Option<&Step>) -> String {
    let template = words::movement(step.movement).get(lang);
    let count = match (step.movement, previous) {
        (Movement::EstateGrew, Some(p)) => step.snapshot.targets - p.snapshot.targets,
        (Movement::EstateShrank, Some(p)) => p.snapshot.targets - step.snapshot.targets,
        (Movement::Improved, _) => step.delta,
        (Movement::Declined, _) => -step.delta,
        _ => 0,
    };
    fill(template, &[("count", &count.to_string())])
}

/// Every series — a pure component.
#[component]
pub fn HistorySeries(lang: Lang, series: Vec<Series>) -> Element {
    let l = lang;
    rsx! {
        if series.is_empty() { p { {Words::HistoryEmpty.get(l)} } }
        for one in series {
            article { key: "{one.framework}",
                h2 { {one.framework.title()} }
                p { class: if one.comparable { "comparable" } else { "not-comparable" },
                    {if one.comparable { Words::HistoryComparable.get(l) } else { Words::HistoryNotComparable.get(l) }} }
                table {
                    thead { tr {
                        th { {Words::ColPeriod.get(l)} }
                        th { {Words::ColScore.get(l)} }
                        th { {Words::ColStatus.get(l)} }
                        th { {Words::ColDelta.get(l)} }
                        th { {Words::ColWhy.get(l)} }
                    } }
                    tbody {
                        for (i, step) in one.steps.iter().enumerate() {
                            tr { key: "{step.snapshot.period}",
                                td { "{step.snapshot.period}" }
                                td { "{step.snapshot.score} %" }
                                td { {status_word(l, step.snapshot.status)} }
                                td { {if step.delta > 0 { format!("+{}", step.delta) } else { step.delta.to_string() }} }
                                td { {because(l, step, i.checked_sub(1).and_then(|p| one.steps.get(p)))} }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
pub fn ComplianceHistory() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || session().map(|s| s.token).unwrap_or_default();
    let history = use_resource(move || {
        let api = api.clone();
        let token = token();
        async move { api.compliance_history(&token).await }
    });
    rsx! {
        section {
            h1 { {Words::HistoryTitle.get(l)} }
            p { class: "subtitle", {Words::HistorySubtitle.get(l)} }
            match &*history.read() {
                None => rsx! { p { {Words::Loading.get(l)} } },
                Some(Err(failure)) => rsx! { p { class: "error", role: "alert", {failure_text(l, failure)} } },
                Some(Ok(series)) => rsx! { HistorySeries { lang: l, series: series.clone() } },
            }
        }
    }
}
