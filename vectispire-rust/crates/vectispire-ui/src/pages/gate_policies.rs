//! The gate's policies, read — governance readers. Changing one is the next step of this screen;
//! the routes that store and remove a version are in place.

use super::failure_text;
use crate::api::Api;
use crate::app::use_lang;
use crate::i18n::{Lang, Text, fill};
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_domain::api::GatePolicyView;

fn threshold(lang: Lang, severity: Option<&str>) -> &'static str {
    match severity {
        Some("critical") => Text::GatePoliciesSeverityRulesCritical.get(lang),
        Some("high") => Text::GatePoliciesSeverityRulesHigh.get(lang),
        Some("medium") => Text::GatePoliciesSeverityRulesMedium.get(lang),
        Some("low") => Text::GatePoliciesSeverityRulesLow.get(lang),
        _ => Text::GatePoliciesSeverityRulesNone.get(lang),
    }
}

fn counted(lang: Lang, on: bool) -> &'static str {
    if on {
        Text::GatePoliciesCounted.get(lang)
    } else {
        Text::GatePoliciesNotCounted.get(lang)
    }
}

fn fails(lang: Lang, on: bool) -> &'static str {
    if on {
        Text::GatePoliciesFailsShort.get(lang)
    } else {
        Text::GatePoliciesIgnored.get(lang)
    }
}

/// The table of policies — a pure component, rendered in the tests without a server.
#[component]
pub fn PolicyTable(lang: Lang, rows: Vec<GatePolicyView>) -> Element {
    let l = lang;
    rsx! {
        table {
            thead { tr {
                th { {Text::GatePoliciesColTarget.get(l)} }
                th { {Text::GatePoliciesColThreshold.get(l)} }
                th { {Text::GatePoliciesColExploited.get(l)} }
                th { {Text::GatePoliciesColFixable.get(l)} }
                th { {Text::GatePoliciesColTriaged.get(l)} }
                th { {Text::GatePoliciesColModel.get(l)} }
                th { {Text::GatePoliciesColPlugins.get(l)} }
                th { {Text::GatePoliciesColUnexamined.get(l)} }
            } }
            tbody {
                for row in rows.iter() {
                    tr { key: "{row.kind}-{row.target_id:?}",
                        td {
                            {match row.kind.as_str() {
                                "built_in" => Text::GatePoliciesBuiltinTitle.get(l).to_owned(),
                                "global" => Text::GatePoliciesGlobalPolicy.get(l).to_owned(),
                                _ => row.target_name.clone().unwrap_or_default(),
                            }}
                            if row.version > 0 {
                                small { " " {fill(Text::GatePoliciesVersionLabel.get(l), &[("n", &row.version.to_string())])} }
                            }
                            if let (Some(who), Some(when)) = (&row.created_by, &row.created_at) {
                                br {}
                                small { {fill(Text::GatePoliciesSetBy.get(l), &[("who", who), ("when", &when.display_seconds())])} }
                            }
                        }
                        td { {threshold(l, row.fail_on_severity.as_deref())} }
                        td { {fails(l, row.fail_on_kev)} }
                        td { {if row.fixable_only { Text::GatePoliciesCounted.get(l) } else { "—" }} }
                        td { {counted(l, row.include_triaged)} }
                        td { {counted(l, row.include_ai_review)} }
                        td { {counted(l, row.include_plugins)} }
                        td { {fails(l, row.fail_on_uncovered_languages)} }
                    }
                }
            }
        }
    }
}

#[component]
pub fn GatePolicies() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let policies = use_resource(move || {
        let api = api.clone();
        let token = session().map(|s| s.token).unwrap_or_default();
        async move { api.gate_policies(&token).await }
    });

    rsx! {
        section {
            h1 { {Text::GatePoliciesTitle.get(l)} }
            p { {Text::GatePoliciesSubtitle.get(l)} }
            match &*policies.read() {
                None => rsx! { p { {Text::CommonLoading.get(l)} } },
                Some(Err(failure)) => rsx! {
                    p { class: "error", role: "alert", {Text::GatePoliciesErrorLoad.get(l)} " " "{failure_text(l, failure)}" }
                },
                Some(Ok(response)) => {
                    let global: Vec<GatePolicyView> = response.policies.iter().filter(|p| p.kind == "global").cloned().collect();
                    let overrides: Vec<GatePolicyView> = response.policies.iter().filter(|p| p.kind != "global").cloned().collect();
                    let first = if global.is_empty() { vec![response.built_in.clone()] } else { global };
                    rsx! {
                        PolicyTable { lang: l, rows: first }
                        h2 { {Text::GatePoliciesRepoOverride.get(l)} }
                        if overrides.is_empty() {
                            p { {Text::GatePoliciesNoOverrides.get(l)} }
                        } else {
                            PolicyTable { lang: l, rows: overrides }
                        }
                    }
                }
            }
        }
    }
}
