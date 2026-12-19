//! "One update, many fixes": the remediation page in the simplified view — the findings grouped by the one upgrade
//! that clears them, the ones that unblock a release first.
//!
//! **No ranking of its own, and no new read**: the actions are the server's work order (`high-impact-fixes`) in its
//! order, and "blocks a release" is the gate's own violations (`/security/overview`) matched to an action by package
//! and identifier — so an action marked here is one the gate names, never a guess.

use super::{BacklogLink, Loaded, use_api};
use crate::api::BacklogFilter;
use crate::app::use_lang;
use crate::i18n::fix_plan::Words;
use crate::i18n::{Lang, fill};
use dioxus::prelude::*;
use std::collections::BTreeSet;
use vectispire_contracts::posture::remediation::{HighImpactFix, RemediationCoverage};
use vectispire_contracts::posture::security::TargetView;

/// The most actions the plan asks for: the server's ceiling, so a developer's whole backlog fits on one page.
pub const ACTIONS: u32 = 50;

/// One action of the plan, with how many of the findings it clears the gate holds against a release.
#[derive(Debug, Clone, PartialEq)]
pub struct Action {
    pub fix: HighImpactFix,
    pub blocking: usize,
}

/// The work order with each action's release blockers counted, those that unblock a release first — the server's
/// order kept within each part.
#[must_use]
pub fn plan(fixes: Vec<HighImpactFix>, targets: &[TargetView]) -> Vec<Action> {
    let mut actions: Vec<Action> = fixes
        .into_iter()
        .map(|fix| {
            // Counted once per target and identifier: one flaw reported twice on a target is one thing to fix.
            let blocking: BTreeSet<(i64, &str)> = targets
                .iter()
                .filter(|t| !t.passed)
                .flat_map(|t| t.verdict.violations.iter().map(move |v| (t.target_id, v)))
                .filter(|(_, v)| v.package_name.as_deref() == Some(fix.package_name.as_str()))
                .filter_map(|(id, v)| v.identifier.as_deref().map(|i| (id, i)))
                .filter(|(_, identifier)| fix.affected_cves.iter().any(|c| c == identifier))
                .collect();
            let blocking = blocking.len();
            Action { fix, blocking }
        })
        .collect();
    // Stable: within each part, the server's leverage order is kept.
    actions.sort_by_key(|a| a.blocking == 0);
    actions
}

/// The plan, an action per line — a pure component.
#[component]
pub fn FixPlanView(lang: Lang, actions: Vec<Action>, coverage: RemediationCoverage) -> Element {
    let l = lang;
    let clearable = coverage.addressable_by_upgrade.to_string();
    rsx! {
        if actions.is_empty() {
            p { class: "empty", {Words::Nothing.get(l)} }
        } else {
            p { class: "plan-summary",
                {if actions.len() == 1 {
                    fill(Words::SummaryOne.get(l), &[("findings", &clearable)])
                } else {
                    fill(Words::Summary.get(l), &[("findings", &clearable), ("actions", &actions.len().to_string())])
                }}
            }
            ol { class: "work-list plan",
                for action in actions.iter() {
                    li { key: "{action.fix.package_name}",
                        if action.blocking > 0 {
                            span { class: "tag danger", {Words::DoFirst.get(l)} }
                            " "
                        }
                        strong {
                            {match &action.fix.recommended_version {
                                Some(to) => fill(Words::UpdateTo.get(l), &[("package", &action.fix.package_name), ("from", &action.fix.current_version), ("to", to)]),
                                None => fill(Words::NoFixYet.get(l), &[("package", &action.fix.package_name), ("from", &action.fix.current_version)]),
                            }}
                        }
                        p { class: "why",
                            {if action.fix.cve_count_resolved == 1 {
                                Words::ClearsOne.get(l).to_owned()
                            } else {
                                fill(Words::ClearsMany.get(l), &[("count", &action.fix.cve_count_resolved.to_string())])
                            }}
                            if action.fix.critical_cve_count + action.fix.high_cve_count > 0 {
                                " ("
                                {fill(Words::OfWhich.get(l), &[("critical", &action.fix.critical_cve_count.to_string()), ("high", &action.fix.high_cve_count.to_string())])}
                                ")"
                            }
                            if action.blocking > 0 {
                                ", "
                                strong {
                                    {if action.blocking == 1 {
                                        Words::BlocksOne.get(l).to_owned()
                                    } else {
                                        fill(Words::BlocksMany.get(l), &[("count", &action.blocking.to_string())])
                                    }}
                                }
                            }
                            if !action.fix.affected_target_names.is_empty() {
                                " \u{b7} " {fill(Words::In.get(l), &[("targets", &action.fix.affected_target_names.join(", "))])}
                            }
                            " "
                            BacklogLink {
                                filter: BacklogFilter { search: action.fix.package_name.clone(), unsettled: true, ..BacklogFilter::default() },
                                label: fill(Words::FindingsAria.get(l), &[("package", &action.fix.package_name)]),
                                class: "more-link".to_owned(),
                                {Words::Findings.get(l)} " \u{2192}"
                            }
                        }
                    }
                }
            }
        }
        if coverage.beyond_upgrades > 0 {
            p { class: "hint",
                {fill(Words::Beyond.get(l), &[("count", &coverage.beyond_upgrades.to_string())])} " "
                BacklogLink { filter: BacklogFilter { unsettled: true, ..BacklogFilter::default() }, class: "more-link".to_owned(),
                    {Words::BeyondOpen.get(l)} " \u{2192}" }
            }
        }
    }
}

#[component]
pub fn FixPlan() -> Element {
    let l = use_lang()();
    let fixes =
        use_api(move |api, token| async move { api.high_impact_fixes(&token, ACTIONS).await });
    let overview = use_api(move |api, token| async move { api.security_overview(&token).await });
    let coverage = use_api(move |api, token| async move { api.remediation_coverage(&token).await });
    rsx! {
        section { class: "fix-plan",
            div { class: "page-head",
                h1 { {Words::Title.get(l)} }
                p { class: "subtitle", {Words::Subtitle.get(l)} }
            }
            div { class: "card",
                // The verdicts are read, not assumed: shown without them, an action that unblocks a release would
                // lose its mark and read as one that does not.
                {Loaded::of(l, fixes).lead(Words::LoadFailed.get(l)).show(|fixes| {
                    Loaded::of(l, overview).lead(Words::LoadFailed.get(l)).show(|overview| {
                        let actions = plan(fixes.clone(), &overview.targets);
                        Loaded::of(l, coverage).lead(Words::LoadFailed.get(l)).show(|coverage| rsx! {
                            FixPlanView { lang: l, actions, coverage: coverage.clone() }
                        })
                    })
                })}
            }
            p { class: "muted", {Words::FullView.get(l)} }
        }
    }
}
