//! Checklist rule parsing, skeleton presets, diffing and inline JSON rule editor.

use super::rule_kind_words;
use crate::i18n::checklists::Words;
use crate::i18n::{Lang, fill};
use dioxus::prelude::*;
use serde_json::Value;
use std::collections::BTreeMap;
use vectispire_contracts::checklists::rule::{Kind, Rule};
use vectispire_contracts::checklists::template::RuleLine;
use vectispire_contracts::checklists::views::ItemView;

fn canonical(rule: Option<&Value>) -> Option<String> {
    rule.and_then(|r| Rule::parse(r).ok().map(|r| r.canonical()))
}

/// The lines whose rule the form changed, in the version's order; one kept as it was — by its canonical
/// form, keys sorted — is no change.
#[must_use]
pub fn rule_changes(items: &[ItemView], edits: &BTreeMap<String, Option<Value>>) -> Vec<RuleLine> {
    items
        .iter()
        .filter_map(|item| {
            let edit = edits.get(&item.item_key)?;
            let same = match (edit, &item.bound_rule) {
                (None, None) => true,
                (Some(new), Some(old)) => canonical(Some(new)) == canonical(Some(old)),
                _ => false,
            };
            (!same).then(|| RuleLine {
                item_key: Some(item.item_key.clone()),
                rule: edit.clone(),
            })
        })
        .collect()
}

/// A rule typed as JSON, read by the server's own reader.
#[derive(Debug, Clone, PartialEq)]
pub enum RuleReading {
    NotJson(String),
    Refused(String),
    Read(Box<Rule>, Value),
}

#[must_use]
pub fn read_rule(typed: &str) -> RuleReading {
    match serde_json::from_str::<Value>(typed) {
        Err(error) => RuleReading::NotJson(error.to_string()),
        Ok(node) => match Rule::parse(&node) {
            Err(refused) => RuleReading::Refused(refused.0),
            Ok(rule) => RuleReading::Read(Box::new(rule), node),
        },
    }
}

/// A kind's parameters, every one named and left empty but the maximum age, which seven days is
/// proposed for: none is assumed. "Secrets at zero" is decision 0032 §6's preset, whole.
#[must_use]
pub fn skeleton(kind: Option<Kind>) -> Value {
    let Some(kind) = kind else {
        return serde_json::json!({
            "kind": "findings_threshold", "maxAgeDays": 7, "scopes": ["builtin:secret"],
            "thresholds": {"critical": {"maxOpen": 0}, "high": {"maxOpen": 0}}
        });
    };
    let mut node = serde_json::json!({"kind": kind.wire_name(), "maxAgeDays": 7});
    let parameters: &[&str] = match kind {
        Kind::DependencyAnalysis => &["requireSchedule", "thresholds"],
        Kind::FindingsThreshold => &["scopes", "thresholds"],
        Kind::CoverageThreshold => &["metric", "minimumRatio", "aggregation", "scope"],
        Kind::TestSuitePassed => &["suitePattern", "minimumTests"],
        Kind::ComponentVersions | Kind::ComponentPresent => &["components"],
        Kind::ChangeReview => &["minimumApprovals", "windowDays", "minimumRatio", "branch"],
    };
    if let Value::Object(map) = &mut node {
        for name in parameters {
            map.insert((*name).to_owned(), Value::Null);
        }
    }
    node
}

fn pretty(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_default()
}

/// The rule of one line, typed as JSON and read as the server reads it — a component of its own state.
#[component]
pub fn RuleEditor(
    lang: Lang,
    item: ItemView,
    rule: Option<Value>,
    on_keep: EventHandler<Option<Value>>,
    on_cancel: EventHandler<()>,
) -> Element {
    let l = lang;
    let mut typed = use_signal(|| rule.as_ref().map(pretty).unwrap_or_default());
    let reading = read_rule(&typed());
    let row = item.sheet_row.to_string();
    rsx! {
        aside { class: "rule-editor", aria_label: fill(Words::TAriaEditRule.get(l), &[("row", &row)]),
            h3 { {fill(Words::TRuleEditorTitle.get(l), &[("row", &row)])} }
            p { strong { {Words::TRuleControl.get(l)} } " {item.control}" }
            if item.kpi.is_empty() {
                p { class: "muted", {Words::TRuleNoKpi.get(l)} }
            } else {
                p { strong { {Words::TRuleKpi.get(l)} } " {item.kpi}" }
                p { class: "muted", {Words::TRuleKpiHint.get(l)} }
            }
            crate::pages::Explained { lang: l, class: "muted", text: Words::TRulesExplain.get(l).to_owned() }
            label { {Words::RuleStartFrom.get(l)}
                select { onchange: move |e: FormEvent| {
                        let kind = Kind::from_wire(&e.value());
                        if kind.is_some() || e.value() == "secrets" {
                            typed.set(pretty(&skeleton(kind)));
                        }
                    },
                    option { value: "", "—" }
                    option { value: "secrets", {Words::TRulePresetSecretsBtn.get(l)} }
                    for kind in Kind::ALL {
                        option { value: kind.wire_name(), {rule_kind_words(*kind).get(l)} }
                    }
                }
            }
            small { class: "muted", {Words::RuleSkeletonHint.get(l)} }
            label { {Words::RuleJson.get(l)}
                textarea { rows: "12", spellcheck: "false", value: "{typed}", oninput: move |e| typed.set(e.value()) } }
            match &reading {
                _ if typed().trim().is_empty() => rsx! { p { class: "muted", {Words::TRuleUnboundExplain.get(l)} } },
                RuleReading::NotJson(detail) => rsx! { p { class: "error", role: "status", {fill(Words::RuleNotJson.get(l), &[("detail", detail)])} } },
                RuleReading::Refused(detail) => rsx! { p { class: "error", role: "status", {fill(Words::RuleRefused.get(l), &[("detail", detail)])} } },
                RuleReading::Read(rule, _) => rsx! { p { class: "ok", role: "status",
                    {fill(Words::RuleReads.get(l), &[("kind", rule_kind_words(rule.kind()).get(l)), ("days", &rule.max_age_days().to_string()), ("digest", &rule.digest()[..12])])} } },
            }
            button { r#type: "button",
                disabled: !matches!(reading, RuleReading::Read(..)),
                onclick: {
                    let reading = reading.clone();
                    move |_| if let RuleReading::Read(_, node) = &reading { on_keep.call(Some(node.clone())) }
                },
                {Words::TRuleKeepBtn.get(l)} }
            button { r#type: "button", onclick: move |_| on_keep.call(None), {Words::TRuleUnbindBtn.get(l)} }
            button { r#type: "button", onclick: move |_| on_cancel.call(()), {Words::CommonCancel.get(l)} }
        }
    }
}
