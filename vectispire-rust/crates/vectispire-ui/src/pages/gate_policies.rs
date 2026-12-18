//! The gate's policies — read by the governance readers, **written by a security lead alone**:
//! `Role::can_write_governance`, the method the server's `Caller<SecurityLead>` asks too, so the buttons and the
//! routes cannot disagree.
//!
//! Three things the screen says out loud, because getting any of them wrong is silent (Angular's
//! `gate-policies.ts` said them first):
//!
//! - *Inheriting is not agreeing.* A target with no override follows the global policy and keeps following it
//!   when it changes; an override that happens to hold the same values does not. The global card shows "not
//!   set" beside the built-in one so the difference stays visible.
//! - *No threshold is not "unknown".* `none` switches the severity rule off and travels as the word: the server
//!   refuses a blank, and an unknown severity read as `unknown` would rank below everything and fail every build.
//! - *A policy is versioned, not edited.* A save stores a new version and the screen reads the list again rather
//!   than patching it: the version number is the server's to assign, and an invented one would name a rule
//!   nobody can find in the audit log.

use super::admin::{Confirm, Dialog};
use super::failure_text;
use super::table::{SortHeader, SortKey, TablePager, use_table};
use super::{Loaded, LoadedValue, use_api};
use crate::api::{Api, ApiFailure, PolicyTarget};
use crate::app::use_lang;
use crate::i18n::governance::Words as Gov;
use crate::i18n::{Lang, Text, fill};
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;
use vectispire_contracts::api::{GatePolicyView, PolicyKind, PolicyRequest};

/// `BoundedText.TEXT_MAX`, in UTF-16 units as the server counts them.
pub const NOTE_MAX: usize = 16_000;

/// The thresholds the form offers, in the server's spelling; `none` is "no severity rule".
pub const THRESHOLDS: [&str; 5] = ["none", "critical", "high", "medium", "low"];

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

/// The target an override is stored for; `None` for the global and built-in policies, and for a row with no id.
#[must_use]
pub fn target_of(policy: &GatePolicyView) -> Option<PolicyTarget> {
    match (policy.kind, policy.target_id) {
        (PolicyKind::Repository, Some(id)) => Some(PolicyTarget::Repository(id)),
        (PolicyKind::Container, Some(id)) => Some(PolicyTarget::Container(id)),
        _ => None,
    }
}

/// An override's target in words: its name, or — a target the server could not name — its kind in the reader's
/// language and its number. The kind was printed as stored, "repository #12" in the French interface.
#[must_use]
pub fn target_name(lang: Lang, policy: &GatePolicyView) -> String {
    if let Some(name) = &policy.target_name {
        return name.clone();
    }
    let kind = match policy.kind {
        PolicyKind::Container => Gov::GateKindContainer.get(lang),
        _ => Gov::GateKindRepository.get(lang),
    };
    let id = policy
        .target_id
        .map_or_else(|| "—".to_owned(), |id| id.to_string());
    fill(
        Gov::GateUnnamedTarget.get(lang),
        &[("kind", kind), ("id", &id)],
    )
}

/// The form's own shape, so a half-typed policy is never a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDraft {
    /// One of [`THRESHOLDS`].
    pub fail_on_severity: String,
    pub fail_on_kev: bool,
    pub fixable_only: bool,
    pub include_triaged: bool,
    pub include_ai_review: bool,
    pub include_plugins: bool,
    pub fail_on_uncovered_languages: bool,
    pub note: String,
}

impl PolicyDraft {
    /// Pre-filled with what currently applies — the stored policy, or the built-in one it would depart from. A
    /// form opening on blanks would make "keep what we have" a retyping exercise, which is how a flag is dropped.
    /// The note is not carried over: it says why *this* version was set.
    #[must_use]
    pub fn of(policy: &GatePolicyView) -> Self {
        Self {
            fail_on_severity: policy
                .fail_on_severity
                .clone()
                .unwrap_or_else(|| "none".to_owned()),
            fail_on_kev: policy.fail_on_kev,
            fixable_only: policy.fixable_only,
            include_triaged: policy.include_triaged,
            include_ai_review: policy.include_ai_review,
            include_plugins: policy.include_plugins,
            fail_on_uncovered_languages: policy.fail_on_uncovered_languages,
            note: String::new(),
        }
    }

    /// The request the server reads, every flag sent — the server reads an absent flag as off, so a form that
    /// left one out stored "not counted" under a version claiming somebody had chosen it.
    ///
    /// # Errors
    /// A threshold the server does not know, or a note past [`NOTE_MAX`].
    pub fn request(&self) -> Result<PolicyRequest, DraftError> {
        if !THRESHOLDS.contains(&self.fail_on_severity.as_str()) {
            return Err(DraftError::Threshold);
        }
        if self.note.trim().encode_utf16().count() > NOTE_MAX {
            return Err(DraftError::NoteTooLong);
        }
        let note = self.note.trim();
        Ok(PolicyRequest {
            fail_on_severity: Some(self.fail_on_severity.clone()),
            fail_on_kev: Some(self.fail_on_kev),
            fixable_only: Some(self.fixable_only),
            include_triaged: Some(self.include_triaged),
            include_ai_review: Some(self.include_ai_review),
            fail_on_uncovered_languages: Some(self.fail_on_uncovered_languages),
            include_plugins: Some(self.include_plugins),
            note: (!note.is_empty()).then(|| note.to_owned()),
        })
    }
}

/// Why the form did not send — said before the server is asked, which refuses the same things.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DraftError {
    NoTarget,
    Threshold,
    NoteTooLong,
}

impl DraftError {
    #[must_use]
    pub fn text(self, lang: Lang) -> String {
        match self {
            Self::NoTarget => Gov::GateErrorNoTarget.get(lang).to_owned(),
            Self::Threshold => Gov::GateErrorThreshold.get(lang).to_owned(),
            Self::NoteTooLong => fill(
                Gov::GateErrorNoteTooLong.get(lang),
                &[("max", &NOTE_MAX.to_string())],
            ),
        }
    }
}

/// What the dialog stores.
#[derive(Debug, Clone, PartialEq)]
pub enum Editing {
    Global,
    Override(GatePolicyView),
    /// A new override, its target chosen in the form among those that have none.
    New,
}

impl Editing {
    /// The dialog's scope in words, read in the reader's language as it renders.
    #[must_use]
    pub fn scope(&self, lang: Lang) -> String {
        match self {
            Self::Global => Gov::GateScopeGlobal.get(lang).to_owned(),
            Self::Override(policy) => target_name(lang, policy),
            Self::New => Gov::GateScopeNew.get(lang).to_owned(),
        }
    }
}

/// The scope and the request a save sends, or why it does not: `chosen` is the form's target (`repository:12`),
/// read for a new override only.
///
/// # Errors
/// No target chosen for a new override, or a draft [`PolicyDraft::request`] refuses.
pub fn prepared(
    editing: &Editing,
    chosen: &str,
    draft: &PolicyDraft,
) -> Result<(PolicyTarget, PolicyRequest), DraftError> {
    let target = match editing {
        Editing::Global => PolicyTarget::Global,
        Editing::Override(policy) => target_of(policy).ok_or(DraftError::NoTarget)?,
        Editing::New => PolicyTarget::parse(chosen).ok_or(DraftError::NoTarget)?,
    };
    Ok((target, draft.request()?))
}

/// What an override's buttons ask of the page.
#[derive(Debug, Clone, PartialEq)]
pub enum PolicyAction {
    Edit(GatePolicyView),
    Remove(GatePolicyView),
}

/// The table of policies — a pure component, rendered in the tests without a server. `on_action` given, each
/// row offers its edit and its removal.
#[component]
pub fn PolicyTable(
    lang: Lang,
    rows: Vec<GatePolicyView>,
    #[props(default)] on_action: Option<EventHandler<PolicyAction>>,
) -> Element {
    let l = lang;
    let table = use_table();
    let total = rows.len();
    let rows = table.arrange(&rows, |row, column| match column {
        // Worst first, as `Severity` is declared, not the alphabet's order.
        "threshold" => SortKey::number(
            row.fail_on_severity
                .as_deref()
                .map(|s| vectispire_contracts::issue::Severity::lenient(Some(s)) as i64),
        ),
        _ => SortKey::text(&match row.kind {
            PolicyKind::BuiltIn => Text::GatePoliciesBuiltinTitle.get(l).to_owned(),
            PolicyKind::Global => Text::GatePoliciesGlobalPolicy.get(l).to_owned(),
            PolicyKind::Repository | PolicyKind::Container => target_name(l, row),
        }),
    });
    rsx! {
        div { class: "table-scroll",
        table {
            thead { tr {
                SortHeader { table, column: "target", label: Text::GatePoliciesColTarget.get(l) }
                SortHeader { table, column: "threshold", label: Text::GatePoliciesColThreshold.get(l) }
                th { {Text::GatePoliciesColExploited.get(l)} }
                th { {Text::GatePoliciesColFixable.get(l)} }
                th { {Text::GatePoliciesColTriaged.get(l)} }
                th { {Text::GatePoliciesColModel.get(l)} }
                th { {Text::GatePoliciesColPlugins.get(l)} }
                th { {Text::GatePoliciesColUnexamined.get(l)} }
                if on_action.is_some() { th { {Text::CommonActions.get(l)} } }
            } }
            tbody {
                for row in rows.iter().cloned() {
                    tr { key: "{row.kind}-{row.target_id:?}",
                        td {
                            {match row.kind {
                                PolicyKind::BuiltIn => Text::GatePoliciesBuiltinTitle.get(l).to_owned(),
                                PolicyKind::Global => Text::GatePoliciesGlobalPolicy.get(l).to_owned(),
                                PolicyKind::Repository | PolicyKind::Container => target_name(l, &row),
                            }}
                            if row.version > 0 {
                                small { " " {fill(Text::GatePoliciesVersionLabel.get(l), &[("n", &row.version.to_string())])} }
                            }
                            if let Some(note) = &row.note {
                                br {}
                                small { "“{note}”" }
                            }
                            if let (Some(who), Some(when)) = (&row.created_by, &row.created_at) {
                                br {}
                                small { {fill(Text::GatePoliciesSetBy.get(l), &[("who", who), ("when", &when.display_seconds())])} }
                            }
                        }
                        td { {threshold(l, row.fail_on_severity.as_deref())} }
                        td { {fails(l, row.fail_on_kev)} }
                        // Yes or a dash, as Angular said it — "counted" read as if fixable findings were what the gate counts.
                        td { {if row.fixable_only { Gov::GateYes.get(l) } else { "—" }} }
                        td { {counted(l, row.include_triaged)} }
                        td { {counted(l, row.include_ai_review)} }
                        td { {counted(l, row.include_plugins)} }
                        td { {fails(l, row.fail_on_uncovered_languages)} }
                        if let Some(on_action) = on_action {
                            td { class: "actions",
                                {
                                    let name = target_name(l, &row);
                                    let (edit, remove) = (row.clone(), row.clone());
                                    // Words rather than ✎ and ✕: two gestures fit in the row once named.
                                    rsx! {
                                        button { r#type: "button", class: "secondary",
                                            aria_label: fill(Gov::GateAriaEdit.get(l), &[("name", &name)]),
                                            onclick: move |_| on_action.call(PolicyAction::Edit(edit.clone())),
                                            {crate::i18n::Text::TargetsMenuEdit.get(l)}
                                        }
                                        " "
                                        button { r#type: "button", class: "secondary danger-ink",
                                            aria_label: fill(Gov::GateAriaRemove.get(l), &[("name", &name)]),
                                            onclick: move |_| on_action.call(PolicyAction::Remove(remove.clone())),
                                            {crate::i18n::Text::CommonDelete.get(l)}
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        }
        TablePager { lang: l, table, total }
    }
}

/// The rules of one policy as a list, for the global and built-in cards.
#[component]
fn PolicyRules(lang: Lang, policy: GatePolicyView, built_in: bool) -> Element {
    let l = lang;
    let yes_no = |on: bool| {
        if on {
            Gov::GateYes.get(l)
        } else {
            Gov::GateNo.get(l)
        }
    };
    rsx! {
        ul {
            li { strong { {Gov::GateThreshold.get(l)} } " " {threshold(l, policy.fail_on_severity.as_deref())} }
            li { strong { {Gov::GateExploited.get(l)} } " "
                {if policy.fail_on_kev { Gov::GateFailsBuild.get(l) } else { Text::GatePoliciesIgnored.get(l) }} }
            if built_in {
                li { strong { {Gov::GateTriaged.get(l)} } " " {Gov::GateBuiltinTriagedNote.get(l)} }
                li { strong { {Gov::GateModelReview.get(l)} } " " {Gov::GateBuiltinModelNote.get(l)} }
                li { strong { {Gov::GatePlugins.get(l)} } " " {Gov::GateBuiltinPluginsNote.get(l)} }
            } else {
                li { strong { {Gov::GateFixableOnly.get(l)} } " " {yes_no(policy.fixable_only)} }
                li { strong { {Gov::GateTriaged.get(l)} } " " {counted(l, policy.include_triaged)} }
                li { strong { {Gov::GateModelReview.get(l)} } " " {counted(l, policy.include_ai_review)} }
                li { strong { {Gov::GatePlugins.get(l)} } " " {counted(l, policy.include_plugins)} }
                li { strong { {Gov::GateUnexamined.get(l)} } " "
                    {if policy.fail_on_uncovered_languages { Gov::GateFailBuild.get(l) } else { Gov::GatePass.get(l) }} }
                if let Some(note) = &policy.note { li { class: "muted", "“{note}”" } }
                if let (Some(who), Some(when)) = (&policy.created_by, &policy.created_at) {
                    li { class: "muted", small { {fill(Text::GatePoliciesSetBy.get(l), &[("who", who), ("when", &when.display_seconds())])} } }
                }
            }
        }
    }
}

/// The global policy beside the built-in one — the only place the difference between "not set" and "set to the
/// same thing" is visible. A pure component.
#[component]
pub fn GlobalCards(
    lang: Lang,
    global: Option<GatePolicyView>,
    built_in: GatePolicyView,
    writes: bool,
    on_edit: EventHandler<()>,
) -> Element {
    let l = lang;
    rsx! {
        div { class: "cards",
            div { class: "card",
                h2 {
                    {Text::GatePoliciesGlobalPolicy.get(l)} " "
                    match &global {
                        Some(policy) => rsx! { span { class: "tag", {fill(Text::GatePoliciesVersionLabel.get(l), &[("n", &policy.version.to_string())])} } },
                        None => rsx! { span { class: "tag warning", {Gov::GateNotSet.get(l)} } },
                    }
                }
                match &global {
                    Some(policy) => rsx! { PolicyRules { lang: l, policy: policy.clone(), built_in: false } },
                    None => rsx! { p { {fill(Gov::GateNothingStored.get(l), &[("threshold", threshold(l, built_in.fail_on_severity.as_deref()))])} } },
                }
                if writes {
                    button { r#type: "button", onclick: move |_| on_edit.call(()), {Gov::GateEditGlobal.get(l)} }
                }
            }
            div { class: "card",
                h2 { {Text::GatePoliciesBuiltinTitle.get(l)} }
                p { class: "hint", {Gov::GateBuiltinExplain.get(l)} }
                PolicyRules { lang: l, policy: built_in.clone(), built_in: true }
            }
        }
    }
}

/// One switch of the form, its hint read with it.
#[component]
fn Switch(
    label: &'static str,
    hint: &'static str,
    checked: bool,
    on_change: EventHandler<bool>,
) -> Element {
    rsx! {
        label {
            input { r#type: "checkbox", checked, onchange: move |e| on_change.call(e.checked()) }
            " {label}"
            br {}
            small { "{hint}" }
        }
    }
}

/// The policy's form — a pure component, in the page's dialog. `candidates` (`repository:12`, name) are offered
/// for a new override; `None` for the global policy or an override, whose target is fixed.
#[component]
pub fn PolicyForm(
    lang: Lang,
    scope: String,
    draft: PolicyDraft,
    candidates: Option<Vec<(String, String)>>,
    /// The candidates are still being read.
    #[props(default)]
    loading: bool,
    error: Option<String>,
    saving: bool,
    on_save: EventHandler<(String, PolicyDraft)>,
    on_cancel: EventHandler<()>,
) -> Element {
    let l = lang;
    let mut current = use_signal(|| draft.clone());
    let mut chosen = use_signal(String::new);
    let set = move |change: fn(&mut PolicyDraft, bool)| {
        move |on: bool| {
            let mut next = current();
            change(&mut next, on);
            current.set(next);
        }
    };
    let submit = move |event: FormEvent| {
        event.prevent_default();
        on_save.call((chosen(), current()));
    };
    let note_long = current().note.trim().encode_utf16().count() > NOTE_MAX;
    rsx! {
        form { onsubmit: submit,
            h2 { {fill(Gov::GateDialogTitle.get(l), &[("scope", &scope)])} }
            if let Some(message) = &error { p { class: "error", role: "alert", "{message}" } }
            if let Some(options) = &candidates {
                label { {Text::GatePoliciesColTarget.get(l)}
                    select { value: "{chosen}", onchange: move |e| chosen.set(e.value()),
                        option { value: "", {Gov::GateChooseTarget.get(l)} }
                        for (value, name) in options.iter() {
                            option { key: "{value}", value: "{value}", "{name}" }
                        }
                    }
                }
                if loading {
                    p { role: "status", {Text::CommonLoading.get(l)} }
                } else if options.is_empty() {
                    p { class: "hint", {Gov::GateNoCandidate.get(l)} }
                }
            }
            label { {Gov::GateFailAt.get(l)}
                select { value: "{current().fail_on_severity}",
                    onchange: move |e| { let mut next = current(); next.fail_on_severity = e.value(); current.set(next); },
                    for value in THRESHOLDS {
                        option { key: "{value}", value, selected: current().fail_on_severity == value, {threshold(l, Some(value))} }
                    }
                }
                small { {Gov::GateThresholdHint.get(l)} }
            }
            Switch { label: Gov::GateFailKev.get(l), hint: Gov::GateFailKevHint.get(l), checked: current().fail_on_kev,
                on_change: set(|d, on| d.fail_on_kev = on) }
            Switch { label: Gov::GateFixableToggle.get(l), hint: Gov::GateFixableHint.get(l), checked: current().fixable_only,
                on_change: set(|d, on| d.fixable_only = on) }
            Switch { label: Gov::GateTriagedToggle.get(l), hint: Gov::GateTriagedHint.get(l), checked: current().include_triaged,
                on_change: set(|d, on| d.include_triaged = on) }
            Switch { label: Gov::GateAiToggle.get(l), hint: Gov::GateAiHint.get(l), checked: current().include_ai_review,
                on_change: set(|d, on| d.include_ai_review = on) }
            Switch { label: Gov::GatePluginsToggle.get(l), hint: Gov::GatePluginsHint.get(l), checked: current().include_plugins,
                on_change: set(|d, on| d.include_plugins = on) }
            Switch { label: Gov::GateCoverageToggle.get(l), hint: Gov::GateCoverageHint.get(l), checked: current().fail_on_uncovered_languages,
                on_change: set(|d, on| d.fail_on_uncovered_languages = on) }
            label { {Gov::GateNoteLabel.get(l)}
                textarea { rows: "2", value: "{current().note}", aria_invalid: if note_long { "true" } else { "false" },
                    oninput: move |e| { let mut next = current(); next.note = e.value(); current.set(next); } }
                if note_long { small { class: "error", {DraftError::NoteTooLong.text(l)} } }
            }
            div { class: "actions",
                button { r#type: "submit", disabled: saving || note_long, {Text::CommonSave.get(l)} }
                button { r#type: "button", onclick: move |_| on_cancel.call(()), {Text::CommonCancel.get(l)} }
            }
        }
    }
}

#[component]
pub fn GatePolicies() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let writes = session().is_some_and(|s| s.can_write_governance());
    let mut policies = use_api(move |api, token| async move { api.gate_policies(&token).await });
    let mut editing = use_signal(|| None::<(Editing, PolicyDraft)>);
    let mut removing = use_signal(|| None::<GatePolicyView>);
    let mut candidates = use_signal(|| None::<Vec<(String, String)>>);
    let mut form_error = use_signal(|| None::<String>);
    let mut saving = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    let mut notice = use_signal(|| None::<String>);
    let refused = move |what: Gov, failure: &ApiFailure| {
        format!("{} {}", what.get(l), failure_text(l, failure))
    };
    let loaded = policies.loaded();
    let global = loaded.as_ref().and_then(|r| {
        r.policies
            .iter()
            .find(|p| p.kind == PolicyKind::Global)
            .cloned()
    });
    let built_in = loaded.as_ref().map(|r| r.built_in.clone());
    // What a new override or the global form starts from: what applies now.
    let applying = global.clone().or_else(|| built_in.clone());

    let mut open = move |what: Editing, from: Option<GatePolicyView>| {
        let Some(from) = from else { return };
        form_error.set(None);
        notice.set(None);
        editing.set(Some((what, PolicyDraft::of(&from))));
    };

    // The targets that have no override yet, read when one is added: the screen is opened to read the rules far
    // more often than to add one, and two lists on every visit would be paid by everybody for the rarer gesture.
    let add = {
        let api = api.clone();
        let applying = applying.clone();
        move |_| {
            let taken: Vec<String> = policies
                .loaded()
                .map(|r| {
                    r.policies
                        .iter()
                        .filter_map(target_of)
                        .map(PolicyTarget::value)
                        .collect()
                })
                .unwrap_or_default();
            candidates.set(None);
            open(Editing::New, applying.clone());
            let api = api.clone();
            spawn(async move {
                let token = token();
                let (repositories, containers) =
                    (api.repositories(&token).await, api.containers(&token).await);
                let mut options = Vec::new();
                match (repositories, containers) {
                    (Ok(repositories), Ok(containers)) => {
                        options.extend(
                            repositories
                                .into_iter()
                                .map(|r| (PolicyTarget::Repository(r.id).value(), r.display_name)),
                        );
                        options.extend(
                            containers
                                .into_iter()
                                .map(|c| (PolicyTarget::Container(c.id).value(), c.reference)),
                        );
                    }
                    (Err(failure), _) | (_, Err(failure)) => {
                        form_error.set(Some(refused(Gov::GateErrorTargets, &failure)))
                    }
                }
                options.retain(|(value, _)| !taken.contains(value));
                candidates.set(Some(options));
            });
        }
    };

    let save = {
        let api = api.clone();
        move |(chosen, draft): (String, PolicyDraft)| {
            let Some((what, _)) = editing() else { return };
            let (target, request) = match prepared(&what, &chosen, &draft) {
                Ok(ready) => ready,
                Err(why) => {
                    form_error.set(Some(why.text(l)));
                    return;
                }
            };
            saving.set(true);
            let api = api.clone();
            spawn(async move {
                let result = api.save_gate_policy(&token(), target, &request).await;
                saving.set(false);
                match result {
                    Ok(stored) => {
                        let scope = match target {
                            PolicyTarget::Global => Gov::GateScopeGlobal.get(l).to_owned(),
                            _ => target_name(l, &stored),
                        };
                        editing.set(None);
                        form_error.set(None);
                        error.set(None);
                        notice.set(Some(fill(
                            Gov::GateSaved.get(l),
                            &[("scope", &scope), ("n", &stored.version.to_string())],
                        )));
                        policies.restart();
                    }
                    Err(failure) => form_error.set(Some(refused(Gov::GateErrorRefused, &failure))),
                }
            });
        }
    };

    let remove = {
        let api = api.clone();
        move |()| {
            let Some(policy) = removing() else { return };
            removing.set(None);
            let Some(target) = target_of(&policy) else {
                return;
            };
            let api = api.clone();
            spawn(async move {
                match api.remove_gate_policy(&token(), target).await {
                    Ok(()) => {
                        error.set(None);
                        notice.set(Some(fill(
                            Gov::GateRemoved.get(l),
                            &[("name", &target_name(l, &policy))],
                        )));
                        policies.restart();
                    }
                    Err(failure) => {
                        notice.set(None);
                        error.set(Some(refused(Gov::GateErrorRemove, &failure)));
                    }
                }
            });
        }
    };

    let act = move |action: PolicyAction| match action {
        PolicyAction::Edit(policy) => open(Editing::Override(policy.clone()), Some(policy)),
        PolicyAction::Remove(policy) => removing.set(Some(policy)),
    };

    rsx! {
        section {
            div { class: "page-head",
                div {
                    h1 { {Text::GatePoliciesTitle.get(l)} }
                    p { class: "subtitle", {Text::GatePoliciesSubtitle.get(l)} }
                }
                if writes && loaded.is_some() {
                    button { r#type: "button", onclick: add, {Gov::GateAddOverride.get(l)} }
                }
            }
            if !writes { p { class: "hint", {Gov::GateReadOnly.get(l)} } }
            if let Some(message) = error() { p { class: "error", role: "alert", "{message}" } }
            if let Some(message) = notice() { p { class: "ok", role: "status", "{message}" } }
            {Loaded::of(l, policies).lead(Text::GatePoliciesErrorLoad.get(l)).show(|response| {
                    let global = response.policies.iter().find(|p| p.kind == PolicyKind::Global).cloned();
                    let overrides: Vec<GatePolicyView> = response.policies.iter().filter(|p| target_of(p).is_some()).cloned().collect();
                    let from = global.clone().unwrap_or_else(|| response.built_in.clone());
                    rsx! {
                        GlobalCards { lang: l, global, built_in: response.built_in.clone(), writes,
                            on_edit: move |()| open(Editing::Global, Some(from.clone())) }
                        h2 { {Text::GatePoliciesRepoOverride.get(l)} }
                        p { class: "hint", {Gov::GateOverridesExplain.get(l)} }
                        if overrides.is_empty() {
                            p { class: "empty", {Text::GatePoliciesNoOverrides.get(l)} }
                        } else {
                            PolicyTable { lang: l, rows: overrides, on_action: writes.then_some(EventHandler::new(act)) }
                        }
                    }
                })}
            if let Some((what, draft)) = editing() {
                Dialog { label: fill(Gov::GateDialogTitle.get(l), &[("scope", &what.scope(l))]), on_cancel: move |()| editing.set(None),
                    PolicyForm { lang: l, scope: what.scope(l), draft,
                        candidates: (what == Editing::New).then(|| candidates().unwrap_or_default()),
                        loading: what == Editing::New && candidates().is_none(),
                        error: form_error(), saving: saving(), on_save: save, on_cancel: move |()| editing.set(None) }
                }
            }
            if let Some(policy) = removing() {
                Confirm { lang: l,
                    question: fill(Gov::GateRemoveQuestion.get(l), &[("name", &target_name(l, &policy))]),
                    consequence: Gov::GateRemoveConsequence.get(l).to_owned(),
                    action: Gov::GateRemoveAction.get(l).to_owned(),
                    on_confirm: remove, on_cancel: move |()| removing.set(None) }
            }
        }
    }
}
