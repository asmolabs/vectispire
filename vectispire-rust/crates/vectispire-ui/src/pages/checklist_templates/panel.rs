//! The version open under the list: its facts, then its sheet, its layout, its items, its pairing and the acts
//! on it, each a component owning its own state.
//!
//! Until 2.0.0-rc.1 all of it was one component of five hundred lines and twenty signals (RC 1 review, A-13): a
//! change to the pairing's two selects re-read the layout's whole form, and every reset had to be listed by hand
//! in one closure. The panel is now mounted once per opening — the page keys it — so a version opened again
//! starts from nothing without a reset to forget.
//!
//! **Folded where it is long** (RC 1 review, E-10): the sheet and the layout are open while the layout is to be
//! confirmed and folded once it is, the items stay open, the pairing opens when there is a previous version to
//! pair with. A page of 3,700 px had the acts at its very bottom.

use super::{
    Act, LayoutDraft, Shown, Write, column_words, evidence_changes, header_words, plural,
    rule_changes, template_refusal,
};
use super::{ItemsTable, PairingTable, RuleEditor, SheetGrid, VersionFacts};
use crate::api::Api;
use crate::i18n::checklists::Words;
use crate::i18n::{Lang, fill};
use crate::pages::{Fold, Loaded, LoadedValue, failure_text, use_api_when};
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;
use serde_json::Value;
use std::collections::BTreeMap;
use vectispire_contracts::checklists::answers::TemplateVersionStatus;
use vectispire_contracts::checklists::layout::{Column, HeaderField};
use vectispire_contracts::checklists::template::{
    DeriveRequest, EvidenceRequest, PairsRequest, RulesRequest,
};
use vectispire_contracts::checklists::views::{
    ItemPair, PairingChange, Preview, VersionSummary, VersionView,
};
use vectispire_contracts::settings::{Catalogue, Setting};

/// The version `open`: read, shown and written. `on_adopt` hands the page a version a write produced (the
/// same one at a new revision, or another) with what to say; `on_reload` opens this one again from nothing.
#[component]
pub(super) fn VersionPanel(
    lang: Lang,
    open: Shown,
    writes: bool,
    on_adopt: EventHandler<(VersionView, String)>,
    on_reload: EventHandler<()>,
) -> Element {
    let l = lang;
    let session = use_session();
    let api = use_context::<Api>();
    let me = session().map(|s| s.user.username).unwrap_or_default();
    let sheet = use_signal(|| None::<String>);
    let mut draft = use_signal(|| None::<LayoutDraft>);
    let evidence_edits = use_signal(BTreeMap::<String, super::EvidenceEdit>::new);
    let rule_edits = use_signal(BTreeMap::<String, Option<Value>>::new);
    let editing_rule = use_signal(|| None::<String>);
    let busy = use_signal(|| false);
    let mut refusal = use_signal(|| None::<(String, bool)>);
    let mut four_eyes = use_signal(|| None::<bool>);

    let shown = open.clone();
    let version = use_api_when(move |api, token| {
        let open = shown.clone();
        Some(async move {
            api.checklist_version(&token, &open.slug, open.ordinal)
                .await
        })
    });
    let shown = open.clone();
    let preview = use_api_when(move |api, token| {
        let sheet = sheet();
        let open = shown.clone();
        Some(async move {
            api.checklist_preview(&token, &open.slug, open.ordinal, sheet.as_deref())
                .await
        })
    });
    // Whether four-eyes holds decides if an author may publish: read from the settings, for a writer only.
    use_effect({
        let api = api.clone();
        move || {
            if !session().is_some_and(|s| s.can_write_governance()) {
                return;
            }
            let api = api.clone();
            let token = Bearer::of(&session());
            spawn(async move {
                let value = api.settings(&token).await.ok().and_then(|c: Catalogue| {
                    c.settings
                        .into_iter()
                        .find(|s| s.key == Setting::TriageFourEyesRequired)
                        .and_then(|s| s.value)
                });
                four_eyes.set(value.map(|v| v == "true"));
            });
        }
    });
    use_effect(move || {
        if let Some(p) = preview.loaded()
            && draft.peek().is_none()
        {
            draft.set(Some(LayoutDraft::of(&p)));
        }
    });

    let summary: Option<VersionSummary> = preview.loaded().map(|p| p.version);
    let authors = summary
        .as_ref()
        .map(|v| v.draft_authors.clone())
        .unwrap_or_default();
    let wrote = authors
        .iter()
        .any(|a| a.trim().eq_ignore_ascii_case(me.trim()));
    let publish_blocked = wrote && four_eyes() != Some(false);

    let write: EventHandler<(Act, Write)> = use_callback(move |(act, call): (Act, Write)| {
        let api = api.clone();
        let token = Bearer::of(&session());
        let open = open.clone();
        // The revision shown and its authors, as read now: a write names the revision the reader saw.
        let summary = preview.loaded().map(|p| p.version);
        let revision = summary.as_ref().map_or(0, |v| v.revision);
        let authors = summary.map(|v| v.draft_authors).unwrap_or_default();
        let mut busy = busy;
        busy.set(true);
        spawn(async move {
            let result = match &call {
                Write::Layout(form) => {
                    api.confirm_layout(&token, &open.slug, open.ordinal, revision, form)
                        .await
                }
                Write::Pairs(pairs) => {
                    api.pair_items(&token, &open.slug, open.ordinal, revision, pairs)
                        .await
                }
                Write::Evidence(lines) => {
                    api.set_evidence(&token, &open.slug, open.ordinal, revision, lines)
                        .await
                }
                Write::Rules(lines) => {
                    api.bind_rules(&token, &open.slug, open.ordinal, revision, lines)
                        .await
                }
                Write::Derive(request) => {
                    api.derive_version(&token, &open.slug, open.ordinal, request)
                        .await
                }
                Write::Publish => {
                    api.publish_version(&token, &open.slug, open.ordinal, revision)
                        .await
                }
                Write::Retire => api.retire_version(&token, &open.slug, open.ordinal).await,
            };
            busy.set(false);
            match result {
                Ok(view) => {
                    let said = call.notice(l, &view, open.ordinal);
                    on_adopt.call((view, said));
                }
                Err(refused) => refusal.set(Some(
                    template_refusal(l, &refused, act, revision, &authors)
                        .unwrap_or_else(|| (failure_text(l, &refused.failure), false)),
                )),
            }
        });
    });

    Loaded::asked(l, version).lead(Words::TErrorPreview.get(l)).show(|view| {
        Loaded::asked(l, preview).lead(Words::TErrorPreview.get(l)).show(|preview| {
            let summary = preview.version.clone();
            let editable = writes && summary.status.is(TemplateVersionStatus::Draft);
            let items_editable = editable && summary.has_layout;
            let layout_title = if summary.has_layout {
                Words::TLayoutConfirmedTitle
            } else {
                Words::TLayoutProposedTitle
            };
            rsx! {
                section { class: "version-panel",
                    h2 { {fill(Words::TPanelTitle.get(l), &[("slug", &view.template_slug), ("ordinal", &summary.ordinal.to_string())])} }
                    VersionFacts { lang: l, version: summary.clone() }
                    if let Some((text, reload)) = refusal() {
                        div { class: "error", role: "alert", p { "{text}" }
                            if reload { button { r#type: "button", onclick: move |_| on_reload.call(()), {Words::TReloadBtn.get(l)} } } }
                    }
                    Fold { title: Words::TSheetTitle.get(l).to_owned(), open: !summary.has_layout,
                        SheetSection { lang: l, preview: preview.clone(), sheet, draft }
                    }
                    Fold { title: layout_title.get(l).to_owned(), open: !summary.has_layout,
                        LayoutSection { lang: l, preview: preview.clone(), draft, editable, busy: busy(), write }
                    }
                    Fold { title: fill(Words::TItemsTitle.get(l), &[("count", &view.items.len().to_string())]), open: true,
                        ItemsSection { lang: l, view: view.clone(), draft_status: summary.status.is(TemplateVersionStatus::Draft),
                            editable: items_editable, busy: busy(), evidence_edits, rule_edits, editing_rule, write }
                    }
                    Fold { title: Words::TPairingTitle.get(l).to_owned(), open: summary.previous_ordinal.is_some(),
                        PairingSection { lang: l, view: view.clone(), preview: preview.clone(), editable, busy: busy(), write }
                    }
                    if writes {
                        VersionActs { lang: l, summary: summary.clone(), busy: busy(), publish_blocked, write }
                    }
                }
            }
        })
    })
}

/// The sheet drawn as text, with the item rows and header cells the layout names marked; another sheet of
/// the workbook chosen.
#[component]
fn SheetSection(
    lang: Lang,
    preview: Preview,
    sheet: Signal<Option<String>>,
    draft: Signal<Option<LayoutDraft>>,
) -> Element {
    let l = lang;
    let layout_draft = draft().unwrap_or_else(|| LayoutDraft::of(&preview));
    rsx! {
        label { {Words::TFieldSheet.get(l)}
            select { onchange: move |e: FormEvent| {
                    let chosen = e.value();
                    if let Some(mut d) = draft() { d.sheet.clone_from(&chosen); draft.set(Some(d)); }
                    sheet.set(Some(chosen));
                },
                for name in preview.sheets.clone() { option { value: "{name}", selected: name == preview.sheet, "{name}" } }
            }
        }
        if let Some(row) = preview.proposal.column_header_row {
            p { class: "muted", {fill(Words::TColumnHeaderRow.get(l), &[("row", &row.to_string())])} }
        }
        p { class: "muted", {Words::TGridLegend.get(l)} }
        if preview.truncated { p { class: "warning", {Words::TCellsTruncated.get(l)} } }
        SheetGrid { lang: l, cells: preview.cells.clone(), draft: layout_draft }
    }
}

/// The layout — columns, item rows, header cells, answer words — as proposed or confirmed, and its
/// confirmation once the form's own checks pass.
#[component]
fn LayoutSection(
    lang: Lang,
    preview: Preview,
    draft: Signal<Option<LayoutDraft>>,
    editable: bool,
    busy: bool,
    write: EventHandler<(Act, Write)>,
) -> Element {
    let l = lang;
    let layout_draft = draft().unwrap_or_else(|| LayoutDraft::of(&preview));
    let problem = layout_draft.problem();
    let has_layout = preview.version.has_layout;
    rsx! {
        if editable {
            crate::pages::Explained { lang: l, class: "muted", text: Words::TLayoutExplain.get(l).to_owned() }
        }
        fieldset { disabled: !editable,
            for column in Column::ALL {
                label { key: "{column.wire_name()}", {column_words(*column).get(l)} if column.required() { " *" }
                    input { size: "3", value: layout_draft.columns.get(column).cloned().unwrap_or_default(),
                        oninput: move |e| { if let Some(mut d) = draft() { d.columns.insert(*column, e.value()); draft.set(Some(d)); } } } }
            }
            label { {Words::TFirstRow.get(l)}
                input { r#type: "number", min: "1", value: "{layout_draft.first_item_row}",
                    oninput: move |e| { if let Some(mut d) = draft() { d.first_item_row = e.value(); draft.set(Some(d)); } } } }
            label { {Words::TLastRow.get(l)}
                input { r#type: "number", min: "1", value: "{layout_draft.last_item_row}",
                    oninput: move |e| { if let Some(mut d) = draft() { d.last_item_row = e.value(); draft.set(Some(d)); } } } }
            h4 { {Words::THeaderTitle.get(l)} }
            p { class: "muted", {Words::THeaderExplain.get(l)} }
            for field in HeaderField::ALL {
                {
                    let (label_cell, value_cell) = layout_draft.header.get(field).cloned().unwrap_or_default();
                    rsx! {
                        div { key: "{field.wire_name()}", class: "header-entry",
                            strong { {header_words(*field).get(l)} }
                            label { {Words::THeaderLabelCell.get(l)}
                                input { size: "6", value: "{label_cell}", oninput: move |e| { if let Some(mut d) = draft() { d.header.entry(*field).or_default().0 = e.value(); draft.set(Some(d)); } } } }
                            label { {Words::THeaderValueCell.get(l)}
                                input { size: "6", value: "{value_cell}", oninput: move |e| { if let Some(mut d) = draft() { d.header.entry(*field).or_default().1 = e.value(); draft.set(Some(d)); } } } }
                        }
                    }
                }
            }
            h4 { {Words::TWordsTitle.get(l)} }
            p { class: "muted", {Words::TWordsExplain.get(l)} }
            if preview.proposal.answer_values.is_empty() {
                p { class: "muted", {Words::TWordsNone.get(l)} }
            } else {
                p { {Words::TWordsOffered.get(l)} " " {preview.proposal.answer_values.join(" · ")} }
            }
            label { {Words::TWordYes.get(l)} input { value: "{layout_draft.yes}", oninput: move |e| { if let Some(mut d) = draft() { d.yes = e.value(); draft.set(Some(d)); } } } }
            label { {Words::TWordNo.get(l)} input { value: "{layout_draft.no}", oninput: move |e| { if let Some(mut d) = draft() { d.no = e.value(); draft.set(Some(d)); } } } }
            label { input { r#type: "checkbox", checked: layout_draft.offers_not_applicable,
                onchange: move |e| { if let Some(mut d) = draft() { d.offers_not_applicable = e.checked(); draft.set(Some(d)); } } }
                {Words::TWordOffersNa.get(l)} }
            if layout_draft.offers_not_applicable {
                label { {Words::TWordNa.get(l)} input { value: "{layout_draft.not_applicable}", oninput: move |e| { if let Some(mut d) = draft() { d.not_applicable = e.value(); draft.set(Some(d)); } } } }
                small { class: "muted", {Words::TWordNaHint.get(l)} }
            }
        }
        if editable {
            if let Some(problem) = problem { p { class: "error", role: "status", {problem.words().get(l)} } }
            if has_layout { p { class: "muted", {Words::TConfirmClearsPairs.get(l)} } }
            button { r#type: "button", disabled: busy || problem.is_some(),
                onclick: {
                    let form = layout_draft.form();
                    move |_| write.call((Act::Edit, Write::Layout(form.clone())))
                },
                {Words::TConfirmLayoutBtn.get(l)} }
        }
    }
}

/// The items with the proof each asks and the rule that measures it; the rule of one edited in place; the
/// evidence and the rules changed, saved each in one write.
#[component]
#[allow(clippy::too_many_arguments)]
fn ItemsSection(
    lang: Lang,
    view: VersionView,
    draft_status: bool,
    editable: bool,
    busy: bool,
    evidence_edits: Signal<BTreeMap<String, super::EvidenceEdit>>,
    rule_edits: Signal<BTreeMap<String, Option<Value>>>,
    editing_rule: Signal<Option<String>>,
    write: EventHandler<(Act, Write)>,
) -> Element {
    let l = lang;
    let evidence = evidence_changes(&view.items, &evidence_edits());
    let rules = rule_changes(&view.items, &rule_edits());
    let editing =
        editing_rule().and_then(|key| view.items.iter().find(|i| i.item_key == key).cloned());
    rsx! {
        if editable {
            crate::pages::Explained { lang: l, class: "muted", text: Words::TEvidenceExplain.get(l).to_owned() }
        } else if draft_status {
            p { class: "muted", {Words::TRulesReadOnly.get(l)} }
        }
        ItemsTable { lang: l, items: view.items.clone(), editable,
            evidence_edits: evidence_edits(), rule_edits: rule_edits(),
            on_evidence: move |(key, edit): (String, super::EvidenceEdit)| { evidence_edits.write().insert(key, edit); },
            on_edit_rule: move |key: String| editing_rule.set(Some(key)) }
        if let Some(item) = editing {
            RuleEditor { key: "{item.item_key}", lang: l,
                rule: if rule_edits().contains_key(&item.item_key) { rule_edits().get(&item.item_key).cloned().flatten() } else { item.bound_rule.clone() },
                item: item.clone(),
                on_keep: {
                    let key = item.item_key.clone();
                    move |rule: Option<Value>| { rule_edits.write().insert(key.clone(), rule); editing_rule.set(None); }
                },
                on_cancel: move |()| editing_rule.set(None) }
        }
        if editable {
            match &evidence {
                Err(_) => rsx! { p { class: "error", role: "status", {fill(Words::TProblemEvidenceMonths.get(l), &[("min", "1"), ("max", "120")])} } },
                Ok(lines) if !lines.is_empty() => {
                    let lines = lines.clone();
                    rsx! { button { r#type: "button", disabled: busy,
                        onclick: move |_| write.call((Act::Edit, Write::Evidence(EvidenceRequest { items: Some(lines.iter().cloned().map(Some).collect()) }))),
                        {plural(lines.len(), Words::TSaveEvidenceBtnOne, Words::TSaveEvidenceBtnOther, l)} } }
                }
                Ok(_) => rsx! {},
            }
            if !rules.is_empty() {
                button { r#type: "button", disabled: busy,
                    onclick: {
                        let rules = rules.clone();
                        move |_| write.call((Act::Edit, Write::Rules(RulesRequest { items: Some(rules.iter().cloned().map(Some).collect()) })))
                    },
                    {fill(Words::TSaveRulesBtn.get(l), &[("count", &rules.len().to_string())])} }
            }
        }
    }
}

/// The pairing with the previous version — made by hand where the reader could not match an item, and undone.
#[component]
fn PairingSection(
    lang: Lang,
    view: VersionView,
    preview: Preview,
    editable: bool,
    busy: bool,
    write: EventHandler<(Act, Write)>,
) -> Element {
    let l = lang;
    let mut pair_added = use_signal(String::new);
    let mut pair_removed = use_signal(String::new);
    let of_change = |change: &str| -> Vec<PairingChange> {
        preview
            .pairing
            .iter()
            .filter(|p| p.change == change)
            .cloned()
            .collect()
    };
    let (added, removed) = (of_change("added"), of_change("removed"));
    rsx! {
        PairingTable { lang: l, pairing: preview.pairing.clone(), previous: preview.version.previous_ordinal, editable,
            on_unpair: {
                let pairs = view.pairs.clone();
                move |key: String| {
                    let kept: Vec<Option<ItemPair>> = pairs.iter().filter(|p| p.added.as_deref() != Some(key.as_str())).cloned().map(Some).collect();
                    write.call((Act::Edit, Write::Pairs(PairsRequest { pairs: Some(kept) })));
                }
            } }
        if editable && !added.is_empty() && !removed.is_empty() {
            p { class: "muted", {Words::TPairExplain.get(l)} }
            label { {Words::TPairAdded.get(l)}
                select { onchange: move |e| pair_added.set(e.value()),
                    option { value: "", "—" }
                    for pair in added.clone() { if let Some(key) = pair.read_key.clone() { option { value: "{key}", {format!("{} — {}", pair.row.unwrap_or_default(), pair.control.clone().unwrap_or_default())} } } }
                } }
            label { {Words::TPairRemoved.get(l)}
                select { onchange: move |e| pair_removed.set(e.value()),
                    option { value: "", "—" }
                    for pair in removed.clone() { if let Some(key) = pair.previous_key.clone() { option { value: "{key}", {format!("{} — {}", pair.previous_row.unwrap_or_default(), pair.previous_control.clone().unwrap_or_default())} } } }
                } }
            button { r#type: "button", disabled: busy || pair_added().is_empty() || pair_removed().is_empty(),
                onclick: {
                    let pairs = view.pairs.clone();
                    move |_| {
                        let mut all: Vec<Option<ItemPair>> = pairs.iter().cloned().map(Some).collect();
                        all.push(Some(ItemPair { added: Some(pair_added()), removed: Some(pair_removed()) }));
                        write.call((Act::Edit, Write::Pairs(PairsRequest { pairs: Some(all) })));
                    }
                },
                {Words::TPairBtn.get(l)} }
        }
    }
}

/// What a writer may do with the version: publish or set aside a draft, derive from or retire a published
/// one — the irreversible ones confirmed in a dialog first.
#[component]
fn VersionActs(
    lang: Lang,
    summary: VersionSummary,
    busy: bool,
    publish_blocked: bool,
    write: EventHandler<(Act, Write)>,
) -> Element {
    let l = lang;
    let mut derive_label = use_signal(String::new);
    let mut confirming = use_signal(|| None::<Act>);
    // The confirmation stays open, its button disabled, while its write is under way, and closes once it is
    // answered — refused or not.
    let mut was_busy = use_signal(|| false);
    use_effect(use_reactive!(|busy| {
        if !busy && *was_busy.peek() {
            confirming.set(None);
        }
        was_busy.set(busy);
    }));
    let revision = summary.revision;
    rsx! {
        div { class: "acts",
            match summary.status.as_str() {
                "draft" => rsx! {
                    crate::pages::Explained { lang: l, class: "muted", text: Words::TPublishExplain.get(l).to_owned() }
                    if !summary.has_layout { p { class: "muted", {Words::TPublishNeedsLayout.get(l)} } }
                    if publish_blocked { p { class: "warning", {Words::TPublishFourEyes.get(l)} } }
                    button { r#type: "button", disabled: busy || !summary.has_layout || publish_blocked,
                        onclick: move |_| confirming.set(Some(Act::Publish)),
                        {fill(Words::TPublishBtn.get(l), &[("revision", &revision.to_string())])} }
                    button { r#type: "button", class: "danger", disabled: busy, onclick: move |_| confirming.set(Some(Act::Retire)), {Words::TSetAsideBtn.get(l)} }
                },
                "published" => rsx! {
                    p { class: "muted", {Words::TDeriveExplain.get(l)} }
                    label { {Words::TDeriveLabel.get(l)} input { value: "{derive_label}", oninput: move |e| derive_label.set(e.value()) } }
                    button { r#type: "button", disabled: busy,
                        onclick: move |_| write.call((Act::Edit, Write::Derive(DeriveRequest { label: Some(derive_label()).filter(|v| !v.trim().is_empty()) }))),
                        {Words::TDeriveBtn.get(l)} }
                    button { r#type: "button", class: "danger", disabled: busy, onclick: move |_| confirming.set(Some(Act::Retire)), {Words::TRetireBtn.get(l)} }
                },
                _ => rsx! {},
            }
            if let Some(act) = confirming() {
                crate::pages::Dialog { on_cancel: move |()| confirming.set(None),
                    p { {match (act, summary.status.as_str()) {
                        (Act::Publish, _) => fill(Words::TConfirmPublish.get(l), &[("revision", &revision.to_string())]),
                        (_, "draft") => Words::TConfirmSetAside.get(l).to_owned(),
                        _ => Words::TConfirmRetire.get(l).to_owned(),
                    }} }
                    button { r#type: "button", class: "danger", disabled: busy,
                        onclick: move |_| write.call((act, if act == Act::Publish { Write::Publish } else { Write::Retire })),
                        {match act { Act::Publish => fill(Words::TPublishBtn.get(l), &[("revision", &revision.to_string())]), _ if summary.status.is(TemplateVersionStatus::Draft) => Words::TSetAsideBtn.get(l).to_owned(), _ => Words::TRetireBtn.get(l).to_owned() }} }
                    button { r#type: "button", onclick: move |_| confirming.set(None), {Words::CommonCancel.get(l)} }
                }
            }
        }
    }
}
