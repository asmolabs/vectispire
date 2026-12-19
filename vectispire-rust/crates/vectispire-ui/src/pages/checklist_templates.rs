//! `/checklist-templates` — the organisation's checklists, imported from its own workbooks (decision 0032).
//!
//! **Never published in one step.** A workbook becomes a draft; the reader's proposal is shown on the
//! sheet's own cells, a security lead confirms or corrects each column letter, the item rows, the header
//! cells and the template's answer words; says what proof each line asks for and which rule measures it;
//! pairs the items with the previous version; then publishes — naming the revision shown, so an edit
//! made meanwhile refuses the publication rather than publishing something nobody here read.
//!
//! Governance readers read; a security lead (`Role::can_write_governance`) is offered every write. A
//! refusal is explained by its `code` in the reader's language, with the remedy it asks for.
//!
//! **A rule is edited as the JSON the route reads**, and read in the browser by the domain's own
//! `Rule::parse` — the server's reader, its sentences and its order — where Angular drew a form per kind
//! and repeated the server's checks in TypeScript.

mod editor;
mod rules;
mod versions;

pub use editor::{
    EvidenceEdit, ItemsTable, LayoutDraft, LayoutProblem, SheetGrid, evidence_changes,
};
pub use rules::{RuleEditor, RuleReading, read_rule, rule_changes, skeleton};
pub use versions::{PairingTable, TemplateTable, VersionFacts};

use super::admin::Dialog;
use super::failure_text;
use super::{Loaded, LoadedValue, use_api, use_api_when};
use crate::api::{Api, PACKAGE_LIMIT, PickedFile, Refused, WORKBOOK_LIMIT};
use crate::app::use_lang;
use crate::i18n::checklists::Words;
use crate::i18n::{Lang, fill};
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;
use serde_json::Value;
use std::collections::BTreeMap;
use vectispire_contracts::checklists::answers::TemplateVersionStatus;
use vectispire_contracts::checklists::items::EvidenceKind;
use vectispire_contracts::checklists::layout::{Column, HeaderField};
use vectispire_contracts::checklists::rule::Kind;
use vectispire_contracts::checklists::template::{
    DeriveRequest, EvidenceRequest, PairsRequest, RulesRequest, Slug,
};
use vectispire_contracts::checklists::views::{
    ItemPair, LayoutForm, PairingChange, VersionSummary, VersionView,
};
use vectispire_contracts::checklists::{Cause, UnrenderableCell};
use vectispire_contracts::settings::{Catalogue, Setting};
use vectispire_kernel::lenient::Lenient;

/// A version's status in words; one this interface does not know is shown as sent.
#[must_use]
pub fn status_words(lang: Lang, status: &Lenient<TemplateVersionStatus>) -> String {
    match status.known() {
        Some(TemplateVersionStatus::Draft) => Words::TStatusDraft.get(lang).to_owned(),
        Some(TemplateVersionStatus::Published) => Words::TStatusPublished.get(lang).to_owned(),
        Some(TemplateVersionStatus::Retired) => Words::TStatusRetired.get(lang).to_owned(),
        None => status.to_string(),
    }
}

pub(super) const fn column_words(column: Column) -> Words {
    match column {
        Column::Id => Words::TColumnId,
        Column::Domain => Words::TColumnDomain,
        Column::Objective => Words::TColumnObjective,
        Column::Control => Words::TColumnControl,
        Column::Contact => Words::TColumnContact,
        Column::Kpi => Words::TColumnKpi,
        Column::Answer => Words::TColumnAnswer,
        Column::Comment => Words::TColumnComment,
    }
}

pub(super) const fn header_words(field: HeaderField) -> Words {
    match field {
        HeaderField::Date => Words::THeaderDate,
        HeaderField::Product => Words::THeaderProduct,
        HeaderField::Author => Words::THeaderAuthor,
    }
}

#[must_use]
pub(super) const fn evidence_kind_words(kind: EvidenceKind) -> Words {
    match kind {
        EvidenceKind::None => Words::TEvidenceKindNone,
        EvidenceKind::LinkOrFile => Words::TEvidenceKindLinkOrFile,
        EvidenceKind::File => Words::TEvidenceKindFile,
    }
}

#[must_use]
pub(crate) const fn rule_kind_words(kind: Kind) -> Words {
    match kind {
        Kind::DependencyAnalysis => Words::RKindDependencyAnalysis,
        Kind::FindingsThreshold => Words::RKindFindingsThreshold,
        Kind::CoverageThreshold => Words::RKindCoverageThreshold,
        Kind::TestSuitePassed => Words::RKindTestSuitePassed,
        Kind::ComponentVersions => Words::RKindComponentVersions,
        Kind::ComponentPresent => Words::RKindComponentPresent,
        Kind::ChangeReview => Words::RKindChangeReview,
    }
}

pub(super) fn change_words(lang: Lang, change: &str) -> String {
    match change {
        "unchanged" => Words::TChangeUnchanged.get(lang).to_owned(),
        "changed" => Words::TChangeChanged.get(lang).to_owned(),
        "added" => Words::TChangeAdded.get(lang).to_owned(),
        "removed" => Words::TChangeRemoved.get(lang).to_owned(),
        other => other.to_owned(),
    }
}

/// The cells a sign-off cannot write, in words: each the master of a shared formula or an array's.
#[must_use]
pub fn cells_words(lang: Lang, cells: &[UnrenderableCell]) -> String {
    cells
        .iter()
        .map(|cell| {
            let template = if cell.kind == "array" {
                Words::CellArray
            } else {
                Words::CellShared
            };
            fill(
                template.get(lang),
                &[("cell", &cell.cell), ("range", &cell.range)],
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// One or many, as the catalogue words a count.
pub(crate) fn plural(count: usize, one: Words, other: Words, lang: Lang) -> String {
    fill(
        if count == 1 { one } else { other }.get(lang),
        &[("count", &count.to_string())],
    )
}

/// Which act a refusal answered: under four-eyes, the second person makes a different one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    Publish,
    Retire,
    Edit,
}

/// A template write refused, explained: the sentence in the reader's language, and whether reading the
/// version again is the remedy. `None` for a failure that names no checklist cause — shown in the
/// server's words.
#[must_use]
pub fn template_refusal(
    lang: Lang,
    refused: &Refused,
    act: Act,
    revision: i64,
    authors: &[String],
) -> Option<(String, bool)> {
    let values = [
        ("revision", revision.to_string()),
        ("authors", authors.join(", ")),
    ];
    let filled = |words: Words| {
        fill(
            words.get(lang),
            &values
                .iter()
                .map(|(k, v)| (*k, v.as_str()))
                .collect::<Vec<_>>(),
        )
    };
    Some(match refused.cause? {
        Cause::TemplateChanged => (filled(Words::TRefusalChanged), true),
        Cause::TemplateNotDraft => (filled(Words::TRefusalNotDraft), true),
        Cause::TemplateNoLayout => (filled(Words::TRefusalNoLayout), true),
        Cause::TemplateHasDraft => (filled(Words::TRefusalHasDraft), true),
        Cause::TemplateNotPublished => (filled(Words::TRefusalNotPublished), true),
        Cause::TemplateRetired => (filled(Words::TRefusalRetired), true),
        Cause::TemplateNothingToPair => (filled(Words::TRefusalNothingToPair), false),
        Cause::TemplateUnrenderable if refused.cells.is_empty() => return None,
        Cause::TemplateUnrenderable => (
            fill(
                Words::TRefusalUnrenderable.get(lang),
                &[("cells", &cells_words(lang, &refused.cells))],
            ),
            false,
        ),
        Cause::FourEyes | Cause::ApproverNotIndependent => (
            filled(if act == Act::Retire {
                Words::TRefusalFourEyesRetire
            } else {
                Words::TRefusalFourEyesPublish
            }),
            false,
        ),
        _ => return None,
    })
}

fn refusal_text(
    lang: Lang,
    refused: &Refused,
    act: Act,
    revision: i64,
    authors: &[String],
) -> String {
    template_refusal(lang, refused, act, revision, authors)
        .map_or_else(|| failure_text(lang, &refused.failure), |(text, _)| text)
}

/// The version open below the list, and what a write needs of it.
#[derive(Debug, Clone, PartialEq)]
struct Shown {
    slug: String,
    ordinal: i64,
}

#[component]
pub fn ChecklistTemplates() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let writes = session().is_some_and(|s| s.can_write_governance());
    let me = session().map(|s| s.user.username).unwrap_or_default();
    let token = move || Bearer::of(&session());

    let templates = use_api(move |api, token| async move { api.checklist_templates(&token).await });
    let shown = use_signal(|| None::<Shown>);
    let mut sheet = use_signal(|| None::<String>);
    let notice = use_signal(|| None::<String>);
    let refusal = use_signal(|| None::<(String, bool)>);
    let mut slug = use_signal(String::new);
    let mut importing = use_signal(|| false);
    let mut name = use_signal(String::new);
    let mut label = use_signal(String::new);
    let mut workbook = use_signal(|| None::<PickedFile>);
    let mut import_error = use_signal(|| None::<String>);
    let mut package = use_signal(|| None::<PickedFile>);
    let mut package_error = use_signal(|| None::<String>);
    let mut draft = use_signal(|| None::<LayoutDraft>);
    let mut evidence_edits = use_signal(BTreeMap::<String, EvidenceEdit>::new);
    let mut rule_edits = use_signal(BTreeMap::<String, Option<Value>>::new);
    let mut editing_rule = use_signal(|| None::<String>);
    let mut pair_added = use_signal(String::new);
    let mut pair_removed = use_signal(String::new);
    let mut derive_label = use_signal(String::new);
    let mut confirming = use_signal(|| None::<Act>);
    let busy = use_signal(|| false);
    let mut four_eyes = use_signal(|| None::<bool>);

    let version = use_api_when(move |api, token| {
        shown().map(|open| async move {
            api.checklist_version(&token, &open.slug, open.ordinal)
                .await
        })
    });
    let preview = use_api_when(move |api, token| {
        let sheet = sheet();
        shown().map(|open| async move {
            api.checklist_preview(&token, &open.slug, open.ordinal, sheet.as_deref())
                .await
        })
    });
    use_effect({
        let api = api.clone();
        move || {
            if !session().is_some_and(|s| s.can_write_governance()) {
                return;
            }
            let api = api.clone();
            let token = token();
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

    let open_version = move |slug: String, ordinal: i64| {
        let (mut shown, mut sheet, mut draft) = (shown, sheet, draft);
        let (mut evidence_edits, mut rule_edits, mut editing_rule) =
            (evidence_edits, rule_edits, editing_rule);
        let (mut pair_added, mut pair_removed, mut confirming) =
            (pair_added, pair_removed, confirming);
        let (mut refusal, mut notice) = (refusal, notice);
        shown.set(Some(Shown { slug, ordinal }));
        sheet.set(None);
        draft.set(None);
        evidence_edits.set(BTreeMap::new());
        rule_edits.set(BTreeMap::new());
        editing_rule.set(None);
        pair_added.set(String::new());
        pair_removed.set(String::new());
        confirming.set(None);
        refusal.set(None);
        notice.set(None);
    };
    let adopt = move |view: &VersionView, said: String| {
        let (mut notice, mut templates) = (notice, templates);
        open_version(view.template_slug.clone(), view.version.ordinal);
        notice.set(Some(said));
        templates.restart();
    };

    let summary: Option<VersionSummary> = preview.loaded().map(|p| p.version);
    use_effect(move || {
        if let Some(p) = preview.loaded()
            && draft.peek().is_none()
        {
            draft.set(Some(LayoutDraft::of(&p)));
        }
    });
    let editable = writes
        && summary
            .as_ref()
            .is_some_and(|v| v.status.is(TemplateVersionStatus::Draft));
    let items_editable = editable && summary.as_ref().is_some_and(|v| v.has_layout);
    let authors = summary
        .as_ref()
        .map(|v| v.draft_authors.clone())
        .unwrap_or_default();
    let wrote = authors
        .iter()
        .any(|a| a.trim().eq_ignore_ascii_case(me.trim()));
    let publish_blocked = wrote && four_eyes() != Some(false);
    let revision = summary.as_ref().map_or(0, |v| v.revision);

    let write = {
        let api = api.clone();
        move |act: Act, call: Write| {
            let api = api.clone();
            let token = token();
            let Some(open) = shown() else { return };
            let authors = authors.clone();
            let (mut busy, mut confirming, mut refusal) = (busy, confirming, refusal);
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
                confirming.set(None);
                match result {
                    Ok(view) => {
                        let said = call.notice(l, &view, open.ordinal);
                        adopt(&view, said);
                    }
                    Err(refused) => refusal.set(Some(
                        template_refusal(l, &refused, act, revision, &authors)
                            .unwrap_or_else(|| (failure_text(l, &refused.failure), false)),
                    )),
                }
            });
        }
    };

    let read_workbook = move |event: FormEvent| {
        let picked = event.files().into_iter().next();
        import_error.set(None);
        workbook.set(None);
        spawn(async move {
            let Some(file) = picked else { return };
            let size = file.size();
            if size > WORKBOOK_LIMIT as u64 {
                import_error.set(Some(fill(
                    Words::FileTooLarge.get(l),
                    &[
                        ("name", &file.name()),
                        ("size", &size.to_string()),
                        ("limit", &WORKBOOK_LIMIT.to_string()),
                    ],
                )));
                return;
            }
            if let Ok(bytes) = file.read_bytes().await {
                workbook.set(Some(PickedFile {
                    name: file.name(),
                    media_type: file.content_type().unwrap_or_default(),
                    bytes: bytes.to_vec(),
                }));
            }
        });
    };
    let import = {
        let api = api.clone();
        move |event: FormEvent| {
            event.prevent_default();
            let Ok(parsed) = Slug::parse(&slug()) else {
                import_error.set(Some(Words::TSlugNewHint.get(l).to_owned()));
                return;
            };
            let Some(file) = workbook() else { return };
            let api = api.clone();
            let token = token();
            let mut busy = busy;
            busy.set(true);
            spawn(async move {
                let answer = api
                    .import_workbook(&token, parsed.as_str(), &name(), &label(), file.bytes)
                    .await;
                busy.set(false);
                match answer {
                    Ok(view) => {
                        workbook.set(None);
                        importing.set(false);
                        let said = fill(
                            Words::TImportedNotice.get(l),
                            &[
                                ("ordinal", &view.version.ordinal.to_string()),
                                ("slug", &view.template_slug),
                            ],
                        );
                        adopt(&view, said);
                    }
                    Err(refused) => {
                        import_error.set(Some(refusal_text(l, &refused, Act::Edit, 0, &[])))
                    }
                }
            });
        }
    };

    let read_package = move |event: FormEvent| {
        let picked = event.files().into_iter().next();
        package_error.set(None);
        package.set(None);
        spawn(async move {
            let Some(file) = picked else { return };
            let size = file.size();
            if size > PACKAGE_LIMIT as u64 {
                package_error.set(Some(fill(
                    Words::FileTooLarge.get(l),
                    &[
                        ("name", &file.name()),
                        ("size", &size.to_string()),
                        ("limit", &PACKAGE_LIMIT.to_string()),
                    ],
                )));
                return;
            }
            if let Ok(bytes) = file.read_bytes().await {
                package.set(Some(PickedFile {
                    name: file.name(),
                    media_type: file.content_type().unwrap_or_default(),
                    bytes: bytes.to_vec(),
                }));
            }
        });
    };
    let install = {
        let api = api.clone();
        move |event: FormEvent| {
            event.prevent_default();
            let Some(file) = package() else { return };
            let api = api.clone();
            let token = token();
            let mut busy = busy;
            busy.set(true);
            spawn(async move {
                let answer = api.install_package(&token, file.bytes).await;
                busy.set(false);
                match answer {
                    Ok(view) => {
                        package.set(None);
                        let measured = view.items.iter().filter(|i| i.bound_rule.is_some()).count();
                        let said = fill(
                            Words::TPackageInstalledNotice.get(l),
                            &[
                                ("ordinal", &view.version.ordinal.to_string()),
                                ("slug", &view.template_slug),
                                ("rules", &measured.to_string()),
                            ],
                        );
                        adopt(&view, said);
                    }
                    Err(refused) => {
                        package_error.set(Some(refusal_text(l, &refused, Act::Edit, 0, &[])))
                    }
                }
            });
        }
    };

    let list = Loaded::of(l, templates).lead(Words::TErrorLoad.get(l)).show(|list| {
        let known = list.iter().any(|t| t.slug == slug().trim());
        rsx! {
            h2 { class: "visually-hidden", {Words::TListTitle.get(l)} }
            TemplateTable { lang: l, templates: list.clone(), writes,
                on_open: move |(slug, ordinal): (String, i64)| open_version(slug, ordinal),
                on_new_version: move |chosen: String| { slug.set(chosen); import_error.set(None); importing.set(true); } }
            if writes && importing() {
                Dialog { label: Words::TImportTitle.get(l).to_owned(), class: "form-dialog", on_cancel: move |()| importing.set(false),
                form { class: "import stacked", onsubmit: import,
                    h2 { {Words::TImportTitle.get(l)} }
                    p { class: "muted", {Words::TImportExplain.get(l)} }
                    label { {Words::TFieldSlug.get(l)}
                        input { value: "{slug}", placeholder: Words::TSlugPlaceholder.get(l), oninput: move |e| slug.set(e.value()) } }
                    small { {if known { Words::TSlugExistingHint.get(l) } else { Words::TSlugNewHint.get(l) }} }
                    if !known {
                        label { {Words::TFieldName.get(l)} input { value: "{name}", oninput: move |e| name.set(e.value()) } }
                    }
                    label { {Words::TFieldLabel.get(l)}
                        input { value: "{label}", placeholder: Words::TLabelPlaceholder.get(l), oninput: move |e| label.set(e.value()) } }
                    label { {Words::TFieldFile.get(l)}
                        input { r#type: "file", accept: ".xlsx,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", onchange: read_workbook } }
                    small { {Words::TFileHint.get(l)} }
                    if let Some(error) = import_error() { p { class: "error", role: "alert", "{error}" } }
                    button { r#type: "submit", disabled: busy() || workbook().is_none() || slug().trim().is_empty(), {Words::TImportBtn.get(l)} }
                    button { r#type: "button", class: "secondary", onclick: move |_| importing.set(false), {crate::i18n::Text::CommonCancel.get(l)} }
                }
                }
                form { class: "import", onsubmit: install,
                    h2 { {Words::TPackageTitle.get(l)} }
                    p { class: "muted", {Words::TPackageExplain.get(l)} }
                    label { {Words::TPackageFile.get(l)}
                        input { r#type: "file", accept: ".json,application/json", onchange: read_package } }
                    if let Some(error) = package_error() { p { class: "error", role: "alert", "{error}" } }
                    button { r#type: "submit", disabled: busy() || package().is_none(), {Words::TPackageBtn.get(l)} }
                }
            }

        }
    });

    let panel = Loaded::asked(l, version).lead(Words::TErrorPreview.get(l)).show(|view| {
        Loaded::asked(l, preview).lead(Words::TErrorPreview.get(l)).show(|preview| {
            let view = view.clone();
            let preview = preview.clone();
            let layout_draft = draft().unwrap_or_else(|| LayoutDraft::of(&preview));
            let problem = layout_draft.problem();
            let evidence = evidence_changes(&view.items, &evidence_edits());
            let rules = rule_changes(&view.items, &rule_edits());
            let added: Vec<PairingChange> = preview
                .pairing
                .iter()
                .filter(|p| p.change == "added")
                .cloned()
                .collect();
            let removed: Vec<PairingChange> = preview
                .pairing
                .iter()
                .filter(|p| p.change == "removed")
                .cloned()
                .collect();
            let summary = preview.version.clone();
            let editing = editing_rule()
                .and_then(|key| view.items.iter().find(|i| i.item_key == key).cloned());
            rsx! {
                section { class: "version-panel",
                    h2 { {fill(Words::TPanelTitle.get(l), &[("slug", &view.template_slug), ("ordinal", &summary.ordinal.to_string())])} }
                    VersionFacts { lang: l, version: summary.clone() }
                    if let Some((text, reload)) = refusal() {
                        div { class: "error", role: "alert", p { "{text}" }
                            if reload { button { r#type: "button", onclick: move |_| { let open = shown(); if let Some(o) = open { open_version(o.slug, o.ordinal); } }, {Words::TReloadBtn.get(l)} } } }
                    }

                    h3 { {Words::TSheetTitle.get(l)} }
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
                    SheetGrid { lang: l, cells: preview.cells.clone(), draft: layout_draft.clone() }

                    h3 { {if summary.has_layout { Words::TLayoutConfirmedTitle.get(l) } else { Words::TLayoutProposedTitle.get(l) }} }
                    if editable {
                        p { class: "muted", {Words::TLayoutExplain.get(l)} }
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
                        if summary.has_layout { p { class: "muted", {Words::TConfirmClearsPairs.get(l)} } }
                        button { r#type: "button", disabled: busy() || problem.is_some(),
                            onclick: {
                                let write = write.clone();
                                let form = layout_draft.form();
                                move |_| write(Act::Edit, Write::Layout(form.clone()))
                            },
                            {Words::TConfirmLayoutBtn.get(l)} }
                    }

                    h3 { {fill(Words::TItemsTitle.get(l), &[("count", &view.items.len().to_string())])} }
                    if items_editable {
                        p { class: "muted", {Words::TEvidenceExplain.get(l)} }
                    } else if summary.status.is(TemplateVersionStatus::Draft) {
                        p { class: "muted", {Words::TRulesReadOnly.get(l)} }
                    }
                    ItemsTable { lang: l, items: view.items.clone(), editable: items_editable,
                        evidence_edits: evidence_edits(), rule_edits: rule_edits(),
                        on_evidence: move |(key, edit): (String, EvidenceEdit)| { evidence_edits.write().insert(key, edit); },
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
                    if items_editable {
                        match &evidence {
                            Err(_) => rsx! { p { class: "error", role: "status", {fill(Words::TProblemEvidenceMonths.get(l), &[("min", "1"), ("max", "120")])} } },
                            Ok(lines) if !lines.is_empty() => {
                                let lines = lines.clone();
                                let write = write.clone();
                                rsx! { button { r#type: "button", disabled: busy(),
                                    onclick: move |_| write(Act::Edit, Write::Evidence(EvidenceRequest { items: Some(lines.iter().cloned().map(Some).collect()) })),
                                    {plural(lines.len(), Words::TSaveEvidenceBtnOne, Words::TSaveEvidenceBtnOther, l)} } }
                            }
                            Ok(_) => rsx! {},
                        }
                        if !rules.is_empty() {
                            button { r#type: "button", disabled: busy(),
                                onclick: {
                                    let write = write.clone();
                                    let rules = rules.clone();
                                    move |_| write(Act::Edit, Write::Rules(RulesRequest { items: Some(rules.iter().cloned().map(Some).collect()) }))
                                },
                                {fill(Words::TSaveRulesBtn.get(l), &[("count", &rules.len().to_string())])} }
                        }
                    }

                    h3 { {Words::TPairingTitle.get(l)} }
                    PairingTable { lang: l, pairing: preview.pairing.clone(), previous: summary.previous_ordinal, editable,
                        on_unpair: {
                            let write = write.clone();
                            let pairs = view.pairs.clone();
                            move |key: String| {
                                let kept: Vec<Option<ItemPair>> = pairs.iter().filter(|p| p.added.as_deref() != Some(key.as_str())).cloned().map(Some).collect();
                                write(Act::Edit, Write::Pairs(PairsRequest { pairs: Some(kept) }));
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
                        button { r#type: "button", disabled: busy() || pair_added().is_empty() || pair_removed().is_empty(),
                            onclick: {
                                let write = write.clone();
                                let pairs = view.pairs.clone();
                                move |_| {
                                    let mut all: Vec<Option<ItemPair>> = pairs.iter().cloned().map(Some).collect();
                                    all.push(Some(ItemPair { added: Some(pair_added()), removed: Some(pair_removed()) }));
                                    write(Act::Edit, Write::Pairs(PairsRequest { pairs: Some(all) }));
                                }
                            },
                            {Words::TPairBtn.get(l)} }
                    }

                    if writes {
                        div { class: "acts",
                            match summary.status.as_str() {
                                "draft" => rsx! {
                                    p { class: "muted", {Words::TPublishExplain.get(l)} }
                                    if !summary.has_layout { p { class: "muted", {Words::TPublishNeedsLayout.get(l)} } }
                                    if publish_blocked { p { class: "warning", {Words::TPublishFourEyes.get(l)} } }
                                    button { r#type: "button", disabled: busy() || !summary.has_layout || publish_blocked,
                                        onclick: move |_| confirming.set(Some(Act::Publish)),
                                        {fill(Words::TPublishBtn.get(l), &[("revision", &revision.to_string())])} }
                                    button { r#type: "button", class: "danger", disabled: busy(), onclick: move |_| confirming.set(Some(Act::Retire)), {Words::TSetAsideBtn.get(l)} }
                                },
                                "published" => rsx! {
                                    p { class: "muted", {Words::TDeriveExplain.get(l)} }
                                    label { {Words::TDeriveLabel.get(l)} input { value: "{derive_label}", oninput: move |e| derive_label.set(e.value()) } }
                                    button { r#type: "button", disabled: busy(),
                                        onclick: {
                                            let write = write.clone();
                                            move |_| write(Act::Edit, Write::Derive(DeriveRequest { label: Some(derive_label()).filter(|v| !v.trim().is_empty()) }))
                                        },
                                        {Words::TDeriveBtn.get(l)} }
                                    button { r#type: "button", class: "danger", disabled: busy(), onclick: move |_| confirming.set(Some(Act::Retire)), {Words::TRetireBtn.get(l)} }
                                },
                                _ => rsx! {},
                            }
                            if let Some(act) = confirming() {
                                super::Dialog { on_cancel: move |()| confirming.set(None),
                                    p { {match (act, summary.status.as_str()) {
                                        (Act::Publish, _) => fill(Words::TConfirmPublish.get(l), &[("revision", &revision.to_string())]),
                                        (_, "draft") => Words::TConfirmSetAside.get(l).to_owned(),
                                        _ => Words::TConfirmRetire.get(l).to_owned(),
                                    }} }
                                    button { r#type: "button", class: "danger", disabled: busy(),
                                        onclick: {
                                            let write = write.clone();
                                            move |_| write(act, if act == Act::Publish { Write::Publish } else { Write::Retire })
                                        },
                                        {match act { Act::Publish => fill(Words::TPublishBtn.get(l), &[("revision", &revision.to_string())]), _ if summary.status.is(TemplateVersionStatus::Draft) => Words::TSetAsideBtn.get(l).to_owned(), _ => Words::TRetireBtn.get(l).to_owned() }} }
                                    button { r#type: "button", onclick: move |_| confirming.set(None), {Words::CommonCancel.get(l)} }
                                }
                            }
                        }
                    }
                }
            }
        })
    });

    rsx! {
        section { class: "templates-page",
            div { class: "page-head with-action",
                div {
                    h1 { {Words::TTitle.get(l)} }
                    p { class: "subtitle", {Words::TSubtitle.get(l)} }
                }
                if writes {
                    div { class: "head-actions",
                        button { r#type: "button", onclick: move |_| { slug.set(String::new()); import_error.set(None); importing.set(true); },
                            {Words::TImportTitle.get(l)} }
                    }
                }
            }
            if let Some(said) = notice() { p { class: "notice", role: "status", "{said}" } }
            {list}
            {panel}
        }
    }
}

/// One write of the panel, with the body it sends.
#[derive(Debug, Clone)]
enum Write {
    Layout(LayoutForm),
    Pairs(PairsRequest),
    Evidence(EvidenceRequest),
    Rules(RulesRequest),
    Derive(DeriveRequest),
    Publish,
    Retire,
}

impl Write {
    /// What the page says once the write is answered.
    fn notice(&self, l: Lang, view: &VersionView, from: i64) -> String {
        let ordinal = view.version.ordinal.to_string();
        match self {
            Self::Layout(_) => {
                let count = view.items.len();
                if view.pairs.is_empty() {
                    plural(
                        count,
                        Words::TLayoutConfirmedOne,
                        Words::TLayoutConfirmedOther,
                        l,
                    )
                } else {
                    plural(
                        count,
                        Words::TLayoutConfirmedUnpairedOne,
                        Words::TLayoutConfirmedUnpairedOther,
                        l,
                    )
                }
            }
            Self::Pairs(_) => Words::TPairingTitle.get(l).to_owned(),
            Self::Evidence(request) => plural(
                request.items.as_ref().map_or(0, Vec::len),
                Words::TEvidenceSavedOne,
                Words::TEvidenceSavedOther,
                l,
            ),
            Self::Rules(request) => plural(
                request.items.as_ref().map_or(0, Vec::len),
                Words::TRulesSavedOne,
                Words::TRulesSavedOther,
                l,
            ),
            Self::Derive(_) => fill(
                Words::TDerivedNotice.get(l),
                &[("ordinal", &ordinal), ("from", &from.to_string())],
            ),
            Self::Publish => fill(Words::TPublishedNotice.get(l), &[("ordinal", &ordinal)]),
            Self::Retire if view.version.published_at.is_none() => {
                fill(Words::TSetAsideNotice.get(l), &[("ordinal", &ordinal)])
            }
            Self::Retire => fill(Words::TRetiredNotice.get(l), &[("ordinal", &ordinal)]),
        }
    }
}
