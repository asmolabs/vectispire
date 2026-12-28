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
mod import;
mod install;
mod panel;
mod rules;
mod versions;

pub use editor::{
    EvidenceEdit, ItemsTable, LayoutDraft, LayoutProblem, SheetGrid, evidence_changes,
};
pub use rules::{RuleEditor, RuleReading, read_rule, rule_changes, skeleton};
pub use versions::{PairingTable, TemplateTable, VersionFacts};

use super::failure_text;
use super::{Loaded, use_api};
use crate::api::Refused;
use crate::app::use_lang;
use crate::i18n::checklists::Words;
use crate::i18n::{Lang, fill};
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::checklists::answers::TemplateVersionStatus;
use vectispire_contracts::checklists::items::EvidenceKind;
use vectispire_contracts::checklists::layout::{Column, HeaderField};
use vectispire_contracts::checklists::rule::Kind;
use vectispire_contracts::checklists::template::{
    DeriveRequest, EvidenceRequest, PairsRequest, RulesRequest,
};
use vectispire_contracts::checklists::views::{LayoutForm, VersionView};
use vectispire_contracts::checklists::{Cause, UnrenderableCell};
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

/// The page: the templates, the import and package dialogs, and the version open under them (`panel::VersionPanel`, keyed by
/// each opening so a version opened again starts from nothing).
#[component]
pub fn ChecklistTemplates() -> Element {
    let l = use_lang()();
    let session = use_session();
    let writes = session().is_some_and(|s| s.can_write_governance());
    let templates = use_api(move |api, token| async move { api.checklist_templates(&token).await });
    let shown = use_signal(|| None::<Shown>);
    // Each opening counted: the panel is keyed by it, so a write that answers with the same version — a
    // layout confirmed, a pairing made — still opens it afresh, as reading it again from nothing did.
    let openings = use_signal(|| 0_u64);
    let notice = use_signal(|| None::<String>);
    // The import dialog, open with the slug it was opened for (empty for a new template).
    let mut importing = use_signal(|| None::<String>);
    let mut installing = use_signal(|| false);

    let open_version = move |slug: String, ordinal: i64| {
        let (mut shown, mut openings, mut notice) = (shown, openings, notice);
        shown.set(Some(Shown { slug, ordinal }));
        openings += 1;
        notice.set(None);
    };
    let adopt = move |(view, said): (VersionView, String)| {
        let (mut notice, mut templates) = (notice, templates);
        open_version(view.template_slug.clone(), view.version.ordinal);
        notice.set(Some(said));
        templates.restart();
    };

    let list = Loaded::of(l, templates).lead(Words::TErrorLoad.get(l)).show(|list| {
        rsx! {
            h2 { class: "visually-hidden", {Words::TListTitle.get(l)} }
            TemplateTable { lang: l, templates: list.clone(), writes,
                on_open: move |(slug, ordinal): (String, i64)| open_version(slug, ordinal),
                on_new_version: move |chosen: String| importing.set(Some(chosen)) }
            if writes {
                if let Some(slug) = importing() {
                    import::ImportDialog { lang: l, slug, known: list.iter().map(|t| t.slug.clone()).collect::<Vec<_>>(),
                        on_cancel: move |()| importing.set(None),
                        on_imported: move |answer: (VersionView, String)| { importing.set(None); adopt(answer); } }
                }
                if installing() {
                    install::InstallDialog { lang: l,
                        on_cancel: move |()| installing.set(false),
                        on_installed: move |answer: (VersionView, String)| { installing.set(false); adopt(answer); } }
                }
            }
        }
    });

    rsx! {
        section { class: "templates-page",
            div { class: "page-head with-action",
                div {
                    h1 { {Words::TTitle.get(l)} }
                    crate::pages::Explained { lang: l, class: "subtitle", text: Words::TSubtitle.get(l).to_owned() }
                }
                if writes {
                    div { class: "head-actions",
                        button { r#type: "button", class: "secondary", onclick: move |_| installing.set(true),
                            {Words::TPackageTitle.get(l)} }
                        button { r#type: "button", onclick: move |_| importing.set(Some(String::new())),
                            {Words::TImportTitle.get(l)} }
                    }
                }
            }
            if let Some(said) = notice() { p { class: "notice", role: "status", "{said}" } }
            {list}
            if let Some(open) = shown() {
                panel::VersionPanel { key: "{open.slug}-{open.ordinal}-{openings}", lang: l, open: open.clone(), writes,
                    on_adopt: adopt,
                    on_reload: move |()| open_version(open.slug.clone(), open.ordinal) }
            }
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
