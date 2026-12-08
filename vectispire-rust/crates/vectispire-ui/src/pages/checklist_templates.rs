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

use super::failure_text;
use super::words::minute;
use crate::api::{Api, PickedFile, Refused, WORKBOOK_LIMIT};
use crate::app::use_lang;
use crate::i18n::checklists::Words;
use crate::i18n::{Lang, fill};
use crate::session::use_session;
use dioxus::prelude::*;
use serde_json::Value;
use std::collections::BTreeMap;
use vectispire_domain::checklists::items::EvidenceKind;
use vectispire_domain::checklists::layout::{Column, HeaderField};
use vectispire_domain::checklists::rule::{Kind, Rule};
use vectispire_domain::checklists::template::{
    DeriveRequest, EvidenceLine, EvidenceRequest, PairsRequest, RuleLine, RulesRequest, Slug,
};
use vectispire_domain::checklists::views::{
    AnswerWordsForm, HeaderCellForm, ItemPair, ItemView, LayoutForm, PairingChange, Preview,
    PreviewCell, TemplateView, VersionSummary, VersionView,
};
use vectispire_domain::checklists::{Cause, UnrenderableCell};
use vectispire_domain::settings::{Catalogue, Setting};

// ---------------------------------------------------------------------------------------------- words

/// A version's status in words; one this interface does not know is shown as sent.
#[must_use]
pub fn status_words(lang: Lang, status: &str) -> String {
    match status {
        "draft" => Words::TStatusDraft.get(lang).to_owned(),
        "published" => Words::TStatusPublished.get(lang).to_owned(),
        "retired" => Words::TStatusRetired.get(lang).to_owned(),
        other => other.to_owned(),
    }
}

const fn column_words(column: Column) -> Words {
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

const fn header_words(field: HeaderField) -> Words {
    match field {
        HeaderField::Date => Words::THeaderDate,
        HeaderField::Product => Words::THeaderProduct,
        HeaderField::Author => Words::THeaderAuthor,
    }
}

#[must_use]
pub const fn evidence_kind_words(kind: EvidenceKind) -> Words {
    match kind {
        EvidenceKind::None => Words::TEvidenceKindNone,
        EvidenceKind::LinkOrFile => Words::TEvidenceKindLinkOrFile,
        EvidenceKind::File => Words::TEvidenceKindFile,
    }
}

#[must_use]
pub const fn rule_kind_words(kind: Kind) -> Words {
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

fn change_words(lang: Lang, change: &str) -> String {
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

// ---------------------------------------------------------------------------------------------- refusals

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
        // The workbook is what is wrong, and a version's workbook never changes: reading it again shows
        // the same. Refused for another reason than a formula, the server's words name it.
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

// ---------------------------------------------------------------------------------------------- layout

/// What the form refuses before sending a layout; the server has the last word, in its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutProblem {
    Sheet,
    Required,
    Letters,
    Rows,
    HeaderCells,
    Words,
    NotApplicable,
}

impl LayoutProblem {
    #[must_use]
    pub const fn words(self) -> Words {
        match self {
            Self::Sheet => Words::TProblemSheet,
            Self::Required => Words::TProblemRequired,
            Self::Letters => Words::TProblemLetters,
            Self::Rows => Words::TProblemRows,
            Self::HeaderCells => Words::TProblemHeader,
            Self::Words => Words::TProblemWords,
            Self::NotApplicable => Words::TProblemNotApplicable,
        }
    }
}

/// The layout being confirmed — or, read-only, the one shown — as the form edits it: every field text.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LayoutDraft {
    pub sheet: String,
    pub columns: BTreeMap<Column, String>,
    pub first_item_row: String,
    pub last_item_row: String,
    /// Label cell and value cell.
    pub header: BTreeMap<HeaderField, (String, String)>,
    pub yes: String,
    pub no: String,
    pub offers_not_applicable: bool,
    pub not_applicable: String,
}

fn letters(value: &str) -> bool {
    (1..=3).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_alphabetic())
}

fn cell(value: &str) -> bool {
    let split = value
        .find(|c: char| c.is_ascii_digit())
        .unwrap_or(value.len());
    let (column, row) = value.split_at(split);
    letters(column)
        && (1..=7).contains(&row.len())
        && !row.starts_with('0')
        && row.bytes().all(|b| b.is_ascii_digit())
}

impl LayoutDraft {
    /// The form's start: the confirmed layout when a person confirmed it, else the reader's proposal.
    /// **The answer words are never guessed** from the proposal's list: which word means "yes" is the
    /// organisation's vocabulary, and a mapping by position would be a guess nobody made.
    #[must_use]
    pub fn of(preview: &Preview) -> Self {
        let (sheet, columns, first, last, header) = preview.layout.as_ref().map_or_else(
            || {
                (
                    preview.proposal.sheet.clone(),
                    &preview.proposal.columns,
                    preview.proposal.first_item_row.map(i64::from),
                    preview.proposal.last_item_row.map(i64::from),
                    &preview.proposal.header,
                )
            },
            |layout| {
                (
                    layout
                        .sheet
                        .clone()
                        .unwrap_or_else(|| preview.sheet.clone()),
                    &layout.columns,
                    layout.first_item_row,
                    layout.last_item_row,
                    &layout.header,
                )
            },
        );
        let answers = preview.layout.as_ref().and_then(|l| l.answers.as_ref());
        let not_applicable = answers.and_then(|a| a.not_applicable.clone());
        Self {
            sheet,
            columns: Column::ALL
                .iter()
                .map(|c| (*c, columns.get(c.wire_name()).cloned().unwrap_or_default()))
                .collect(),
            first_item_row: first.map(|r| r.to_string()).unwrap_or_default(),
            last_item_row: last.map(|r| r.to_string()).unwrap_or_default(),
            header: HeaderField::ALL
                .iter()
                .map(|f| {
                    let cell = header.get(f.wire_name());
                    (
                        *f,
                        (
                            cell.and_then(|c| c.label.clone()).unwrap_or_default(),
                            cell.and_then(|c| c.value.clone()).unwrap_or_default(),
                        ),
                    )
                })
                .collect(),
            yes: answers.and_then(|a| a.yes.clone()).unwrap_or_default(),
            no: answers.and_then(|a| a.no.clone()).unwrap_or_default(),
            offers_not_applicable: not_applicable.is_some(),
            not_applicable: not_applicable.unwrap_or_default(),
        }
    }

    fn rows(&self) -> Option<(i64, i64)> {
        let first = self.first_item_row.trim().parse::<i64>().ok()?;
        let last = self.last_item_row.trim().parse::<i64>().ok()?;
        (first >= 1 && first <= last).then_some((first, last))
    }

    /// What the client refuses before sending; `None` when the server is the one left to judge.
    #[must_use]
    pub fn problem(&self) -> Option<LayoutProblem> {
        let column = |c: Column| self.columns.get(&c).map_or("", |v| v.trim());
        if self.sheet.trim().is_empty() {
            return Some(LayoutProblem::Sheet);
        }
        if Column::ALL
            .iter()
            .any(|c| c.required() && column(*c).is_empty())
        {
            return Some(LayoutProblem::Required);
        }
        if Column::ALL
            .iter()
            .any(|c| !column(*c).is_empty() && !letters(column(*c)))
        {
            return Some(LayoutProblem::Letters);
        }
        if self.rows().is_none() {
            return Some(LayoutProblem::Rows);
        }
        for (label, value) in self.header.values() {
            let named: Vec<&str> = [label.trim(), value.trim()]
                .into_iter()
                .filter(|r| !r.is_empty())
                .collect();
            // Both cells or neither: a header entry is a label the renderer leaves and a value it writes.
            if named.len() == 1 || named.iter().any(|r| !cell(r)) {
                return Some(LayoutProblem::HeaderCells);
            }
        }
        if self.yes.trim().is_empty() || self.no.trim().is_empty() {
            return Some(LayoutProblem::Words);
        }
        if self.offers_not_applicable && self.not_applicable.trim().is_empty() {
            return Some(LayoutProblem::NotApplicable);
        }
        None
    }

    /// The body the route reads: blank columns and header entries left out, letters in capitals.
    #[must_use]
    pub fn form(&self) -> LayoutForm {
        let (first, last) = self.rows().unzip();
        LayoutForm {
            sheet: Some(self.sheet.clone()),
            columns: self
                .columns
                .iter()
                .filter(|(_, v)| !v.trim().is_empty())
                .map(|(c, v)| (c.wire_name().to_owned(), v.trim().to_ascii_uppercase()))
                .collect(),
            first_item_row: first,
            last_item_row: last,
            header: self
                .header
                .iter()
                .filter(|(_, (l, v))| !l.trim().is_empty() && !v.trim().is_empty())
                .map(|(f, (l, v))| {
                    (
                        f.wire_name().to_owned(),
                        HeaderCellForm {
                            label: Some(l.trim().to_ascii_uppercase()),
                            value: Some(v.trim().to_ascii_uppercase()),
                        },
                    )
                })
                .collect(),
            answers: Some(AnswerWordsForm {
                yes: Some(self.yes.trim().to_owned()),
                no: Some(self.no.trim().to_owned()),
                not_applicable: self
                    .offers_not_applicable
                    .then(|| self.not_applicable.trim().to_owned()),
            }),
        }
    }
}

// ---------------------------------------------------------------------------------------------- edits

/// A line's requirement as the form edits it: the kind, and the months typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceEdit {
    pub kind: EvidenceKind,
    pub months: String,
}

/// The lines whose requirement the form changed, in the version's order: one edited back to what it was
/// is not sent, one asking for no proof is sent without a validity. `Err` names the first validity that
/// is no whole number of months from 1 to 120.
///
/// # Errors
/// The item key whose months do not read.
pub fn evidence_changes(
    items: &[ItemView],
    edits: &BTreeMap<String, EvidenceEdit>,
) -> Result<Vec<EvidenceLine>, String> {
    let mut changes = Vec::new();
    for item in items {
        let Some(edit) = edits.get(&item.item_key) else {
            continue;
        };
        let months = match (edit.kind, edit.months.trim()) {
            (EvidenceKind::None, _) | (_, "") => None,
            (_, typed) => match typed.parse::<i64>() {
                Ok(m) if (1..=120).contains(&m) => Some(m),
                _ => return Err(item.item_key.clone()),
            },
        };
        if edit.kind.wire_name() == item.evidence_kind && months == item.evidence_validity_months {
            continue;
        }
        changes.push(EvidenceLine {
            item_key: Some(item.item_key.clone()),
            evidence_kind: Some(edit.kind.wire_name().to_owned()),
            evidence_validity_months: months,
        });
    }
    Ok(changes)
}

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

// ---------------------------------------------------------------------------------------------- pure parts

/// Every template with its versions — a pure component.
#[component]
pub fn TemplateTable(
    lang: Lang,
    templates: Vec<TemplateView>,
    writes: bool,
    on_open: EventHandler<(String, i64)>,
    on_new_version: EventHandler<String>,
) -> Element {
    let l = lang;
    rsx! {
        if templates.is_empty() {
            p { class: "empty", {Words::TNone.get(l)} }
        }
        for template in templates {
            article { key: "{template.slug}", class: "template",
                h3 { "{template.name}" " " small { class: "muted", "({template.slug})" } }
                p { class: "muted", {fill(Words::TCreatedBy.get(l), &[("who", &template.created_by)])} " · " {minute(template.created_at)} }
                if writes {
                    button { r#type: "button", onclick: {
                        let slug = template.slug.clone();
                        move |_| on_new_version.call(slug.clone())
                    }, {Words::TNewVersionBtn.get(l)} }
                }
                table {
                    thead { tr {
                        th { {Words::TColVersion.get(l)} }
                        th { {Words::TColStatus.get(l)} }
                        th { {Words::TColItems.get(l)} }
                        th { {Words::TColImported.get(l)} }
                        th { {Words::TColPublished.get(l)} }
                        th { {Words::TColRetired.get(l)} }
                        th {}
                    } }
                    tbody {
                        for version in template.versions.clone() {
                            tr { key: "{version.id}",
                                td { "{version.ordinal}" if let Some(label) = &version.label { " — {label}" } }
                                td { {status_words(l, &version.status)} }
                                td { "{version.item_count}" }
                                td { {minute(version.imported_at)} " · {version.imported_by}" }
                                td { {version.published_at.map(minute).unwrap_or_default()} }
                                td { {version.retired_at.map(minute).unwrap_or_default()} }
                                td { button { r#type: "button",
                                    aria_label: fill(Words::TAriaOpen.get(l), &[("ordinal", &version.ordinal.to_string()), ("slug", &template.slug)]),
                                    onclick: {
                                        let slug = template.slug.clone();
                                        let ordinal = version.ordinal;
                                        move |_| on_open.call((slug.clone(), ordinal))
                                    },
                                    {Words::TOpenBtn.get(l)} } }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// A version's facts — a pure component.
#[component]
pub fn VersionFacts(lang: Lang, version: VersionSummary) -> Element {
    let l = lang;
    rsx! {
        dl { class: "facts",
            dt { {Words::TColStatus.get(l)} } dd { {status_words(l, &version.status)} }
            dt { {Words::TRevision.get(l)} } dd { "{version.revision}" }
            dt { {Words::TWorkbook.get(l)} }
            dd { {fill(Words::TWorkbookValue.get(l), &[("size", &version.source_size.to_string()), ("sha", &version.source_sha256)])} }
            if let Some(previous) = version.previous_ordinal {
                dt { {Words::TPrevious.get(l)} } dd { "{previous}" }
            }
            if let Some(from) = version.derived_from_ordinal {
                dt {} dd { {fill(Words::TDerivedFrom.get(l), &[("ordinal", &from.to_string())])} }
            }
            if !version.draft_authors.is_empty() {
                dt { {Words::TAuthors.get(l)} } dd { {version.draft_authors.join(", ")} }
            }
            if version.offers_not_applicable {
                dt { {Words::TOffersNa.get(l)} } dd { "✓" }
            }
        }
    }
}

/// A column's letters as a number, `A` = 1, `AA` = 27 — the sheet's order, which alphabetical is not.
fn column_index(letters: &str) -> u32 {
    letters.bytes().fold(0, |n, b| {
        n * 26 + u32::from(b.to_ascii_uppercase() - b'A' + 1)
    })
}

/// The sheet's cells as a grid, the item rows of the named columns and the header cells marked — a pure
/// component. Text, never markup: a cell's content is the workbook's.
#[component]
pub fn SheetGrid(lang: Lang, cells: Vec<PreviewCell>, draft: LayoutDraft) -> Element {
    let l = lang;
    let mut columns: Vec<String> = cells
        .iter()
        .map(|c| c.column.to_ascii_uppercase())
        .collect();
    columns.sort_by_key(|c| column_index(c));
    columns.dedup();
    let mut rows: BTreeMap<u32, BTreeMap<String, PreviewCell>> = BTreeMap::new();
    for cell in &cells {
        rows.entry(cell.row)
            .or_default()
            .insert(cell.column.to_ascii_uppercase(), cell.clone());
    }
    let named: BTreeMap<String, Column> = draft
        .columns
        .iter()
        .filter(|(_, v)| !v.trim().is_empty())
        .map(|(c, v)| (v.trim().to_ascii_uppercase(), *c))
        .collect();
    let header: Vec<String> = draft
        .header
        .values()
        .flat_map(|(a, b)| [a.trim().to_ascii_uppercase(), b.trim().to_ascii_uppercase()])
        .filter(|r| !r.is_empty())
        .collect();
    let items = draft.rows();
    rsx! {
        table { class: "sheet",
            caption { {fill(Words::TGridCaption.get(l), &[("sheet", &draft.sheet)])} }
            thead { tr {
                th {}
                for column in columns.clone() {
                    th { key: "{column}",
                        "{column}"
                        if let Some(field) = named.get(&column) { br {} small { {column_words(*field).get(l)} } }
                    }
                }
            } }
            tbody {
                for (row, cells) in rows {
                    tr { key: "{row}",
                        th { "{row}" }
                        for column in columns.clone() {
                            {
                                let reference = format!("{column}{row}");
                                let in_items = named.contains_key(&column)
                                    && items.is_some_and(|(f, t)| (f..=t).contains(&i64::from(row)));
                                let class = if header.contains(&reference) { "header-cell" } else if in_items { "item-cell" } else { "" };
                                let shown = cells.get(&column);
                                rsx! {
                                    td { key: "{reference}", class: "{class}",
                                        if let Some(cell) = shown {
                                            if cell.formula { span { aria_hidden: "true", "ƒ " } }
                                            "{cell.text}"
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
}

/// The items read, with what each asks for and what measures it — a pure component.
#[component]
pub fn ItemsTable(
    lang: Lang,
    items: Vec<ItemView>,
    editable: bool,
    evidence_edits: BTreeMap<String, EvidenceEdit>,
    rule_edits: BTreeMap<String, Option<Value>>,
    on_evidence: EventHandler<(String, EvidenceEdit)>,
    on_edit_rule: EventHandler<String>,
) -> Element {
    let l = lang;
    rsx! {
        table { class: "items",
            thead { tr {
                th { "#" }
                th { {Words::TColRow.get(l)} }
                th { {Words::TColumnControl.get(l)} }
                th { {Words::TColEvidence.get(l)} }
                th { {Words::TColRule.get(l)} }
            } }
            tbody {
                for item in items {
                    {
                        let edit = evidence_edits.get(&item.item_key).cloned().unwrap_or_else(|| EvidenceEdit {
                            kind: EvidenceKind::from_wire(&item.evidence_kind).unwrap_or(EvidenceKind::None),
                            months: item.evidence_validity_months.map(|m| m.to_string()).unwrap_or_default(),
                        });
                        let pending = rule_edits.contains_key(&item.item_key);
                        let rule = if pending { rule_edits.get(&item.item_key).cloned().flatten() } else { item.bound_rule.clone() };
                        let row = item.sheet_row.to_string();
                        let key = item.item_key.clone();
                        let key_for_rule = item.item_key.clone();
                        rsx! {
                            tr { key: "{item.id}",
                                td { "{item.position}" }
                                td { "{item.sheet_row}" }
                                td { "{item.control}" if !item.kpi.is_empty() { br {} small { "KPI: {item.kpi}" } } }
                                td {
                                    if editable {
                                        select {
                                            aria_label: fill(Words::TEvidenceKindField.get(l), &[("row", &row)]),
                                            onchange: {
                                                let key = key.clone();
                                                let months = edit.months.clone();
                                                move |e: FormEvent| if let Some(kind) = EvidenceKind::from_wire(&e.value()) {
                                                    on_evidence.call((key.clone(), EvidenceEdit { kind, months: months.clone() }));
                                                }
                                            },
                                            for kind in EvidenceKind::ALL {
                                                option { value: kind.wire_name(), selected: *kind == edit.kind, {evidence_kind_words(*kind).get(l)} }
                                            }
                                        }
                                        if edit.kind != EvidenceKind::None {
                                            input { r#type: "number", min: "1", max: "120",
                                                placeholder: Words::TEvidenceMonthsPlaceholder.get(l),
                                                aria_label: fill(Words::TEvidenceMonthsField.get(l), &[("row", &row)]),
                                                value: "{edit.months}",
                                                oninput: {
                                                    let key = key.clone();
                                                    let kind = edit.kind;
                                                    move |e: FormEvent| on_evidence.call((key.clone(), EvidenceEdit { kind, months: e.value() }))
                                                } }
                                        }
                                    } else {
                                        {evidence_kind_words(EvidenceKind::from_wire(&item.evidence_kind).unwrap_or(EvidenceKind::None)).get(l)}
                                        if let Some(months) = item.evidence_validity_months {
                                            " · " {fill(Words::TEvidenceValidity.get(l), &[("months", &months.to_string())])}
                                        }
                                    }
                                }
                                td {
                                    {rule.as_ref().and_then(|r| Rule::parse(r).ok()).map_or_else(
                                        || Words::TRuleNone.get(l).to_owned(),
                                        |r| rule_kind_words(r.kind()).get(l).to_owned(),
                                    )}
                                    if pending { " " small { class: "pending", {Words::TRulePending.get(l)} } }
                                    if editable {
                                        " "
                                        button { r#type: "button",
                                            aria_label: fill(Words::TAriaEditRule.get(l), &[("row", &row)]),
                                            onclick: move |_| on_edit_rule.call(key_for_rule.clone()),
                                            {if rule.is_some() { Words::TRuleChangeBtn.get(l) } else { Words::TRuleBindBtn.get(l) }} }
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

/// The pairing with the previous version — a pure component.
#[component]
pub fn PairingTable(
    lang: Lang,
    pairing: Vec<PairingChange>,
    previous: Option<i64>,
    editable: bool,
    on_unpair: EventHandler<String>,
) -> Element {
    let l = lang;
    let Some(previous) = previous else {
        return rsx! { p { class: "muted", {Words::TPairingNone.get(l)} } };
    };
    let count = |change: &str| pairing.iter().filter(|p| p.change == change).count();
    let counts = [
        plural(
            count("unchanged"),
            Words::TCountUnchangedOne,
            Words::TCountUnchangedOther,
            l,
        ),
        plural(
            count("changed"),
            Words::TCountChangedOne,
            Words::TCountChangedOther,
            l,
        ),
        plural(
            count("added"),
            Words::TCountAddedOne,
            Words::TCountAddedOther,
            l,
        ),
        plural(
            count("removed"),
            Words::TCountRemovedOne,
            Words::TCountRemovedOther,
            l,
        ),
    ]
    .join(" · ");
    rsx! {
        p { {fill(Words::TPairingExplain.get(l), &[("ordinal", &previous.to_string())])} }
        p { class: "facts", "{counts}" }
        table {
            thead { tr {
                th { {Words::TColChange.get(l)} }
                th { {Words::TColThisVersion.get(l)} }
                th { {Words::TColPreviousVersion.get(l)} }
                th {}
            } }
            tbody {
                for (index, pair) in pairing.into_iter().enumerate() {
                    tr { key: "{index}", class: "{pair.change}",
                        td { {change_words(l, &pair.change)}
                            if pair.paired_by_hand { " · " small { {Words::TPairedByHand.get(l)} } } }
                        td { {pair.row.map(|r| format!("{r} — ")).unwrap_or_default()} {pair.control.clone().unwrap_or_default()} }
                        td { {pair.previous_row.map(|r| format!("{r} — ")).unwrap_or_default()} {pair.previous_control.clone().unwrap_or_default()} }
                        td {
                            if editable && pair.paired_by_hand {
                                if let Some(key) = pair.read_key.clone() {
                                    button { r#type: "button", onclick: move |_| on_unpair.call(key.clone()), {Words::TUnpairBtn.get(l)} }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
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
            p { class: "muted", {Words::TRulesExplain.get(l)} }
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

// ---------------------------------------------------------------------------------------------- the screen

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
    let token = move || session().map(|s| s.token).unwrap_or_default();

    let templates = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            async move { api.checklist_templates(&token).await }
        }
    });
    let shown = use_signal(|| None::<Shown>);
    let mut sheet = use_signal(|| None::<String>);
    let notice = use_signal(|| None::<String>);
    let refusal = use_signal(|| None::<(String, bool)>);
    // The import form.
    let mut slug = use_signal(String::new);
    let mut name = use_signal(String::new);
    let mut label = use_signal(String::new);
    let mut workbook = use_signal(|| None::<PickedFile>);
    let mut import_error = use_signal(|| None::<String>);
    // The panel's edits, cleared when another version opens or a write answers.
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

    let version = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            let open = shown();
            async move {
                match open {
                    Some(open) => Some(
                        api.checklist_version(&token, &open.slug, open.ordinal)
                            .await,
                    ),
                    None => None,
                }
            }
        }
    });
    let preview = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            let open = shown();
            let sheet = sheet();
            async move {
                match open {
                    Some(open) => Some(
                        api.checklist_preview(&token, &open.slug, open.ordinal, sheet.as_deref())
                            .await,
                    ),
                    None => None,
                }
            }
        }
    });
    // `triage_four_eyes_required` governs a template's publication too; read once, unknown read as on.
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

    // Opening another version resets everything typed on the one before. Each closure copies the signals it
    // sets, so it stays `Fn` and `Copy`: a handler and a spawned answer may both call it.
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
    // A write answered with the version: adopted, its preview and the list read again.
    let adopt = move |view: &VersionView, said: String| {
        let (mut notice, mut templates) = (notice, templates);
        open_version(view.template_slug.clone(), view.version.ordinal);
        notice.set(Some(said));
        templates.restart();
    };

    let summary: Option<VersionSummary> = match &*preview.read() {
        Some(Some(Ok(p))) => Some(p.version.clone()),
        _ => None,
    };
    // The form starts from what the preview read, once it is read: an effect, so no signal is written
    // while the page renders.
    use_effect(move || {
        if let Some(Some(Ok(p))) = &*preview.read()
            && draft.peek().is_none()
        {
            draft.set(Some(LayoutDraft::of(p)));
        }
    });
    let editable = writes && summary.as_ref().is_some_and(|v| v.status == "draft");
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

    // Every write: answered by the version, or explained.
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

    let list = match &*templates.read() {
        None => rsx! { p { {Words::CommonLoading.get(l)} } },
        Some(Err(refused)) => {
            rsx! { p { class: "error", role: "alert", {Words::TErrorLoad.get(l)} " " "{failure_text(l, &refused.failure)}" } }
        }
        Some(Ok(list)) => {
            let known = list.iter().any(|t| t.slug == slug().trim());
            rsx! {
                if writes {
                    form { class: "import", onsubmit: import,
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
                    }
                }
                h2 { {Words::TListTitle.get(l)} }
                TemplateTable { lang: l, templates: list.clone(), writes,
                    on_open: move |(slug, ordinal): (String, i64)| open_version(slug, ordinal),
                    on_new_version: move |chosen: String| { slug.set(chosen); import_error.set(None); } }
            }
        }
    };

    let panel = match (&*version.read(), &*preview.read()) {
        (Some(None), _) | (None, _) => rsx! {},
        (Some(Some(Err(refused))), _) | (_, Some(Some(Err(refused)))) => rsx! {
            p { class: "error", role: "alert", {Words::TErrorPreview.get(l)} " " "{failure_text(l, &refused.failure)}" }
        },
        (Some(Some(Ok(view))), Some(Some(Ok(preview)))) => {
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
                    } else if summary.status == "draft" {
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
                                        {match act { Act::Publish => fill(Words::TPublishBtn.get(l), &[("revision", &revision.to_string())]), _ if summary.status == "draft" => Words::TSetAsideBtn.get(l).to_owned(), _ => Words::TRetireBtn.get(l).to_owned() }} }
                                    button { r#type: "button", onclick: move |_| confirming.set(None), {Words::CommonCancel.get(l)} }
                                }
                            }
                        }
                    }
                }
            }
        }
        _ => rsx! { p { {Words::CommonLoading.get(l)} } },
    };

    rsx! {
        section {
            h1 { {Words::TTitle.get(l)} }
            p { class: "muted", {Words::TSubtitle.get(l)} }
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
