//! Layout draft validation, sheet cell grid, evidence requirements and items table.

use super::{column_words, evidence_kind_words, rule_kind_words};
use crate::i18n::checklists::Words;
use crate::i18n::{Lang, fill};
use dioxus::prelude::*;
use serde_json::Value;
use std::collections::BTreeMap;
use vectispire_contracts::checklists::items::EvidenceKind;
use vectispire_contracts::checklists::layout::{Column, HeaderField};
use vectispire_contracts::checklists::rule::Rule;
use vectispire_contracts::checklists::template::EvidenceLine;
use vectispire_contracts::checklists::views::{
    AnswerWordsForm, HeaderCellForm, ItemView, LayoutForm, Preview, PreviewCell,
};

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

    pub(super) fn rows(&self) -> Option<(i64, i64)> {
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

/// A line's requirement as the form edits it: the kind, and the months typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceEdit {
    pub kind: EvidenceKind,
    pub months: String,
}

/// The lines whose requirement the form changed, in the version's order.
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
        if EvidenceKind::from_wire(&item.evidence_kind) == Some(edit.kind)
            && months == item.evidence_validity_months
        {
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
