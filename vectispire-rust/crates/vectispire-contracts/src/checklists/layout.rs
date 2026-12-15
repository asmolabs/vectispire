//! The wire side of the domain's `checklists::layout`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::checklists::layout`.

use super::Invalid;
use super::cells::CellRef;
use std::collections::BTreeMap;
use vectispire_kernel::wire_enum;

use super::answers::ChecklistAnswer;

wire_enum! {
    /// The columns of a checklist sheet a layout can name, in the order a layout lists them.
    pub enum Column {
        /// The organisation's own identifier of a line, when the template has one: it becomes the key.
        Id => "id",
        Domain => "domain",
        Objective => "objective",
        Control => "control",
        Contact => "contact",
        Kpi => "kpi",
        Answer => "answer",
        /// Required: a negative answer needs its comment, and the renderer a cell to write it in.
        Comment => "comment",
    }
}

impl Column {
    /// Without it no item can be read or no answer written.
    #[must_use]
    pub const fn required(self) -> bool {
        matches!(self, Self::Control | Self::Answer | Self::Comment)
    }
}

wire_enum! {
    /// The entries a checklist's header carries (decision 0032 §2).
    pub enum HeaderField {
        /// In a document, the sign-off instant written as a value — never "now", never a formula.
        Date => "date",
        /// The project's name.
        Product => "product",
        /// The account responsible for the checklist, chosen when it is opened.
        Author => "author",
    }
}

/// Where the checklist lives, as the importer confirmed it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Layout {
    pub sheet: String,
    /// Each named column's letters, upper case.
    pub columns: BTreeMap<Column, String>,
    pub first_item_row: u32,
    pub last_item_row: u32,
    pub header: BTreeMap<HeaderField, HeaderCell>,
    pub answers: AnswerWords,
}

impl Layout {
    /// Constructs a `Layout` from already-validated parts.
    #[must_use]
    pub const fn from_parts(
        sheet: String,
        columns: BTreeMap<Column, String>,
        first_item_row: u32,
        last_item_row: u32,
        header: BTreeMap<HeaderField, HeaderCell>,
        answers: AnswerWords,
    ) -> Self {
        Self {
            sheet,
            columns,
            first_item_row,
            last_item_row,
            header,
            answers,
        }
    }

    #[must_use]
    pub fn sheet(&self) -> &str {
        &self.sheet
    }

    #[must_use]
    pub const fn columns(&self) -> &BTreeMap<Column, String> {
        &self.columns
    }

    #[must_use]
    pub const fn first_item_row(&self) -> u32 {
        self.first_item_row
    }

    #[must_use]
    pub const fn last_item_row(&self) -> u32 {
        self.last_item_row
    }

    #[must_use]
    pub const fn header(&self) -> &BTreeMap<HeaderField, HeaderCell> {
        &self.header
    }

    #[must_use]
    pub const fn answers(&self) -> &AnswerWords {
        &self.answers
    }

    #[must_use]
    pub const fn offers_not_applicable(&self) -> bool {
        self.answers.offers_not_applicable()
    }
}

/// A header entry: its label cell, which the renderer leaves alone, and the value cell it writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderCell {
    pub label: CellRef,
    pub value: CellRef,
}

impl HeaderCell {
    /// # Errors
    /// [`Invalid`] when the value cell is the label cell.
    pub fn new(label: CellRef, value: CellRef) -> Result<Self, Invalid> {
        if label == value {
            return Err(Invalid(format!(
                "A header's value cell cannot be its label cell, {label}."
            )));
        }
        Ok(Self { label, value })
    }
}

/// The template's own words for each answer, trimmed and never re-cased: the renderer writes them back.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AnswerWords {
    pub yes: String,
    pub no: String,
    pub not_applicable: Option<String>,
}

impl AnswerWords {
    /// Constructs `AnswerWords` from already-validated words.
    #[must_use]
    pub const fn from_parts(yes: String, no: String, not_applicable: Option<String>) -> Self {
        Self {
            yes,
            no,
            not_applicable,
        }
    }

    #[must_use]
    pub fn yes(&self) -> &str {
        &self.yes
    }

    #[must_use]
    pub fn no(&self) -> &str {
        &self.no
    }

    #[must_use]
    pub fn not_applicable(&self) -> Option<&str> {
        self.not_applicable.as_deref()
    }

    #[must_use]
    pub const fn offers_not_applicable(&self) -> bool {
        self.not_applicable.is_some()
    }

    /// The word a document writes for an answer — in words, "Not applicable", for one this version does
    /// not offer (only a draft holds one: a carried line awaiting confirmation).
    #[must_use]
    pub fn written(&self, answer: ChecklistAnswer) -> &str {
        match answer {
            ChecklistAnswer::Yes => &self.yes,
            ChecklistAnswer::No => &self.no,
            ChecklistAnswer::NotApplicable => {
                self.not_applicable.as_deref().unwrap_or("Not applicable")
            }
        }
    }
}
