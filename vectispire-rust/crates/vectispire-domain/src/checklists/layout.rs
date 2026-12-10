//! Where a template's checklist lives in its workbook: the layout a person confirms, the answer words
//! they map, and the proposal the reader makes from the file's structure — Java's `ChecklistColumn`,
//! `HeaderCell`, `AnswerWords`, `ChecklistLayout` and `LayoutProposal`.
//!
//! **Confirmed, never inferred at use.** The reader proposes; a person corrects; what is stored with the
//! version is what the renderer reads (decision 0032 §3). **Mapped by a person, never recognised**: the
//! reader offers the answer column's list values and stops there — deciding that "Oui" is yes would be
//! one organisation's vocabulary built into the product.

use super::Invalid;
use super::answers::ChecklistAnswer;
use super::cells::{self, CellRange, CellRef, CellValue, ListValidation, MAX_ROW, Sheet};
use super::text::{normalize, same_word};
use super::workbook::Workbook;
use std::collections::{BTreeMap, HashMap, HashSet};
use vectispire_kernel::wire_enum;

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

/// The most characters of an answer word.
pub const MAX_WORD: usize = 255;

/// The template's own words for each answer, trimmed and never re-cased: the renderer writes them back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnswerWords {
    yes: String,
    no: String,
    not_applicable: Option<String>,
}

fn word(value: Option<&str>, what: &str) -> Result<String, Invalid> {
    let kept = vectispire_kernel::text::java_trim(value.unwrap_or(""));
    if kept.is_empty() {
        return Err(Invalid(format!("{what} is required.")));
    }
    if kept.chars().count() > MAX_WORD {
        return Err(Invalid(format!(
            "{what} is longer than {MAX_WORD} characters."
        )));
    }
    Ok(kept.to_owned())
}

impl AnswerWords {
    /// # Errors
    /// [`Invalid`]: a word missing or too long, two answers mapped to one word (case and spacing aside,
    /// as a spreadsheet's list compares them).
    pub fn new(
        yes: Option<&str>,
        no: Option<&str>,
        not_applicable: Option<&str>,
    ) -> Result<Self, Invalid> {
        let yes = word(yes, "The word for yes")?;
        let no = word(no, "The word for no")?;
        let not_applicable = not_applicable
            .map(|w| word(Some(w), "The word for not applicable"))
            .transpose()?;
        if same_word(&yes, &no) {
            return Err(Invalid(format!(
                "Yes and no are mapped to the same word, \"{yes}\": an answer written in the workbook could not be read back."
            )));
        }
        if let Some(na) = &not_applicable
            && (same_word(na, &yes) || same_word(na, &no))
        {
            return Err(Invalid(format!(
                "Not applicable is mapped to \"{na}\", a word already mapped to yes or no."
            )));
        }
        Ok(Self {
            yes,
            no,
            not_applicable,
        })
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

    /// The answer a cell's word stands for, compared as the words are distinguished.
    #[must_use]
    pub fn answer_of(&self, word: &str) -> Option<ChecklistAnswer> {
        if same_word(word, &self.yes) {
            Some(ChecklistAnswer::Yes)
        } else if same_word(word, &self.no) {
            Some(ChecklistAnswer::No)
        } else {
            self.not_applicable
                .as_deref()
                .filter(|na| same_word(word, na))
                .map(|_| ChecklistAnswer::NotApplicable)
        }
    }
}

/// Excel's own limit on a sheet's name.
pub const MAX_SHEET_NAME: usize = 31;
/// A checklist longer than this is a catalogue; nobody answers it line by line.
pub const MAX_ITEM_ROWS: u32 = 5_000;

/// Where the checklist lives, as the importer confirmed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    sheet: String,
    /// Each named column's letters, upper case.
    columns: BTreeMap<Column, String>,
    first_item_row: u32,
    last_item_row: u32,
    header: BTreeMap<HeaderField, HeaderCell>,
    answers: AnswerWords,
}

impl Layout {
    /// # Errors
    /// [`Invalid`]: no sheet, a required column missing or a column named twice, item rows that are no
    /// range or span more than [`MAX_ITEM_ROWS`], a header cell among the item rows, two header entries
    /// written into one cell.
    pub fn new(
        sheet: &str,
        columns: &[(Column, String)],
        first_item_row: i64,
        last_item_row: i64,
        header: &[(HeaderField, HeaderCell)],
        answers: AnswerWords,
    ) -> Result<Self, Invalid> {
        if sheet.trim().is_empty() || sheet.chars().count() > MAX_SHEET_NAME {
            return Err(Invalid::new(
                "The layout names no sheet, or one longer than a sheet name can be.",
            ));
        }
        let mut named = BTreeMap::new();
        let mut taken: HashMap<u32, Column> = HashMap::new();
        for (column, letters) in columns {
            let index = cells::column(letters).ok_or_else(|| {
                Invalid(format!(
                    "The {column} column is \"{letters}\", which is no column's letters."
                ))
            })?;
            if let Some(other) = taken.insert(index, *column)
                && other != *column
            {
                return Err(Invalid(format!(
                    "The {other} and the {column} are both column {}.",
                    cells::letters(index)
                )));
            }
            named.insert(*column, cells::letters(index));
        }
        if let Some(missing) = Column::ALL
            .iter()
            .find(|c| c.required() && !named.contains_key(c))
        {
            return Err(Invalid(format!("The layout names no {missing} column.")));
        }
        if first_item_row < 1
            || last_item_row > i64::from(MAX_ROW)
            || first_item_row > last_item_row
        {
            return Err(Invalid(format!(
                "The item rows run from {first_item_row} to {last_item_row}, which is no range of a sheet."
            )));
        }
        if last_item_row - first_item_row + 1 > i64::from(MAX_ITEM_ROWS) {
            return Err(Invalid(format!(
                "The item rows span more than {MAX_ITEM_ROWS} rows."
            )));
        }
        let (first, last) = (
            u32::try_from(first_item_row).unwrap_or(1),
            u32::try_from(last_item_row).unwrap_or(1),
        );
        let fields: BTreeMap<HeaderField, HeaderCell> = header.iter().copied().collect();
        let mut written: HashMap<CellRef, HeaderField> = HashMap::new();
        for (field, cell) in &fields {
            for at in [cell.label, cell.value] {
                if (first..=last).contains(&at.row()) {
                    return Err(Invalid(format!(
                        "The {field} header cell {at} lies among the item rows."
                    )));
                }
            }
            if let Some(other) = written.insert(cell.value, *field) {
                return Err(Invalid(format!(
                    "The {other} and the {field} are both written into {}.",
                    cell.value
                )));
            }
        }
        Ok(Self {
            sheet: sheet.to_owned(),
            columns: named,
            first_item_row: first,
            last_item_row: last,
            header: fields,
            answers,
        })
    }

    #[must_use]
    pub fn sheet(&self) -> &str {
        &self.sheet
    }

    #[must_use]
    pub const fn columns(&self) -> &BTreeMap<Column, String> {
        &self.columns
    }

    /// The index of a named column, from 1.
    #[must_use]
    pub fn column(&self, column: Column) -> Option<u32> {
        self.columns
            .get(&column)
            .and_then(|letters| cells::column(letters))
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

/// A header row is at least this many labelled columns; fewer is a label and its value.
const MIN_HEADER_COLUMNS: usize = 3;

/// Where the reader thinks the checklist lives — to be confirmed or corrected, never used as it stands.
/// From the file's structure, never from its words; anything it cannot find is left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    pub sheet: String,
    pub column_header_row: Option<u32>,
    pub first_item_row: Option<u32>,
    pub last_item_row: Option<u32>,
    pub columns: BTreeMap<Column, String>,
    pub header: BTreeMap<HeaderField, HeaderCell>,
    pub answer_values: Vec<String>,
}

/// A column header row, its columns, and the run of filled rows below it.
struct Block {
    header_row: u32,
    columns: Vec<u32>,
    first_row: u32,
    last_row: u32,
}

impl Block {
    const fn length(&self) -> u32 {
        self.last_row - self.first_row + 1
    }
}

fn at(column: u32, row: u32) -> Option<CellRef> {
    CellRef::new(column, row).ok()
}

fn blank(sheet: &Sheet, column: u32, row: u32) -> bool {
    at(column, row).is_none_or(|cell| sheet.blank(cell))
}

impl Proposal {
    /// The layout this proposal becomes once the importer has mapped the answer words.
    ///
    /// # Errors
    /// [`Invalid`]: no item rows found, or a layout the proposal cannot be.
    pub fn confirm(&self, answers: AnswerWords) -> Result<Layout, Invalid> {
        let (Some(first), Some(last)) = (self.first_item_row, self.last_item_row) else {
            return Err(Invalid(format!(
                "No item rows were found on sheet \"{}\"; name them.",
                self.sheet
            )));
        };
        let columns: Vec<(Column, String)> =
            self.columns.iter().map(|(c, l)| (*c, l.clone())).collect();
        let header: Vec<(HeaderField, HeaderCell)> =
            self.header.iter().map(|(f, c)| (*f, *c)).collect();
        Layout::new(
            &self.sheet,
            &columns,
            i64::from(first),
            i64::from(last),
            &header,
            answers,
        )
    }

    /// Proposes a layout for a workbook, from its structure alone.
    #[must_use]
    pub fn of(workbook: &Workbook) -> Self {
        // The widest single-column list validation, the first among equals (`Stream.max` keeps the
        // first of equals: a later one replaces it only when strictly wider).
        let mut validated: Option<(&Sheet, &ListValidation)> = None;
        for sheet in &workbook.sheets {
            for validation in sheet.validations.iter().filter(|v| v.single_column()) {
                if validated.is_none_or(|(_, best)| validation.cell_count() > best.cell_count()) {
                    validated = Some((sheet, validation));
                }
            }
        }
        if let Some((sheet, answers)) = validated {
            let answer_column = answers.ranges[0].first.column();
            let block = best_block(sheet, Some(answers), answer_column);
            return propose(
                sheet,
                block,
                Some(answer_column),
                workbook.list_values(answers, sheet),
            );
        }
        let mut best = &workbook.sheets[0];
        let mut best_found: Option<Block> = None;
        for sheet in &workbook.sheets {
            if let Some(block) = best_block(sheet, None, 0)
                && best_found
                    .as_ref()
                    .is_none_or(|b| block.length() > b.length())
            {
                best = sheet;
                best_found = Some(block);
            }
        }
        propose(best, best_found, None, Vec::new())
    }
}

/// The widest labelled row followed by a run of filled rows; among rows equally wide, the longest run; a
/// row inside a run already read is one of its items. With a validation, the header row labels the
/// answer column, and its run is one the validation covers.
fn best_block(
    sheet: &Sheet,
    answers: Option<&ListValidation>,
    answer_column: u32,
) -> Option<Block> {
    let mut headings: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (cell, value) in &sheet.cells {
        if let CellValue::Text(text) = value
            && !vectispire_kernel::text::java_strip(text).is_empty()
        {
            headings.entry(cell.row()).or_default().push(cell.column());
        }
    }
    let run_columns = |headings: &[u32]| -> Vec<u32> {
        headings
            .iter()
            .copied()
            .filter(|c| *c != answer_column)
            .collect()
    };
    let filled = |row: u32, columns: &[u32]| columns.iter().any(|c| !blank(sheet, *c, row));
    let candidates: Vec<(u32, Vec<u32>)> = headings
        .into_iter()
        .filter(|(row, columns)| {
            let labels_answer = answers.is_none() || columns.contains(&answer_column);
            columns.len() >= MIN_HEADER_COLUMNS
                && labels_answer
                && filled(row + 1, &run_columns(columns))
        })
        .collect();
    let widest = candidates.iter().map(|(_, c)| c.len()).max().unwrap_or(0);
    let mut best: Option<Block> = None;
    let mut read_through = 0;
    for (row, columns) in candidates {
        if columns.len() < widest || row <= read_through {
            continue;
        }
        let filled_by = run_columns(&columns);
        let mut last = row + 1;
        while last < MAX_ROW && last - row < MAX_ITEM_ROWS && filled(last + 1, &filled_by) {
            last += 1;
        }
        let block = Block {
            header_row: row,
            columns,
            first_row: row + 1,
            last_row: last,
        };
        read_through = last;
        if let Some(validation) = answers
            && !validation
                .ranges
                .iter()
                .any(|r| r.first.row() <= block.last_row && r.last.row() >= block.first_row)
        {
            continue;
        }
        if best.as_ref().is_none_or(|b| block.length() > b.length()) {
            best = Some(block);
        }
    }
    best
}

fn propose(
    sheet: &Sheet,
    found: Option<Block>,
    answer: Option<u32>,
    values: Vec<String>,
) -> Proposal {
    let mut columns = BTreeMap::new();
    let mut header = BTreeMap::new();
    if let Some(column) = answer {
        columns.insert(Column::Answer, cells::letters(column));
    }
    let Some(block) = found else {
        return Proposal {
            sheet: sheet.name.clone(),
            column_header_row: None,
            first_item_row: None,
            last_item_row: None,
            columns,
            header,
            answer_values: values,
        };
    };
    let left: Vec<u32> = block
        .columns
        .iter()
        .copied()
        .filter(|c| answer.is_none_or(|a| *c < a))
        .collect();
    if let Some(a) = answer
        && let Some(comment) = block.columns.iter().find(|c| **c > a)
    {
        columns.insert(Column::Comment, cells::letters(*comment));
    }
    // An identifier column in front of the domain (SEC-01, SEC-02…) is stepped over rather than taken
    // for the control: only that shape — one column, identifier-like, a grouped one after it.
    let mut next = usize::from(
        left.len() > 1
            && identifier_like(sheet, left[0], &block)
            && grouped(sheet, left[1], &block),
    );
    let first = next;
    let grouped_columns = [Column::Domain, Column::Objective];
    while next < left.len()
        && next - first < grouped_columns.len()
        && grouped(sheet, left[next], &block)
    {
        columns.insert(grouped_columns[next - first], cells::letters(left[next]));
        next += 1;
    }
    for column in [Column::Control, Column::Contact, Column::Kpi] {
        if next < left.len() {
            columns.insert(column, cells::letters(left[next]));
            next += 1;
        }
    }
    header_cells(sheet, block.header_row, &mut header);
    Proposal {
        sheet: sheet.name.clone(),
        column_header_row: Some(block.header_row),
        first_item_row: Some(block.first_row),
        last_item_row: Some(block.last_row),
        columns,
        header,
        answer_values: values,
    }
}

/// Written on every item row, and never twice the same: the shape of a line's identifier.
fn identifier_like(sheet: &Sheet, column: u32, block: &Block) -> bool {
    let mut seen = HashSet::new();
    (block.first_row..=block.last_row).all(|row| {
        at(column, row)
            .is_some_and(|cell| !sheet.blank(cell) && seen.insert(sheet.text(cell).to_owned()))
    })
}

/// Written on the first item row, and left blank on some row below: the fill-down shape.
fn grouped(sheet: &Sheet, column: u32, block: &Block) -> bool {
    !blank(sheet, column, block.first_row)
        && (block.first_row + 1..=block.last_row).any(|row| blank(sheet, column, row))
}

/// The label-and-value pairs above the header row, a merged title aside: the date is the one whose value
/// is a formula or a number, the product and the author the next two in reading order.
fn header_cells(sheet: &Sheet, header_row: u32, header: &mut BTreeMap<HeaderField, HeaderCell>) {
    let mut pairs = Vec::new();
    let mut dated = Vec::new();
    for row in 1..header_row {
        let mut skip_until = 0;
        for (label, value) in sheet.row(row) {
            let CellValue::Text(text) = value else {
                continue;
            };
            if label.column() <= skip_until || vectispire_kernel::text::java_strip(text).is_empty()
            {
                continue;
            }
            let merge: Option<CellRange> = sheet.merged_at(*label);
            if merge.is_some_and(|m| m.width() as usize >= MIN_HEADER_COLUMNS) {
                // A title across the sheet is a heading, not a label.
                continue;
            }
            let value_column = merge.map_or(label.column(), |m| m.last.column()) + 1;
            let Some(value_cell) = at(value_column, row) else {
                continue;
            };
            let Ok(pair) = HeaderCell::new(*label, value_cell) else {
                continue;
            };
            let is_date = matches!(
                sheet.value(value_cell),
                Some(CellValue::Formula { .. } | CellValue::Number(_))
            );
            if is_date {
                dated.push(pair);
            } else {
                pairs.push(pair);
            }
            skip_until = sheet
                .merged_at(value_cell)
                .map_or(value_column, |m| m.last.column());
        }
    }
    if let Some(date) = dated.first() {
        header.insert(HeaderField::Date, *date);
    }
    for (field, pair) in [HeaderField::Product, HeaderField::Author]
        .into_iter()
        .zip(pairs)
    {
        header.insert(field, pair);
    }
}

/// Whether a normalised text is empty — a blank control, which is not an item.
#[must_use]
pub fn is_blank_text(value: &str) -> bool {
    normalize(value).is_empty()
}

/// The cells a sign-off writes — every item row's answer and comment, every header value — that hold a
/// formula other cells depend on: writing there would leave them pointing at a formula that is gone.
/// Empty when a sign-off could fill the workbook in (`ChecklistRenderer.trial`'s refusal).
#[must_use]
pub fn written_formulas(
    sheet: &Sheet,
    layout: &Layout,
    rows: &[u32],
) -> Vec<super::UnrenderableCell> {
    let mut written: Vec<CellRef> = Vec::new();
    for row in rows {
        for column in [Column::Answer, Column::Comment] {
            if let Some(cell) = layout.column(column).and_then(|c| at(c, *row)) {
                written.push(cell);
            }
        }
    }
    written.extend(layout.header().values().map(|h| h.value));
    written.sort();
    written.dedup();
    written
        .into_iter()
        .filter_map(|cell| {
            sheet
                .depended_on
                .get(&cell)
                .map(|(kind, range)| super::UnrenderableCell {
                    cell: cell.to_string(),
                    kind: kind.clone(),
                    range: range.clone(),
                })
        })
        .collect()
}

/// `WrittenFormulaException`'s sentence.
#[must_use]
pub fn written_formulas_sentence(cells: &[super::UnrenderableCell]) -> String {
    const NAMED: usize = 10;
    let in_words = |c: &super::UnrenderableCell| {
        if c.kind == "array" {
            format!("{} (an array formula over {})", c.cell, c.range)
        } else {
            format!(
                "{} (the master of a formula shared across {})",
                c.cell, c.range
            )
        }
    };
    let mut named: Vec<String> = cells.iter().take(NAMED).map(in_words).collect();
    if cells.len() > NAMED {
        let more = format!(
            "{} and {} more",
            named.pop().unwrap_or_default(),
            cells.len() - NAMED
        );
        named.push(more);
    }
    let one = cells.len() == 1;
    format!(
        "{}{} of the checklist sheet {} Vectispire writes, and {} other cells depend on: writing an answer, a comment or a header value there would leave them pointing at a formula that is gone. Un-share the formula in the workbook — give each cell its own formula, or move it out of the cells the layout writes — and import the workbook again.",
        if one { "Cell " } else { "Cells " },
        named.join(", "),
        if one { "is a cell" } else { "are cells" },
        if one {
            "it holds a formula"
        } else {
            "each holds a formula"
        }
    )
}
