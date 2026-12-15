//! The organisation's workbook, filled in — Java's `ChecklistRenderer`, `EvidenceSheet` and `XmlCursor`
//! (decision 0032 §10). A pure function: the template's bytes, the layout its importer confirmed and the
//! statement in; the package's bytes out.
//!
//! **Every entry of the package is copied byte for byte**, except the checklist sheet's part — whose item
//! rows receive their answer and comment and whose header's value cells receive the product, the author and
//! the date — and, only as far as adding a sheet asks, the workbook part, its relationships and the content
//! types. Inside the sheet part, too, only the cells written change: a cell is replaced in the *text* of the
//! part, its style kept, every other byte where it was. Answers, comments and header words are inline
//! strings, so the shared-strings table is never touched.
//!
//! **The date is a value, the sign-off instant**, in the workbook's own date system; a formula there is
//! removed, and with it the calculation chain. A revision not signed off leaves its date cell empty.
//!
//! **The added sheet**, `Evidence`, after the template's own: one row per line — its answer, who gave it
//! and when, the measurement, what the two say together, the proofs — then who submitted and signed. A
//! revision not signed off opens with [`DRAFT_BANNER`].

use super::Invalid;
use super::cells::{CellRange, CellRef};
use super::document_zip::{self, Entry};
use super::layout::{Column, HeaderField, Layout};
use super::statement::{Act, Answer, Line, Measured, Proof, Statement};
use super::workbook::{self, MAX_CELL_TEXT, PackageEntry, Workbook};
use super::{UnrenderableCell, answers::SYSTEM_NAME};
use crate::checklists::cells::CellRefExt;
use crate::checklists::layout::LayoutExt;
use std::collections::{BTreeMap, HashMap, HashSet};
use vectispire_kernel::digest::sha256_hex;
use vectispire_kernel::instant::Instant;

pub const EVIDENCE_SHEET: &str = "Evidence";
/// The first line of a document nobody has signed: a draft, a submitted or a superseded revision.
pub const DRAFT_BANNER: &str = "Draft — not signed off";

const WORKSHEET_CONTENT_TYPE: &str =
    "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml";
const MAIN_NAMESPACE: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];

/// Why a workbook is not rendered.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RenderError {
    /// Past the reader's guards, or a part the renderer cannot write into.
    #[error("{0}")]
    Invalid(#[from] Invalid),
    /// Cells a sign-off writes that hold a formula others depend on — every one named.
    #[error("{}", super::layout::written_formulas_sentence(.0))]
    WrittenFormula(Vec<UnrenderableCell>),
    /// The rows given do not belong together: the template is not the statement's, or a line names a row
    /// outside the layout's items.
    #[error("{0}")]
    Mismatch(String),
}

fn invalid(sentence: impl Into<String>) -> RenderError {
    RenderError::Invalid(Invalid(sentence.into()))
}

/// What a cell receives.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CellWrite {
    Text(String),
    Number(String),
    /// Emptied: the cell stays, with its style, and holds nothing.
    Blank,
}

type Writes = BTreeMap<u32, BTreeMap<u32, CellWrite>>;

/// Renders the filled workbook.
///
/// # Errors
/// [`RenderError`]: the template does not hash to the statement's source, a line outside the items, past
/// the reader's guards, a cell a sign-off cannot write over.
pub fn render(
    template: &[u8],
    layout: &Layout,
    statement: &Statement,
) -> Result<Vec<u8>, RenderError> {
    if sha256_hex(template) != statement.template.source_sha256 {
        return Err(RenderError::Mismatch("The template's bytes do not hash to the version's source SHA-256: the document would claim to follow a workbook it was not written into.".to_owned()));
    }
    let limit = u64::try_from(template.len()).unwrap_or(u64::MAX);
    let book = Workbook::read(template, limit)?;
    if book.sheet(layout.sheet()).is_none() {
        return Err(invalid(format!(
            "The workbook has no sheet \"{}\", which its layout names.",
            layout.sheet()
        )));
    }
    let mut parts = Package::new(Workbook::entries(template, limit)?);

    let workbook_part = parts.main_part()?;
    let workbook_rels_part = workbook::relationships_of(&workbook_part);
    let book_parts = WorkbookParts::read(&parts.text(&workbook_part)?)?;
    let links = Relationship::read(&parts.text(&workbook_rels_part)?, &workbook_part)?;
    let checklist_sheet = book_parts
        .sheets
        .iter()
        .find(|s| s.name == layout.sheet())
        .ok_or_else(|| {
            invalid(format!(
                "The workbook part lists no sheet \"{}\".",
                layout.sheet()
            ))
        })?;
    let sheet_link = links
        .iter()
        .find(|l| l.id == checklist_sheet.relationship)
        .ok_or_else(|| invalid(format!("Sheet \"{}\" points at no part.", layout.sheet())))?;
    let sheet_part = sheet_link.target.clone();

    let patch = Patcher::new(
        &parts.text(&sheet_part)?,
        writes(layout, statement, book_parts.date1904)?,
    )
    .run()?;
    parts.replace(&sheet_part, &patch.xml)?;

    let mut content_types = parts.text("[content_types].xml")?;
    let mut workbook_rels = parts.text(&workbook_rels_part)?;
    if patch.formula_removed {
        for chain in links.iter().filter(|l| l.kind.ends_with("/calcChain")) {
            parts.drop(&chain.target);
            workbook_rels =
                splice::remove_element(&workbook_rels, "Relationship", "Id", &chain.id)?;
            content_types = splice::remove_override(&content_types, &chain.target)?;
        }
    }

    // The added sheet, beside the template's: its part in the workbook's folder, the next free number.
    let original = parts.original_name(&workbook_part)?;
    let folder = original[..original.rfind('/').map_or(0, |i| i + 1)].to_owned();
    let mut number = book_parts.sheets.len() + 1;
    while parts.has(&workbook::normalized_name(&format!(
        "{folder}worksheets/sheet{number}.xml"
    ))) {
        number += 1;
    }
    let evidence_file = format!("worksheets/sheet{number}.xml");
    let evidence_part = format!("{folder}{evidence_file}");
    let relationship_id = free_id(&links);
    let sheet_name = free_name(&book_parts.sheets);
    let worksheet_type = splice::override_type(&content_types, &sheet_part)?
        .unwrap_or_else(|| WORKSHEET_CONTENT_TYPE.to_owned());

    content_types = splice::insert_before_end(&content_types, "Types", |prefix| {
        format!(
            "<{prefix}Override PartName=\"/{}\" ContentType=\"{}\"/>",
            cursor::escape_attribute(&evidence_part),
            cursor::escape_attribute(&worksheet_type)
        )
    })?;
    workbook_rels = splice::insert_before_end(&workbook_rels, "Relationships", |prefix| {
        format!(
            "<{prefix}Relationship Id=\"{relationship_id}\" Type=\"{}\" Target=\"{evidence_file}\"/>",
            cursor::escape_attribute(&sheet_link.kind)
        )
    })?;
    let sheet_element = format!("{}sheet", checklist_sheet.tag_prefix);
    let id_attribute = &checklist_sheet.id_attribute;
    let declaration = checklist_sheet
        .id_declaration
        .as_ref()
        .map_or_else(String::new, |uri| {
            format!(
                " xmlns:{}=\"{}\"",
                &id_attribute[..id_attribute.find(':').unwrap_or(0)],
                cursor::escape_attribute(uri)
            )
        });
    let book_xml = splice::insert_before_end(&parts.text(&workbook_part)?, "sheets", |_| {
        format!(
            "<{sheet_element}{declaration} name=\"{}\" sheetId=\"{}\" {id_attribute}=\"{relationship_id}\"/>",
            cursor::escape_attribute(&sheet_name),
            book_parts.next_sheet_id
        )
    })?;

    parts.replace("[content_types].xml", &content_types)?;
    parts.replace(&workbook_rels_part, &workbook_rels)?;
    parts.replace(&workbook_part, &book_xml)?;
    parts.add(
        &evidence_part,
        &evidence_sheet(statement, layout, &patch.namespace),
    );
    Ok(parts.write())
}

/// Each cell the statement writes, row by row.
fn writes(layout: &Layout, statement: &Statement, date1904: bool) -> Result<Writes, RenderError> {
    let mut rows: Writes = BTreeMap::new();
    let required = |column: Column| {
        layout
            .column(column)
            .ok_or_else(|| invalid(format!("The layout names no {column} column.")))
    };
    let (answer_column, comment_column) = (required(Column::Answer)?, required(Column::Comment)?);
    for line in &statement.lines {
        let row = u32::try_from(line.row).unwrap_or(0);
        if row < layout.first_item_row() || row > layout.last_item_row() {
            return Err(RenderError::Mismatch(format!(
                "Line {} names row {}, outside the layout's items ({} to {}).",
                line.position,
                line.row,
                layout.first_item_row(),
                layout.last_item_row()
            )));
        }
        let cells = rows.entry(row).or_default();
        let answer = line.answer.as_ref();
        cells.insert(
            answer_column,
            answer.map_or(CellWrite::Blank, |given| {
                CellWrite::Text(word(layout, given))
            }),
        );
        cells.insert(
            comment_column,
            answer
                .and_then(|given| given.comment.clone())
                .filter(|c| !c.chars().all(vectispire_kernel::text::is_java_whitespace))
                .map_or(CellWrite::Blank, CellWrite::Text),
        );
    }
    for (field, cell) in layout.header() {
        let write = match field {
            HeaderField::Product => CellWrite::Text(
                statement
                    .header
                    .product
                    .clone()
                    .unwrap_or_else(|| "null".to_owned()),
            ),
            HeaderField::Author => CellWrite::Text(
                statement
                    .header
                    .author
                    .clone()
                    .unwrap_or_else(|| "null".to_owned()),
            ),
            HeaderField::Date => statement.header.date.map_or(CellWrite::Blank, |date| {
                CellWrite::Number(serial(date, date1904))
            }),
        };
        rows.entry(cell.value.row())
            .or_default()
            .insert(cell.value.column(), write);
    }
    Ok(rows)
}

/// The template's word for an answer — the layout's `AnswerWords.written`.
fn word(layout: &Layout, answer: &Answer) -> String {
    super::answers::ChecklistAnswer::parse(Some(&answer.value)).map_or_else(
        |_| answer.value.clone(),
        |given| layout.answers().written(given).to_owned(),
    )
}

/// An instant as a spreadsheet date: days since the workbook's epoch, the time of day as the fraction (ten
/// places, half-even), in UTC, to the second, trailing zeros stripped — `BigDecimal.toPlainString`. The 1900
/// system counts from 1899-12-30.
#[must_use]
pub fn serial(instant: Instant, date1904: bool) -> String {
    let at = instant.offset_date_time();
    let epoch = if date1904 {
        time::Date::from_calendar_date(1904, time::Month::January, 1)
    } else {
        time::Date::from_calendar_date(1899, time::Month::December, 30)
    }
    .unwrap_or(time::Date::MIN);
    let days = i128::from((at.date() - epoch).whole_days());
    let seconds = i128::from(at.time().hour()) * 3600
        + i128::from(at.time().minute()) * 60
        + i128::from(at.time().second());
    const SCALE: i128 = 10_000_000_000;
    let numerator = seconds * SCALE;
    let (quotient, remainder) = (numerator / 86_400, numerator % 86_400);
    let fraction = match (remainder * 2).cmp(&86_400) {
        std::cmp::Ordering::Greater => quotient + 1,
        std::cmp::Ordering::Equal if quotient % 2 == 1 => quotient + 1,
        _ => quotient,
    };
    let total = days * SCALE + fraction;
    let (whole, part) = (total / SCALE, total % SCALE);
    let digits = format!("{part:010}");
    let digits = digits.trim_end_matches('0');
    if digits.is_empty() {
        whole.to_string()
    } else {
        format!("{whole}.{digits}")
    }
}

fn free_id(links: &[Relationship]) -> String {
    let taken: HashSet<&str> = links.iter().map(|l| l.id.as_str()).collect();
    let mut n = links.len() + 1;
    while taken.contains(format!("rId{n}").as_str()) {
        n += 1;
    }
    format!("rId{n}")
}

/// `Evidence`, or `Evidence (2)` when the template already has a sheet of that name.
fn free_name(sheets: &[SheetEntry]) -> String {
    let taken: HashSet<String> = sheets.iter().map(|s| s.name.to_lowercase()).collect();
    let mut name = EVIDENCE_SHEET.to_owned();
    let mut n = 2;
    while taken.contains(&name.to_lowercase()) {
        name = format!("{EVIDENCE_SHEET} ({n})");
        n += 1;
    }
    name
}

/// The package's entries by normalised name, and what is replaced, dropped and added.
struct Package {
    entries: Vec<PackageEntry>,
    index: HashMap<String, usize>,
    replaced: HashMap<usize, Vec<u8>>,
    dropped: HashSet<usize>,
    added: Vec<(String, Vec<u8>)>,
}

impl Package {
    fn new(entries: Vec<PackageEntry>) -> Self {
        let index = entries
            .iter()
            .enumerate()
            .filter(|(_, e)| !e.directory)
            .map(|(i, e)| (workbook::normalized_name(&e.name), i))
            .collect();
        Self {
            entries,
            index,
            replaced: HashMap::new(),
            dropped: HashSet::new(),
            added: Vec::new(),
        }
    }

    fn has(&self, part: &str) -> bool {
        self.index.contains_key(part)
    }

    fn required(&self, part: &str) -> Result<usize, RenderError> {
        self.index.get(part).copied().ok_or_else(|| {
            invalid(format!(
                "The workbook refers to part {}, which the package does not hold.",
                vectispire_kernel::text::truncate_utf16(part, 120)
            ))
        })
    }

    fn original_name(&self, part: &str) -> Result<String, RenderError> {
        Ok(self.entries[self.required(part)?].name.clone())
    }

    fn main_part(&self) -> Result<String, RenderError> {
        Relationship::read(&self.text("_rels/.rels")?, "")?
            .into_iter()
            .find(|l| l.kind.ends_with("/officeDocument"))
            .map(|l| l.target)
            .ok_or_else(|| invalid("The package holds no workbook part."))
    }

    /// A part's text: UTF-8 only — what Office writes, and what the reader accepted.
    fn text(&self, part: &str) -> Result<String, RenderError> {
        let at = self.required(part)?;
        let bytes = self.replaced.get(&at).unwrap_or(&self.entries[at].bytes);
        if bytes.len() >= 2 && matches!((bytes[0], bytes[1]), (0xFE, 0xFF) | (0xFF, 0xFE)) {
            return Err(invalid(format!(
                "Part {part} is written in UTF-16, which the renderer does not write into."
            )));
        }
        let body = bytes.strip_prefix(UTF8_BOM).unwrap_or(bytes);
        let text = String::from_utf8_lossy(body).into_owned();
        if text.starts_with("<?xml") {
            let head: String = text.chars().take(200).collect();
            if let Some(declared) = declared_encoding(&head)
                && !declared.eq_ignore_ascii_case("UTF-8")
            {
                return Err(invalid(format!(
                    "Part {part} is written in {}, which the renderer does not write into.",
                    vectispire_kernel::text::truncate_utf16(&declared, 20)
                )));
            }
        }
        Ok(text)
    }

    fn replace(&mut self, part: &str, text: &str) -> Result<(), RenderError> {
        let at = self.required(part)?;
        let mut encoded = Vec::with_capacity(text.len() + 3);
        if self.entries[at].bytes.starts_with(UTF8_BOM) {
            encoded.extend_from_slice(UTF8_BOM);
        }
        encoded.extend_from_slice(text.as_bytes());
        self.replaced.insert(at, encoded);
        Ok(())
    }

    fn drop(&mut self, part: &str) {
        if let Some(at) = self.index.get(part) {
            self.dropped.insert(*at);
        }
    }

    fn add(&mut self, name: &str, text: &str) {
        self.added.push((name.to_owned(), text.as_bytes().to_vec()));
    }

    fn write(self) -> Vec<u8> {
        let mut written: Vec<Entry> = Vec::with_capacity(self.entries.len() + self.added.len());
        for (i, entry) in self.entries.iter().enumerate() {
            if self.dropped.contains(&i) {
                continue;
            }
            written.push(Entry {
                name: entry.name.clone(),
                bytes: self
                    .replaced
                    .get(&i)
                    .cloned()
                    .unwrap_or_else(|| entry.bytes.clone()),
                stored: entry.stored,
                directory: entry.directory,
                deflated: None,
            });
        }
        written.extend(
            self.added
                .into_iter()
                .map(|(name, bytes)| Entry::of(name, bytes)),
        );
        document_zip::write(&written)
    }
}

/// `encoding\s*=\s*["']([^"']+)["']`, the first match.
fn declared_encoding(head: &str) -> Option<String> {
    let mut rest = head;
    while let Some(at) = rest.find("encoding") {
        let after = rest[at + "encoding".len()..].trim_start_matches(|c: char| c.is_whitespace());
        if let Some(value) = after.strip_prefix('=') {
            let value = value.trim_start_matches(|c: char| c.is_whitespace());
            if let Some(quote) = value.chars().next().filter(|c| *c == '"' || *c == '\'') {
                let body = &value[1..];
                if let Some(end) = body.find(['"', '\''])
                    && end > 0
                {
                    let _ = quote;
                    return Some(body[..end].to_owned());
                }
            }
        }
        rest = &rest[at + "encoding".len()..];
    }
    None
}

/// A relationship of a part, its target resolved to a part name.
#[derive(Debug, Clone)]
struct Relationship {
    id: String,
    kind: String,
    target: String,
}

impl Relationship {
    fn read(xml: &str, source: &str) -> Result<Vec<Self>, RenderError> {
        let mut found = Vec::new();
        let mut tags = cursor::Cursor::new(xml);
        while let Some(tag) = tags.next()? {
            if tag.opens()
                && tag.local() == "Relationship"
                && let (Some(target), Some(kind)) = (tag.attribute("Target"), tag.attribute("Type"))
            {
                found.push(Self {
                    id: tag.attribute("Id").unwrap_or_default(),
                    kind: vectispire_kernel::text::java_strip(&kind).to_owned(),
                    target: workbook::resolve(source, vectispire_kernel::text::java_strip(&target)),
                });
            }
        }
        Ok(found)
    }
}

/// A sheet the workbook part lists.
#[derive(Debug, Clone)]
struct SheetEntry {
    name: String,
    relationship: String,
    /// The relationship attribute's qualified name, as the workbook spells it (`r:id`).
    id_attribute: String,
    /// The namespace of that prefix, when the element declared it itself.
    id_declaration: Option<String>,
    tag_prefix: String,
}

#[derive(Debug, Clone)]
struct WorkbookParts {
    sheets: Vec<SheetEntry>,
    date1904: bool,
    next_sheet_id: i64,
}

impl WorkbookParts {
    fn read(xml: &str) -> Result<Self, RenderError> {
        let mut sheets = Vec::new();
        let mut date1904 = false;
        let mut max_id: i64 = 0;
        let mut tags = cursor::Cursor::new(xml);
        while let Some(tag) = tags.next()? {
            if !tag.opens() {
                continue;
            }
            if tag.local() == "workbookPr" {
                let value = tag.attribute("date1904").unwrap_or_else(|| "0".to_owned());
                let value = vectispire_kernel::text::java_strip(&value);
                date1904 = value == "1" || value.eq_ignore_ascii_case("true");
            } else if tag.local() == "sheet" {
                let id = tag
                    .attributes
                    .iter()
                    .find(|a| a.prefixed() && a.local() == "id" && !a.name.starts_with("xmlns:"))
                    .ok_or_else(|| invalid("The workbook lists a sheet without a part."))?;
                let prefix = &id.name[..id.name.find(':').unwrap_or(0)];
                sheets.push(SheetEntry {
                    name: tag.attribute("name").unwrap_or_default(),
                    relationship: id.value(),
                    id_attribute: id.name.clone(),
                    id_declaration: tag.attribute(&format!("xmlns:{prefix}")),
                    tag_prefix: tag.prefix().to_owned(),
                });
                if let Some(number) = tag
                    .attribute("sheetId")
                    .and_then(|v| vectispire_kernel::text::java_strip(&v).parse::<i32>().ok())
                {
                    max_id = max_id.max(i64::from(number));
                }
            }
        }
        Ok(Self {
            sheets,
            date1904,
            next_sheet_id: max_id + 1,
        })
    }
}

/// Edits of the content types, the relationships and the workbook part: one element in, one out.
mod splice {
    use super::{RenderError, cursor, invalid};

    /// `element` written just before the end tag of `parent`, with the parent's prefix.
    pub(super) fn insert_before_end(
        xml: &str,
        parent: &str,
        element: impl Fn(&str) -> String,
    ) -> Result<String, RenderError> {
        let mut tags = cursor::Cursor::new(xml);
        while let Some(tag) = tags.next()? {
            if tag.local() == parent && tag.kind == cursor::Kind::End {
                return Ok(format!(
                    "{}{}{}",
                    &xml[..tag.start],
                    element(tag.prefix()),
                    &xml[tag.start..]
                ));
            }
            if tag.local() == parent && tag.kind == cursor::Kind::Empty {
                return Ok(format!(
                    "{}{}{}</{}>{}",
                    &xml[..tag.start],
                    cursor::rewrite(&tag, &[], &[], true),
                    element(tag.prefix()),
                    tag.name,
                    &xml[tag.end..]
                ));
            }
        }
        Err(invalid(format!(
            "A part of the workbook has no {parent} element to add to."
        )))
    }

    /// Removes the `element` whose `attribute` is `value`, with its content if it has one.
    pub(super) fn remove_element(
        xml: &str,
        element: &str,
        attribute: &str,
        value: &str,
    ) -> Result<String, RenderError> {
        let mut tags = cursor::Cursor::new(xml);
        while let Some(tag) = tags.next()? {
            if tag.opens()
                && tag.local() == element
                && tag.attribute(attribute).as_deref() == Some(value)
            {
                let mut end = tag.end;
                if tag.kind == cursor::Kind::Start {
                    while let Some(inner) = tags.next()? {
                        if inner.kind == cursor::Kind::End && inner.local() == element {
                            end = inner.end;
                            break;
                        }
                    }
                }
                return Ok(format!("{}{}", &xml[..tag.start], &xml[end..]));
            }
        }
        Ok(xml.to_owned())
    }

    fn override_of(content_types: &str, part: &str) -> Result<Option<cursor::Tag>, RenderError> {
        let mut tags = cursor::Cursor::new(content_types);
        while let Some(tag) = tags.next()? {
            if tag.opens()
                && tag.local() == "Override"
                && tag
                    .attribute("PartName")
                    .is_some_and(|name| super::workbook::normalized_name(&name) == part)
            {
                return Ok(Some(tag));
            }
        }
        Ok(None)
    }

    pub(super) fn remove_override(content_types: &str, part: &str) -> Result<String, RenderError> {
        match override_of(content_types, part)?.and_then(|tag| tag.attribute("PartName")) {
            Some(name) => remove_element(content_types, "Override", "PartName", &name),
            None => Ok(content_types.to_owned()),
        }
    }

    pub(super) fn override_type(
        content_types: &str,
        part: &str,
    ) -> Result<Option<String>, RenderError> {
        Ok(override_of(content_types, part)?
            .and_then(|tag| tag.attribute("ContentType"))
            .map(|t| vectispire_kernel::text::java_strip(&t).to_owned()))
    }
}

/// The checklist sheet with its cells written.
struct Patch {
    xml: String,
    formula_removed: bool,
    /// The namespace the sheet's root binds its elements to — the added sheet uses it too.
    namespace: String,
}

/// Walks the sheet's tags once, copying the text between the places it writes. A row the template does
/// not have is created in row order; a cell likewise in column order; a cell it has is replaced whole,
/// keeping its reference and its style.
struct Patcher<'a> {
    xml: &'a str,
    writes: Writes,
    pending: Writes,
    tags: cursor::Cursor<'a>,
    out: String,
    copied: usize,
    formula_removed: bool,
    depended_on: Vec<UnrenderableCell>,
    prefix: String,
    namespace: String,
}

impl<'a> Patcher<'a> {
    fn new(xml: &'a str, writes: Writes) -> Self {
        Self {
            xml,
            pending: writes.clone(),
            writes,
            tags: cursor::Cursor::new(xml),
            out: String::with_capacity(xml.len() + 4096),
            copied: 0,
            formula_removed: false,
            depended_on: Vec::new(),
            prefix: String::new(),
            namespace: MAIN_NAMESPACE.to_owned(),
        }
    }

    fn run(mut self) -> Result<Patch, RenderError> {
        let mut in_sheet_data = false;
        let mut seen_root = false;
        let mut last_row = 0_u32;
        while let Some(tag) = self.tags.next()? {
            if !seen_root && tag.opens() {
                seen_root = true;
                let root_prefix = tag.prefix();
                let declaration = if root_prefix.is_empty() {
                    "xmlns".to_owned()
                } else {
                    format!("xmlns:{}", &root_prefix[..root_prefix.len() - 1])
                };
                self.namespace = tag
                    .attribute(&declaration)
                    .unwrap_or_else(|| MAIN_NAMESPACE.to_owned());
            }
            if !in_sheet_data {
                if tag.local() == "dimension" && tag.opens() {
                    self.widen_dimension(&tag);
                } else if tag.local() == "sheetData" && tag.opens() {
                    self.prefix = tag.prefix().to_owned();
                    if tag.kind == cursor::Kind::Empty {
                        self.copy_to(tag.start);
                        self.out.push_str(&cursor::rewrite(&tag, &[], &[], true));
                        self.append_rows_before(u32::MAX);
                        self.out.push_str(&format!("</{}>", tag.name));
                        self.copied = tag.end;
                    } else {
                        in_sheet_data = true;
                    }
                }
                continue;
            }
            if tag.local() == "sheetData" && tag.kind == cursor::Kind::End {
                self.copy_to(tag.start);
                self.append_rows_before(u32::MAX);
                in_sheet_data = false;
            } else if tag.local() == "row" && tag.opens() {
                let r = tag.attribute("r");
                let number = match &r {
                    Some(value) => row_number(value)?,
                    None => last_row + 1,
                };
                let inserted = self.pending.range(..number).next().is_some();
                if inserted {
                    self.copy_to(tag.start);
                    self.append_rows_before(number);
                }
                last_row = number;
                let cells = self.pending.remove(&number);
                // A row placed by its order alone follows the one before it: after a row inserted before
                // it, it states its number, or it would take the inserted row's.
                let fix_number = inserted && r.is_none();
                match cells {
                    None => {
                        if fix_number {
                            self.retag(&tag, &[("r", number.to_string())], &[], false);
                        }
                    }
                    Some(cells) => self.edit_row(&tag, number, cells, fix_number)?,
                }
            }
        }
        if let Some(first) = self.pending.keys().next() {
            return Err(invalid(format!(
                "The checklist sheet has no sheetData to write rows {first} to."
            )));
        }
        // Every such cell named at once: one refusal per cell would have the person import again for each.
        if !self.depended_on.is_empty() {
            return Err(RenderError::WrittenFormula(self.depended_on));
        }
        self.out.push_str(&self.xml[self.copied..]);
        Ok(Patch {
            xml: self.out,
            formula_removed: self.formula_removed,
            namespace: self.namespace,
        })
    }

    fn edit_row(
        &mut self,
        row: &cursor::Tag,
        number: u32,
        cells: BTreeMap<u32, CellWrite>,
        fix_number: bool,
    ) -> Result<(), RenderError> {
        let mut set: Vec<(&str, String)> = Vec::new();
        let mut remove: Vec<&str> = Vec::new();
        if fix_number {
            set.push(("r", number.to_string()));
        }
        // `spans` names the columns a row's cells lie in; a cell written outside it makes the hint a lie.
        if let Some(spans) = row.attribute("spans")
            && !cells.keys().all(|column| within(&spans, *column))
        {
            remove.push("spans");
        }
        if row.kind == cursor::Kind::Empty {
            self.copy_to(row.start);
            self.out
                .push_str(&cursor::rewrite(row, &set, &remove, true));
            for (column, write) in &cells {
                let cell = self.cell(*column, number, None, write)?;
                self.out.push_str(&cell);
            }
            self.out.push_str(&format!("</{}>", row.name));
            self.copied = row.end;
            return Ok(());
        }
        if !set.is_empty() || !remove.is_empty() {
            self.retag(row, &set, &remove, false);
        }
        let mut remaining = cells;
        let mut last_column = 0_u32;
        while let Some(tag) = self.tags.next()? {
            if tag.local() == "row" && tag.kind == cursor::Kind::End {
                self.copy_to(tag.start);
                for (column, write) in std::mem::take(&mut remaining) {
                    let cell = self.cell(column, number, None, &write)?;
                    self.out.push_str(&cell);
                }
                return Ok(());
            }
            if tag.local() != "c" || !tag.opens() {
                continue;
            }
            let r = tag.attribute("r");
            let column = r
                .as_deref()
                .and_then(CellRef::parse)
                .map_or(last_column + 1, CellRef::column);
            let before: Vec<u32> = remaining.range(..column).map(|(c, _)| *c).collect();
            let inserted = !before.is_empty();
            if inserted {
                self.copy_to(tag.start);
                for earlier in before {
                    if let Some(write) = remaining.remove(&earlier) {
                        let cell = self.cell(earlier, number, None, &write)?;
                        self.out.push_str(&cell);
                    }
                }
            }
            last_column = column;
            if let Some(write) = remaining.remove(&column) {
                let reference = at(column, number)?;
                let end = self.cell_end(&tag, reference)?;
                self.copy_to(tag.start);
                let cell = self.cell(column, number, raw_style(&tag), &write)?;
                self.out.push_str(&cell);
                self.copied = end;
            } else if inserted && r.is_none() {
                self.retag(&tag, &[("r", at(column, number)?.to_string())], &[], false);
            }
        }
        Err(invalid(format!(
            "Row {number} of the checklist sheet does not end."
        )))
    }

    /// Where a cell's element ends, noting a formula it held and refusing one others depend on.
    fn cell_end(&mut self, cell: &cursor::Tag, reference: CellRef) -> Result<usize, RenderError> {
        if cell.kind == cursor::Kind::Empty {
            return Ok(cell.end);
        }
        while let Some(tag) = self.tags.next()? {
            if tag.local() == "f" && tag.opens() {
                self.formula_removed = true;
                let kind = tag.attribute("t").unwrap_or_else(|| "normal".to_owned());
                if let Some(range) = tag.attribute("ref")
                    && (kind == "shared" || kind == "array")
                    && !CellRange::parse(&range).is_some_and(|r| r.first == r.last)
                {
                    self.depended_on.push(UnrenderableCell {
                        cell: reference.to_string(),
                        kind,
                        range: vectispire_kernel::text::truncate_utf16(
                            vectispire_kernel::text::java_strip(&range),
                            30,
                        )
                        .to_owned(),
                    });
                }
            }
            if tag.local() == "c" && tag.kind == cursor::Kind::End {
                return Ok(tag.end);
            }
        }
        Err(invalid(format!(
            "Cell {reference} of the checklist sheet does not end."
        )))
    }

    fn append_rows_before(&mut self, limit: u32) {
        let before: Vec<u32> = self.pending.range(..limit).map(|(r, _)| *r).collect();
        for number in before {
            let Some(cells) = self.pending.remove(&number) else {
                continue;
            };
            self.out
                .push_str(&format!("<{}row r=\"{number}\">", self.prefix));
            for (column, write) in &cells {
                if let Ok(cell) = self.cell(*column, number, None, write) {
                    self.out.push_str(&cell);
                }
            }
            self.out.push_str(&format!("</{}row>", self.prefix));
        }
    }

    fn cell(
        &self,
        column: u32,
        row: u32,
        raw_style: Option<&str>,
        write: &CellWrite,
    ) -> Result<String, RenderError> {
        let p = &self.prefix;
        let mut cell = format!("<{p}c r=\"{}\"", at(column, row)?);
        if let Some(style) = raw_style {
            cell.push_str(&format!(" s=\"{style}\""));
        }
        match write {
            CellWrite::Text(text) => cell.push_str(&format!(
                " t=\"inlineStr\"><{p}is><{p}t xml:space=\"preserve\">{}</{p}t></{p}is></{p}c>",
                cursor::escape_text(vectispire_kernel::text::truncate_utf16(text, MAX_CELL_TEXT))
            )),
            CellWrite::Number(literal) => {
                cell.push_str(&format!("><{p}v>{literal}</{p}v></{p}c>"));
            }
            CellWrite::Blank => cell.push_str("/>"),
        }
        Ok(cell)
    }

    fn widen_dimension(&mut self, tag: &cursor::Tag) {
        let Some(range) = tag.attribute("ref").as_deref().and_then(CellRange::parse) else {
            return;
        };
        let (Some(first_written), Some(last_written)) =
            (self.writes.keys().next(), self.writes.keys().last())
        else {
            return;
        };
        let (first, last) = (range.first, range.last);
        let first_row = first.row().min(*first_written);
        let last_row = last.row().max(*last_written);
        let mut first_column = first.column();
        let mut last_column = last.column();
        for cells in self.writes.values() {
            if let (Some(a), Some(b)) = (cells.keys().next(), cells.keys().last()) {
                first_column = first_column.min(*a);
                last_column = last_column.max(*b);
            }
        }
        let (Ok(from), Ok(to)) = (
            CellRef::new(first_column, first_row),
            CellRef::new(last_column, last_row),
        ) else {
            return;
        };
        let widened = if from == to {
            from.to_string()
        } else {
            format!("{from}:{to}")
        };
        if tag.attribute("ref").as_deref() != Some(widened.as_str()) {
            self.retag(tag, &[("ref", widened)], &[], false);
        }
    }

    fn retag(&mut self, tag: &cursor::Tag, set: &[(&str, String)], remove: &[&str], open: bool) {
        self.copy_to(tag.start);
        self.out.push_str(&cursor::rewrite(tag, set, remove, open));
        self.copied = tag.end;
    }

    fn copy_to(&mut self, offset: usize) {
        self.out.push_str(&self.xml[self.copied..offset]);
        self.copied = offset;
    }
}

fn at(column: u32, row: u32) -> Result<CellRef, RenderError> {
    CellRef::new(column, row).map_err(RenderError::Invalid)
}

fn row_number(value: &str) -> Result<u32, RenderError> {
    vectispire_kernel::text::java_strip(value)
        .parse::<u32>()
        .map_err(|_| {
            invalid(format!(
                "The checklist sheet numbers a row \"{}\".",
                vectispire_kernel::text::truncate_utf16(value, 20)
            ))
        })
}

/// Whether a column lies within a row's `spans`, "1:7" or several such, space-separated.
fn within(spans: &str, column: u32) -> bool {
    for span in vectispire_kernel::text::java_strip(spans).split_whitespace() {
        let bounds: Vec<&str> = span.split(':').collect();
        let (Some(from), Some(to)) = (bounds.first(), bounds.last()) else {
            return false;
        };
        match (from.parse::<u32>(), to.parse::<u32>()) {
            (Ok(from), Ok(to)) if column >= from && column <= to => return true,
            (Ok(_), Ok(_)) => {}
            _ => return false,
        }
    }
    false
}

/// The style attribute exactly as written, which the replacement keeps.
fn raw_style(cell: &cursor::Tag) -> Option<&str> {
    cell.attributes
        .iter()
        .find(|a| a.name == "s")
        .map(|a| a.raw.as_str())
}

// ------------------------------------------------------------------ the added sheet

const COLUMNS: [&str; 10] = [
    "Line",
    "Control",
    "Answer",
    "Answered by",
    "Answered at",
    "Measurement",
    "As of",
    "Answer and measurement",
    "Measurement evidence",
    "Proofs",
];
const WIDTHS: [u32; 10] = [6, 48, 14, 20, 22, 22, 22, 24, 60, 70];

enum Value {
    Number(i64),
    Text(String),
}

/// `EvidenceSheet.xml`: in English whatever the template's language, every instant as UTC ISO 8601 text.
fn evidence_sheet(statement: &Statement, layout: &Layout, namespace: &str) -> String {
    let text = |s: &str| Value::Text(s.to_owned());
    let mut rows: Vec<Vec<Value>> = vec![vec![Value::Text(banner(statement))], Vec::new()];
    rows.push(COLUMNS.iter().map(|c| text(c)).collect());
    for line in &statement.lines {
        rows.push(line_row(line, layout));
    }
    rows.push(Vec::new());
    rows.push(vec![
        text("Project"),
        Value::Text(format!(
            "{} ({})",
            statement.project.name, statement.project.id
        )),
    ]);
    rows.push(vec![
        text("Revision"),
        Value::Number(i64::from(statement.revision)),
    ]);
    let template = &statement.template;
    let label = template
        .label
        .as_deref()
        .filter(|l| !l.chars().all(vectispire_kernel::text::is_java_whitespace))
        .map_or_else(String::new, |l| format!(" ({l})"));
    rows.push(vec![
        text("Template"),
        Value::Text(format!(
            "{} — {}, version {}{label}",
            template.slug, template.name, template.version
        )),
    ]);
    rows.push(vec![
        text("Template source SHA-256"),
        text(&template.source_sha256),
    ]);
    rows.push(vec![
        text("Opened by"),
        Value::Text(statement.opened.as_ref().map_or_else(String::new, act)),
    ]);
    rows.push(vec![
        text("Submitted by"),
        Value::Text(
            statement
                .submitted
                .as_ref()
                .map_or_else(|| "not submitted".to_owned(), act),
        ),
    ]);
    rows.push(vec![
        text("Signed off by"),
        Value::Text(
            statement
                .signed_off
                .as_ref()
                .map_or_else(|| "not signed off".to_owned(), act),
        ),
    ]);
    rows.push(vec![
        text("Four-eyes rule"),
        text(four_eyes(statement.four_eyes_required)),
    ]);
    rows.push(vec![
        text("Produced by"),
        Value::Text(format!(
            "Vectispire {} at {}",
            statement
                .product_version
                .as_deref()
                .unwrap_or("(version not stated by the build)"),
            statement.produced_at.java_string()
        )),
    ]);
    rows.push(vec![text("Instants"), text("UTC, ISO 8601")]);

    let mut sheet = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<worksheet xmlns=\"{}\"><cols>",
        cursor::escape_attribute(namespace)
    );
    for (i, width) in WIDTHS.iter().enumerate() {
        sheet.push_str(&format!(
            "<col min=\"{0}\" max=\"{0}\" width=\"{width}\" customWidth=\"1\"/>",
            i + 1
        ));
    }
    sheet.push_str("</cols><sheetData>");
    for (r, row) in rows.iter().enumerate() {
        if row.is_empty() {
            continue;
        }
        sheet.push_str(&format!("<row r=\"{}\">", r + 1));
        for (c, value) in row.iter().enumerate() {
            let reference = format!(
                "{}{}",
                super::cells::letters(u32::try_from(c + 1).unwrap_or(1)),
                r + 1
            );
            match value {
                Value::Number(n) => sheet.push_str(&format!("<c r=\"{reference}\"><v>{n}</v></c>")),
                Value::Text(t) if !t.is_empty() => sheet.push_str(&format!(
                    "<c r=\"{reference}\" t=\"inlineStr\"><is><t xml:space=\"preserve\">{}</t></is></c>",
                    cursor::escape_text(vectispire_kernel::text::truncate_utf16(t, MAX_CELL_TEXT))
                )),
                Value::Text(_) => {}
            }
        }
        sheet.push_str("</row>");
    }
    sheet.push_str("</sheetData></worksheet>");
    sheet
}

fn line_row(line: &Line, layout: &Layout) -> Vec<Value> {
    let answer = line.answer.as_ref();
    let measured = line.measurement.as_ref();
    let at = |i: Option<Instant>| i.map_or_else(String::new, Instant::java_string);
    vec![
        Value::Number(i64::from(line.position)),
        Value::Text(line.control.clone().unwrap_or_else(|| "null".to_owned())),
        Value::Text(answer.map_or_else(|| "unanswered".to_owned(), |a| word(layout, a))),
        Value::Text(answer.map_or_else(String::new, answered_by)),
        Value::Text(answer.map_or_else(String::new, |a| at(a.answered_at))),
        Value::Text(measured.map_or_else(|| "not measured here".to_owned(), outcome)),
        Value::Text(measured.map_or_else(String::new, |m| at(m.as_of))),
        Value::Text(reconciliation(line.reconciliation.as_deref())),
        Value::Text(measured.map_or_else(String::new, evidence)),
        Value::Text(proofs(&line.evidence)),
    ]
}

/// The first line: whether anybody signed what follows.
#[must_use]
pub fn banner(statement: &Statement) -> String {
    let signed_off = statement.signed_off.as_ref();
    match signed_off {
        Some(act) if statement.signed => format!(
            "Signed off by {} at {} — this document was produced and signed with the sign-off.",
            name(act),
            act.at.map_or_else(String::new, Instant::java_string)
        ),
        Some(act) => format!(
            "Signed off by {} at {} — but no signed document was produced then: this rendering is not signed.",
            name(act),
            act.at.map_or_else(String::new, Instant::java_string)
        ),
        None => DRAFT_BANNER.to_owned(),
    }
}

fn name(act: &Act) -> String {
    act.by.clone().unwrap_or_else(|| "null".to_owned())
}

fn act(act: &Act) -> String {
    format!(
        "{} at {}",
        name(act),
        act.at.map_or_else(String::new, Instant::java_string)
    )
}

fn answered_by(answer: &Answer) -> String {
    // By the kind, never the name: an account called "Vectispire" is a person, and says so.
    let mut by = if answer.automatic() {
        format!("{SYSTEM_NAME} (automatic, from its measurement)")
    } else {
        answer
            .answered_by
            .clone()
            .unwrap_or_else(|| "null".to_owned())
    };
    if let Some(carrier) = &answer.carried_by {
        by.push_str(&format!(" (carried by {carrier})"));
    }
    if let Some(s) = &answer.suggested {
        by.push_str(&format!(
            " — from a model's suggestion, {} ({} {}{}, prompt {}{})",
            if s.as_suggested {
                "kept as suggested"
            } else {
                "edited"
            },
            s.provider,
            s.model,
            s.model_identity
                .as_deref()
                .map_or_else(String::new, |identity| format!(", {identity}")),
            s.prompt_version,
            s.exchange_sha256
                .as_deref()
                .map_or_else(String::new, |sha| format!(", exchange {sha}")),
        ));
    }
    if answer.needs_confirmation {
        by.push_str(" — awaiting confirmation");
    }
    by
}

fn outcome(measured: &Measured) -> String {
    let outcome = measured.outcome.replace('_', " ");
    match &measured.reason {
        None => outcome,
        Some(reason) => format!("{outcome} ({})", reason.replace('_', " ")),
    }
}

fn evidence(measured: &Measured) -> String {
    format!(
        "{} — evidence SHA-256 {}{}",
        measured.summary.as_deref().unwrap_or("null"),
        measured.evidence_digest.as_deref().unwrap_or("null"),
        if measured.purpose == "read" {
            "; computed for this rendering"
        } else {
            ""
        }
    )
}

/// The reconciliation in the words the screen and the ADR use.
fn reconciliation(wire_name: Option<&str>) -> String {
    match wire_name {
        None => String::new(),
        Some("declared_not_measured") => "declared, not measured".to_owned(),
        Some("excluded") => "excluded (not applicable)".to_owned(),
        Some(other) => other.replace('_', " "),
    }
}

fn proofs(proofs: &[Proof]) -> String {
    proofs
        .iter()
        .filter(|p| p.withdrawn_at.is_none())
        .map(|p| {
            let what = if p.kind == "file" {
                format!(
                    "file {} SHA-256 {}",
                    p.file_name.as_deref().unwrap_or("null"),
                    p.sha256.as_deref().unwrap_or("null")
                )
            } else {
                format!("link {}", p.link.as_deref().unwrap_or("null"))
            };
            format!(
                "{what}, performed on {}{}",
                p.performed_on.as_deref().unwrap_or("null"),
                p.valid_until
                    .as_deref()
                    .map_or_else(String::new, |d| format!(", valid until {d}"))
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn four_eyes(required: Option<bool>) -> &'static str {
    match required {
        None => "not signed off: no rule has applied yet",
        Some(true) => "required — the signer is none of the revision's authors",
        Some(false) => "not required — the platform's four-eyes setting was off at the sign-off",
    }
}

/// The tags of an XML part with their offsets — Java's `XmlCursor`. Only on parts the workbook reader has
/// already read (no DOCTYPE, well-formed); it resolves nothing but the predefined entities and character
/// references.
mod cursor {
    use super::{RenderError, invalid};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum Kind {
        Start,
        End,
        Empty,
    }

    /// An attribute as written: its qualified name, its value undecoded, and its quote.
    #[derive(Debug, Clone)]
    pub(super) struct Attribute {
        pub name: String,
        pub raw: String,
        pub quote: char,
    }

    impl Attribute {
        pub(super) fn value(&self) -> String {
            decode(&self.raw)
        }

        pub(super) fn local(&self) -> &str {
            self.name
                .split_once(':')
                .map_or(&self.name, |(_, local)| local)
        }

        pub(super) fn prefixed(&self) -> bool {
            self.name.find(':').is_some_and(|at| at > 0)
        }
    }

    #[derive(Debug, Clone)]
    pub(super) struct Tag {
        pub kind: Kind,
        pub name: String,
        pub start: usize,
        pub end: usize,
        pub attributes: Vec<Attribute>,
    }

    impl Tag {
        pub(super) fn local(&self) -> &str {
            self.name
                .split_once(':')
                .map_or(&self.name, |(_, local)| local)
        }

        /// The prefix with its colon — `x:` — or nothing.
        pub(super) fn prefix(&self) -> &str {
            self.name.find(':').map_or("", |at| &self.name[..=at])
        }

        pub(super) fn attribute(&self, name: &str) -> Option<String> {
            self.attributes
                .iter()
                .find(|a| a.name == name)
                .map(Attribute::value)
        }

        pub(super) fn opens(&self) -> bool {
            self.kind != Kind::End
        }
    }

    pub(super) struct Cursor<'a> {
        xml: &'a str,
        position: usize,
    }

    fn truncated() -> RenderError {
        invalid("A part of the workbook ends inside a tag.")
    }

    fn whitespace(c: char) -> bool {
        vectispire_kernel::text::is_java_whitespace(c)
    }

    impl<'a> Cursor<'a> {
        pub(super) const fn new(xml: &'a str) -> Self {
            Self { xml, position: 0 }
        }

        /// The next tag, comments, processing instructions and CDATA sections skipped.
        pub(super) fn next(&mut self) -> Result<Option<Tag>, RenderError> {
            loop {
                let Some(found) = self.xml[self.position..].find('<') else {
                    self.position = self.xml.len();
                    return Ok(None);
                };
                let open = self.position + found;
                let rest = &self.xml[open..];
                if rest.starts_with("<!--") {
                    self.position = self.after(open, "-->")?;
                } else if rest.starts_with("<![CDATA[") {
                    self.position = self.after(open, "]]>")?;
                } else if rest.starts_with("<?") {
                    self.position = self.after(open, "?>")?;
                } else if rest.starts_with("<!") {
                    return Err(invalid(
                        "A part of the workbook carries a declaration the renderer does not read.",
                    ));
                } else if rest.starts_with("</") {
                    let close = open + rest.find('>').ok_or_else(truncated)?;
                    self.position = close + 1;
                    return Ok(Some(Tag {
                        kind: Kind::End,
                        name: vectispire_kernel::text::java_strip(&self.xml[open + 2..close])
                            .to_owned(),
                        start: open,
                        end: close + 1,
                        attributes: Vec::new(),
                    }));
                } else {
                    return self.start_tag(open).map(Some);
                }
            }
        }

        fn char_at(&self, at: usize) -> Option<char> {
            self.xml[at..].chars().next()
        }

        fn skip_whitespace(&self, mut at: usize) -> usize {
            while let Some(c) = self.char_at(at).filter(|c| whitespace(*c)) {
                at += c.len_utf8();
            }
            at
        }

        fn start_tag(&mut self, open: usize) -> Result<Tag, RenderError> {
            let mut i = open + 1;
            while let Some(c) = self
                .char_at(i)
                .filter(|c| !whitespace(*c) && *c != '/' && *c != '>')
            {
                i += c.len_utf8();
            }
            let name = self.xml[open + 1..i].to_owned();
            let mut attributes = Vec::new();
            loop {
                i = self.skip_whitespace(i);
                let c = self.char_at(i).ok_or_else(truncated)?;
                if c == '>' {
                    self.position = i + 1;
                    return Ok(Tag {
                        kind: Kind::Start,
                        name,
                        start: open,
                        end: i + 1,
                        attributes,
                    });
                }
                if c == '/' && self.char_at(i + 1) == Some('>') {
                    self.position = i + 2;
                    return Ok(Tag {
                        kind: Kind::Empty,
                        name,
                        start: open,
                        end: i + 2,
                        attributes,
                    });
                }
                let attribute_start = i;
                while let Some(c) = self.char_at(i).filter(|c| *c != '=' && !whitespace(*c)) {
                    i += c.len_utf8();
                }
                let attribute = self.xml[attribute_start..i].to_owned();
                i = self.skip_whitespace(i);
                if self.char_at(i) != Some('=') {
                    return Err(truncated());
                }
                i = self.skip_whitespace(i + 1);
                let quote = self
                    .char_at(i)
                    .filter(|c| *c == '"' || *c == '\'')
                    .ok_or_else(truncated)?;
                let value_end = i + 1 + self.xml[i + 1..].find(quote).ok_or_else(truncated)?;
                attributes.push(Attribute {
                    name: attribute,
                    raw: self.xml[i + 1..value_end].to_owned(),
                    quote,
                });
                i = value_end + 1;
            }
        }

        fn after(&self, from: usize, terminator: &str) -> Result<usize, RenderError> {
            self.xml[from..]
                .find(terminator)
                .map(|found| from + found + terminator.len())
                .ok_or_else(truncated)
        }
    }

    /// A tag written again with some attributes set or removed and the others exactly as they were.
    pub(super) fn rewrite(
        tag: &Tag,
        set: &[(&str, String)],
        remove: &[&str],
        open: bool,
    ) -> String {
        let mut written = format!("<{}", tag.name);
        let mut done: Vec<&str> = Vec::new();
        for attribute in &tag.attributes {
            if remove.contains(&attribute.name.as_str()) {
                continue;
            }
            if let Some((name, value)) = set.iter().find(|(n, _)| *n == attribute.name) {
                written.push_str(&format!(
                    " {}=\"{}\"",
                    attribute.name,
                    escape_attribute(value)
                ));
                done.push(name);
            } else {
                written.push_str(&format!(
                    " {}={q}{}{q}",
                    attribute.name,
                    attribute.raw,
                    q = attribute.quote
                ));
            }
        }
        for (name, value) in set {
            if !done.contains(name) {
                written.push_str(&format!(" {name}=\"{}\"", escape_attribute(value)));
            }
        }
        written.push_str(if tag.kind == Kind::Empty && !open {
            "/>"
        } else {
            ">"
        });
        written
    }

    /// The five predefined entities and character references; anything else is left as written.
    pub(super) fn decode(raw: &str) -> String {
        if !raw.contains('&') {
            return raw.to_owned();
        }
        let mut decoded = String::with_capacity(raw.len());
        let mut rest = raw;
        while let Some(c) = rest.chars().next() {
            let entity = (c == '&')
                .then(|| rest.find(';'))
                .flatten()
                .and_then(|semicolon| {
                    let replacement = match &rest[1..semicolon] {
                        "lt" => Some("<".to_owned()),
                        "gt" => Some(">".to_owned()),
                        "amp" => Some("&".to_owned()),
                        "quot" => Some("\"".to_owned()),
                        "apos" => Some("'".to_owned()),
                        other => character_reference(other),
                    };
                    replacement.map(|r| (r, semicolon))
                });
            match entity {
                Some((replacement, semicolon)) => {
                    decoded.push_str(&replacement);
                    rest = &rest[semicolon + 1..];
                }
                None => {
                    decoded.push(c);
                    rest = &rest[c.len_utf8()..];
                }
            }
        }
        decoded
    }

    fn character_reference(entity: &str) -> Option<String> {
        let code = if let Some(hex) = entity
            .strip_prefix("#x")
            .or_else(|| entity.strip_prefix("#X"))
        {
            u32::from_str_radix(hex, 16).ok()?
        } else {
            entity.strip_prefix('#')?.parse::<u32>().ok()?
        };
        char::from_u32(code).map(String::from)
    }

    /// Text as an element's content: escaped, and without the characters XML 1.0 cannot carry.
    pub(super) fn escape_text(text: &str) -> String {
        let mut escaped = String::with_capacity(text.len());
        for c in text.chars() {
            match c {
                '&' => escaped.push_str("&amp;"),
                '<' => escaped.push_str("&lt;"),
                '>' => escaped.push_str("&gt;"),
                c if allowed(c) => escaped.push(c),
                _ => {}
            }
        }
        escaped
    }

    pub(super) fn escape_attribute(value: &str) -> String {
        escape_text(value).replace('"', "&quot;")
    }

    fn allowed(c: char) -> bool {
        matches!(u32::from(c), 0x9 | 0xA | 0xD | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10_FFFF)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sign_off_instant_is_a_spreadsheet_serial() {
        let noon = Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant");
        assert_eq!(serial(noon, false), "46174.5");
        let midnight = Instant::utc(2026, 6, 1, 0, 0, 0).expect("instant");
        assert_eq!(serial(midnight, false), "46174");
        assert_eq!(serial(midnight, true), "44712");
        let odd = Instant::utc(2026, 6, 1, 0, 0, 1).expect("instant");
        assert_eq!(serial(odd, false), "46174.0000115741");
    }

    #[test]
    fn an_attribute_is_rewritten_and_the_rest_left_as_written() {
        let mut tags = cursor::Cursor::new("<c r='A1' s=\"3\" t=\"s\"/>");
        let tag = tags.next().expect("ok").expect("a tag");
        assert_eq!(
            cursor::rewrite(&tag, &[("r", "B2".to_owned())], &["t"], true),
            "<c r=\"B2\" s=\"3\">"
        );
        assert_eq!(
            cursor::decode("a&amp;b&#33;&#x41;&unknown;"),
            "a&b!A&unknown;"
        );
        assert_eq!(cursor::escape_text("<a>&\u{1}"), "&lt;a&gt;&amp;");
    }
}
