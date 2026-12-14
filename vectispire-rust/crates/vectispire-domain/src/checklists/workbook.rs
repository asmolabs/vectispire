//! A template workbook read from its `.xlsx`, from the package's parts and nothing else — Java's
//! `Workbook` and `WorkbookReader`, no spreadsheet library (decision 0032 §10).
//!
//! **The zip, and its guards.** Read as `ZipInputStream` reads it ([`crate::imports::zip`]), every
//! entry counted as it comes out of the inflater: at most [`Limits::max_entries`] entries, each inflated
//! to at most `max_entry_bytes` and all of them to `max_inflated_bytes`, and a deflated entry that
//! inflates more than `max_ratio` times what the inflater consumed refused once past a small grace. An
//! archive inside the archive — by its name or its first four bytes — is refused, not opened; so is a
//! part name held twice, which two programs would each read a different one of. Nothing is written
//! anywhere: an entry's name is a name.
//!
//! **Refused before a cell is read**: a legacy `.xls` (or an encrypted `.xlsx`, stored in the same
//! compound-file container), an OpenDocument spreadsheet, a binary `.xlsb`, a macro-enabled workbook —
//! by the workbook part's content type, a VBA project, or an Excel 4 macro sheet — a package without a
//! workbook part, and **any relationship whose target is external**, in any part: the renderer copies
//! the package into a document the platform signs.
//!
//! **The XML** through [`crate::imports::safe_xml`], a DOCTYPE refused outright, one element budget
//! spanning every part read.

use super::Invalid;
use super::cells::{CellRange, CellRef, CellValue, ListValidation, MAX_COLUMN, MAX_ROW, Sheet};
use crate::checklists::cells::CellRefExt;
use crate::imports::InvalidReport;
use crate::imports::safe_xml::{self, Budget, Doctype, Element, Handler};
use crate::imports::zip::{Archive, Counter, Header, Unreadable};
use std::collections::{BTreeMap, HashMap, HashSet};
use vectispire_kernel::digest::sha256_hex;

/// Excel's own ceiling on a cell's text; longer was not written by Excel.
pub const MAX_CELL_TEXT: usize = 32_767;

const COMPOUND_FILE: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const ARCHIVE_SUFFIXES: [&str; 18] = [
    ".zip", ".jar", ".gz", ".tgz", ".tar", ".7z", ".rar", ".xlsx", ".xlsm", ".xlsb", ".xltx",
    ".xltm", ".docx", ".docm", ".pptx", ".pptm", ".ods", ".odt",
];
const MAIN_SHEET: &str =
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml";
const MAIN_TEMPLATE: &str =
    "application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml";

/// The ceilings a file is held to, each checked as the bytes are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_entries: usize,
    pub max_entry_bytes: u64,
    pub max_inflated_bytes: u64,
    pub max_ratio: u64,
    /// How much an entry inflates before its ratio is judged: a small part compresses far better than
    /// 100 to one and is no bomb.
    pub ratio_grace_bytes: u64,
    pub max_elements: u64,
    pub max_sheets: usize,
    pub max_cells: usize,
    pub max_shared_strings: usize,
}

impl Limits {
    /// `Workbook.Limits.DEFAULT` (decision 0032 §3: 200 entries, 50 MB inflated, 100 to one).
    pub const DEFAULT: Self = Self {
        max_entries: 200,
        max_entry_bytes: 20 * 1024 * 1024,
        max_inflated_bytes: 50 * 1024 * 1024,
        max_ratio: 100,
        ratio_grace_bytes: 100 * 1024,
        max_elements: 5_000_000,
        max_sheets: 64,
        max_cells: 1_000_000,
        max_shared_strings: 1_000_000,
    };
}

/// A workbook: its worksheets in the workbook's order, and the workbook-scoped defined names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workbook {
    /// The SHA-256 of the file as received, lowercase hex.
    pub sha256: String,
    pub sheets: Vec<Sheet>,
    pub defined_names: Vec<(String, String)>,
}

/// An entry of the package as the archive holds it — what the renderer copies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageEntry {
    pub name: String,
    pub bytes: Vec<u8>,
    pub directory: bool,
    pub stored: bool,
}

impl Workbook {
    /// Reads a workbook under [`Limits::DEFAULT`].
    ///
    /// # Errors
    /// [`Invalid`]: past a guard, not an `.xlsx`, a legacy, OpenDocument, binary or macro-enabled
    /// workbook, an external relationship, a DOCTYPE, malformed XML.
    pub fn read(file: &[u8], max_bytes: u64) -> Result<Self, Invalid> {
        Reader::new(Limits::DEFAULT).read(file, max_bytes)
    }

    /// Every entry of the package in the archive's order, under the guards [`Workbook::read`] holds a
    /// file to.
    ///
    /// # Errors
    /// [`Invalid`] past a guard.
    pub fn entries(file: &[u8], max_bytes: u64) -> Result<Vec<PackageEntry>, Invalid> {
        let reader = Reader::new(Limits::DEFAULT);
        require_zip(file, max_bytes)?;
        let mut entries = Vec::new();
        reader.walk(file, true, |header, bytes| {
            entries.push(PackageEntry {
                name: header.name.clone(),
                bytes,
                directory: header.is_directory(),
                stored: header.is_stored(),
            });
        })?;
        Ok(entries)
    }

    #[must_use]
    pub fn sheet(&self, name: &str) -> Option<&Sheet> {
        self.sheets.iter().find(|sheet| sheet.name == name)
    }

    fn defined(&self, name: &str) -> Option<&str> {
        self.defined_names
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, formula)| formula.as_str())
    }

    /// The values a list validation allows, in the list's order, blanks and repeats left out — what
    /// the preview offers the importer to map. Empty when the list's formula is not one this reads: a
    /// literal list, a range on a sheet of this workbook, or a defined name standing for one.
    #[must_use]
    pub fn list_values(&self, validation: &ListValidation, on: &Sheet) -> Vec<String> {
        self.values(
            vectispire_kernel::text::java_strip(&validation.source),
            on,
            0,
        )
    }

    fn values(&self, formula: &str, on: &Sheet, indirections: u8) -> Vec<String> {
        let source = formula
            .strip_prefix('=')
            .map_or(formula, vectispire_kernel::text::java_strip);
        let mut words: Vec<String> = Vec::new();
        let mut keep = |word: &str| {
            let word = vectispire_kernel::text::java_strip(word);
            if !word.is_empty() && !words.iter().any(|w| w == word) {
                words.push(word.to_owned());
            }
        };
        if source.len() >= 2 && source.starts_with('"') && source.ends_with('"') {
            for word in source[1..source.len() - 1].replace("\"\"", "\"").split(',') {
                keep(word);
            }
            return words;
        }
        if let Some(named) = self.defined(source) {
            // A name standing for a name is legal; one standing for itself would never end.
            return if indirections < 3 {
                self.values(named, on, indirections + 1)
            } else {
                Vec::new()
            };
        }
        let (target, range) = match source.rfind('!') {
            Some(bang) => {
                let mut sheet_name = source[..bang].to_owned();
                if sheet_name.len() >= 2
                    && sheet_name.starts_with('\'')
                    && sheet_name.ends_with('\'')
                {
                    sheet_name = sheet_name[1..sheet_name.len() - 1].replace("''", "'");
                }
                let Some(named) = self.sheet(&sheet_name) else {
                    return Vec::new();
                };
                (named, &source[bang + 1..])
            }
            None => (on, source),
        };
        let Some(area) = CellRange::parse(range) else {
            return Vec::new();
        };
        for (_, value) in target.within(area) {
            keep(value.text());
        }
        words
    }
}

impl From<InvalidReport> for Invalid {
    fn from(refused: InvalidReport) -> Self {
        Self(refused.0)
    }
}

fn require_zip(file: &[u8], max_bytes: u64) -> Result<(), Invalid> {
    if file.is_empty() {
        return Err(Invalid::new("The workbook is empty."));
    }
    if file.len() as u64 > max_bytes {
        return Err(Invalid(format!(
            "The workbook is larger than the {max_bytes} bytes accepted."
        )));
    }
    if file.starts_with(&COMPOUND_FILE) {
        return Err(Invalid::new(
            "This is a legacy .xls workbook, or an encrypted one: only an .xlsx without a password is read. Save it as an Excel workbook (.xlsx) and import it again.",
        ));
    }
    if !file.starts_with(b"PK\x03\x04") {
        return Err(Invalid::new("The file is not an .xlsx workbook."));
    }
    Ok(())
}

fn macro_enabled() -> Invalid {
    Invalid::new(
        "This workbook carries macros: a template is read without them. Save it as an Excel workbook (.xlsx) and import it again.",
    )
}

fn nested(name: &str) -> Invalid {
    Invalid(format!(
        "Entry {name} is an archive inside the workbook; nested archives are not opened."
    ))
}

/// `BoundedText.clip` of an entry's name, 200 characters.
fn clipped(name: &str) -> String {
    super::text::clip(name, 200)
}

/// A part name as the package's index keys it: no leading slash, percent-escapes decoded, lower case.
#[must_use]
pub fn normalized_name(name: &str) -> String {
    let stripped = vectispire_kernel::text::java_strip(name).trim_start_matches('/');
    percent_decoded(stripped).to_lowercase()
}

fn percent_decoded(name: &str) -> String {
    if !name.contains('%') {
        return name.to_owned();
    }
    let bytes = name.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| char::from(b).to_digit(16);
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && hex(bytes[i + 1]).is_some()
            && hex(bytes[i + 2]).is_some()
        {
            let value = hex(bytes[i + 1]).unwrap_or(0) * 16 + hex(bytes[i + 2]).unwrap_or(0);
            out.push(u8::try_from(value).unwrap_or(0));
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `xl/workbook.xml` → `xl/_rels/workbook.xml.rels`.
#[must_use]
pub fn relationships_of(part: &str) -> String {
    let slash = part.rfind('/').map_or(0, |at| at + 1);
    format!("{}_rels/{}.rels", &part[..slash], &part[slash..])
}

/// `xl/_rels/workbook.xml.rels` → `xl/workbook.xml`.
fn owner_of(relationships: &str) -> String {
    let without = relationships.strip_suffix(".rels").unwrap_or(relationships);
    if let Some(rest) = without.strip_prefix("_rels/") {
        return rest.to_owned();
    }
    without.replacen("/_rels/", "/", 1)
}

/// A relationship's target, relative to its source part's folder unless it starts at the root.
#[must_use]
pub fn resolve(source: &str, target: &str) -> String {
    let path = if target.starts_with('/') {
        target.to_owned()
    } else {
        let folder = source.rfind('/').map_or("", |at| &source[..=at]);
        format!("{folder}{target}")
    };
    let mut segments: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    normalized_name(&segments.join("/"))
}

/// Pairs of names and what they name: the sheets and their relationships, the defined names and their
/// formulas.
type Named = Vec<(String, String)>;

struct Part {
    name: String,
    bytes: Vec<u8>,
}

struct ContentTypes {
    defaults: HashMap<String, String>,
    overrides: HashMap<String, String>,
}

impl ContentTypes {
    /// The part's content type, lower-cased; empty when the package states none.
    fn of(&self, part: &str) -> &str {
        if let Some(over) = self.overrides.get(part) {
            return over;
        }
        part.rfind('.')
            .and_then(|dot| self.defaults.get(&part[dot + 1..]))
            .map_or("", String::as_str)
    }
}

struct Relationship {
    id: String,
    kind: String,
    target: String,
}

/// The entries' counter: the per-entry and total ceilings, and the ratio of a deflated entry.
struct Inflation<'a> {
    limits: Limits,
    name: &'a str,
    deflated: bool,
    read: u64,
    total: &'a mut u64,
    consumed: u64,
    keep: bool,
    kept: Vec<u8>,
    head: Vec<u8>,
}

impl Counter<Invalid> for Inflation<'_> {
    fn compressed(&mut self, consumed: u64) {
        self.consumed = consumed;
    }

    fn spend(&mut self, bytes: &[u8]) -> Result<(), Invalid> {
        let room = 4_usize.saturating_sub(self.head.len());
        self.head.extend(bytes.iter().take(room));
        self.read += bytes.len() as u64;
        *self.total += bytes.len() as u64;
        if self.read > self.limits.max_entry_bytes {
            return Err(Invalid(format!(
                "Entry {} inflates past {} bytes.",
                self.name, self.limits.max_entry_bytes
            )));
        }
        if *self.total > self.limits.max_inflated_bytes {
            return Err(Invalid(format!(
                "The workbook inflates past {} bytes.",
                self.limits.max_inflated_bytes
            )));
        }
        if self.deflated
            && self.read > self.limits.ratio_grace_bytes
            && self.read > self.limits.max_ratio * self.consumed.max(1)
        {
            return Err(Invalid(format!(
                "Entry {} inflates more than {} times its compressed size, as a zip bomb does.",
                self.name, self.limits.max_ratio
            )));
        }
        if self.keep {
            self.kept.extend_from_slice(bytes);
        }
        Ok(())
    }
}

struct Reader {
    limits: Limits,
}

impl Reader {
    const fn new(limits: Limits) -> Self {
        Self { limits }
    }

    /// Walks the archive through the guards, handing each entry on — its bytes when kept: every entry
    /// with `keep_all`, only the parts the reader parses otherwise.
    fn walk(
        &self,
        file: &[u8],
        keep_all: bool,
        mut sink: impl FnMut(&Header, Vec<u8>),
    ) -> Result<(), Invalid> {
        let mut archive = Archive::new(file);
        let mut seen = HashSet::new();
        let mut total = 0_u64;
        let mut entries = 0_usize;
        let unreadable = |refusal: Unreadable<Invalid>| match refusal {
            Unreadable::Malformed => Invalid::new("The workbook is not a readable zip archive."),
            Unreadable::Truncated => {
                Invalid::new("The workbook's zip could not be read to its end.")
            }
            Unreadable::Refused(refused) => refused,
        };
        while let Some(header) = archive.next_header().map_err(unreadable)? {
            entries += 1;
            if entries > self.limits.max_entries {
                return Err(Invalid(format!(
                    "The workbook's zip holds more than {} entries.",
                    self.limits.max_entries
                )));
            }
            let name = clipped(&header.name);
            let key = normalized_name(&name);
            if !seen.insert(key.clone()) {
                return Err(Invalid(format!(
                    "The workbook's zip holds {name} twice; two programs could each read a different one."
                )));
            }
            if ARCHIVE_SUFFIXES.iter().any(|suffix| key.ends_with(suffix)) {
                return Err(nested(&name));
            }
            let keep =
                keep_all || key.ends_with(".xml") || key.ends_with(".rels") || key == "mimetype";
            let mut inflation = Inflation {
                limits: self.limits,
                name: &name,
                deflated: !header.is_stored(),
                read: 0,
                total: &mut total,
                consumed: 0,
                keep,
                kept: Vec::new(),
                head: Vec::new(),
            };
            archive
                .read_entry(&header, &mut inflation)
                .map_err(unreadable)?;
            if header.is_directory() {
                sink(&header, Vec::new());
                continue;
            }
            if inflation.head == b"PK\x03\x04" {
                return Err(nested(&name));
            }
            let kept = if keep { inflation.kept } else { Vec::new() };
            sink(&header, kept);
        }
        if entries == 0 {
            return Err(Invalid::new("The workbook is an empty zip archive."));
        }
        Ok(())
    }

    fn read(&self, file: &[u8], max_bytes: u64) -> Result<Workbook, Invalid> {
        require_zip(file, max_bytes)?;
        let mut parts: Vec<Part> = Vec::new();
        self.walk(file, false, |header, bytes| {
            if !header.is_directory() {
                let name = normalized_name(&clipped(&header.name));
                parts.push(Part { name, bytes });
            }
        })?;
        let index: HashMap<&str, &Part> = parts.iter().map(|p| (p.name.as_str(), p)).collect();
        let mut budget = Budget::new(self.limits.max_elements, "The workbook");

        if let Some(mimetype) = index.get("mimetype")
            && mimetype
                .bytes
                .starts_with(b"application/vnd.oasis.opendocument")
        {
            return Err(Invalid::new(
                "This is an OpenDocument spreadsheet (.ods): only an .xlsx workbook is read. Save it as an Excel workbook (.xlsx) and import it again.",
            ));
        }
        let types = content_types(&index, &mut budget)?;
        for part in &parts {
            let kind = types.of(&part.name);
            if part.name.ends_with("vbaproject.bin")
                || kind.contains("vbaproject")
                || kind.contains("macrosheet")
            {
                return Err(macro_enabled());
            }
        }
        for part in &parts {
            if part.name.ends_with(".rels") {
                relationships(part, &mut budget)?;
            }
        }
        let package = relationships_for("", &index, &mut budget)?;
        let main = package
            .iter()
            .find(|r| r.kind.ends_with("/officeDocument"))
            .ok_or_else(|| Invalid::new("The package holds no workbook part: is it an .xlsx?"))?;
        let workbook_type = types.of(&main.target);
        if workbook_type.contains("binary") {
            return Err(Invalid::new(
                "This is a binary workbook (.xlsb): only an .xlsx workbook is read.",
            ));
        }
        if workbook_type.contains("macroenabled") {
            return Err(macro_enabled());
        }
        if workbook_type != MAIN_SHEET && workbook_type != MAIN_TEMPLATE {
            return Err(Invalid::new(
                "The package's main part is not a spreadsheet: is it an .xlsx?",
            ));
        }
        let workbook_part = required(&index, &main.target)?;
        let (entries, defined_names) = self.workbook(workbook_part, &mut budget)?;

        let links: HashMap<String, Relationship> =
            relationships_for(&workbook_part.name, &index, &mut budget)?
                .into_iter()
                .map(|r| (r.id.clone(), r))
                .collect();
        let strings = match links.values().find(|r| r.kind.ends_with("/sharedStrings")) {
            Some(link) => self.shared_strings(required(&index, &link.target)?, &mut budget)?,
            None => Vec::new(),
        };

        let mut sheets = Vec::new();
        let mut names = HashSet::new();
        let mut cells = 0_usize;
        for (name, relationship) in entries {
            let link = links.get(&relationship).ok_or_else(|| {
                Invalid(format!(
                    "Sheet \"{name}\" points at no part of the package."
                ))
            })?;
            if !link.kind.ends_with("/worksheet") {
                // A chart sheet holds no cells, and no checklist lives on one.
                continue;
            }
            if !names.insert(name.to_lowercase()) {
                return Err(Invalid(format!(
                    "The workbook names two sheets \"{name}\"."
                )));
            }
            let part = required(&index, &link.target)?;
            sheets.push(self.worksheet(&name, part, &strings, &mut cells, &mut budget)?);
        }
        if sheets.is_empty() {
            return Err(Invalid::new("The workbook holds no worksheet."));
        }
        Ok(Workbook {
            sha256: sha256_hex(file),
            sheets,
            defined_names,
        })
    }

    fn workbook(&self, part: &Part, budget: &mut Budget) -> Result<(Named, Named), Invalid> {
        struct Book {
            max_sheets: usize,
            sheets: Vec<(String, String)>,
            names: Vec<(String, String)>,
            name: Option<String>,
            formula: String,
        }
        impl Handler for Book {
            fn start(&mut self, element: &Element) -> Result<(), InvalidReport> {
                match element.name.as_str() {
                    "sheet" => {
                        let (Some(sheet), Some(id)) =
                            (element.attribute("name"), element.attribute("id"))
                        else {
                            return Err(InvalidReport(
                                "The workbook lists a sheet without a name or a part.".to_owned(),
                            ));
                        };
                        if self.sheets.len() == self.max_sheets {
                            return Err(InvalidReport(format!(
                                "The workbook holds more than {} sheets.",
                                self.max_sheets
                            )));
                        }
                        self.sheets.push((sheet.to_owned(), id.to_owned()));
                    }
                    // A name scoped to one sheet means something else on every other: only the
                    // workbook's own are read.
                    "definedName" => {
                        self.name = if element.attribute("localSheetId").is_none() {
                            element.attribute("name").map(str::to_owned)
                        } else {
                            None
                        };
                        self.formula.clear();
                    }
                    _ => {}
                }
                Ok(())
            }
            fn text(&mut self, text: &str) -> Result<(), InvalidReport> {
                if self.name.is_some() {
                    append(&mut self.formula, text, "A defined name")?;
                }
                Ok(())
            }
            fn end(&mut self, name: &str, _depth: usize) -> Result<(), InvalidReport> {
                if name == "definedName"
                    && let Some(defined) = self.name.take()
                {
                    let formula = vectispire_kernel::text::java_strip(&self.formula).to_owned();
                    match self.names.iter_mut().find(|(n, _)| *n == defined) {
                        Some(existing) => existing.1 = formula,
                        None => self.names.push((defined, formula)),
                    }
                }
                Ok(())
            }
        }
        let mut book = Book {
            max_sheets: self.limits.max_sheets,
            sheets: Vec::new(),
            names: Vec::new(),
            name: None,
            formula: String::new(),
        };
        parse(part, budget, &mut book)?;
        Ok((book.sheets, book.names))
    }

    fn shared_strings(&self, part: &Part, budget: &mut Budget) -> Result<Vec<String>, Invalid> {
        struct Strings {
            max: usize,
            open: Vec<String>,
            strings: Vec<String>,
            current: String,
        }
        impl Handler for Strings {
            fn start(&mut self, element: &Element) -> Result<(), InvalidReport> {
                self.open.push(element.name.clone());
                if element.name == "si" {
                    if self.strings.len() == self.max {
                        return Err(InvalidReport(format!(
                            "The workbook's shared strings hold more than {} entries.",
                            self.max
                        )));
                    }
                    self.current.clear();
                }
                Ok(())
            }
            fn text(&mut self, text: &str) -> Result<(), InvalidReport> {
                // The text of a string is its t elements, directly or in a run — never a phonetic
                // reading (rPh), a second transcription of the same words.
                if self.open.last().is_some_and(|e| e == "t")
                    && !self.open.iter().any(|e| e == "rPh")
                {
                    append(&mut self.current, text, "A shared string")?;
                }
                Ok(())
            }
            fn end(&mut self, name: &str, _depth: usize) -> Result<(), InvalidReport> {
                self.open.pop();
                if name == "si" {
                    self.strings.push(std::mem::take(&mut self.current));
                }
                Ok(())
            }
        }
        let mut strings = Strings {
            max: self.limits.max_shared_strings,
            open: Vec::new(),
            strings: Vec::new(),
            current: String::new(),
        };
        parse(part, budget, &mut strings)?;
        Ok(strings.strings)
    }

    fn worksheet(
        &self,
        name: &str,
        part: &Part,
        strings: &[String],
        cell_count: &mut usize,
        budget: &mut Budget,
    ) -> Result<Sheet, Invalid> {
        let mut reader = SheetReader {
            what: format!("Sheet \"{name}\""),
            strings,
            max_cells: self.limits.max_cells,
            cell_count,
            open: Vec::new(),
            row: 0,
            column: 0,
            cell: None,
            kind: None,
            has_value: false,
            has_formula: false,
            value: String::new(),
            formula: String::new(),
            inline: String::new(),
            validation_kind: None,
            validation_ranges: None,
            validation_formula: String::new(),
            validation_sqref: String::new(),
            cells: BTreeMap::new(),
            merged: Vec::new(),
            validations: Vec::new(),
            depended_on: BTreeMap::new(),
        };
        parse(part, budget, &mut reader)?;
        Ok(Sheet {
            name: name.to_owned(),
            cells: reader.cells,
            merged: reader.merged,
            validations: reader.validations,
            depended_on: reader.depended_on,
        })
    }
}

struct SheetReader<'a> {
    what: String,
    strings: &'a [String],
    max_cells: usize,
    cell_count: &'a mut usize,
    open: Vec<String>,
    row: u32,
    column: u32,
    cell: Option<CellRef>,
    kind: Option<String>,
    has_value: bool,
    has_formula: bool,
    value: String,
    formula: String,
    inline: String,
    validation_kind: Option<String>,
    validation_ranges: Option<String>,
    validation_formula: String,
    validation_sqref: String,
    cells: BTreeMap<CellRef, CellValue>,
    merged: Vec<CellRange>,
    validations: Vec<ListValidation>,
    depended_on: BTreeMap<CellRef, (String, String)>,
}

impl SheetReader<'_> {
    fn within(&self, element: &str) -> bool {
        self.open.iter().any(|e| e == element)
    }

    fn decode(&self) -> Result<Option<CellValue>, InvalidReport> {
        let literal = &self.value;
        let text = |text: &str| (!text.is_empty()).then(|| CellValue::Text(text.to_owned()));
        let bool_of = |literal: &str| {
            let v = vectispire_kernel::text::java_strip(literal);
            CellValue::Bool(v == "1" || v.eq_ignore_ascii_case("true"))
        };
        if self.has_formula {
            let cached = self.has_value.then(|| {
                if self.kind.as_deref() == Some("b") {
                    bool_of(literal).text().to_owned()
                } else {
                    literal.clone()
                }
            });
            return Ok(Some(CellValue::Formula {
                expression: vectispire_kernel::text::java_strip(&self.formula).to_owned(),
                cached,
            }));
        }
        Ok(match self.kind.as_deref().unwrap_or("n") {
            "s" => {
                if !self.has_value {
                    return Ok(None);
                }
                let digits = vectispire_kernel::text::java_strip(literal);
                let index = (!digits.is_empty()
                    && digits.len() <= 9
                    && digits.bytes().all(|b| b.is_ascii_digit()))
                .then(|| digits.parse::<usize>().ok())
                .flatten()
                .filter(|i| *i < self.strings.len())
                .ok_or_else(|| {
                    InvalidReport(format!(
                        "{}, cell {} refers to a shared string the workbook does not hold.",
                        self.what,
                        self.cell.map(|c| c.to_string()).unwrap_or_default()
                    ))
                })?;
                text(&self.strings[index])
            }
            "inlineStr" => text(&self.inline),
            "str" | "d" => {
                if self.has_value {
                    text(literal)
                } else {
                    None
                }
            }
            "b" => self.has_value.then(|| bool_of(literal)),
            "e" => self
                .has_value
                .then(|| CellValue::Error(vectispire_kernel::text::java_strip(literal).to_owned())),
            _ => {
                let kept = vectispire_kernel::text::java_strip(literal);
                (!kept.is_empty()).then(|| CellValue::Number(kept.to_owned()))
            }
        })
    }
}

impl Handler for SheetReader<'_> {
    fn start(&mut self, element: &Element) -> Result<(), InvalidReport> {
        let parent = self.open.last().cloned().unwrap_or_default();
        self.open.push(element.name.clone());
        match element.name.as_str() {
            "row" if parent == "sheetData" => {
                self.row = match element.attribute("r") {
                    None => self.row + 1,
                    Some(r) => row_number(r, &self.what)?,
                };
                self.column = 0;
            }
            "c" if parent == "row" => {
                let cell = match element.attribute("r") {
                    None => {
                        if self.row < 1 || self.column + 1 > MAX_COLUMN {
                            return Err(InvalidReport(format!(
                                "{} has a cell outside any row.",
                                self.what
                            )));
                        }
                        CellRef::new(self.column + 1, self.row)
                            .map_err(|refused| InvalidReport(refused.0))?
                    }
                    Some(r) => CellRef::parse(r).ok_or_else(|| {
                        InvalidReport(format!(
                            "{} has a cell at \"{}\", which is no cell reference.",
                            self.what,
                            super::text::clip(r, 20)
                        ))
                    })?,
                };
                self.cell = Some(cell);
                self.column = cell.column();
                self.kind = element.attribute("t").map(str::to_owned);
                self.has_value = false;
                self.has_formula = false;
                self.value.clear();
                self.formula.clear();
                self.inline.clear();
            }
            "v" => self.has_value |= parent == "c",
            "f" => {
                self.has_formula |= parent == "c";
                // The renderer's own test (`Patcher.cellEnd`): a shared or array formula whose range spans
                // more than its own cell.
                let kind = element.attribute("t").unwrap_or("normal");
                if parent == "c"
                    && (kind == "shared" || kind == "array")
                    && let (Some(cell), Some(range)) = (self.cell, element.attribute("ref"))
                    && CellRange::parse(range).is_none_or(|r| r.first != r.last)
                {
                    self.depended_on.insert(
                        cell,
                        (
                            kind.to_owned(),
                            super::text::clip(vectispire_kernel::text::java_strip(range), 30),
                        ),
                    );
                }
            }
            "mergeCell" if parent == "mergeCells" => {
                if let Some(range) = element.attribute("ref").and_then(CellRange::parse) {
                    self.merged.push(range);
                }
            }
            "dataValidation" if parent == "dataValidations" => {
                self.validation_kind = Some(element.attribute("type").unwrap_or("").to_owned());
                // The sheet's own list carries its range as an attribute; the extension's in an
                // element (xm:sqref).
                self.validation_ranges = if self.within("ext") {
                    None
                } else {
                    element.attribute("sqref").map(str::to_owned)
                };
                self.validation_formula.clear();
                self.validation_sqref.clear();
            }
            _ => {}
        }
        Ok(())
    }

    fn text(&mut self, text: &str) -> Result<(), InvalidReport> {
        let current = self.open.last().map_or("", String::as_str);
        let parent = if self.open.len() > 1 {
            self.open[self.open.len() - 2].as_str()
        } else {
            ""
        };
        let at = |reader: &Self| {
            format!(
                "{}, cell {},",
                reader.what,
                reader.cell.map(|c| c.to_string()).unwrap_or_default()
            )
        };
        if self.cell.is_some() && current == "v" && parent == "c" {
            let what = at(self);
            append(&mut self.value, text, &what)?;
        } else if self.cell.is_some() && current == "f" && parent == "c" {
            let what = at(self);
            append(&mut self.formula, text, &what)?;
        } else if self.cell.is_some() && current == "t" && self.within("is") && !self.within("rPh")
        {
            let what = at(self);
            append(&mut self.inline, text, &what)?;
        } else if self.validation_kind.is_some() && self.within("dataValidation") {
            if self.within("formula1") && (current == "formula1" || current == "f") {
                let what = format!("{}'s validation list", self.what);
                append(&mut self.validation_formula, text, &what)?;
            } else if current == "sqref" {
                let what = format!("{}'s validation range", self.what);
                append(&mut self.validation_sqref, text, &what)?;
            }
        }
        Ok(())
    }

    fn end(&mut self, name: &str, _depth: usize) -> Result<(), InvalidReport> {
        self.open.pop();
        let parent = self.open.last().map_or("", String::as_str);
        if name == "c" && parent == "row" {
            if let Some(cell) = self.cell
                && let Some(decoded) = self.decode()?
                && self.cells.insert(cell, decoded).is_none()
            {
                *self.cell_count += 1;
                if *self.cell_count > self.max_cells {
                    return Err(InvalidReport(format!(
                        "The workbook holds more than {} cells with a value.",
                        self.max_cells
                    )));
                }
            }
            self.cell = None;
        } else if name == "dataValidation" && parent == "dataValidations" {
            if let Some(kind) = self.validation_kind.take()
                && kind == "list"
            {
                let ranges = self
                    .validation_ranges
                    .take()
                    .unwrap_or_else(|| self.validation_sqref.clone());
                let covered = CellRange::parse_list(&ranges);
                if !covered.is_empty() {
                    self.validations.push(ListValidation {
                        ranges: covered,
                        source: vectispire_kernel::text::java_strip(&self.validation_formula)
                            .to_owned(),
                        from_extension: self.within("ext"),
                    });
                }
            }
            self.validation_kind = None;
        }
        Ok(())
    }
}

fn row_number(literal: &str, what: &str) -> Result<u32, InvalidReport> {
    let digits = vectispire_kernel::text::java_strip(literal);
    digits
        .parse::<u32>()
        .ok()
        .filter(|row| {
            !digits.is_empty()
                && digits.len() <= 7
                && digits.bytes().all(|b| b.is_ascii_digit())
                && (1..=MAX_ROW).contains(row)
        })
        .ok_or_else(|| {
            InvalidReport(format!(
                "{what} numbers a row \"{}\".",
                super::text::clip(digits, 20)
            ))
        })
}

/// Appends a cell's text, refused past what a spreadsheet cell holds.
fn append(into: &mut String, text: &str, what: &str) -> Result<(), InvalidReport> {
    if into.chars().count() + text.chars().count() > MAX_CELL_TEXT {
        return Err(InvalidReport(format!(
            "{what} holds more than {MAX_CELL_TEXT} characters, which is more than a spreadsheet cell holds."
        )));
    }
    into.push_str(text);
    Ok(())
}

fn parse(part: &Part, budget: &mut Budget, handler: &mut impl Handler) -> Result<(), Invalid> {
    safe_xml::read_with(
        &part.bytes,
        &format!("Part {}", part.name),
        budget,
        handler,
        Doctype::Refused,
    )
    .map_err(Invalid::from)
}

fn required<'a>(index: &HashMap<&str, &'a Part>, name: &str) -> Result<&'a Part, Invalid> {
    index.get(name).copied().ok_or_else(|| {
        Invalid(format!(
            "The workbook refers to part {}, which the package does not hold.",
            super::text::clip(name, 120)
        ))
    })
}

fn content_types(
    index: &HashMap<&str, &Part>,
    budget: &mut Budget,
) -> Result<ContentTypes, Invalid> {
    struct Types(ContentTypes);
    impl Handler for Types {
        fn start(&mut self, element: &Element) -> Result<(), InvalidReport> {
            let Some(kind) = element.attribute("ContentType") else {
                return Ok(());
            };
            let lower = vectispire_kernel::text::java_strip(kind).to_lowercase();
            if element.name == "Default"
                && let Some(extension) = element.attribute("Extension")
            {
                self.0.defaults.insert(
                    vectispire_kernel::text::java_strip(extension).to_lowercase(),
                    lower,
                );
            } else if element.name == "Override"
                && let Some(part) = element.attribute("PartName")
            {
                self.0.overrides.insert(normalized_name(part), lower);
            }
            Ok(())
        }
    }
    let part = index.get("[content_types].xml").ok_or_else(|| {
        Invalid::new("The package states no content types: it is not an Office Open XML workbook.")
    })?;
    let mut types = Types(ContentTypes {
        defaults: HashMap::new(),
        overrides: HashMap::new(),
    });
    parse(part, budget, &mut types)?;
    Ok(types.0)
}

fn relationships_for(
    source: &str,
    index: &HashMap<&str, &Part>,
    budget: &mut Budget,
) -> Result<Vec<Relationship>, Invalid> {
    match index.get(relationships_of(source).as_str()) {
        Some(part) => relationships(part, budget),
        None if source.is_empty() => Err(Invalid::new(
            "The package holds no relationships part: it is not an .xlsx workbook.",
        )),
        None => Ok(Vec::new()),
    }
}

fn relationships(part: &Part, budget: &mut Budget) -> Result<Vec<Relationship>, Invalid> {
    struct Links {
        part: String,
        owner: String,
        found: Vec<Relationship>,
    }
    impl Handler for Links {
        fn start(&mut self, element: &Element) -> Result<(), InvalidReport> {
            if element.name != "Relationship" {
                return Ok(());
            }
            let target = element.attribute("Target");
            if element.attribute("TargetMode").is_some_and(|mode| {
                vectispire_kernel::text::java_strip(mode).eq_ignore_ascii_case("external")
            }) {
                return Err(InvalidReport(format!(
                    "Part {} points outside the package, at \"{}\"; a template with an external link is not imported, because the document rendered from it is signed.",
                    self.part,
                    super::text::clip(target.unwrap_or("null"), 120)
                )));
            }
            if let (Some(target), Some(kind)) = (target, element.attribute("Type")) {
                self.found.push(Relationship {
                    id: element.attribute("Id").unwrap_or("null").to_owned(),
                    kind: vectispire_kernel::text::java_strip(kind).to_owned(),
                    target: resolve(&self.owner, vectispire_kernel::text::java_strip(target)),
                });
            }
            Ok(())
        }
    }
    let mut links = Links {
        part: part.name.clone(),
        owner: owner_of(&part.name),
        found: Vec::new(),
    };
    parse(part, budget, &mut links)?;
    Ok(links.found)
}

#[cfg(test)]
mod tests;
