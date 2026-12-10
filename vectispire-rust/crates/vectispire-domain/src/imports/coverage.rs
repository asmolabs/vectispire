//! What a coverage report says about a whole repository — Java's `CoverageFormat` and `CoverageReport`:
//! lines covered of lines counted, branches when the report counts them, and the counts per package
//! ([`super::coverage_packages`]).
//!
//! **The format is declared by the pipeline, never sniffed**: a body that does not read as it is
//! refused rather than tried as the others. **Empty is refused, not recorded**: a report over zero lines
//! measured nothing, which is neither 0 % nor 100 %; branches are an `Option` for the same reason.
//!
//! Where each format keeps its totals: JaCoCo's `counter` children of `report`; Cobertura's
//! `lines-covered`/`lines-valid` (and `branches-`) on `coverage`, never recomputed from a rate; lcov's
//! `DA` and `BRDA` records merged across records naming the same file — a tracefile concatenated from
//! several runs lists a file once per run.

use super::coverage_packages::{self, CoveragePackages, Tally};
use super::safe_xml::{self, Budget, Element, Handler};
use super::{InvalidReport, digits18};
use std::collections::{HashMap, hash_map::Entry};
use vectispire_kernel::text::{java_strip, truncate_utf16};
use vectispire_kernel::wire_enum;

/// A tool version is display, and clipped to its column.
pub const MAX_TOOL_VERSION: usize = 100;
/// Elements in one XML coverage report: far above what a 16 MB report holds, below a flood.
pub const MAX_ELEMENTS: u64 = 4_000_000;
pub const MAX_FILES: usize = 200_000;
pub const MAX_LINE_ENTRIES: usize = 4_000_000;
pub const MAX_BRANCH_ENTRIES: usize = 1_000_000;
pub const MAX_LINE_NUMBER: i64 = 10_000_000;
pub const MAX_TEXT_LINE: usize = 65_536;

wire_enum! {
    /// The coverage formats an import reads (`t_coverage_import.format`).
    pub enum CoverageFormat {
        Jacoco => "jacoco",
        Cobertura => "cobertura",
        Lcov => "lcov",
    }
}

impl CoverageFormat {
    /// The declared format, or a refusal naming the ones accepted.
    pub fn parse(value: Option<&str>) -> Result<Self, InvalidReport> {
        let stripped = java_strip(value.unwrap_or(""));
        let normalized = stripped.to_lowercase();
        Self::from_wire(&normalized).ok_or_else(|| {
            let named = if normalized.is_empty() {
                String::new()
            } else {
                format!("; \"{}\" is not one of them", truncate_utf16(stripped, 40))
            };
            InvalidReport(format!(
                "Declare the report's format as one of jacoco, cobertura, lcov{named}."
            ))
        })
    }
}

/// Covered of total, both counted by the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub covered: i64,
    pub total: i64,
}

impl Counts {
    pub fn new(covered: i64, total: i64) -> Result<Self, InvalidReport> {
        if covered < 0 || total < 0 || covered > total {
            return Err(InvalidReport(format!(
                "The report counts {covered} covered of {total}; a coverage count is non-negative and never more than its total."
            )));
        }
        Ok(Self { covered, total })
    }

    /// Counts a caller has already checked.
    pub(crate) const fn unchecked(covered: i64, total: i64) -> Self {
        Self { covered, total }
    }
}

/// A report's figures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageReport {
    pub format: CoverageFormat,
    pub lines: Counts,
    pub branches: Option<Counts>,
    /// Cobertura's `version`; JaCoCo's XML and lcov state none.
    pub tool_version: Option<String>,
    pub packages: CoveragePackages,
}

impl CoverageReport {
    fn new(
        format: CoverageFormat,
        lines: Counts,
        branches: Option<Counts>,
        tool_version: Option<&str>,
        packages: CoveragePackages,
    ) -> Result<Self, InvalidReport> {
        if lines.total == 0 {
            return Err(InvalidReport(format!(
                "The {} report counts no line: it measured nothing, which is neither 0 % nor 100 % covered, and it is not recorded.",
                format.wire_name()
            )));
        }
        let tool_version = tool_version
            .map(java_strip)
            .filter(|v| !v.is_empty())
            .map(|v| truncate_utf16(v, MAX_TOOL_VERSION).to_owned());
        Ok(Self {
            format,
            lines,
            branches,
            tool_version,
            packages,
        })
    }

    /// Reads a report in the declared format: past the ceiling, not that format, or empty, refused.
    pub fn read(
        format: CoverageFormat,
        document: &[u8],
        max_bytes: usize,
    ) -> Result<Self, InvalidReport> {
        if document.is_empty() {
            return Err(InvalidReport::new("The coverage report is empty."));
        }
        if document.len() > max_bytes {
            return Err(InvalidReport(format!(
                "The coverage report is larger than the {max_bytes} bytes accepted."
            )));
        }
        match format {
            CoverageFormat::Jacoco => jacoco(document),
            CoverageFormat::Cobertura => cobertura(document),
            CoverageFormat::Lcov => lcov(document),
        }
    }
}

/// Eighteen digits at most, so the sum of two stays an `i64`.
fn number(value: Option<&str>, attribute: &str, what: &str) -> Result<i64, InvalidReport> {
    let text = value.unwrap_or("");
    digits18(text).ok_or_else(|| {
        InvalidReport(format!(
            "{what} carries \"{}\" as {attribute}, where a count is expected.",
            truncate_utf16(java_strip(text), 20)
        ))
    })
}

fn budget() -> Budget {
    Budget::new(MAX_ELEMENTS, "The coverage report")
}

// ------------------------------------------------------------------------------------------ JaCoCo

/// The report's own counters, and each package's — a package under the report or a `group` (an
/// aggregate report's module); one named in two groups is the same path, summed.
struct Jacoco {
    totals: HashMap<String, Counts>,
    tally: Tally,
    open: Vec<String>,
    current: [i64; 4],
    current_path: Option<String>,
}

const JACOCO: &str = "The JaCoCo report";

impl Handler for Jacoco {
    fn start(&mut self, element: &Element) -> Result<(), InvalidReport> {
        let parent = self.open.last().cloned();
        self.open.push(element.name.clone());
        if element.depth == 1 && element.name != "report" {
            return Err(InvalidReport(format!(
                "{JACOCO} opens with <{}>, not <report>: is it JaCoCo's XML report?",
                element.name
            )));
        }
        if element.depth == 2 && element.name == "counter" {
            let missed = number(element.attribute("missed"), "missed", JACOCO)?;
            let covered = number(element.attribute("covered"), "covered", JACOCO)?;
            if let Some(kind) = element.attribute("type") {
                match self.totals.entry(kind.to_owned()) {
                    Entry::Occupied(_) => {
                        return Err(InvalidReport(format!(
                            "{JACOCO} states its {kind} total twice."
                        )));
                    }
                    Entry::Vacant(slot) => {
                        slot.insert(Counts::new(covered, covered + missed)?);
                    }
                }
            }
        }
        let under_report = matches!(parent.as_deref(), Some("report" | "group"));
        if element.name == "package" && under_report {
            self.current_path = Some(coverage_packages::path(element.attribute("name"), false));
            self.current = [0; 4];
        }
        if element.name == "counter"
            && parent.as_deref() == Some("package")
            && self.current_path.is_some()
        {
            let missed = number(element.attribute("missed"), "missed", JACOCO)?;
            let covered = number(element.attribute("covered"), "covered", JACOCO)?;
            match element.attribute("type") {
                // Saturating: sums past an `i64` cannot add up to the totals, and are refused as such.
                Some("LINE") => {
                    self.current[0] = self.current[0].saturating_add(covered);
                    self.current[1] = self.current[1].saturating_add(covered + missed);
                }
                Some("BRANCH") => {
                    self.current[2] = self.current[2].saturating_add(covered);
                    self.current[3] = self.current[3].saturating_add(covered + missed);
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn end(&mut self, name: &str, _depth: usize) -> Result<(), InvalidReport> {
        self.open.pop();
        if name == "package"
            && matches!(
                self.open.last().map(String::as_str),
                Some("report" | "group")
            )
            && let Some(path) = self.current_path.take()
        {
            let [lc, lt, bc, bt] = self.current;
            self.tally.add(&path, lc, lt, bc, bt);
        }
        Ok(())
    }
}

fn jacoco(document: &[u8]) -> Result<CoverageReport, InvalidReport> {
    let mut reader = Jacoco {
        totals: HashMap::new(),
        tally: Tally::default(),
        open: Vec::new(),
        current: [0; 4],
        current_path: None,
    };
    safe_xml::read(document, JACOCO, &mut budget(), &mut reader)?;
    let lines = reader
        .totals
        .get("LINE")
        .copied()
        .unwrap_or(Counts::unchecked(0, 0));
    let branches = reader.totals.get("BRANCH").copied().filter(|c| c.total > 0);
    let packages = reader.tally.finish(lines, branches);
    CoverageReport::new(CoverageFormat::Jacoco, lines, branches, None, packages)
}

// --------------------------------------------------------------------------------------- Cobertura

/// The totals on `coverage`; per package, the `line` elements of each of its classes — never those
/// under a `method`, which repeat them — and a branch line's `condition-coverage`, `"50% (1/2)"`. A
/// line whose counts do not read is not a refusal of the report, but its packages are not kept.
struct Cobertura {
    root: HashMap<&'static str, String>,
    tally: Tally,
    open: Vec<String>,
    current_path: Option<String>,
}

const COBERTURA: &str = "The Cobertura report";
const ROOT_ATTRIBUTES: [&str; 5] = [
    "lines-covered",
    "lines-valid",
    "branches-covered",
    "branches-valid",
    "version",
];

impl Handler for Cobertura {
    fn start(&mut self, element: &Element) -> Result<(), InvalidReport> {
        let parent = self.open.last().cloned();
        let grandparent = self.open.iter().rev().nth(1).cloned();
        self.open.push(element.name.clone());
        if element.depth == 1 {
            if element.name != "coverage" {
                return Err(InvalidReport(format!(
                    "{COBERTURA} opens with <{}>, not <coverage>: is it a Cobertura XML report?",
                    element.name
                )));
            }
            for name in ROOT_ATTRIBUTES {
                if let Some(value) = element.attribute(name) {
                    self.root.insert(name, value.to_owned());
                }
            }
        }
        if element.name == "package" && parent.as_deref() == Some("packages") {
            self.current_path = Some(coverage_packages::path(element.attribute("name"), true));
        }
        if element.name == "line"
            && parent.as_deref() == Some("lines")
            && grandparent.as_deref() == Some("class")
        {
            let Some(path) = self.current_path.clone() else {
                self.tally.unreadable();
                return Ok(());
            };
            let Some(hits) = element.attribute("hits").and_then(digits18) else {
                self.tally.unreadable();
                return Ok(());
            };
            let (mut covered, mut total) = (0, 0);
            if element
                .attribute("branch")
                .is_some_and(|b| b.eq_ignore_ascii_case("true"))
            {
                let Some((c, t)) = condition_coverage(element.attribute("condition-coverage"))
                else {
                    self.tally.unreadable();
                    return Ok(());
                };
                (covered, total) = (c, t);
            }
            self.tally
                .add(&path, i64::from(hits > 0), 1, covered, total);
        }
        Ok(())
    }

    fn end(&mut self, name: &str, _depth: usize) -> Result<(), InvalidReport> {
        self.open.pop();
        if name == "package" && self.open.last().map(String::as_str) == Some("packages") {
            self.current_path = None;
        }
        Ok(())
    }
}

/// `"50% (1/2)"`: covered and total, or `None` when it does not read as that.
fn condition_coverage(value: Option<&str>) -> Option<(i64, i64)> {
    let value = value?;
    let open = value.rfind('(')?;
    let slash = value.rfind('/')?;
    let close = value.rfind(')')?;
    if slash < open || close < slash {
        return None;
    }
    let covered = digits18(&value[open + 1..slash])?;
    let total = digits18(&value[slash + 1..close])?;
    (covered <= total).then_some((covered, total))
}

fn cobertura(document: &[u8]) -> Result<CoverageReport, InvalidReport> {
    let mut reader = Cobertura {
        root: HashMap::new(),
        tally: Tally::default(),
        open: Vec::new(),
        current_path: None,
    };
    safe_xml::read(document, COBERTURA, &mut budget(), &mut reader)?;
    let root = &reader.root;
    let (Some(covered), Some(valid)) = (root.get("lines-covered"), root.get("lines-valid")) else {
        return Err(InvalidReport(format!(
            "{COBERTURA} does not state lines-covered and lines-valid on <coverage>; the totals are read from there, never recomputed from a rate."
        )));
    };
    let lines = Counts::new(
        number(Some(covered), "lines-covered", COBERTURA)?,
        number(Some(valid), "lines-valid", COBERTURA)?,
    )?;
    let branches = match (root.get("branches-covered"), root.get("branches-valid")) {
        (Some(covered), Some(valid)) => Some(Counts::new(
            number(Some(covered), "branches-covered", COBERTURA)?,
            number(Some(valid), "branches-valid", COBERTURA)?,
        )?)
        .filter(|c| c.total > 0),
        _ => None,
    };
    let version = root.get("version").cloned();
    let packages = reader.tally.finish(lines, branches);
    CoverageReport::new(
        CoverageFormat::Cobertura,
        lines,
        branches,
        version.as_deref(),
        packages,
    )
}

// -------------------------------------------------------------------------------------------- lcov

fn lcov_error(number: usize, problem: &str) -> InvalidReport {
    InvalidReport(format!("Line {number} of the lcov tracefile {problem}."))
}

/// A decimal integer as lcov writes it — gcov's hit counts may exceed an `int`; eighteen digits at
/// most, an optional leading minus.
fn signed(value: &str, number: usize) -> Result<i64, InvalidReport> {
    let digits = java_strip(value);
    let body = digits.strip_prefix('-').filter(|rest| !rest.is_empty());
    let valid = !digits.is_empty()
        && digits.len() <= 18
        && body.unwrap_or(digits).bytes().all(|b| b.is_ascii_digit());
    if !valid {
        return Err(lcov_error(
            number,
            &format!(
                "carries \"{}\" where a number is expected",
                truncate_utf16(digits, 20)
            ),
        ));
    }
    digits
        .parse()
        .map_err(|_| lcov_error(number, "carries a number that does not read"))
}

fn line_number(value: &str, number: usize) -> Result<i64, InvalidReport> {
    let line = signed(value, number)?;
    if !(1..=MAX_LINE_NUMBER).contains(&line) {
        return Err(lcov_error(
            number,
            &format!(
                "names line {}, outside 1 to {MAX_LINE_NUMBER}",
                truncate_utf16(value, 20)
            ),
        ));
    }
    Ok(line)
}

fn fields<'a>(
    value: &'a str,
    at_least: usize,
    number: usize,
    shape: &str,
) -> Result<Vec<&'a str>, InvalidReport> {
    let parts: Vec<&str> = value.split(',').collect();
    if parts.len() < at_least {
        return Err(lcov_error(number, &format!("is not {shape}")));
    }
    Ok(parts)
}

fn require_file(file: Option<usize>, number: usize, key: &str) -> Result<usize, InvalidReport> {
    file.ok_or_else(|| lcov_error(number, &format!("gives {key} outside an SF record")))
}

/// An lcov tracefile; the `LF`/`LH` summaries are not trusted over the records they summarise.
fn lcov(document: &[u8]) -> Result<CoverageReport, InvalidReport> {
    let text = std::str::from_utf8(document)
        .map_err(|_| InvalidReport::new("The lcov tracefile is not UTF-8 text."))?;

    let mut files: HashMap<&str, usize> = HashMap::new();
    let mut names: Vec<&str> = Vec::new();
    // `(file, line)` → hit by any record naming it.
    let mut lines: HashMap<(usize, i64), bool> = HashMap::new();
    let mut line_entries = 0_usize;
    // `(file, line, block, branch)` → taken by any record.
    let mut branches: HashMap<(usize, i64, &str, &str), bool> = HashMap::new();
    let mut file: Option<usize> = None;
    let mut any_record = false;
    for (index, raw) in text.split('\n').enumerate() {
        let number = index + 1;
        if super::utf16_len(raw) > MAX_TEXT_LINE {
            return Err(InvalidReport(format!(
                "Line {number} of the lcov tracefile is longer than {MAX_TEXT_LINE} characters."
            )));
        }
        let line = java_strip(raw);
        if line.is_empty() {
            continue;
        }
        if line == "end_of_record" {
            if file.take().is_none() {
                return Err(lcov_error(number, "end_of_record closes no SF record"));
            }
            continue;
        }
        let colon = line
            .find(':')
            .filter(|colon| *colon > 0 && line[..*colon].bytes().all(|b| b.is_ascii_uppercase()));
        let Some(colon) = colon else {
            return Err(lcov_error(number, "is not an lcov record (\"KEY:value\")"));
        };
        let (key, value) = (&line[..colon], &line[colon + 1..]);
        match key {
            "SF" => {
                if file.is_some() {
                    return Err(lcov_error(
                        number,
                        "opens a record before the previous one's end_of_record",
                    ));
                }
                if java_strip(value).is_empty() {
                    return Err(lcov_error(number, "names no source file"));
                }
                if !files.contains_key(value) && files.len() >= MAX_FILES {
                    return Err(InvalidReport(format!(
                        "The lcov tracefile names more than {MAX_FILES} files."
                    )));
                }
                let next = files.len();
                let id = *files.entry(value).or_insert_with(|| {
                    names.push(value);
                    next
                });
                file = Some(id);
                any_record = true;
            }
            "DA" => {
                let parts = fields(value, 2, number, "DA:<line>,<hits>")?;
                let at = line_number(parts[0], number)?;
                let hits = signed(parts[1], number)?;
                if line_entries == MAX_LINE_ENTRIES {
                    return Err(InvalidReport(format!(
                        "The lcov tracefile holds more than {MAX_LINE_ENTRIES} line entries."
                    )));
                }
                line_entries += 1;
                let id = require_file(file, number, key)?;
                *lines.entry((id, at)).or_insert(false) |= hits > 0;
            }
            "BRDA" => {
                let parts = fields(value, 4, number, "BRDA:<line>,<block>,<branch>,<taken>")?;
                let at = line_number(parts[0], number)?;
                let taken = parts[3] != "-" && signed(parts[3], number)? > 0;
                let id = require_file(file, number, key)?;
                let branch = (id, at, parts[1], parts[2]);
                if !branches.contains_key(&branch) && branches.len() >= MAX_BRANCH_ENTRIES {
                    return Err(InvalidReport(format!(
                        "The lcov tracefile holds more than {MAX_BRANCH_ENTRIES} branch entries."
                    )));
                }
                *branches.entry(branch).or_insert(false) |= taken;
            }
            // TN, FN, FNDA, FNF, FNH, LF, LH, BRF, BRH, VER…: summaries and function data.
            _ => {}
        }
    }
    if file.is_some() {
        return Err(InvalidReport::new(
            "The lcov tracefile ends inside a record, before its end_of_record: it was cut short.",
        ));
    }
    if !any_record {
        return Err(InvalidReport::new(
            "The lcov tracefile holds no SF record: is it an lcov tracefile?",
        ));
    }

    // Each file's directory is its package.
    let mut per_file = vec![[0_i64; 4]; names.len()];
    let (mut covered, mut total) = (0_i64, 0_i64);
    for ((id, _), hit) in &lines {
        total += 1;
        per_file[*id][1] += 1;
        if *hit {
            covered += 1;
            per_file[*id][0] += 1;
        }
    }
    let mut taken = 0_i64;
    for ((id, ..), was_taken) in &branches {
        per_file[*id][3] += 1;
        if *was_taken {
            taken += 1;
            per_file[*id][2] += 1;
        }
    }
    let branch_counts = (!branches.is_empty())
        .then(|| Counts::new(taken, i64::try_from(branches.len()).unwrap_or(i64::MAX)))
        .transpose()?;
    let line_counts = Counts::new(covered, total)?;
    let mut tally = Tally::default();
    for (name, sum) in names.iter().zip(&per_file) {
        tally.add(
            &coverage_packages::directory_of(name),
            sum[0],
            sum[1],
            sum[2],
            sum[3],
        );
    }
    let packages = tally.finish(line_counts, branch_counts);
    CoverageReport::new(
        CoverageFormat::Lcov,
        line_counts,
        branch_counts,
        None,
        packages,
    )
}

/// What the audit entry says of the packages: how many were kept, or why none was.
#[must_use]
pub fn packages_described(packages: &CoveragePackages) -> String {
    match packages.state() {
        coverage_packages::State::Kept => {
            format!(", {} package(s) kept", packages.packages().len())
        }
        other => format!(", no package kept ({})", other.wire_name()),
    }
}

#[cfg(test)]
mod tests;
