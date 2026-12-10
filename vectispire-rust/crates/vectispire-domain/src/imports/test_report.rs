//! What a JUnit test report says, per suite — Java's `TestReportFormat` and `TestReport`.
//!
//! **Counted from the test cases, not from the suites' attributes**: `tests`, `failures`, `skipped` are
//! a summary each producer writes its own way, and a summary that disagrees with its cases is exactly
//! the report nobody notices. Each `testcase` counts into the innermost `testsuite` around it — an
//! `error` child makes it an error, a `failure` a failure, a `skipped` a skip, none a pass; Surefire's
//! `flakyFailure` and `rerunFailure` count as nothing. A suite holding no case of its own is not listed.
//!
//! **Empty is refused, not recorded**: a report with no case is a pipeline whose test step ran nothing.
//!
//! **A zip, and its guards** ([`super::zip`]): at most 5,000 entries; each inflated to 32 MiB at most
//! and all of them to 256 MiB, counted as the bytes come out; an archive inside the archive refused,
//! by name and by its first bytes. Only `.xml` entries are read — every one must be JUnit — and the
//! others are inflated through the same counter and dropped: skipping an entry inflates it all the same.

use super::InvalidReport;
use super::safe_xml::{self, Budget, Element, Handler};
use super::zip::{Archive, Counter, Header, Unreadable};
use vectispire_kernel::text::{java_strip, truncate_utf16};
use vectispire_kernel::wire_enum;

pub const MAX_SUITE_NAME: usize = 500;
pub const MAX_SUITES: usize = 20_000;
pub const MAX_TESTS: usize = 1_000_000;
pub const MAX_ELEMENTS: u64 = 8_000_000;

wire_enum! {
    /// One JUnit document, or a zip of them (`t_test_report_import.format`).
    pub enum TestReportFormat {
        JunitXml => "junit",
        JunitZip => "junit-zip",
    }
}

impl TestReportFormat {
    /// Declared by the request's media type, never sniffed: `application/xml` or `text/xml` for one
    /// document, `application/zip` for an archive; parameters such as `charset` are ignored.
    pub fn of_media_type(media_type: Option<&str>) -> Result<Self, InvalidReport> {
        let kind = media_type
            .unwrap_or("")
            .split(';')
            .next()
            .map(java_strip)
            .unwrap_or("")
            .to_lowercase();
        match kind.as_str() {
            "application/xml" | "text/xml" => Ok(Self::JunitXml),
            "application/zip" => Ok(Self::JunitZip),
            _ => {
                let named = if kind.is_empty() {
                    String::new()
                } else {
                    format!("; \"{}\" is neither", truncate_utf16(&kind, 60))
                };
                Err(InvalidReport(format!(
                    "Send a JUnit XML document as application/xml, or a zip of them as application/zip{named}."
                )))
            }
        }
    }
}

/// One suite's counts; `tests` includes the failed, errored and skipped ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suite {
    pub name: String,
    pub tests: i32,
    pub failures: i32,
    pub errors: i32,
    pub skipped: i32,
}

/// The suites of every document read, in the order they were read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestReport {
    pub format: TestReportFormat,
    pub documents: i32,
    pub suites: Vec<Suite>,
}

/// The zip's bounds — the reader's constants, and smaller ones where a test needs them.
#[derive(Debug, Clone, Copy)]
pub struct ZipBounds {
    pub entries: usize,
    pub entry_bytes: u64,
    pub inflated_bytes: u64,
}

impl ZipBounds {
    pub const READER: Self = Self {
        entries: 5_000,
        entry_bytes: 32 * 1024 * 1024,
        inflated_bytes: 256 * 1024 * 1024,
    };
}

impl TestReport {
    fn sum(&self, count: impl Fn(&Suite) -> i32) -> i32 {
        self.suites.iter().map(count).fold(0, i32::saturating_add)
    }

    #[must_use]
    pub fn tests(&self) -> i32 {
        self.sum(|s| s.tests)
    }

    #[must_use]
    pub fn failures(&self) -> i32 {
        self.sum(|s| s.failures)
    }

    #[must_use]
    pub fn errors(&self) -> i32 {
        self.sum(|s| s.errors)
    }

    #[must_use]
    pub fn skipped(&self) -> i32 {
        self.sum(|s| s.skipped)
    }

    /// Reads a report in the form the pipeline declared: past the ceiling, not JUnit, a zip past its
    /// guards, or empty, refused.
    pub fn read(
        format: TestReportFormat,
        document: &[u8],
        max_bytes: usize,
    ) -> Result<Self, InvalidReport> {
        Self::read_within(format, document, max_bytes, ZipBounds::READER)
    }

    pub fn read_within(
        format: TestReportFormat,
        document: &[u8],
        max_bytes: usize,
        bounds: ZipBounds,
    ) -> Result<Self, InvalidReport> {
        if document.is_empty() {
            return Err(InvalidReport::new("The test report is empty."));
        }
        if document.len() > max_bytes {
            return Err(InvalidReport(format!(
                "The test report is larger than the {max_bytes} bytes accepted."
            )));
        }
        let mut collector = Collector::default();
        let mut budget = Budget::new(MAX_ELEMENTS, "The test report");
        let documents = match format {
            TestReportFormat::JunitXml => {
                collector.document(document, "The JUnit report", &mut budget)?;
                1
            }
            TestReportFormat::JunitZip => zip(document, &mut collector, &mut budget, bounds)?,
        };
        if collector.suites.is_empty() {
            return Err(InvalidReport::new(
                "The test report holds no test case: a report of nothing is not a passing suite, and it is not recorded.",
            ));
        }
        Ok(Self {
            format,
            documents,
            suites: collector.suites,
        })
    }
}

/// Every entry's inflated bytes counted against its own bound and the archive's; a `.xml` entry's kept
/// for the reader.
struct Entry<'a> {
    name: &'a str,
    bounds: ZipBounds,
    read: u64,
    inflated: &'a mut u64,
    kept: Option<Vec<u8>>,
}

impl Counter<InvalidReport> for Entry<'_> {
    fn spend(&mut self, bytes: &[u8]) -> Result<(), InvalidReport> {
        let n = bytes.len() as u64;
        self.read += n;
        *self.inflated += n;
        if self.read > self.bounds.entry_bytes {
            return Err(InvalidReport(format!(
                "Entry {} inflates past {} bytes.",
                self.name, self.bounds.entry_bytes
            )));
        }
        if *self.inflated > self.bounds.inflated_bytes {
            return Err(InvalidReport(format!(
                "The zip inflates past {} bytes.",
                self.bounds.inflated_bytes
            )));
        }
        if let Some(kept) = self.kept.as_mut() {
            kept.extend_from_slice(bytes);
        }
        Ok(())
    }
}

fn unreadable(failure: Unreadable<InvalidReport>) -> InvalidReport {
    match failure {
        Unreadable::Malformed => InvalidReport::new("The body is not a readable zip archive."),
        Unreadable::Truncated => {
            InvalidReport::new("The zip archive could not be read to its end.")
        }
        Unreadable::Refused(refusal) => refusal,
    }
}

fn nested_archive(name: &str) -> InvalidReport {
    InvalidReport(format!(
        "Entry {name} is an archive inside the archive; nested archives are not opened."
    ))
}

fn zip(
    archive: &[u8],
    collector: &mut Collector,
    budget: &mut Budget,
    bounds: ZipBounds,
) -> Result<i32, InvalidReport> {
    let mut zip = Archive::new(archive);
    let mut entries = 0_usize;
    let mut documents = 0_i32;
    let mut inflated = 0_u64;
    while let Some(header) = zip.next_header::<InvalidReport>().map_err(unreadable)? {
        entries += 1;
        if entries > bounds.entries {
            return Err(InvalidReport(format!(
                "The zip holds more than {} entries.",
                bounds.entries
            )));
        }
        let name = truncate_utf16(&header.name, 200).to_owned();
        let lower = name.to_lowercase();
        if [".zip", ".jar", ".gz", ".tar"]
            .iter()
            .any(|ext| lower.ends_with(ext))
        {
            return Err(nested_archive(&name));
        }
        // A directory's bytes, a `.txt` beside the reports: inflated through the same counter and
        // dropped — a bomb named `.txt`, or `x/`, is still one.
        let wanted = !header.is_directory() && lower.ends_with(".xml");
        let content = read(&mut zip, &header, &name, bounds, &mut inflated, wanted)?;
        let Some(content) = content else {
            continue;
        };
        if content.starts_with(b"PK\x03\x04") {
            return Err(nested_archive(&name));
        }
        collector.document(&content, &format!("Entry {name}"), budget)?;
        documents += 1;
    }
    if entries == 0 {
        return Err(InvalidReport::new(
            "The body is not a zip archive, or an empty one.",
        ));
    }
    if documents == 0 {
        return Err(InvalidReport::new(
            "The zip holds no .xml entry: no JUnit report was found in it.",
        ));
    }
    Ok(documents)
}

fn read(
    zip: &mut Archive<'_>,
    header: &Header,
    name: &str,
    bounds: ZipBounds,
    inflated: &mut u64,
    keep: bool,
) -> Result<Option<Vec<u8>>, InvalidReport> {
    let mut entry = Entry {
        name,
        bounds,
        read: 0,
        inflated,
        kept: keep.then(Vec::new),
    };
    zip.read_entry(header, &mut entry).map_err(unreadable)?;
    Ok(entry.kept)
}

/// A case's outcome, worst first: a case is counted once, by its worst.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Outcome {
    Skipped,
    Failure,
    Error,
}

#[derive(Debug)]
struct Open {
    name: String,
    tests: i32,
    failures: i32,
    errors: i32,
    skipped: i32,
}

#[derive(Debug, Default)]
struct Collector {
    suites: Vec<Suite>,
    tests: usize,
}

impl Collector {
    fn document(
        &mut self,
        document: &[u8],
        what: &str,
        budget: &mut Budget,
    ) -> Result<(), InvalidReport> {
        let mut reader = Document {
            what,
            collector: self,
            open: Vec::new(),
            case_depth: 0,
            outcome: None,
        };
        safe_xml::read(document, what, budget, &mut reader)
    }
}

struct Document<'a> {
    what: &'a str,
    collector: &'a mut Collector,
    open: Vec<Open>,
    case_depth: usize,
    outcome: Option<Outcome>,
}

impl Handler for Document<'_> {
    fn start(&mut self, element: &Element) -> Result<(), InvalidReport> {
        let what = self.what;
        if element.depth == 1 && element.name != "testsuites" && element.name != "testsuite" {
            return Err(InvalidReport(format!(
                "{what} opens with <{}>, not <testsuites> or <testsuite>: is it a JUnit XML report?",
                element.name
            )));
        }
        match element.name.as_str() {
            "testsuite" => {
                if self.case_depth != 0 {
                    return Err(InvalidReport(format!(
                        "{what} nests a testsuite inside a testcase."
                    )));
                }
                let name = element
                    .attribute("name")
                    .map(java_strip)
                    .filter(|n| !n.is_empty())
                    .ok_or_else(|| {
                        InvalidReport(format!(
                            "{what} has a testsuite without a name; a suite is matched by its name, and an unnamed one could only be matched by accident."
                        ))
                    })?;
                self.open.push(Open {
                    name: truncate_utf16(name, MAX_SUITE_NAME).to_owned(),
                    tests: 0,
                    failures: 0,
                    errors: 0,
                    skipped: 0,
                });
            }
            "testcase" => {
                if self.open.is_empty() {
                    return Err(InvalidReport(format!(
                        "{what} has a testcase outside any testsuite."
                    )));
                }
                self.case_depth = element.depth;
                self.outcome = None;
            }
            "error" | "failure" | "skipped"
                if self.case_depth != 0 && element.depth == self.case_depth + 1 =>
            {
                let next = match element.name.as_str() {
                    "error" => Outcome::Error,
                    "failure" => Outcome::Failure,
                    _ => Outcome::Skipped,
                };
                self.outcome = Some(self.outcome.map_or(next, |current| current.max(next)));
            }
            // properties, system-out, flakyFailure…: nothing counted.
            _ => {}
        }
        Ok(())
    }

    fn end(&mut self, name: &str, depth: usize) -> Result<(), InvalidReport> {
        if name == "testcase" && depth == self.case_depth {
            self.case_depth = 0;
            self.collector.tests += 1;
            if self.collector.tests > MAX_TESTS {
                return Err(InvalidReport(format!(
                    "The test report holds more than {MAX_TESTS} test cases."
                )));
            }
            if let Some(suite) = self.open.last_mut() {
                suite.tests += 1;
                match self.outcome {
                    None => {}
                    Some(Outcome::Error) => suite.errors += 1,
                    Some(Outcome::Failure) => suite.failures += 1,
                    Some(Outcome::Skipped) => suite.skipped += 1,
                }
            }
        } else if name == "testsuite"
            && self.case_depth == 0
            && let Some(suite) = self.open.pop()
            && suite.tests > 0
        {
            if self.collector.suites.len() == MAX_SUITES {
                return Err(InvalidReport(format!(
                    "The test report holds more than {MAX_SUITES} suites."
                )));
            }
            self.collector.suites.push(Suite {
                name: suite.name,
                tests: suite.tests,
                failures: suite.failures,
                errors: suite.errors,
                skipped: suite.skipped,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
