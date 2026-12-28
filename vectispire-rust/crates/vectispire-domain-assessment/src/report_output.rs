//! A report plugin's output checked on its bytes against the media type its manifest declares, before the
//! platform signs anything (decision 0035 §3) — Java's `ReportOutputCheck` and `GuardedZip`. Pure: the bytes
//! in, a verdict out.
//!
//! **A type check, not a malware scan.** It establishes that the file is the kind of document declared, and of
//! no kind that runs code on opening: no macro project, no macro-enabled main part, no ActiveX, no OpenDocument
//! Basic or script library, no relationship that makes the reader's program fetch anything but a link
//! somebody clicks. It cannot establish that a PDF carries no JavaScript in a compressed object stream, nor
//! that the rendering is true: the signer every report plugin needs, the governor's review and the
//! download's headers bound those.
//!
//! **Per type** — Office Open XML: the zip's guards, `[Content_Types].xml` present, the package's
//! `officeDocument` relationship pointing at a part it holds, of exactly the declared type's main content
//! type, no part declaring code, no `vbaProject.bin`, no external relationship but a hyperlink. OpenDocument:
//! the guards, the first entry `mimetype` stored and holding exactly the declared type, no `Basic/` nor
//! `Scripts/`. PDF: `%PDF-1.` or `%PDF-2.` first, `%%EOF` within the last kilobyte. CSV and plain text:
//! UTF-8, no NUL byte, nothing a browser would sniff as HTML or XML (the WHATWG patterns). Every type: not
//! empty, within the manifest's ceiling.
//!
//! **The zip is read twice over**: by its local headers, as `ZipInputStream` reads it ([`crate::imports::zip`],
//! every entry inflated through a counter — entries, sizes, the ratio), and by its central directory, which
//! Office and every unzip tool read. Two halves that disagree would show the check one package and the
//! recipient another, so any disagreement, data after the directory, or a ZIP64 directory is refused.

use crate::imports::InvalidReport;
use crate::imports::safe_xml::{self, Budget, Doctype, Element, Handler};
use crate::imports::zip::{Archive, Counter, Unreadable};
use crate::report_plugins::ReportMediaType;
use std::collections::BTreeMap;
use vectispire_kernel::text::truncate_utf16;

/// What the check concluded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Accepted,
    /// The sentence a run's detail and its audit entry carry.
    Refused(String),
}

/// The zip's bounds — `ReportOutputCheck.ZIP_LIMITS`: the importer's ratio and grace, entries and sizes
/// raised to a whole document's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZipLimits {
    pub max_entries: usize,
    pub max_entry_bytes: u64,
    pub max_inflated_bytes: u64,
    pub max_ratio: u64,
    pub ratio_grace_bytes: u64,
}

pub const ZIP_LIMITS: ZipLimits = ZipLimits {
    max_entries: 2_000,
    max_entry_bytes: 256 * 1024 * 1024,
    max_inflated_bytes: 512 * 1024 * 1024,
    max_ratio: 100,
    ratio_grace_bytes: 100 * 1024,
};

/// XML elements across the parts read: content types and relationships only.
const MAX_ELEMENTS: u64 = 1_000_000;
const COMPOUND_FILE: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
/// What, in a declared content type, names code: VBA, Excel 4 macro sheets, macro-enabled parts, ActiveX.
const CODE_TYPES: [&str; 4] = ["vbaproject", "macrosheet", "macroenabled", "activex"];
/// The WHATWG "HTML" patterns, each to be followed by a space or `>`.
const HTML_TAGS: [&str; 16] = [
    "<!doctype html",
    "<html",
    "<head",
    "<script",
    "<iframe",
    "<h1",
    "<div",
    "<font",
    "<table",
    "<a",
    "<style",
    "<title",
    "<b",
    "<body",
    "<br",
    "<p",
];
const PDF_TRAILER_WINDOW: usize = 1024;
const LOCAL_HEADER: [u8; 4] = *b"PK\x03\x04";
const CENTRAL_HEADER: u32 = 0x0201_4b50;
const END_OF_DIRECTORY: u32 = 0x0605_4b50;
const END_OF_DIRECTORY_SIZE: usize = 22;
const ARCHIVE_SUFFIXES: [&str; 18] = [
    ".zip", ".jar", ".gz", ".tgz", ".tar", ".7z", ".rar", ".xlsx", ".xlsm", ".xlsb", ".xltx",
    ".xltm", ".docx", ".docm", ".pptx", ".pptm", ".ods", ".odt",
];

/// Why the file is not what was declared — Java's `OutputRefused`, the end of a sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OutputRefused(String);

fn refused<T>(why: impl Into<String>) -> Result<T, OutputRefused> {
    Err(OutputRefused(why.into()))
}

/// `ReportOutputCheck.check`, under the standard zip bounds.
#[must_use]
pub fn check(media_type: ReportMediaType, output: &[u8], max_bytes: i64) -> Verdict {
    check_within(media_type, output, max_bytes, ZIP_LIMITS)
}

/// [`check`] under other zip bounds — a test's, which cannot build a 512 MiB bomb cheaply.
#[must_use]
pub fn check_within(
    media_type: ReportMediaType,
    output: &[u8],
    max_bytes: i64,
    limits: ZipLimits,
) -> Verdict {
    let checked = (|| {
        if output.is_empty() {
            return refused("the file is empty.");
        }
        if i64::try_from(output.len()).unwrap_or(i64::MAX) > max_bytes {
            return refused(format!(
                "the file is {} bytes, over the manifest's ceiling of {max_bytes}.",
                output.len()
            ));
        }
        match media_type {
            ReportMediaType::Xlsx => office_open_xml(
                output,
                limits,
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
            ),
            ReportMediaType::Docx => office_open_xml(
                output,
                limits,
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
            ),
            ReportMediaType::Pptx => office_open_xml(
                output,
                limits,
                "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
            ),
            ReportMediaType::Ods | ReportMediaType::Odt => {
                open_document(output, limits, media_type.wire_name())
            }
            ReportMediaType::Pdf => pdf(output),
            ReportMediaType::Csv | ReportMediaType::Text => text(output),
        }
    })();
    match checked {
        Ok(()) => Verdict::Accepted,
        Err(OutputRefused(why)) => Verdict::Refused(format!(
            "The output is not the {} its manifest declares: {why}",
            media_type.wire_name()
        )),
    }
}

/// `clip`: 120 UTF-16 units at most, an ellipsis marking the cut.
fn clip(text: &str) -> String {
    if text.encode_utf16().count() <= 120 {
        text.to_owned()
    } else {
        format!("{}…", truncate_utf16(text, 119))
    }
}

/// The XML parts read through `SafeXml` with the DOCTYPE refused; its sentences become the refusal's.
fn read_xml(
    bytes: &[u8],
    what: &str,
    budget: &mut Budget,
    handler: &mut impl Handler,
) -> Result<(), OutputRefused> {
    safe_xml::read_with(bytes, what, budget, handler, Doctype::Refused)
        .map_err(|InvalidReport(why)| OutputRefused(why))
}

/// A part name as the package compares it: no leading slash, without case.
fn part_name(name: &str) -> String {
    name.strip_prefix('/').unwrap_or(name).to_lowercase()
}

/// `word/_rels/document.xml.rels` speaks for `word/document.xml`; `_rels/.rels` for the package.
fn owner_of(relationships_part: &str) -> String {
    let without = relationships_part
        .strip_suffix(".rels")
        .unwrap_or(relationships_part);
    // `replaceFirst("(^|/)_rels/", "$1")`.
    if let Some(rest) = without.strip_prefix("_rels/") {
        return rest.to_owned();
    }
    match without.find("/_rels/") {
        Some(at) => format!("{}/{}", &without[..at], &without[at + "/_rels/".len()..]),
        None => without.to_owned(),
    }
}

/// A relationship's target as a part name: relative to its source's folder unless it starts at the root.
fn resolve(source: &str, target: &str) -> String {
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
    segments.join("/").to_lowercase()
}

/// Java's `String.strip`, then `toLowerCase(Locale.ROOT)`.
fn lowered(value: &str) -> String {
    vectispire_kernel::text::java_strip(value).to_lowercase()
}

fn office_open_xml(output: &[u8], limits: ZipLimits, main_type: &str) -> Result<(), OutputRefused> {
    if output.starts_with(&COMPOUND_FILE) {
        return refused("it is a legacy binary Office file, or an encrypted one.");
    }
    let entries = guarded_zip(output, limits, |name| {
        name == "[content_types].xml" || name.ends_with(".rels")
    })?;
    let mut budget = Budget::new(MAX_ELEMENTS, "The document");

    let mut kept: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for entry in entries {
        let part = part_name(&entry.name);
        if part.ends_with("vbaproject.bin") {
            return refused(format!(
                "it carries a VBA project ({}): a macro-enabled package is refused whatever its extension.",
                entry.name
            ));
        }
        if !entry.directory {
            kept.insert(part, entry.bytes);
        }
    }

    let Some(content_types) = kept.get("[content_types].xml") else {
        return refused("it states no content types ([Content_Types].xml).");
    };
    let mut types = ContentTypes::default();
    read_xml(
        content_types,
        "[Content_Types].xml",
        &mut budget,
        &mut types,
    )?;
    if let Some(why) = types.refusal {
        return Err(why);
    }

    let mut main = None;
    for (part, bytes) in &kept {
        if !part.ends_with(".rels") {
            continue;
        }
        let root = part == "_rels/.rels";
        let mut relationships = Relationships {
            part,
            root,
            source: owner_of(part),
            found: None,
            refusal: None,
        };
        read_xml(bytes, part, &mut budget, &mut relationships)?;
        if let Some(why) = relationships.refusal {
            return Err(why);
        }
        if root {
            main = relationships.found;
        }
    }
    let Some(main) = main else {
        return refused(
            "its package names no main part (no officeDocument relationship in _rels/.rels).",
        );
    };
    if !kept.contains_key(&main) {
        return refused(format!(
            "its main part {} is not in the package.",
            clip(&main)
        ));
    }
    let found = types.overrides.get(&main).cloned().unwrap_or_else(|| {
        main.rfind('.')
            .and_then(|dot| types.defaults.get(&main[dot + 1..]).cloned())
            .unwrap_or_default()
    });
    if found != main_type {
        return refused(format!(
            "its main part is of type \"{}\", where this type's is \"{main_type}\".",
            clip(&found)
        ));
    }
    Ok(())
}

/// `[Content_Types].xml`: no type naming code; the defaults by extension and the overrides by part.
#[derive(Default)]
struct ContentTypes {
    defaults: BTreeMap<String, String>,
    overrides: BTreeMap<String, String>,
    refusal: Option<OutputRefused>,
}

impl Handler for ContentTypes {
    fn start(&mut self, element: &Element) -> Result<(), InvalidReport> {
        let Some(declared) = element.attribute("ContentType") else {
            return Ok(());
        };
        let lower = lowered(declared);
        if CODE_TYPES.iter().any(|code| lower.contains(code)) {
            let why = format!(
                "it declares the content type {}, which carries code: a macro-enabled package is refused whatever its extension.",
                vectispire_kernel::text::java_strip(declared)
            );
            self.refusal = Some(OutputRefused(why.clone()));
            // Stops the reading; the refusal above is what is said.
            return Err(InvalidReport(why));
        }
        match (
            element.name.as_str(),
            element.attribute("Extension"),
            element.attribute("PartName"),
        ) {
            ("Default", Some(extension), _) => {
                self.defaults.insert(lowered(extension), lower);
            }
            ("Override", _, Some(part)) => {
                self.overrides.insert(part_name(part), lower);
            }
            _ => {}
        }
        Ok(())
    }
}

/// One `.rels` part: no external relationship but a hyperlink, and — the package's own — its main part.
struct Relationships<'a> {
    part: &'a str,
    root: bool,
    source: String,
    found: Option<String>,
    refusal: Option<OutputRefused>,
}

impl Handler for Relationships<'_> {
    fn start(&mut self, element: &Element) -> Result<(), InvalidReport> {
        if element.name != "Relationship" {
            return Ok(());
        }
        // `String.valueOf(…)`: an absent attribute reads "null".
        let relationship =
            vectispire_kernel::text::java_strip(element.attribute("Type").unwrap_or("null"))
                .to_owned();
        let target = element.attribute("Target");
        let mode = element.attribute("TargetMode").unwrap_or("null");
        if vectispire_kernel::text::java_strip(mode).eq_ignore_ascii_case("external") {
            if !relationship.ends_with("/hyperlink") {
                let why = format!(
                    "part {} makes the reader fetch \"{}\" ({relationship}); a link is the only external relationship a signed document may hold.",
                    self.part,
                    clip(target.unwrap_or("null"))
                );
                self.refusal = Some(OutputRefused(why.clone()));
                return Err(InvalidReport(why));
            }
            return Ok(());
        }
        if let Some(target) = target
            && self.root
            && relationship.ends_with("/officeDocument")
            && self.found.is_none()
        {
            self.found = Some(resolve(
                &self.source,
                vectispire_kernel::text::java_strip(target),
            ));
        }
        Ok(())
    }
}

fn open_document(output: &[u8], limits: ZipLimits, declared: &str) -> Result<(), OutputRefused> {
    let entries = guarded_zip(output, limits, |name| name == "mimetype")?;
    let Some(first) = entries.first() else {
        return refused("it is an empty zip archive.");
    };
    if first.name != "mimetype" || !first.stored {
        return refused(
            "an OpenDocument package's first entry is \"mimetype\", stored uncompressed.",
        );
    }
    // `new String(bytes, US_ASCII)`: a byte past 127 is the replacement character.
    let mimetype: String = first
        .bytes
        .iter()
        .map(|b| {
            if b.is_ascii() {
                char::from(*b)
            } else {
                '\u{FFFD}'
            }
        })
        .collect();
    if mimetype != declared {
        return refused(format!("its mimetype entry says \"{}\".", clip(&mimetype)));
    }
    if let Some(script) = entries.iter().find(|entry| {
        let name = entry.name.to_lowercase();
        name.starts_with("basic/") || name.starts_with("scripts/")
    }) {
        return refused(format!(
            "it carries a macro or script library ({}).",
            clip(&script.name)
        ));
    }
    Ok(())
}

fn pdf(output: &[u8]) -> Result<(), OutputRefused> {
    let head = &output[..output.len().min(7)];
    if head != b"%PDF-1." && head != b"%PDF-2." {
        return refused("a PDF starts with %PDF-1. or %PDF-2.");
    }
    let tail = &output[output.len().saturating_sub(PDF_TRAILER_WINDOW)..];
    if !tail.windows(5).any(|w| w == b"%%EOF") {
        return refused(format!(
            "a PDF ends with %%EOF within its last {PDF_TRAILER_WINDOW} bytes; this one does not, so it was cut short or something follows it."
        ));
    }
    Ok(())
}

fn text(output: &[u8]) -> Result<(), OutputRefused> {
    if let Some(at) = output.iter().position(|b| *b == 0) {
        return refused(format!("it holds a NUL byte at offset {at}."));
    }
    let Ok(decoded) = std::str::from_utf8(output) else {
        return refused("it is not valid UTF-8.");
    };
    if let Some(pattern) = sniffed_as_markup(decoded) {
        return refused(format!(
            "it opens with {pattern}, which a browser reads as HTML or XML; HTML is not a type a report plugin may produce."
        ));
    }
    Ok(())
}

/// The WHATWG sniffing pattern a text would match, after a byte order mark and leading whitespace — quoted
/// as the text spells it.
#[must_use]
pub fn sniffed_as_markup(text: &str) -> Option<String> {
    let rest = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let rest = rest.trim_start_matches(['\t', '\n', '\u{0C}', '\r', ' ']);
    // Sixteen UTF-16 units, lowered as `toLowerCase(Locale.ROOT)` lowers them.
    let head: String = truncate_utf16(rest, 16).to_lowercase();
    if head.starts_with("<!--") {
        return Some("\"<!--\"".to_owned());
    }
    if head.starts_with("<?xml") {
        return Some("\"<?xml\"".to_owned());
    }
    HTML_TAGS.iter().find_map(|tag| {
        let next = head.get(tag.len()..)?.chars().next()?;
        (head.starts_with(tag) && (next == ' ' || next == '>')).then(|| {
            let spelt: String = rest.chars().take(tag.chars().count()).collect();
            format!("\"{spelt}\"")
        })
    })
}

/// One entry of a guarded zip: its name as the archive gives it, whether stored, and its bytes when kept.
#[derive(Debug)]
struct ZipEntry {
    name: String,
    directory: bool,
    stored: bool,
    bytes: Vec<u8>,
}

/// `GuardedZip.read`: every entry, in the archive's order, its bytes kept when `keep` asks for it by the
/// lower-cased name.
fn guarded_zip(
    file: &[u8],
    limits: ZipLimits,
    keep: impl Fn(&str) -> bool,
) -> Result<Vec<ZipEntry>, OutputRefused> {
    if !file.starts_with(&LOCAL_HEADER) {
        return refused("it is not a zip archive.");
    }
    let directory = central_directory(file)?;
    let mut entries: Vec<ZipEntry> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut inflated = 0_u64;
    let mut zip = Archive::new(file);
    let unreadable = |failure: Unreadable<OutputRefused>| match failure {
        Unreadable::Malformed => OutputRefused("it is not a readable zip archive.".to_owned()),
        Unreadable::Truncated => OutputRefused("its zip could not be read to its end.".to_owned()),
        Unreadable::Refused(why) => why,
    };
    while let Some(header) = zip.next_header().map_err(unreadable)? {
        if entries.len() == limits.max_entries {
            return refused(format!(
                "its zip holds more than {} entries.",
                limits.max_entries
            ));
        }
        let name = header.name.clone();
        // `BoundedText.clip(name, 200)`: cut, without a mark.
        let shown = truncate_utf16(&name, 200).to_owned();
        let key = name.to_lowercase();
        if name.starts_with('/')
            || name.contains('\\')
            || name.contains(':')
            || key.split('/').any(|segment| segment == "..")
        {
            return refused(format!(
                "its zip names an entry \"{shown}\" outside the archive: an absolute name, a \"..\" segment, a drive or a backslash."
            ));
        }
        if !seen.insert(key.clone()) {
            return refused(format!(
                "its zip holds {shown} twice; two readers could each open a different one."
            ));
        }
        if ARCHIVE_SUFFIXES.iter().any(|suffix| key.ends_with(suffix)) {
            return Err(nested(&shown));
        }
        if header.is_directory() {
            // A directory's bytes are still read, as `ZipInputStream` steps over them.
            let mut drain = Drain::new(limits, &shown, false, header.is_stored(), &mut inflated);
            zip.read_entry(&header, &mut drain).map_err(unreadable)?;
            entries.push(ZipEntry {
                name,
                directory: true,
                stored: header.is_stored(),
                bytes: Vec::new(),
            });
            continue;
        }
        let mut drain = Drain::new(
            limits,
            &shown,
            keep(&key),
            header.is_stored(),
            &mut inflated,
        );
        zip.read_entry(&header, &mut drain).map_err(unreadable)?;
        if drain.head.len() == 4 && drain.head == LOCAL_HEADER {
            return Err(nested(&shown));
        }
        let bytes = std::mem::take(&mut drain.kept);
        entries.push(ZipEntry {
            name,
            directory: false,
            stored: header.is_stored(),
            bytes,
        });
    }
    if entries.is_empty() {
        return refused("it is an empty zip archive.");
    }
    if !directory
        .iter()
        .map(String::as_str)
        .eq(entries.iter().map(|entry| entry.name.as_str()))
    {
        return refused(
            "its zip's central directory, which the recipient's program reads, does not name the entries its local headers do, in the same order: the check would read one package and the recipient another.",
        );
    }
    Ok(entries)
}

fn nested(name: &str) -> OutputRefused {
    OutputRefused(format!(
        "entry {name} is an archive inside the document; nested archives are not opened, and a document inside it would be one nobody checked."
    ))
}

/// `GuardedZip.drain`: an entry's bytes counted as they are inflated — its own ceiling, the archive's, and
/// the ratio to the compressed bytes the inflater consumed.
struct Drain<'a> {
    limits: ZipLimits,
    name: &'a str,
    keep: bool,
    stored: bool,
    read: u64,
    compressed: u64,
    inflated: &'a mut u64,
    head: Vec<u8>,
    kept: Vec<u8>,
}

impl<'a> Drain<'a> {
    fn new(
        limits: ZipLimits,
        name: &'a str,
        keep: bool,
        stored: bool,
        inflated: &'a mut u64,
    ) -> Self {
        Self {
            limits,
            name,
            keep,
            stored,
            read: 0,
            compressed: 0,
            inflated,
            head: Vec::with_capacity(4),
            kept: Vec::new(),
        }
    }
}

impl Counter<OutputRefused> for Drain<'_> {
    fn compressed(&mut self, consumed: u64) {
        self.compressed = consumed;
    }

    fn spend(&mut self, bytes: &[u8]) -> Result<(), OutputRefused> {
        let wanted = 4 - self.head.len();
        self.head
            .extend_from_slice(&bytes[..bytes.len().min(wanted)]);
        self.read += bytes.len() as u64;
        *self.inflated += bytes.len() as u64;
        if self.read > self.limits.max_entry_bytes {
            return refused(format!(
                "entry {} inflates past {} bytes.",
                self.name, self.limits.max_entry_bytes
            ));
        }
        if *self.inflated > self.limits.max_inflated_bytes {
            return refused(format!(
                "its zip inflates past {} bytes.",
                self.limits.max_inflated_bytes
            ));
        }
        if !self.stored
            && self.read > self.limits.ratio_grace_bytes
            && self.read > self.limits.max_ratio * self.compressed.max(1)
        {
            return refused(format!(
                "entry {} inflates more than {} times its compressed size, as a zip bomb does.",
                self.name, self.limits.max_ratio
            ));
        }
        if self.keep {
            self.kept.extend_from_slice(bytes);
        }
        Ok(())
    }
}

fn u16_at(bytes: &[u8], at: usize) -> usize {
    bytes
        .get(at..at + 2)
        .map_or(0, |b| usize::from(u16::from_le_bytes([b[0], b[1]])))
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    bytes
        .get(at..at + 4)
        .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// The names the central directory lists, in its order. The end record must close the file exactly — its
/// comment included — and point at a directory that ends where it starts.
fn central_directory(file: &[u8]) -> Result<Vec<String>, OutputRefused> {
    let lowest = file.len().saturating_sub(END_OF_DIRECTORY_SIZE + 0xFFFF);
    let end = file
        .len()
        .checked_sub(END_OF_DIRECTORY_SIZE)
        .and_then(|highest| {
            (lowest..=highest).rev().find(|at| {
                u32_at(file, *at) == END_OF_DIRECTORY
                    && at + END_OF_DIRECTORY_SIZE + u16_at(file, at + 20) == file.len()
            })
        });
    let Some(end) = end else {
        return refused(
            "its zip has no end-of-directory record closing the file: something follows the archive, or it was cut short.",
        );
    };
    let disk = u16_at(file, end + 4);
    let count = u16_at(file, end + 10);
    let size = u32_at(file, end + 12);
    let offset = u32_at(file, end + 16);
    if disk != 0 || count == 0xFFFF || size == u32::MAX || offset == u32::MAX {
        return refused(
            "its zip is split across disks or uses a ZIP64 directory, which no document under the output ceiling needs.",
        );
    }
    if u64::from(offset) + u64::from(size) != end as u64 {
        return refused("its zip's central directory does not end where the end record says.");
    }
    let malformed = || OutputRefused("its zip's central directory is malformed.".to_owned());
    let mut names = Vec::with_capacity(count);
    let mut at = offset as usize;
    for _ in 0..count {
        if at + 46 > end || u32_at(file, at) != CENTRAL_HEADER {
            return Err(malformed());
        }
        let name_length = u16_at(file, at + 28);
        let extra_length = u16_at(file, at + 30);
        let comment_length = u16_at(file, at + 32);
        if at + 46 + name_length > end {
            return Err(malformed());
        }
        // Read as UTF-8 whatever the flag, as `ZipInputStream` decodes the local names — so a name compares
        // as the reader above decoded it.
        names.push(String::from_utf8_lossy(&file[at + 46..at + 46 + name_length]).into_owned());
        at += 46 + name_length + extra_length + comment_length;
    }
    if at != end {
        return refused("its zip's central directory holds more than the entries it counts.");
    }
    Ok(names)
}

#[cfg(test)]
mod tests;
