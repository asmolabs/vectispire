//! What the scanned tree says about itself, its ecosystem and its own version — Java's
//! `ProjectManifest`. Read from the manifest because the SBOM does not carry it: the cataloguer
//! describes a directory by its path, never the project.
//!
//! **Absent is not a failure here.** A repository may have no manifest at all; nothing is resolved by a
//! version, so this is no step and reports no failure.

use super::source_files;
use regex::Regex;
use std::path::Path;
use std::sync::LazyLock;
use vectispire_domain::imports::InvalidReport;
use vectispire_domain::imports::safe_xml::{self, Budget, Doctype, Element, Handler};
use vectispire_domain::scan_artifacts::Project;
use vectispire_kernel::text::{java_strip, java_trim};

/// A version longer than this is a paragraph — a placeholder nobody substituted — not a version.
const MAX_VERSION: usize = 100;

/// The first manifest recognised at the root of the analysed tree, **in the order of authority**: the
/// build file that produces the artifact before the frontend's `package.json`. Only the root: a
/// multi-module repository's versions picked by directory order would change with a rename.
#[must_use]
pub fn read(source: &Path) -> Option<Project> {
    READERS.iter().find_map(|reader| {
        // Not through a link: a `package.json -> /etc/…` read a host file into the recorded version.
        if !source_files::is_regular_file(&source.join(reader.file_name)) {
            return None;
        }
        // A manifest present but broken still answers "which ecosystem": its name said so.
        let version = (reader.version)(source, &source.join(reader.file_name)).unwrap_or(None);
        Some(Project {
            kind: Some(reader.kind.to_owned()),
            version,
        })
    })
}

struct Reader {
    file_name: &'static str,
    kind: &'static str,
    /// `Err` for a manifest that could not be read, `Ok(None)` for one stating no version.
    version: fn(&Path, &Path) -> Result<Option<String>, Unreadable>,
}

struct Unreadable;

const READERS: [Reader; 6] = [
    Reader {
        file_name: "pom.xml",
        kind: "maven",
        version: |_, manifest| maven(&bytes(manifest)?),
    },
    Reader {
        file_name: "build.gradle.kts",
        kind: "gradle",
        version: |source, _| gradle(source),
    },
    Reader {
        file_name: "build.gradle",
        kind: "gradle",
        version: |source, _| gradle(source),
    },
    Reader {
        file_name: "Cargo.toml",
        kind: "cargo",
        version: |_, manifest| Ok(cargo_version(&String::from_utf8_lossy(&bytes(manifest)?))),
    },
    Reader {
        file_name: "package.json",
        kind: "npm",
        version: |_, manifest| npm(&bytes(manifest)?),
    },
    Reader {
        file_name: "pyproject.toml",
        kind: "python",
        version: |_, manifest| Ok(python_version(&String::from_utf8_lossy(&bytes(manifest)?))),
    },
];

/// Bounded and link-refusing; too large reads as unreadable.
fn bytes(file: &Path) -> Result<Vec<u8>, Unreadable> {
    source_files::read_bytes(file)
        .ok()
        .flatten()
        .ok_or(Unreadable)
}

/// `<project><version>`, or the parent's: **direct children of the root only** — every dependency
/// carries a `<version>` too. A DOCTYPE is refused outright: the XML is the audited repository's, and an
/// entity could read a file of the scanning host.
fn maven(document: &[u8]) -> Result<Option<String>, Unreadable> {
    #[derive(Default)]
    struct Pom {
        own: Option<String>,
        parent: Option<String>,
        /// The `<version>` element whose text is being collected, and whose it is.
        collecting: Option<(usize, bool)>,
        text: String,
        in_parent: bool,
        parent_seen: bool,
    }
    impl Handler for Pom {
        fn start(&mut self, element: &Element) -> Result<(), InvalidReport> {
            match (element.depth, element.name.as_str()) {
                (2, "version") if self.own.is_none() && self.collecting.is_none() => {
                    self.collecting = Some((2, false));
                    self.text.clear();
                }
                (2, "parent") if !self.parent_seen => {
                    self.parent_seen = true;
                    self.in_parent = true;
                }
                (3, "version")
                    if self.in_parent && self.parent.is_none() && self.collecting.is_none() =>
                {
                    self.collecting = Some((3, true));
                    self.text.clear();
                }
                _ => {}
            }
            Ok(())
        }

        fn end(&mut self, name: &str, depth: usize) -> Result<(), InvalidReport> {
            if let Some((at, of_parent)) = self.collecting
                && at == depth
                && name == "version"
            {
                let text = std::mem::take(&mut self.text);
                if of_parent {
                    self.parent = Some(text);
                } else {
                    self.own = Some(text);
                }
                self.collecting = None;
            }
            if depth == 2 && name == "parent" {
                self.in_parent = false;
            }
            Ok(())
        }

        fn text(&mut self, text: &str) -> Result<(), InvalidReport> {
            if self.collecting.is_some() {
                self.text.push_str(text);
            }
            Ok(())
        }
    }
    let mut pom = Pom::default();
    let mut budget = Budget::new(1_000_000, "The manifest");
    safe_xml::read_with(document, "pom.xml", &mut budget, &mut pom, Doctype::Refused)
        .map_err(|_| Unreadable)?;
    Ok(trimmed(pom.own.or(pom.parent).as_deref()))
}

/// `gradle.properties`'s `version`: a build script's version is an expression this has no business
/// evaluating, so a missing file is an unknown version, not a guess.
fn gradle(source: &Path) -> Result<Option<String>, Unreadable> {
    let properties = source.join("gradle.properties");
    if !source_files::is_regular_file(&properties) {
        return Ok(None);
    }
    Ok(trimmed(
        java_properties(&bytes(&properties)?, "version").as_deref(),
    ))
}

fn npm(document: &[u8]) -> Result<Option<String>, Unreadable> {
    let value = serde_json::Deserializer::from_slice(document)
        .into_iter::<serde_json::Value>()
        .next()
        .ok_or(Unreadable)?
        .map_err(|_| Unreadable)?;
    Ok(match value.get("version") {
        Some(serde_json::Value::String(version)) => trimmed(Some(version)),
        _ => None,
    })
}

static PYTHON_VERSION_LINE: LazyLock<Regex> = LazyLock::new(|| {
    // `\s` as `java.util.regex` reads it without flags: ASCII only.
    Regex::new(r#"^version[ \t\n\x0B\x0C\r]*=[ \t\n\x0B\x0C\r]*["']([^"']+)["'].*$"#)
        .unwrap_or_else(|_| unreachable!("a literal pattern"))
});

/// PEP 621's `[project]` or Poetry's `[tool.poetry]`, line by line, tracking which table each line is
/// in: the first `version =` in document order belongs to whichever table happens to come first.
#[must_use]
pub fn python_version(content: &str) -> Option<String> {
    toml_version(content, &["[project]", "[tool.poetry]"])
}

/// Cargo's `[package]` or `[workspace.package]` version.
#[must_use]
pub fn cargo_version(content: &str) -> Option<String> {
    toml_version(content, &["[package]", "[workspace.package]"])
}

fn toml_version(content: &str, tables: &[&str]) -> Option<String> {
    let mut in_table = false;
    for line in java_line_breaks(content) {
        let trimmed_line = java_strip(line);
        if trimmed_line.starts_with('[') {
            in_table = tables.contains(&trimmed_line);
            continue;
        }
        if in_table && let Some(version) = PYTHON_VERSION_LINE.captures(trimmed_line) {
            return trimmed(version.get(1).map(|m| m.as_str()));
        }
    }
    None
}

/// `content.split("\\R")`: every line break Java's `\R` knows, `\r\n` as one — and, as `split` does,
/// the trailing empty lines dropped.
fn java_line_breaks(content: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut chars = content.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        let breaks = matches!(
            c,
            '\n' | '\u{0B}' | '\u{0C}' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}'
        );
        if breaks {
            lines.push(&content[start..at]);
            let mut end = at + c.len_utf8();
            if c == '\r'
                && let Some(&(next, '\n')) = chars.peek()
            {
                chars.next();
                end = next + 1;
            }
            start = end;
        }
    }
    lines.push(&content[start..]);
    while lines.len() > 1 && lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }
    if lines.len() == 1 && lines[0].is_empty() && !content.is_empty() {
        lines.clear();
    }
    lines
}

/// `Properties.load(InputStream)`'s value for `key`: the bytes read as ISO-8859-1, logical lines
/// joined at a trailing backslash, `#` and `!` comments, the key ending at `=`, `:` or white space,
/// escapes (`\uXXXX`, `\t`, `\n`, `\r`, `\f`, any other character as itself) resolved; the last
/// definition wins.
#[must_use]
pub fn java_properties(bytes: &[u8], key: &str) -> Option<String> {
    let text: String = bytes.iter().map(|&b| char::from(b)).collect();
    let mut found = None;
    for line in logical_lines(&text) {
        let line: Vec<char> = line.chars().collect();
        let mut at = 0;
        let key_start = at;
        let mut escaped = false;
        while at < line.len() {
            let c = line[at];
            if !escaped && matches!(c, '=' | ':' | ' ' | '\t' | '\u{0C}') {
                break;
            }
            escaped = !escaped && c == '\\';
            at += 1;
        }
        let raw_key: String = line[key_start..at].iter().collect();
        while at < line.len() && matches!(line[at], ' ' | '\t' | '\u{0C}') {
            at += 1;
        }
        if at < line.len() && matches!(line[at], '=' | ':') {
            at += 1;
        }
        while at < line.len() && matches!(line[at], ' ' | '\t' | '\u{0C}') {
            at += 1;
        }
        let raw_value: String = line[at..].iter().collect();
        if unescape(&raw_key) == key {
            found = Some(unescape(&raw_value));
        }
    }
    found
}

/// The file's logical lines, as `Properties`' line reader makes them: `\r\n`, `\r` and `\n` end a line,
/// blank lines and comment lines (`#`, `!`) are skipped whole — a comment's backslash continues nothing —
/// and a line ending in an odd number of backslashes continues on the next, its leading white space
/// dropped.
fn logical_lines(text: &str) -> Vec<String> {
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    let blank = |c: char| matches!(c, ' ' | '\t' | '\u{0C}');
    let mut logical = Vec::new();
    let mut current: Option<String> = None;
    for physical in text.split('\n') {
        let piece = physical.trim_start_matches(blank);
        let continued = current.is_some();
        if !continued && (piece.is_empty() || piece.starts_with(['#', '!'])) {
            continue;
        }
        let trailing = piece.chars().rev().take_while(|&c| c == '\\').count();
        let line = current.get_or_insert_with(String::new);
        if trailing % 2 == 1 {
            line.push_str(&piece[..piece.len() - 1]);
        } else {
            line.push_str(piece);
            logical.extend(current.take());
        }
    }
    logical.extend(current);
    logical
}

fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('f') => out.push('\u{0C}'),
            Some('u') => {
                let hex: String = chars.by_ref().take(4).collect();
                match u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                    Some(decoded) if hex.len() == 4 => out.push(decoded),
                    // Java throws on a malformed escape; the manifest is then unreadable, and the
                    // version unknown — the same answer as no version.
                    _ => return String::new(),
                }
            }
            Some(other) => out.push(other),
            None => {}
        }
    }
    out
}

/// `String.trim()`, then `None` for empty or over [`MAX_VERSION`] UTF-16 units.
fn trimmed(value: Option<&str>) -> Option<String> {
    let trimmed = java_trim(value?);
    let units = trimmed.encode_utf16().count();
    (units != 0 && units <= MAX_VERSION).then(|| trimmed.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_python_version_is_its_table_s() {
        let content = "[tool.black]\nversion = \"9\"\n[project]\nname = \"x\"\n  version = '1.2.3'  # pinned\n";
        assert_eq!(python_version(content).as_deref(), Some("1.2.3"));
        assert_eq!(python_version("[project]\nname = 'x'\n"), None);
    }

    #[test]
    fn cargo_toml_reads_package_or_workspace_version() {
        assert_eq!(
            cargo_version(
                "[dependencies]\nserde = \"1\"\n[package]\nname = \"app\"\nversion = \"2.0.0\"\n"
            )
            .as_deref(),
            Some("2.0.0")
        );
        assert_eq!(
            cargo_version("[workspace.package]\nversion = '0.4.1'\n").as_deref(),
            Some("0.4.1")
        );
    }

    #[test]
    fn properties_are_read_as_java_reads_them() {
        let text = b"# comment\nname=x\nversion = 1.0.\\\n    0\\u0031\n";
        assert_eq!(java_properties(text, "version").as_deref(), Some("1.0.01"));
        assert_eq!(
            java_properties(b"version:2\nversion 3\n", "version").as_deref(),
            Some("3")
        );
        assert_eq!(java_properties(b"! version=4\n", "version"), None);
    }
}
