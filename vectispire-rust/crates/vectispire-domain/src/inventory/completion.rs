//! How a build's SBOM completes the inventory a scanner wrote of one scan — Java's
//! `InventoryCompletion` (the precedence rule) and `BuildSbomInventory.complete` (applying it to a
//! scan's rows), decision 0039.
//!
//! **The rule**: union — every scanner row stays, every package only the build lists is added
//! ([`Origin::Build`]); one package is matched by its purl without version, qualifiers or subpath, and
//! a scanner row with no purl matches nothing; the build's stated version wins where both list the
//! package ([`Origin::Both`]), the scanner's kept beside it and given back if a later build no longer
//! lists the package; of several build versions of one package, a scanner row takes its own, else the
//! first, and the others are added. The licence the build declares is kept with each row it lists.
//!
//! **Completed at the scan's write, from the newest build SBOM of the repository that states the
//! scan's branch or none** — whenever that SBOM arrived: a nightly scan of an unchanged tree keeps what
//! the last build stated. The import side (`BuildSbomInventory.record`) is not ported; the rows it left
//! are read as Java left them.

use super::components::{Listed, is_blank};
use std::collections::{HashMap, HashSet};
use vectispire_kernel::text::{java_strip, java_trim};

/// Who listed a row: `t_component.origin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Origin {
    Scanner,
    Build,
    Both,
}

impl Origin {
    /// As stored: the scanner's rows keep their `NULL`, so a scan's own write is untouched.
    #[must_use]
    pub const fn stored(self) -> Option<&'static str> {
        match self {
            Self::Scanner => None,
            Self::Build => Some("build"),
            Self::Both => Some("both"),
        }
    }

    /// `ComponentOrigin.ofStored`: `NULL` is the scanner's — every row written before build SBOMs —
    /// and so is a value this version does not know: the row is in the scan's inventory either way.
    #[must_use]
    pub fn of_stored(stored: Option<&str>) -> Self {
        match stored {
            Some("build") => Self::Build,
            Some("both") => Self::Both,
            _ => Self::Scanner,
        }
    }

    /// Whether the build's SBOM lists the row.
    #[must_use]
    pub const fn from_build(self) -> bool {
        !matches!(self, Self::Scanner)
    }
}

/// `t_build_sbom.id`: an import, which the completed rows name as a reference only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BuildSbomId(pub i64);

/// One component a build listed — `t_build_sbom_component`, Java's `BuildSbom.Component`.
///
/// **Compared by value**, as Java's record is: two identical entries of one build are one where the
/// completion asks whether an entry was used.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Stated {
    pub name: String,
    pub version: Option<String>,
    pub purl: Option<String>,
    pub kind: Option<String>,
    pub license: Option<String>,
}

/// The newest build SBOM that may speak for a scan, with its components in their stored order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Build {
    pub id: BuildSbomId,
    pub components: Vec<Stated>,
}

/// A row of `t_component`, without its scan's facts (the scan, its target and creation instant),
/// which the storage writes beside every row alike.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub name: String,
    pub version: Option<String>,
    pub purl: Option<String>,
    pub kind: Option<String>,
    /// `NULL` for unknown, never `false`.
    pub is_direct: Option<bool>,
    pub origin: Origin,
    pub build_sbom_id: Option<BuildSbomId>,
    pub scanned_version: Option<String>,
    pub scanned_purl: Option<String>,
    pub declared_license: Option<String>,
}

impl From<Listed> for Row {
    fn from(listed: Listed) -> Self {
        Self {
            name: listed.name,
            version: listed.version,
            purl: listed.purl,
            kind: listed.kind,
            is_direct: listed.directness.column(),
            origin: Origin::Scanner,
            build_sbom_id: None,
            scanned_version: None,
            scanned_purl: None,
            declared_license: None,
        }
    }
}

impl Row {
    /// A package only the build lists. Its directness is unknown, not transitive: what the build's
    /// graph says of it is not read.
    fn added(stated: &Stated, build: BuildSbomId) -> Self {
        Self {
            name: stated.name.clone(),
            version: stated.version.clone(),
            purl: stated.purl.clone(),
            kind: stated.kind.clone(),
            is_direct: None,
            origin: Origin::Build,
            build_sbom_id: Some(build),
            scanned_version: None,
            scanned_purl: None,
            declared_license: stated.license.clone(),
        }
    }

    /// A row the build also lists: the build's version and purl in front, the scanner's beside them.
    fn complete(&mut self, completed: Completed, build: BuildSbomId) {
        self.scanned_version = std::mem::replace(&mut self.version, completed.version);
        self.scanned_purl = std::mem::replace(&mut self.purl, completed.purl);
        self.origin = Origin::Both;
        self.build_sbom_id = Some(build);
        self.declared_license = completed.license;
    }

    /// A row a previous build completed, given back as the scanner wrote it.
    fn restore(&mut self) {
        self.version = self.scanned_version.take();
        self.purl = self.scanned_purl.take();
        self.origin = Origin::Scanner;
        self.build_sbom_id = None;
        self.declared_license = None;
    }
}

/// The rows a scan's inventory is written with: the scanner's, completed by `build` where one may
/// speak for the scan, then what only the build lists — in that order, the order Java writes them.
#[must_use]
pub fn fresh(listed: Vec<Listed>, build: Option<&Build>) -> Vec<Row> {
    let mut rows: Vec<Row> = listed.into_iter().map(Row::from).collect();
    if let Some(build) = build {
        let added = complete(&mut rows, build);
        rows.extend(added);
    }
    rows
}

/// A stored row and its id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    pub id: i64,
    pub row: Row,
}

/// What [`recomplete`] changes of a scan's stored rows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rewrite {
    /// Rows only a previous build listed.
    pub remove: Vec<i64>,
    /// Rows whose columns change, with what they become.
    pub update: Vec<(i64, Row)>,
    /// Rows to add.
    pub add: Vec<Row>,
}

/// `BuildSbomInventory.complete` over a scan's stored rows — what runs when the scan's SBOM was no
/// catalogue, so its rows were not rewritten: `None` when nothing is to change (the rows already
/// completed by this very build, or no build and nothing a build gave).
///
/// What a previous build added goes, what it completed is given back its own version and purl, and the
/// result is completed again by `build`.
#[must_use]
pub fn recomplete(stored: Vec<Stored>, build: Option<&Build>) -> Option<Rewrite> {
    let from_build: Vec<Option<BuildSbomId>> = stored
        .iter()
        .filter(|s| s.row.origin.from_build())
        .map(|s| s.row.build_sbom_id)
        .collect();
    match build {
        Some(build)
            if !from_build.is_empty() && from_build.iter().all(|id| *id == Some(build.id)) =>
        {
            return None;
        }
        None if from_build.is_empty() => return None,
        _ => {}
    }

    let mut rewrite = Rewrite::default();
    let mut scanner: Vec<Stored> = Vec::with_capacity(stored.len());
    let mut before: Vec<Row> = Vec::with_capacity(stored.len());
    for mut s in stored {
        match s.row.origin {
            Origin::Build => rewrite.remove.push(s.id),
            Origin::Both => {
                before.push(s.row.clone());
                s.row.restore();
                scanner.push(s);
            }
            Origin::Scanner => {
                before.push(s.row.clone());
                scanner.push(s);
            }
        }
    }
    let mut rows: Vec<Row> = scanner.iter().map(|s| s.row.clone()).collect();
    if let Some(build) = build {
        rewrite.add = complete(&mut rows, build);
    }
    rewrite.update = scanner
        .iter()
        .zip(before)
        .zip(rows)
        .filter(|((_, before), after)| before != after)
        .map(|((s, _), after)| (s.id, after))
        .collect();
    Some(rewrite)
}

/// `InventoryCompletion.of`, applied: completes `rows` in place and answers the rows to add.
fn complete(rows: &mut [Row], build: &Build) -> Vec<Row> {
    let mut by_identity: HashMap<String, Vec<&Stated>> = HashMap::new();
    for component in &build.components {
        if let Some(identity) = identity(component.purl.as_deref()) {
            by_identity.entry(identity).or_default().push(component);
        }
    }

    let mut used: HashSet<&Stated> = HashSet::new();
    for row in rows.iter_mut() {
        let Some(candidates) = identity(row.purl.as_deref()).and_then(|i| by_identity.get(&i))
        else {
            continue;
        };
        let Some(chosen) = candidates
            .iter()
            .find(|candidate| stated(row.version.as_deref()) && row.version == candidate.version)
            .or_else(|| candidates.first())
            .copied()
        else {
            continue;
        };
        used.insert(chosen);
        let build_states = stated(chosen.version.as_deref());
        let completed = Completed {
            version: if build_states {
                chosen.version.clone()
            } else {
                row.version.clone()
            },
            purl: match &chosen.purl {
                Some(purl) if build_states => Some(purl.clone()),
                _ => row.purl.clone(),
            },
            license: chosen.license.clone(),
        };
        row.complete(completed, build.id);
    }

    build
        .components
        .iter()
        .filter(|component| !used.contains(component))
        .map(|component| Row::added(component, build.id))
        .collect()
}

/// What a scanner row the build also lists becomes.
struct Completed {
    version: Option<String>,
    purl: Option<String>,
    license: Option<String>,
}

/// A version the build or the scanner actually states: not blank, not Syft's `UNKNOWN`.
pub(crate) fn stated(version: Option<&str>) -> bool {
    version.is_some_and(|v| !is_blank(v) && java_strip(v).to_uppercase() != "UNKNOWN")
}

fn identity(purl: Option<&str>) -> Option<String> {
    purl.filter(|p| !is_blank(p)).map(product_purl)
}

/// Java's `Purls.normalize`: `pkg:type/namespace/name`, lower-case, with no version, qualifiers or
/// subpath. A matching key only — never stored.
///
/// `String.trim`, the cut at the first `?` then the first `#`, at the last `@` past the first
/// character, `toLowerCase(Locale.ROOT)`, then `replaceAll("/+$", "")` — whose `$` also matches just
/// before a final line terminator, which is kept.
pub(crate) fn product_purl(purl: &str) -> String {
    let mut value = java_trim(purl);
    for separator in ['?', '#'] {
        if let Some(cut) = value.find(separator) {
            value = &value[..cut];
        }
    }
    if let Some(at) = value.rfind('@').filter(|at| *at > 0) {
        value = &value[..at];
    }
    let lower = value.to_lowercase();
    let (body, terminator) = split_final_terminator(&lower);
    format!("{}{terminator}", body.trim_end_matches('/'))
}

/// A regex `$`'s view of a text: its body, and the line terminator it may end with (`\r\n`, `\n`,
/// `\r`, U+0085, U+2028, U+2029).
fn split_final_terminator(text: &str) -> (&str, &str) {
    if let Some(body) = text.strip_suffix("\r\n") {
        return (body, "\r\n");
    }
    match text.chars().next_back() {
        Some(c @ ('\n' | '\r' | '\u{0085}' | '\u{2028}' | '\u{2029}')) => {
            text.split_at(text.len() - c.len_utf8())
        }
        _ => (text, ""),
    }
}
