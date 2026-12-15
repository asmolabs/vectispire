//! The licence policy and the one target's licence inventory the scorecard charges — Java's
//! `LicenseRiskCategory`, `LicensePolicy` (as `LicenseGovernanceService.toDomainPolicy` reads its row),
//! `SbomLicences` and the read `LicenseGovernanceService.inventoryOf` makes for one repository.
//!
//! **What the grade needs is a count**: how many entries of the repository's inventory the policy
//! refuses, each a high's weight on the public badge. The entries are Java's — keyed by target, name and
//! version, the scans read in identifier order, a later scan's entry replacing an earlier one's — so the
//! two control planes count the same entries; the order Java's hash map lists them in is not needed here.

use crate::inventory::completion::Origin;
use crate::json_tree::JsonNode;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use vectispire_kernel::text::{java_equals_ignore_case, java_strip, java_trim};

pub use vectispire_contracts::license_policy::LicenseRiskCategory;

const PERMISSIVE: &[&str] = &[
    "MIT",
    "APACHE-2.0",
    "APACHE-1.1",
    "APACHE-2.0-WITH-LLVM-EXCEPTION",
    "BSD-2-CLAUSE",
    "BSD-3-CLAUSE",
    "BSD-4-CLAUSE",
    "ISC",
    "CC0-1.0",
    "UNLICENSE",
    "0BSD",
    "ZLIB",
    "POSTGRESQL",
    "WTFPL",
    "JSON",
    "PYTHON-2.0",
    "ARTISTIC-2.0",
    "RUBY",
    "OPENSSL",
    "ECL-2.0",
    "UPL-1.0",
    "BSL-1.0",
    "BLUEOAK-1.0.0",
    "X11",
    "FREEIMAGE",
    "OFL-1.1",
    "EDL-1.0",
    "CC-BY-4.0",
    "CC-BY-3.0",
];
const WEAK_COPYLEFT: &[&str] = &[
    "LGPL-2.0-ONLY",
    "LGPL-2.0-OR-LATER",
    "LGPL-2.1-ONLY",
    "LGPL-2.1-OR-LATER",
    "LGPL-3.0-ONLY",
    "LGPL-3.0-OR-LATER",
    "LGPL-2.0",
    "LGPL-2.1",
    "LGPL-3.0",
    "MPL-1.0",
    "MPL-1.1",
    "MPL-2.0",
    "CDDL-1.0",
    "CDDL-1.1",
    "EPL-1.0",
    "EPL-2.0",
    "CPL-1.0",
    "APSL-2.0",
    "MS-PL",
    "MS-RL",
    "IPA",
    "SUNPRO",
];
const STRONG_COPYLEFT: &[&str] = &[
    "GPL-1.0-ONLY",
    "GPL-1.0-OR-LATER",
    "GPL-2.0-ONLY",
    "GPL-2.0-OR-LATER",
    "GPL-3.0-ONLY",
    "GPL-3.0-OR-LATER",
    "GPL-1.0",
    "GPL-2.0",
    "GPL-3.0",
    "AGPL-1.0",
    "AGPL-3.0",
    "AGPL-3.0-ONLY",
    "AGPL-3.0-OR-LATER",
    "SSPL-1.0",
    "EUPL-1.1",
    "EUPL-1.2",
    "OSL-1.0",
    "OSL-2.0",
    "OSL-3.0",
    "CPAL-1.0",
    "QPL-1.0",
    "RPL-1.5",
    "SLEEPYCAT",
    "CECILL-2.1",
];
const FORBIDDEN: &[&str] = &[
    "COMMERCIAL",
    "PROPRIETARY",
    "NON-COMMERCIAL",
    "CC-BY-NC-4.0",
    "CC-BY-NC-3.0",
    "CC-BY-NC-2.0",
    "BUSL-1.1",
    "COMMONS-CLAUSE",
    "SEE-LICENSE-IN-LICENSE",
    "UNLICENSED",
];

/// The policy in force: the categories refused, and the licences allowed or refused by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicensePolicy {
    disallowed_categories: BTreeSet<LicenseRiskCategory>,
    allowed: BTreeSet<String>,
    disallowed: BTreeSet<String>,
}

impl Default for LicensePolicy {
    /// `defaultPolicy()`, what an installation with no policy row applies.
    fn default() -> Self {
        Self {
            disallowed_categories: [
                LicenseRiskCategory::StrongCopyleft,
                LicenseRiskCategory::Forbidden,
            ]
            .into(),
            allowed: BTreeSet::new(),
            disallowed: BTreeSet::new(),
        }
    }
}

impl LicensePolicy {
    /// From `t_license_policy`'s columns: categories by their exact names, a misspelt one dropped (it
    /// forbids nothing, as in Java); each licence list split on commas, every entry trimmed and
    /// upper-cased, blanks dropped.
    #[must_use]
    pub fn stored(
        categories: Option<&str>,
        allowed: Option<&str>,
        disallowed: Option<&str>,
    ) -> Self {
        let names = |list: Option<&str>| -> BTreeSet<String> {
            list.filter(|l| !java_strip(l).is_empty())
                .map(|l| {
                    l.split(',')
                        .map(|entry| java_trim(entry).to_uppercase())
                        .filter(|entry| !entry.is_empty())
                        .collect()
                })
                .unwrap_or_default()
        };
        Self {
            disallowed_categories: categories
                .map(|c| {
                    c.split(',')
                        .filter_map(|part| LicenseRiskCategory::from_wire(java_trim(part)))
                        .collect()
                })
                .unwrap_or_default(),
            allowed: names(allowed),
            disallowed: names(disallowed),
        }
    }

    #[must_use]
    pub const fn disallowed_categories(&self) -> &BTreeSet<LicenseRiskCategory> {
        &self.disallowed_categories
    }

    #[must_use]
    pub const fn allowed(&self) -> &BTreeSet<String> {
        &self.allowed
    }

    #[must_use]
    pub const fn disallowed(&self) -> &BTreeSet<String> {
        &self.disallowed
    }

    /// `isCompliant`: refused by name, else allowed by name, else judged by its category.
    #[must_use]
    pub fn is_compliant(&self, license: &str) -> bool {
        let normalized = java_trim(license).to_uppercase();
        if self.disallowed.contains(&normalized) {
            return false;
        }
        if self.allowed.contains(&normalized) {
            return true;
        }
        !self
            .disallowed_categories
            .contains(&LicenseRiskCategory::classify(license))
    }
}

/// What an undeclared licence is recorded as: unknown, and nothing more — never guessed.
pub const UNDECLARED: &str = "UNKNOWN";

/// A scan of the target, with its SBOM as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanSbom {
    pub id: i64,
    pub repo_id: Option<i64>,
    pub container_id: Option<i64>,
    pub sbom: Option<String>,
}

impl ScanSbom {
    /// `LicenceLedger.Scan.keyPrefix`: `repository:7:`, `container:3:`, `general:null:`.
    fn key_prefix(&self) -> String {
        match (self.repo_id, self.container_id) {
            (Some(repo), _) => format!("repository:{repo}:"),
            (None, Some(container)) => format!("container:{container}:"),
            (None, None) => "general:null:".to_owned(),
        }
    }
}

/// A component row of one of the scans, in scan and row order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentRow {
    pub scan_id: Option<i64>,
    pub name: Option<String>,
    pub version: Option<String>,
    pub purl: Option<String>,
    pub origin: Option<String>,
    pub scanned_version: Option<String>,
    pub declared_license: Option<String>,
}

/// A licence finding of one of the scans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicenceFinding {
    pub id: i64,
    pub scan_id: Option<i64>,
    pub identifier: Option<String>,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub purl: Option<String>,
}

/// An SBOM that did not parse: its scan's licences are missing from the inventory, and the caller says so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreadableSbom {
    pub scan_id: i64,
}

/// One entry of an inventory before the policy judges it and its target is named — Java's
/// `LicenceLedger.Raw`: its name, its version as read, its package URL, its licence, and its scan's target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEntry {
    pub name: Option<String>,
    /// `None` when none was read: the key holds it as `""`, the entry as `"unknown"`.
    pub raw_version: Option<String>,
    pub purl: Option<String>,
    pub license: String,
    pub repo_id: Option<i64>,
    pub container_id: Option<i64>,
}

impl RawEntry {
    fn of(
        scan: &ScanSbom,
        name: Option<String>,
        raw_version: Option<String>,
        purl: Option<String>,
        license: String,
    ) -> Self {
        Self {
            name,
            raw_version,
            purl,
            license,
            repo_id: scan.repo_id,
            container_id: scan.container_id,
        }
    }
}

/// The entries of a target's inventory, keyed by target, name and version — `inventoryOf`'s three passes
/// over these scans: their SBOMs (Syft's `artifacts`), their component rows (a build SBOM's completing the
/// scanner's), and their licence findings. The scans are read in identifier order, so of two scans
/// declaring one component the newer one's entry stands.
#[must_use]
pub fn entries(
    scans: &[ScanSbom],
    components: &[ComponentRow],
    findings: &[LicenceFinding],
) -> (Vec<RawEntry>, Vec<UnreadableSbom>) {
    let by_id: BTreeMap<i64, &ScanSbom> = scans.iter().map(|scan| (scan.id, scan)).collect();
    let mut entries: HashMap<String, RawEntry> = HashMap::new();
    let mut unreadable = Vec::new();

    for scan in by_id.values() {
        let Some(sbom) = scan.sbom.as_deref().filter(|s| !java_strip(s).is_empty()) else {
            continue;
        };
        let Ok(root) = JsonNode::read(sbom) else {
            unreadable.push(UnreadableSbom { scan_id: scan.id });
            continue;
        };
        if let JsonNode::Array(artifacts) = root.path("artifacts") {
            let prefix = scan.key_prefix();
            for artifact in artifacts {
                let Some(name) = artifact.path("name").text_or_none() else {
                    continue;
                };
                if java_strip(&name).is_empty() {
                    continue;
                }
                let version = artifact.path("version").text_or_none();
                let purl = artifact.path("purl").text_or_none();
                entries.insert(
                    format!("{prefix}{name}:{}", version.as_deref().unwrap_or_default()),
                    RawEntry::of(
                        scan,
                        Some(name),
                        version,
                        purl,
                        declared_or_unknown(artifact),
                    ),
                );
            }
        }
    }

    for component in components {
        let Some(scan) = component.scan_id.and_then(|id| by_id.get(&id)) else {
            continue;
        };
        let name = component.name.as_deref().unwrap_or("null");
        let prefix = format!("{}{name}:", scan.key_prefix());
        let key = format!(
            "{prefix}{}",
            component.version.as_deref().unwrap_or_default()
        );
        let entry = |license: String| {
            RawEntry::of(
                scan,
                component.name.clone(),
                component.version.clone(),
                component.purl.clone(),
                license,
            )
        };
        let origin = Origin::of_stored(component.origin.as_deref());
        if origin.from_build() {
            // A build SBOM completed the scan (decision 0039): the build's version, and its licence
            // where it declares one; a row the scanner also listed replaces the scanner's entry.
            let scanned = if origin == Origin::Both {
                let scanned_key = format!(
                    "{prefix}{}",
                    component.scanned_version.as_deref().unwrap_or_default()
                );
                if scanned_key == key {
                    entries.get(&key).map(|e| e.license.clone())
                } else {
                    entries.remove(&scanned_key).map(|e| e.license)
                }
            } else {
                None
            };
            let license = match component
                .declared_license
                .as_deref()
                .filter(|d| !java_strip(d).is_empty())
            {
                Some(declared) => declared.to_owned(),
                None => scanned
                    .or_else(|| entries.get(&key).map(|e| e.license.clone()))
                    .unwrap_or_else(|| UNDECLARED.to_owned()),
            };
            entries.insert(key, entry(license));
        } else {
            entries
                .entry(key)
                .or_insert_with(|| entry(UNDECLARED.to_owned()));
        }
    }

    let mut findings: Vec<&LicenceFinding> = findings
        .iter()
        .filter(|f| f.scan_id.is_some_and(|id| by_id.contains_key(&id)))
        .collect();
    findings.sort_by_key(|f| (f.scan_id, f.id));
    for finding in findings {
        let Some(scan) = finding.scan_id.and_then(|id| by_id.get(&id)) else {
            continue;
        };
        // A finding replaces whatever its key held: the scanner's licence finding is the newest word.
        let name = finding
            .package_name
            .clone()
            .unwrap_or_else(|| "unknown".to_owned());
        let key = format!(
            "{}{name}:{}",
            scan.key_prefix(),
            finding.package_version.as_deref().unwrap_or_default()
        );
        entries.insert(
            key,
            RawEntry::of(
                scan,
                Some(name),
                finding.package_version.clone(),
                finding.purl.clone(),
                finding
                    .identifier
                    .clone()
                    .unwrap_or_else(|| UNDECLARED.to_owned()),
            ),
        );
    }
    (entries.into_values().collect(), unreadable)
}

/// The licences of a target's inventory, one per entry.
#[must_use]
pub fn licences(
    scans: &[ScanSbom],
    components: &[ComponentRow],
    findings: &[LicenceFinding],
) -> (Vec<String>, Vec<UnreadableSbom>) {
    let (entries, unreadable) = entries(scans, components, findings);
    (entries.into_iter().map(|e| e.license).collect(), unreadable)
}

/// How many of these licences the policy refuses — each judged once per answer, as Java judges it.
#[must_use]
pub fn violations(policy: &LicensePolicy, licences: &[String]) -> u64 {
    let mut judged: HashMap<&str, bool> = HashMap::new();
    let refused = licences
        .iter()
        .filter(|license| {
            !*judged
                .entry(license.as_str())
                .or_insert_with(|| policy.is_compliant(license))
        })
        .count();
    u64::try_from(refused).unwrap_or(u64::MAX)
}

/// `SbomLicences.declaredOrUnknown`: every licence the artifact declares, joined by ` OR ` — a string,
/// or an object's `spdxExpression`, `value`, `license.id` or `license.name` — or [`UNDECLARED`].
pub fn declared_or_unknown(artifact: &JsonNode) -> String {
    let mut values = Vec::new();
    if let JsonNode::Array(licenses) = artifact.path("licenses") {
        for license in licenses {
            match license {
                JsonNode::Text(text) => values.push(text.clone()),
                JsonNode::Object(_) => {
                    let named = license.path("license");
                    if license.has_non_null("spdxExpression") {
                        values.push(license.path("spdxExpression").text());
                    } else if license.has_non_null("value") {
                        values.push(license.path("value").text());
                    } else if license.has("license") && named.has_non_null("id") {
                        values.push(named.path("id").text());
                    } else if license.has("license") && named.has_non_null("name") {
                        values.push(named.path("name").text());
                    }
                }
                _ => {}
            }
        }
    }
    let joined = values.join(" OR ");
    if values.is_empty()
        || java_strip(&joined).is_empty()
        || java_equals_ignore_case(UNDECLARED, &joined)
    {
        UNDECLARED.to_owned()
    } else {
        joined
    }
}

/// What [`LicenseRiskCategory`] is built from or answers with this crate's own types: its methods that read the
/// domain, kept here when the view moved to `vectispire_contracts`.
pub trait LicenseRiskCategoryExt: Sized {
    /// `classify`: trimmed, upper-cased, parentheses removed, trimmed again; then the lists and the
    /// prefixes and fragments, in Java's order.
    #[must_use]
    fn classify(expression: &str) -> Self;
}

impl LicenseRiskCategoryExt for LicenseRiskCategory {
    fn classify(expression: &str) -> Self {
        if java_strip(expression).is_empty() {
            return Self::Unknown;
        }
        let upper = java_trim(expression).to_uppercase().replace(['(', ')'], "");
        let normalized = java_trim(&upper);
        let listed = |list: &[&str]| list.contains(&normalized);
        let has = |fragments: &[&str]| fragments.iter().any(|f| normalized.contains(f));
        let starts = |prefixes: &[&str]| prefixes.iter().any(|p| normalized.starts_with(p));
        if listed(FORBIDDEN) || has(&["PROPRIETARY", "NON-COMMERCIAL", "COMMONS-CLAUSE"]) {
            Self::Forbidden
        } else if listed(STRONG_COPYLEFT) || starts(&["GPL", "AGPL", "SSPL", "EUPL"]) {
            Self::StrongCopyleft
        } else if listed(WEAK_COPYLEFT) || starts(&["LGPL", "MPL", "EPL", "CDDL"]) {
            Self::WeakCopyleft
        } else if listed(PERMISSIVE) || has(&["MIT", "APACHE", "BSD", "ISC", "BOOST", "ZLIB"]) {
            Self::Permissive
        } else {
            Self::Unknown
        }
    }
}

#[cfg(test)]
mod tests;
