//! A project's export — Java's `ProjectExport`, `ProjectExportSchema` and `ProjectExportBounds`: the
//! `vectispire-project-export` document of decision 0035 §1, `GET /api/v1/projects/{id}/export` (a CI/CD
//! contract) and what a report plugin reads.
//!
//! **Its shape is the contract**: snake_case members in Java's order, `null`s written, written pretty as
//! Jackson writes it ([`vectispire_kernel::jackson_json::to_jackson_pretty_vec`]) — the schema
//! (`GET /api/v1/schemas/project-export/1`) is Java's own file, copied byte for byte into `assets/`. **What is never in it**:
//! source (an issue's title only for the types whose text is an advisory's or a catalogue's), a credential
//! (the masked URL), an e-mail address (people by display name, and nobody where the name is an address).

use crate::checklists::statement::Statement;
use serde::Serialize;
use vectispire_kernel::instant::Instant;

pub const NAME: &str = "vectispire-project-export";
pub const VERSION: &str = "1.1";
pub const MAJOR: i64 = 1;

/// The schema of the one major this installation produces — Java's resource, byte for byte.
pub const SCHEMA_V1: &[u8] = include_bytes!("../assets/schemas/project-export/v1.schema.json");

/// The schema of `major`, or `None` — the same words for a major retired and one never written.
#[must_use]
pub fn schema(major: i64) -> Option<&'static [u8]> {
    (major == MAJOR).then_some(SCHEMA_V1)
}

/// The 404 of a major this installation does not produce.
#[must_use]
pub fn no_schema(major: i64) -> String {
    format!("No project export schema of major {major}: this installation produces major {MAJOR}.")
}

/// The finding types whose stored text is an advisory's or a catalogue's, never a tool's message about the
/// code: the only ones whose `title` the export carries.
pub const CARRIES_TITLE: [&str; 3] = ["vulnerability", "license", "eol"];

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProjectExport {
    pub schema: &'static str,
    pub schema_version: &'static str,
    pub export: About,
    pub project: Project,
    pub scans: Vec<TargetScan>,
    pub gate: Vec<TargetVerdict>,
    pub issues: Vec<Issue>,
    pub issue_counts: Vec<IssueCount>,
    pub inventory: Inventory,
    pub compliance: Compliance,
    pub checklists: Vec<Checklist>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct About {
    pub id: String,
    pub generated_at: Instant,
    pub product_version: Option<String>,
    pub requester: Person,
    pub locale: Option<String>,
    pub installation: Installation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Person {
    pub account_id: Option<i64>,
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Installation {
    pub name: String,
    pub public_url: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Target {
    pub kind: &'static str,
    pub id: i64,
}

impl From<crate::target::ScanTarget> for Target {
    fn from(target: crate::target::ScanTarget) -> Self {
        match target {
            crate::target::ScanTarget::Repository(r) => Self {
                kind: "repository",
                id: r.0,
            },
            crate::target::ScanTarget::Container(c) => Self {
                kind: "container",
                id: c.0,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Project {
    pub id: i64,
    pub name: String,
    pub description: Option<String>,
    pub created_at: Instant,
    pub solution: Option<Solution>,
    pub repositories: Vec<Repository>,
    pub containers: Vec<Container>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Solution {
    pub id: i64,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Repository {
    pub id: i64,
    pub name: String,
    pub url: String,
    pub branch: Option<String>,
    pub sub_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Container {
    pub id: i64,
    pub registry: Option<String>,
    pub image: String,
    pub tag: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TargetScan {
    pub target: Target,
    pub scan: Option<Scan>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Scan {
    pub id: i64,
    pub queued_at: Instant,
    pub duration_ms: Option<i64>,
    pub examined_types: Option<Vec<String>>,
    pub failures: Vec<String>,
    pub plugins: Vec<PluginStep>,
}

impl Scan {
    /// `failures`: the stored summary split on `" | "`, the blank pieces dropped.
    #[must_use]
    pub fn failures(error: Option<&str>) -> Vec<String> {
        error
            .filter(|e| !e.chars().all(vectispire_kernel::text::is_java_whitespace))
            .map(|e| {
                e.split(" | ")
                    .filter(|f| !f.chars().all(vectispire_kernel::text::is_java_whitespace))
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PluginStep {
    pub plugin_id: Option<String>,
    pub manifest_digest: Option<String>,
    pub state: Option<String>,
    pub findings: Option<i32>,
    pub languages: Vec<String>,
    pub reason: Option<String>,
    pub refusal: Option<String>,
    pub signature: Option<String>,
}

impl From<&crate::scan_view::PluginOutcome> for PluginStep {
    fn from(o: &crate::scan_view::PluginOutcome) -> Self {
        Self {
            plugin_id: o.plugin_id.clone(),
            manifest_digest: o.manifest_digest.clone(),
            state: o.state.clone(),
            findings: o.findings,
            languages: o.languages.clone().unwrap_or_default(),
            reason: o.reason.clone(),
            refusal: o.refusal.clone(),
            signature: o.signature.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TargetVerdict {
    pub target: Target,
    pub verdict: Option<Verdict>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Verdict {
    pub passed: bool,
    pub decided_at: Instant,
    pub fail_on_severity: Option<String>,
    pub policy_source: String,
    pub policy_version: Option<i64>,
    pub relaxations_ignored: bool,
    pub evaluated: i32,
    pub violations: i32,
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Issue {
    pub id: i64,
    pub target: Target,
    #[serde(rename = "type")]
    pub kind: String,
    pub severity: String,
    pub identifier: Option<String>,
    pub title: Option<String>,
    pub tool: Option<String>,
    pub component: Option<Component>,
    pub path: Option<String>,
    pub line: Option<i32>,
    pub first_seen_at: Instant,
    pub last_seen_at: Instant,
    pub state: String,
    pub kev: bool,
    pub epss: Option<f64>,
    pub cvss: Option<f64>,
    pub fix_versions: Option<String>,
    pub triage: Option<Triage>,
    pub remediation: Option<Remediation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Component {
    pub name: Option<String>,
    pub version: Option<String>,
    pub purl: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Triage {
    pub status: Option<String>,
    pub justification: Option<String>,
    pub comment: Option<String>,
    pub decided_by: Option<Person>,
    pub decided_at: Option<Instant>,
    pub review_at: Option<Instant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Remediation {
    pub due_at: Instant,
    pub state: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct IssueCount {
    #[serde(rename = "type")]
    pub kind: String,
    pub severity: String,
    pub state: String,
    pub triage_status: Option<String>,
    pub count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Inventory {
    pub complete: bool,
    pub targets: Vec<InventoryTarget>,
    pub components: Vec<InventoryComponent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct InventoryTarget {
    pub target: Target,
    pub scan_id: Option<i64>,
    pub state: &'static str,
    pub component_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct InventoryComponent {
    pub name: String,
    pub version: Option<String>,
    pub purl: Option<String>,
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub targets: Vec<Target>,
    pub sources: Vec<&'static str>,
}

impl From<&crate::exports::cyclonedx::ConsolidatedInventory> for Inventory {
    fn from(merged: &crate::exports::cyclonedx::ConsolidatedInventory) -> Self {
        use crate::exports::cyclonedx::InventoryState as S;
        Self {
            complete: merged.complete(),
            targets: merged
                .targets
                .iter()
                .map(|t| InventoryTarget {
                    target: t.target.into(),
                    scan_id: t.scan.as_ref().map(|s| s.scan_id),
                    state: match t.state {
                        S::Listed => "listed",
                        S::Empty => "empty",
                        S::Absent => "absent",
                        S::NeverScanned => "never_scanned",
                    },
                    component_count: t.component_count,
                })
                .collect(),
            components: merged
                .components
                .iter()
                .map(|c| InventoryComponent {
                    name: c.name.clone(),
                    version: c.version.clone(),
                    purl: c.purl.clone(),
                    kind: c.kind.clone(),
                    targets: c.targets.iter().map(|t| Target::from(*t)).collect(),
                    sources: c.sources(),
                })
                .collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Compliance {
    pub monitored_targets: i32,
    pub observed_targets: i32,
    pub fresh_targets: i32,
    pub frameworks: Vec<Framework>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Framework {
    pub id: String,
    pub title: String,
    pub status: String,
    pub score: i32,
    pub controls: Vec<Control>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Control {
    pub id: String,
    pub name: String,
    pub category: String,
    pub status: String,
    pub score: i32,
    pub details: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Checklist {
    pub draft: bool,
    pub document_sha256: Option<String>,
    pub statement: Statement,
}

/// A part over its bound — refused rather than cut short (409 `project-export-too-large`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}", self.sentence())]
pub struct Exceeded {
    pub part: &'static str,
    pub found: u64,
    pub limit: u64,
}

impl Exceeded {
    /// `ProjectExportBounds.Exceeded.sentence`.
    #[must_use]
    pub fn sentence(&self) -> String {
        let what = if self.part == "json_bytes" {
            format!("its JSON passed {} bytes, the most", self.limit)
        } else {
            format!(
                "its {} would hold {}, above the {}",
                self.part, self.found, self.limit
            )
        };
        format!(
            "The project's export is not built: {what} an export may hold. An export is refused rather than cut short, since a document rendered from part of it would read as complete."
        )
    }
}

/// `ProjectExportBounds.STANDARD`: 100,000 issues, 100,000 components, 64 MiB of JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    pub issues: u64,
    pub components: u64,
    pub json_bytes: u64,
}

impl Bounds {
    pub const STANDARD: Self = Self {
        issues: 100_000,
        components: 100_000,
        json_bytes: 64 * 1024 * 1024,
    };

    pub fn issues(self, found: u64) -> Result<(), Exceeded> {
        Self::check("issues", found, self.issues)
    }

    pub fn components(self, found: u64) -> Result<(), Exceeded> {
        Self::check("inventory.components", found, self.components)
    }

    pub fn json(self, found: u64) -> Result<(), Exceeded> {
        Self::check("json_bytes", found, self.json_bytes)
    }

    fn check(part: &'static str, found: u64, limit: u64) -> Result<(), Exceeded> {
        if found > limit {
            Err(Exceeded { part, found, limit })
        } else {
            Ok(())
        }
    }
}

/// Write accounts and auditors (decision 0035, answer 4); the platform governor, who acts on nothing, is
/// the one role left out.
#[must_use]
pub fn may_export(role: crate::role::Role) -> bool {
    role.can_cause_effects() || role == crate::role::Role::Auditor
}

pub const GOVERNOR_REFUSED: &str = "A project export is taken by a write account or an auditor; the platform governor's role acts on nothing a project holds.";

/// The first language an `Accept-Language` names, as a BCP 47 tag — `None` when it names none, or cannot be
/// read: a wildcard is nobody's language. Java's `Locale.LanguageRange.parse` then `forLanguageTag`, for the
/// tags a browser sends: language, script, region, each case-normalised; anything else is not a tag.
#[must_use]
pub fn locale(accept_language: Option<&str>) -> Option<String> {
    let header = accept_language?;
    if header
        .chars()
        .all(vectispire_kernel::text::is_java_whitespace)
        || header.encode_utf16().count() > 200
    {
        return None;
    }
    let first = header.split(',').next()?;
    let range = first.split(';').next()?.trim();
    if range.is_empty() || range.contains('*') {
        return None;
    }
    let mut parts = range.split('-');
    let language = parts.next()?;
    if !(2..=8).contains(&language.len()) || !language.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    let mut tag = language.to_ascii_lowercase();
    for part in parts {
        if !(1..=8).contains(&part.len()) || !part.chars().all(|c| c.is_ascii_alphanumeric()) {
            return None;
        }
        match part.len() {
            4 if part.chars().all(|c| c.is_ascii_alphabetic()) => {
                let mut script = part.to_ascii_lowercase();
                script[..1].make_ascii_uppercase();
                tag.push('-');
                tag.push_str(&script);
            }
            2 | 3 => {
                tag.push('-');
                tag.push_str(&part.to_ascii_uppercase());
            }
            _ => {
                tag.push('-');
                tag.push_str(&part.to_ascii_lowercase());
            }
        }
    }
    Some(tag)
}

/// `AccountNames.printable`: the display name stripped, `None` when blank or when it is an e-mail address
/// after all — the account's own, or any.
#[must_use]
pub fn printable_name(stored: Option<&str>, email: Option<&str>) -> Option<String> {
    let name = vectispire_kernel::text::java_strip(stored?);
    if name.is_empty() {
        return None;
    }
    let address = looks_like_address(name)
        || email.is_some_and(|e| {
            vectispire_kernel::text::java_equals_ignore_case(
                name,
                vectispire_kernel::text::java_strip(e),
            )
        });
    (!address).then(|| name.to_owned())
}

/// `[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+` found anywhere.
fn looks_like_address(text: &str) -> bool {
    let plain = |c: char| !c.is_whitespace() && c != '@' && c != '<' && c != '>';
    text.char_indices()
        .filter(|(_, c)| *c == '@')
        .any(|(at, _)| {
            let before = text[..at].chars().next_back().is_some_and(plain);
            let after: String = text[at + 1..].chars().take_while(|c| plain(*c)).collect();
            before
                && after
                    .find('.')
                    .is_some_and(|dot| dot > 0 && dot + 1 < after.len())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_locale_is_the_first_language_named() {
        assert_eq!(
            locale(Some("fr-be,fr;q=0.9,en;q=0.8")).as_deref(),
            Some("fr-BE")
        );
        assert_eq!(locale(Some("zh-hant-tw")).as_deref(), Some("zh-Hant-TW"));
        assert_eq!(locale(Some("*")), None);
        assert_eq!(locale(Some("  ")), None);
        assert_eq!(locale(None), None);
        assert_eq!(locale(Some("not a tag!")), None);
    }

    #[test]
    fn an_address_is_never_a_name() {
        assert_eq!(
            printable_name(Some(" Alice Martin "), None).as_deref(),
            Some("Alice Martin")
        );
        assert_eq!(printable_name(Some("alice@corp.example"), None), None);
        assert_eq!(printable_name(Some("Alice"), Some(" ALICE ")), None);
        assert_eq!(printable_name(Some("  "), None), None);
        assert_eq!(printable_name(Some("a@b"), None).as_deref(), Some("a@b"));
    }

    #[test]
    fn the_schema_is_javas_file() {
        assert!(schema(1).is_some_and(|s| s.starts_with(b"{")));
        assert_eq!(schema(2), None);
        assert_eq!(
            no_schema(2),
            "No project export schema of major 2: this installation produces major 1."
        );
    }
}
