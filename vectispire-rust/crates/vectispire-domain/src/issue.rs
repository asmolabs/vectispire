//! Issues: their identity across scans, and the vocabularies that describe them.

use crate::target::ScanTarget;
use serde::{Deserialize, Serialize};
use vectispire_kernel::digest::sha256_fields;
use vectispire_kernel::text::{java_strip, java_trim};
use vectispire_kernel::wire_enum;

wire_enum! {
    /// Declared worst first, so the derived order reads "more severe is smaller".
    pub enum Severity {
        Critical => "critical",
        High => "high",
        Medium => "medium",
        Low => "low",
        Negligible => "negligible",
        Unknown => "unknown",
    }
}

impl Severity {
    /// Java's `Severity.of`: trimmed, case-folded, and `Unknown` for anything unreadable —
    /// including an absent value. Only for values *read*; a severity a caller *sends* as a
    /// threshold must be refused when unreadable, see [`crate::gate::SeverityRequest::parse`].
    #[must_use]
    pub fn lenient(value: Option<&str>) -> Self {
        value
            .and_then(|v| Self::from_wire(&java_trim(v).to_lowercase()))
            .unwrap_or(Self::Unknown)
    }

    /// At least as severe as `threshold`.
    #[must_use]
    pub fn is_at_least(self, threshold: Self) -> bool {
        self <= threshold
    }

    /// As a threshold, fails on more issues than `other`. A *lower* severity is the stricter
    /// threshold; getting this backwards lets a pipeline raise its own bar to `critical` and turn
    /// everything green.
    #[must_use]
    pub fn is_stricter_threshold_than(self, other: Self) -> bool {
        self > other
    }
}

/// Whether a finding type takes part in the gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateParticipation {
    Always,
    OnRequest,
    Never,
}

wire_enum! {
    pub enum FindingType {
        Vulnerability => "vulnerability",
        Secret => "secret",
        Iac => "iac",
        License => "license",
        Eol => "eol",
        Sast => "sast",
        AiReview => "ai_review",
        Plugin => "plugin",
        Imported => "imported",
        Quality => "quality",
    }
}

impl FindingType {
    #[must_use]
    pub const fn gate_participation(self) -> GateParticipation {
        match self {
            Self::Vulnerability
            | Self::Secret
            | Self::Iac
            | Self::License
            | Self::Eol
            | Self::Sast => GateParticipation::Always,
            Self::AiReview | Self::Plugin | Self::Imported => GateParticipation::OnRequest,
            Self::Quality => GateParticipation::Never,
        }
    }

    /// Fingerprinted by the tool that made it rather than by a package.
    #[must_use]
    pub const fn tool_scoped(self) -> bool {
        matches!(self, Self::Plugin | Self::Imported)
    }

    #[must_use]
    pub const fn is_security(self) -> bool {
        matches!(self.gate_participation(), GateParticipation::Always)
    }
}

wire_enum! {
    pub enum TriageStatus {
        UnderReview => "under_review",
        Affected => "affected",
        PendingApproval => "pending_approval",
        NotAffected => "not_affected",
        WillNotFix => "will_not_fix",
        Fixed => "fixed",
    }
}

impl TriageStatus {
    /// A settled decision takes the issue out of the open backlog's count.
    #[must_use]
    pub const fn is_settled(self) -> bool {
        matches!(self, Self::NotAffected | Self::WillNotFix | Self::Fixed)
    }

    /// An exception: a settled status that is not a fix — the product said not to be affected, or the risk
    /// accepted. **Always two people** (lot I §4): its author never approves it, whatever the four-eyes setting
    /// and whatever the author's role, and until a second person does it is `pending_approval` and hides
    /// nothing. A `fixed` is the next scan's to contradict, and stays under the setting.
    #[must_use]
    pub const fn is_exception(self) -> bool {
        matches!(self, Self::NotAffected | Self::WillNotFix)
    }

    /// Java's `fromWireName`: trimmed and case-folded.
    #[must_use]
    pub fn lenient(value: &str) -> Option<Self> {
        Self::from_wire(&java_trim(value).to_lowercase())
    }
}

wire_enum! {
    pub enum IssueState {
        Open => "open",
        Resolved => "resolved",
    }
}

/// The tool a plugin's or an imported finding came from — `plugin:<id>` or
/// `import:<source>/<tool, lowercased>`. Never blank: a finding without one would share its
/// identity with every tool's finding on the same rule and file.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct ToolKey(String);

/// A tool key cannot be built from a blank part.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("A tool key needs a {0}.")]
pub struct BlankToolKeyPart(&'static str);

impl ToolKey {
    pub const MAX_LENGTH: usize = 200;

    pub fn plugin(plugin_id: &str) -> Result<Self, BlankToolKeyPart> {
        Ok(Self(format!(
            "plugin:{}",
            required(plugin_id, "plugin id")?
        )))
    }

    pub fn imported(source_slug: &str, tool_name: &str) -> Result<Self, BlankToolKeyPart> {
        let source = required(source_slug, "source")?;
        let tool = required(tool_name, "tool name")?.to_lowercase();
        Ok(Self(format!("import:{source}/{tool}")))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn required<'a>(value: &'a str, what: &'static str) -> Result<&'a str, BlankToolKeyPart> {
    Some(java_strip(value))
        .filter(|v| !v.is_empty())
        .ok_or(BlankToolKeyPart(what))
}

/// An issue's identity across scans: 64 lowercase hex characters.
///
/// **The most critical data contract in the system.** It decides whether what a scanner sees
/// today is yesterday's issue — with its history and its triage — or a new one. Getting it wrong
/// fails nowhere: the backlog resolves and recreates itself, triage lost, and the dashboard looks
/// healthier than before.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct Fingerprint(String);

impl Fingerprint {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What a package-scoped finding is identified by.
///
/// **Deliberately absent:** the package version (an outdated dependency across three bumps is one
/// issue), direct-or-transitive, and the line number (a secret moved three lines is the same
/// secret).
#[derive(Debug, Clone, Copy)]
pub struct FindingIdentity<'a> {
    pub target: ScanTarget,
    pub kind: FindingType,
    /// The scanner's identity for the finding — a CVE, a rule id.
    pub identifier: Option<&'a str>,
    /// Takes precedence over the name when present **and non-empty**: analyzers emit `""` for "no
    /// purl" often enough that treating it apart would split one issue in two.
    pub purl: Option<&'a str>,
    pub package_name: Option<&'a str>,
    pub file_path: Option<&'a str>,
}

impl FindingIdentity<'_> {
    /// `SHA-256(target NUL type NUL identifier NUL (purl or name) NUL path)`.
    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        let target = self.target.fingerprint_key();
        let package = self.purl.filter(|p| !p.is_empty()).or(self.package_name);
        Fingerprint(sha256_fields([
            Some(target.as_str()),
            Some(self.kind.wire_name()),
            self.identifier,
            package,
            self.file_path,
        ]))
    }
}

/// Only a tool-scoped type is fingerprinted by its tool.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("Only a tool-scoped type is fingerprinted by tool; {0} is fingerprinted by package.")]
pub struct NotToolScoped(pub FindingType);

/// `SHA-256(target NUL type NUL rule id NUL tool key NUL path)` — the same formula, the tool key
/// in the package's place, so no second hash exists to drift.
pub fn tool_fingerprint(
    target: ScanTarget,
    kind: FindingType,
    tool: &ToolKey,
    rule_id: Option<&str>,
    file_path: Option<&str>,
) -> Result<Fingerprint, NotToolScoped> {
    if !kind.tool_scoped() {
        return Err(NotToolScoped(kind));
    }
    Ok(FindingIdentity {
        target,
        kind,
        identifier: rule_id,
        purl: None,
        package_name: Some(tool.as_str()),
        file_path,
    }
    .fingerprint())
}

#[cfg(test)]
mod tests {
    use super::*;
    use vectispire_kernel::digest::sha256_hex;
    use vectispire_kernel::ids::RepositoryId;

    const REPO: ScanTarget = ScanTarget::Repository(RepositoryId(42));

    fn identity<'a>(
        purl: Option<&'a str>,
        name: Option<&'a str>,
        path: Option<&'a str>,
    ) -> FindingIdentity<'a> {
        FindingIdentity {
            target: REPO,
            kind: FindingType::Vulnerability,
            identifier: Some("CVE-2024-1"),
            purl,
            package_name: name,
            file_path: path,
        }
    }

    #[test]
    fn the_formula_is_the_java_one() {
        let expected =
            sha256_hex("repo:42\0vulnerability\0CVE-2024-1\0pkg:npm/a\0package-lock.json");
        assert_eq!(
            identity(Some("pkg:npm/a"), Some("a"), Some("package-lock.json"))
                .fingerprint()
                .as_str(),
            expected
        );
    }

    #[test]
    fn an_empty_purl_falls_back_to_the_name() {
        assert_eq!(
            identity(Some(""), Some("a"), None).fingerprint(),
            identity(None, Some("a"), None).fingerprint()
        );
    }

    #[test]
    fn tool_keys_are_stripped_and_lowercased() {
        let key = ToolKey::imported(" ci ", "Trivy").expect("key");
        assert_eq!(key.as_str(), "import:ci/trivy");
        assert!(ToolKey::plugin("  ").is_err());
        assert!(tool_fingerprint(REPO, FindingType::Sast, &key, None, None).is_err());
        let fp = tool_fingerprint(REPO, FindingType::Imported, &key, Some("R1"), Some("a.c"))
            .expect("tool scoped");
        assert_eq!(
            fp.as_str(),
            sha256_hex("repo:42\0imported\0R1\0import:ci/trivy\0a.c")
        );
    }

    #[test]
    fn severity_order_and_leniency() {
        assert!(Severity::Critical.is_at_least(Severity::High));
        assert!(!Severity::Low.is_at_least(Severity::High));
        assert!(Severity::Medium.is_stricter_threshold_than(Severity::High));
        assert_eq!(Severity::lenient(Some(" HIGH ")), Severity::High);
        assert_eq!(Severity::lenient(None), Severity::Unknown);
        assert_eq!(Severity::lenient(Some("severe")), Severity::Unknown);
    }
}
