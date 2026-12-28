//! The inputs (`Facts`) and output (`Measurement`) types of checklist rule evaluation.

use super::super::answers::MeasurementOutcome;
use super::stored_json::{EvidenceDocument, ReviewDocument};
use crate::rules::Language;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use vectispire_kernel::digest::sha256_hex;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::jackson_json::to_jackson_string;
use vectispire_kernel::wire_enum;

pub use vectispire_contracts::checklists::measurement::NoDataReason;

wire_enum! {
    /// What a look read.
    pub enum Source {
        Scan => "scan",
        SarifImport => "sarif_import",
        CoverageImport => "coverage_import",
        TestReportImport => "test_report_import",
        ForgeReview => "forge_review",
    }
}

/// A scan or an import a measurement read: which, when, and its digest when it has one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Look {
    pub source: Source,
    pub id: i64,
    pub at: Instant,
    #[serde(default)]
    pub digest: Option<String>,
}

wire_enum! {
    /// A plugin's state in a scan: decision 0017's three, and a refusal by its reason.
    pub enum PluginState {
        Produced => "PRODUCED",
        NotApplicable => "NOT_APPLICABLE",
        Absent => "ABSENT",
        RefusedUnsigned => "REFUSED_UNSIGNED",
        RefusedSignatureUnverified => "REFUSED_SIGNATURE_UNVERIFIED",
        RefusedRegistryAuthenticationRequired => "REFUSED_REGISTRY_AUTHENTICATION_REQUIRED",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct PluginRun {
    pub scan: Look,
    pub state: PluginState,
    /// The languages the manifest the scan named declares; `None` when that manifest is not known.
    #[serde(default)]
    pub reads: Option<BTreeSet<Language>>,
}

/// One scope on one repository, as its owner recorded it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum ScopeFacts {
    #[serde(rename_all = "camelCase")]
    Scanned {
        #[serde(default)]
        newest_producing: Option<Look>,
        sbom_stored: bool,
        recorded_within_age: i64,
        unrecorded_within_age: i64,
    },
    #[serde(rename_all = "camelCase")]
    PluginRuns {
        within_age: Vec<PluginRun>,
        scans_within_age: i64,
        named_before: bool,
    },
    #[serde(rename_all = "camelCase")]
    Imported {
        #[serde(default)]
        newest_producing: Option<Look>,
        unrecorded_within_age: bool,
    },
}

/// What a scan recorded of languages: its census, and what its SAST rules read.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScanLanguages {
    #[serde(default)]
    pub detected: Option<BTreeSet<Language>>,
    #[serde(default)]
    pub sast_rules: Option<BTreeSet<Language>>,
}

/// Issues of one severity in one state, settled triage left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct IssueCount {
    pub severity: String,
    pub state: String,
    pub count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct PackageCounts {
    pub path: String,
    pub lines_covered: i64,
    pub lines_total: i64,
    #[serde(default)]
    pub branches_covered: Option<i64>,
    #[serde(default)]
    pub branches_total: Option<i64>,
}

/// What a coverage import kept of its packages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Packages {
    /// An unscoped rule reads none.
    NotRead,
    /// The import predates per-package counts.
    Unrecorded,
    NotKept {
        why: String,
    },
    Kept {
        packages: Vec<PackageCounts>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct CoverageReport {
    pub look: Look,
    pub lines_covered: i64,
    pub lines_total: i64,
    #[serde(default)]
    pub branches_covered: Option<i64>,
    #[serde(default)]
    pub branches_total: Option<i64>,
    pub packages: Packages,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Suite {
    pub name: String,
    pub tests: i64,
    pub failures: i64,
    pub errors: i64,
    pub skipped: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TestReport {
    pub look: Look,
    pub suites: Vec<Suite>,
}

/// A component of an SBOM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Component {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub purl: Option<String>,
}

impl Component {
    /// The version the SBOM states — none for a blank one or Syft's `UNKNOWN`.
    #[must_use]
    pub fn stated_version(&self) -> Option<&str> {
        self.version.as_deref().filter(|v| {
            let stripped = vectispire_kernel::text::java_strip(v);
            !stripped.is_empty() && !stripped.eq_ignore_ascii_case("UNKNOWN")
        })
    }

    pub(super) fn purl(&self) -> &str {
        self.purl.as_deref().unwrap_or("")
    }
}

/// A forge's settings as a change-review reading stated them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ReviewSettings {
    pub required_approvals: i64,
    pub author_approval_prevented: bool,
    pub direct_push_refused: bool,
    pub described: String,
}

impl ReviewSettings {
    #[must_use]
    pub const fn proves(&self, minimum_approvals: i64) -> bool {
        self.required_approvals >= minimum_approvals
            && self.author_approval_prevented
            && self.direct_push_refused
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct MergedChange {
    pub reference: String,
    pub merged_at: Instant,
    pub peer_approvals: i64,
    pub author_approved: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReviewHistory {
    pub complete: bool,
    pub changes: Vec<MergedChange>,
}

/// `ChangeReviewEvidence`: what a reading of a forge found — each source read, or why it was not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ChangeReviewEvidence {
    pub forge: String,
    pub project: String,
    pub branch: String,
    pub window_days: i64,
    #[serde(default)]
    pub settings: Option<ReviewSettings>,
    #[serde(default)]
    pub settings_unread: Option<String>,
    #[serde(default)]
    pub history: Option<ReviewHistory>,
    #[serde(default)]
    pub history_unread: Option<String>,
}

impl ChangeReviewEvidence {
    /// `ChangeReviewEvidence.read`, leniently as Jackson's `path().asText()` reads a stored reading.
    #[must_use]
    pub fn read(stored: &str) -> Option<Self> {
        let node: serde_json::Value = serde_json::from_str(stored).ok()?;
        let text = |v: &serde_json::Value, key: &str| match v.get(key) {
            Some(serde_json::Value::String(s)) => s.clone(),
            Some(serde_json::Value::Null) | None => String::new(),
            Some(other) => other.to_string(),
        };
        let int = |v: &serde_json::Value, key: &str| {
            v.get(key).and_then(serde_json::Value::as_i64).unwrap_or(0)
        };
        let boolean = |v: &serde_json::Value, key: &str| {
            v.get(key)
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
        };
        let optional = |key: &str| {
            node.get(key)
                .filter(|v| !v.is_null())
                .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_owned))
        };
        let settings = node
            .get("settings")
            .filter(|v| v.is_object())
            .map(|s| ReviewSettings {
                required_approvals: int(s, "requiredApprovals"),
                author_approval_prevented: boolean(s, "authorApprovalPrevented"),
                direct_push_refused: boolean(s, "directPushRefused"),
                described: text(s, "described"),
            });
        let history = match node.get("history").filter(|v| v.is_object()) {
            Some(h) => {
                let mut changes = Vec::new();
                for entry in h
                    .get("changes")
                    .and_then(serde_json::Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    changes.push(MergedChange {
                        reference: text(entry, "reference"),
                        merged_at: Instant::parse(&text(entry, "mergedAt")).ok()?,
                        peer_approvals: int(entry, "peerApprovals"),
                        author_approved: boolean(entry, "authorApproved"),
                    });
                }
                Some(ReviewHistory {
                    complete: boolean(h, "complete"),
                    changes,
                })
            }
            None => None,
        };
        Some(Self {
            forge: text(&node, "forge").to_lowercase(),
            project: text(&node, "project"),
            branch: text(&node, "branch"),
            window_days: int(&node, "windowDays"),
            settings,
            settings_unread: optional("settingsUnread"),
            history,
            history_unread: optional("historyUnread"),
        })
    }

    /// `ChangeReviewEvidence.json`: the stored form, which a checklist line's look names by its SHA-256 — so
    /// written one way, as Java's `ObjectNode` writes it: the members in its order, an absent source `null`, an
    /// instant as `Instant.toString`, Jackson's escapes. Proven by the JVM (`tests/java_parity_change_reviews.rs`).
    #[must_use]
    pub fn json(&self) -> String {
        to_jackson_string(&ReviewDocument::from(self))
    }

    #[must_use]
    pub fn changes(&self) -> &'static str {
        if self.forge == "gitlab" {
            "merge requests"
        } else {
            "pull requests"
        }
    }
}

/// What the forges' readings say of one repository's reviews.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum ReviewFacts {
    Suspended {
        #[serde(default)]
        look: Option<Look>,
        why: String,
    },
    Unlinked {
        look: Look,
        why: String,
    },
    Unreadable {
        look: Look,
        why: String,
    },
    Read {
        look: Look,
        evidence: ChangeReviewEvidence,
    },
}

/// Everything a rule is applied to.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", default)]
pub struct Facts {
    pub repository_ids: Vec<i64>,
    pub scopes: BTreeMap<String, BTreeMap<i64, ScopeFacts>>,
    pub counts: BTreeMap<String, BTreeMap<i64, Vec<IssueCount>>>,
    pub scheduled: BTreeMap<i64, bool>,
    pub coverage: BTreeMap<i64, CoverageReport>,
    pub tests: BTreeMap<i64, TestReport>,
    pub components: BTreeMap<i64, Vec<Component>>,
    pub languages: BTreeMap<i64, ScanLanguages>,
    pub reviews: BTreeMap<i64, ReviewFacts>,
}

// ------------------------------------------------------------------ the measurement

/// What one repository contributed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryEvidence {
    pub repository_id: i64,
    pub scope: Option<String>,
    /// `examined`, `not_applicable`, or the reason it lacks data for.
    pub status: EvidenceStatus,
    pub look: Option<Look>,
    pub met: Option<bool>,
    pub detail: Option<String>,
}

/// What one repository's line says: examined, not applicable, or the reason it lacks data. Its spelling is
/// the stored measurement's `status` — written once, here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceStatus {
    Examined,
    NotApplicable,
    Lacking(NoDataReason),
}

impl EvidenceStatus {
    /// The spelling the measurement's document stores.
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Examined => "examined",
            Self::NotApplicable => "not_applicable",
            Self::Lacking(reason) => reason.wire_name(),
        }
    }
}

/// A figure over the project: issues of one severity in one scope, or under `all` the total judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Figure {
    pub scope: String,
    pub severity: String,
    pub open: i64,
    pub resolved: i64,
    pub met: Option<bool>,
    pub detail: Option<String>,
}

/// What a rule found, at one instant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Measurement {
    pub outcome: MeasurementOutcome,
    pub reason: Option<NoDataReason>,
    /// The oldest evidence it rests on.
    pub as_of: Option<Instant>,
    pub repositories: Vec<RepositoryEvidence>,
    pub figures: Vec<Figure>,
    /// One sentence in English, for the audit entry and a document.
    pub summary: String,
}

impl Measurement {
    /// The evidence as stored — keys in Jackson's insertion order, `null` written: what the row keeps and
    /// its digest covers.
    #[must_use]
    pub fn evidence_json(&self) -> String {
        to_jackson_string(&EvidenceDocument::from(self))
    }

    /// SHA-256 of the evidence: two measurements with the same digest judged the same evidence.
    #[must_use]
    pub fn evidence_digest(&self) -> String {
        sha256_hex(self.evidence_json())
    }

    /// "pass", "no_data (stale)".
    #[must_use]
    pub fn described(&self) -> String {
        match self.reason {
            Some(reason) => format!("{} ({reason})", self.outcome),
            None => self.outcome.wire_name().to_owned(),
        }
    }
}

/// The languages a stored plugin manifest declares (`PluginManifest.languages`: none is the empty set);
/// `None` for a manifest that does not read.
#[must_use]
pub fn manifest_languages(stored: &str) -> Option<BTreeSet<Language>> {
    serde_json::from_str::<crate::plugins::PluginManifest>(stored)
        .ok()
        .map(|m| m.languages().clone())
}
