//! The wire side of the domain's `license_inventory`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::license_inventory`.

use crate::license_policy::LicenseRiskCategory;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// Whose an entry is.
    #[cfg_attr(feature = "schema", schemars(rename = "LicenseTargetKind"))]
    pub enum TargetKind {
        Repository => "repository",
        Container => "container",
        /// A scan attached to no target.
        General => "general",
    }
}

/// One dependency's licence in one target, judged by the policy in force.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct LicenseEntry {
    pub package_name: Option<String>,
    /// `unknown` when none was read.
    pub package_version: String,
    pub purl: Option<String>,
    pub license: String,
    pub risk_category: LicenseRiskCategory,
    pub compliant: bool,
    pub violation_reason: Option<String>,
    pub target_id: Option<i64>,
    pub target_kind: TargetKind,
    pub target_name: String,
}

impl LicenseEntry {
    /// The target the entry is attributed to: its scan's repository, else its image; `None` for a scan
    /// attached to neither, which only a reader of the whole estate sees.
    #[must_use]
    pub fn target(&self) -> Option<crate::target::ScanTarget> {
        use crate::target::ScanTarget;
        use vectispire_kernel::ids::{ContainerId, RepositoryId};
        let id = self.target_id?;
        match self.target_kind {
            TargetKind::Repository => Some(ScanTarget::Repository(RepositoryId(id))),
            TargetKind::Container => Some(ScanTarget::Container(ContainerId(id))),
            TargetKind::General => None,
        }
    }
}

/// Counts over an inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct LicenseSummary {
    pub total_dependencies: u64,
    pub unique_licenses: u64,
    pub non_compliant_count: u64,
    /// Every category, zero included.
    pub breakdown_by_risk: BTreeMap<LicenseRiskCategory, u64>,
}

impl From<&[LicenseEntry]> for LicenseSummary {
    fn from(entries: &[LicenseEntry]) -> Self {
        let mut breakdown: BTreeMap<LicenseRiskCategory, u64> =
            LicenseRiskCategory::ALL.iter().map(|c| (*c, 0)).collect();
        for entry in entries {
            *breakdown.entry(entry.risk_category).or_default() += 1;
        }
        let unique: BTreeSet<&str> = entries
            .iter()
            .map(|e| e.license.as_str())
            .filter(|l| !vectispire_kernel::text::java_strip(l).is_empty())
            .collect();
        let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
        Self {
            total_dependencies: count(entries.len()),
            unique_licenses: count(unique.len()),
            non_compliant_count: count(entries.iter().filter(|e| !e.compliant).count()),
            breakdown_by_risk: breakdown,
        }
    }
}

/// A dependency whose licence is not simply compatible with the target's release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct LicenseConflict {
    pub package_name: Option<String>,
    pub package_version: String,
    pub license_expression: String,
    pub risk_category: LicenseRiskCategory,
    pub target_kind: TargetKind,
    pub target_name: String,
    pub compatibility: Compatibility,
    pub verdict: ConflictVerdict,
}

/// One cell of the standard compatibility matrix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct CompatibilityCell {
    pub target_license_type: String,
    pub dependency_license_category: String,
    pub compatibility: Compatibility,
    pub note: RuleNote,
}

/// The policy as the screen reads and sends it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct LicensePolicyView {
    pub disallowed_categories: Vec<LicenseRiskCategory>,
    pub explicitly_allowed_licenses: Vec<String>,
    pub explicitly_disallowed_licenses: Vec<String>,
}

/// `PUT /api/v1/licenses/policy`: every member optional — absent is empty, a `null` entry dropped.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct LicensePolicyRequest {
    #[serde(default)]
    pub disallowed_categories: Option<Vec<Option<LicenseRiskCategory>>>,
    #[serde(default)]
    pub explicitly_allowed_licenses: Option<Vec<Option<String>>>,
    #[serde(default)]
    pub explicitly_disallowed_licenses: Option<Vec<Option<String>>>,
}

wire_enum! {
    pub enum Compatibility {
        Compatible => "COMPATIBLE",
        Conditional => "CONDITIONAL",
        IncompatibleBlocking => "INCOMPATIBLE_BLOCKING",
    }
}

wire_enum! {
    /// What the licence means for the target, as a token the screen turns into two sentences.
    pub enum ConflictVerdict {
        ForbiddenLicence => "FORBIDDEN_LICENCE",
        StrongCopyleftProprietary => "STRONG_COPYLEFT_PROPRIETARY",
        StrongCopyleftReciprocal => "STRONG_COPYLEFT_RECIPROCAL",
        WeakCopyleft => "WEAK_COPYLEFT",
        Permissive => "PERMISSIVE",
        UnknownLicence => "UNKNOWN_LICENCE",
    }
}

wire_enum! {
    /// The note a matrix cell carries, as a token; the sentence is the interface's.
    pub enum RuleNote {
        PermissiveInProprietary => "PERMISSIVE_IN_PROPRIETARY",
        WeakCopyleftInProprietary => "WEAK_COPYLEFT_IN_PROPRIETARY",
        StrongCopyleftInProprietary => "STRONG_COPYLEFT_IN_PROPRIETARY",
        ForbiddenInProprietary => "FORBIDDEN_IN_PROPRIETARY",
        PermissiveInPermissive => "PERMISSIVE_IN_PERMISSIVE",
        WeakCopyleftInPermissive => "WEAK_COPYLEFT_IN_PERMISSIVE",
        StrongCopyleftInPermissive => "STRONG_COPYLEFT_IN_PERMISSIVE",
        PermissiveInGpl => "PERMISSIVE_IN_GPL",
        StrongCopyleftInGpl => "STRONG_COPYLEFT_IN_GPL",
    }
}
