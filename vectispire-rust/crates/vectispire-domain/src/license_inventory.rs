//! The licences screen — Java's `LicenseEntry`, `LicenseSummary`, `LicenseConflictMatrix`, the policy as
//! `PUT /licenses/policy` reads and stores it, and `LicenseGovernanceService`'s judgement of an entry.
//!
//! **The entries are the badge's** ([`crate::license_policy::entries`]): keyed by target, name and
//! version, a later scan's replacing an earlier one's. What this adds is what a person reads of them —
//! the policy's judgement with its sentence, the target's name of the moment — and the screen's own
//! order: target, package, version, then every other field, so a page is a cut of one stable list.
//!
//! **What is stored is the policy's row**, which Java reads too: the categories by their constants'
//! names in the enum's order, each licence list trimmed, upper-cased, sorted and comma-joined.

use crate::license_policy::{LicensePolicy, LicenseRiskCategory, RawEntry};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use vectispire_kernel::text::java_trim;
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

/// The targets' names of the moment: a repository's name, an image's `name:tag`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TargetNames {
    pub repositories: BTreeMap<i64, String>,
    pub containers: BTreeMap<i64, String>,
}

/// Each entry judged by the policy in force and named after its target — `LicenseGovernanceService.judged`.
#[must_use]
pub fn judged(
    raws: Vec<RawEntry>,
    policy: &LicensePolicy,
    names: &TargetNames,
) -> Vec<LicenseEntry> {
    let mut judgements: BTreeMap<String, (LicenseRiskCategory, Option<String>)> = BTreeMap::new();
    raws.into_iter()
        .map(|raw| {
            let (risk, reason) = judgements
                .entry(raw.license.clone())
                .or_insert_with(|| {
                    let risk = LicenseRiskCategory::classify(&raw.license);
                    let reason = (!policy.is_compliant(&raw.license)).then(|| {
                        format!(
                            "License {} is forbidden under active compliance policy ({risk})",
                            raw.license
                        )
                    });
                    (risk, reason)
                })
                .clone();
            let (target_kind, target_id, target_name) = match (raw.repo_id, raw.container_id) {
                (Some(repo), _) => (
                    TargetKind::Repository,
                    Some(repo),
                    names.repositories.get(&repo).cloned(),
                ),
                (None, Some(container)) => (
                    TargetKind::Container,
                    Some(container),
                    names.containers.get(&container).cloned(),
                ),
                (None, None) => (TargetKind::General, None, None),
            };
            LicenseEntry {
                package_name: raw.name,
                package_version: raw.raw_version.unwrap_or_else(|| "unknown".to_owned()),
                purl: raw.purl,
                license: raw.license,
                risk_category: risk,
                compliant: reason.is_none(),
                violation_reason: reason,
                target_id,
                target_kind,
                target_name: target_name.unwrap_or_else(|| "General".to_owned()),
            }
        })
        .collect()
}

/// `PAGE_ORDER`: target, package, version, then every other field, absent first — two entries it cannot
/// tell apart are equal.
fn page_order(a: &LicenseEntry, b: &LicenseEntry) -> Ordering {
    a.target_kind
        .wire_name()
        .cmp(b.target_kind.wire_name())
        .then(a.target_id.cmp(&b.target_id))
        .then(a.package_name.cmp(&b.package_name))
        .then(a.package_version.cmp(&b.package_version))
        .then(a.license.cmp(&b.license))
        .then(a.purl.cmp(&b.purl))
        .then(a.risk_category.cmp(&b.risk_category))
        .then(a.compliant.cmp(&b.compliant))
        .then(a.violation_reason.cmp(&b.violation_reason))
        .then(a.target_name.cmp(&b.target_name))
}

/// The inventory in the screen's order.
#[must_use]
pub fn ordered(mut entries: Vec<LicenseEntry>) -> Vec<LicenseEntry> {
    entries.sort_by(page_order);
    entries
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

impl LicenseConflict {
    /// `LicenseConflictMatrix.evaluate`; `None` for a compatible dependency.
    #[must_use]
    pub fn of(entry: &LicenseEntry, proprietary: bool) -> Option<Self> {
        let (compatibility, verdict) = match LicenseRiskCategory::classify(&entry.license) {
            LicenseRiskCategory::Forbidden => (
                Compatibility::IncompatibleBlocking,
                ConflictVerdict::ForbiddenLicence,
            ),
            LicenseRiskCategory::StrongCopyleft if proprietary => (
                Compatibility::IncompatibleBlocking,
                ConflictVerdict::StrongCopyleftProprietary,
            ),
            LicenseRiskCategory::StrongCopyleft => (
                Compatibility::Conditional,
                ConflictVerdict::StrongCopyleftReciprocal,
            ),
            LicenseRiskCategory::WeakCopyleft => {
                (Compatibility::Conditional, ConflictVerdict::WeakCopyleft)
            }
            LicenseRiskCategory::Permissive => return None,
            LicenseRiskCategory::Unknown => {
                (Compatibility::Conditional, ConflictVerdict::UnknownLicence)
            }
        };
        Some(Self {
            package_name: entry.package_name.clone(),
            package_version: entry.package_version.clone(),
            license_expression: entry.license.clone(),
            risk_category: entry.risk_category,
            target_kind: entry.target_kind,
            target_name: entry.target_name.clone(),
            compatibility,
            verdict,
        })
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

/// `getStandardCompatibilityRules`, in Java's order.
#[must_use]
pub fn matrix() -> Vec<CompatibilityCell> {
    use Compatibility::{Compatible, Conditional, IncompatibleBlocking};
    use RuleNote as N;
    [
        (
            "PROPRIETARY_COMMERCIAL",
            "PERMISSIVE",
            Compatible,
            N::PermissiveInProprietary,
        ),
        (
            "PROPRIETARY_COMMERCIAL",
            "WEAK_COPYLEFT",
            Conditional,
            N::WeakCopyleftInProprietary,
        ),
        (
            "PROPRIETARY_COMMERCIAL",
            "STRONG_COPYLEFT",
            IncompatibleBlocking,
            N::StrongCopyleftInProprietary,
        ),
        (
            "PROPRIETARY_COMMERCIAL",
            "FORBIDDEN",
            IncompatibleBlocking,
            N::ForbiddenInProprietary,
        ),
        (
            "OPEN_SOURCE_PERMISSIVE",
            "PERMISSIVE",
            Compatible,
            N::PermissiveInPermissive,
        ),
        (
            "OPEN_SOURCE_PERMISSIVE",
            "WEAK_COPYLEFT",
            Conditional,
            N::WeakCopyleftInPermissive,
        ),
        (
            "OPEN_SOURCE_PERMISSIVE",
            "STRONG_COPYLEFT",
            Conditional,
            N::StrongCopyleftInPermissive,
        ),
        (
            "GPL_COMPLIANT",
            "PERMISSIVE",
            Compatible,
            N::PermissiveInGpl,
        ),
        (
            "GPL_COMPLIANT",
            "STRONG_COPYLEFT",
            Compatible,
            N::StrongCopyleftInGpl,
        ),
    ]
    .into_iter()
    .map(
        |(target, dependency, compatibility, note)| CompatibilityCell {
            target_license_type: target.to_owned(),
            dependency_license_category: dependency.to_owned(),
            compatibility,
            note,
        },
    )
    .collect()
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

/// A policy that cannot be stored as sent: 400.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct UnstorablePolicy(pub String);

/// A policy normalized as Java's compact constructor normalizes it, and the row it is stored as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewPolicy {
    pub categories: BTreeSet<LicenseRiskCategory>,
    pub allowed: BTreeSet<String>,
    pub disallowed: BTreeSet<String>,
}

/// `BoundedText.TEXT_MAX`: each list's `text` column.
const TEXT_MAX: usize = 16_000;

impl TryFrom<&LicensePolicyRequest> for NewPolicy {
    type Error = UnstorablePolicy;

    /// Nulls and blanks dropped, identifiers trimmed and upper-cased; then what the storage can hold —
    /// the lists are stored comma-joined, so an entry holding a comma would come back as two.
    fn try_from(request: &LicensePolicyRequest) -> Result<Self, Self::Error> {
        let names = |list: &Option<Vec<Option<String>>>| -> BTreeSet<String> {
            list.iter()
                .flatten()
                .flatten()
                .map(|entry| java_trim(entry).to_uppercase())
                .filter(|entry| !entry.is_empty())
                .collect()
        };
        let policy = Self {
            categories: request
                .disallowed_categories
                .iter()
                .flatten()
                .flatten()
                .copied()
                .collect(),
            allowed: names(&request.explicitly_allowed_licenses),
            disallowed: names(&request.explicitly_disallowed_licenses),
        };
        for (list, which) in [
            (&policy.allowed, "allowed"),
            (&policy.disallowed, "disallowed"),
        ] {
            if let Some(licence) = list.iter().find(|l| l.contains(',')) {
                return Err(UnstorablePolicy(format!(
                    "\"{licence}\" contains a comma: list each {which} licence as an entry of its own."
                )));
            }
            let joined = list.iter().cloned().collect::<Vec<_>>().join(",");
            if joined.encode_utf16().count() > TEXT_MAX {
                return Err(UnstorablePolicy(format!(
                    "The {which} licence list is longer than {TEXT_MAX} characters."
                )));
            }
        }
        Ok(policy)
    }
}

impl NewPolicy {
    /// The row's three columns: categories by name in the enum's order, licences sorted.
    #[must_use]
    pub fn columns(&self) -> (String, String, String) {
        let categories: Vec<&str> = self.categories.iter().map(|c| c.wire_name()).collect();
        let join = |set: &BTreeSet<String>| set.iter().cloned().collect::<Vec<_>>().join(",");
        (
            categories.join(","),
            join(&self.allowed),
            join(&self.disallowed),
        )
    }

    /// The audit entry: the categories as `EnumSet.toString` writes them.
    #[must_use]
    pub fn audit_description(&self) -> String {
        let categories: Vec<&str> = self.categories.iter().map(|c| c.wire_name()).collect();
        format!(
            "Updated open source license compliance policy (disallowed=[{}])",
            categories.join(", ")
        )
    }
}

impl From<&NewPolicy> for LicensePolicyView {
    fn from(policy: &NewPolicy) -> Self {
        Self {
            disallowed_categories: policy.categories.iter().copied().collect(),
            explicitly_allowed_licenses: policy.allowed.iter().cloned().collect(),
            explicitly_disallowed_licenses: policy.disallowed.iter().cloned().collect(),
        }
    }
}

impl From<&LicensePolicy> for LicensePolicyView {
    fn from(policy: &LicensePolicy) -> Self {
        Self {
            disallowed_categories: policy.disallowed_categories().iter().copied().collect(),
            explicitly_allowed_licenses: policy.allowed().iter().cloned().collect(),
            explicitly_disallowed_licenses: policy.disallowed().iter().cloned().collect(),
        }
    }
}

#[cfg(test)]
mod tests;
