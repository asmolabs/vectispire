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

use crate::license_policy::LicenseRiskCategoryExt;
use crate::license_policy::{LicensePolicy, LicenseRiskCategory, RawEntry};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use vectispire_kernel::text::java_trim;

pub use vectispire_contracts::license_inventory::TargetKind;
pub use vectispire_contracts::license_inventory::{
    CompatibilityCell, LicenseConflict, LicenseEntry, LicensePolicyRequest, LicensePolicyView,
    LicenseSummary,
};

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

pub use vectispire_contracts::license_inventory::{Compatibility, ConflictVerdict, RuleNote};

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

impl From<&LicensePolicy> for LicensePolicyView {
    fn from(policy: &LicensePolicy) -> Self {
        Self {
            disallowed_categories: policy.disallowed_categories().iter().copied().collect(),
            explicitly_allowed_licenses: policy.allowed().iter().cloned().collect(),
            explicitly_disallowed_licenses: policy.disallowed().iter().cloned().collect(),
        }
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

/// What [`LicenseConflict`] is built from or answers with this crate's own types: its methods that read the
/// domain, kept here when the view moved to `vectispire_contracts`.
pub trait LicenseConflictExt: Sized {
    /// `LicenseConflictMatrix.evaluate`; `None` for a compatible dependency.
    #[must_use]
    fn of(entry: &LicenseEntry, proprietary: bool) -> Option<Self>;
}

impl LicenseConflictExt for LicenseConflict {
    fn of(entry: &LicenseEntry, proprietary: bool) -> Option<Self> {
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

#[cfg(test)]
mod tests;
