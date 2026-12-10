//! What one issue's triage states about a product, before any VEX format spells it — Java's
//! `VexDisposition` (decision 0041 §3).
//!
//! **One reading, three spellings.** CycloneDX, OpenVEX and CSAF each mapped the triage by hand once,
//! and disagreed about the same product. Every document here asks this and only spells the answer.
//!
//! **A justification is never invented**: a `not_affected` without a recognised one is nobody's claim
//! that the product is unaffected, and reads as under investigation (decision 0007).

use crate::issue::TriageStatus;
use vectispire_kernel::text::java_trim;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// OpenVEX's justifications, which CSAF's flag labels repeat word for word. **The wire name is the
    /// specification's label**: it leaves the building on every advisory.
    pub enum VexJustification {
        ComponentNotPresent => "component_not_present",
        VulnerableCodeNotPresent => "vulnerable_code_not_present",
        VulnerableCodeNotInExecutePath => "vulnerable_code_not_in_execute_path",
        VulnerableCodeCannotBeControlledByAdversary => "vulnerable_code_cannot_be_controlled_by_adversary",
        InlineMitigationsAlreadyExist => "inline_mitigations_already_exist",
    }
}

impl VexJustification {
    /// Java's `fromWireName`: absent when blank, trimmed and lower-cased otherwise, unknown words absent.
    #[must_use]
    pub fn lenient(value: Option<&str>) -> Option<Self> {
        let value = value?;
        if vectispire_kernel::text::java_strip(value).is_empty() {
            return None;
        }
        Self::from_wire(&java_trim(value).to_lowercase())
    }

    /// CycloneDX's own word for it — the pairs CycloneDX publishes for converting between the two
    /// vocabularies; CycloneDX's schema accepts only its own.
    #[must_use]
    pub const fn cyclonedx(self) -> &'static str {
        match self {
            Self::ComponentNotPresent | Self::VulnerableCodeNotPresent => "code_not_present",
            Self::VulnerableCodeNotInExecutePath => "code_not_reachable",
            Self::VulnerableCodeCannotBeControlledByAdversary => "requires_environment",
            Self::InlineMitigationsAlreadyExist => "protected_by_mitigating_control",
        }
    }
}

/// What a triage states, the justification carried by the one state that has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VexDisposition {
    /// Nobody has concluded: under review, awaiting approval, a clearance nobody justified, no triage.
    UnderInvestigation,
    /// Exposed.
    Affected,
    /// Exposed, and the team decided not to fix it.
    WillNotFix,
    /// Not exposed, for the recorded reason.
    NotAffected(VexJustification),
    /// Fixed, or no longer found.
    Fixed,
}

impl VexDisposition {
    /// `resolved`: no longer found by a scan that looked for it — fixed, whatever the triage says.
    #[must_use]
    pub fn of(status: Option<TriageStatus>, justification: Option<&str>, resolved: bool) -> Self {
        if resolved || status == Some(TriageStatus::Fixed) {
            return Self::Fixed;
        }
        match status {
            None | Some(TriageStatus::UnderReview | TriageStatus::PendingApproval) => {
                Self::UnderInvestigation
            }
            Some(TriageStatus::Affected) => Self::Affected,
            Some(TriageStatus::WillNotFix) => Self::WillNotFix,
            Some(TriageStatus::NotAffected) => VexJustification::lenient(justification)
                .map_or(Self::UnderInvestigation, Self::NotAffected),
            Some(TriageStatus::Fixed) => Self::Fixed,
        }
    }

    /// The same from the stored spellings an issue carries; an unknown status is nobody's conclusion.
    #[must_use]
    pub fn of_stored(status: &str, justification: Option<&str>, resolved: bool) -> Self {
        Self::of(TriageStatus::lenient(status), justification, resolved)
    }

    #[must_use]
    pub const fn justification(self) -> Option<VexJustification> {
        match self {
            Self::NotAffected(justification) => Some(justification),
            _ => None,
        }
    }
}

/// "Will not fix: the risk was accepted", with the decision's own words when it has some — what every
/// format says of an accepted risk.
#[must_use]
pub fn will_not_fix_statement(comment: Option<&str>) -> String {
    match crate::exports::java::present(comment) {
        Some(comment) => format!("Will not fix: the risk was accepted — {comment}"),
        None => "Will not fix: the risk was accepted.".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_of_decision_0041_row_by_row() {
        use TriageStatus::*;
        assert_eq!(
            VexDisposition::of(Some(UnderReview), None, false),
            VexDisposition::UnderInvestigation
        );
        assert_eq!(
            VexDisposition::of(Some(PendingApproval), Some("component_not_present"), false),
            VexDisposition::UnderInvestigation,
            "a request is nobody's conclusion yet"
        );
        assert_eq!(
            VexDisposition::of(Some(Affected), None, false),
            VexDisposition::Affected
        );
        assert_eq!(
            VexDisposition::of(Some(WillNotFix), None, false),
            VexDisposition::WillNotFix
        );
        assert_eq!(
            VexDisposition::of(
                Some(NotAffected),
                Some("vulnerable_code_not_present"),
                false
            ),
            VexDisposition::NotAffected(VexJustification::VulnerableCodeNotPresent)
        );
        assert_eq!(
            VexDisposition::of(Some(Fixed), None, false),
            VexDisposition::Fixed
        );
        assert_eq!(
            VexDisposition::of(None, None, false),
            VexDisposition::UnderInvestigation
        );
    }

    #[test]
    fn a_not_affected_nobody_justified_is_under_investigation() {
        for justification in [None, Some("  "), Some("unreachable-ish")] {
            assert_eq!(
                VexDisposition::of(Some(TriageStatus::NotAffected), justification, false),
                VexDisposition::UnderInvestigation
            );
        }
        // The constant's spelling and stray spaces are read, as Java reads them.
        assert_eq!(
            VexDisposition::of(
                Some(TriageStatus::NotAffected),
                Some(" COMPONENT_NOT_PRESENT "),
                false
            ),
            VexDisposition::NotAffected(VexJustification::ComponentNotPresent)
        );
    }

    #[test]
    fn an_issue_no_longer_found_is_fixed_whatever_its_triage() {
        for status in TriageStatus::ALL {
            assert_eq!(
                VexDisposition::of(Some(*status), Some("component_not_present"), true),
                VexDisposition::Fixed
            );
        }
    }

    #[test]
    fn an_accepted_risk_is_never_not_affected() {
        let accepted = VexDisposition::of_stored(
            "will_not_fix",
            Some("inline_mitigations_already_exist"),
            false,
        );
        assert_eq!(accepted, VexDisposition::WillNotFix);
        assert_eq!(accepted.justification(), None);
        assert_eq!(
            VexDisposition::of_stored("untriaged", None, false),
            VexDisposition::UnderInvestigation
        );
    }

    #[test]
    fn every_justification_has_a_cyclonedx_word_from_cyclonedx_s_vocabulary() {
        let vocabulary = [
            "code_not_present",
            "code_not_reachable",
            "requires_configuration",
            "requires_dependency",
            "requires_environment",
            "protected_by_compiler",
            "protected_at_runtime",
            "protected_at_perimeter",
            "protected_by_mitigating_control",
        ];
        for justification in VexJustification::ALL {
            assert!(vocabulary.contains(&justification.cyclonedx()));
        }
    }
}
