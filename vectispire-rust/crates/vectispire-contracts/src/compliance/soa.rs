//! The wire side of the domain's `compliance::soa`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::compliance::soa`.

use super::engine::Status;
use super::framework::ComplianceControl;
use super::framework::Framework;
use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// Applicable, or excluded from the management system's scope — only with a justification.
    pub enum Applicability {
        Applicable => "APPLICABLE",
        Excluded => "EXCLUDED",
    }
}

wire_enum! {
    /// How far the control is in place.
    pub enum Implementation {
        Implemented => "IMPLEMENTED",
        PartiallyImplemented => "PARTIALLY_IMPLEMENTED",
        Planned => "PLANNED",
        NotImplemented => "NOT_IMPLEMENTED",
    }
}

wire_enum! {
    /// Where the control's evidence lives — which decides whether a measurement here is about it.
    pub enum EvidenceSource {
        Vectispire => "VECTISPIRE",
        External => "EXTERNAL",
        Both => "BOTH",
    }
}

wire_enum! {
    /// What the declaration and the measurement do to each other, worst first.
    pub enum Divergence {
        /// Declared implemented, measured non-compliant: the finding.
        Contradicted => "CONTRADICTED",
        /// Excluded with no justification, which clause 6.1.3 d forbids.
        ExcludedWithoutJustification => "EXCLUDED_WITHOUT_JUSTIFICATION",
        /// The framework has the control; the declaration does not mention it.
        Undeclared => "UNDECLARED",
        /// Declared implemented, measured partial.
        Overstated => "OVERSTATED",
        /// Evidenced here by the declaration's own account, and nothing here measured it yet.
        Unevidenced => "UNEVIDENCED",
        /// Declared planned or absent, measured compliant: the document drifted behind the practice.
        Understated => "UNDERSTATED",
        /// Evidenced elsewhere: nothing here bears on the claim. Not a gap.
        NotMeasuredHere => "NOT_MEASURED_HERE",
        /// Excluded, with a justification.
        NotApplicable => "NOT_APPLICABLE",
        Consistent => "CONSISTENT",
    }
}

impl Divergence {
    /// An assessment would raise this line.
    #[must_use]
    pub const fn is_finding(self) -> bool {
        matches!(
            self,
            Self::Contradicted | Self::ExcludedWithoutJustification | Self::Undeclared
        )
    }
}

/// One line of the declaration, as stored. `framework` is a text, not a [`Framework`]: the OWASP
/// Top 10 is declared here too, and is no compliance framework.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Declaration {
    pub framework: String,
    pub control_id: String,
    pub applicability: Applicability,
    pub justification: Option<String>,
    /// Meaningless, and never stored, when excluded.
    pub implementation: Option<Implementation>,
    pub evidence_source: EvidenceSource,
    pub external_evidence: Option<String>,
    pub owner: Option<String>,
    pub decided_by: Option<String>,
    pub decided_at: Instant,
    pub reviewed_at: Option<Instant>,
    pub review_due_at: Option<Instant>,
}

impl Declaration {
    /// A review is due and has not happened.
    #[must_use]
    pub fn review_overdue(&self, now: Instant) -> bool {
        self.review_due_at.is_some_and(|due| due < now)
    }
}

/// One control, its declaration and its measurement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SoaLine {
    pub control: ComplianceControl,
    /// Absent exactly when the line is `UNDECLARED`.
    pub declaration: Option<Declaration>,
    pub measured: Option<Status>,
    pub divergence: Divergence,
    pub review_overdue: bool,
}

/// One framework's statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SoaStatement {
    pub framework: Framework,
    /// The standard's own name, for a reader who is not reading an enum.
    pub title: String,
    pub lines: Vec<SoaLine>,
    pub total: usize,
    pub declared: usize,
    pub findings: usize,
    pub reviews_overdue: usize,
    /// Every control is addressed — what clause 6.1.3 d asks for.
    pub complete: bool,
}

/// What the screen submits for one control.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", schemars(rename = "SoaDeclarationRequest"))]
pub struct DeclarationRequest {
    pub applicability: Option<Applicability>,
    pub justification: Option<String>,
    pub implementation: Option<Implementation>,
    pub evidence_source: Option<EvidenceSource>,
    pub external_evidence: Option<String>,
    pub owner: Option<String>,
    pub review_due_at: Option<Instant>,
}
