//! The Statement of Applicability — what the organisation *says* about each control, set against what
//! the tooling *measures* (vectispire-common's `StatementOfApplicability`, ISO 27001 clause 6.1.3 d).
//!
//! **The disagreement is the artefact**: a control declared implemented that the estate measures
//! non-compliant is what an assessor writes up. **A measurement is only about the claim when the
//! declaration says its evidence lives here** — a control evidenced elsewhere is `NOT_MEASURED_HERE`,
//! never a finding manufactured from a scanner's opinion on part of it.
//!
//! The screen's routes (`/api/v1/compliance/soa…`): camelCase in both directions; the stored values
//! (`t_control_declaration`) and the audit sentence are Java's.

use super::engine::{ComplianceEvaluation, Status};
use super::framework::{ComplianceControl, Framework};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::text::is_java_whitespace;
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

fn blank(value: Option<&str>) -> bool {
    value.is_none_or(|v| v.chars().all(is_java_whitespace))
}

/// The order of the tests is the model: absence, then exclusion, then where the evidence lives, then
/// whether anything here measured it — only then are the two compared.
fn diverge(declaration: Option<&Declaration>, measured: Option<Status>) -> Divergence {
    let Some(declaration) = declaration else {
        return Divergence::Undeclared;
    };
    if declaration.applicability == Applicability::Excluded {
        return if blank(declaration.justification.as_deref()) {
            Divergence::ExcludedWithoutJustification
        } else {
            Divergence::NotApplicable
        };
    }
    if declaration.evidence_source == EvidenceSource::External {
        return Divergence::NotMeasuredHere;
    }
    let Some(measured) = measured.filter(|status| status.measured()) else {
        return Divergence::Unevidenced;
    };
    match (declaration.implementation, measured) {
        (None, _) | (Some(Implementation::PartiallyImplemented), _) => Divergence::Consistent,
        (Some(Implementation::Implemented), Status::NonCompliant) => Divergence::Contradicted,
        (Some(Implementation::Implemented), Status::Partial) => Divergence::Overstated,
        (Some(Implementation::Implemented), Status::Compliant) => Divergence::Consistent,
        (Some(Implementation::Implemented), Status::NoData) => Divergence::Unevidenced,
        (Some(Implementation::Planned | Implementation::NotImplemented), Status::Compliant) => {
            Divergence::Understated
        }
        (Some(Implementation::Planned | Implementation::NotImplemented), _) => {
            Divergence::Consistent
        }
    }
}

/// Sets one framework's declaration against its evaluation, driven by the framework's controls — an
/// undeclared control appears; a declaration naming a control the framework does not have is dropped.
#[must_use]
pub fn reconcile(
    evaluation: &ComplianceEvaluation,
    declarations: &[Declaration],
    now: Instant,
) -> SoaStatement {
    let framework = evaluation.framework;
    let by_control: HashMap<&str, &Declaration> = declarations
        .iter()
        .filter(|d| Framework::from_wire(&d.framework) == Some(framework))
        .map(|d| (d.control_id.as_str(), d))
        .collect();
    let measured: HashMap<&str, Status> = evaluation
        .controls
        .iter()
        .map(|a| (a.control.id.as_ref(), a.status))
        .collect();
    let lines: Vec<SoaLine> = framework
        .controls()
        .iter()
        .map(|control| {
            let declaration = by_control.get(control.id.as_ref()).copied();
            let status = measured.get(control.id.as_ref()).copied();
            SoaLine {
                control: control.clone(),
                declaration: declaration.cloned(),
                measured: status,
                divergence: diverge(declaration, status),
                review_overdue: declaration.is_some_and(|d| d.review_overdue(now)),
            }
        })
        .collect();
    SoaStatement {
        framework,
        title: framework.title().to_owned(),
        total: lines.len(),
        declared: lines.iter().filter(|l| l.declaration.is_some()).count(),
        findings: lines.iter().filter(|l| l.divergence.is_finding()).count(),
        reviews_overdue: lines.iter().filter(|l| l.review_overdue).count(),
        complete: lines.iter().all(|l| l.declaration.is_some()),
        lines,
    }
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

/// A declaration the screen may record — parsed from a [`DeclarationRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDeclaration {
    pub applicability: Applicability,
    pub justification: Option<String>,
    /// `None` when excluded: a stale state left on an excluded line would read as a withdrawn claim.
    pub implementation: Option<Implementation>,
    pub evidence_source: EvidenceSource,
    pub external_evidence: Option<String>,
    pub owner: Option<String>,
    pub review_due_at: Option<Instant>,
}

/// `t_control_declaration.control_id`.
pub const CONTROL_ID_LENGTH: usize = 64;
/// `t_control_declaration.control_owner`.
pub const OWNER_LENGTH: usize = 255;
/// A `text` column, as Java bounds it.
pub const TEXT_MAX: usize = 16_000;
/// A review date is at most this many days from today, either way.
pub const MAX_REVIEW_DAYS: i64 = 3650;

/// A line that is not a declaration — Java's sentences.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DeclarationError {
    #[error(
        "A declaration says two things at minimum: whether the control applies, and where its evidence lives."
    )]
    Incomplete,
    #[error(
        "An applicable control needs an implementation state: claiming it applies and saying nothing about whether it is in place is the omission the document exists to close."
    )]
    NoImplementation,
    #[error("An excluded control needs a justification: ISO 27001 clause 6.1.3 d requires one.")]
    UnjustifiedExclusion,
    #[error(
        "Evidence held outside Vectispire must say where: name the document, register or review."
    )]
    EvidenceNowhere,
    #[error("{0} is longer than {1} characters.")]
    TooLong(&'static str, usize),
    #[error("The review date is at most {MAX_REVIEW_DAYS} days from today, either way.")]
    ReviewOutOfRange,
}

/// A control the framework does not have — a 404: the path names nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{control} is not a control of {title}.")]
pub struct UnknownControl {
    pub control: String,
    pub title: &'static str,
}

impl Framework {
    /// The control the path names, by its exact identifier.
    ///
    /// # Errors
    /// The framework has no such control.
    pub fn control(self, id: &str) -> Result<&'static ComplianceControl, UnknownControl> {
        self.controls()
            .iter()
            .find(|control| control.id == id)
            .ok_or_else(|| UnknownControl {
                control: id.chars().take(CONTROL_ID_LENGTH).collect(),
                title: self.title(),
            })
    }
}

fn within(value: Option<&str>, max: usize, what: &'static str) -> Result<(), DeclarationError> {
    match value {
        Some(text) if text.chars().count() > max => Err(DeclarationError::TooLong(what, max)),
        _ => Ok(()),
    }
}

impl NewDeclaration {
    /// The checks Java makes at the door, in its order: the two minimum statements, the implementation
    /// of an applicable control, the justification of an exclusion, where external evidence lives, the
    /// columns' widths, the review date within ten years either side of `now` (a date already past is
    /// accepted: it files the line as overdue).
    ///
    /// # Errors
    /// The line is not a declaration.
    pub fn parse(request: &DeclarationRequest, now: Instant) -> Result<Self, DeclarationError> {
        let (Some(applicability), Some(evidence_source)) =
            (request.applicability, request.evidence_source)
        else {
            return Err(DeclarationError::Incomplete);
        };
        if applicability == Applicability::Applicable && request.implementation.is_none() {
            return Err(DeclarationError::NoImplementation);
        }
        if applicability == Applicability::Excluded && blank(request.justification.as_deref()) {
            return Err(DeclarationError::UnjustifiedExclusion);
        }
        if evidence_source != EvidenceSource::Vectispire
            && blank(request.external_evidence.as_deref())
        {
            return Err(DeclarationError::EvidenceNowhere);
        }
        within(request.owner.as_deref(), OWNER_LENGTH, "The control owner")?;
        within(
            request.justification.as_deref(),
            TEXT_MAX,
            "The justification",
        )?;
        within(
            request.external_evidence.as_deref(),
            TEXT_MAX,
            "The external evidence",
        )?;
        let reach = Duration::days(MAX_REVIEW_DAYS);
        if let Some(due) = request.review_due_at
            && (due > now + reach || due < now - reach)
        {
            return Err(DeclarationError::ReviewOutOfRange);
        }
        Ok(Self {
            applicability,
            justification: request.justification.clone(),
            implementation: match applicability {
                Applicability::Excluded => None,
                Applicability::Applicable => request.implementation,
            },
            evidence_source,
            external_evidence: request.external_evidence.clone(),
            owner: request.owner.clone(),
            review_due_at: request.review_due_at,
        })
    }

    /// The audit entry's sentence — Java's, `null` included where Java would print it.
    #[must_use]
    pub fn describe(&self, framework_title: &str, control_id: &str) -> String {
        match self.applicability {
            Applicability::Excluded => format!(
                "Excluded {control_id} from {framework_title}: {}",
                self.justification.as_deref().unwrap_or("null")
            ),
            Applicability::Applicable => format!(
                "Declared {control_id} of {framework_title} applicable, {}, evidenced {}",
                self.implementation
                    .map_or("null", Implementation::wire_name),
                self.evidence_source.wire_name()
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compliance::engine::{self, PasswordAccounts, Platform, PostureInput};

    fn now() -> Instant {
        Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
    }

    fn declared(
        control: &str,
        implementation: Option<Implementation>,
        source: EvidenceSource,
    ) -> Declaration {
        Declaration {
            framework: "ISO_27001".to_owned(),
            control_id: control.to_owned(),
            applicability: Applicability::Applicable,
            justification: None,
            implementation,
            evidence_source: source,
            external_evidence: None,
            owner: None,
            decided_by: Some("ciso".to_owned()),
            decided_at: now(),
            reviewed_at: Some(now()),
            review_due_at: None,
        }
    }

    fn evaluation(input: &PostureInput) -> ComplianceEvaluation {
        let platform = Platform {
            encryption_configured: true,
            external_kms: false,
            audit_mirror_configured: true,
            four_eyes_required: true,
            single_sign_on_configured: true,
            password_login_open: false,
            password_accounts: PasswordAccounts::default(),
        };
        engine::evaluate(Framework::Iso27001, input, &platform)
    }

    #[test]
    fn the_divergence_follows_the_model_s_order() {
        // One target scanned, a secret found: A.5.15 non-compliant, the others compliant.
        let input = PostureInput {
            total_targets: 1,
            scanned_targets: 1,
            freshly_scanned_targets: 1,
            freshness_window_days: 30,
            gate_passing_targets: 1,
            secret_issues: 1,
            targets_with_sbom: 1,
            audit_chain_valid: true,
            ..PostureInput::default()
        };
        let mut excluded = declared("ISO-A.8.9", None, EvidenceSource::Vectispire);
        excluded.applicability = Applicability::Excluded;
        excluded.justification = Some("  ".to_owned());
        let mut overdue = declared(
            "ISO-A.8.28",
            Some(Implementation::Planned),
            EvidenceSource::Both,
        );
        overdue.review_due_at = Some(now() - Duration::days(1));
        let statement = reconcile(
            &evaluation(&input),
            &[
                declared(
                    "ISO-A.5.15",
                    Some(Implementation::Implemented),
                    EvidenceSource::Vectispire,
                ),
                excluded,
                overdue,
                declared(
                    "ISO-A.99",
                    Some(Implementation::Implemented),
                    EvidenceSource::Vectispire,
                ),
            ],
            now(),
        );
        let divergences: Vec<Divergence> = statement.lines.iter().map(|l| l.divergence).collect();
        assert_eq!(
            divergences,
            [
                Divergence::Undeclared,
                Divergence::Understated,
                Divergence::ExcludedWithoutJustification,
                Divergence::Contradicted,
            ]
        );
        assert_eq!(
            (statement.total, statement.declared, statement.findings),
            (4, 3, 3)
        );
        assert_eq!(statement.reviews_overdue, 1);
        assert!(!statement.complete);
        assert_eq!(statement.title, "ISO/IEC 27001:2022");
    }

    #[test]
    fn nothing_measured_is_unevidenced_and_evidence_elsewhere_is_no_opinion() {
        let statement = reconcile(
            &evaluation(&PostureInput::default()),
            &[
                declared(
                    "ISO-A.8.8",
                    Some(Implementation::Implemented),
                    EvidenceSource::Vectispire,
                ),
                declared(
                    "ISO-A.8.28",
                    Some(Implementation::Implemented),
                    EvidenceSource::External,
                ),
            ],
            now(),
        );
        assert_eq!(statement.lines[0].divergence, Divergence::Unevidenced);
        assert_eq!(statement.lines[0].measured, Some(Status::NoData));
        assert_eq!(statement.lines[1].divergence, Divergence::NotMeasuredHere);
    }

    #[test]
    fn a_submission_is_refused_in_java_s_order_and_words() {
        let ok = DeclarationRequest {
            applicability: Some(Applicability::Applicable),
            implementation: Some(Implementation::Implemented),
            evidence_source: Some(EvidenceSource::Vectispire),
            ..DeclarationRequest::default()
        };
        assert!(NewDeclaration::parse(&ok, now()).is_ok());
        let refused =
            |request: DeclarationRequest| NewDeclaration::parse(&request, now()).unwrap_err();
        assert_eq!(
            refused(DeclarationRequest::default()),
            DeclarationError::Incomplete
        );
        assert_eq!(
            refused(DeclarationRequest {
                implementation: None,
                ..ok.clone()
            }),
            DeclarationError::NoImplementation
        );
        let excluded = DeclarationRequest {
            applicability: Some(Applicability::Excluded),
            justification: Some("\u{1f}".to_owned()),
            ..ok.clone()
        };
        assert_eq!(
            refused(excluded.clone()),
            DeclarationError::UnjustifiedExclusion
        );
        assert_eq!(
            refused(DeclarationRequest {
                evidence_source: Some(EvidenceSource::Both),
                ..ok.clone()
            }),
            DeclarationError::EvidenceNowhere
        );
        assert_eq!(
            refused(DeclarationRequest {
                owner: Some("o".repeat(256)),
                ..ok.clone()
            })
            .to_string(),
            "The control owner is longer than 255 characters."
        );
        assert_eq!(
            refused(DeclarationRequest {
                review_due_at: Some(now() + Duration::days(3651)),
                ..ok.clone()
            }),
            DeclarationError::ReviewOutOfRange
        );
        // An excluded line keeps no implementation state.
        let parsed = NewDeclaration::parse(
            &DeclarationRequest {
                justification: Some("Out of scope".to_owned()),
                ..excluded
            },
            now(),
        )
        .expect("a declaration");
        assert_eq!(parsed.implementation, None);
        assert_eq!(
            parsed.describe("ISO/IEC 27001:2022", "ISO-A.8.9"),
            "Excluded ISO-A.8.9 from ISO/IEC 27001:2022: Out of scope"
        );
        assert_eq!(
            NewDeclaration::parse(&ok, now())
                .expect("ok")
                .describe("DORA", "DORA-ART09-ICT"),
            "Declared DORA-ART09-ICT of DORA applicable, IMPLEMENTED, evidenced VECTISPIRE"
        );
    }
}
