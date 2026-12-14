//! The wire side of the domain's `checklists::answers`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::checklists::answers`.

use super::Invalid;
use super::text::clip;
use vectispire_kernel::lenient::Lenient;
use vectispire_kernel::text::java_strip;
use vectispire_kernel::wire_enum;

use time::Date;
use vectispire_kernel::instant::Instant;

wire_enum! {
    /// What a person answers, whatever words the template uses for it.
    pub enum ChecklistAnswer {
        Yes => "yes",
        No => "no",
        /// Offered only by a version whose importer mapped a word to it.
        NotApplicable => "not_applicable",
    }
}

impl ChecklistAnswer {
    /// A negative answer without its reason is the line the reader needs most; "not applicable" without
    /// a justification is an exclusion nobody argued.
    #[must_use]
    pub const fn requires_comment(self) -> bool {
        !matches!(self, Self::Yes)
    }

    /// The answer as the API names it, or a refusal listing the three.
    ///
    /// # Errors
    /// [`Invalid`] naming the three.
    pub fn parse(value: Option<&str>) -> Result<Self, Invalid> {
        let normalized = java_strip(value.unwrap_or("")).to_lowercase();
        Self::from_wire(&normalized).ok_or_else(|| {
            Invalid(format!(
                "An answer is one of yes, no, not_applicable{}.",
                if normalized.is_empty() {
                    String::new()
                } else {
                    format!(
                        "; \"{}\" is not one of them",
                        clip(java_strip(value.unwrap_or("")), 40)
                    )
                }
            ))
        })
    }
}

wire_enum! {
    /// Who wrote an answer: a person, or Vectispire from a measurement. **A kind, never a name**: an
    /// account may be called "Vectispire".
    pub enum AnswerAuthor {
        Person => "person",
        System => "system",
    }
}

wire_enum! {
    pub enum ChecklistStatus {
        Draft => "draft",
        Submitted => "submitted",
        SignedOff => "signed_off",
        Superseded => "superseded",
    }
}

impl ChecklistStatus {
    /// Draft or submitted: the one revision a project may have open.
    #[must_use]
    pub const fn is_open(self) -> bool {
        matches!(self, Self::Draft | Self::Submitted)
    }

    /// The words a sentence uses: "signed off".
    #[must_use]
    pub fn spoken(self) -> String {
        self.wire_name().replace('_', " ")
    }
}

wire_enum! {
    pub enum TemplateVersionStatus {
        Draft => "draft",
        Published => "published",
        Retired => "retired",
    }
}

wire_enum! {
    /// What a measurement says of its line. `NoData` is never `Pass`: "did not look", with its reason.
    pub enum MeasurementOutcome {
        Pass => "pass",
        Fail => "fail",
        NoData => "no_data",
    }
}

wire_enum! {
    /// What keeps a line from a submission.
    pub enum LineProblem {
        Unanswered => "unanswered",
        AwaitingConfirmation => "awaiting_confirmation",
        MeasurementContradicted => "measurement_contradicted",
        CommentRequired => "comment_required",
        EvidenceRequired => "evidence_required",
        EvidenceExpired => "evidence_expired",
    }
}

impl LineProblem {
    /// What the missing data asks of a "yes".
    #[must_use]
    pub const fn asked_where_no_data(self) -> bool {
        matches!(
            self,
            Self::CommentRequired | Self::EvidenceRequired | Self::EvidenceExpired
        )
    }
}

wire_enum! {
    /// An answer beside its line's measurement, in the statement of applicability's vocabulary.
    pub enum Reconciliation {
        Consistent => "consistent",
        Contradicted => "contradicted",
        DeclaredNotMeasured => "declared_not_measured",
        Understated => "understated",
        Excluded => "excluded",
        NotMeasuredHere => "not_measured_here",
        Unanswered => "unanswered",
    }
}

impl Reconciliation {
    /// The line's reconciliation; no measurement means no rule is bound.
    #[must_use]
    pub const fn of(answer: Option<ChecklistAnswer>, measured: Option<MeasurementOutcome>) -> Self {
        use ChecklistAnswer as A;
        use MeasurementOutcome as M;
        match (answer, measured) {
            (_, None) => Self::NotMeasuredHere,
            (None, Some(_)) => Self::Unanswered,
            (Some(A::NotApplicable), Some(_)) => Self::Excluded,
            (Some(A::Yes), Some(M::Pass)) | (Some(A::No), Some(M::Fail)) => Self::Consistent,
            (Some(A::Yes), Some(M::Fail)) => Self::Contradicted,
            (Some(_), Some(M::NoData)) => Self::DeclaredNotMeasured,
            (Some(A::No), Some(M::Pass)) => Self::Understated,
        }
    }

    /// Whether an answer Vectispire recorded from a measurement now stands on one that has lapsed: no data
    /// today (its newest evidence older than the rule allows), the answer written by the system. The
    /// reconciliation stays `declared_not_measured` — right for the data, and what the statement of
    /// applicability records —, but read beside "measured by Vectispire" it would claim a person's
    /// declaration and a current measurement, neither true (`f7e9b9dc4`). A person's answer without data,
    /// or an author this version does not know, is still declared.
    #[must_use]
    pub fn lapsed(self, author: &Lenient<AnswerAuthor>) -> bool {
        self == Self::DeclaredNotMeasured && author.is(AnswerAuthor::System)
    }
}

/// The day of an instant, in UTC.
#[must_use]
pub fn day_of(instant: Instant) -> Date {
    instant.offset_date_time().date()
}
