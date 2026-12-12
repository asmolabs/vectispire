//! A project checklist's vocabularies and the rules its lines are judged by — Java's `ChecklistAnswer`,
//! `GivenAnswer`, `AnswerAuthor`, `ChecklistStatus`, `LineProblem`, `Reconciliation` and the judgement
//! `ProjectChecklistService.problems` makes of a line (decision 0032 §5, §6).

use super::Invalid;
use super::items::EvidenceKind;
use super::layout::AnswerWords;
use super::text::clip;
use time::{Date, Month};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;
use vectispire_kernel::text::java_strip;
use vectispire_kernel::wire_enum;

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

/// The name a system answer is written under, for a reader who shows names.
pub const SYSTEM_NAME: &str = "Vectispire";

/// The most characters of a comment; longer is a document, attached as evidence.
pub const MAX_COMMENT: usize = 4_000;

/// An answer as a person gives it, checked against what the version offers before anything is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GivenAnswer {
    pub value: ChecklistAnswer,
    pub comment: Option<String>,
}

impl GivenAnswer {
    /// # Errors
    /// [`Invalid`]: not applicable on a version that does not offer it, a negative answer without its
    /// comment, a comment too long.
    pub fn new(
        value: ChecklistAnswer,
        comment: Option<&str>,
        offered: &AnswerWords,
    ) -> Result<Self, Invalid> {
        if value == ChecklistAnswer::NotApplicable && !offered.offers_not_applicable() {
            return Err(Invalid::new(
                "This version of the template does not offer \"not applicable\".",
            ));
        }
        let comment = optional(comment, MAX_COMMENT, "The comment")?;
        if value.requires_comment() && comment.is_none() {
            return Err(Invalid::new(if value == ChecklistAnswer::No {
                "A \"no\" needs a comment saying why: it is the line the reader of the checklist needs most."
            } else {
                "\"Not applicable\" needs a comment saying why the line does not apply."
            }));
        }
        Ok(Self { value, comment })
    }
}

/// `BoundedText.optional`: trimmed as `String.trim` trims, absent when blank, refused past `max`.
///
/// # Errors
/// [`Invalid`] past `max` characters.
pub fn optional(value: Option<&str>, max: usize, what: &str) -> Result<Option<String>, Invalid> {
    let trimmed = vectispire_kernel::text::java_trim(value.unwrap_or(""));
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > max {
        return Err(Invalid(format!("{what} is longer than {max} characters.")));
    }
    Ok(Some(trimmed.to_owned()))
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
    pub enum ProofKind {
        Link => "link",
        File => "file",
    }
}

wire_enum! {
    /// Why a measurement was stored.
    pub enum MeasurementPurpose {
        Read => "read",
        Answer => "answer",
        Submission => "submission",
        SignOff => "sign_off",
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

/// A line's current answer, as the judgement reads it.
#[derive(Debug, Clone, Copy)]
pub struct AnswerFacts<'a> {
    pub value: ChecklistAnswer,
    pub comment: Option<&'a str>,
    pub needs_confirmation: bool,
}

/// A proof attached to the line, as the judgement reads it.
#[derive(Debug, Clone, Copy)]
pub struct ProofFacts {
    pub kind: ProofKind,
    pub withdrawn: bool,
    /// The last day it holds, when the line states a validity.
    pub valid_until: Option<Date>,
}

impl ProofFacts {
    /// Not withdrawn, and not past its last day.
    #[must_use]
    pub fn in_date(self, today: Date) -> bool {
        !self.withdrawn && self.valid_until.is_none_or(|until| until >= today)
    }
}

/// What keeps a line from a submission — the one judgement a read, a submission and a sign-off all
/// make. A "yes" against a failing measurement is contradicted; a "yes" where there is no data needs a
/// comment and a proof in date, whatever the line itself asks for.
#[must_use]
pub fn problems(
    asked: EvidenceKind,
    answer: Option<AnswerFacts<'_>>,
    proofs: &[ProofFacts],
    today: Date,
    measured: Option<MeasurementOutcome>,
) -> Vec<LineProblem> {
    let Some(answer) = answer else {
        return vec![LineProblem::Unanswered];
    };
    let mut problems = Vec::new();
    if answer.needs_confirmation {
        problems.push(LineProblem::AwaitingConfirmation);
    }
    let reconciled = Reconciliation::of(Some(answer.value), measured);
    if reconciled == Reconciliation::Contradicted {
        problems.push(LineProblem::MeasurementContradicted);
    }
    let declared_not_measured =
        answer.value == ChecklistAnswer::Yes && reconciled == Reconciliation::DeclaredNotMeasured;
    if (answer.value.requires_comment() || declared_not_measured)
        && answer
            .comment
            .is_none_or(|c| vectispire_kernel::text::java_strip(c).is_empty())
    {
        problems.push(LineProblem::CommentRequired);
    }
    let asked = if declared_not_measured && asked == EvidenceKind::None {
        EvidenceKind::LinkOrFile
    } else {
        asked
    };
    if answer.value == ChecklistAnswer::Yes && asked != EvidenceKind::None {
        let eligible: Vec<&ProofFacts> = proofs
            .iter()
            .filter(|p| {
                !p.withdrawn && (asked == EvidenceKind::LinkOrFile || p.kind == ProofKind::File)
            })
            .collect();
        if eligible.is_empty() {
            problems.push(LineProblem::EvidenceRequired);
        } else if !eligible.iter().any(|p| p.in_date(today)) {
            problems.push(LineProblem::EvidenceExpired);
        }
    }
    problems
}

/// "line 2 unanswered; line 3 evidence required".
#[must_use]
pub fn in_words(lines: &[(u32, Vec<LineProblem>)]) -> String {
    lines
        .iter()
        .map(|(position, problems)| {
            let named: Vec<&str> = problems.iter().map(|p| p.wire_name()).collect();
            format!("line {position} {}", named.join(", ").replace('_', " "))
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// The most characters of a link.
pub const MAX_LINK: usize = 2_000;
/// Column `t_checklist_evidence.file_name` and `media_type`.
pub const MAX_FILE_NAME: usize = 255;
pub const MAX_MEDIA_TYPE: usize = 255;
/// Bounded before the write, like a comment.
pub const MAX_REASON: usize = 4_000;

/// An `https:` or `http:` address with a host, as written, bounded.
///
/// # Errors
/// [`Invalid`] for anything else.
pub fn require_link(value: Option<&str>) -> Result<String, Invalid> {
    let link = java_strip(value.unwrap_or(""));
    if link.is_empty() {
        return Err(Invalid::new("A link proof names its address, \"link\"."));
    }
    let length = link.chars().count();
    if length > MAX_LINK {
        return Err(Invalid(format!(
            "A link is at most {MAX_LINK} characters; this one has {length}."
        )));
    }
    let lower = link.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"));
    let host = rest.map(|r| {
        let authority = r.split(['/', '?', '#']).next().unwrap_or("");
        let host_port = authority.rsplit('@').next().unwrap_or("");
        let host = if host_port.starts_with('[') {
            host_port
                .split(']')
                .next()
                .unwrap_or("")
                .trim_start_matches('[')
        } else {
            host_port.split(':').next().unwrap_or("")
        };
        host.to_owned()
    });
    let valid_host = host.is_some_and(|h| {
        !h.is_empty()
            && h.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'))
    });
    if valid_host && !link.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Ok(link.to_owned());
    }
    Err(Invalid(format!(
        "A link proof is an https: or http: address with a host; \"{}\" is not one.",
        clip(link, 60)
    )))
}

/// A file's name as the download will offer it: its last path segment, without control characters.
///
/// # Errors
/// [`Invalid`]: no name, `.` or `..`, or too long.
pub fn require_file_name(value: Option<&str>) -> Result<String, Invalid> {
    let name = java_strip(value.unwrap_or(""));
    let last = name.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = last.chars().filter(|c| !c.is_ascii_control()).collect();
    let cleaned = java_strip(&cleaned).to_owned();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return Err(Invalid::new(
            "Name the file — \"name\", as it should be downloaded.",
        ));
    }
    let length = cleaned.chars().count();
    if length > MAX_FILE_NAME {
        return Err(Invalid(format!(
            "A file's name is at most {MAX_FILE_NAME} characters; this one has {length}."
        )));
    }
    Ok(cleaned)
}

/// No proof is dated before this: a day earlier is a typing mistake.
const EARLIEST_PROOF: (i32, Month, u8) = (1970, Month::January, 1);

/// A day as a person states it — `2026-09-28` — neither before 1970 nor after today.
///
/// # Errors
/// [`Invalid`]: no day, an unreadable one, the future, before 1970.
pub fn require_day(value: Option<&str>, today: Date) -> Result<Date, Invalid> {
    let text = java_strip(value.unwrap_or(""));
    if text.is_empty() {
        return Err(Invalid::new(
            "State the day the work was done — \"performedOn\", as 2026-09-28.",
        ));
    }
    let format = time::macros::format_description!("[year]-[month]-[day]");
    let day = Date::parse(text, &format).map_err(|_| {
        Invalid(format!(
            "\"{}\" is not a day: write it as 2026-09-28.",
            clip(text, 20)
        ))
    })?;
    if day > today {
        return Err(Invalid(format!(
            "A proof is of work already done: {day} is in the future."
        )));
    }
    let (year, month, d) = EARLIEST_PROOF;
    if Date::from_calendar_date(year, month, d).is_ok_and(|earliest| day < earliest) {
        return Err(Invalid(format!(
            "A proof dated {day} is before 1970-01-01."
        )));
    }
    Ok(day)
}

/// The day of an instant, in UTC.
#[must_use]
pub fn day_of(instant: Instant) -> Date {
    instant.offset_date_time().date()
}

/// The instant a day starts, in UTC.
#[must_use]
pub fn start_of(day: Date) -> Instant {
    Instant::from(day.midnight().assume_utc())
}

/// The last day a proof holds: performed on, plus the line's validity (`LocalDate.plusMonths`: the day
/// of the month kept, or the month's last when it has fewer).
#[must_use]
pub fn valid_until(performed: Date, validity_months: Option<i64>) -> Option<Date> {
    let months = validity_months?;
    let total =
        i64::from(performed.year()) * 12 + i64::from(u8::from(performed.month())) - 1 + months;
    let year = i32::try_from(total.div_euclid(12)).ok()?;
    let month = Month::try_from(u8::try_from(total.rem_euclid(12) + 1).ok()?).ok()?;
    let last = time::util::days_in_month(month, year);
    Date::from_calendar_date(year, month, performed.day().min(last)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::date;

    #[test]
    fn a_proof_holds_months_as_a_calendar_counts_them() {
        assert_eq!(
            valid_until(date!(2026 - 01 - 31), Some(1)),
            Some(date!(2026 - 02 - 28))
        );
        assert_eq!(
            valid_until(date!(2024 - 11 - 30), Some(3)),
            Some(date!(2025 - 02 - 28))
        );
        assert_eq!(valid_until(date!(2026 - 05 - 01), None), None);
    }

    /// Line 3 answered no by Vectispire from a failing measurement, read once its evidence is too old: the
    /// reconciliation is `declared_not_measured`, but it is a lapsed measurement, not a declaration.
    #[test]
    fn an_automatic_answer_without_data_has_lapsed_a_persons_is_declared() {
        let lapsed =
            Reconciliation::of(Some(ChecklistAnswer::No), Some(MeasurementOutcome::NoData));
        assert_eq!(lapsed, Reconciliation::DeclaredNotMeasured);
        assert!(lapsed.lapsed(&Lenient::read("system")));
        assert!(!lapsed.lapsed(&Lenient::read("person")));
        // An author this version does not know is a person's, as it is for the scans.
        assert!(!lapsed.lapsed(&Lenient::read("robot")));
        // Measured now, the automatic answer is just that.
        for other in [
            Reconciliation::Consistent,
            Reconciliation::Contradicted,
            Reconciliation::Understated,
            Reconciliation::Excluded,
            Reconciliation::NotMeasuredHere,
            Reconciliation::Unanswered,
        ] {
            assert!(!other.lapsed(&Lenient::read("system")), "{other:?}");
        }
    }

    #[test]
    fn a_yes_without_data_needs_a_comment_and_a_proof() {
        let yes = AnswerFacts {
            value: ChecklistAnswer::Yes,
            comment: None,
            needs_confirmation: false,
        };
        let today = date!(2026 - 10 - 01);
        assert_eq!(
            problems(
                EvidenceKind::None,
                Some(yes),
                &[],
                today,
                Some(MeasurementOutcome::NoData)
            ),
            [LineProblem::CommentRequired, LineProblem::EvidenceRequired]
        );
        assert!(
            problems(
                EvidenceKind::None,
                Some(yes),
                &[],
                today,
                Some(MeasurementOutcome::Pass)
            )
            .is_empty()
        );
        assert_eq!(
            problems(
                EvidenceKind::None,
                Some(yes),
                &[],
                today,
                Some(MeasurementOutcome::Fail)
            ),
            [LineProblem::MeasurementContradicted]
        );
        let lapsed = ProofFacts {
            kind: ProofKind::Link,
            withdrawn: false,
            valid_until: Some(date!(2026 - 09 - 30)),
        };
        assert_eq!(
            problems(EvidenceKind::LinkOrFile, Some(yes), &[lapsed], today, None),
            [LineProblem::EvidenceExpired]
        );
        assert_eq!(
            problems(EvidenceKind::File, Some(yes), &[lapsed], today, None),
            [LineProblem::EvidenceRequired]
        );
        assert_eq!(
            problems(EvidenceKind::File, None, &[], today, None),
            [LineProblem::Unanswered]
        );
    }

    #[test]
    fn links_days_and_names_are_read_at_the_edge() {
        assert!(require_link(Some("https://wiki.example/pentest")).is_ok());
        assert!(require_link(Some("javascript:alert(1)")).is_err());
        assert!(require_link(Some("https:///nohost")).is_err());
        assert!(require_link(Some("ftp://x.example/")).is_err());
        let today = date!(2026 - 10 - 01);
        assert!(require_day(Some("2026-10-02"), today).is_err());
        assert!(require_day(Some("1969-12-31"), today).is_err());
        assert_eq!(
            require_day(Some(" 2026-09-28 "), today).ok(),
            Some(date!(2026 - 09 - 28))
        );
        assert_eq!(
            require_file_name(Some("C:\\x\\report.pdf")).ok().as_deref(),
            Some("report.pdf")
        );
        assert!(require_file_name(Some("dir/..")).is_err());
        assert_eq!(
            require_file_name(Some("a\u{7}b.txt")).ok().as_deref(),
            Some("ab.txt")
        );
    }
}
