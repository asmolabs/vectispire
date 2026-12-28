//! Pure translation and word-mapping helpers for a project's checklist.

use super::super::checklist_templates::cells_words;
use crate::api::Refused;
use crate::i18n::checklists::Words;
use crate::i18n::{Lang, fill};
use vectispire_contracts::checklists::Cause;
use vectispire_contracts::checklists::answers::{
    ChecklistAnswer, ChecklistStatus, LineProblem, MeasurementOutcome, Reconciliation,
};
use vectispire_contracts::checklists::contacts::Gap;
use vectispire_contracts::checklists::measurement::NoDataReason;
use vectispire_contracts::checklists::views::AnswerWordsView;
use vectispire_kernel::lenient::Lenient;

#[must_use]
pub fn checklist_status_words(lang: Lang, status: &Lenient<ChecklistStatus>) -> String {
    match status.known() {
        Some(ChecklistStatus::Draft) => Words::PStatusDraft.get(lang).to_owned(),
        Some(ChecklistStatus::Submitted) => Words::PStatusSubmitted.get(lang).to_owned(),
        Some(ChecklistStatus::SignedOff) => Words::PStatusSignedOff.get(lang).to_owned(),
        Some(ChecklistStatus::Superseded) => Words::PStatusSuperseded.get(lang).to_owned(),
        None => status.to_string(),
    }
}

/// An answer in the reader's language, the template's own word beside it.
#[must_use]
pub fn answer_words(
    lang: Lang,
    value: &Lenient<ChecklistAnswer>,
    template: &AnswerWordsView,
) -> String {
    let (ours, theirs) = match value.known() {
        Some(ChecklistAnswer::Yes) => (Words::PAnswerYes, Some(template.yes.as_str())),
        Some(ChecklistAnswer::No) => (Words::PAnswerNo, Some(template.no.as_str())),
        Some(ChecklistAnswer::NotApplicable) => (
            Words::PAnswerNotApplicable,
            template.not_applicable.as_deref(),
        ),
        None => return value.to_string(),
    };
    match theirs {
        Some(word) if !word.is_empty() => format!(
            "{} ({})",
            ours.get(lang),
            fill(Words::TemplateWord.get(lang), &[("word", word)])
        ),
        _ => ours.get(lang).to_owned(),
    }
}

#[must_use]
pub const fn problem_words(problem: LineProblem) -> Words {
    match problem {
        LineProblem::Unanswered => Words::PProblemUnanswered,
        LineProblem::AwaitingConfirmation => Words::PProblemAwaitingConfirmation,
        LineProblem::MeasurementContradicted => Words::PMeasuredProblemContradicted,
        LineProblem::CommentRequired => Words::PProblemCommentRequired,
        LineProblem::EvidenceRequired => Words::PProblemEvidenceRequired,
        LineProblem::EvidenceExpired => Words::PProblemEvidenceExpired,
    }
}

pub(super) fn outcome_words(lang: Lang, outcome: &str) -> String {
    match MeasurementOutcome::from_wire(outcome) {
        Some(MeasurementOutcome::Pass) => Words::POutcomePass.get(lang).to_owned(),
        Some(MeasurementOutcome::Fail) => Words::POutcomeFail.get(lang).to_owned(),
        Some(MeasurementOutcome::NoData) => Words::POutcomeNoData.get(lang).to_owned(),
        None => outcome.to_owned(),
    }
}

/// Why a measurement has no data, in a sentence — or, `short`, in the few words a tag holds.
#[must_use]
pub fn reason_words(lang: Lang, reason: &str, short: bool) -> String {
    let Some(reason) = NoDataReason::from_wire(reason) else {
        return reason.to_owned();
    };
    let (long, brief) = match reason {
        NoDataReason::NoRepository => (Words::PReasonNoRepository, Words::PReasonShortNoRepository),
        NoDataReason::NeverExamined => (
            Words::PReasonNeverExamined,
            Words::PReasonShortNeverExamined,
        ),
        NoDataReason::ForgeIntegrationDisabled => (
            Words::PReasonForgeIntegrationDisabled,
            Words::PReasonShortForgeIntegrationDisabled,
        ),
        NoDataReason::ForgeUnlinked => (
            Words::PReasonForgeUnlinked,
            Words::PReasonShortForgeUnlinked,
        ),
        NoDataReason::ForgeUnreadable => (
            Words::PReasonForgeUnreadable,
            Words::PReasonShortForgeUnreadable,
        ),
        NoDataReason::StepAbsent => (Words::PReasonStepAbsent, Words::PReasonShortStepAbsent),
        NoDataReason::PluginUnsigned => (
            Words::PReasonPluginUnsigned,
            Words::PReasonShortPluginUnsigned,
        ),
        NoDataReason::PluginSignatureUnverified => (
            Words::PReasonPluginSignatureUnverified,
            Words::PReasonShortPluginSignatureUnverified,
        ),
        NoDataReason::PluginRegistryAuthenticationRequired => (
            Words::PReasonPluginRegistryAuthenticationRequired,
            Words::PReasonShortPluginRegistryAuthenticationRequired,
        ),
        NoDataReason::LanguageNotAnalysed => (
            Words::PReasonLanguageNotAnalysed,
            Words::PReasonShortLanguageNotAnalysed,
        ),
        NoDataReason::ExaminationUnrecorded => (
            Words::PReasonExaminationUnrecorded,
            Words::PReasonShortExaminationUnrecorded,
        ),
        NoDataReason::LanguagesUnrecorded => (
            Words::PReasonLanguagesUnrecorded,
            Words::PReasonShortLanguagesUnrecorded,
        ),
        NoDataReason::InventoryAbsent => (
            Words::PReasonInventoryAbsent,
            Words::PReasonShortInventoryAbsent,
        ),
        NoDataReason::VersionUnrecorded => (
            Words::PReasonVersionUnrecorded,
            Words::PReasonShortVersionUnrecorded,
        ),
        NoDataReason::PackagesUnrecorded => (
            Words::PReasonPackagesUnrecorded,
            Words::PReasonShortPackagesUnrecorded,
        ),
        NoDataReason::PackagesNotKept => (
            Words::PReasonPackagesNotKept,
            Words::PReasonShortPackagesNotKept,
        ),
        NoDataReason::ScopeMatchesNothing => (
            Words::PReasonScopeMatchesNothing,
            Words::PReasonShortScopeMatchesNothing,
        ),
        NoDataReason::ReviewIncomplete => (
            Words::PReasonReviewIncomplete,
            Words::PReasonShortReviewIncomplete,
        ),
        NoDataReason::NoChangeMerged => (
            Words::PReasonNoChangeMerged,
            Words::PReasonShortNoChangeMerged,
        ),
        NoDataReason::Stale => (Words::PReasonStale, Words::PReasonShortStale),
        NoDataReason::NotApplicableAnywhere => (
            Words::PReasonNotApplicableAnywhere,
            Words::PReasonShortNotApplicableAnywhere,
        ),
        NoDataReason::SuiteNotFound => (
            Words::PReasonSuiteNotFound,
            Words::PReasonShortSuiteNotFound,
        ),
        NoDataReason::NoTestRan => (Words::PReasonNoTestRan, Words::PReasonShortNoTestRan),
    };
    if short { brief } else { long }.get(lang).to_owned()
}

pub(super) fn reconciliation_words(lang: Lang, value: &str) -> String {
    match Reconciliation::from_wire(value) {
        Some(Reconciliation::Consistent) => Words::PReconciliationConsistent,
        Some(Reconciliation::Contradicted) => Words::PReconciliationContradicted,
        Some(Reconciliation::DeclaredNotMeasured) => Words::PReconciliationDeclaredNotMeasured,
        Some(Reconciliation::Understated) => Words::PReconciliationUnderstated,
        Some(Reconciliation::Excluded) => Words::PReconciliationExcluded,
        Some(Reconciliation::NotMeasuredHere) => Words::PReconciliationNotMeasuredHere,
        Some(Reconciliation::Unanswered) => Words::PReconciliationUnanswered,
        None => return value.to_string(),
    }
    .get(lang)
    .to_owned()
}

pub(super) fn gap_words(lang: Lang, warning: &str) -> String {
    match Gap::from_wire(warning) {
        Some(Gap::AccountGone) => Words::CWarningAccountGone,
        Some(Gap::AccountInactive) => Words::CWarningAccountInactive,
        Some(Gap::CannotFill) => Words::CWarningCannotFill,
        Some(Gap::NoEmail) => Words::CWarningNoEmail,
        None if warning == vectispire_contracts::checklists::contacts::NOT_REMINDED => {
            Words::CWarningNotReminded
        }
        None => return warning.to_owned(),
    }
    .get(lang)
    .to_owned()
}

pub(super) fn positions(lines: impl Iterator<Item = u32>) -> (String, usize) {
    let mut all: Vec<u32> = lines.collect();
    all.sort_unstable();
    all.dedup();
    let count = all.len();
    (
        all.iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", "),
        count,
    )
}

pub(super) fn counted(lang: Lang, one: Words, other: Words, lines: &str, count: usize) -> String {
    fill(
        if count == 1 { one } else { other }.get(lang),
        &[("lines", lines), ("count", &count.to_string())],
    )
}

/// A checklist write refused, explained: the sentence in the reader's language, and whether reading the
/// checklist again is the remedy. `None` for a failure that names no cause of its own — shown in the
/// server's words.
#[must_use]
pub fn checklist_refusal(
    lang: Lang,
    refused: &Refused,
    authors: &[String],
) -> Option<(String, bool)> {
    let said = |words: Words| words.get(lang).to_owned();
    Some(match refused.cause? {
        Cause::Changed => (said(Words::PConflictChanged), true),
        Cause::LineChanged => (said(Words::PConflictLineChanged), true),
        Cause::NotDraft => (said(Words::PConflictNotDraft), true),
        Cause::NotSubmitted => (said(Words::PConflictNotSubmitted), true),
        Cause::NotSignedOff => (said(Words::PConflictNotSignedOff), true),
        Cause::NotLatest => (said(Words::PConflictNotLatest), true),
        Cause::Incomplete if refused.incomplete.is_empty() => {
            (said(Words::PConflictIncompleteReload), true)
        }
        Cause::Incomplete => {
            let (lines, count) = positions(refused.incomplete.iter().map(|l| l.position));
            (
                counted(
                    lang,
                    Words::PConflictIncompleteOne,
                    Words::PConflictIncompleteOther,
                    &lines,
                    count,
                ),
                false,
            )
        }
        Cause::FourEyes => (
            fill(
                Words::PConflictFourEyes.get(lang),
                &[("authors", &authors.join(", "))],
            ),
            false,
        ),
        Cause::VersionNotPublished => (said(Words::PConflictVersionNotPublished), true),
        Cause::SameVersion => (said(Words::PConflictSameVersion), false),
        Cause::VersionUnrenderable if refused.cells.is_empty() => return None,
        Cause::VersionUnrenderable => (
            fill(
                Words::PConflictVersionUnrenderable.get(lang),
                &[("cells", &cells_words(lang, &refused.cells))],
            ),
            false,
        ),
        Cause::NothingToConfirm => (said(Words::PConflictNothingToConfirm), true),
        Cause::SuggestionsOff => (said(Words::SConflictOff), true),
        Cause::SuggestionsRunning => (said(Words::SConflictRunning), true),
        Cause::SuggestionDismissed => (said(Words::SConflictDismissed), true),
        Cause::SuggestionUnsupported => (said(Words::SConflictUnsupported), false),
        Cause::BundleTooLarge => (said(Words::BConflictTooLarge), false),
        Cause::EvidenceWithdrawn => (said(Words::PConflictEvidenceWithdrawn), true),
        Cause::MeasurementContradicted => {
            let (lines, count) = positions(refused.measured.iter().map(|l| l.position));
            (
                counted(
                    lang,
                    Words::PConflictMeasurementContradictedOne,
                    Words::PConflictMeasurementContradictedOther,
                    &lines,
                    count,
                ),
                false,
            )
        }
        // An answer resting on a measurement that moved: the measurements are read again, and the person
        // checks what it says now. At a sign-off, the lines it names: the revision goes back to its authors.
        Cause::MeasurementChanged if refused.measured.is_empty() => {
            (said(Words::PConflictMeasurementChangedAnswer), true)
        }
        Cause::MeasurementChanged => {
            let (lines, count) = positions(refused.measured.iter().map(|l| l.position));
            (
                counted(
                    lang,
                    Words::PConflictMeasurementChangedOne,
                    Words::PConflictMeasurementChangedOther,
                    &lines,
                    count,
                ),
                false,
            )
        }
        _ => return None,
    })
}
