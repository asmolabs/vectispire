//! `/projects/:id/checklist` — a project's security checklist, answered line by line by the people who build
//! it, then signed off by an approver (decision 0032 §4–§8).
//!
//! **The whole project, or nothing**: a project the reader sees only part of is "not found", as the server
//! answers. Everybody who sees it reads; `Role::can_cause_effects` writes — open, answer, prove, confirm,
//! submit, return, reopen, move —; `Role::can_approve_triage` signs off, and under four-eyes only somebody
//! who wrote none of the revision: the button says why it is withheld, and the server has the last word.
//!
//! **What a person read is what is changed.** Every write names the edition shown; a refusal is told by its
//! `code` in the reader's language — the line it concerns marked, a reload offered where reading again is
//! the remedy. A measured line shows its measurement beside its answer; an answer resting on it names the
//! evidence read, and a measurement that moved since is the 409 explained, the measurements read again.
//!
//! **Files never open in the page**: a proof's file and the document are fetched, then offered to save as an
//! attachment (`application/octet-stream`); a link proof is shown as a link only when it is http or https.

use super::checklist_templates::{plural, rule_kind_words};
use super::failure_text;
use super::words::{minute, safe_href};
use crate::api::{Api, EVIDENCE_LIMIT, PickedFile, Refused, Step};
use crate::app::{Route, use_lang};
use crate::i18n::checklists::Words;
use crate::i18n::{Lang, fill};
use crate::session::use_session;
use base64::Engine as _;
use dioxus::prelude::*;
use std::collections::BTreeMap;
use vectispire_domain::checklists::answers::{
    ChecklistAnswer, ChecklistStatus, LineProblem, MeasurementOutcome, Reconciliation,
};
use vectispire_domain::checklists::contacts::{Candidate, ContactsView, Gap};
use vectispire_domain::checklists::items::EvidenceKind;
use vectispire_domain::checklists::measurement::NoDataReason;
use vectispire_domain::checklists::requests::{
    AnswerRequest, AsMeasuredRequest, AsMeasuredView, FileQuery, LeftAlone, LinkRequest,
    OpenRequest, ReturnRequest, ShownMeasurement,
};
use vectispire_domain::checklists::rule::Rule;
use vectispire_domain::checklists::views::{
    AnswerWordsView, ChecklistView, EvidenceView, LineHistory, LineView, MeasuredLineView,
    MeasurementsView, OfferedVersion, RevisionSummary,
};
use vectispire_domain::checklists::{Cause, MeasuredLine};
use vectispire_domain::instant::Instant;

// ---------------------------------------------------------------------------------------------- words

#[must_use]
pub fn checklist_status_words(lang: Lang, status: &str) -> String {
    match ChecklistStatus::from_wire(status) {
        Some(ChecklistStatus::Draft) => Words::PStatusDraft.get(lang).to_owned(),
        Some(ChecklistStatus::Submitted) => Words::PStatusSubmitted.get(lang).to_owned(),
        Some(ChecklistStatus::SignedOff) => Words::PStatusSignedOff.get(lang).to_owned(),
        Some(ChecklistStatus::Superseded) => Words::PStatusSuperseded.get(lang).to_owned(),
        None => status.to_owned(),
    }
}

/// An answer in the reader's language, the template's own word beside it.
#[must_use]
pub fn answer_words(lang: Lang, value: &str, template: &AnswerWordsView) -> String {
    let (ours, theirs) = match ChecklistAnswer::from_wire(value) {
        Some(ChecklistAnswer::Yes) => (Words::PAnswerYes, Some(template.yes.as_str())),
        Some(ChecklistAnswer::No) => (Words::PAnswerNo, Some(template.no.as_str())),
        Some(ChecklistAnswer::NotApplicable) => (
            Words::PAnswerNotApplicable,
            template.not_applicable.as_deref(),
        ),
        None => return value.to_owned(),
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

fn outcome_words(lang: Lang, outcome: &str) -> String {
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

fn reconciliation_words(lang: Lang, value: &str) -> String {
    match Reconciliation::from_wire(value) {
        Some(Reconciliation::Consistent) => Words::PReconciliationConsistent,
        Some(Reconciliation::Contradicted) => Words::PReconciliationContradicted,
        Some(Reconciliation::DeclaredNotMeasured) => Words::PReconciliationDeclaredNotMeasured,
        Some(Reconciliation::Understated) => Words::PReconciliationUnderstated,
        Some(Reconciliation::Excluded) => Words::PReconciliationExcluded,
        Some(Reconciliation::NotMeasuredHere) => Words::PReconciliationNotMeasuredHere,
        Some(Reconciliation::Unanswered) => Words::PReconciliationUnanswered,
        None => return value.to_owned(),
    }
    .get(lang)
    .to_owned()
}

fn gap_words(lang: Lang, warning: &str) -> String {
    match Gap::from_wire(warning) {
        Some(Gap::AccountGone) => Words::CWarningAccountGone,
        Some(Gap::AccountInactive) => Words::CWarningAccountInactive,
        Some(Gap::CannotFill) => Words::CWarningCannotFill,
        Some(Gap::NoEmail) => Words::CWarningNoEmail,
        None if warning == vectispire_domain::checklists::contacts::NOT_REMINDED => {
            Words::CWarningNotReminded
        }
        None => return warning.to_owned(),
    }
    .get(lang)
    .to_owned()
}

fn positions(lines: impl Iterator<Item = u32>) -> (String, usize) {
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

fn counted(lang: Lang, one: Words, other: Words, lines: &str, count: usize) -> String {
    fill(
        if count == 1 { one } else { other }.get(lang),
        &[("lines", lines), ("count", &count.to_string())],
    )
}

/// A domain's lines, by objective.
pub type Objectives = Vec<(String, Vec<LineView>)>;

/// The lines grouped as the template groups them: by domain, then by objective, in the lines' order — a
/// domain or an objective that comes back later is a group of its own, as the sheet shows it.
#[must_use]
pub fn by_domain(lines: &[LineView]) -> Vec<(String, Objectives)> {
    let mut groups: Vec<(String, Objectives)> = Vec::new();
    for line in lines {
        if groups
            .last()
            .is_none_or(|(domain, _)| *domain != line.domain)
        {
            groups.push((line.domain.clone(), Vec::new()));
        }
        if let Some((_, objectives)) = groups.last_mut() {
            if objectives
                .last()
                .is_none_or(|(objective, _)| *objective != line.objective)
            {
                objectives.push((line.objective.clone(), Vec::new()));
            }
            if let Some((_, lines)) = objectives.last_mut() {
                lines.push(line.clone());
            }
        }
    }
    groups
}

/// A day as the date field gives it, `yyyy-MM-dd`.
#[must_use]
pub fn performed_day(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 10
        && bytes.iter().enumerate().all(|(i, b)| match i {
            4 | 7 => *b == b'-',
            _ => b.is_ascii_digit(),
        })
}

/// A file's bytes as a link the browser saves — never opens: the type is `application/octet-stream`
/// whatever the file says it is.
#[must_use]
pub fn save_href(bytes: &[u8]) -> String {
    format!(
        "data:application/octet-stream;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(bytes)
    )
}

// ---------------------------------------------------------------------------------------------- refusals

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
                &[(
                    "cells",
                    &super::checklist_templates::cells_words(lang, &refused.cells),
                )],
            ),
            false,
        ),
        Cause::NothingToConfirm => (said(Words::PConflictNothingToConfirm), true),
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

/// The lines measured otherwise now than at the submission: a sign-off would be refused for them.
#[must_use]
pub fn changed_since_submission(measurements: &MeasurementsView) -> Vec<i64> {
    if !measurements.live || measurements.status != ChecklistStatus::Submitted.wire_name() {
        return Vec::new();
    }
    let mut lines: Vec<i64> = measurements
        .lines
        .iter()
        .filter(|line| {
            line.measurement
                .as_ref()
                .zip(line.at_submission.as_ref())
                .is_some_and(|(now, then)| {
                    now.outcome != then.outcome
                        || now.reason != then.reason
                        || now.rule_digest != then.rule_digest
                })
        })
        .map(|line| line.position)
        .collect();
    lines.sort_unstable();
    lines
}

/// Why the sign-off is withheld from the person on screen, if it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignOffBlock {
    NotApprover,
    FourEyes,
}

#[must_use]
pub fn sign_off_block(view: &ChecklistView, approves: bool, me: &str) -> Option<SignOffBlock> {
    if !approves {
        return Some(SignOffBlock::NotApprover);
    }
    let wrote = view
        .authors
        .iter()
        .any(|a| a.trim().eq_ignore_ascii_case(me.trim()));
    (view.four_eyes && wrote).then_some(SignOffBlock::FourEyes)
}

// ---------------------------------------------------------------------------------------------- pure parts

/// The revision's facts, its document and how to verify it — a pure component.
#[component]
pub fn RevisionHeader(lang: Lang, view: ChecklistView, latest: bool, writes: bool) -> Element {
    let l = lang;
    let c = &view.checklist;
    let by_at =
        |who: &str, at: Instant| fill(Words::PByAt.get(l), &[("who", who), ("at", &minute(at))]);
    let automatic = view
        .lines
        .iter()
        .filter(|line| {
            line.answer
                .as_ref()
                .is_some_and(|a| a.answered_by_kind == "system")
        })
        .count();
    let signed = c.status == ChecklistStatus::SignedOff.wire_name();
    rsx! {
        h2 { {fill(Words::PRevisionTitle.get(l), &[("revision", &c.revision.to_string())])}
            " — " {checklist_status_words(l, &c.status)} }
        dl { class: "facts",
            dt { {Words::PFieldTemplate.get(l)} } dd { "{c.template_name} ({c.template_slug})" }
            dt { {Words::PFieldVersion.get(l)} }
            dd { {fill(Words::PVersionN.get(l), &[("ordinal", &c.version.to_string())])}
                if let Some(label) = &c.version_label { " — {label}" } }
            dt { {Words::PFieldAuthor.get(l)} } dd { "{c.author}" }
            dt { {Words::PFieldOpened.get(l)} }
            dd { {by_at(&c.opened_by, c.opened_at)}
                if let Some(from) = c.supersedes_revision { " · " {fill(Words::PMovedFrom.get(l), &[("revision", &from.to_string())])} } }
            if let (Some(at), Some(by)) = (c.submitted_at, &c.submitted_by) {
                dt { {Words::PFieldSubmitted.get(l)} } dd { {by_at(by, at)} }
            }
            if let (Some(at), Some(by)) = (c.returned_at, &c.returned_by) {
                dt { {Words::PFieldReturned.get(l)} }
                dd { {by_at(by, at)}
                    if let Some(reason) = &c.return_reason { br {} {fill(Words::ReturnReason.get(l), &[("reason", reason)])} } }
            }
            if let (Some(at), Some(by)) = (c.signed_off_at, &c.signed_off_by) {
                dt { {Words::PFieldSignedOff.get(l)} } dd { {by_at(by, at)} }
            }
            dt { {Words::PFieldFourEyes.get(l)} }
            dd { {match (signed, c.sign_off_four_eyes, view.four_eyes) {
                (true, Some(true), _) => Words::PFourEyesApplied,
                (true, _, _) => Words::PFourEyesNotApplied,
                (false, _, true) => Words::PFourEyesOn,
                (false, _, false) => Words::PFourEyesOff,
            }.get(l)} }
            if !view.authors.is_empty() {
                dt { {Words::PFieldAuthors.get(l)} } dd { {view.authors.join(", ")} }
            }
        }
        if automatic > 0 {
            p { class: "muted", {plural(automatic, Words::PAutomaticCountOne, Words::PAutomaticCountOther, l)} }
        }
        if !latest {
            p { class: "notice", {Words::PReadOnlyOld.get(l)} }
        } else if !writes {
            p { class: "muted", {Words::PReadOnlyRole.get(l)} }
        }
        h3 { {Words::PDocumentTitle.get(l)} }
        p { class: "muted", {if signed { Words::PDocumentSignedHint } else { Words::PDocumentUnsignedHint }.get(l)} }
        if signed {
            p { class: "muted", {Words::PVerifyIntro.get(l)} " "
                a { href: "/api/v1/crypto/public-key.pub", download: "vectispire-signing-key.pub", {Words::PVerifyKeyLink.get(l)} } }
            pre { class: "commands",
                "cosign verify-blob --key vectispire-signing-key.pub --signature checklist.json.sig --insecure-ignore-tlog=true checklist.json\n"
                "cosign verify-blob --key vectispire-signing-key.pub --signature checklist.xlsx.sig --insecure-ignore-tlog=true checklist.xlsx"
            }
            p { class: "muted", {Words::PVerifyTlog.get(l)} }
        }
    }
}

/// What a line's measurement says, beside its answer — a pure component.
#[component]
pub fn MeasurementBox(
    lang: Lang,
    position: i64,
    measured: MeasuredLineView,
    live: bool,
    answerable: bool,
    busy: bool,
    on_answer: EventHandler<Resting>,
) -> Element {
    let l = lang;
    let mut shown = use_signal(|| false);
    let rule = measured.rule.as_ref().and_then(|r| Rule::parse(r).ok());
    let Some(found) = measured.measurement.clone() else {
        return rsx! {
            div { class: "measurement",
                strong { {Words::PLabelMeasuredBy.get(l)} } " "
                {rule.map(|r| rule_kind_words(r.kind()).get(l)).unwrap_or_default()}
                p { class: "muted", {Words::PMeasurementNone.get(l)} }
            }
        };
    };
    let outcome = MeasurementOutcome::from_wire(&found.outcome);
    let changed = measured.at_submission.as_ref().filter(|then| {
        then.outcome != found.outcome
            || then.reason != found.reason
            || then.rule_digest != found.rule_digest
    });
    let repositories = found
        .evidence
        .as_ref()
        .and_then(|e| e.get("repositories"))
        .and_then(serde_json::Value::as_array)
        .map_or(0, Vec::len);
    let unanswered = measured.answer.is_none();
    rsx! {
        div { class: "measurement {found.outcome}",
            strong { {Words::PLabelMeasuredBy.get(l)} } " "
            {rule.as_ref().map(|r| rule_kind_words(r.kind()).get(l)).unwrap_or_default()}
            if let Some(rule) = &rule {
                " · " {fill(Words::RSummaryAge.get(l), &[("days", &rule.max_age_days().to_string())])}
            }
            p {
                strong { class: "outcome", {outcome_words(l, &found.outcome)} }
                if let Some(reason) = &found.reason { " — " {reason_words(l, reason, false)} }
            }
            p { class: "muted",
                {found.as_of.map_or_else(
                    || Words::PMeasuredAsOfNone.get(l).to_owned(),
                    |at| fill(Words::PMeasuredAsOf.get(l), &[("at", &minute(at))]),
                )}
                " · " {fill(Words::DigestOf.get(l), &[("digest", found.evidence_digest.get(..12).unwrap_or(&found.evidence_digest))])}
            }
            p { {reconciliation_words(l, &measured.reconciliation)} }
            if let Some(then) = changed {
                p { class: "warning", {fill(Words::PChangedSinceSubmission.get(l), &[("outcome", &outcome_words(l, &then.outcome))])} }
            }
            if answerable && live && unanswered {
                match outcome {
                    Some(MeasurementOutcome::Pass) => rsx! {
                        button { r#type: "button", disabled: busy,
                            aria_label: fill(Words::PAriaAnswerMeasured.get(l), &[("position", &position.to_string())]),
                            onclick: {
                                let resting = Resting { digest: found.evidence_digest.clone(), offered: ChecklistAnswer::Yes, read_at: Some(found.computed_at) };
                                move |_| on_answer.call(resting.clone())
                            },
                            {Words::PAnswerMeasuredYesBtn.get(l)} }
                    },
                    Some(MeasurementOutcome::Fail) => rsx! {
                        button { r#type: "button", disabled: busy,
                            aria_label: fill(Words::PAriaAnswerMeasured.get(l), &[("position", &position.to_string())]),
                            onclick: {
                                let resting = Resting { digest: found.evidence_digest.clone(), offered: ChecklistAnswer::No, read_at: Some(found.computed_at) };
                                move |_| on_answer.call(resting.clone())
                            },
                            {Words::PAnswerMeasuredNoBtn.get(l)} }
                    },
                    _ => rsx! { p { class: "muted", {Words::PNoDataAnswerHint.get(l)} } },
                }
            }
            if found.evidence.is_some() {
                button { r#type: "button",
                    aria_label: fill(Words::PAriaMeasuredEvidence.get(l), &[("position", &position.to_string())]),
                    onclick: move |_| shown.set(!shown()),
                    {if shown() { Words::PMeasuredEvidenceHideBtn.get(l).to_owned() } else { fill(Words::PMeasuredEvidenceShowBtn.get(l), &[("count", &repositories.to_string())]) }} }
                if shown() {
                    // The evidence as the server judged and stored it, shown as text: what an auditor reads.
                    p { class: "muted", {Words::MeasuredEvidenceStored.get(l)} }
                    pre { class: "evidence",
                        {found.evidence.as_ref().map(|e| serde_json::to_string_pretty(e).unwrap_or_default()).unwrap_or_default()} }
                }
            }
        }
    }
}

/// What a person may do on one line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineAct {
    Answer,
    Confirm,
    AddEvidence,
    Withdraw(i64),
    Download { evidence: i64, name: String },
    History,
}

/// One line: its control, its problems, its measurement, its answer and its proofs — a pure component;
/// the form or the history open on it is its `children`.
#[component]
pub fn LineCard(
    lang: Lang,
    line: LineView,
    words: AnswerWordsView,
    measured: Option<MeasuredLineView>,
    live: bool,
    editable: bool,
    busy: bool,
    refused: Vec<LineProblem>,
    conflict: Option<MeasuredLine>,
    on_act: EventHandler<LineAct>,
    on_measured: EventHandler<Resting>,
    children: Element,
) -> Element {
    let l = lang;
    let position = line.position.to_string();
    let awaiting = line.problems.contains(&LineProblem::AwaitingConfirmation);
    let kind = EvidenceKind::from_wire(&line.evidence_kind).unwrap_or(EvidenceKind::None);
    let marked = !refused.is_empty() || conflict.is_some();
    rsx! {
        article { class: if marked { "line refused" } else if awaiting { "line awaiting" } else { "line" },
            "data-line": "{line.position}",
            div { class: "line-head",
                small { {fill(Words::PLinePosition.get(l), &[("position", &position)])} }
                p { strong { "{line.control}" } }
                if !line.kpi.is_empty() { p { strong { {Words::PLabelKpi.get(l)} } " {line.kpi}" } }
                if !line.contact.is_empty() { p { strong { {Words::PLabelContact.get(l)} } " {line.contact}" } }
                if kind != EvidenceKind::None {
                    p { class: "muted", {match kind {
                            EvidenceKind::File => Words::PEvidenceKindFile,
                            _ => Words::PEvidenceKindLinkOrFile,
                        }.get(l)}
                        if let Some(months) = line.evidence_validity_months { " · " {fill(Words::PValidity.get(l), &[("months", &months.to_string())])} } }
                }
                ul { class: "problems",
                    if line.problems.is_empty() { li { class: "ready", {Words::PReadyTag.get(l)} } }
                    for problem in line.problems.clone() { li { class: "{problem.wire_name()}", {problem_words(problem).get(l)} } }
                }
            }
            if !refused.is_empty() {
                p { class: "error", strong { {Words::PIncompleteLine.get(l)} } " "
                    {refused.iter().map(|p| problem_words(*p).get(l)).collect::<Vec<_>>().join(" · ")} }
            }
            if let Some(conflict) = &conflict {
                p { class: "error", strong { {Words::PMeasuredConflictTag.get(l)} } " "
                    {fill(Words::PMeasuredConflictLine.get(l), &[
                        ("answer", &conflict.answer.as_deref().map(|a| answer_words(l, a, &words)).unwrap_or_else(|| Words::PUnansweredValue.get(l).to_owned())),
                        ("outcome", &outcome_words(l, &conflict.outcome)),
                    ])}
                    if let Some(was) = &conflict.submitted_outcome { " · " {fill(Words::PMeasuredConflictWas.get(l), &[("outcome", &outcome_words(l, was))])} }
                }
            }
            if let Some(measured) = measured {
                // Answered as measured only while the line is unanswered: an answer given stands until a person
                // changes it.
                MeasurementBox { lang: l, position: line.position, measured, live, answerable: editable && line.answer.is_none(), busy,
                    on_answer: move |chosen| on_measured.call(chosen) }
            }
            div { class: "answer",
                strong { {Words::PLabelAnswer.get(l)} } " "
                if let Some(given) = &line.answer {
                    strong { {answer_words(l, &given.value, &words)} }
                    if given.answered_by_kind == "system" { " " span { class: "tag", {Words::PAutomaticTag.get(l)} } }
                    " · " {fill(Words::PAnsweredBy.get(l), &[
                        ("who", if given.answered_by_kind == "system" { Words::PSystemAuthor.get(l) } else { given.answered_by.as_str() }),
                        ("at", &minute(given.answered_at)),
                    ])}
                    if let (Some(by), Some(at)) = (&given.carried_by, given.carried_at) {
                        " · " {fill(Words::PCarriedBy.get(l), &[("who", by), ("at", &minute(at))])}
                    }
                    if let Some(comment) = &given.comment { p { class: "comment", strong { {Words::PLabelComment.get(l)} } " {comment}" } }
                } else {
                    span { class: "muted", {Words::PUnansweredValue.get(l)} }
                }
            }
            if awaiting {
                p { class: "warning", span { class: "tag", {Words::PAwaitingTag.get(l)} } " " {Words::PAwaitingExplain.get(l)}
                    if editable {
                        " "
                        button { r#type: "button", disabled: busy,
                            aria_label: fill(Words::PAriaConfirm.get(l), &[("position", &position)]),
                            onclick: move |_| on_act.call(LineAct::Confirm), {Words::PConfirmBtn.get(l)} }
                    }
                }
            }
            div { class: "evidence",
                strong { {Words::PLabelEvidence.get(l)} } " "
                if line.evidence.is_empty() { span { class: "muted", {Words::PEvidenceNone.get(l)} } }
                ul {
                    for proof in line.evidence.clone() {
                        ProofItem { key: "{proof.id}", lang: l, proof, editable, busy, on_act }
                    }
                }
            }
            if editable {
                div { class: "line-acts",
                    button { r#type: "button", disabled: busy,
                        aria_label: fill(Words::PAriaAnswer.get(l), &[("position", &position)]),
                        onclick: move |_| on_act.call(LineAct::Answer),
                        {if line.answer.is_some() { Words::PChangeAnswerBtn.get(l) } else { Words::PAnswerBtn.get(l) }} }
                    button { r#type: "button", disabled: busy,
                        aria_label: fill(Words::PAriaAddEvidence.get(l), &[("position", &position)]),
                        onclick: move |_| on_act.call(LineAct::AddEvidence), {Words::PAddEvidenceBtn.get(l)} }
                }
            }
            button { r#type: "button", class: "link",
                aria_label: fill(Words::PAriaHistory.get(l), &[("position", &position)]),
                onclick: move |_| on_act.call(LineAct::History), {Words::PHistoryBtn.get(l)} }
            {children}
        }
    }
}

/// One proof: a link shown only when it is http or https, a file offered for download — a pure component.
#[component]
pub fn ProofItem(
    lang: Lang,
    proof: EvidenceView,
    editable: bool,
    busy: bool,
    on_act: EventHandler<LineAct>,
) -> Element {
    let l = lang;
    let name = proof.file_name.clone().unwrap_or_default();
    let withdrawn = proof.withdrawn_at.is_some();
    rsx! {
        li { class: if withdrawn { "withdrawn" } else { "" },
            if proof.kind == "link" {
                match safe_href(proof.link.as_deref()) {
                    Some(href) => rsx! { a { href: "{href}", target: "_blank", rel: "noopener noreferrer", "{href}" } },
                    None => rsx! { span { {proof.link.clone().unwrap_or_default()} } },
                }
            } else {
                span { "{name}" }
                if let Some(size) = proof.file_size { small { " ({size} B)" } }
                " "
                button { r#type: "button",
                    aria_label: fill(Words::PAriaDownload.get(l), &[("name", &name)]),
                    onclick: {
                        let name = name.clone();
                        let id = proof.id;
                        move |_| on_act.call(LineAct::Download { evidence: id, name: name.clone() })
                    },
                    {Words::CommonDownload.get(l)} }
            }
            " · " {fill(Words::PEvidencePerformed.get(l), &[("day", &proof.performed_on)])}
            if let Some(until) = &proof.valid_until { " · " {fill(Words::PEvidenceValidUntil.get(l), &[("day", until)])} }
            " · " {fill(Words::PEvidenceAdded.get(l), &[("who", &proof.added_by), ("at", &minute(proof.added_at))])}
            if proof.carried_from_id.is_some() { " " span { class: "tag", {Words::PEvidenceCarried.get(l)} } }
            if !proof.in_date && !withdrawn { " " span { class: "tag danger", {Words::PEvidenceOutOfDate.get(l)} } }
            if let (Some(by), Some(at)) = (&proof.withdrawn_by, proof.withdrawn_at) {
                " · " {fill(Words::PEvidenceWithdrawn.get(l), &[("who", by), ("at", &minute(at))])}
            } else if editable {
                " "
                button { r#type: "button", disabled: busy,
                    aria_label: fill(Words::PAriaWithdraw.get(l), &[("name", &if name.is_empty() { proof.link.clone().unwrap_or_default() } else { name.clone() })]),
                    onclick: {
                        let id = proof.id;
                        move |_| on_act.call(LineAct::Withdraw(id))
                    },
                    {Words::PWithdrawBtn.get(l)} }
            }
        }
    }
}

/// A line's history, oldest first, withdrawn proofs included — a pure component.
#[component]
pub fn HistoryView(lang: Lang, history: LineHistory, words: AnswerWordsView) -> Element {
    let l = lang;
    if history.answers.is_empty() && history.evidence.is_empty() {
        return rsx! { p { class: "muted", {Words::PHistoryEmpty.get(l)} } };
    }
    rsx! {
        div { class: "history",
            h4 { {Words::PHistoryAnswers.get(l)} }
            ol {
                for answer in history.answers.clone() {
                    li { key: "{answer.id}",
                        if answer.withdrawn {
                            {Words::PHistoryWithdrawn.get(l)}
                        } else if answer.carried_from_id.is_some() && answer.carried_by.is_none() {
                            {Words::PHistoryConfirmation.get(l)}
                        } else {
                            strong { {answer_words(l, &answer.value, &words)} }
                        }
                        if answer.answered_by_kind == "system" { " · " {Words::PHistoryAutomatic.get(l)} }
                        " · " {fill(Words::PByAt.get(l), &[("who", &answer.answered_by), ("at", &minute(answer.answered_at))])}
                        if let Some(comment) = &answer.comment { " — {comment}" }
                    }
                }
            }
            h4 { {Words::PHistoryEvidence.get(l)} }
            ul {
                for proof in history.evidence.clone() {
                    li { key: "{proof.id}",
                        {proof.link.clone().or(proof.file_name.clone()).unwrap_or_default()}
                        " · " {fill(Words::PEvidenceAdded.get(l), &[("who", &proof.added_by), ("at", &minute(proof.added_at))])}
                        if let (Some(by), Some(at)) = (&proof.withdrawn_by, proof.withdrawn_at) {
                            " · " {fill(Words::PEvidenceWithdrawn.get(l), &[("who", by), ("at", &minute(at))])}
                        }
                    }
                }
            }
        }
    }
}

/// The profiles of the contact column and the accounts linked to them — a pure component.
#[component]
pub fn ContactsPanel(
    lang: Lang,
    contacts: ContactsView,
    candidates: Vec<Candidate>,
    writes: bool,
    on_link: EventHandler<(String, Option<i64>)>,
) -> Element {
    let l = lang;
    rsx! {
        section { class: "contacts",
            h3 { {Words::CTitle.get(l)} }
            p { class: "muted", {Words::CIntro.get(l)} }
            if contacts.profiles.is_empty() {
                p { class: "muted", {Words::CNone.get(l)} }
            } else {
                table {
                    thead { tr {
                        th { {Words::CProfile.get(l)} }
                        th { {Words::COpenLines.get(l)} }
                        th { {Words::CAccount.get(l)} }
                    } }
                    tbody {
                        for profile in contacts.profiles.clone() {
                            tr { key: "{profile.profile}",
                                td { "{profile.label}" }
                                td { "{profile.open_lines}" }
                                td {
                                    if writes && contacts.draft {
                                        select {
                                            aria_label: fill(Words::CChoose.get(l), &[("profile", &profile.label)]),
                                            onchange: {
                                                let key = profile.profile.clone();
                                                move |e: FormEvent| on_link.call((key.clone(), e.value().parse::<i64>().ok()))
                                            },
                                            option { value: "", selected: profile.account_id.is_none(), {Words::CNobody.get(l)} }
                                            for candidate in candidates.clone() {
                                                option { value: "{candidate.account_id}", selected: profile.account_id == Some(candidate.account_id),
                                                    {candidate.name.clone().unwrap_or_else(|| fill(Words::CAccountN.get(l), &[("id", &candidate.account_id.to_string())]))} }
                                            }
                                        }
                                    } else {
                                        {profile.account_name.clone()
                                            .or_else(|| profile.account_id.map(|id| fill(Words::CAccountN.get(l), &[("id", &id.to_string())])))
                                            .unwrap_or_else(|| Words::CCisoFallback.get(l).to_owned())}
                                    }
                                    if let Some(warning) = &profile.warning { " " span { class: "tag danger", {gap_words(l, warning)} } }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The revisions, newest first, each read or its document downloaded — a pure component.
#[component]
pub fn RevisionsTable(
    lang: Lang,
    revisions: Vec<RevisionSummary>,
    shown: i64,
    on_show: EventHandler<i64>,
    on_document: EventHandler<i64>,
) -> Element {
    let l = lang;
    rsx! {
        h3 { {Words::PRevisionsTitle.get(l)} }
        table {
            thead { tr {
                th { {Words::PColRevision.get(l)} }
                th { {Words::PFieldVersion.get(l)} }
                th { {Words::PFieldStatus.get(l)} }
                th { {Words::PFieldOpened.get(l)} }
                th { {Words::PFieldSignedOff.get(l)} }
                th { {Words::CommonActions.get(l)} }
            } }
            tbody {
                for revision in revisions {
                    tr { key: "{revision.revision}",
                        td { "{revision.revision}" if revision.revision == shown { " " span { class: "tag", {Words::PShownTag.get(l)} } } }
                        td { "{revision.template_name} " {fill(Words::PVersionN.get(l), &[("ordinal", &revision.version.to_string())])} }
                        td { {checklist_status_words(l, &revision.status)} }
                        td { {minute(revision.opened_at)} }
                        td { {revision.signed_off_at.map(minute).unwrap_or_default()} }
                        td {
                            if revision.revision != shown {
                                button { r#type: "button",
                                    aria_label: fill(Words::PAriaShowRevision.get(l), &[("revision", &revision.revision.to_string())]),
                                    onclick: move |_| on_show.call(revision.revision), {Words::PShowRevisionBtn.get(l)} }
                            }
                            button { r#type: "button",
                                aria_label: fill(if revision.signed_off_at.is_some() { Words::PAriaDocumentSigned } else { Words::PAriaDocumentUnsigned }.get(l), &[("revision", &revision.revision.to_string())]),
                                onclick: move |_| on_document.call(revision.revision),
                                {if revision.signed_off_at.is_some() { Words::PDocumentSignedBtn } else { Words::PDocumentUnsignedBtn }.get(l)} }
                        }
                    }
                }
            }
        }
    }
}

/// A published version as an option: one no sign-off could fill in is said so, and not offered.
#[must_use]
pub fn version_option(lang: Lang, version: &OfferedVersion) -> (String, Option<String>) {
    let named = format!(
        "{} — {}{}",
        version.template_name,
        fill(
            Words::PVersionN.get(lang),
            &[("ordinal", &version.version.to_string())]
        ),
        version
            .label
            .as_ref()
            .map(|l| format!(" ({l})"))
            .unwrap_or_default()
    );
    let Some(unrenderable) = &version.unrenderable else {
        return (named, None);
    };
    let why = if unrenderable.cells.is_empty() {
        fill(
            Words::PVersionUnrenderableOther.get(lang),
            &[("version", &named), ("detail", &unrenderable.detail)],
        )
    } else {
        fill(
            Words::PVersionUnrenderableCells.get(lang),
            &[
                ("version", &named),
                (
                    "cells",
                    &super::checklist_templates::cells_words(lang, &unrenderable.cells),
                ),
            ],
        )
    };
    (
        format!("{named} — {}", Words::PVersionUnrenderableSuffix.get(lang)),
        Some(why),
    )
}

/// The published versions to open — or move — the checklist on — a pure component.
#[component]
pub fn VersionChoice(
    lang: Lang,
    offered: Vec<OfferedVersion>,
    label: String,
    action: String,
    busy: bool,
    on_choose: EventHandler<(String, i64)>,
) -> Element {
    let l = lang;
    let mut chosen = use_signal(String::new);
    rsx! {
        label { "{label}"
            select { onchange: move |e| chosen.set(e.value()),
                option { value: "", "—" }
                for version in offered.clone() {
                    {
                        let (text, why) = version_option(l, &version);
                        rsx! { option { value: "{version.template_slug}/{version.version}", disabled: why.is_some(), "{text}" } }
                    }
                }
            }
        }
        button { r#type: "button", disabled: busy || chosen().is_empty(),
            onclick: move |_| {
                if let Some((slug, version)) = chosen().rsplit_once('/') && let Ok(version) = version.parse::<i64>() {
                    on_choose.call((slug.to_owned(), version));
                }
            },
            "{action}" }
        for version in offered.iter().filter(|v| v.unrenderable.is_some()) {
            p { class: "warning", {version_option(l, version).1.unwrap_or_default()} }
        }
    }
}

// ---------------------------------------------------------------------------------------------- forms

/// The measurement an answer rests on: the evidence read, by its digest, the answer it offered, and when
/// it was computed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resting {
    pub digest: String,
    pub offered: ChecklistAnswer,
    pub read_at: Option<Instant>,
}

/// An answer as typed, and the measurement it rests on when it was opened from one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnswerDraft {
    pub item: i64,
    pub value: Option<ChecklistAnswer>,
    pub comment: String,
    pub resting: Option<Resting>,
}

impl AnswerDraft {
    /// What the form refuses before sending: no answer chosen, or a "no" or "not applicable" without its
    /// reason.
    #[must_use]
    pub fn problem(&self) -> Option<Words> {
        match self.value {
            None => Some(Words::PProblemChoose),
            Some(value) if value.requires_comment() && self.comment.trim().is_empty() => {
                Some(Words::PProblemComment)
            }
            Some(_) => None,
        }
    }

    /// The body: resting on the measurement only while the answer is still the one it offered.
    #[must_use]
    pub fn request(&self, edition: i64) -> AnswerRequest {
        AnswerRequest {
            value: self.value.map(|v| v.wire_name().to_owned()),
            comment: Some(self.comment.trim().to_owned()).filter(|c| !c.is_empty()),
            measurement_digest: self
                .resting
                .as_ref()
                .filter(|resting| Some(resting.offered) == self.value)
                .map(|resting| resting.digest.clone()),
            edition: Some(edition),
        }
    }
}

/// What the line's form is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Open {
    Answer(AnswerDraft),
    Proof(i64),
    History(i64),
}

/// The proof form's state.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct ProofDraft {
    link: bool,
    address: String,
    day: String,
    file: Option<PickedFile>,
    problem: Option<String>,
}

// ---------------------------------------------------------------------------------------------- the screen

#[component]
#[allow(clippy::too_many_lines)]
pub fn ProjectChecklist(id: i64) -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let me = session().map(|s| s.user.username).unwrap_or_default();
    let writes = session().is_some_and(|s| s.can_triage());
    let approves = session().is_some_and(|s| s.can_approve_triage());
    let token = move || session().map(|s| s.token).unwrap_or_default();

    let mut chosen = use_signal(|| None::<i64>);
    let notice = use_signal(|| None::<String>);
    let refusal = use_signal(|| None::<(Refused, Option<i64>)>);
    let busy = use_signal(|| false);
    let mut open = use_signal(|| None::<Open>);
    let mut proof = use_signal(ProofDraft::default);
    let mut returning = use_signal(|| None::<String>);
    let mut saved = use_signal(|| None::<(String, String)>);
    let mut as_measured = use_signal(|| None::<AsMeasuredView>);

    let context = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            async move { api.checklist_context(&token, id).await }
        }
    });
    let latest = match &*context.read() {
        Some(Ok(c)) => c.latest_revision,
        _ => None,
    };
    let view = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            let revision = chosen().or(match &*context.read() {
                Some(Ok(c)) => c.latest_revision,
                _ => None,
            });
            async move {
                match revision {
                    Some(revision) => Some(api.checklist(&token, id, revision).await),
                    None => None,
                }
            }
        }
    });
    let measurements = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            let revision = chosen().or(match &*context.read() {
                Some(Ok(c)) => c.latest_revision,
                _ => None,
            });
            async move {
                match revision {
                    Some(revision) => api.checklist_measurements(&token, id, revision).await.ok(),
                    None => None,
                }
            }
        }
    });
    let revisions = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            let _ = context.read();
            async move {
                api.checklist_revisions(&token, id)
                    .await
                    .unwrap_or_default()
            }
        }
    });
    let offered = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            async move { api.offered_versions(&token, id).await.unwrap_or_default() }
        }
    });
    let contacts = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            let _ = view.read();
            async move { api.checklist_contacts(&token, id).await.ok() }
        }
    });
    let candidates = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            let writes = session().is_some_and(|s| s.can_triage());
            async move {
                if writes {
                    api.contact_candidates(&token, id).await.unwrap_or_default()
                } else {
                    Vec::new()
                }
            }
        }
    });
    let history = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            let revision = chosen().or(match &*context.read() {
                Some(Ok(c)) => c.latest_revision,
                _ => None,
            });
            let wanted = match open() {
                Some(Open::History(item)) => revision.map(|r| (r, item)),
                _ => None,
            };
            async move {
                match wanted {
                    Some((revision, item)) => {
                        api.line_history(&token, id, revision, item).await.ok()
                    }
                    None => None,
                }
            }
        }
    });

    // Everything read again: after a write, or what a refusal asks for.
    let reread = move || {
        let (mut context, mut open) = (context, open);
        let (mut view, mut measurements, mut revisions, mut contacts) =
            (view, measurements, revisions, contacts);
        context.restart();
        view.restart();
        measurements.restart();
        revisions.restart();
        contacts.restart();
        open.set(None);
    };
    // A write answered with the checklist: shown, everything else read again; or explained.
    let settle = move |result: crate::api::Checked<ChecklistView>,
                       said: Option<String>,
                       item: Option<i64>| {
        let (mut busy, mut notice, mut refusal, mut chosen) = (busy, notice, refusal, chosen);
        busy.set(false);
        match result {
            Ok(written) => {
                refusal.set(None);
                notice.set(said);
                // A move or a reopen answers a new revision: it is the one shown.
                chosen.set(Some(written.checklist.revision));
                reread();
            }
            Err(refused) => {
                if refused.cause == Some(Cause::MeasurementChanged) {
                    let mut measurements = measurements;
                    measurements.restart();
                }
                notice.set(None);
                refusal.set(Some((*refused, item)));
            }
        }
    };

    let current = match &*view.read() {
        Some(Some(Ok(v))) => Some(v.clone()),
        _ => None,
    };
    let is_latest = current
        .as_ref()
        .is_some_and(|v| Some(v.checklist.revision) == latest);
    let edition = current.as_ref().map_or(0, |v| v.checklist.edition);
    let revision = current.as_ref().map_or(0, |v| v.checklist.revision);
    let status = current
        .as_ref()
        .and_then(|v| ChecklistStatus::from_wire(&v.checklist.status));
    let editable = writes && is_latest && status == Some(ChecklistStatus::Draft);
    let measured_lines: BTreeMap<i64, MeasuredLineView> = match &*measurements.read() {
        Some(Some(m)) => m
            .lines
            .iter()
            .map(|line| (line.item_id, line.clone()))
            .collect(),
        _ => BTreeMap::new(),
    };
    let measured_view = match &*measurements.read() {
        Some(Some(m)) => Some(m.clone()),
        _ => None,
    };
    let live = measured_view.as_ref().is_some_and(|m| m.live);

    let download = {
        let api = api.clone();
        move |what: Option<i64>, name: String| {
            let api = api.clone();
            let token = token();
            let (mut saved, mut refusal) = (saved, refusal);
            spawn(async move {
                let bytes = match what {
                    Some(evidence) => api.evidence_file(&token, id, revision, evidence).await,
                    None => api.checklist_document(&token, id, revision).await,
                };
                match bytes {
                    Ok(bytes) => saved.set(Some((name, save_href(&bytes)))),
                    Err(refused) => refusal.set(Some((*refused, None))),
                }
            });
        }
    };

    let line_act = {
        let api = api.clone();
        let download = download.clone();
        let current = current.clone();
        move |item: i64, act: LineAct| {
            let api = api.clone();
            let token = token();
            let (mut open, mut proof, mut busy) = (open, proof, busy);
            match act {
                LineAct::Answer => {
                    let line = current
                        .as_ref()
                        .and_then(|v| v.lines.iter().find(|line| line.item_id == item));
                    open.set(Some(Open::Answer(AnswerDraft {
                        item,
                        value: line
                            .and_then(|line| line.answer.as_ref())
                            .and_then(|a| ChecklistAnswer::from_wire(&a.value)),
                        comment: line
                            .and_then(|line| line.answer.as_ref())
                            .and_then(|a| a.comment.clone())
                            .unwrap_or_default(),
                        resting: None,
                    })));
                }
                LineAct::AddEvidence => {
                    proof.set(ProofDraft {
                        link: true,
                        ..ProofDraft::default()
                    });
                    open.set(Some(Open::Proof(item)));
                }
                LineAct::History => open.set(if open() == Some(Open::History(item)) {
                    None
                } else {
                    Some(Open::History(item))
                }),
                LineAct::Download { evidence, name } => download(Some(evidence), name),
                LineAct::Confirm => {
                    busy.set(true);
                    spawn(async move {
                        settle(
                            api.confirm_line(&token, id, revision, item, edition).await,
                            None,
                            Some(item),
                        );
                    });
                }
                LineAct::Withdraw(evidence) => {
                    busy.set(true);
                    spawn(async move {
                        settle(
                            api.withdraw_evidence(&token, id, revision, evidence, edition)
                                .await,
                            None,
                            Some(item),
                        );
                    });
                }
            }
        }
    };

    // The one click a measured line offers: met, a yes resting on the evidence read, sent at once; not met,
    // a "no" with its comment to write, resting on it too.
    let on_measured = {
        let api = api.clone();
        move |item: i64, resting: Resting| {
            let mut open = open;
            let value = resting.offered;
            let draft = AnswerDraft {
                item,
                value: Some(value),
                comment: String::new(),
                resting: Some(resting),
            };
            if value == ChecklistAnswer::Yes {
                let api = api.clone();
                let token = token();
                let mut busy = busy;
                busy.set(true);
                spawn(async move {
                    settle(
                        api.answer_line(&token, id, revision, item, &draft.request(edition))
                            .await,
                        None,
                        Some(item),
                    );
                });
            } else {
                open.set(Some(Open::Answer(draft)));
            }
        }
    };

    let save_answer = {
        let api = api.clone();
        move |draft: AnswerDraft| {
            let api = api.clone();
            let token = token();
            let mut busy = busy;
            busy.set(true);
            spawn(async move {
                settle(
                    api.answer_line(&token, id, revision, draft.item, &draft.request(edition))
                        .await,
                    None,
                    Some(draft.item),
                );
            });
        }
    };

    let save_proof = {
        let api = api.clone();
        move |item: i64| {
            let draft = proof();
            let mut proof = proof;
            // A day as the date field gives it; whether it is in the future is the server's to judge, by its
            // clock — the browser build has none it may read (`SystemTime` is not on wasm32).
            if !performed_day(&draft.day) {
                proof.set(ProofDraft {
                    problem: Some(Words::PProblemDay.get(l).to_owned()),
                    ..draft
                });
                return;
            }
            let api = api.clone();
            let token = token();
            let mut busy = busy;
            if draft.link {
                if safe_href(Some(&draft.address)).is_none() {
                    proof.set(ProofDraft {
                        problem: Some(Words::PProblemLink.get(l).to_owned()),
                        ..draft
                    });
                    return;
                }
                busy.set(true);
                let request = LinkRequest {
                    link: Some(draft.address.trim().to_owned()),
                    performed_on: Some(draft.day.clone()),
                    edition: Some(edition),
                };
                spawn(async move {
                    settle(
                        api.attach_link(&token, id, revision, item, &request).await,
                        None,
                        Some(item),
                    );
                });
            } else {
                let Some(file) = draft.file.clone() else {
                    proof.set(ProofDraft {
                        problem: Some(Words::PProblemFile.get(l).to_owned()),
                        ..draft
                    });
                    return;
                };
                busy.set(true);
                let query = FileQuery {
                    name: Some(file.name.clone()),
                    performed_on: Some(draft.day.clone()),
                    edition: Some(edition),
                };
                spawn(async move {
                    settle(
                        api.attach_file(&token, id, revision, item, &query, file)
                            .await,
                        None,
                        Some(item),
                    );
                });
            }
        }
    };

    let read_proof_file = move |event: FormEvent| {
        let picked = event.files().into_iter().next();
        let mut proof = proof;
        spawn(async move {
            let Some(file) = picked else { return };
            let size = file.size();
            if size > EVIDENCE_LIMIT as u64 {
                proof.with_mut(|p| {
                    p.file = None;
                    p.problem = Some(fill(
                        Words::FileTooLarge.get(l),
                        &[
                            ("name", &file.name()),
                            ("size", &size.to_string()),
                            ("limit", &EVIDENCE_LIMIT.to_string()),
                        ],
                    ));
                });
                return;
            }
            if let Ok(bytes) = file.read_bytes().await {
                proof.with_mut(|p| {
                    p.problem = None;
                    p.file = Some(PickedFile {
                        name: file.name(),
                        media_type: file.content_type().unwrap_or_default(),
                        bytes: bytes.to_vec(),
                    });
                });
            }
        });
    };

    let transition = {
        let api = api.clone();
        move |step: Step| {
            let api = api.clone();
            let token = token();
            let mut busy = busy;
            busy.set(true);
            spawn(async move {
                let result = api
                    .move_checklist(&token, id, revision, step, edition)
                    .await;
                let said = result.as_ref().ok().map(|v| {
                    let n = v.checklist.revision.to_string();
                    fill(
                        match step {
                            Step::Submit => Words::PSubmittedNotice,
                            Step::SignOff => Words::PSignedNotice,
                            Step::Reopen => Words::PReopenedNotice,
                        }
                        .get(l),
                        &[("revision", &n)],
                    )
                });
                settle(result, said, None);
            });
        }
    };

    let moving = current.is_some();
    let open_on = {
        let api = api.clone();
        move |(template, version): (String, i64)| {
            let api = api.clone();
            let token = token();
            let mut busy = busy;
            busy.set(true);
            let request = OpenRequest {
                template: Some(template),
                version: Some(version),
                edition: moving.then_some(edition),
            };
            spawn(async move {
                let result = api.open_checklist(&token, id, &request).await;
                let said = result.as_ref().ok().map(|v| {
                    let n = v.checklist.revision.to_string();
                    if moving {
                        fill(
                            Words::PMovedNotice.get(l),
                            &[
                                ("revision", &n),
                                ("ordinal", &v.checklist.version.to_string()),
                            ],
                        )
                    } else {
                        fill(Words::POpenedNotice.get(l), &[("revision", &n)])
                    }
                });
                settle(result, said, None);
            });
        }
    };

    let answer_measured_all = {
        let api = api.clone();
        move |_| {
            let api = api.clone();
            let token = token();
            let Some(measured) = measurements.read().clone().flatten() else {
                return;
            };
            let (mut busy, mut as_measured) = (busy, as_measured);
            let lines: Vec<Option<ShownMeasurement>> = measured
                .lines
                .iter()
                .filter(|line| line.answer.is_none())
                .filter_map(|line| {
                    line.measurement.as_ref().map(|m| {
                        Some(ShownMeasurement {
                            item_id: Some(line.item_id),
                            measurement_digest: Some(m.evidence_digest.clone()),
                        })
                    })
                })
                .collect();
            busy.set(true);
            spawn(async move {
                let request = AsMeasuredRequest {
                    edition: Some(edition),
                    lines: Some(lines),
                };
                match api.answer_as_measured(&token, id, revision, &request).await {
                    Ok(done) => {
                        let checklist = done.checklist.clone();
                        as_measured.set(Some(done));
                        settle(Ok(checklist), None, None);
                    }
                    Err(refused) => settle(Err(refused), None, None),
                }
            });
        }
    };

    let send_return = {
        let api = api.clone();
        move |_| {
            let Some(reason) = returning() else { return };
            let mut returning = returning;
            if reason.trim().is_empty() {
                return;
            }
            let api = api.clone();
            let token = token();
            let mut busy = busy;
            busy.set(true);
            returning.set(None);
            let request = ReturnRequest {
                reason: Some(reason.trim().to_owned()),
                edition: Some(edition),
            };
            spawn(async move {
                let result = api.return_checklist(&token, id, revision, &request).await;
                let said = result.as_ref().ok().map(|v| {
                    fill(
                        Words::PReturnedNotice.get(l),
                        &[("revision", &v.checklist.revision.to_string())],
                    )
                });
                settle(result, said, None);
            });
        }
    };

    let link_contact = {
        let api = api.clone();
        move |(profile, account): (String, Option<i64>)| {
            let api = api.clone();
            let token = token();
            let (mut contacts, mut refusal) = (contacts, refusal);
            spawn(async move {
                match api.link_contact(&token, id, &profile, account).await {
                    Ok(_) => contacts.restart(),
                    Err(refused) => refusal.set(Some((*refused, None))),
                }
            });
        }
    };

    // ------------------------------------------------------------------ what is shown

    let authors = current
        .as_ref()
        .map(|v| v.authors.clone())
        .unwrap_or_default();
    let explained = refusal().map(|(refused, item)| {
        let (text, reload) = checklist_refusal(l, &refused, &authors)
            .unwrap_or_else(|| (failure_text(l, &refused.failure), false));
        (text, reload, item, refused)
    });
    let refused_lines: BTreeMap<i64, Vec<LineProblem>> = explained
        .as_ref()
        .map(|(_, _, _, r)| {
            r.incomplete
                .iter()
                .map(|line| (line.item_id, line.problems.clone()))
                .collect()
        })
        .unwrap_or_default();
    let conflicts: BTreeMap<i64, MeasuredLine> = explained
        .as_ref()
        .map(|(_, _, _, r)| {
            r.measured
                .iter()
                .map(|line| (line.item_id, line.clone()))
                .collect()
        })
        .unwrap_or_default();

    let body = match (&*context.read(), &*view.read()) {
        (None, _) => rsx! { p { {Words::CommonLoading.get(l)} } },
        (Some(Err(refused)), _) if refused.failure.status == 404 => {
            rsx! { p { class: "empty", {Words::PNotFound.get(l)} } }
        }
        (Some(Err(refused)), _) => {
            rsx! { p { class: "error", role: "alert", {Words::PErrorLoad.get(l)} " " "{failure_text(l, &refused.failure)}" } }
        }
        (Some(Ok(_)), Some(None)) => {
            let offered = offered.read().clone().unwrap_or_default();
            rsx! {
                if !writes {
                    p { class: "empty", {Words::PNoneReader.get(l)} }
                } else if offered.is_empty() {
                    p { class: "empty", {Words::PNone.get(l)} " " {Words::PNoOffered.get(l)} }
                } else {
                    p { {Words::PNone.get(l)} }
                    p { class: "muted", {Words::POpenExplain.get(l)} }
                    VersionChoice { lang: l, offered, label: Words::POpenField.get(l).to_owned(), action: Words::POpenBtn.get(l).to_owned(), busy: busy(), on_choose: open_on.clone() }
                }
            }
        }
        (Some(Ok(_)), Some(Some(Err(refused)))) => {
            rsx! { p { class: "error", role: "alert", {Words::PErrorLoad.get(l)} " " "{failure_text(l, &refused.failure)}" } }
        }
        (Some(Ok(_)), Some(Some(Ok(checklist)))) => {
            let checklist = checklist.clone();
            let unready: Vec<i64> = checklist
                .lines
                .iter()
                .filter(|line| !line.problems.is_empty())
                .map(|line| line.position)
                .collect();
            let changed = measured_view
                .as_ref()
                .map(changed_since_submission)
                .unwrap_or_default();
            let block = sign_off_block(&checklist, approves, &me);
            let move_to: Vec<OfferedVersion> = offered
                .read()
                .clone()
                .unwrap_or_default()
                .into_iter()
                .filter(|v| {
                    !(v.template_slug == checklist.checklist.template_slug
                        && v.version == checklist.checklist.version)
                })
                .collect();
            let unanswered_measured = measured_view.as_ref().is_some_and(|m| {
                m.lines
                    .iter()
                    .any(|line| line.answer.is_none() && line.measurement.is_some())
            });
            // Grouped as the template groups them: by domain, then by objective, in the lines' order.
            let groups = by_domain(&checklist.lines);
            let words = checklist.answer_words.clone();
            rsx! {
                RevisionHeader { lang: l, view: checklist.clone(), latest: is_latest, writes }
                button { r#type: "button", onclick: {
                        let download = download.clone();
                        let name = format!("checklist-{}-revision-{}.zip", id, checklist.checklist.revision);
                        move |_| download(None, name.clone())
                    },
                    {if status == Some(ChecklistStatus::SignedOff) { Words::PDocumentSignedBtn } else { Words::PDocumentUnsignedBtn }.get(l)} }

                if writes && is_latest {
                    section { class: "acts",
                        h3 { {Words::PActionsTitle.get(l)} }
                        match status {
                            Some(ChecklistStatus::Draft) => rsx! {
                                button { r#type: "button", disabled: busy() || !unready.is_empty() || !checklist.ready_to_submit,
                                    onclick: { let transition = transition.clone(); move |_| transition(Step::Submit) },
                                    {Words::PSubmitBtn.get(l)} }
                                if !unready.is_empty() {
                                    {
                                        let (lines, count) = positions(unready.iter().filter_map(|p| u32::try_from(*p).ok()));
                                        rsx! { p { class: "muted", {counted(l, Words::PSubmitBlockedOne, Words::PSubmitBlockedOther, &lines, count)} } }
                                    }
                                }
                            },
                            Some(ChecklistStatus::Submitted) => rsx! {
                                button { r#type: "button", disabled: busy() || block.is_some() || !changed.is_empty(),
                                    onclick: { let transition = transition.clone(); move |_| transition(Step::SignOff) },
                                    {Words::PSignOffBtn.get(l)} }
                                if !changed.is_empty() {
                                    {
                                        let (lines, count) = positions(changed.iter().filter_map(|p| u32::try_from(*p).ok()));
                                        rsx! { p { class: "warning", {counted(l, Words::PSignOffBlockedMeasuredOne, Words::PSignOffBlockedMeasuredOther, &lines, count)} } }
                                    }
                                }
                                match block {
                                    Some(SignOffBlock::NotApprover) => rsx! { p { class: "muted", {Words::PSignOffNotApprover.get(l)} } },
                                    Some(SignOffBlock::FourEyes) => rsx! { p { class: "muted", {Words::PSignOffFourEyes.get(l)} } },
                                    None => rsx! {},
                                }
                                button { r#type: "button", disabled: busy(), onclick: move |_| returning.set(Some(String::new())), {Words::PReturnBtn.get(l)} }
                                if let Some(reason) = returning() {
                                    form { onsubmit: move |e: FormEvent| { e.prevent_default(); },
                                        label { {Words::PFieldReturn.get(l)}
                                            textarea { rows: "3", maxlength: "4000", value: "{reason}", oninput: move |e| returning.set(Some(e.value())) } }
                                        if reason.trim().is_empty() { small { class: "muted", {Words::PProblemReason.get(l)} } }
                                        button { r#type: "button", disabled: busy() || reason.trim().is_empty(), onclick: send_return.clone(), {Words::PConfirmReturnBtn.get(l)} }
                                        button { r#type: "button", onclick: move |_| returning.set(None), {Words::CommonCancel.get(l)} }
                                    }
                                }
                            },
                            Some(ChecklistStatus::SignedOff) => rsx! {
                                button { r#type: "button", disabled: busy(), onclick: { let transition = transition.clone(); move |_| transition(Step::Reopen) }, {Words::PReopenBtn.get(l)} }
                                p { class: "muted", {Words::PReopenExplain.get(l)} }
                            },
                            _ => rsx! {},
                        }
                        h4 { {Words::PMoveTitle.get(l)} }
                        p { class: "muted", {Words::PMoveExplain.get(l)} }
                        if move_to.is_empty() {
                            p { class: "muted", {Words::PMoveNone.get(l)} }
                        } else {
                            VersionChoice { lang: l, offered: move_to, label: Words::PMoveField.get(l).to_owned(), action: Words::PMoveBtn.get(l).to_owned(), busy: busy(), on_choose: open_on.clone() }
                        }
                    }
                }

                if let Some(Some(view)) = contacts.read().clone() {
                    ContactsPanel { lang: l, contacts: view, candidates: candidates.read().clone().unwrap_or_default(), writes: writes && is_latest, on_link: link_contact.clone() }
                }

                section { class: "lines",
                    h3 { {Words::PLinesTitle.get(l)} }
                    match &measured_view {
                        None => rsx! { p { class: "muted", {Words::PMeasurementsLoading.get(l)} } },
                        Some(m) if m.live => rsx! { p { class: "muted", {fill(Words::PMeasurementsLive.get(l), &[("at", &m.computed_at.map(minute).unwrap_or_default())])} } },
                        Some(m) if m.status == ChecklistStatus::SignedOff.wire_name() => rsx! { p { class: "muted", {Words::PMeasurementsFrozen.get(l)} } },
                        Some(_) => rsx! { p { class: "muted", {Words::PMeasurementsStored.get(l)} } },
                    }
                    if editable && live && unanswered_measured {
                        button { r#type: "button", disabled: busy(), onclick: answer_measured_all.clone(), {Words::PAsMeasuredBtn.get(l)} }
                        p { class: "muted", {Words::PAsMeasuredHint.get(l)} }
                    }
                    if let Some(done) = as_measured() {
                        AsMeasuredSummary { lang: l, done, on_dismiss: move |()| as_measured.set(None) }
                    }
                    for (domain, objectives) in groups {
                        section { key: "{domain}",
                            h4 { {if domain.is_empty() { Words::PNoDomain.get(l).to_owned() } else { domain.clone() }} }
                            for (objective, lines) in objectives {
                                h5 { {if objective.is_empty() { Words::PNoObjective.get(l).to_owned() } else { objective.clone() }} }
                                for line in lines {
                                    {
                                        let item = line.item_id;
                                        let line_refusal = explained.as_ref().filter(|(_, _, at, _)| *at == Some(item)).map(|(text, reload, _, _)| (text.clone(), *reload));
                                        let form = match open() {
                                            Some(Open::Answer(draft)) if draft.item == item => rsx! {
                                                AnswerForm { lang: l, draft, words: words.clone(), offers_not_applicable: checklist.offers_not_applicable,
                                                    automatic: line.answer.as_ref().is_some_and(|a| a.answered_by_kind == "system"),
                                                    busy: busy(), on_save: save_answer.clone(), on_cancel: move |()| open.set(None) }
                                            },
                                            Some(Open::Proof(at)) if at == item => {
                                                let draft = proof();
                                                let save_proof = save_proof.clone();
                                                rsx! {
                                                    form { class: "proof", onsubmit: move |e: FormEvent| { e.prevent_default(); save_proof(item); },
                                                        label { input { r#type: "radio", name: "proof-{item}", checked: draft.link, onchange: move |_| proof.with_mut(|p| p.link = true) } {Words::PEvidenceLink.get(l)} }
                                                        label { input { r#type: "radio", name: "proof-{item}", checked: !draft.link, onchange: move |_| proof.with_mut(|p| p.link = false) } {Words::PEvidenceFile.get(l)} }
                                                        if draft.link {
                                                            if line.evidence_kind == EvidenceKind::File.wire_name() { p { class: "warning", {Words::PFileAskedHint.get(l)} } }
                                                            label { {Words::PFieldLink.get(l)} input { r#type: "url", value: "{draft.address}", oninput: move |e| proof.with_mut(|p| p.address = e.value()) } }
                                                        } else {
                                                            label { {Words::PFieldFile.get(l)} input { r#type: "file", onchange: read_proof_file } }
                                                        }
                                                        label { {Words::PFieldPerformedOn.get(l)} input { r#type: "date", value: "{draft.day}", oninput: move |e| proof.with_mut(|p| p.day = e.value()) } }
                                                        if let Some(problem) = &draft.problem { p { class: "error", role: "status", "{problem}" } }
                                                        button { r#type: "submit", disabled: busy(), {Words::PSaveEvidenceBtn.get(l)} }
                                                        button { r#type: "button", onclick: move |_| open.set(None), {Words::CommonCancel.get(l)} }
                                                    }
                                                }
                                            }
                                            Some(Open::History(at)) if at == item => match &*history.read() {
                                                Some(Some(found)) => rsx! { HistoryView { lang: l, history: found.clone(), words: words.clone() } },
                                                _ => rsx! { p { class: "muted", {Words::CommonLoading.get(l)} } },
                                            },
                                            _ => rsx! {},
                                        };
                                        let line_act = line_act.clone();
                                        let on_measured = on_measured.clone();
                                        rsx! {
                                            div { key: "{item}",
                                                LineCard { lang: l, line: line.clone(), words: words.clone(), measured: measured_lines.get(&item).cloned(), live, editable, busy: busy(),
                                                    refused: refused_lines.get(&item).cloned().unwrap_or_default(), conflict: conflicts.get(&item).cloned(),
                                                    on_act: move |act| line_act(item, act), on_measured: move |chosen| on_measured(item, chosen),
                                                    if let Some((text, reload)) = line_refusal {
                                                        div { class: "error", role: "alert", p { "{text}" }
                                                            if reload { button { r#type: "button", onclick: move |_| reread(), {Words::PReloadBtn.get(l)} } } }
                                                    }
                                                    {form}
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                RevisionsTable { lang: l, revisions: revisions.read().clone().unwrap_or_default(), shown: checklist.checklist.revision,
                    on_show: move |n| { chosen.set(Some(n)); open.set(None); },
                    on_document: {
                        let api = api.clone();
                        move |n: i64| {
                            let api = api.clone();
                            let token = token();
                            let (mut saved, mut refusal) = (saved, refusal);
                            spawn(async move {
                                match api.checklist_document(&token, id, n).await {
                                    Ok(bytes) => saved.set(Some((format!("checklist-{id}-revision-{n}.zip"), save_href(&bytes)))),
                                    Err(refused) => refusal.set(Some((*refused, None))),
                                }
                            });
                        }
                    } }
            }
        }
        _ => rsx! { p { {Words::CommonLoading.get(l)} } },
    };

    let page_refusal = explained.as_ref().filter(|(_, _, item, _)| {
        item.is_none()
            || !current
                .as_ref()
                .is_some_and(|v| v.lines.iter().any(|line| Some(line.item_id) == *item))
    });

    rsx! {
        section { class: "project-checklist",
            Link { to: Route::ProjectPage { id }, "← " {Words::PBack.get(l)} }
            h1 { {Words::PTitle.get(l)}
                if let Some(Ok(c)) = &*context.read() { " — " span { class: "muted", "{c.project_name}" } } }
            p { class: "muted", {Words::PSubtitle.get(l)} }
            if let Some(said) = notice() { p { class: "notice", role: "status", "{said}" } }
            if let Some((text, reload, _, _)) = page_refusal {
                div { class: "error", role: "alert", p { "{text}" }
                    if *reload { button { r#type: "button", onclick: move |_| reread(), {Words::PReloadBtn.get(l)} } } }
            }
            if let Some((name, href)) = saved() {
                p { class: "download", a { href: "{href}", download: "{name}", {fill(Words::SaveFile.get(l), &[("name", &name)])} }
                    " " button { r#type: "button", onclick: move |_| saved.set(None), "×" } }
            }
            {body}
        }
    }
}

/// What the one-act answer did, and why each other line was left alone — a pure component.
#[component]
pub fn AsMeasuredSummary(
    lang: Lang,
    done: AsMeasuredView,
    on_dismiss: EventHandler<()>,
) -> Element {
    let l = lang;
    let of = |reason: LeftAlone| {
        positions(
            done.skipped
                .iter()
                .filter(|s| s.reason == reason)
                .filter_map(|s| u32::try_from(s.position).ok()),
        )
    };
    let parts = [
        (
            LeftAlone::NeedsComment,
            Words::PAsMeasuredNeedsCommentOne,
            Words::PAsMeasuredNeedsCommentOther,
        ),
        (
            LeftAlone::MeasurementChanged,
            Words::PAsMeasuredChangedOne,
            Words::PAsMeasuredChangedOther,
        ),
        (
            LeftAlone::NotShown,
            Words::PAsMeasuredNotShownOne,
            Words::PAsMeasuredNotShownOther,
        ),
        (
            LeftAlone::NoData,
            Words::PAsMeasuredNoDataOne,
            Words::PAsMeasuredNoDataOther,
        ),
        (
            LeftAlone::AlreadyAnswered,
            Words::PAsMeasuredAlreadyAnsweredOne,
            Words::PAsMeasuredAlreadyAnsweredOther,
        ),
    ];
    rsx! {
        aside { class: "summary", role: "status",
            p { {plural(done.answered.len(), Words::PAsMeasuredAnsweredOne, Words::PAsMeasuredAnsweredOther, l)} }
            for (reason, one, other) in parts {
                {
                    let (lines, count) = of(reason);
                    rsx! { if count > 0 { p { key: "{reason.wire_name()}", {counted(l, one, other, &lines, count)} } } }
                }
            }
            button { r#type: "button", onclick: move |_| on_dismiss.call(()), {Words::PAsMeasuredDismiss.get(l)} }
        }
    }
}

/// The answer form: the answer, its comment, and the measurement it rests on — a component of its own
/// state.
#[component]
pub fn AnswerForm(
    lang: Lang,
    draft: AnswerDraft,
    words: AnswerWordsView,
    offers_not_applicable: bool,
    automatic: bool,
    busy: bool,
    on_save: EventHandler<AnswerDraft>,
    on_cancel: EventHandler<()>,
) -> Element {
    let l = lang;
    let mut typed = use_signal(|| draft.clone());
    let current = typed();
    let problem = current.problem();
    let mut values = vec![ChecklistAnswer::Yes, ChecklistAnswer::No];
    if offers_not_applicable {
        values.push(ChecklistAnswer::NotApplicable);
    }
    rsx! {
        form { class: "answer-form", onsubmit: move |e: FormEvent| { e.prevent_default(); if typed().problem().is_none() { on_save.call(typed()); } },
            fieldset {
                legend { {Words::PLabelAnswer.get(l)} }
                for value in values {
                    label { key: "{value.wire_name()}",
                        input { r#type: "radio", name: "answer-{current.item}", checked: current.value == Some(value),
                            onchange: move |_| typed.with_mut(|t| t.value = Some(value)) }
                        {answer_words(l, value.wire_name(), &words)} }
                }
            }
            if automatic { p { class: "muted", {Words::PTakeoverHint.get(l)} } }
            if let Some(resting) = &current.resting {
                p { class: "muted", {if Some(resting.offered) == current.value {
                    fill(Words::PAnswerResting.get(l), &[("at", &resting.read_at.map(minute).unwrap_or_default())])
                } else {
                    Words::PAnswerRestingDropped.get(l).to_owned()
                }} }
            }
            label { {Words::PLabelComment.get(l)}
                textarea { rows: "3", maxlength: "4000", value: "{current.comment}", oninput: move |e| typed.with_mut(|t| t.comment = e.value()) } }
            small { class: "muted", {Words::PCommentHint.get(l)} }
            if let Some(problem) = problem { p { class: "error", role: "status", {problem.get(l)} } }
            button { r#type: "submit", disabled: busy || problem.is_some(), {Words::PSaveAnswerBtn.get(l)} }
            button { r#type: "button", onclick: move |_| on_cancel.call(()), {Words::CommonCancel.get(l)} }
        }
    }
}
