//! Checklist lines, filtering, measurements, history, and answer forms.

use super::super::checklist_suggestions::{SuggestionAct, SuggestionCard};
use super::super::checklist_templates::{plural, rule_kind_words};
use super::super::words::{day, minute};
use super::super::{Loaded, LoadedValue, use_api_when};
use super::contacts::{my_profiles, profile_options};
use super::proofs::{Proof, ProofForm, ProofItem};
use super::words::{
    answer_words, counted, outcome_words, positions, problem_words, reason_words,
    reconciliation_words,
};
use super::{Desk, Open, explain};
use crate::api::Api;
use crate::app::use_lang;
use crate::i18n::checklists::Words;
use crate::i18n::{Lang, fill};
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::checklists::MeasuredLine;
use vectispire_contracts::checklists::answers::{
    AnswerAuthor, ChecklistAnswer, ChecklistStatus, LineProblem, MeasurementOutcome, Reconciliation,
};
use vectispire_contracts::checklists::contacts::ContactsView;
use vectispire_contracts::checklists::items::EvidenceKind;
use vectispire_contracts::checklists::requests::{
    AnswerRequest, AsMeasuredRequest, AsMeasuredView, FileQuery, LeftAlone, LinkRequest,
    ShownMeasurement,
};
use vectispire_contracts::checklists::rule::Rule;
use vectispire_contracts::checklists::suggestions::LineSuggestion;
use vectispire_contracts::checklists::views::{
    AnswerWordsView, ChecklistView, LineHistory, LineView, MeasuredLineView, MeasurementsView,
};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

/// A domain's lines, by objective.
pub(super) type Objectives = Vec<(String, Vec<LineView>)>;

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

/// A chapter's progress: its lines that have their answer, of all its lines. "Has its answer" is the contacts'
/// and the reminders' own rule ([`still_to_fill`]): a carried answer awaiting its confirmation is not one yet,
/// or the bar would read full on a chapter the submission still refuses.
#[must_use]
pub fn chapter_progress(objectives: &[(String, Vec<LineView>)]) -> (usize, usize) {
    let lines = objectives.iter().flat_map(|(_, lines)| lines.iter());
    lines.fold((0, 0), |(done, total), line| {
        (done + usize::from(!still_to_fill(line)), total + 1)
    })
}

/// What the lines are narrowed to: profiles (none for every line), only those still to fill in, only those
/// kept back for a proof, only those the measurement contradicts. A view only — the header, the submission
/// and the sign-off still weigh every line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LineFilter {
    pub profiles: Vec<String>,
    pub to_fill: bool,
    pub proof: bool,
    pub contradicted: bool,
}

impl LineFilter {
    /// Whether it hides anything at all — what makes the bar say how many lines it shows.
    #[must_use]
    pub const fn active(&self) -> bool {
        !self.profiles.is_empty() || self.to_fill || self.proof || self.contradicted
    }
}

/// The shortcuts above the lines, each one filter: the work left, the reader's own lines, the proofs owed,
/// the answers a measurement contradicts, everything. Counted on every line, so a chip says what it would show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shortcut {
    ToFill,
    Mine,
    AwaitingProof,
    Contradicted,
    All,
}

impl Shortcut {
    /// The filter the chip stands for; `mine` the profiles linked to the reader.
    #[must_use]
    pub fn filter(self, mine: &[String]) -> LineFilter {
        let none = LineFilter::default();
        match self {
            Self::ToFill => LineFilter {
                to_fill: true,
                ..none
            },
            Self::Mine => LineFilter {
                profiles: mine.to_vec(),
                ..none
            },
            Self::AwaitingProof => LineFilter {
                proof: true,
                ..none
            },
            Self::Contradicted => LineFilter {
                contradicted: true,
                ..none
            },
            Self::All => none,
        }
    }

    const fn words(self) -> Words {
        match self {
            Self::ToFill => Words::PChipToFill,
            Self::Mine => Words::PFilterMine,
            Self::AwaitingProof => Words::PChipProof,
            Self::Contradicted => Words::PChipContradicted,
            Self::All => Words::PChipAll,
        }
    }
}

/// Kept back for a proof: one missing, or one that has expired.
fn owes_proof(line: &LineView) -> bool {
    line.problems.iter().any(|p| {
        matches!(
            p,
            LineProblem::EvidenceRequired | LineProblem::EvidenceExpired
        )
    })
}

/// The line shown in the detail: the one chosen while the filter keeps it, else the first still to fill in,
/// else the first kept — so the detail is never empty while a row is listed, nor showing a hidden line.
#[must_use]
pub fn shown_line(kept: &[LineView], chosen: Option<i64>) -> Option<i64> {
    chosen
        .filter(|item| kept.iter().any(|line| line.item_id == *item))
        .or_else(|| {
            kept.iter()
                .find(|line| still_to_fill(line))
                .map(|l| l.item_id)
        })
        .or_else(|| kept.first().map(|line| line.item_id))
}

/// The line before or after `current` among those kept, across chapters, stopping at either end (J and K).
#[must_use]
pub fn step(kept: &[LineView], current: Option<i64>, forward: bool) -> Option<i64> {
    let at = kept.iter().position(|line| Some(line.item_id) == current)?;
    let next = if forward {
        at.checked_add(1)
    } else {
        at.checked_sub(1)
    }?;
    kept.get(next).map(|line| line.item_id)
}

/// The next line still to fill in after `current`, in the sheet's order, from the top again past the last;
/// `None` once every line has its answer.
#[must_use]
pub fn next_to_fill(lines: &[LineView], current: Option<i64>) -> Option<i64> {
    let at = current
        .and_then(|item| lines.iter().position(|line| line.item_id == item))
        .map_or(0, |at| at + 1);
    lines
        .iter()
        .skip(at)
        .chain(lines.iter().take(at))
        .find(|line| still_to_fill(line) && Some(line.item_id) != current)
        .map(|line| line.item_id)
}

/// Still to fill in, as the contacts count it and the weekly reminder lists it: no answer yet, or a carried one
/// waiting for its confirmation. A line kept back only for a proof or a comment has its answer.
#[must_use]
pub fn still_to_fill(line: &LineView) -> bool {
    line.problems.iter().any(|p| {
        matches!(
            p,
            LineProblem::Unanswered | LineProblem::AwaitingConfirmation
        )
    })
}

/// The lines the filter keeps. A line belongs to the profiles the server split its contact cell into
/// (`profiles`) — never to a split made here, which would disagree with the reminders on `PO / BA`, on `Arch`
/// against `ARCH` and on `AUTO`. A line naming no profile is kept only while no profile is chosen.
#[must_use]
pub fn filter_lines(lines: &[LineView], filter: &LineFilter) -> Vec<LineView> {
    lines
        .iter()
        .filter(|line| {
            (filter.profiles.is_empty()
                || line.profiles.iter().any(|p| filter.profiles.contains(p)))
                && (!filter.to_fill || still_to_fill(line))
                && (!filter.proof || owes_proof(line))
                && (!filter.contradicted
                    || line
                        .problems
                        .contains(&LineProblem::MeasurementContradicted))
        })
        .cloned()
        .collect()
}

/// The lines measured otherwise now than at the submission: a sign-off would be refused for them.
#[must_use]
pub fn changed_since_submission(measurements: &MeasurementsView) -> Vec<i64> {
    if !measurements.live || !measurements.status.is(ChecklistStatus::Submitted) {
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
    /// The model's suggestion it is written from (decision 0051): the answer is still the person's.
    pub suggestion: Option<i64>,
}

impl AnswerDraft {
    /// The answer chosen on the line's card itself, nothing typed yet. A "yes" has no [`Self::problem`] and
    /// is sent as it is; a "no" or a "not applicable" still owes its reason, so the form opens on it.
    #[must_use]
    pub const fn direct(item: i64, value: ChecklistAnswer) -> Self {
        Self {
            item,
            value: Some(value),
            comment: String::new(),
            resting: None,
            suggestion: None,
        }
    }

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
            suggestion_id: self.suggestion,
        }
    }
}

/// What a person may do on one line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineAct {
    Answer,
    /// The answer chosen on the card of an unanswered line, without opening the form first.
    AnswerNow(ChecklistAnswer),
    Confirm,
    AddEvidence,
    Withdraw(i64),
    Download {
        evidence: i64,
        name: String,
    },
    History,
}

/// What a line's measurement says, beside its answer — a pure component. `lapsed`: the answer is
/// Vectispire's and its measurement has no data now (`Reconciliation::lapsed`), so it reads "measured
/// before", never "declared".
#[component]
pub fn MeasurementBox(
    lang: Lang,
    position: i64,
    measured: MeasuredLineView,
    live: bool,
    answerable: bool,
    busy: bool,
    #[props(default)] lapsed: bool,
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
            p { class: if lapsed { "reconciliation lapsed" } else { "reconciliation" },
                {if lapsed { Words::PReconciliationMeasuredBefore.get(l).to_owned() } else { reconciliation_words(l, &measured.reconciliation) }} }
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
    #[props(default)] offers_not_applicable: bool,
    /// The last write the server accepted was on this line.
    #[props(default)]
    saved: bool,
    on_act: EventHandler<LineAct>,
    on_measured: EventHandler<Resting>,
    children: Element,
) -> Element {
    let l = lang;
    let position = line.position.to_string();
    let mut direct = vec![ChecklistAnswer::Yes, ChecklistAnswer::No];
    if offers_not_applicable {
        direct.push(ChecklistAnswer::NotApplicable);
    }
    let awaiting = line.problems.contains(&LineProblem::AwaitingConfirmation);
    let kind = EvidenceKind::from_wire(&line.evidence_kind).unwrap_or(EvidenceKind::None);
    let marked = !refused.is_empty() || conflict.is_some();
    // Decided by the domain from the server's reconciliation and the answer's author: the server's word is
    // right for the data, this is how it reads beside "measured by Vectispire".
    let lapsed = measured
        .as_ref()
        .and_then(|m| Reconciliation::from_wire(&m.reconciliation))
        .zip(line.answer.as_ref())
        .is_some_and(|(reconciled, given)| reconciled.lapsed(&given.answered_by_kind));
    rsx! {
        article { class: if marked { "line refused" } else if awaiting { "line awaiting" } else { "line" },
            "data-line": "{line.position}",
            div { class: "line-head",
                p { class: "line-asked",
                    small { {fill(Words::PLinePosition.get(l), &[("position", &position)])} }
                    // Whom the line is asked of, by the server's split of the contact cell — the one the filter
                    // above and the reminders use. A cell naming no profile (`AUTO`) is shown as written.
                    for profile in line.profiles.clone() {
                        span { key: "{profile}", class: "tag asked", {fill(Words::PAskedOf.get(l), &[("who", &profile)])} }
                    }
                    if line.profiles.is_empty() && !line.contact.is_empty() {
                        " " span { class: "muted", {Words::PLabelContact.get(l)} " {line.contact}" }
                    }
                }
                p { class: "line-question", strong { "{line.control}" } }
                if !line.kpi.is_empty() { p { class: "line-judged muted", {Words::PLabelJudgedOn.get(l)} " {line.kpi}" } }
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
                        ("answer", &conflict.answer.as_deref().map(|a| answer_words(l, &Lenient::read(a), &words)).unwrap_or_else(|| Words::PUnansweredValue.get(l).to_owned())),
                        ("outcome", &outcome_words(l, &conflict.outcome)),
                    ])}
                    if let Some(was) = &conflict.submitted_outcome { " · " {fill(Words::PMeasuredConflictWas.get(l), &[("outcome", &outcome_words(l, was))])} }
                }
            }
            if let Some(measured) = measured {
                // Answered as measured only while the line is unanswered: an answer given stands until a person
                // changes it.
                MeasurementBox { lang: l, position: line.position, measured, live, answerable: editable && line.answer.is_none(), busy, lapsed,
                    on_answer: move |chosen| on_measured.call(chosen) }
            }
            div { class: "answer",
                strong { {Words::PLabelAnswer.get(l)} } " "
                if let Some(given) = &line.answer {
                    strong { {answer_words(l, &given.value, &words)} }
                    if lapsed {
                        // Measured by Vectispire on the day it was recorded, and on no later one.
                        " " span { class: "tag lapsed", {fill(Words::PAutomaticTagLapsed.get(l), &[("at", &day(given.answered_at))])} }
                    } else if given.answered_by_kind.is(AnswerAuthor::System) {
                        " " span { class: "tag", {Words::PAutomaticTag.get(l)} }
                    }
                    " · " {fill(Words::PAnsweredBy.get(l), &[
                        ("who", if given.answered_by_kind.is(AnswerAuthor::System) { Words::PSystemAuthor.get(l) } else { given.answered_by.as_str() }),
                        ("at", &minute(given.answered_at)),
                    ])}
                    if let (Some(by), Some(at)) = (&given.carried_by, given.carried_at) {
                        " · " {fill(Words::PCarriedBy.get(l), &[("who", by), ("at", &minute(at))])}
                    }
                    if let Some(comment) = &given.comment { p { class: "comment", strong { {Words::PLabelComment.get(l)} } " {comment}" } }
                } else {
                    span { class: "muted", {Words::PUnansweredValue.get(l)} }
                }
                if saved { " " span { class: "tag saved", role: "status", {Words::PSavedTag.get(l)} } }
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
                    if line.answer.is_some() {
                        button { r#type: "button", disabled: busy,
                            aria_label: fill(Words::PAriaAnswer.get(l), &[("position", &position)]),
                            onclick: move |_| on_act.call(LineAct::Answer),
                            {Words::PChangeAnswerBtn.get(l)} }
                    } else {
                        // An unanswered line is answered on its card: one click less on every line of a
                        // checklist of several hundred. Changing an answer given stays behind its own button.
                        for value in direct {
                            button { key: "{value.wire_name()}", r#type: "button", class: "answer-now", disabled: busy,
                                aria_label: fill(Words::PAriaAnswerNow.get(l), &[("answer", &answer_words(l, &value.into(), &words)), ("position", &position)]),
                                onclick: move |_| on_act.call(LineAct::AnswerNow(value)),
                                {answer_words(l, &value.into(), &words)} }
                        }
                    }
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
                        if answer.answered_by_kind.is(AnswerAuthor::System) { " · " {Words::PHistoryAutomatic.get(l)} }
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

/// A chapter's bar: its name, and how many of its lines have their answer — as a figure and as a bar, so a
/// folded chapter still says where it stands. A pure component.
#[component]
pub fn ChapterSummary(lang: Lang, name: String, done: usize, total: usize) -> Element {
    let l = lang;
    let said = fill(
        Words::PAriaChapterProgress.get(l),
        &[("done", &done.to_string()), ("total", &total.to_string())],
    );
    rsx! {
        span { class: "chapter-name", {if name.is_empty() { Words::PNoDomain.get(l).to_owned() } else { name }} }
        progress { class: "chapter-progress", max: "{total}", value: "{done}", aria_label: said }
        span { class: "chapter-count", "{done} / {total}" }
    }
}

/// Above the lines: one chip a shortcut, each with the count it would show — the work left, the reader's own
/// lines (only when a profile is linked to them), the proofs owed, the answers contradicted, everything —;
/// "Asked of a profile" narrows to chosen profiles; the bar says how many it shows of how many, so a filtered
/// page cannot pass for a finished one — a pure component.
#[component]
pub fn LineFilterBar(
    lang: Lang,
    lines: Vec<LineView>,
    contacts: Option<ContactsView>,
    filter: LineFilter,
    on_change: EventHandler<LineFilter>,
) -> Element {
    let l = lang;
    if lines.is_empty() {
        return rsx! {};
    }
    let options = profile_options(&lines, contacts.as_ref());
    let mine = my_profiles(&lines, contacts.as_ref());
    let shown = filter_lines(&lines, &filter).len();
    let total = lines.len();
    let mut shortcuts = vec![Shortcut::ToFill];
    if !mine.is_empty() {
        shortcuts.push(Shortcut::Mine);
    }
    shortcuts.extend([
        Shortcut::AwaitingProof,
        Shortcut::Contradicted,
        Shortcut::All,
    ]);
    rsx! {
        div { class: "line-filter",
            div { class: "line-chips", role: "group", aria_label: Words::PChipsLabel.get(l),
                for shortcut in shortcuts {
                    {
                        let wanted = shortcut.filter(&mine);
                        let count = filter_lines(&lines, &wanted).len();
                        let pressed = wanted == filter;
                        rsx! {
                            button { key: "{shortcut:?}", r#type: "button", class: "chip",
                                aria_pressed: if pressed { "true" } else { "false" },
                                onclick: move |_| on_change.call(wanted.clone()),
                                {shortcut.words().get(l)} " " span { class: "chip-count", "{count}" } }
                        }
                    }
                }
            }
            if !options.is_empty() {
                details { class: "filter-profiles", open: !filter.profiles.is_empty() && filter.profiles != mine,
                    summary { {Words::PFilterProfilesMore.get(l)} }
                    fieldset {
                        legend { {Words::PFilterProfiles.get(l)} }
                        for (key, label) in options {
                            label { key: "{key}",
                                input { r#type: "checkbox", checked: filter.profiles.contains(&key),
                                    onchange: {
                                        let (key, filter) = (key.clone(), filter.clone());
                                        move |e: FormEvent| {
                                            let mut next = filter.clone();
                                            next.profiles.retain(|p| *p != key);
                                            if e.checked() { next.profiles.push(key.clone()); }
                                            on_change.call(next);
                                        }
                                    } }
                                " {label}"
                            }
                        }
                        if filter.profiles.is_empty() { p { class: "muted", {Words::PFilterProfilesAll.get(l)} } }
                    }
                }
            }
            if filter.active() {
                span { class: "muted filter-count", role: "status",
                    {fill(Words::PFilterCount.get(l), &[("shown", &shown.to_string()), ("total", &total.to_string())])} }
                " "
                button { r#type: "button", class: "link-button filter-clear", onclick: move |_| on_change.call(LineFilter::default()),
                    {Words::PFilterClear.get(l)} }
            }
        }
        if filter.active() && shown == 0 {
            p { class: "muted filter-none", {Words::PFilterNone.get(l)} }
        }
    }
}

/// How a row reads at a glance: its mark's class and glyph, and the word of its tag — the work it still asks
/// for when it asks for any, else its answer.
#[must_use]
pub fn row_state(
    lang: Lang,
    line: &LineView,
    words: &AnswerWordsView,
) -> (&'static str, &'static str, String) {
    let l = lang;
    let has = |p: LineProblem| line.problems.contains(&p);
    if has(LineProblem::Unanswered) {
        return ("todo", "\u{25CB}", Words::PChipToFill.get(l).to_owned());
    }
    if has(LineProblem::AwaitingConfirmation) {
        return ("warn", "\u{25D0}", Words::FAwaiting.get(l).to_owned());
    }
    if has(LineProblem::MeasurementContradicted) {
        return (
            "bad",
            "\u{25B2}",
            problem_words(LineProblem::MeasurementContradicted)
                .get(l)
                .to_owned(),
        );
    }
    if let Some(problem) = line.problems.first() {
        return (
            "warn",
            "\u{25B2}",
            problem_words(*problem).get(l).to_owned(),
        );
    }
    let Some(given) = &line.answer else {
        return ("todo", "\u{25CB}", Words::PChipToFill.get(l).to_owned());
    };
    let said = answer_words(l, &given.value, words);
    match given.value.known() {
        Some(ChecklistAnswer::Yes) => ("ok", "\u{25CF}", said),
        Some(ChecklistAnswer::No) => ("bad", "\u{25CF}", said),
        _ => ("na", "\u{2013}", said),
    }
}

/// One line as a row of the centre column: its mark, its question, its tag. Chosen, it is the one the detail
/// shows; `focus` moves the keyboard to it when J or K chose it — a pure component.
#[component]
pub fn LineRow(
    lang: Lang,
    line: LineView,
    words: AnswerWordsView,
    chosen: bool,
    #[props(default)] saved: bool,
    #[props(default)] focus: bool,
    on_choose: EventHandler<i64>,
) -> Element {
    let l = lang;
    let (state, glyph, tag) = row_state(l, &line, &words);
    let item = line.item_id;
    rsx! {
        button { r#type: "button", class: if chosen { "line-row chosen" } else { "line-row" },
            "data-line": "{line.position}", aria_current: if chosen { "true" } else { "false" },
            onmounted: move |mounted: Event<MountedData>| async move {
                if focus {
                    // Best effort: a renderer without focus (the tests' SSR) leaves it where it was.
                    let _ = mounted.set_focus(true).await;
                }
            },
            onclick: move |_| on_choose.call(item),
            span { class: "row-mark {state}", aria_hidden: "true", "{glyph}" }
            span { class: "row-question", "{line.control}" }
            span { class: "tag row-tag {state}", "{tag}" }
            if saved { span { class: "tag saved", role: "status", {Words::PSavedTag.get(l)} } }
        }
    }
}

/// How the measurements were read: live, frozen at the sign-off, or as stored — a pure component.
#[component]
pub fn MeasurementsLine(lang: Lang, measured: MeasurementsView) -> Element {
    let l = lang;
    if measured.live {
        let at = measured.computed_at.map(minute).unwrap_or_default();
        return rsx! { p { class: "muted", {fill(Words::PMeasurementsLive.get(l), &[("at", &at)])} } };
    }
    if measured.status.is(ChecklistStatus::SignedOff) {
        return rsx! { p { class: "muted", {Words::PMeasurementsFrozen.get(l)} } };
    }
    rsx! { p { class: "muted", {Words::PMeasurementsStored.get(l)} } }
}

/// The lines, grouped as the template groups them: three zones — the chapters, the rows of the one shown, the
/// line chosen in full —, under the measurements' tools and the filter.
///
/// Was one component of 465 lines (RC 1 review, A-13); the tools above the zones (`LinesTools`), the chapters
/// (`ChapterNav`), the rows (`ChapterRows`) and the line in full with every act on it (`LineDetail`) are now
/// each their own, this one keeping the navigation they share.
#[component]
pub(super) fn ChecklistLines(checklist: ChecklistView, is_latest: bool) -> Element {
    let l = use_lang()();
    let desk = use_context::<Desk>();
    let writes = use_session()().is_some_and(|s| s.can_fill_checklists());
    let status = checklist.checklist.status.known();
    let editable = writes && is_latest && status == Some(ChecklistStatus::Draft);
    let mut open = desk.open;

    // The filter narrows the rows and hides the chapters it empties; the header above still counts every line.
    let mut filter = desk.filter;
    let (mut chosen, mut keyed) = (desk.line, desk.keyed);
    let kept = filter_lines(&checklist.lines, &filter());
    let current = shown_line(&kept, chosen());
    let chapters = by_domain(&checklist.lines);
    let holds = |objectives: &Objectives, item: Option<i64>| {
        objectives
            .iter()
            .any(|(_, lines)| lines.iter().any(|line| Some(line.item_id) == item))
    };
    let at = chapters
        .iter()
        .position(|(_, objectives)| holds(objectives, current));
    let detail = current.and_then(|item| {
        checklist
            .lines
            .iter()
            .find(|line| line.item_id == item)
            .cloned()
    });
    // A copy of each signal: the closure stays `Fn`, as every row and chapter holds one. A row chosen here is
    // drawn anew (its key carries the choice), which drops the focus the click gave it: the focus is handed
    // to the new row, so J and K go on from it.
    let choose = move |item: i64| {
        let (mut keyed, mut chosen, mut open) = (keyed, chosen, open);
        keyed.set(true);
        chosen.set(Some(item));
        open.set(None);
    };
    let on_keys = {
        let kept = kept.clone();
        move |event: KeyboardEvent| {
            let forward = match event.key() {
                Key::ArrowDown => true,
                Key::ArrowUp => false,
                Key::Character(c) if c.eq_ignore_ascii_case("j") => true,
                Key::Character(c) if c.eq_ignore_ascii_case("k") => false,
                _ => return,
            };
            if let Some(next) = step(&kept, current, forward) {
                event.prevent_default();
                keyed.set(true);
                chosen.set(Some(next));
                open.set(None);
            }
        }
    };
    rsx! {
        section { class: "lines",
            LinesTools { checklist: checklist.clone(), editable }
            LineFilterBar { lang: l, lines: checklist.lines.clone(), contacts: desk.contacts.loaded(), filter: filter(),
                on_change: move |next| { filter.set(next); open.set(None); } }
            div { class: "checklist-zones",
                ChapterNav { lang: l, chapters: chapters.clone(), kept: kept.clone(), at, on_choose: choose }
                div { class: "card rows", onkeydown: on_keys,
                    if let Some(index) = at {
                        ChapterRows { lang: l, chapter: chapters[index].clone(), kept: kept.clone(), current,
                            words: checklist.answer_words.clone(), written: (desk.written)(), keyed: keyed(), on_choose: choose }
                    }
                }
                if let Some(line) = detail {
                    {
                        let item = line.item_id;
                        let (domain, objectives) = at.map(|index| chapters[index].clone()).unwrap_or_default();
                        let in_chapter: Vec<i64> = objectives.iter().flat_map(|(_, lines)| lines.iter().map(|line| line.item_id)).collect();
                        let n = in_chapter.iter().position(|i| *i == item).map_or(0, |p| p + 1);
                        let name = if domain.is_empty() { Words::PNoDomain.get(l).to_owned() } else { domain };
                        let place = fill(Words::PLineOf.get(l), &[("chapter", &name), ("n", &n.to_string()), ("total", &in_chapter.len().to_string())]);
                        rsx! { LineDetail { key: "{item}", checklist: checklist.clone(), line, place, editable } }
                    }
                }
            }
        }
    }
}

/// How the measurements were read, and the one act that answers every measured line as measured — with what
/// it did, and what it left alone, said once it is done.
#[component]
fn LinesTools(checklist: ChecklistView, editable: bool) -> Element {
    let l = use_lang()();
    let desk = use_context::<Desk>();
    let api = use_context::<Api>();
    let mut as_measured = use_signal(|| None::<AsMeasuredView>);
    let (id, revision, edition) = (
        desk.id,
        checklist.checklist.revision,
        checklist.checklist.edition,
    );
    let busy = (desk.busy)();
    let measured_view = desk.measurements.loaded();
    let live = measured_view.as_ref().is_some_and(|m| m.live);
    let unanswered_measured = measured_view.as_ref().is_some_and(|m| {
        m.lines
            .iter()
            .any(|line| line.answer.is_none() && line.measurement.is_some())
    });
    let answer_measured_all = {
        let api = api.clone();
        let measured = measured_view.clone();
        move |_| {
            let Some(measured) = measured.clone() else {
                return;
            };
            let api = api.clone();
            let token = desk.token();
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
            let request = AsMeasuredRequest {
                edition: Some(edition),
                lines: Some(lines),
            };
            desk.send(
                async move {
                    match api.answer_as_measured(&token, id, revision, &request).await {
                        Ok(done) => {
                            let checklist = done.checklist.clone();
                            as_measured.set(Some(done));
                            (Ok(checklist), None)
                        }
                        Err(refused) => (Err(refused), None),
                    }
                },
                None,
            );
        }
    };

    rsx! {
        div { class: "lines-tools",
            {Loaded::asked(l, desk.measurements)
                .pending(rsx! { p { class: "muted", {Words::PMeasurementsLoading.get(l)} } })
                .show(|measured| rsx! { MeasurementsLine { lang: l, measured: measured.clone() } })}
            if editable && live && unanswered_measured {
                button { r#type: "button", class: "secondary", disabled: busy, onclick: answer_measured_all, {Words::PAsMeasuredBtn.get(l)} }
                p { class: "muted", {Words::PAsMeasuredHint.get(l)} }
            }
        }
        if let Some(done) = as_measured() {
            AsMeasuredSummary { lang: l, done, on_dismiss: move |()| as_measured.set(None) }
        }
    }
}

/// The chapters, each with its progress, the one shown marked; a chapter the filter empties is not offered.
#[component]
fn ChapterNav(
    lang: Lang,
    chapters: Vec<(String, Objectives)>,
    kept: Vec<LineView>,
    at: Option<usize>,
    on_choose: EventHandler<i64>,
) -> Element {
    let l = lang;
    let kept_of = |objectives: &Objectives| -> Vec<LineView> {
        objectives
            .iter()
            .flat_map(|(_, lines)| lines.iter())
            .filter(|line| kept.iter().any(|k| k.item_id == line.item_id))
            .cloned()
            .collect()
    };
    rsx! {
        nav { class: "card chapters", aria_label: Words::PChaptersLabel.get(l),
            for (index, (domain, objectives)) in chapters.iter().cloned().enumerate() {
                {
                    let shown = kept_of(&objectives);
                    let (done, total) = chapter_progress(&objectives);
                    let first = shown_line(&shown, None);
                    rsx! {
                        if !shown.is_empty() {
                            button { key: "{index}-{domain}", r#type: "button",
                                class: if at == Some(index) { "chapter chosen" } else { "chapter" },
                                aria_current: if at == Some(index) { "true" } else { "false" },
                                onclick: move |_| if let Some(first) = first { on_choose.call(first) },
                                ChapterSummary { lang: l, name: domain.clone(), done, total } }
                        }
                    }
                }
            }
        }
    }
}

/// The rows of the chapter shown, by objective, as the filter keeps them; the current one marked, and given
/// the focus when the reader moved to it in the lines.
#[component]
#[allow(clippy::too_many_arguments)]
fn ChapterRows(
    lang: Lang,
    chapter: (String, Objectives),
    kept: Vec<LineView>,
    current: Option<i64>,
    words: AnswerWordsView,
    written: Option<i64>,
    keyed: bool,
    on_choose: EventHandler<i64>,
) -> Element {
    let l = lang;
    let (domain, objectives) = chapter;
    let name = if domain.is_empty() {
        Words::PNoDomain.get(l).to_owned()
    } else {
        domain
    };
    rsx! {
        div { role: "list", aria_label: fill(Words::PRowsLabel.get(l), &[("chapter", &name)]),
            for (objective, lines) in objectives {
                {
                    let rows: Vec<LineView> = lines.into_iter().filter(|line| kept.iter().any(|k| k.item_id == line.item_id)).collect();
                    rsx! {
                        if !rows.is_empty() {
                            h5 { key: "{objective}", {if objective.is_empty() { Words::PNoObjective.get(l).to_owned() } else { objective.clone() }} }
                            for line in rows {
                                {
                                    let item = line.item_id;
                                    let is_chosen = current == Some(item);
                                    rsx! {
                                        div { key: "{item}-{is_chosen}", role: "listitem",
                                            LineRow { lang: l, line, words: words.clone(), chosen: is_chosen, saved: written == Some(item),
                                                focus: is_chosen && keyed, on_choose: move |item| on_choose.call(item) }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The line chosen, in full: its card, its refusal, a model's suggestion, and the form open on it — an answer,
/// a proof, its history. Owns every act on the line, and the history asked.
#[component]
fn LineDetail(checklist: ChecklistView, line: LineView, place: String, editable: bool) -> Element {
    let l = use_lang()();
    let desk = use_context::<Desk>();
    let api = use_context::<Api>();
    let mut open = desk.open;
    let history = use_api_when(move |api, token| {
        let wanted = match (desk.open)() {
            Some(Open::History(item)) => desk.revision().map(|r| (r, item)),
            _ => None,
        };
        wanted.map(|(revision, item)| async move {
            api.line_history(&token, desk.id, revision, item).await
        })
    });
    let (id, revision, edition) = (
        desk.id,
        checklist.checklist.revision,
        checklist.checklist.edition,
    );
    let item = line.item_id;
    let busy = (desk.busy)();
    let measured_view = desk.measurements.loaded();
    let measured = measured_view
        .as_ref()
        .and_then(|m| m.lines.iter().find(|m| m.item_id == item).cloned());
    let live = measured_view.as_ref().is_some_and(|m| m.live);
    let explained = explain(l, (desk.refusal)(), &checklist.authors);
    let suggestion: Option<LineSuggestion> = desk
        .suggestions
        .loaded()
        .and_then(|v| v.lines.into_iter().find(|s| s.item_id == item));
    let refused: Vec<LineProblem> = explained
        .as_ref()
        .and_then(|e| {
            e.refused
                .incomplete
                .iter()
                .find(|line| line.item_id == item)
        })
        .map(|line| line.problems.clone())
        .unwrap_or_default();
    let conflict: Option<MeasuredLine> = explained.as_ref().and_then(|e| {
        e.refused
            .measured
            .iter()
            .find(|line| line.item_id == item)
            .cloned()
    });
    let line_refusal = explained
        .as_ref()
        .filter(|e| e.item == Some(item))
        .map(|e| (e.text.clone(), e.reload));
    let written = (desk.written)();
    let words = checklist.answer_words.clone();

    let answer = {
        let api = api.clone();
        move |draft: AnswerDraft| {
            let api = api.clone();
            let token = desk.token();
            let item = draft.item;
            desk.send(
                async move {
                    let result = api
                        .answer_line(&token, id, revision, item, &draft.request(edition))
                        .await;
                    (result, None)
                },
                Some(item),
            );
        }
    };

    let line_act = {
        let api = api.clone();
        let lines = checklist.lines.clone();
        let answer = answer.clone();
        move |item: i64, act: LineAct| {
            // A copy: the closure stays `Fn`, as every line's card holds one.
            let mut open = open;
            let api = api.clone();
            let token = desk.token();
            match act {
                LineAct::Answer => {
                    let line = lines.iter().find(|line| line.item_id == item);
                    open.set(Some(Open::Answer(AnswerDraft {
                        item,
                        value: line
                            .and_then(|line| line.answer.as_ref())
                            .and_then(|a| a.value.known()),
                        comment: line
                            .and_then(|line| line.answer.as_ref())
                            .and_then(|a| a.comment.clone())
                            .unwrap_or_default(),
                        resting: None,
                        suggestion: None,
                    })));
                }
                LineAct::AnswerNow(value) => {
                    let draft = AnswerDraft::direct(item, value);
                    if draft.problem().is_none() {
                        answer(draft);
                    } else {
                        open.set(Some(Open::Answer(draft)));
                    }
                }
                LineAct::AddEvidence => open.set(Some(Open::Proof(item))),
                LineAct::History => open.set(if open() == Some(Open::History(item)) {
                    None
                } else {
                    Some(Open::History(item))
                }),
                LineAct::Download { evidence, name } => {
                    desk.download(&api, Some(evidence), revision, name);
                }
                LineAct::Confirm => desk.send(
                    async move {
                        (
                            api.confirm_line(&token, id, revision, item, edition).await,
                            None,
                        )
                    },
                    Some(item),
                ),
                LineAct::Withdraw(evidence) => desk.send(
                    async move {
                        let result = api
                            .withdraw_evidence(&token, id, revision, evidence, edition)
                            .await;
                        (result, None)
                    },
                    Some(item),
                ),
            }
        }
    };

    // A model's suggestion: answered as suggested in one act, written from in the answer form, or dismissed.
    let on_suggestion = {
        let answer = answer.clone();
        let api = api.clone();
        move |suggestion: LineSuggestion, act: SuggestionAct| {
            let mut open = open;
            let value = suggestion.value.known().and_then(|v| v.answer());
            let draft = AnswerDraft {
                item: suggestion.item_id,
                value,
                comment: suggestion.rationale.clone(),
                resting: None,
                suggestion: Some(suggestion.id),
            };
            match act {
                SuggestionAct::Accept => answer(draft),
                SuggestionAct::Edit => open.set(Some(Open::Answer(draft))),
                SuggestionAct::Dismiss => {
                    let api = api.clone();
                    let token = desk.token();
                    let (mut suggestions, mut refusal) = (desk.suggestions, desk.refusal);
                    spawn(async move {
                        match api
                            .dismiss_suggestion(&token, id, revision, suggestion.id)
                            .await
                        {
                            Ok(_) => suggestions.restart(),
                            Err(refused) => refusal.set(Some((*refused, Some(suggestion.item_id)))),
                        }
                    });
                }
            }
        }
    };

    // The one click a measured line offers: met, a yes resting on the evidence read, sent at once; not met,
    // a "no" with its comment to write, resting on it too.
    let on_measured = {
        let answer = answer.clone();
        move |item: i64, resting: Resting| {
            let mut open = open;
            let value = resting.offered;
            let draft = AnswerDraft {
                item,
                value: Some(value),
                comment: String::new(),
                resting: Some(resting),
                suggestion: None,
            };
            if value == ChecklistAnswer::Yes {
                answer(draft);
            } else {
                open.set(Some(Open::Answer(draft)));
            }
        }
    };

    let save_proof = {
        let api = api.clone();
        move |item: i64, proof: Proof| {
            let api = api.clone();
            let token = desk.token();
            desk.send(
                async move {
                    let result = match proof {
                        Proof::Link { address, day } => {
                            let request = LinkRequest {
                                link: Some(address),
                                performed_on: Some(day),
                                edition: Some(edition),
                            };
                            api.attach_link(&token, id, revision, item, &request).await
                        }
                        Proof::File { file, day } => {
                            let query = FileQuery {
                                name: Some(file.name.clone()),
                                performed_on: Some(day),
                                edition: Some(edition),
                            };
                            api.attach_file(&token, id, revision, item, &query, file)
                                .await
                        }
                    };
                    (result, None)
                },
                Some(item),
            );
        }
    };

    let form = match open() {
        Some(Open::Answer(draft)) if draft.item == item => rsx! {
            AnswerForm { key: "{item}", lang: l, draft, words: words.clone(), offers_not_applicable: checklist.offers_not_applicable,
                automatic: line.answer.as_ref().is_some_and(|a| a.answered_by_kind.is(AnswerAuthor::System)),
                busy, on_save: answer.clone(), on_cancel: move |()| open.set(None) }
        },
        Some(Open::Proof(at)) if at == item => {
            let save_proof = save_proof.clone();
            rsx! {
                ProofForm { key: "{item}", lang: l, item, file_asked: EvidenceKind::from_wire(&line.evidence_kind) == Some(EvidenceKind::File), busy,
                    on_save: move |proof| save_proof(item, proof), on_cancel: move |()| open.set(None) }
            }
        }
        Some(Open::History(at)) if at == item => Loaded::asked(l, history).show(
            |found| rsx! { HistoryView { lang: l, history: found.clone(), words: words.clone() } },
        ),
        _ => rsx! {},
    };
    rsx! {
        div { class: "card line-detail",
            p { class: "line-where muted", "{place}" }
            LineCard { lang: l, line: line.clone(), words: words.clone(), measured, live, editable, busy,
                refused, conflict,
                offers_not_applicable: checklist.offers_not_applicable, saved: written == Some(item),
                on_act: move |act| line_act(item, act), on_measured: move |chosen| on_measured(item, chosen),
                if let Some((text, reload)) = line_refusal {
                    div { class: "error", role: "alert", p { "{text}" }
                        if reload { button { r#type: "button", onclick: move |_| desk.reread(), {Words::PReloadBtn.get(l)} } } }
                }
                if let Some(suggestion) = suggestion {
                    SuggestionCard { lang: l, suggestion: suggestion.clone(), editable, busy,
                        on_act: move |act| on_suggestion(suggestion.clone(), act) }
                }
                {form}
            }
            p { class: "line-keys muted", {Words::PKeysHint.get(l)} }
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
                        {answer_words(l, &value.into(), &words)} }
                }
            }
            if automatic { p { class: "muted", {Words::PTakeoverHint.get(l)} } }
            if current.suggestion.is_some() { p { class: "muted", {Words::SFromSuggestion.get(l)} } }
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
