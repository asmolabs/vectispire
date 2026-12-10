//! What a project checklist's routes decide, without reading anything: who may sign a revision off, which
//! transition a revision allows, which lines a judgement keeps, what the one-act answer leaves alone, and the
//! sentence of each refusal. The server's application layer (`vectispire_server::checklists::service`) reads
//! the rows, asks these, and writes; each decision is tested here, with no database and no HTTP.

use super::answers::{
    self, AnswerFacts, ChecklistAnswer, ChecklistStatus, LineProblem, MeasurementOutcome,
};
use super::measurement::NoDataReason;
use super::requests::LeftAlone;
use super::revision::{self, Author};
use super::views::{
    AnswerRow, ChecklistRow, EvidenceRow, ItemRow, MeasurementRow, current_answers,
};
use super::{Cause, Conflict, IncompleteLine, Invalid, MeasuredLine, Members, Refusal};
use crate::role::Role;
use std::collections::BTreeMap;

// ------------------------------------------------------------------------------------------ path numbers

/// A revision's number as a path names it: an `int`, as Java's path variable reads it.
///
/// # Errors
/// [`Invalid`] naming the first forty characters of what was sent.
pub fn revision_number(raw: &str) -> Result<i64, Invalid> {
    raw.parse::<i32>().map(i64::from).map_err(|_| {
        Invalid(format!(
            "Invalid revision: \"{}\".",
            raw.chars().take(40).collect::<String>()
        ))
    })
}

/// A line's or a proof's id as a path names it.
///
/// # Errors
/// [`Invalid`] — `Invalid line id: "…".`, in the words every screen route uses.
pub fn path_id(raw: &str, what: &str) -> Result<i64, Invalid> {
    raw.parse().map_err(|_| {
        Invalid(format!(
            "Invalid {what} id: \"{}\".",
            raw.chars().take(40).collect::<String>()
        ))
    })
}

// ------------------------------------------------------------------------------------------ judgement

/// One line as a judgement keeps it: its id, its position and what keeps it from being submitted.
pub type Judged = (i64, u32, Vec<LineProblem>);

/// Each line's judgement, as a read, a submission and a sign-off make it, with the outcome of each line
/// measured for it — the one judgement, so that `readyToSubmit` cannot promise what the submission refuses.
#[must_use]
pub fn judged(
    items: &[ItemRow],
    answers_rows: &[AnswerRow],
    evidence: &[EvidenceRow],
    today: time::Date,
    measured: &BTreeMap<i64, MeasurementOutcome>,
) -> Vec<Judged> {
    let current = current_answers(answers_rows);
    items
        .iter()
        .map(|item| {
            let answer = current.get(&item.id).map(|a| AnswerFacts {
                value: ChecklistAnswer::from_wire(&a.value).unwrap_or(ChecklistAnswer::Yes),
                comment: a.comment.as_deref(),
                needs_confirmation: a.needs_confirmation,
            });
            let proofs: Vec<_> = evidence
                .iter()
                .filter(|e| e.item_id == item.id)
                .map(EvidenceRow::facts)
                .collect();
            (
                item.id,
                u32::try_from(item.position).unwrap_or(0),
                answers::problems(
                    item.evidence_kind(),
                    answer,
                    &proofs,
                    today,
                    measured.get(&item.id).copied(),
                ),
            )
        })
        .collect()
}

/// The lines a judgement found contradicted by their measurement — answered yes where it fails.
#[must_use]
pub fn contradicted_ids(judged: &[Judged]) -> Vec<i64> {
    judged
        .iter()
        .filter(|(_, _, problems)| problems.contains(&LineProblem::MeasurementContradicted))
        .map(|(id, _, _)| *id)
        .collect()
}

/// "; 3 measured lines: 2 pass, 1 no data" — nothing when no line is measured.
#[must_use]
pub fn tally(outcomes: &[MeasurementOutcome]) -> String {
    if outcomes.is_empty() {
        return String::new();
    }
    let mut counted: BTreeMap<MeasurementOutcome, usize> = BTreeMap::new();
    for outcome in outcomes {
        *counted.entry(*outcome).or_default() += 1;
    }
    format!(
        "; {} {}{}",
        outcomes.len(),
        if outcomes.len() == 1 {
            "measured line: "
        } else {
            "measured lines: "
        },
        counted
            .iter()
            .map(|(o, n)| format!("{n} {}", o.wire_name().replace('_', " ")))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

// ------------------------------------------------------------------------------------------ opening

/// Whether a checklist may be opened on `version` — the project's first, or a move of `latest` to another
/// version — given the edition the person read.
///
/// # Errors
/// [`Conflict`] `checklist-changed` when the project's checklist appeared or vanished since it was read, or
/// changed since the edition read; `checklist-same-version` when `latest` is already on it.
pub fn require_openable(
    latest: Option<&ChecklistRow>,
    seen: Option<i64>,
    version_id: i64,
    ordinal: i64,
    slug: &str,
) -> Result<(), Conflict> {
    match (latest, seen) {
        (None, Some(_)) => Err(Conflict::new(
            Cause::Changed,
            "The project has no checklist any more: read it again.",
        )),
        (Some(previous), None) => Err(Conflict::new(
            Cause::Changed,
            format!(
                "The project already has a checklist — revision {}, {}, opened since you read it. Read it again; moving it to another version names the edition you read.",
                previous.revision, previous.status
            ),
        )),
        (Some(previous), Some(seen)) => {
            revision::require_seen(previous, seen, "moving it to another version")?;
            if previous.template_version_id == version_id {
                return Err(Conflict::new(
                    Cause::SameVersion,
                    format!(
                        "Revision {} is already on version {ordinal} of \"{slug}\"{}",
                        previous.revision,
                        if previous.status == ChecklistStatus::SignedOff.wire_name() {
                            ": reopen it for a new revision on the same version."
                        } else {
                            "."
                        }
                    ),
                ));
            }
            Ok(())
        }
        (None, None) => Ok(()),
    }
}

/// A checklist opens on a published version only.
#[must_use]
pub fn version_not_published(ordinal: i64, slug: &str, status: &str) -> Conflict {
    Conflict::new(
        Cause::VersionNotPublished,
        format!(
            "Version {ordinal} of \"{slug}\" is {status}: a checklist opens on a published version."
        ),
    )
}

/// The renderability refusal of a version a checklist would open on, or move to.
#[must_use]
pub fn unrenderable_opening(ordinal: i64, slug: &str, moving: bool, refused: &str) -> String {
    format!(
        "Version {ordinal} of \"{slug}\" cannot be signed off: no sign-off could fill its workbook in, so a checklist {} it could never be signed. {refused} A published version's workbook never changes: the template's managers publish a corrected version, and the checklist {}",
        if moving { "moved to" } else { "opened on" },
        if moving {
            "moves to that one instead."
        } else {
            "opens on that one instead."
        }
    )
}

/// The opening's conditional statement matched nothing: somebody opened a revision, or changed the one it
/// followed, meanwhile.
#[must_use]
pub fn opened_meanwhile(latest: Option<&ChecklistRow>, next: i64) -> Conflict {
    Conflict::new(
        Cause::Changed,
        match latest {
            Some(l) if l.revision >= next => format!(
                "Somebody else opened revision {} of this project's checklist meanwhile. Read it again.",
                l.revision
            ),
            _ => format!(
                "Revision {} changed while this was being done — by somebody else. Read it again.",
                next - 1
            ),
        },
    )
}

/// Whether `signed` may be reopened: signed off, the project's newest, and as the person read it.
///
/// # Errors
/// [`Conflict`] `checklist-not-signed-off`, `checklist-not-latest` or `checklist-changed`, in that order.
pub fn require_reopenable(
    signed: &ChecklistRow,
    latest: Option<&ChecklistRow>,
    seen: i64,
) -> Result<(), Conflict> {
    if signed.status != ChecklistStatus::SignedOff.wire_name() {
        return Err(Conflict::new(
            Cause::NotSignedOff,
            format!(
                "Revision {} is {}: only a signed-off revision is reopened.",
                signed.revision, signed.status
            ),
        ));
    }
    if let Some(latest) = latest
        && latest.id != signed.id
    {
        return Err(Conflict::new(
            Cause::NotLatest,
            format!(
                "Revision {} has been followed by revision {}: act on that one.",
                signed.revision, latest.revision
            ),
        ));
    }
    revision::require_seen(signed, seen, "reopening it")
}

// ------------------------------------------------------------------------------------------ the one-act answer

/// Why the one-act answer leaves a measured line alone, `None` when it answers it yes: a line answered
/// meanwhile, one whose evidence is not the one read, one not shown passing, one that fails or has no data.
#[must_use]
pub fn left_alone(
    answered: bool,
    named: Option<&str>,
    digest: &str,
    outcome: MeasurementOutcome,
) -> Option<LeftAlone> {
    if answered {
        Some(LeftAlone::AlreadyAnswered)
    } else if named.is_some_and(|d| d != digest) {
        Some(LeftAlone::MeasurementChanged)
    } else {
        match outcome {
            MeasurementOutcome::Pass => named.is_none().then_some(LeftAlone::NotShown),
            MeasurementOutcome::Fail => Some(LeftAlone::NeedsComment),
            MeasurementOutcome::NoData => Some(LeftAlone::NoData),
        }
    }
}

// ------------------------------------------------------------------------------------------ submitting

/// A submission refused for the lines answered yes where their measurement fails.
#[must_use]
pub fn contradicted(revision: i64, lines: Vec<MeasuredLine>) -> Conflict {
    let named: Vec<String> = lines
        .iter()
        .map(|l| format!("line {}", l.position))
        .collect();
    Conflict::new(
        Cause::MeasurementContradicted,
        format!(
            "Revision {revision} cannot be submitted: {} {} answered yes where the measurement fails. Answer no with the reason, or settle the findings by triage.",
            named.join(", "),
            if lines.len() == 1 { "is" } else { "are" }
        ),
    )
    .with(Members::Measured(lines))
}

/// A submission refused for its incomplete lines.
#[must_use]
pub fn not_submittable(revision: i64, incomplete: Vec<IncompleteLine>) -> Conflict {
    revision::incomplete(
        format!(
            "Revision {revision} cannot be submitted: {}.",
            revision::in_words(&incomplete)
        ),
        incomplete,
    )
}

// ------------------------------------------------------------------------------------------ signing off

/// A sign-off refused: what the signer is told, and what the audit entry records after "sign-off refused, ".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignOffRefused {
    pub refusal: Refusal,
    pub audited: String,
}

/// An approver's decision, like a triage — decided on the role alone, before anything is read.
///
/// # Errors
/// [`Refusal::Forbidden`], in words that say why the role may not.
pub fn may_sign_off(role: Role) -> Result<(), Refusal> {
    if role.can_approve_triage() {
        return Ok(());
    }
    Err(Refusal::Forbidden(
        if role.governs_platform() {
            "Signing a checklist off is an approval, and the platform governor takes none: it decides the rules the others act under."
        } else {
            "Signing a checklist off is an approval, which this role may not give."
        }
        .to_owned(),
    ))
}

/// Four-eyes: with it on, a signer who wrote the revision is refused.
///
/// # Errors
/// [`SignOffRefused`] `checklist-four-eyes`.
pub fn require_another_signer(
    four_eyes: bool,
    signer: (i64, &str),
    authors: &[Author],
    revision: i64,
) -> Result<(), SignOffRefused> {
    if !four_eyes || !revision::wrote(signer.0, signer.1, authors) {
        return Ok(());
    }
    let names = revision::names(authors);
    Err(SignOffRefused {
        refusal: Conflict::new(
            Cause::FourEyes,
            format!(
                "Four-eyes approval: revision {revision} was written by {names}, so it is signed off by somebody else."
            ),
        )
        .into(),
        audited: format!("four-eyes is on and the signer is one of its authors ({names})."),
    })
}

/// What the audit entry says of a signer refused as not independent of the revision's authors.
#[must_use]
pub fn not_independent_audited(authors: &[Author]) -> String {
    format!(
        "four-eyes is on and the signer and one of its authors ({}) administered one another's account within the independence window.",
        revision::names(authors)
    )
}

/// A revision no longer complete since its submission: returned to its authors, not signed.
#[must_use]
pub fn lapsed(revision: i64, lapsed: Vec<IncompleteLine>) -> SignOffRefused {
    let words = revision::in_words(&lapsed);
    SignOffRefused {
        refusal: revision::incomplete(
            format!("Revision {revision} cannot be signed off: {words}. Return it to its authors."),
            lapsed,
        )
        .into(),
        audited: format!("no longer complete since its submission — {words}"),
    }
}

/// Whether a line's measurement now is the one stored with the submission: the outcome and the reason, not
/// the evidence's digest — a scan run since that finds the same is the same picture; and the rule's digest — a
/// measurement of another rule is another claim. A line the submission measured nothing of has changed.
#[must_use]
pub fn unchanged_since_submission(
    submitted: Option<&MeasurementRow>,
    outcome: MeasurementOutcome,
    reason: Option<NoDataReason>,
    rule_digest: &str,
) -> bool {
    submitted.is_some_and(|b| {
        b.outcome == outcome.wire_name()
            && b.reason.as_deref() == reason.map(|r| r.wire_name())
            && b.rule_digest == rule_digest
    })
}

/// A sign-off refused for the measured lines that changed since the submission.
#[must_use]
pub fn measurements_changed(revision: i64, changed: Vec<MeasuredLine>) -> SignOffRefused {
    let reason = |r: Option<&String>| r.map_or_else(String::new, |r| format!(" ({r})"));
    let lines = changed
        .iter()
        .map(|l| {
            format!(
                "line {} {}, now {}{}",
                l.position,
                l.submitted_outcome.as_ref().map_or_else(
                    || "measured nothing at the submission".to_owned(),
                    |o| format!("was {o}{}", reason(l.submitted_reason.as_ref()))
                ),
                l.outcome,
                reason(l.reason.as_ref())
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    SignOffRefused {
        refusal: Conflict::new(
            Cause::MeasurementChanged,
            format!(
                "Revision {revision} cannot be signed off: a measurement changed since its submission — {lines}. Return it to its authors."
            ),
        )
        .with(Members::Measured(changed))
        .into(),
        audited: format!("a measurement changed since the submission — {lines}"),
    }
}

/// The revision as the sign-off's transaction will leave it — the row its document is rendered from.
#[must_use]
pub fn as_signed_off(
    checklist: &ChecklistRow,
    signer: (i64, &str),
    four_eyes: bool,
    at: vectispire_kernel::instant::Instant,
) -> ChecklistRow {
    ChecklistRow {
        status: ChecklistStatus::SignedOff.wire_name().to_owned(),
        edition: checklist.edition + 1,
        signed_off_at: Some(at),
        signed_off_by: Some(signer.1.to_owned()),
        signed_off_by_id: Some(signer.0),
        sign_off_four_eyes: Some(four_eyes),
        ..checklist.clone()
    }
}

#[cfg(test)]
mod tests;
