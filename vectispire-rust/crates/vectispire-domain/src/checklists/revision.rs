//! A project checklist's revision rules — Java's `ProjectChecklistService`, the parts that decide:
//! what a new revision carries from the one it follows, who wrote a revision (four-eyes), what an edition
//! the person read allows, and the sentences of each refusal (decision 0032 §4, §5, §8).

use super::answers::{ChecklistAnswer, ChecklistStatus, LineProblem};
use super::pairing::{Change, pair};
use super::views::{AnswerRow, ChecklistRow, EvidenceRow, ItemRow, current_answers};
use super::{Cause, Conflict, IncompleteLine, Invalid, Members};
use std::collections::BTreeMap;
use vectispire_kernel::text::java_strip;

/// How many times a write reads again after another write came first, before answering 409.
pub const ATTEMPTS: usize = 3;

/// "Project not found." — the whole-project guard's one answer, for absent, hidden and partly seen.
pub const PROJECT_NOT_FOUND: &str = "Project not found.";

/// `"Project \"x\" has no checklist revision 3."`.
#[must_use]
pub fn no_revision(project: &str, revision: i64) -> String {
    format!("Project \"{project}\" has no checklist revision {revision}.")
}

#[must_use]
pub fn no_line(revision: i64, item: i64) -> String {
    format!("Checklist revision {revision} has no line {item}.")
}

#[must_use]
pub fn no_proof(revision: i64, evidence: i64) -> String {
    format!("Checklist revision {revision} has no proof {evidence}.")
}

/// The edition the person read, required of every write.
///
/// # Errors
/// [`Invalid`] without one.
pub fn require_edition(seen: Option<i64>) -> Result<i64, Invalid> {
    seen.ok_or_else(|| {
        Invalid::new(
            "State the edition you read — the checklist's \"edition\": a checklist is changed from what somebody has seen.",
        )
    })
}

/// A revision's transition: refused when anything changed since the edition read.
///
/// # Errors
/// [`Conflict`] `checklist-changed`.
pub fn require_seen(checklist: &ChecklistRow, seen: i64, doing: &str) -> Result<(), Conflict> {
    if checklist.edition == seen {
        return Ok(());
    }
    Err(Conflict::new(
        Cause::Changed,
        format!(
            "Revision {} has changed since edition {seen} — it is at edition {}. Read it again before {doing}.",
            checklist.revision, checklist.edition
        ),
    ))
}

/// # Errors
/// [`Conflict`] with `cause` when the revision is not in `wanted`.
pub fn require_status(
    checklist: &ChecklistRow,
    wanted: ChecklistStatus,
    cause: Cause,
    act: &str,
) -> Result<(), Conflict> {
    if checklist.status == wanted.wire_name() {
        return Ok(());
    }
    Err(Conflict::new(
        cause,
        format!(
            "Revision {} is {}: only a {} revision is {act}.",
            checklist.revision,
            checklist.status,
            wanted.spoken()
        ),
    ))
}

/// The conditional statement matched nothing: another write came first.
#[must_use]
pub fn changed_meanwhile(revision: i64) -> Conflict {
    Conflict::new(
        Cause::Changed,
        format!(
            "Revision {revision} changed while this was being done — by somebody else. Read it again."
        ),
    )
}

/// A line's write: refused when that line changed since the edition named — not when another did.
///
/// # Errors
/// [`Conflict`] `checklist-changed` for an edition the revision has not reached, `checklist-line-changed`
/// for a line written since.
pub fn require_line_seen(
    checklist: &ChecklistRow,
    seen: i64,
    line_edition: i64,
) -> Result<(), Conflict> {
    if seen > checklist.edition {
        return Err(Conflict::new(
            Cause::Changed,
            format!(
                "Revision {} has no edition {seen} yet — it is at edition {}. Read it again.",
                checklist.revision, checklist.edition
            ),
        ));
    }
    if line_edition > seen {
        return Err(Conflict::new(
            Cause::LineChanged,
            format!(
                "This line of revision {} has changed since edition {seen} — somebody wrote on it at edition {line_edition}. Read it again.",
                checklist.revision
            ),
        ));
    }
    Ok(())
}

/// The edition at which a line last changed: its newest answer, proof or withdrawal; 0 for none.
#[must_use]
pub fn line_edition(answers: &[AnswerRow], evidence: &[EvidenceRow], item: i64) -> i64 {
    let answered = answers
        .iter()
        .filter(|a| a.item_id == item)
        .map(|a| a.edition);
    let proven = evidence
        .iter()
        .filter(|e| e.item_id == item)
        .flat_map(|e| [Some(e.edition), e.withdrawn_edition].into_iter().flatten());
    answered.chain(proven).max().unwrap_or(0)
}

/// Each line's edition, for the view.
#[must_use]
pub fn line_editions(answers: &[AnswerRow], evidence: &[EvidenceRow]) -> BTreeMap<i64, i64> {
    let mut editions: BTreeMap<i64, i64> = BTreeMap::new();
    let mut note = |item: i64, edition: i64| {
        let entry = editions.entry(item).or_insert(edition);
        *entry = (*entry).max(edition);
    };
    for a in answers {
        note(a.item_id, a.edition);
    }
    for e in evidence {
        note(e.item_id, e.edition);
        if let Some(w) = e.withdrawn_edition {
            note(e.item_id, w);
        }
    }
    editions
}

/// Somebody who wrote a revision: the account, and the name it wrote under.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Author {
    pub account_id: i64,
    pub username: String,
}

/// Everybody who wrote what the revision says: opened a fresh checklist, gave an answer it holds — a
/// carried answer stays its author's —, confirmed a carried line, attached or withdrew a proof,
/// submitted it. **Carrying is not writing**: the opener of a revision that supersedes another is left
/// out. Vectispire's answers are nobody's.
#[must_use]
pub fn authors_of(
    checklist: &ChecklistRow,
    answers: &[AnswerRow],
    evidence: &[EvidenceRow],
) -> Vec<Author> {
    let mut authors: Vec<Author> = Vec::new();
    let mut add = |account_id: Option<i64>, username: &str| {
        if let Some(account_id) = account_id {
            let author = Author {
                account_id,
                username: username.to_owned(),
            };
            if !authors.contains(&author) {
                authors.push(author);
            }
        }
    };
    if checklist.supersedes_id.is_none() {
        add(Some(checklist.author_id), &checklist.author);
    }
    for row in answers.iter().filter(|a| !a.by_system()) {
        add(row.answered_by_id, &row.answered_by);
    }
    for row in evidence {
        add(Some(row.added_by_id), &row.added_by);
        if let Some(by) = row.withdrawn_by_id {
            add(Some(by), row.withdrawn_by.as_deref().unwrap_or(""));
        }
    }
    if let Some(by) = checklist.submitted_by_id {
        add(Some(by), checklist.submitted_by.as_deref().unwrap_or(""));
    }
    authors
}

/// Compared as two people, like the triage: the account, and its name.
#[must_use]
pub fn wrote(account_id: i64, username: &str, authors: &[Author]) -> bool {
    let name = java_strip(username);
    authors.iter().any(|a| {
        a.account_id == account_id
            || vectispire_kernel::text::java_equals_ignore_case(java_strip(&a.username), name)
    })
}

/// The authors' names, each once.
#[must_use]
pub fn names(authors: &[Author]) -> String {
    let mut seen: Vec<&str> = Vec::new();
    for a in authors {
        if !seen.contains(&a.username.as_str()) {
            seen.push(&a.username);
        }
    }
    seen.join(", ")
}

/// An answer to write into a new revision, pointing at the one it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarriedAnswer {
    pub source: AnswerRow,
    pub item_id: i64,
    pub needs_confirmation: bool,
}

/// A proof to write into a new revision, re-dated against the line it now proves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarriedProof {
    pub source: EvidenceRow,
    pub item_id: i64,
    pub validity_months: Option<i64>,
}

/// What a new revision receives from the one it follows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Carried {
    pub answers: Vec<CarriedAnswer>,
    pub proofs: Vec<CarriedProof>,
    pub current: usize,
    pub to_confirm: usize,
    pub other_template: bool,
}

impl Carried {
    /// What the audit entry of the opening says of it.
    #[must_use]
    pub fn describe(&self) -> String {
        if self.other_template {
            return ", another template: no answer carried.".to_owned();
        }
        let plural =
            |n: usize, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
        format!(
            ": {} carried as current, {} to be confirmed, {} carried.",
            plural(self.current, "answer", "answers"),
            self.to_confirm,
            plural(self.proofs.len(), "proof", "proofs")
        )
    }
}

/// The answers and proofs of the previous revision that follow into one on the new version, paired by
/// key and content digest: an unchanged line's answer carried as current, a changed one's — or a "not
/// applicable" onto a version that does not offer it, or one already awaiting confirmation — to be
/// confirmed. Nothing is carried between two templates.
///
/// # Errors
/// [`Invalid`] for a stored item the domain cannot read — a defect.
pub fn carry(
    same_template: bool,
    before: &[ItemRow],
    after: &[ItemRow],
    offers_not_applicable: bool,
    answers: &[AnswerRow],
    evidence: &[EvidenceRow],
) -> Result<Carried, Invalid> {
    if !same_template {
        return Ok(Carried {
            other_template: true,
            ..Carried::default()
        });
    }
    let before_items = before
        .iter()
        .map(ItemRow::item)
        .collect::<Result<Vec<_>, _>>()?;
    let after_items = after
        .iter()
        .map(ItemRow::item)
        .collect::<Result<Vec<_>, _>>()?;
    let by_key = |rows: &[ItemRow]| -> BTreeMap<String, ItemRow> {
        rows.iter()
            .map(|r| (r.item_key.clone(), r.clone()))
            .collect()
    };
    let (before_by_key, after_by_key) = (by_key(before), by_key(after));
    let current = current_answers(answers);
    let mut carried = Carried::default();
    for change in pair(&before_items, &after_items, &[])?.changes {
        let (was, next, changed) = match change {
            Change::Unchanged { previous, next } => (previous, next, false),
            Change::Changed { previous, next, .. } => (previous, next, true),
            Change::Added(_) | Change::Removed(_) => continue,
        };
        let (Some(source), Some(target)) = (
            before_by_key.get(was.key.as_str()),
            after_by_key.get(next.key.as_str()),
        ) else {
            continue;
        };
        if let Some(answer) = current.get(&source.id) {
            let confirm = changed
                || answer.needs_confirmation
                || (answer.value == ChecklistAnswer::NotApplicable.wire_name()
                    && !offers_not_applicable);
            carried.answers.push(CarriedAnswer {
                source: (*answer).clone(),
                item_id: target.id,
                needs_confirmation: confirm,
            });
            if confirm {
                carried.to_confirm += 1;
            } else {
                carried.current += 1;
            }
        }
        for proof in evidence
            .iter()
            .filter(|e| e.item_id == source.id && e.withdrawn_at.is_none())
        {
            carried.proofs.push(CarriedProof {
                source: proof.clone(),
                item_id: target.id,
                validity_months: target.evidence_validity_months,
            });
        }
    }
    Ok(carried)
}

/// The lines kept from a submission, each with what keeps it — a contradicted measurement left out: it
/// has a refusal of its own.
#[must_use]
pub fn incomplete_lines(judged: &[(i64, u32, Vec<LineProblem>)]) -> Vec<IncompleteLine> {
    judged
        .iter()
        .map(|(item_id, position, problems)| IncompleteLine {
            item_id: *item_id,
            position: *position,
            problems: problems
                .iter()
                .copied()
                .filter(|p| *p != LineProblem::MeasurementContradicted)
                .collect(),
        })
        .filter(|line| !line.problems.is_empty())
        .collect()
}

/// "line 2 unanswered; line 3 evidence required".
#[must_use]
pub fn in_words(lines: &[IncompleteLine]) -> String {
    let pairs: Vec<(u32, Vec<LineProblem>)> = lines
        .iter()
        .map(|l| (l.position, l.problems.clone()))
        .collect();
    super::answers::in_words(&pairs)
}

/// The submission's or the sign-off's refusal naming its lines.
#[must_use]
pub fn incomplete(detail: String, lines: Vec<IncompleteLine>) -> Conflict {
    Conflict::new(Cause::Incomplete, detail).with(Members::Incomplete(lines))
}
