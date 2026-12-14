//! A project's checklists across their revisions — decision 0051 §5: per domain (an ASVS chapter) how many
//! lines are met, and between two consecutive revisions which lines changed.
//!
//! **No snapshot.** Answers are append-only, so a revision's state is recomputed exactly from its rows: a
//! signed-off revision's answers no longer move, an open one's are what it holds now.
//!
//! **Split by author** — a person, Vectispire from a measurement, a person accepting a model's suggestion —
//! because the three are not the same claim; and per domain, the **agreement rate** (§6): suggestions
//! accepted unchanged, accepted with another comment, answered otherwise. That rate is the evidence for or
//! against trusting the model, chapter by chapter.
//!
//! **A line whose text changed is changed, never a regression**: pairing is by key (0032 §4), and a *yes*
//! given to another requirement's words says nothing of this one's.

use crate::checklists::answers::ChecklistAnswer;
use crate::checklists::suggestions::{Agreement, SuggestionRow, agreement};
use crate::checklists::views::{AnswerRow, ChecklistRow, ItemRow, current_answers};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::wire_enum;

/// Counts of one answer value, by who gave it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Split {
    /// A person, on their own.
    pub person: i64,
    /// Vectispire, from a measurement.
    pub measurement: i64,
    /// A person accepting or editing a model's suggestion.
    pub suggestion: i64,
}

impl Split {
    #[must_use]
    pub const fn total(&self) -> i64 {
        self.person + self.measurement + self.suggestion
    }
}

/// The agreement rate's counts for a domain.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AgreementCounts {
    /// Lines answered that had a suggestion.
    pub suggested: i64,
    pub accepted_unchanged: i64,
    pub accepted_with_other_comment: i64,
    pub answered_otherwise: i64,
}

/// One domain of one revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct DomainProgress {
    pub domain: String,
    pub lines: i64,
    pub yes: Split,
    pub no: Split,
    pub not_applicable: Split,
    pub unanswered: i64,
    pub agreement: AgreementCounts,
}

wire_enum! {
    /// How a line changed from one revision to the next.
    pub enum ChangeKind {
        /// *Yes* became *no*.
        Regression => "regression",
        /// *No* became *yes*.
        Improvement => "improvement",
        /// Newly *not applicable*.
        NewlyNotApplicable => "newly-not-applicable",
        /// The requirement's text changed between the two versions: shown as changed, never as a regression.
        TextChanged => "text-changed",
    }
}

/// A line that changed between two consecutive revisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct LineChange {
    pub item_key: String,
    pub domain: String,
    pub control: String,
    pub kind: ChangeKind,
    pub from: Option<String>,
    pub to: Option<String>,
}

/// A revision of another template the first one carried its answers from — an ASVS level changed (settled
/// question 1), shown as a marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct CarriedFrom {
    pub template_slug: String,
    pub revision: i64,
}

/// One revision's progress.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RevisionProgress {
    pub revision: i64,
    pub status: String,
    pub version: i64,
    pub opened_at: Instant,
    pub signed_off_at: Option<Instant>,
    pub carried_from: Option<CarriedFrom>,
    pub domains: Vec<DomainProgress>,
    /// The lines that changed since the previous revision of the list; empty for the first.
    pub changes: Vec<LineChange>,
}

/// `GET /api/v1/projects/{id}/checklists/progress`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ProgressView {
    pub template_slug: String,
    pub template_name: String,
    /// Oldest first: every signed-off revision, then the open one.
    pub revisions: Vec<RevisionProgress>,
}

/// What one revision's progress is computed from.
#[derive(Debug, Clone)]
pub struct RevisionInput<'a> {
    pub row: &'a ChecklistRow,
    pub version: i64,
    pub items: &'a [ItemRow],
    pub answers: &'a [AnswerRow],
    pub suggestions: &'a [SuggestionRow],
    pub carried_from: Option<CarriedFrom>,
}

/// The value of a line's current answer, by its key.
fn state<'a>(
    input: &RevisionInput<'a>,
) -> BTreeMap<String, (&'a ItemRow, Option<ChecklistAnswer>)> {
    let current = current_answers(input.answers);
    input
        .items
        .iter()
        .map(|item| {
            let value = current.get(&item.id).and_then(|a| a.value.known());
            (item.item_key.clone(), (item, value))
        })
        .collect()
}

/// One revision's domains, in the order their first line comes.
#[must_use]
pub fn domains(input: &RevisionInput<'_>) -> Vec<DomainProgress> {
    let current = current_answers(input.answers);
    let mut order: Vec<String> = Vec::new();
    let mut by_domain: BTreeMap<String, DomainProgress> = BTreeMap::new();
    let mut items: Vec<&ItemRow> = input.items.iter().collect();
    items.sort_by_key(|i| i.position);
    for item in items {
        let entry = by_domain.entry(item.domain.clone()).or_insert_with(|| {
            order.push(item.domain.clone());
            DomainProgress {
                domain: item.domain.clone(),
                lines: 0,
                yes: Split::default(),
                no: Split::default(),
                not_applicable: Split::default(),
                unanswered: 0,
                agreement: AgreementCounts::default(),
            }
        });
        entry.lines += 1;
        let Some(answer) = current.get(&item.id) else {
            entry.unanswered += 1;
            continue;
        };
        let split = match answer.value.known() {
            Some(ChecklistAnswer::Yes) => &mut entry.yes,
            Some(ChecklistAnswer::No) => &mut entry.no,
            Some(ChecklistAnswer::NotApplicable) => &mut entry.not_applicable,
            // A value this version does not know is no answer it can count.
            None => {
                entry.unanswered += 1;
                continue;
            }
        };
        if answer.suggestion_id.is_some() {
            split.suggestion += 1;
        } else if answer.by_system() {
            split.measurement += 1;
        } else {
            split.person += 1;
        }
        // The suggestion the answer was written from, or else the line's newest.
        let suggestion = answer
            .suggestion_id
            .and_then(|id| input.suggestions.iter().find(|s| s.id == id))
            .or_else(|| {
                input
                    .suggestions
                    .iter()
                    .filter(|s| s.item_id == item.id)
                    .max_by_key(|s| s.id)
            });
        if let Some(suggestion) = suggestion {
            entry.agreement.suggested += 1;
            match agreement(answer, suggestion) {
                Agreement::Unchanged => entry.agreement.accepted_unchanged += 1,
                Agreement::DifferentComment => entry.agreement.accepted_with_other_comment += 1,
                Agreement::Otherwise => entry.agreement.answered_otherwise += 1,
            }
        }
    }
    order
        .into_iter()
        .filter_map(|d| by_domain.remove(&d))
        .collect()
}

/// The lines that changed from `before` to `after`, by key, in `after`'s order.
#[must_use]
pub fn changes(before: &RevisionInput<'_>, after: &RevisionInput<'_>) -> Vec<LineChange> {
    let was = state(before);
    let mut now: Vec<(&ItemRow, Option<ChecklistAnswer>)> = state(after).into_values().collect();
    now.sort_by_key(|(i, _)| i.position);
    let word = |v: Option<ChecklistAnswer>| v.map(|v| v.wire_name().to_owned());
    let mut changed = Vec::new();
    for (item, value) in now {
        let Some(&(previous, old)) = was.get(&item.item_key) else {
            continue;
        };
        let kind = if previous.content_digest != item.content_digest {
            (old != value || previous.control != item.control).then_some(ChangeKind::TextChanged)
        } else {
            match (old, value) {
                (Some(ChecklistAnswer::Yes), Some(ChecklistAnswer::No)) => {
                    Some(ChangeKind::Regression)
                }
                (Some(ChecklistAnswer::No), Some(ChecklistAnswer::Yes)) => {
                    Some(ChangeKind::Improvement)
                }
                (o, Some(ChecklistAnswer::NotApplicable))
                    if o != Some(ChecklistAnswer::NotApplicable) =>
                {
                    Some(ChangeKind::NewlyNotApplicable)
                }
                _ => None,
            }
        };
        if let Some(kind) = kind {
            changed.push(LineChange {
                item_key: item.item_key.clone(),
                domain: item.domain.clone(),
                control: item.control.clone(),
                kind,
                from: word(old),
                to: word(value),
            });
        }
    }
    changed
}

/// The progress of a template's revisions, `inputs` oldest first.
#[must_use]
pub fn progress(inputs: &[RevisionInput<'_>]) -> Vec<RevisionProgress> {
    inputs
        .iter()
        .enumerate()
        .map(|(index, input)| RevisionProgress {
            revision: input.row.revision,
            status: input.row.status.as_str().to_owned(),
            version: input.version,
            opened_at: input.row.opened_at,
            signed_off_at: input.row.signed_off_at,
            carried_from: input.carried_from.clone(),
            domains: domains(input),
            changes: index
                .checked_sub(1)
                .map(|before| changes(&inputs[before], input))
                .unwrap_or_default(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checklists::answers::{AnswerAuthor, ChecklistStatus};
    use crate::checklists::suggestions::{ProposedValue, Support};
    use vectispire_kernel::lenient::Lenient;

    fn at() -> Instant {
        Instant::parse("2026-12-14T10:00:00Z").expect("instant")
    }

    fn row(revision: i64, status: ChecklistStatus) -> ChecklistRow {
        ChecklistRow {
            id: revision,
            project_id: 1,
            template_version_id: 1,
            revision,
            status: Lenient::Known(status),
            edition: 1,
            author_id: 1,
            author: "a".into(),
            opened_at: at(),
            opened_by: "a".into(),
            supersedes_id: None,
            submitted_at: None,
            submitted_by: None,
            submitted_by_id: None,
            returned_at: None,
            returned_by: None,
            return_reason: None,
            signed_off_at: None,
            signed_off_by: None,
            signed_off_by_id: None,
            sign_off_four_eyes: None,
            superseded_at: None,
            superseded_by: None,
        }
    }

    fn item(id: i64, key: &str, domain: &str, digest: &str) -> ItemRow {
        ItemRow {
            id,
            version_id: 1,
            item_key: key.into(),
            position: id,
            domain: domain.into(),
            objective: String::new(),
            control: format!("control {key}"),
            contact: String::new(),
            kpi: String::new(),
            content_digest: digest.into(),
            sheet_row: id,
            evidence_kind: "none".into(),
            evidence_validity_months: None,
            bound_rule: None,
        }
    }

    fn answer(
        id: i64,
        item: i64,
        value: ChecklistAnswer,
        kind: AnswerAuthor,
        suggestion: Option<i64>,
        comment: &str,
    ) -> AnswerRow {
        AnswerRow {
            id,
            checklist_id: 1,
            item_id: item,
            value: Lenient::Known(value),
            comment: Some(comment.into()),
            answered_by: "p".into(),
            answered_by_id: Some(1),
            answered_by_kind: Lenient::Known(kind),
            answered_at: at(),
            measurement_id: None,
            suggestion_id: suggestion,
            carried_from_id: None,
            carried_by: None,
            carried_by_id: None,
            carried_at: None,
            needs_confirmation: false,
            withdrawn: false,
            edition: 1,
        }
    }

    fn suggestion(id: i64, item: i64, value: ProposedValue, rationale: &str) -> SuggestionRow {
        SuggestionRow {
            id,
            request_id: 1,
            checklist_id: 1,
            item_id: item,
            chapter: "V8".into(),
            value: Lenient::Known(value),
            rationale: rationale.into(),
            citations: Vec::new(),
            citations_offered: 0,
            citations_kept: 0,
            support: Lenient::Known(Support::Supported),
            created_at: at(),
            dismissed_by: None,
            dismissed_at: None,
        }
    }

    #[test]
    fn a_domain_counts_by_author_and_an_unaccepted_suggestion_is_no_answer() {
        let items = [
            item(1, "V8.1.1", "V8", "a"),
            item(2, "V8.1.2", "V8", "b"),
            item(3, "V8.1.3", "V8", "c"),
            item(4, "V8.1.4", "V8", "d"),
            item(5, "V6.1.1", "V6", "e"),
        ];
        let answers = [
            answer(1, 1, ChecklistAnswer::Yes, AnswerAuthor::Person, None, ""),
            answer(2, 2, ChecklistAnswer::Yes, AnswerAuthor::System, None, ""),
            answer(
                3,
                3,
                ChecklistAnswer::No,
                AnswerAuthor::Person,
                Some(10),
                "guarded",
            ),
        ];
        let suggestions = [
            suggestion(10, 3, ProposedValue::No, "guarded"),
            // A suggestion nobody wrote an answer from: the line stays unanswered.
            suggestion(11, 4, ProposedValue::Yes, "fine"),
        ];
        let r = row(1, ChecklistStatus::Draft);
        let input = RevisionInput {
            row: &r,
            version: 1,
            items: &items,
            answers: &answers,
            suggestions: &suggestions,
            carried_from: None,
        };
        let d = domains(&input);
        assert_eq!(
            d.iter().map(|d| d.domain.as_str()).collect::<Vec<_>>(),
            ["V8", "V6"]
        );
        let v8 = &d[0];
        assert_eq!((v8.lines, v8.unanswered), (4, 1));
        assert_eq!(
            v8.yes,
            Split {
                person: 1,
                measurement: 1,
                suggestion: 0
            }
        );
        assert_eq!(
            v8.no,
            Split {
                person: 0,
                measurement: 0,
                suggestion: 1
            }
        );
        assert_eq!(
            v8.agreement,
            AgreementCounts {
                suggested: 1,
                accepted_unchanged: 1,
                accepted_with_other_comment: 0,
                answered_otherwise: 0
            }
        );
        assert_eq!(d[1].unanswered, 1);
    }

    #[test]
    fn agreement_tells_unchanged_from_edited_from_otherwise() {
        let items = [
            item(1, "V8.1.1", "V8", "a"),
            item(2, "V8.1.2", "V8", "b"),
            item(3, "V8.1.3", "V8", "c"),
        ];
        let answers = [
            answer(
                1,
                1,
                ChecklistAnswer::Yes,
                AnswerAuthor::Person,
                Some(10),
                "my own words",
            ),
            answer(
                2,
                2,
                ChecklistAnswer::No,
                AnswerAuthor::Person,
                Some(11),
                "r",
            ),
            answer(3, 3, ChecklistAnswer::Yes, AnswerAuthor::Person, None, "x"),
        ];
        let suggestions = [
            suggestion(10, 1, ProposedValue::Yes, "model words"),
            suggestion(11, 2, ProposedValue::Yes, "r"),
            suggestion(12, 3, ProposedValue::Yes, "x"),
        ];
        let r = row(1, ChecklistStatus::Draft);
        let d = domains(&RevisionInput {
            row: &r,
            version: 1,
            items: &items,
            answers: &answers,
            suggestions: &suggestions,
            carried_from: None,
        });
        assert_eq!(
            d[0].agreement,
            AgreementCounts {
                suggested: 3,
                accepted_unchanged: 0,
                accepted_with_other_comment: 1,
                answered_otherwise: 2
            }
        );
    }

    #[test]
    fn a_line_whose_text_changed_is_changed_never_a_regression() {
        let before_items = [
            item(1, "V8.1.1", "V8", "a"),
            item(2, "V8.1.2", "V8", "b"),
            item(3, "V8.1.3", "V8", "c"),
            item(4, "V8.1.4", "V8", "d"),
        ];
        let after_items = [
            item(11, "V8.1.1", "V8", "a"),
            item(12, "V8.1.2", "V8", "b2"),
            item(13, "V8.1.3", "V8", "c"),
            item(14, "V8.1.4", "V8", "d"),
        ];
        let before_answers = [
            answer(1, 1, ChecklistAnswer::Yes, AnswerAuthor::Person, None, ""),
            answer(2, 2, ChecklistAnswer::Yes, AnswerAuthor::Person, None, ""),
            answer(3, 3, ChecklistAnswer::No, AnswerAuthor::Person, None, ""),
            answer(4, 4, ChecklistAnswer::Yes, AnswerAuthor::Person, None, ""),
        ];
        let after_answers = [
            answer(5, 11, ChecklistAnswer::No, AnswerAuthor::Person, None, ""),
            answer(6, 12, ChecklistAnswer::No, AnswerAuthor::Person, None, ""),
            answer(7, 13, ChecklistAnswer::Yes, AnswerAuthor::Person, None, ""),
            answer(
                8,
                14,
                ChecklistAnswer::NotApplicable,
                AnswerAuthor::Person,
                None,
                "",
            ),
        ];
        let (one, two) = (
            row(1, ChecklistStatus::SignedOff),
            row(2, ChecklistStatus::Draft),
        );
        let inputs = [
            RevisionInput {
                row: &one,
                version: 1,
                items: &before_items,
                answers: &before_answers,
                suggestions: &[],
                carried_from: None,
            },
            RevisionInput {
                row: &two,
                version: 2,
                items: &after_items,
                answers: &after_answers,
                suggestions: &[],
                carried_from: None,
            },
        ];
        let p = progress(&inputs);
        assert!(p[0].changes.is_empty());
        assert_eq!(
            p[1].changes
                .iter()
                .map(|c| (c.item_key.as_str(), c.kind))
                .collect::<Vec<_>>(),
            [
                ("V8.1.1", ChangeKind::Regression),
                ("V8.1.2", ChangeKind::TextChanged),
                ("V8.1.3", ChangeKind::Improvement),
                ("V8.1.4", ChangeKind::NewlyNotApplicable),
            ]
        );
    }
}
