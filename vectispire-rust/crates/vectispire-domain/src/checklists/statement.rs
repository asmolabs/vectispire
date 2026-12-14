//! A revision's statement — Java's `ChecklistStatement`: what the workbook receives, `checklist.json` in a
//! document, and a part of the project export (decision 0032 §10, 0035 §1).
//!
//! **Its JSON is a contract**: a signed package's `checklist.json` is read back by the project export and
//! by whoever verifies the package; the members, their order and the `null`s are Java's — Jackson's record
//! order, written pretty ([`vectispire_kernel::jackson_json::to_jackson_pretty_vec`]).

use serde::{Deserialize, Serialize};
use vectispire_kernel::instant::Instant;

/// The statement's form: 2 since measurements entered it.
pub const FORM: i32 = 2;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Statement {
    pub form: i32,
    pub status: String,
    pub signed: bool,
    pub project: Project,
    pub revision: i32,
    pub template: Template,
    pub header: Header,
    pub opened: Option<Act>,
    pub submitted: Option<Act>,
    pub signed_off: Option<Act>,
    pub four_eyes_required: Option<bool>,
    pub product_version: Option<String>,
    pub produced_at: Instant,
    pub lines: Vec<Line>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Project {
    pub id: i64,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Template {
    pub slug: String,
    pub name: String,
    pub version: i32,
    pub label: Option<String>,
    pub source_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Header {
    pub product: Option<String>,
    pub author: Option<String>,
    pub date: Option<Instant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Act {
    pub by: Option<String>,
    pub at: Option<Instant>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Line {
    pub item_id: i64,
    pub key: String,
    pub position: i32,
    pub row: i32,
    pub domain: Option<String>,
    pub objective: Option<String>,
    pub control: Option<String>,
    pub contact: Option<String>,
    pub kpi: Option<String>,
    pub content_digest: Option<String>,
    pub evidence_required: Option<String>,
    pub evidence_validity_months: Option<i32>,
    pub answer: Option<Answer>,
    pub history: Vec<Answer>,
    pub measurement: Option<Measured>,
    pub reconciliation: Option<String>,
    pub evidence: Vec<Proof>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Answer {
    pub id: i64,
    pub value: String,
    pub word: Option<String>,
    pub comment: Option<String>,
    pub answered_by: Option<String>,
    pub answered_by_kind: Option<String>,
    pub answered_at: Option<Instant>,
    pub carried_from: Option<i64>,
    pub carried_by: Option<String>,
    pub carried_at: Option<Instant>,
    pub needs_confirmation: bool,
    pub withdrawn: bool,
    /// Written by the person from a model's suggestion (decision 0051 §3): which model, under which
    /// prompt, and the digest of the exchange kept. Absent on every other answer — the statement of a
    /// revision no model touched reads as it always did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested: Option<Suggested>,
}

/// Where an answer written from a model's suggestion came from. **The answer is still the person's**:
/// `answeredBy` names them; this names only what they read before writing it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Suggested {
    pub suggestion_id: i64,
    pub provider: String,
    pub model: String,
    /// What the provider said it ran — OpenAI's answered model, Ollama's digest — when it said.
    pub model_identity: Option<String>,
    /// SHA-256 of the instructions the model was given.
    pub prompt_version: String,
    /// SHA-256 of the exchange as kept, sealed; absent once its retention removed it.
    pub exchange_sha256: Option<String>,
    /// Whether the person kept the model's value and rationale as they were, or edited them.
    pub as_suggested: bool,
}

impl Answer {
    /// Given by Vectispire from its measurement — by the kind, never the name.
    #[must_use]
    pub fn automatic(&self) -> bool {
        // A kind this version does not know is a person's: the safe way to err.
        self.answered_by_kind
            .as_deref()
            .and_then(super::answers::AnswerAuthor::from_wire)
            == Some(super::answers::AnswerAuthor::System)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Measured {
    pub purpose: String,
    pub rule_kind: String,
    pub rule_digest: String,
    pub rule: String,
    pub outcome: String,
    pub reason: Option<String>,
    pub as_of: Option<Instant>,
    pub computed_at: Option<Instant>,
    pub summary: Option<String>,
    pub evidence_digest: Option<String>,
    pub evidence: Option<String>,
}

/// `performedOn` and `validUntil` are days, `YYYY-MM-DD` as Jackson writes a `LocalDate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Proof {
    pub id: i64,
    pub kind: String,
    pub link: Option<String>,
    pub file_name: Option<String>,
    pub media_type: Option<String>,
    pub size: Option<i64>,
    pub sha256: Option<String>,
    pub performed_on: Option<String>,
    pub valid_until: Option<String>,
    pub added_by: Option<String>,
    pub added_at: Option<Instant>,
    pub withdrawn_by: Option<String>,
    pub withdrawn_at: Option<Instant>,
}

impl Statement {
    /// Every user name the statement records, for one lookup — the acts, the answers (an automatic one's
    /// name is Vectispire's own and stays), the carriers, the proofs' authors.
    #[must_use]
    pub fn recorded_names(&self) -> Vec<String> {
        let mut names = Vec::new();
        let _ = self.with_names(|stored| {
            names.push(stored.to_owned());
            None
        });
        names
    }

    /// Java's `withNames`: every recorded name passed through `name` — the export prints display names,
    /// never the user names the rows keep, and nothing for a name it cannot resolve.
    #[must_use]
    pub fn with_names(&self, mut name: impl FnMut(&str) -> Option<String>) -> Self {
        let mut rename = |value: &Option<String>| value.as_deref().and_then(&mut name);
        let act = |given: &Option<Act>,
                   rename: &mut dyn FnMut(&Option<String>) -> Option<String>| {
            given.as_ref().map(|a| Act {
                by: rename(&a.by),
                at: a.at,
            })
        };
        let answer =
            |given: &Answer, rename: &mut dyn FnMut(&Option<String>) -> Option<String>| Answer {
                answered_by: if given.automatic() {
                    given.answered_by.clone()
                } else {
                    rename(&given.answered_by)
                },
                carried_by: rename(&given.carried_by),
                ..given.clone()
            };
        let lines = self
            .lines
            .iter()
            .map(|line| Line {
                answer: line.answer.as_ref().map(|a| answer(a, &mut rename)),
                history: line
                    .history
                    .iter()
                    .map(|a| answer(a, &mut rename))
                    .collect(),
                evidence: line
                    .evidence
                    .iter()
                    .map(|proof| Proof {
                        added_by: rename(&proof.added_by),
                        withdrawn_by: rename(&proof.withdrawn_by),
                        ..proof.clone()
                    })
                    .collect(),
                ..line.clone()
            })
            .collect();
        let header = Header {
            author: rename(&self.header.author),
            ..self.header.clone()
        };
        Self {
            header,
            opened: act(&self.opened, &mut rename),
            submitted: act(&self.submitted, &mut rename),
            signed_off: act(&self.signed_off, &mut rename),
            lines,
            ..self.clone()
        }
    }
}
