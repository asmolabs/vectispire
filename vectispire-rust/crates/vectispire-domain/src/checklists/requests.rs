//! A project checklist's request bodies and the one-act answer's view — the screen's routes' wire types,
//! here rather than in the server so that the interface sends exactly what the routes read: a renamed
//! field fails the interface's build, not a click.
//!
//! Every field is optional on the wire: the routes refuse an absent one in their own words, which a
//! deserialisation error would not say.

use super::views::ChecklistView;
use serde::{Deserialize, Serialize};
use vectispire_kernel::wire_enum;

/// `POST /api/v1/projects/{id}/checklists`: open — or move to — the template version named.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenRequest {
    pub template: Option<String>,
    pub version: Option<i64>,
    /// The latest revision's edition, when moving it: what the person read.
    pub edition: Option<i64>,
    /// Decision 0051, settled question 1: the first revision on a template may carry, by key, the answers of
    /// the project's newest revision on another template (an ASVS level to the next) — named by its slug. The
    /// lines whose text is unchanged are carried as current, the others to be confirmed.
    #[serde(default)]
    pub carry_from: Option<String>,
}

/// A write that names only the edition its writer read.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EditionRequest {
    pub edition: Option<i64>,
}

/// `POST …/items/{item}/answers`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnswerRequest {
    pub value: Option<String>,
    pub comment: Option<String>,
    /// The measurement the person read, when the answer rests on it.
    pub measurement_digest: Option<String>,
    pub edition: Option<i64>,
    /// The model's suggestion the person accepts or edits (decision 0051 §3): the answer is the person's, and
    /// names it.
    #[serde(default)]
    pub suggestion_id: Option<i64>,
}

/// `POST …/checklists/{revision}/suggestion-requests`: the chapters a model is asked about.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SuggestRequest {
    /// ASVS chapters, `V1` to `V17`.
    pub chapters: Option<Vec<String>>,
}

/// `PUT …/checklists/excerpts`: whether the project's scans read source excerpts for a model.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExcerptsRequest {
    pub enabled: Option<bool>,
}

/// What a project's ask for excerpts is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ExcerptsView {
    pub enabled: bool,
}

/// `?exchanges=`: a bundle with the model exchanges behind its accepted suggestions — source code.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BundleQuery {
    pub exchanges: Option<bool>,
}

/// A measured line the person was shown, by the digest of the evidence they read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ShownMeasurement {
    pub item_id: Option<i64>,
    pub measurement_digest: Option<String>,
}

/// `POST …/answers/as-measured`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AsMeasuredRequest {
    pub edition: Option<i64>,
    pub lines: Option<Vec<Option<ShownMeasurement>>>,
}

/// A line the one-act answer answered "yes", resting on its measurement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct MeasuredAnswered {
    pub item_id: i64,
    pub position: i64,
    pub value: String,
    pub answer_id: i64,
    pub measurement_id: i64,
    pub evidence_digest: String,
}

wire_enum! {
    /// Why the one-act answer left a measured line alone.
    pub enum LeftAlone {
        /// Somebody answered it meanwhile: their answer stands.
        AlreadyAnswered => "already_answered",
        /// Its evidence is no longer the one the person read.
        MeasurementChanged => "measurement_changed",
        /// It passes now, and the page had not shown it so.
        NotShown => "not_shown",
        /// Not met: a "no" with its comment is the person's to give.
        NeedsComment => "needs_comment",
        /// No data: nothing to rest a "yes" on.
        NoData => "no_data",
    }
}

/// A measured line the one-act answer did not answer, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct MeasuredSkipped {
    pub item_id: i64,
    pub position: i64,
    pub reason: LeftAlone,
    pub outcome: String,
    pub no_data_reason: Option<String>,
    pub evidence_digest: String,
    pub answer: Option<String>,
}

/// What the one-act answer did, and the checklist after it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AsMeasuredView {
    pub checklist: ChecklistView,
    pub answered: Vec<MeasuredAnswered>,
    pub skipped: Vec<MeasuredSkipped>,
}

/// `POST …/items/{item}/evidence/links`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", schemars(rename = "ChecklistLinkRequest"))]
pub struct LinkRequest {
    pub link: Option<String>,
    /// `yyyy-MM-dd`.
    pub performed_on: Option<String>,
    pub edition: Option<i64>,
}

/// `POST …/items/{item}/evidence/files?name=&performedOn=&edition=`: the query; the file is the body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FileQuery {
    pub name: Option<String>,
    pub performed_on: Option<String>,
    pub edition: Option<i64>,
}

/// `POST …/return`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReturnRequest {
    pub reason: Option<String>,
    pub edition: Option<i64>,
}

/// `PUT …/checklists/contacts/{profile}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContactRequest {
    pub account_id: Option<i64>,
}
