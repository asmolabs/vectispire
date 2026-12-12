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
