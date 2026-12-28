//! The wire side of the domain's `posture::quality`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::posture::quality`.

use serde::Deserialize;
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Bucket {
    pub label: String,
    pub count: i64,
    /// The repository a `top_targets` row names, so that the row can open that repository's backlog: a name
    /// is not unique, and the backlog filters by id. Absent from the rule and file rankings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_id: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct QualityOverview {
    pub open_count: i64,
    /// How many distinct rules the whole backlog touches, not how many rows `top_rules` holds.
    pub rule_count: i64,
    pub file_count: i64,
    /// How many distinct repositories the whole backlog touches — `top_targets` holds the first few only.
    #[serde(default)]
    pub repository_count: i64,
    pub top_rules: Vec<Bucket>,
    pub top_files: Vec<Bucket>,
    /// Repositories by name.
    pub top_targets: Vec<Bucket>,
}
