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
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct QualityOverview {
    pub open_count: i64,
    /// How many distinct rules the whole backlog touches, not how many rows `top_rules` holds.
    pub rule_count: i64,
    pub file_count: i64,
    pub top_rules: Vec<Bucket>,
    pub top_files: Vec<Bucket>,
    /// Repositories by name.
    pub top_targets: Vec<Bucket>,
}
