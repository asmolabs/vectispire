//! The open quality backlog's shape — Java's `GET /api/v1/quality/overview`: the most frequent rules, the
//! most affected files, the densest repositories, within the caller's allowance. A "top offenders" list
//! is a ranking of other people's code, so it is narrowed like every other read.

use serde::{Deserialize, Serialize};

/// How many rows each ranking holds: enough to see a pattern, few enough to be read.
pub const TOP: i64 = 8;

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
