//! The wire side of the domain's `triage`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::triage`.

use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::wire_enum;

/// The longest review delay, in days: ten years, as for an API key's lifetime.
pub const MAX_REVIEW_DAYS: i64 = 3650;

/// `POST /api/v1/issues/{id}/triage`, as the screen sends it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TriageRequest {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub justification: Option<String>,
    #[serde(default)]
    pub comment: Option<String>,
    /// The review delay; absent is "no review date".
    #[serde(default)]
    pub expires_in_days: Option<i64>,
}

/// `POST /api/v1/issues/triage`: the same decision on several issues.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct BulkTriageRequest {
    #[serde(default)]
    pub ids: Vec<i64>,
    #[serde(flatten)]
    pub decision: TriageRequest,
}

wire_enum! {
    /// How the exception an issue or a standing rule carries was approved — `t_issue.triage_approval`,
    /// `t_triage_rule.approval` (V12). Absent while nothing is approved.
    pub enum Approval {
        /// A second person approved what somebody else asked for, under the rules of 2.1 and later: the
        /// author and the approver are both recorded, and differ.
        FourEyes => "four_eyes",
        /// Approved before 2.1 recorded the approval: one person may have both asked and settled, and no
        /// second person can be named. Kept as it was, never read as four-eyes.
        Legacy => "legacy",
    }
}
