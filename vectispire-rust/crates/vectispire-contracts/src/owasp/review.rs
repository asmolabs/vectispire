//! The wire side of the domain's `owasp::review`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::owasp::review`.

use super::markdown::Block;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// Where a review is — stored lower-case.
    pub enum ReviewStatus {
        Running => "running",
        Completed => "completed",
        Failed => "failed",
    }
}

/// A stored review, as `t_ai_review_result` holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredReview {
    pub id: i64,
    pub scan_id: i64,
    pub repo_id: Option<i64>,
    pub model: String,
    pub inputs: Option<String>,
    pub evidence_identifiers: Option<String>,
    pub response: Option<String>,
    /// A status this version does not know is kept as stored, and is neither running nor completed.
    pub status: Lenient<ReviewStatus>,
    pub error: Option<String>,
    pub created_at: Instant,
    pub deadline_at: Option<Instant>,
}

impl StoredReview {
    /// Running, and past the deadline by which whoever asked would have settled it.
    #[must_use]
    pub fn abandoned(&self, now: Instant) -> bool {
        self.status.is(ReviewStatus::Running)
            && self.deadline_at.is_some_and(|deadline| deadline < now)
    }

    /// Under way: running and not yet past its deadline.
    #[must_use]
    pub fn running(&self, now: Instant) -> bool {
        self.status.is(ReviewStatus::Running) && !self.abandoned(now)
    }
}

/// Where a cited identifier leads: the issue when exactly one carries it, and how many do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct IssueLink {
    pub issue_id: Option<i64>,
    pub count: i64,
}

/// `GET`/`POST /api/v1/repositories/{id}/owasp-review` — the report, its parsed blocks, and what it links
/// to as the caller sees the backlog now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub id: i64,
    /// `running`, `completed` or `failed` — a failed run is returned, not hidden.
    pub status: Lenient<crate::owasp::review::ReviewStatus>,
    pub model: String,
    /// The model's answer as it came.
    pub content: Option<String>,
    /// The same, parsed once into blocks a screen places as text — never markup.
    pub blocks: Vec<Block>,
    pub error: Option<String>,
    pub scan_id: i64,
    /// What the model was shown.
    pub inputs: Option<String>,
    pub created_at: Instant,
    /// `A01`…`A10`, all ten: the repository's open, unsettled issues the backlog lists for each.
    pub category_findings: BTreeMap<String, i64>,
    /// The identifiers shown that open issues still carry; `null` for a review that recorded none.
    pub issue_links: Option<BTreeMap<String, IssueLink>>,
}
