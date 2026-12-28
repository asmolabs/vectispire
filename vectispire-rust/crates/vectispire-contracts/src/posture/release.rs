//! "Can I release?": one target's gate verdict, the rules it was judged by and its newest scan, as the developer
//! pages read them.
//!
//! **The rules, not the policy record**: who set them, when and the note they left are the governance screen's —
//! a developer is owed what blocks their own release, not the register behind it.

use crate::posture::security::TargetView;
use serde::{Deserialize, Serialize};

/// The rules the gate applies to the target, in the order the screen says them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ReleaseRules {
    /// The lowest severity that blocks — `None`, the severity rule is off.
    pub fail_on_severity: Option<String>,
    pub fail_on_kev: bool,
    /// Only a finding with a fixed version to move to counts.
    pub fixable_only: bool,
    /// A finding somebody decided about (accepted, not affected…) still counts.
    pub include_triaged: bool,
    pub include_ai_review: bool,
    pub include_plugins: bool,
    /// A language no installed rule reads blocks.
    pub fail_on_uncovered_languages: bool,
}

/// `GET /api/v1/targets/{kind}/{id}/release`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ReleaseCheck {
    /// The verdict, every violation and the newest scan — the security overview's line for this target, whose
    /// `policy.source` says whose rules these are.
    pub target: TargetView,
    pub rules: ReleaseRules,
}
