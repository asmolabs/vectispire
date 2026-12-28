//! The wire side of the domain's `triage_rules`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::triage_rules`.

use crate::issue::FindingType;
use crate::issue_view::IssueView;
use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// Where a standing triage rule stands (`t_triage_rule.state`, §6). **Only `active` decides anything**:
    /// what happens to the issues a rule already settled is the verb's, not the state's.
    pub enum TriageRuleState {
        /// Proposed, waiting for a second person (four-eyes, or a secret rule whatever the setting).
        PendingApproval => "pending_approval",
        /// Approved — or proposed by somebody who could approve it alone: settles the new issues it matches.
        Active => "active",
        /// Stopped by a person: decides nothing new; its issues keep their decision until their review date.
        Retired => "retired",
        /// Withdrawn by a person: decides nothing new, and its issues went back under review when it was.
        Revoked => "revoked",
        /// Its review date passed: decides nothing new; its issues come back through the triage expiry.
        Lapsed => "lapsed",
        /// Turned down by the approver, or withdrawn by its proposer before anybody approved it.
        Refused => "refused",
    }
}

impl TriageRuleState {
    /// Whether a rule in this state settles the issues a scan creates. One state, so that a state a later
    /// version adds decides nothing by default.
    #[must_use]
    pub const fn applies_to_new_issues(self) -> bool {
        matches!(self, Self::Active)
    }
}

/// `POST /api/v1/triage-rules`: a rule as proposed — its match, its decision and its scope.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ProposeTriageRuleRequest {
    /// One finding type: `secret`, `sast`, `iac`, `vulnerability`…
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
    /// The scanner's rule id, matched exactly — required for `secret`.
    #[serde(default)]
    pub identifier: Option<String>,
    /// A glob of `**`, `*` and `?` over the repository-relative path; for `secret` it names a directory.
    #[serde(default)]
    pub path: Option<String>,
    /// The tool key — required for `plugin` and `imported`, refused for every other type.
    #[serde(default)]
    pub tool: Option<String>,
    /// `not_affected` (with its justification) or `will_not_fix` (without one).
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub justification: Option<String>,
    /// Why the class of findings is harmless — required.
    #[serde(default)]
    pub comment: Option<String>,
    /// The absolute review date, as an ISO-8601 instant: at most 365 days away, 90 for `secret`.
    #[serde(default)]
    pub expires_at: Option<Instant>,
    /// Exactly one of `repositoryId` and `projectId`: the rule's scope.
    #[serde(default)]
    pub repository_id: Option<i64>,
    #[serde(default)]
    pub project_id: Option<i64>,
}

/// Why a rule is refused, retired or revoked — optional, kept on the rule and in the audit trail.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct EndTriageRuleRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

/// A standing triage rule as it crosses the API: the row's fields, and none of the row. The proposer's
/// account id stays out: the approver's independence reads it, a reader is shown the name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TriageRuleView {
    pub id: i64,
    /// `pending_approval`, `active`, `retired`, `revoked`, `lapsed` or `refused`. Only `active` settles the
    /// new issues it matches; an unknown value decides nothing.
    pub state: Lenient<crate::triage_rules::TriageRuleState>,
    /// The finding type the rule covers.
    pub finding_type: String,
    /// The scanner's rule id, matched exactly; `null` when the rule covers every identifier of its type.
    pub identifier: Option<String>,
    /// A glob over the repository-relative path; a finding with no path is matched only by `**` alone.
    pub path_glob: String,
    /// The tool key of a plugin's or an import's finding; `null` for every other type.
    pub tool: Option<String>,
    /// The repository the rule covers; `null` when it covers a project.
    pub repository_id: Option<i64>,
    /// The project the rule covers; `null` when it covers a repository.
    pub project_id: Option<i64>,
    /// The settling status the rule writes: `not_affected` or `will_not_fix`.
    pub status: Lenient<crate::issue::TriageStatus>,
    /// The VEX justification, with `not_affected`; `null` with `will_not_fix`.
    pub justification: Option<String>,
    pub comment: String,
    /// The rule's review date, which each issue it settles takes as its own.
    pub expires_at: Instant,
    pub proposed_by: String,
    pub proposed_at: Instant,
    /// Who made the rule active; `null` while it waits, and on a rule refused.
    pub approved_by: Option<String>,
    pub approved_at: Option<Instant>,
    /// How it was approved: `four_eyes` — by somebody other than its proposer, from 2.1 always — or `legacy`,
    /// made active under 2.0, when an approver's own proposal was active at once. `null` while it waits.
    #[serde(default)]
    pub approval: Option<String>,
    /// Who refused, retired or revoked it; `null` while it stands, and on a lapse, which nobody decided.
    pub ended_by: Option<String>,
    pub ended_at: Option<Instant>,
    /// Why, in the words of whoever ended it; on a lapse, that its review date passed.
    pub ended_reason: Option<String>,
}

impl TriageRuleView {
    /// The state as this version reads it; an unknown one decides nothing.
    #[must_use]
    pub fn known_state(&self) -> Option<TriageRuleState> {
        self.state.known()
    }

    /// Whether the rule is about secrets: two people always, mutual independence.
    #[must_use]
    pub fn is_secret(&self) -> bool {
        self.finding_type == FindingType::Secret.wire_name()
    }

    /// `not_affected (component_not_present)`: the decision as a sentence names it.
    #[must_use]
    pub fn decision(&self) -> String {
        self.justification.as_deref().map_or_else(
            || self.status.to_string(),
            |j| format!("{} ({j})", self.status),
        )
    }
}

/// `GET /api/v1/triage-rules/{id}/matches`: the open issues under review a rule would have matched, for a
/// person to read before deciding them through the bulk triage, under their own name — the rule never
/// applies to an issue that already exists (§6).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TriageRuleMatches {
    pub rule_id: i64,
    pub issues: Vec<IssueView>,
    /// More matched than [`MAX_MATCHES`]: the list is the first of them by id.
    pub truncated: bool,
}
