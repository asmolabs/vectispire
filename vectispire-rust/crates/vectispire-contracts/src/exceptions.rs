//! The wire side of the domain's `exceptions`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::exceptions`.

use crate::target::TargetKind;
use crate::triage_rules::TriageRuleState;
use crate::triage_rules::TriageRuleView;
use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

/// An issue carrying an exception, as the register reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExceptedIssue {
    pub id: i64,
    pub identifier: Option<String>,
    pub severity: Option<Lenient<crate::issue::Severity>>,
    pub repository_id: Option<i64>,
    pub container_id: Option<i64>,
    pub target_name: Option<String>,
    pub triage_status: Lenient<crate::issue::TriageStatus>,
    pub requested_status: Option<Lenient<crate::issue::TriageStatus>>,
    pub justification: Option<String>,
    pub comment: Option<String>,
    pub triaged_by: Option<String>,
    pub triaged_at: Option<Instant>,
    pub expires_at: Option<Instant>,
    /// The standing triage rule whose decision the issue carries (decision 0050); `None` when a person decided.
    pub rule_id: Option<i64>,
    pub requested_by: Option<String>,
    pub requested_at: Option<Instant>,
    pub approved_by: Option<String>,
    pub approved_at: Option<Instant>,
    /// `four_eyes` or `legacy` ([`crate::triage::Approval`]), as stored.
    pub approval: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ExceptionEntry {
    pub issue_id: i64,
    pub identifier: Option<String>,
    pub severity: Option<Lenient<crate::issue::Severity>>,
    /// `None`, with the id and the name, for an issue that names no target — listed to whole-estate
    /// readers only.
    pub target_kind: Option<TargetKind>,
    pub target_id: Option<i64>,
    pub target_name: Option<String>,
    pub decision: String,
    /// On a request awaiting approval, the status it asks for.
    pub requested_status: Option<Lenient<crate::issue::TriageStatus>>,
    pub justification: Option<String>,
    pub comment: Option<String>,
    pub actor: Option<String>,
    /// Who granted it — a person's decision, an approval, an expiry: the grant's history origin.
    pub origin: Option<String>,
    pub decided_at: Option<Instant>,
    pub expires_at: Option<Instant>,
    /// The expiry has passed and nothing has been decided since.
    pub lapsed: bool,
    /// When somebody last revisited it and left it standing; `None` — nobody has — is the interesting value.
    pub last_reviewed_at: Option<Instant>,
    pub last_reviewed_by: Option<String>,
    /// The standing triage rule whose decision the issue carries, listed among [`Register::rules`] as one
    /// exception; `None` on an exception a person decided.
    #[serde(default)]
    pub rule_id: Option<i64>,
    /// Who asked for the exception and when (lot I §4) — on a request waiting, its author; `None` on an
    /// exception granted before 2.1, whose author the issue did not record apart from its approver.
    #[serde(default)]
    pub requested_by: Option<String>,
    #[serde(default)]
    pub requested_at: Option<Instant>,
    /// The second person who approved it, and when; `None` while it waits, and on a legacy exception.
    #[serde(default)]
    pub approved_by: Option<String>,
    #[serde(default)]
    pub approved_at: Option<Instant>,
    /// `four_eyes`: approved by somebody other than its author, both named. `legacy`: granted before 2.1
    /// recorded approvals — one person may have decided alone, and no second person is named. `None` while it
    /// waits, and on an issue a standing rule settled (the rule carries its own approval).
    #[serde(default)]
    pub approval: Option<String>,
    /// The security champion who endorsed the request it waits for, since that request; a CISO or an
    /// administrator grants it (`four_eyes_champion_approves = developers_endorsed`). `None` otherwise.
    #[serde(default)]
    pub endorsed_by: Option<String>,
}

/// The register's figures, over everything the reader may see.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RegisterCounts {
    /// Exemptions in force.
    pub granted: i64,
    /// The four-eyes queue.
    pub awaiting_approval: i64,
    /// Expired and not revisited — the figure worth acting on.
    pub lapsed: i64,
    /// Never revisited since — the figure an assessment asks for.
    pub never_reviewed: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Register {
    pub entries: Vec<ExceptionEntry>,
    pub counts: RegisterCounts,
    /// The standing triage rules, each one exception standing for its issues (decision 0050 §4): on the first
    /// page only — a later page would list them again — and only those whose scope the reader sees whole,
    /// since a rule's count covers every target of its scope.
    #[serde(default)]
    pub rules: Vec<RuleException>,
}

/// A standing triage rule as one exception of the register: one decision, approved once, standing for every
/// issue it settled — each of which is listed too, naming the rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RuleException {
    pub rule_id: i64,
    /// `active`, `pending_approval`, or `retired` while issues still carry its decision.
    pub state: Lenient<crate::triage_rules::TriageRuleState>,
    pub finding_type: String,
    pub identifier: Option<String>,
    pub path_glob: String,
    pub repository_id: Option<i64>,
    pub project_id: Option<i64>,
    pub decision: String,
    pub justification: Option<String>,
    pub comment: String,
    pub proposed_by: String,
    pub approved_by: Option<String>,
    pub approved_at: Option<Instant>,
    pub expires_at: Instant,
    /// How many issues carry the rule's decision now.
    pub issues: i64,
    /// `four_eyes` or `legacy`, as on an issue; `None` while the rule waits.
    #[serde(default)]
    pub approval: Option<String>,
}

/// `GET /api/v1/exceptions/pending`: the four-eyes queue the reader sees — the exceptions waiting on an issue,
/// and the standing rules waiting for their second person. Nothing in it hides anything yet.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct PendingApprovals {
    pub issues: Vec<ExceptionEntry>,
    pub rules: Vec<TriageRuleView>,
    /// More issues wait than the page holds: the oldest are not listed.
    pub truncated: bool,
    /// The issues of [`Self::issues`] whose request the **reader** may not approve because it is reserved to a
    /// CISO or an administrator (`four_eyes_champion_approves` = `developers_only` or `developers_endorsed`,
    /// the reader a security champion, the requester not a developer or unknown — or, where the reader only
    /// endorses, an exception a champion endorsed already) — the server's own reading, so the screen says why
    /// instead of offering a button that answers 409. Empty for every other reader.
    #[serde(default)]
    pub reserved_issues: Vec<i64>,
    /// The same for [`Self::rules`], by rule id.
    #[serde(default)]
    pub reserved_rules: Vec<i64>,
    /// Whether the reader's approval of a developer's exception only endorses it — a security champion under
    /// `four_eyes_champion_approves = developers_endorsed`: the screen says "Endorse", not "Approve".
    #[serde(default)]
    pub endorses: bool,
}

/// `POST /api/v1/exceptions/{issueId}/refuse`: why the request is turned down — optional, kept in the history.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RefuseRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

impl RuleException {
    /// Whether a rule is an exception now: active, waiting for its second person, or retired while issues it
    /// settled still carry its decision. A revoked rule took its decisions back; a refused or lapsed one
    /// stands for nothing.
    #[must_use]
    pub fn listed(rule: &TriageRuleView, issues: i64) -> bool {
        match rule.known_state() {
            Some(TriageRuleState::Active | TriageRuleState::PendingApproval) => true,
            Some(TriageRuleState::Retired) => issues > 0,
            _ => false,
        }
    }

    #[must_use]
    pub fn of(rule: &TriageRuleView, issues: i64) -> Self {
        Self {
            rule_id: rule.id,
            state: rule.state.clone(),
            finding_type: rule.finding_type.clone(),
            identifier: rule.identifier.clone(),
            path_glob: rule.path_glob.clone(),
            repository_id: rule.repository_id,
            project_id: rule.project_id,
            decision: rule.status.to_string(),
            justification: rule.justification.clone(),
            comment: rule.comment.clone(),
            proposed_by: rule.proposed_by.clone(),
            approved_by: rule.approved_by.clone(),
            approved_at: rule.approved_at,
            expires_at: rule.expires_at,
            issues,
            approval: rule.approval.clone(),
        }
    }
}

/// `POST /api/v1/exceptions/{issueId}/reviews`'s body.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewRequest {
    pub outcome: Option<String>,
    pub comment: Option<String>,
    pub new_expiry: Option<Instant>,
}
