//! The standing triage rules' calls (decision 0050): the list, one rule, what it would match, the proposal and
//! the four gestures that end or grant one.

use super::{Api, ApiResult};
use crate::session::Bearer;
use vectispire_contracts::triage_rules::{
    EndTriageRuleRequest, ProposeTriageRuleRequest, TriageRuleMatches, TriageRuleView,
};

/// What a rule's page may do to it — each a `POST /api/v1/triage-rules/{id}/{verb}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleGesture {
    Approve,
    Refuse,
    Retire,
    Revoke,
}

impl RuleGesture {
    #[must_use]
    pub const fn verb(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Refuse => "refuse",
            Self::Retire => "retire",
            Self::Revoke => "revoke",
        }
    }
}

impl Api {
    /// The rules the reader sees, in one state or all of them.
    pub async fn triage_rules(
        &self,
        token: &Bearer,
        state: Option<&str>,
    ) -> ApiResult<Vec<TriageRuleView>> {
        let query = state.map_or_else(String::new, |s| format!("?state={}", super::encoded(s)));
        self.get(&format!("/api/v1/triage-rules{query}"), token)
            .await
    }

    pub async fn triage_rule(&self, token: &Bearer, id: i64) -> ApiResult<TriageRuleView> {
        self.get(&format!("/api/v1/triage-rules/{id}"), token).await
    }

    pub async fn triage_rule_matches(
        &self,
        token: &Bearer,
        id: i64,
    ) -> ApiResult<TriageRuleMatches> {
        self.get(&format!("/api/v1/triage-rules/{id}/matches"), token)
            .await
    }

    pub async fn propose_triage_rule(
        &self,
        token: &Bearer,
        request: &ProposeTriageRuleRequest,
    ) -> ApiResult<TriageRuleView> {
        self.post("/api/v1/triage-rules", request, Some(token))
            .await
    }

    pub async fn triage_rule_gesture(
        &self,
        token: &Bearer,
        id: i64,
        gesture: RuleGesture,
        reason: Option<String>,
    ) -> ApiResult<TriageRuleView> {
        // Each route spelt out, so that the suite matching the interface's paths to the server's reads them.
        let path = match gesture {
            RuleGesture::Approve => format!("/api/v1/triage-rules/{id}/approve"),
            RuleGesture::Refuse => format!("/api/v1/triage-rules/{id}/refuse"),
            RuleGesture::Retire => format!("/api/v1/triage-rules/{id}/retire"),
            RuleGesture::Revoke => format!("/api/v1/triage-rules/{id}/revoke"),
        };
        self.post(&path, &EndTriageRuleRequest { reason }, Some(token))
            .await
    }
}
