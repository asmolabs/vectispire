//! The exploration and threat screens' calls: the component inventory, two scans compared, the blast radius,
//! the attack surface and paths, the triage history, the exceptions register, the threat feeds and the EPSS
//! ranking, the VEX import, the notification centre, the queue's activity and the advisor.

use super::checklists::Checked;
use super::{Api, ApiResult};
use crate::session::Bearer;
use vectispire_contracts::advisor::{Advice, AdvisorStatus};
use vectispire_contracts::agent_activity::{Activity, UnroutableLabel, UnservedCredentialedScans};
use vectispire_contracts::api_inventory::GlobalAttackSurface;
use vectispire_contracts::attack_paths::AttackPathGraph;
use vectispire_contracts::blast_radius::{BlastRadiusReport, TopImpactPackage};
use vectispire_contracts::component_search::{InventorySummary, SearchResults};
use vectispire_contracts::exceptions::{PendingApprovals, RefuseRequest, Register, ReviewRequest};
use vectispire_contracts::issue_view::IssueView;
use vectispire_contracts::notification_center::{ChannelStatus, TestResult};
use vectispire_contracts::sbom_diff::SbomDiff;
use vectispire_contracts::threat_intel::{FleetSummary, ThreatIntelRecord, ThreatIntelStatus};
use vectispire_contracts::triage_history::{Dossier, RepositoryHistory};
use vectispire_contracts::vex_ingest::IngestionResult;

/// A query value, percent-encoded: everything but the unreserved characters.
#[must_use]
pub fn encoded(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                char::from(b).to_string()
            }
            other => format!("%{other:02X}"),
        })
        .collect()
}

impl Api {
    pub async fn component_search(
        &self,
        token: &Bearer,
        name: &str,
        version: &str,
    ) -> ApiResult<SearchResults> {
        let version = if version.trim().is_empty() {
            String::new()
        } else {
            format!("&version={}", encoded(version.trim()))
        };
        self.get(
            &format!("/api/v1/inventory/search?name={}{version}", encoded(name)),
            token,
        )
        .await
    }

    pub async fn component_versions(&self, token: &Bearer, name: &str) -> ApiResult<Vec<String>> {
        self.get(
            &format!("/api/v1/inventory/versions?name={}", encoded(name)),
            token,
        )
        .await
    }

    pub async fn inventory_summary(&self, token: &Bearer) -> ApiResult<InventorySummary> {
        self.get("/api/v1/inventory/summary", token).await
    }

    pub async fn sbom_diff(&self, token: &Bearer, from: i64, to: i64) -> ApiResult<SbomDiff> {
        self.get(
            &format!("/api/v1/sbom/diff?fromScanId={from}&toScanId={to}"),
            token,
        )
        .await
    }

    pub async fn sbom_diff_latest(&self, token: &Bearer, repository: i64) -> ApiResult<SbomDiff> {
        self.get(
            &format!("/api/v1/sbom/diff/latest?repositoryId={repository}"),
            token,
        )
        .await
    }

    pub async fn blast_radius(&self, token: &Bearer, query: &str) -> ApiResult<BlastRadiusReport> {
        self.get(
            &format!("/api/v1/blast-radius/explore?q={}", encoded(query)),
            token,
        )
        .await
    }

    pub async fn top_impact(&self, token: &Bearer) -> ApiResult<Vec<TopImpactPackage>> {
        self.get("/api/v1/blast-radius/top-impact?limit=20", token)
            .await
    }

    pub async fn attack_surface(&self, token: &Bearer) -> ApiResult<GlobalAttackSurface> {
        self.get("/api/v1/attack-surface", token).await
    }

    pub async fn purge_attack_surface(&self, token: &Bearer) -> ApiResult<()> {
        self.delete("/api/v1/attack-surface", token).await
    }

    pub async fn attack_paths(
        &self,
        token: &Bearer,
        limit: u32,
        offset: u32,
    ) -> ApiResult<Vec<AttackPathGraph>> {
        self.get(
            &format!("/api/v1/attack-paths/overview?limit={limit}&offset={offset}"),
            token,
        )
        .await
    }

    pub async fn history(
        &self,
        token: &Bearer,
        limit: u32,
        offset: u32,
    ) -> ApiResult<Vec<RepositoryHistory>> {
        self.get(
            &format!("/api/v1/history/repositories?limit={limit}&offset={offset}"),
            token,
        )
        .await
    }

    pub async fn dossier(&self, token: &Bearer, repository: i64) -> ApiResult<Dossier> {
        self.get(&format!("/api/v1/history/repositories/{repository}"), token)
            .await
    }

    pub async fn exceptions(&self, token: &Bearer, limit: u32, offset: u32) -> ApiResult<Register> {
        self.get(
            &format!("/api/v1/exceptions?limit={limit}&offset={offset}"),
            token,
        )
        .await
    }

    pub async fn review_exception(
        &self,
        token: &Bearer,
        issue: i64,
        review: &ReviewRequest,
    ) -> ApiResult<Register> {
        self.post(
            &format!("/api/v1/exceptions/{issue}/reviews"),
            review,
            Some(token),
        )
        .await
    }

    /// The four-eyes queue the reader sees (lot I §4).
    pub async fn pending_approvals(&self, token: &Bearer) -> ApiResult<PendingApprovals> {
        self.get("/api/v1/exceptions/pending", token).await
    }

    /// A second person grants an exception as it was asked.
    pub async fn approve_exception(&self, token: &Bearer, issue: i64) -> ApiResult<IssueView> {
        self.post(
            &format!("/api/v1/exceptions/{issue}/approve"),
            &serde_json::Value::Null,
            Some(token),
        )
        .await
    }

    /// An exception turned down by an approver, or withdrawn by its author.
    pub async fn refuse_exception(
        &self,
        token: &Bearer,
        issue: i64,
        reason: Option<String>,
    ) -> ApiResult<IssueView> {
        self.post(
            &format!("/api/v1/exceptions/{issue}/refuse"),
            &RefuseRequest { reason },
            Some(token),
        )
        .await
    }

    /// The signed audit dossier of a period, a zip — the audit trail's readers'.
    pub async fn audit_dossier(&self, token: &Bearer, from: &str, to: &str) -> Checked<Vec<u8>> {
        self.bytes(
            &format!(
                "/api/v1/audit-log/dossier.zip?from={}&to={}",
                encoded(from),
                encoded(to)
            ),
            token,
        )
        .await
    }

    pub async fn threat_intel(&self, token: &Bearer) -> ApiResult<ThreatIntelStatus> {
        self.get("/api/v1/threat-intel/status", token).await
    }

    pub async fn sync_threat_intel(&self, token: &Bearer) -> ApiResult<ThreatIntelStatus> {
        self.post(
            "/api/v1/threat-intel/sync",
            &serde_json::Value::Null,
            Some(token),
        )
        .await
    }

    pub async fn epss_priorities(&self, token: &Bearer) -> ApiResult<FleetSummary> {
        self.get("/api/v1/epss/priorities", token).await
    }

    pub async fn epss_lookup(&self, token: &Bearer, cve: &str) -> ApiResult<ThreatIntelRecord> {
        self.get(&format!("/api/v1/epss/cve/{}", encoded(cve.trim())), token)
            .await
    }

    /// The document as the person chose it, sent as it is: the server finds its shape.
    pub async fn ingest_vex(
        &self,
        token: &Bearer,
        document: &serde_json::Value,
    ) -> ApiResult<IngestionResult> {
        self.post("/api/v1/vex/ingest", document, Some(token)).await
    }

    pub async fn notification_channels(&self, token: &Bearer) -> ApiResult<Vec<ChannelStatus>> {
        self.get("/api/v1/notifications/channels", token).await
    }

    pub async fn test_channel(&self, token: &Bearer, channel: &str) -> ApiResult<TestResult> {
        self.post(
            &format!("/api/v1/notifications/test/{}", encoded(channel)),
            &serde_json::Value::Null,
            Some(token),
        )
        .await
    }

    pub async fn agent_activity(&self, token: &Bearer) -> ApiResult<Activity> {
        self.get("/api/v1/admin/agents/activity", token).await
    }

    pub async fn non_routables(&self, token: &Bearer) -> ApiResult<Vec<UnroutableLabel>> {
        self.get("/api/v1/admin/agents/non-routables", token).await
    }

    pub async fn credentialed_backlog(
        &self,
        token: &Bearer,
    ) -> ApiResult<UnservedCredentialedScans> {
        self.get("/api/v1/admin/agents/credentialed-backlog", token)
            .await
    }

    pub async fn advisor_status(&self, token: &Bearer) -> ApiResult<AdvisorStatus> {
        self.get("/api/v1/ai-advisor/status", token).await
    }

    pub async fn explain_cve(
        &self,
        token: &Bearer,
        cve: &str,
        language: &str,
    ) -> ApiResult<Advice> {
        self.post(
            &format!(
                "/api/v1/ai-advisor/explain/cve/{}?language={language}",
                encoded(cve.trim())
            ),
            &serde_json::Value::Null,
            Some(token),
        )
        .await
    }

    pub async fn explain_issue(
        &self,
        token: &Bearer,
        issue: i64,
        language: &str,
    ) -> ApiResult<Advice> {
        self.post(
            &format!("/api/v1/ai-advisor/explain/issue/{issue}?language={language}"),
            &serde_json::Value::Null,
            Some(token),
        )
        .await
    }

    /// The trail as CSV, as the server writes it.
    pub async fn history_csv(&self, token: &Bearer, repository: i64) -> ApiResult<String> {
        self.text(
            self.http.get(self.url(&format!(
                "/api/v1/history/repositories/{repository}/export.csv"
            ))),
            token,
        )
        .await
    }
}
