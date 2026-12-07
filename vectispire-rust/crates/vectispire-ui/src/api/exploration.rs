//! The exploration and threat screens' calls: the component inventory, two scans compared, the blast radius,
//! the attack surface and paths, the triage history, the exceptions register, the threat feeds and the EPSS
//! ranking, the VEX import, the notification centre, the queue's activity and the advisor.

use super::{Api, ApiFailure, ApiResult};
use vectispire_domain::advisor::{Advice, AdvisorStatus};
use vectispire_domain::agent_activity::{Activity, UnroutableLabel, UnservedCredentialedScans};
use vectispire_domain::api_inventory::GlobalAttackSurface;
use vectispire_domain::attack_paths::AttackPathGraph;
use vectispire_domain::blast_radius::{BlastRadiusReport, TopImpactPackage};
use vectispire_domain::component_search::SearchResults;
use vectispire_domain::exceptions::{Register, ReviewRequest};
use vectispire_domain::notification_center::{ChannelStatus, TestResult};
use vectispire_domain::sbom_diff::SbomDiff;
use vectispire_domain::threat_intel::{FleetSummary, ThreatIntelRecord, ThreatIntelStatus};
use vectispire_domain::triage_history::{Dossier, RepositoryHistory};
use vectispire_domain::vex_ingest::IngestionResult;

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
        token: &str,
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

    pub async fn component_versions(&self, token: &str, name: &str) -> ApiResult<Vec<String>> {
        self.get(
            &format!("/api/v1/inventory/versions?name={}", encoded(name)),
            token,
        )
        .await
    }

    pub async fn sbom_diff(&self, token: &str, from: i64, to: i64) -> ApiResult<SbomDiff> {
        self.get(
            &format!("/api/v1/sbom/diff?fromScanId={from}&toScanId={to}"),
            token,
        )
        .await
    }

    pub async fn sbom_diff_latest(&self, token: &str, repository: i64) -> ApiResult<SbomDiff> {
        self.get(
            &format!("/api/v1/sbom/diff/latest?repositoryId={repository}"),
            token,
        )
        .await
    }

    pub async fn blast_radius(&self, token: &str, query: &str) -> ApiResult<BlastRadiusReport> {
        self.get(
            &format!("/api/v1/blast-radius/explore?q={}", encoded(query)),
            token,
        )
        .await
    }

    pub async fn top_impact(&self, token: &str) -> ApiResult<Vec<TopImpactPackage>> {
        self.get("/api/v1/blast-radius/top-impact?limit=20", token)
            .await
    }

    pub async fn attack_surface(&self, token: &str) -> ApiResult<GlobalAttackSurface> {
        self.get("/api/v1/attack-surface", token).await
    }

    pub async fn purge_attack_surface(&self, token: &str) -> ApiResult<()> {
        self.delete("/api/v1/attack-surface", token).await
    }

    pub async fn attack_paths(
        &self,
        token: &str,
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
        token: &str,
        limit: u32,
        offset: u32,
    ) -> ApiResult<Vec<RepositoryHistory>> {
        self.get(
            &format!("/api/v1/history/repositories?limit={limit}&offset={offset}"),
            token,
        )
        .await
    }

    pub async fn dossier(&self, token: &str, repository: i64) -> ApiResult<Dossier> {
        self.get(&format!("/api/v1/history/repositories/{repository}"), token)
            .await
    }

    pub async fn exceptions(&self, token: &str, limit: u32, offset: u32) -> ApiResult<Register> {
        self.get(
            &format!("/api/v1/exceptions?limit={limit}&offset={offset}"),
            token,
        )
        .await
    }

    pub async fn review_exception(
        &self,
        token: &str,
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

    pub async fn threat_intel(&self, token: &str) -> ApiResult<ThreatIntelStatus> {
        self.get("/api/v1/threat-intel/status", token).await
    }

    pub async fn sync_threat_intel(&self, token: &str) -> ApiResult<ThreatIntelStatus> {
        self.post(
            "/api/v1/threat-intel/sync",
            &serde_json::Value::Null,
            Some(token),
        )
        .await
    }

    pub async fn epss_priorities(&self, token: &str) -> ApiResult<FleetSummary> {
        self.get("/api/v1/epss/priorities", token).await
    }

    pub async fn epss_lookup(&self, token: &str, cve: &str) -> ApiResult<ThreatIntelRecord> {
        self.get(&format!("/api/v1/epss/cve/{}", encoded(cve.trim())), token)
            .await
    }

    /// The document as the person chose it, sent as it is: the server finds its shape.
    pub async fn ingest_vex(
        &self,
        token: &str,
        document: &serde_json::Value,
    ) -> ApiResult<IngestionResult> {
        self.post("/api/v1/vex/ingest", document, Some(token)).await
    }

    pub async fn notification_channels(&self, token: &str) -> ApiResult<Vec<ChannelStatus>> {
        self.get("/api/v1/notifications/channels", token).await
    }

    pub async fn test_channel(&self, token: &str, channel: &str) -> ApiResult<TestResult> {
        self.post(
            &format!("/api/v1/notifications/test/{}", encoded(channel)),
            &serde_json::Value::Null,
            Some(token),
        )
        .await
    }

    pub async fn agent_activity(&self, token: &str) -> ApiResult<Activity> {
        self.get("/api/v1/admin/agents/activity", token).await
    }

    pub async fn non_routables(&self, token: &str) -> ApiResult<Vec<UnroutableLabel>> {
        self.get("/api/v1/admin/agents/non-routables", token).await
    }

    pub async fn credentialed_backlog(&self, token: &str) -> ApiResult<UnservedCredentialedScans> {
        self.get("/api/v1/admin/agents/credentialed-backlog", token)
            .await
    }

    pub async fn advisor_status(&self, token: &str) -> ApiResult<AdvisorStatus> {
        self.get("/api/v1/ai-advisor/status", token).await
    }

    pub async fn explain_cve(&self, token: &str, cve: &str, language: &str) -> ApiResult<Advice> {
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
        token: &str,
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
    pub async fn history_csv(&self, token: &str, repository: i64) -> ApiResult<String> {
        let failed = |status: u16, detail: String| ApiFailure {
            status,
            code: None,
            detail,
        };
        let response = self
            .http
            .get(self.url(&format!(
                "/api/v1/history/repositories/{repository}/export.csv"
            )))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| failed(0, e.to_string()))?;
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(failed(status, String::new()));
        }
        response
            .text()
            .await
            .map_err(|e| failed(status, e.to_string()))
    }
}
