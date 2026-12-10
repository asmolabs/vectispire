//! The posture screens' calls: the dashboard and its series, the security and quality overviews, the
//! scorecards and the simulation, the remediation views, a scope's compliance, the compliance progression.

use super::{Api, ApiResult};
use vectispire_domain::compliance::history::Series;
use vectispire_domain::posture::analytics::PostureTrendAnalytics;
use vectispire_domain::posture::dashboard::DashboardOverview;
use vectispire_domain::posture::quality::QualityOverview;
use vectispire_domain::posture::remediation::{
    HighImpactFix, RemediationCoverage, RemediationDistribution, SecurityDebtReport,
};
use vectispire_domain::posture::security::SecurityOverview;
use vectispire_domain::posture::trends::Trends;
use vectispire_domain::scope::ScopeKind;
use vectispire_domain::scope_compliance::ScopeCompliance;
use vectispire_domain::scorecard::simulation::{ScoreSimulation, SimulationQuery};
use vectispire_domain::scorecard::{PortfolioScorecard, SecurityScorecard};
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::secret::Secret;

/// The query string of the simulation's weights: only those set are sent.
fn weights(query: &SimulationQuery) -> String {
    let pairs: Vec<String> = [
        ("exploited", query.exploited),
        ("critical", query.critical),
        ("high", query.high),
        ("medium", query.medium),
        ("low", query.low),
        ("licence", query.licence),
        ("k", query.k),
    ]
    .iter()
    .filter_map(|(name, value)| value.map(|v| format!("{name}={v}")))
    .collect();
    if pairs.is_empty() {
        String::new()
    } else {
        format!("?{}", pairs.join("&"))
    }
}

impl Api {
    pub async fn dashboard(&self, token: &Secret) -> ApiResult<DashboardOverview> {
        self.get("/api/v1/dashboard", token).await
    }

    pub async fn trends(&self, token: &Secret, days: u32) -> ApiResult<Trends> {
        self.get(&format!("/api/v1/dashboard/trends?days={days}"), token)
            .await
    }

    pub async fn posture_analytics(
        &self,
        token: &Secret,
        days: u32,
    ) -> ApiResult<PostureTrendAnalytics> {
        self.get(
            &format!("/api/v1/dashboard/posture-analytics?days={days}"),
            token,
        )
        .await
    }

    pub async fn security_overview(&self, token: &Secret) -> ApiResult<SecurityOverview> {
        self.get("/api/v1/security/overview", token).await
    }

    pub async fn quality_overview(&self, token: &Secret) -> ApiResult<QualityOverview> {
        self.get("/api/v1/quality/overview", token).await
    }

    pub async fn portfolio(&self, token: &Secret) -> ApiResult<PortfolioScorecard> {
        self.get("/api/v1/scorecards/global", token).await
    }

    pub async fn scorecard(
        &self,
        token: &Secret,
        target: ScanTarget,
    ) -> ApiResult<SecurityScorecard> {
        let path = match target {
            ScanTarget::Repository(id) => format!("/api/v1/scorecards/repositories/{}", id.0),
            ScanTarget::Container(id) => format!("/api/v1/scorecards/containers/{}", id.0),
        };
        self.get(&path, token).await
    }

    pub async fn simulation(
        &self,
        token: &Secret,
        query: &SimulationQuery,
    ) -> ApiResult<ScoreSimulation> {
        self.get(
            &format!("/api/v1/scorecards/simulation{}", weights(query)),
            token,
        )
        .await
    }

    pub async fn debt(&self, token: &Secret) -> ApiResult<SecurityDebtReport> {
        self.get("/api/v1/remediation/debt", token).await
    }

    pub async fn high_impact_fixes(
        &self,
        token: &Secret,
        limit: u32,
    ) -> ApiResult<Vec<HighImpactFix>> {
        self.get(
            &format!("/api/v1/remediation/high-impact-fixes?limit={limit}"),
            token,
        )
        .await
    }

    pub async fn remediation_coverage(&self, token: &Secret) -> ApiResult<RemediationCoverage> {
        self.get("/api/v1/remediation/coverage", token).await
    }

    pub async fn remediation_distribution(
        &self,
        token: &Secret,
        days: u32,
    ) -> ApiResult<RemediationDistribution> {
        self.get(
            &format!("/api/v1/remediation/distribution?days={days}"),
            token,
        )
        .await
    }

    pub async fn scope_compliance(
        &self,
        token: &Secret,
        kind: ScopeKind,
        id: i64,
    ) -> ApiResult<ScopeCompliance> {
        let path = match kind {
            ScopeKind::Project => format!("/api/v1/projects/{id}/compliance"),
            ScopeKind::Solution => format!("/api/v1/solutions/{id}/compliance"),
        };
        self.get(&path, token).await
    }

    pub async fn compliance_history(&self, token: &Secret) -> ApiResult<Vec<Series>> {
        self.get("/api/v1/compliance/history", token).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_weights_set_are_sent() {
        assert_eq!(weights(&SimulationQuery::default()), "");
        assert_eq!(
            weights(&SimulationQuery {
                high: Some(5.0),
                k: Some(40.5),
                ..SimulationQuery::default()
            }),
            "?high=5&k=40.5"
        );
    }
}
