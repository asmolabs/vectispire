//! The calls of a project's reports and plugins, a repository's imports, badge and scan, and the remediation
//! and OWASP views narrowed to a scope: what the Angular screens did and this interface had no call for.
//!
//! **Every query string is built by a pure function** ([`RemediationScope::query`], [`WeeklyWindow::query`]) so
//! that a test reads the request without a server: the remediation routes refuse an unknown parameter
//! (`deny_unknown_fields`), and a misspelt one would be a 400 on a screen nobody had reason to open.

use super::checklists::Checked;
use super::signed_in;
use super::{Api, ApiFailure, ApiResult, OwaspScope, Refused, encoded};
use crate::session::{Bearer, Credential};
use vectispire_contracts::imports::views::{
    CoverageImportView, SarifImportView, TestReportImportView,
};
use vectispire_contracts::owasp::weekly::WeeklyCoverage;
use vectispire_contracts::plugins::PluginActivationView;
use vectispire_contracts::posture::remediation::{
    HighImpactFix, RemediationCoverage, SecurityDebtReport,
};
use vectispire_contracts::report_plugins::ReportPluginActivationView;
use vectispire_contracts::report_runs::RunView;
use vectispire_contracts::scorecard::BadgeState;

/// The header a report's package carries: whether the installation still stands by it (decision 0035 §4).
pub const DOCUMENT_STATUS_HEADER: &str = "vectispire-document-status";

/// A produced run's package, and whether its manifest was withdrawn when it was served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportPackage {
    pub bytes: Vec<u8>,
    /// The server's word at the instant of the download: the row on screen may predate a withdrawal.
    pub withdrawn: bool,
}

/// What a remediation view is computed over: the whole estate the reader sees, or one target of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RemediationScope {
    #[default]
    Estate,
    Repository(i64),
    Container(i64),
}

impl RemediationScope {
    /// `repositoryId` or `containerId`, and `limit` when one is asked: the Rust routes' names, which refuse any
    /// other (Java's `repoId` is a 400 here).
    #[must_use]
    pub fn query(self, limit: Option<u32>) -> String {
        let mut pairs = Vec::new();
        match self {
            Self::Estate => {}
            Self::Repository(id) => pairs.push(format!("repositoryId={id}")),
            Self::Container(id) => pairs.push(format!("containerId={id}")),
        }
        if let Some(limit) = limit {
            pairs.push(format!("limit={limit}"));
        }
        if pairs.is_empty() {
            String::new()
        } else {
            format!("?{}", pairs.join("&"))
        }
    }

    /// The scope as a select's value — `estate`, `repo:<id>`, `container:<id>` — and back.
    #[must_use]
    pub fn value(self) -> String {
        match self {
            Self::Estate => "estate".to_owned(),
            Self::Repository(id) => format!("repo:{id}"),
            Self::Container(id) => format!("container:{id}"),
        }
    }

    #[must_use]
    pub fn parse(value: &str) -> Self {
        match value.split_once(':') {
            Some(("repo", id)) => id.parse().map_or(Self::Estate, Self::Repository),
            Some(("container", id)) => id.parse().map_or(Self::Estate, Self::Container),
            _ => Self::Estate,
        }
    }
}

/// The weeks a weekly view asks for: the server's default (twelve weeks to the current one), or a range of
/// `yyyy-MM-dd` days, either end left to the server when blank.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WeeklyWindow {
    pub from: Option<String>,
    pub to: Option<String>,
}

impl WeeklyWindow {
    /// The query string, the scope's first, `from` and `to` after it — nothing for the default.
    #[must_use]
    pub fn query(&self, scope: OwaspScope) -> String {
        let mut query = scope.query(true);
        for (name, value) in [("from", &self.from), ("to", &self.to)] {
            if let Some(value) = value.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
                query.push(if query.is_empty() { '?' } else { '&' });
                query.push_str(&format!("{name}={}", encoded(value)));
            }
        }
        query
    }
}

impl Api {
    // ------------------------------------------------------------------ a project's report plugins and runs

    pub async fn project_report_plugins(
        &self,
        token: &Bearer,
        project: i64,
    ) -> ApiResult<Vec<ReportPluginActivationView>> {
        self.get(&format!("/api/v1/projects/{project}/report-plugins"), token)
            .await
    }

    pub async fn activate_report_plugin(
        &self,
        token: &Bearer,
        project: i64,
        plugin: &str,
    ) -> ApiResult<ReportPluginActivationView> {
        self.put(
            &format!(
                "/api/v1/projects/{project}/report-plugins/{}",
                encoded(plugin)
            ),
            &serde_json::json!({}),
            token,
        )
        .await
    }

    pub async fn deactivate_report_plugin(
        &self,
        token: &Bearer,
        project: i64,
        plugin: &str,
    ) -> ApiResult<()> {
        self.delete(
            &format!(
                "/api/v1/projects/{project}/report-plugins/{}",
                encoded(plugin)
            ),
            token,
        )
        .await
    }

    /// Newest first, the latest 200.
    pub async fn project_reports(&self, token: &Bearer, project: i64) -> ApiResult<Vec<RunView>> {
        self.get(&format!("/api/v1/projects/{project}/reports"), token)
            .await
    }

    /// Queued: answered 202 with the run, pending.
    pub async fn request_report(
        &self,
        token: &Bearer,
        project: i64,
        plugin: &str,
    ) -> ApiResult<RunView> {
        self.post(
            &format!("/api/v1/projects/{project}/reports"),
            &serde_json::json!({ "pluginId": plugin }),
            Some(token),
        )
        .await
    }

    /// A produced run's package, with the header that says whether it still stands — which [`Api::bytes`]
    /// does not keep.
    pub async fn report_document(
        &self,
        token: &Bearer,
        project: i64,
        run: i64,
    ) -> Checked<ReportPackage> {
        let response = self
            .exchange(
                self.http.get(self.url(&format!(
                    "/api/v1/projects/{project}/reports/{run}/document"
                ))),
                Credential::Session(
                    signed_in(token).map_err(|failure| Box::new(Refused::plain(failure)))?,
                ),
            )
            .await
            .map_err(|failure| Box::new(Refused::plain(failure)))?;
        let status = response.status().as_u16();
        if (200..300).contains(&status) {
            let withdrawn = response
                .headers()
                .get(DOCUMENT_STATUS_HEADER)
                .and_then(|v| v.to_str().ok())
                == Some("withdrawn");
            let bytes = response
                .bytes()
                .await
                .map_err(|e| Box::new(Refused::plain(ApiFailure::plain(status, e.to_string()))))?;
            return Ok(ReportPackage {
                bytes: bytes.to_vec(),
                withdrawn,
            });
        }
        let text = response.text().await.unwrap_or_default();
        Err(Box::new(Refused::read(status, &text)))
    }

    /// The project's whole triaged state, signed: `project-<id>-export.zip`.
    pub async fn project_export(&self, token: &Bearer, project: i64) -> Checked<Vec<u8>> {
        self.bytes(&format!("/api/v1/projects/{project}/export"), token)
            .await
    }

    /// The project's components in CycloneDX, with its VEX statements.
    pub async fn project_cyclonedx(&self, token: &Bearer, project: i64) -> Checked<Vec<u8>> {
        self.bytes(
            &format!("/api/v1/cyclonedx/projects/{project}/cyclonedx-vex.json"),
            token,
        )
        .await
    }

    // ------------------------------------------------------------------ a project's scan plugins

    pub async fn project_plugins(
        &self,
        token: &Bearer,
        project: i64,
    ) -> ApiResult<Vec<PluginActivationView>> {
        self.get(&format!("/api/v1/projects/{project}/plugins"), token)
            .await
    }

    pub async fn activate_plugin(
        &self,
        token: &Bearer,
        project: i64,
        plugin: &str,
    ) -> ApiResult<PluginActivationView> {
        self.put(
            &format!("/api/v1/projects/{project}/plugins/{}", encoded(plugin)),
            &serde_json::json!({}),
            token,
        )
        .await
    }

    pub async fn deactivate_plugin(
        &self,
        token: &Bearer,
        project: i64,
        plugin: &str,
    ) -> ApiResult<()> {
        self.delete(
            &format!("/api/v1/projects/{project}/plugins/{}", encoded(plugin)),
            token,
        )
        .await
    }

    // ------------------------------------------------------------------ a repository's imports and badge

    pub async fn sarif_imports(
        &self,
        token: &Bearer,
        repository: i64,
    ) -> ApiResult<Vec<SarifImportView>> {
        self.get(
            &format!("/api/v1/repositories/{repository}/sarif-imports"),
            token,
        )
        .await
    }

    pub async fn coverage_imports(
        &self,
        token: &Bearer,
        repository: i64,
    ) -> ApiResult<Vec<CoverageImportView>> {
        self.get(
            &format!("/api/v1/repositories/{repository}/coverage-imports"),
            token,
        )
        .await
    }

    pub async fn test_report_imports(
        &self,
        token: &Bearer,
        repository: i64,
    ) -> ApiResult<Vec<TestReportImportView>> {
        self.get(
            &format!("/api/v1/repositories/{repository}/test-report-imports"),
            token,
        )
        .await
    }

    pub async fn repository_badge(&self, token: &Bearer, repository: i64) -> ApiResult<BadgeState> {
        self.get(
            &format!("/api/v1/scorecards/repositories/{repository}/badge"),
            token,
        )
        .await
    }

    pub async fn publish_badge(&self, token: &Bearer, repository: i64) -> ApiResult<BadgeState> {
        self.post(
            &format!("/api/v1/scorecards/repositories/{repository}/badge"),
            &serde_json::json!({}),
            Some(token),
        )
        .await
    }

    pub async fn revoke_badge(&self, token: &Bearer, repository: i64) -> ApiResult<BadgeState> {
        self.delete(
            &format!("/api/v1/scorecards/repositories/{repository}/badge"),
            token,
        )
        .await
    }

    // ------------------------------------------------------------------ the remediation, narrowed

    pub async fn debt_of(
        &self,
        token: &Bearer,
        scope: RemediationScope,
    ) -> ApiResult<SecurityDebtReport> {
        self.get(
            &format!("/api/v1/remediation/debt{}", scope.query(None)),
            token,
        )
        .await
    }

    /// The work order, 1 to 50 lines.
    pub async fn fixes_of(
        &self,
        token: &Bearer,
        scope: RemediationScope,
        limit: u32,
    ) -> ApiResult<Vec<HighImpactFix>> {
        self.get(
            &format!(
                "/api/v1/remediation/high-impact-fixes{}",
                scope.query(Some(limit))
            ),
            token,
        )
        .await
    }

    pub async fn coverage_of(
        &self,
        token: &Bearer,
        scope: RemediationScope,
    ) -> ApiResult<RemediationCoverage> {
        self.get(
            &format!("/api/v1/remediation/coverage{}", scope.query(None)),
            token,
        )
        .await
    }

    // ------------------------------------------------------------------ OWASP

    pub async fn owasp_weekly_window(
        &self,
        token: &Bearer,
        scope: OwaspScope,
        window: &WeeklyWindow,
    ) -> ApiResult<WeeklyCoverage> {
        self.get(
            &format!("/api/v1/owasp/coverage/weekly{}", window.query(scope)),
            token,
        )
        .await
    }

    /// The newest report as a PDF, in `language` (`en` or `fr`).
    pub async fn owasp_review_pdf(
        &self,
        token: &Bearer,
        repository: i64,
        language: &str,
    ) -> Checked<Vec<u8>> {
        self.bytes(
            &format!(
                "/api/v1/repositories/{repository}/owasp-review/export.pdf?language={}",
                encoded(language)
            ),
            token,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::{OwaspScope, RemediationScope, WeeklyWindow};

    #[test]
    fn a_remediation_scope_names_one_target_by_the_routes_own_parameter() {
        assert_eq!(RemediationScope::Estate.query(None), "");
        assert_eq!(RemediationScope::Estate.query(Some(10)), "?limit=10");
        assert_eq!(
            RemediationScope::Repository(4).query(Some(25)),
            "?repositoryId=4&limit=25"
        );
        assert_eq!(RemediationScope::Container(9).query(None), "?containerId=9");
    }

    #[test]
    fn a_scope_survives_its_select() {
        for scope in [
            RemediationScope::Estate,
            RemediationScope::Repository(3),
            RemediationScope::Container(12),
        ] {
            assert_eq!(RemediationScope::parse(&scope.value()), scope);
        }
        assert_eq!(RemediationScope::parse("repo:x"), RemediationScope::Estate);
        assert_eq!(RemediationScope::parse(""), RemediationScope::Estate);
    }

    #[test]
    fn a_weekly_window_sends_only_what_was_chosen() {
        let default = WeeklyWindow::default();
        assert_eq!(default.query(OwaspScope::Estate), "");
        assert_eq!(default.query(OwaspScope::Project(2)), "?projectId=2");
        let range = WeeklyWindow {
            from: Some("2026-01-05".to_owned()),
            to: Some(" ".to_owned()),
        };
        assert_eq!(range.query(OwaspScope::Estate), "?from=2026-01-05");
        let both = WeeklyWindow {
            from: Some("2026-01-05".to_owned()),
            to: Some("2026-03-30".to_owned()),
        };
        assert_eq!(
            both.query(OwaspScope::Solution(7)),
            "?solutionId=7&from=2026-01-05&to=2026-03-30"
        );
    }
}
