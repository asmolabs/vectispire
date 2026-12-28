//! The OWASP screens' calls: the grid, its CSV and its weekly record, a category's declaration, and a
//! repository's model-written report.

use super::{Api, ApiResult};
use crate::session::Bearer;
use vectispire_contracts::compliance::soa::{Declaration, DeclarationRequest};
use vectispire_contracts::owasp::coverage::DeclaredGrid;
use vectispire_contracts::owasp::review::Report;
use vectispire_contracts::owasp::weekly::WeeklyCoverage;

/// What a grid is computed over: the reader's estate, or one project or solution of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OwaspScope {
    #[default]
    Estate,
    Project(i64),
    Solution(i64),
}

impl OwaspScope {
    /// The query string's scope, with `?` or `&` before it as `first` says.
    pub(super) fn query(self, first: bool) -> String {
        let lead = if first { "?" } else { "&" };
        match self {
            Self::Estate => String::new(),
            Self::Project(id) => format!("{lead}projectId={id}"),
            Self::Solution(id) => format!("{lead}solutionId={id}"),
        }
    }
}

impl Api {
    pub async fn owasp_coverage(
        &self,
        token: &Bearer,
        scope: OwaspScope,
    ) -> ApiResult<DeclaredGrid> {
        self.get(
            &format!("/api/v1/owasp/coverage{}", scope.query(true)),
            token,
        )
        .await
    }

    pub async fn owasp_weekly(
        &self,
        token: &Bearer,
        scope: OwaspScope,
    ) -> ApiResult<WeeklyCoverage> {
        self.get(
            &format!("/api/v1/owasp/coverage/weekly{}", scope.query(true)),
            token,
        )
        .await
    }

    /// The grid as the server writes its CSV, in `language` (`en` or `fr`).
    pub async fn owasp_csv(
        &self,
        token: &Bearer,
        scope: OwaspScope,
        language: &str,
    ) -> ApiResult<String> {
        self.text(
            self.http.get(self.url(&format!(
                "/api/v1/owasp/coverage/export.csv?language={language}{}",
                scope.query(false)
            ))),
            token,
        )
        .await
    }

    pub async fn declare_owasp(
        &self,
        token: &Bearer,
        category: &str,
        request: &DeclarationRequest,
    ) -> ApiResult<Declaration> {
        self.put(
            &format!("/api/v1/owasp/coverage/{category}/declaration"),
            request,
            token,
        )
        .await
    }

    pub async fn owasp_report(&self, token: &Bearer, repository: i64) -> ApiResult<Report> {
        self.get(
            &format!("/api/v1/repositories/{repository}/owasp-review"),
            token,
        )
        .await
    }

    pub async fn request_owasp_report(&self, token: &Bearer, repository: i64) -> ApiResult<Report> {
        self.post(
            &format!("/api/v1/repositories/{repository}/owasp-review"),
            &serde_json::json!({}),
            Some(token),
        )
        .await
    }
}
