//! API calls for the dedicated OWASP ASVS 5.0 project assessment screens (`/asvs`, `/projects/:id/asvs`).

use super::{Api, ApiResult};
use crate::session::Bearer;
use vectispire_contracts::asvs::{
    AsvsEntryRequest, AsvsLevelRequest, AsvsOverview, AsvsProjectView,
};

impl Api {
    pub async fn asvs_overview(&self, token: &Bearer, lang: &str) -> ApiResult<AsvsOverview> {
        self.get(&format!("/api/v1/asvs?lang={lang}"), token).await
    }

    pub async fn project_asvs(
        &self,
        token: &Bearer,
        project_id: i64,
        lang: &str,
    ) -> ApiResult<AsvsProjectView> {
        self.get(
            &format!("/api/v1/projects/{project_id}/asvs?lang={lang}"),
            token,
        )
        .await
    }

    pub async fn set_project_asvs_level(
        &self,
        token: &Bearer,
        project_id: i64,
        lang: &str,
        request: &AsvsLevelRequest,
    ) -> ApiResult<AsvsProjectView> {
        self.put(
            &format!("/api/v1/projects/{project_id}/asvs/level?lang={lang}"),
            request,
            token,
        )
        .await
    }

    pub async fn save_project_asvs_entry(
        &self,
        token: &Bearer,
        project_id: i64,
        req_id: &str,
        lang: &str,
        request: &AsvsEntryRequest,
    ) -> ApiResult<AsvsProjectView> {
        self.put(
            &format!("/api/v1/projects/{project_id}/asvs/requirements/{req_id}?lang={lang}"),
            request,
            token,
        )
        .await
    }

    pub async fn export_project_asvs_csv(
        &self,
        token: &Bearer,
        project_id: i64,
        lang: &str,
    ) -> ApiResult<String> {
        self.text(
            self.http.get(self.url(&format!(
                "/api/v1/projects/{project_id}/asvs/export.csv?lang={lang}"
            ))),
            token,
        )
        .await
    }

    pub async fn export_project_asvs_json(
        &self,
        token: &Bearer,
        project_id: i64,
        lang: &str,
    ) -> ApiResult<String> {
        self.text(
            self.http.get(self.url(&format!(
                "/api/v1/projects/{project_id}/asvs/export.json?lang={lang}"
            ))),
            token,
        )
        .await
    }
}
