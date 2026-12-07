//! The integrations' calls: the registry, the forge connections with their discoveries, selection and import,
//! the tickets on an issue, a repository's API surface and the repositories filed twice.

use super::{Api, ApiFailure, ApiResult};
use serde::Serialize;
use uuid::Uuid;
use vectispire_domain::api_inventory::RepositoryApis;
use vectispire_domain::duplicates::DuplicateTarget;
use vectispire_domain::forges::discovery::{ForgeDiscoveryView, RepositoryPage};
use vectispire_domain::forges::selection::{
    ForgeCandidatePage, ForgeImportPreview, ForgeImportResult, ForgeSelection, ImportRequest,
    SelectionChange,
};
use vectispire_domain::forges::{
    ForgeConnectionChange, ForgeConnectionRequest, ForgeConnectionView, ForgeTokenReplacement,
};
use vectispire_domain::integrations::{IntegrationEnabled, IntegrationView};
use vectispire_domain::issue_view::IssueView;
use vectispire_domain::tickets::links::{AttachTicketRequest, IssueTicketView, LinkRequest};

#[derive(Serialize)]
struct Nothing {}

impl Api {
    pub async fn integrations(&self, token: &str) -> ApiResult<Vec<IntegrationView>> {
        self.get("/api/v1/integrations", token).await
    }

    pub async fn switch_integration(
        &self,
        token: &str,
        key: &str,
        enabled: bool,
    ) -> ApiResult<IntegrationView> {
        self.put(
            &format!("/api/v1/integrations/{key}/enabled"),
            &IntegrationEnabled {
                enabled: Some(enabled),
            },
            token,
        )
        .await
    }

    pub async fn forge_connections(&self, token: &str) -> ApiResult<Vec<ForgeConnectionView>> {
        self.get("/api/v1/forge-connections", token).await
    }

    pub async fn create_forge_connection(
        &self,
        token: &str,
        request: &ForgeConnectionRequest,
    ) -> ApiResult<ForgeConnectionView> {
        self.post("/api/v1/forge-connections", request, Some(token))
            .await
    }

    pub async fn change_forge_connection(
        &self,
        token: &str,
        id: Uuid,
        change: &ForgeConnectionChange,
    ) -> ApiResult<ForgeConnectionView> {
        self.patch(&format!("/api/v1/forge-connections/{id}"), change, token)
            .await
    }

    pub async fn replace_forge_token(
        &self,
        token: &str,
        id: Uuid,
        new_token: String,
    ) -> ApiResult<ForgeConnectionView> {
        self.put(
            &format!("/api/v1/forge-connections/{id}/token"),
            &ForgeTokenReplacement {
                token: Some(new_token),
            },
            token,
        )
        .await
    }

    pub async fn delete_forge_connection(&self, token: &str, id: Uuid) -> ApiResult<()> {
        self.delete(&format!("/api/v1/forge-connections/{id}"), token)
            .await
    }

    pub async fn request_discovery(&self, token: &str, id: Uuid) -> ApiResult<ForgeDiscoveryView> {
        self.post(
            &format!("/api/v1/forge-connections/{id}/discoveries"),
            &Nothing {},
            Some(token),
        )
        .await
    }

    pub async fn discovery(
        &self,
        token: &str,
        id: Uuid,
        discovery: i64,
    ) -> ApiResult<ForgeDiscoveryView> {
        self.get(
            &format!("/api/v1/forge-connections/{id}/discoveries/{discovery}"),
            token,
        )
        .await
    }

    pub async fn discovered(
        &self,
        token: &str,
        id: Uuid,
        discovery: i64,
        change: &str,
        offset: u32,
    ) -> ApiResult<RepositoryPage> {
        self.get(
            &format!("/api/v1/forge-connections/{id}/discoveries/{discovery}/repositories?change={change}&limit=100&offset={offset}"),
            token,
        )
        .await
    }

    pub async fn candidates(
        &self,
        token: &str,
        id: Uuid,
        discovery: i64,
        offset: u32,
    ) -> ApiResult<ForgeCandidatePage> {
        self.get(
            &format!("/api/v1/forge-connections/{id}/discoveries/{discovery}/selection?limit=100&offset={offset}"),
            token,
        )
        .await
    }

    pub async fn change_selection(
        &self,
        token: &str,
        id: Uuid,
        discovery: i64,
        change: &SelectionChange,
    ) -> ApiResult<ForgeSelection> {
        self.post(
            &format!("/api/v1/forge-connections/{id}/discoveries/{discovery}/selection"),
            change,
            Some(token),
        )
        .await
    }

    pub async fn preview_import(
        &self,
        token: &str,
        id: Uuid,
        request: &ImportRequest,
    ) -> ApiResult<ForgeImportPreview> {
        self.post(
            &format!("/api/v1/forge-connections/{id}/imports/preview"),
            request,
            Some(token),
        )
        .await
    }

    pub async fn import(
        &self,
        token: &str,
        id: Uuid,
        request: &ImportRequest,
    ) -> ApiResult<ForgeImportResult> {
        self.post(
            &format!("/api/v1/forge-connections/{id}/imports"),
            request,
            Some(token),
        )
        .await
    }

    pub async fn issue_tickets(&self, token: &str, issue: i64) -> ApiResult<Vec<IssueTicketView>> {
        self.get(&format!("/api/v1/issues/{issue}/tickets"), token)
            .await
    }

    pub async fn link_ticket(
        &self,
        token: &str,
        issue: i64,
        request: &LinkRequest,
    ) -> ApiResult<IssueTicketView> {
        self.post(
            &format!("/api/v1/issues/{issue}/tickets"),
            request,
            Some(token),
        )
        .await
    }

    pub async fn attach_ticket(
        &self,
        token: &str,
        issue: i64,
        request: &AttachTicketRequest,
    ) -> ApiResult<IssueView> {
        self.put(&format!("/api/v1/issues/{issue}/ticket"), request, token)
            .await
    }

    pub async fn repository_apis(&self, token: &str, repository: i64) -> ApiResult<RepositoryApis> {
        self.get(&format!("/api/v1/repositories/{repository}/apis"), token)
            .await
    }

    pub async fn clear_repository_apis(&self, token: &str, repository: i64) -> ApiResult<()> {
        self.delete(&format!("/api/v1/repositories/{repository}/apis"), token)
            .await
    }

    /// The synthesized OpenAPI document, as the server wrote it — shown, never parsed.
    pub async fn openapi_document(&self, token: &str, repository: i64) -> ApiResult<String> {
        let response = self
            .http
            .get(self.url(&format!(
                "/api/v1/repositories/{repository}/apis/export/openapi"
            )))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| ApiFailure {
                status: 0,
                code: None,
                detail: e.to_string(),
            })?;
        let status = response.status().as_u16();
        let text = response.text().await.unwrap_or_default();
        if (200..300).contains(&status) {
            return Ok(text);
        }
        Err(
            match serde_json::from_str::<vectispire_domain::problem::Problem>(&text) {
                Ok(problem) => ApiFailure {
                    status,
                    code: problem.code,
                    detail: problem.detail.unwrap_or_default(),
                },
                Err(_) => ApiFailure {
                    status,
                    code: None,
                    detail: text.chars().take(200).collect(),
                },
            },
        )
    }

    pub async fn duplicate_repositories(&self, token: &str) -> ApiResult<Vec<DuplicateTarget>> {
        self.get("/api/v1/repositories/duplicates", token).await
    }
}
