//! The integrations' calls: the registry, the forge connections with their discoveries, selection and import,
//! the tickets on an issue, a repository's API surface and the repositories filed twice.

use super::{Api, ApiResult};
use crate::session::Bearer;
use serde::Serialize;
use uuid::Uuid;
use vectispire_contracts::api_inventory::RepositoryApis;
use vectispire_contracts::duplicates::DuplicateTarget;
use vectispire_contracts::forges::discovery::{ForgeDiscoveryView, RepositoryPage};
use vectispire_contracts::forges::listing::path_segment;
use vectispire_contracts::forges::selection::{
    ForgeCandidatePage, ForgeImportPreview, ForgeImportResult, ForgeSelection, ImportRequest,
    SelectionChange,
};
use vectispire_contracts::forges::{
    ForgeConnectionChange, ForgeConnectionRequest, ForgeConnectionView, ForgeTokenReplacement,
};
use vectispire_contracts::integrations::{IntegrationEnabled, IntegrationView};
use vectispire_contracts::issue_view::IssueView;
use vectispire_contracts::tickets::links::{AttachTicketRequest, IssueTicketView, LinkRequest};
use vectispire_kernel::secret::Secret;

#[derive(Serialize)]
struct Nothing {}

impl Api {
    pub async fn integrations(&self, token: &Bearer) -> ApiResult<Vec<IntegrationView>> {
        self.get("/api/v1/integrations", token).await
    }

    pub async fn switch_integration(
        &self,
        token: &Bearer,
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

    pub async fn forge_connections(&self, token: &Bearer) -> ApiResult<Vec<ForgeConnectionView>> {
        self.get("/api/v1/forge-connections", token).await
    }

    pub async fn create_forge_connection(
        &self,
        token: &Bearer,
        request: &ForgeConnectionRequest,
    ) -> ApiResult<ForgeConnectionView> {
        self.post("/api/v1/forge-connections", request, Some(token))
            .await
    }

    pub async fn change_forge_connection(
        &self,
        token: &Bearer,
        id: Uuid,
        change: &ForgeConnectionChange,
    ) -> ApiResult<ForgeConnectionView> {
        self.patch(&format!("/api/v1/forge-connections/{id}"), change, token)
            .await
    }

    pub async fn replace_forge_token(
        &self,
        token: &Bearer,
        id: Uuid,
        new_token: Secret,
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

    pub async fn delete_forge_connection(&self, token: &Bearer, id: Uuid) -> ApiResult<()> {
        self.delete(&format!("/api/v1/forge-connections/{id}"), token)
            .await
    }

    pub async fn request_discovery(
        &self,
        token: &Bearer,
        id: Uuid,
    ) -> ApiResult<ForgeDiscoveryView> {
        self.post(
            &format!("/api/v1/forge-connections/{id}/discoveries"),
            &Nothing {},
            Some(token),
        )
        .await
    }

    pub async fn discovery(
        &self,
        token: &Bearer,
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
        token: &Bearer,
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
        token: &Bearer,
        id: Uuid,
        discovery: i64,
        offset: u32,
        branches: &[String],
    ) -> ApiResult<ForgeCandidatePage> {
        // A tracked name holds no comma; each is encoded as the one segment it is.
        let filter: String = branches
            .iter()
            .filter_map(|name| path_segment(name))
            .map(|name| format!("&branches={name}"))
            .collect();
        self.get(
            &format!("/api/v1/forge-connections/{id}/discoveries/{discovery}/selection?limit=100&offset={offset}{filter}"),
            token,
        )
        .await
    }

    pub async fn change_selection(
        &self,
        token: &Bearer,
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
        token: &Bearer,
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
        token: &Bearer,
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

    pub async fn issue_tickets(
        &self,
        token: &Bearer,
        issue: i64,
    ) -> ApiResult<Vec<IssueTicketView>> {
        self.get(&format!("/api/v1/issues/{issue}/tickets"), token)
            .await
    }

    pub async fn link_ticket(
        &self,
        token: &Bearer,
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
        token: &Bearer,
        issue: i64,
        request: &AttachTicketRequest,
    ) -> ApiResult<IssueView> {
        self.put(&format!("/api/v1/issues/{issue}/ticket"), request, token)
            .await
    }

    pub async fn repository_apis(
        &self,
        token: &Bearer,
        repository: i64,
    ) -> ApiResult<RepositoryApis> {
        self.get(&format!("/api/v1/repositories/{repository}/apis"), token)
            .await
    }

    pub async fn clear_repository_apis(&self, token: &Bearer, repository: i64) -> ApiResult<()> {
        self.delete(&format!("/api/v1/repositories/{repository}/apis"), token)
            .await
    }

    /// The synthesized OpenAPI document, as the server wrote it — shown, never parsed.
    pub async fn openapi_document(&self, token: &Bearer, repository: i64) -> ApiResult<String> {
        self.text(
            self.http.get(self.url(&format!(
                "/api/v1/repositories/{repository}/apis/export/openapi"
            ))),
            token,
        )
        .await
    }

    pub async fn duplicate_repositories(&self, token: &Bearer) -> ApiResult<Vec<DuplicateTarget>> {
        self.get("/api/v1/repositories/duplicates", token).await
    }
}
