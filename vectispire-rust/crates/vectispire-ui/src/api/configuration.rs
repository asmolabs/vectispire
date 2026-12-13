//! The configuration screens' calls: the settings and their credentials, the rule sets, the scanner and
//! report plugins' registries, the licences.

use super::{Api, ApiResult};
use crate::session::Bearer;
use serde::Serialize;
use vectispire_domain::license_inventory::{
    CompatibilityCell, LicenseConflict, LicenseEntry, LicensePolicyRequest, LicensePolicyView,
    LicenseSummary,
};
use vectispire_domain::plugins::{PluginActivationView, PluginView};
use vectispire_domain::report_plugins::ReportPluginView;
use vectispire_domain::rule_set::{
    Activated, Coverage, RuleSetSummary, TriageImpact, UploadRequest, Uploaded,
};
use vectispire_domain::settings::{
    Catalogue, Credential, CredentialState, TicketTokenState, Updated,
};
use vectispire_kernel::secret::Secret;

/// The route of a credential written by its own route.
const fn credential_path(credential: Credential) -> &'static str {
    match credential {
        Credential::TicketToken => "/api/v1/settings/ticket-token",
        Credential::WebhookSigningSecret => "/api/v1/settings/webhook-secret",
        Credential::OpenaiKey => "/api/v1/settings/ai-openai-key",
        Credential::TicketWebhookSecret => "/api/v1/settings/ticket-webhook-secret",
    }
}

#[derive(Serialize)]
struct SecretBody<'a> {
    secret: &'a str,
}

#[derive(Serialize)]
struct Token<'a> {
    token: &'a str,
}

#[derive(Serialize)]
struct Enabled {
    enabled: bool,
}

#[derive(Serialize)]
struct Justification<'a> {
    justification: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Activation<'a> {
    note: Option<&'a str>,
    accept_losing: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Deactivation {
    accept_losing: i64,
}

#[derive(Serialize)]
struct Nothing {}

impl Api {
    pub async fn settings(&self, token: &Bearer) -> ApiResult<Catalogue> {
        self.get("/api/v1/settings", token).await
    }

    /// Only what changed: a secret is never sent back, and unchanged values need no right.
    pub async fn save_settings(
        &self,
        token: &Bearer,
        changes: &serde_json::Map<String, serde_json::Value>,
    ) -> ApiResult<Updated> {
        self.put("/api/v1/settings", changes, token).await
    }

    pub async fn credential_state(
        &self,
        token: &Bearer,
        credential: Credential,
    ) -> ApiResult<CredentialState> {
        self.get(credential_path(credential), token).await
    }

    pub async fn ticket_token_state(&self, token: &Bearer) -> ApiResult<TicketTokenState> {
        self.get(credential_path(Credential::TicketToken), token)
            .await
    }

    /// Stores a credential, or clears it when `value` is blank; whether one is configured after.
    pub async fn set_credential(
        &self,
        token: &Bearer,
        credential: Credential,
        value: &Secret,
    ) -> ApiResult<bool> {
        let path = credential_path(credential);
        let value = value.expose();
        if credential == Credential::TicketToken {
            let state: TicketTokenState = self.put(path, &Token { token: value }, token).await?;
            return Ok(state.configured);
        }
        let state: CredentialState = self.put(path, &SecretBody { secret: value }, token).await?;
        Ok(state.configured)
    }

    /// The model endpoint's test — answered by a refusal in this version.
    pub async fn test_model_endpoint(
        &self,
        token: &Bearer,
    ) -> ApiResult<vectispire_domain::ai::EndpointCheck> {
        self.post("/api/v1/settings/ollama-test", &Nothing {}, Some(token))
            .await
    }

    pub async fn rule_sets(&self, token: &Bearer) -> ApiResult<Vec<RuleSetSummary>> {
        self.get("/api/v1/rule-sets", token).await
    }

    pub async fn rule_coverage(&self, token: &Bearer) -> ApiResult<Coverage> {
        self.get("/api/v1/rule-sets/coverage", token).await
    }

    pub async fn upload_rule_set(
        &self,
        token: &Bearer,
        upload: &UploadRequest,
    ) -> ApiResult<Uploaded> {
        self.post("/api/v1/rule-sets", upload, Some(token)).await
    }

    /// The upstream catalogue's terms and counts: the server downloads it, so this can take a while.
    pub async fn rule_catalogue(
        &self,
        token: &Bearer,
    ) -> ApiResult<vectispire_domain::rule_catalogue::CataloguePreview> {
        self.get("/api/v1/rule-sets/catalogue", token).await
    }

    /// Imports the chosen languages, the licence's digest carried back as its acceptance.
    pub async fn import_rule_catalogue(
        &self,
        token: &Bearer,
        request: &vectispire_domain::rule_catalogue::CatalogueRequest,
    ) -> ApiResult<Uploaded> {
        self.post("/api/v1/rule-sets/catalogue", request, Some(token))
            .await
    }

    pub async fn activation_impact(&self, token: &Bearer, id: i64) -> ApiResult<TriageImpact> {
        self.get(&format!("/api/v1/rule-sets/{id}/impact"), token)
            .await
    }

    pub async fn deactivation_impact(&self, token: &Bearer) -> ApiResult<TriageImpact> {
        self.get("/api/v1/rule-sets/deactivate/impact", token).await
    }

    /// Activates a set, accepting exactly the loss the screen showed.
    pub async fn activate_rule_set(
        &self,
        token: &Bearer,
        id: i64,
        note: Option<&str>,
        accept_losing: i64,
    ) -> ApiResult<Activated> {
        self.post(
            &format!("/api/v1/rule-sets/{id}/activate"),
            &Activation {
                note,
                accept_losing,
            },
            Some(token),
        )
        .await
    }

    pub async fn deactivate_rule_sets(
        &self,
        token: &Bearer,
        accept_losing: i64,
    ) -> ApiResult<serde_json::Value> {
        self.post(
            "/api/v1/rule-sets/deactivate",
            &Deactivation { accept_losing },
            Some(token),
        )
        .await
    }

    pub async fn plugins(&self, token: &Bearer) -> ApiResult<Vec<PluginView>> {
        self.get("/api/v1/plugins", token).await
    }

    /// Registers a manifest, or gives a plugin a new one; the manifest is the document as written.
    pub async fn save_plugin(
        &self,
        token: &Bearer,
        existing: Option<&str>,
        manifest: &serde_json::Value,
    ) -> ApiResult<PluginView> {
        match existing {
            Some(id) => {
                self.put(&format!("/api/v1/plugins/{id}"), manifest, token)
                    .await
            }
            None => self.post("/api/v1/plugins", manifest, Some(token)).await,
        }
    }

    pub async fn set_plugin_enabled(
        &self,
        token: &Bearer,
        id: &str,
        enabled: bool,
    ) -> ApiResult<PluginView> {
        self.put(
            &format!("/api/v1/plugins/{id}/enabled"),
            &Enabled { enabled },
            token,
        )
        .await
    }

    pub async fn waive_signature(
        &self,
        token: &Bearer,
        id: &str,
        justification: &str,
    ) -> ApiResult<PluginView> {
        self.put(
            &format!("/api/v1/plugins/{id}/unsigned-waiver"),
            &Justification { justification },
            token,
        )
        .await
    }

    pub async fn revoke_signature_waiver(&self, token: &Bearer, id: &str) -> ApiResult<PluginView> {
        self.delete(&format!("/api/v1/plugins/{id}/unsigned-waiver"), token)
            .await
    }

    pub async fn plugin_projects(
        &self,
        token: &Bearer,
        id: &str,
    ) -> ApiResult<Vec<PluginActivationView>> {
        self.get(&format!("/api/v1/plugins/{id}/projects"), token)
            .await
    }

    pub async fn report_plugins(&self, token: &Bearer) -> ApiResult<Vec<ReportPluginView>> {
        self.get("/api/v1/report-plugins", token).await
    }

    pub async fn save_report_plugin(
        &self,
        token: &Bearer,
        existing: Option<&str>,
        manifest: &serde_json::Value,
    ) -> ApiResult<ReportPluginView> {
        match existing {
            Some(id) => {
                self.put(&format!("/api/v1/report-plugins/{id}"), manifest, token)
                    .await
            }
            None => {
                self.post("/api/v1/report-plugins", manifest, Some(token))
                    .await
            }
        }
    }

    pub async fn approve_report_manifest(
        &self,
        token: &Bearer,
        id: &str,
        digest: &str,
    ) -> ApiResult<ReportPluginView> {
        self.post(
            &format!("/api/v1/report-plugins/{id}/manifests/{digest}/approval"),
            &Nothing {},
            Some(token),
        )
        .await
    }

    pub async fn withdraw_report_manifest(
        &self,
        token: &Bearer,
        id: &str,
        digest: &str,
        justification: &str,
    ) -> ApiResult<ReportPluginView> {
        self.post(
            &format!("/api/v1/report-plugins/{id}/manifests/{digest}/withdrawal"),
            &Justification { justification },
            Some(token),
        )
        .await
    }

    pub async fn set_report_plugin_enabled(
        &self,
        token: &Bearer,
        id: &str,
        enabled: bool,
    ) -> ApiResult<ReportPluginView> {
        self.put(
            &format!("/api/v1/report-plugins/{id}/enabled"),
            &Enabled { enabled },
            token,
        )
        .await
    }

    pub async fn license_inventory(&self, token: &Bearer) -> ApiResult<Vec<LicenseEntry>> {
        self.get("/api/v1/licenses/inventory", token).await
    }

    pub async fn license_summary(&self, token: &Bearer) -> ApiResult<LicenseSummary> {
        self.get("/api/v1/licenses/summary", token).await
    }

    pub async fn license_conflicts(&self, token: &Bearer) -> ApiResult<Vec<LicenseConflict>> {
        self.get("/api/v1/licenses/conflicts", token).await
    }

    pub async fn license_matrix(&self, token: &Bearer) -> ApiResult<Vec<CompatibilityCell>> {
        self.get("/api/v1/licenses/matrix", token).await
    }

    pub async fn license_policy(&self, token: &Bearer) -> ApiResult<LicensePolicyView> {
        self.get("/api/v1/licenses/policy", token).await
    }

    pub async fn save_license_policy(
        &self,
        token: &Bearer,
        policy: &LicensePolicyRequest,
    ) -> ApiResult<LicensePolicyView> {
        self.put("/api/v1/licenses/policy", policy, token).await
    }
}
