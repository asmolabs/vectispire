//! The HTTP client: same origin, bearer token, problems read by their `code`.

mod access;
mod checklists;
mod configuration;
mod exploration;
mod integrations;
mod owasp;
mod posture;

pub use checklists::{
    Checked, EVIDENCE_LIMIT, PickedFile, Refused, Step, WORKBOOK_LIMIT, WORKBOOK_TYPE,
};
pub use exploration::encoded;
pub use owasp::OwaspScope;

pub use access::AccountOutcome;

use serde::Serialize;
use serde::de::DeserializeOwned;
use vectispire_domain::account_admin::{
    AccountListing, AccountSummary, CreateAccountRequest, UpdateAccountRequest,
};
use vectispire_domain::agent::AgentId;
use vectispire_domain::agent_admin::{
    AgentSummary, ChangeRequest, DeclareRequest, DeclaredAgent, PinnedSigningKey, SigningKeyRequest,
};
use vectispire_domain::api::PoliciesResponse;
use vectispire_domain::api::{
    AuditEntryView, AuditVerification, ChangePasswordRequest, LoginRequest, LoginResponse, Page,
    PasswordChanged, Problem, RepositorySummary, SignInMethods, UserSummary,
};
use vectispire_domain::api_key_admin::{ApiKeySummary, IssuedKey, KeyRequest, KeyTargets};
use vectispire_domain::credentials::{
    GitTokenRequest, GitTokenSummary, SshKeyRequest, SshKeySummary,
};
use vectispire_domain::grants::{Grant, GrantRequest, TargetGrant};
use vectispire_domain::issue_view::{IssueDetail, IssuePage, IssueView};
use vectispire_domain::sarif_sources::{DeclarationRequest, EnabledRequest, SarifSourceView};
use vectispire_domain::scan_view::QueuedScan;
use vectispire_domain::scan_view::{ScanDetail, ScanSummary};
use vectispire_domain::solution_tree::{ProjectComponents, ProjectDetail, SolutionTree};
use vectispire_domain::solutions::{NodeRequest, ProjectChangeRequest, ProjectView, SolutionView};
use vectispire_domain::target::ScanTarget;
use vectispire_domain::target_admin::{
    ContainerRequest, CredentialChoices, ProjectChoice, RepositoryRequest,
};
use vectispire_domain::target_view::ContainerSummary;
use vectispire_domain::team::{TeamRequest, TeamSummary};
use vectispire_domain::triage::{BulkTriageRequest, TriageRequest};

/// The backlog's filters, as the list screen holds them: each absent or `false` is no filter, and is not
/// sent — the server acts on `true` alone for the switches.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BacklogFilter {
    /// `open`, `resolved` or `all`.
    pub state: String,
    pub severity: Option<String>,
    pub kind: Option<String>,
    pub triage_status: Option<String>,
    pub search: String,
    pub only_kev: bool,
    pub overdue: bool,
    pub unsettled: bool,
    pub only_direct: bool,
}

impl BacklogFilter {
    /// The query string's pairs, bound by the client rather than spliced into a URL.
    #[must_use]
    pub fn pairs(&self, limit: u32, offset: u32) -> Vec<(&'static str, String)> {
        let mut pairs = vec![
            ("state", self.state.clone()),
            ("limit", limit.to_string()),
            ("offset", offset.to_string()),
        ];
        for (name, value) in [
            ("severity", &self.severity),
            ("type", &self.kind),
            ("triage_status", &self.triage_status),
        ] {
            if let Some(value) = value {
                pairs.push((name, value.clone()));
            }
        }
        if !self.search.trim().is_empty() {
            pairs.push(("search", self.search.trim().to_owned()));
        }
        for (name, on) in [
            ("is_kev", self.only_kev),
            ("overdue", self.overdue),
            ("unsettled", self.unsettled),
            ("only_direct", self.only_direct),
        ] {
            if on {
                pairs.push((name, "true".to_owned()));
            }
        }
        pairs
    }
}

/// A refusal or a failure, as the screens show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiFailure {
    pub status: u16,
    /// The problem's `code`, translated by the screen; `None` when the answer was no problem.
    pub code: Option<String>,
    /// The English fallback.
    pub detail: String,
}

pub type ApiResult<T> = Result<T, ApiFailure>;

/// The page's own origin: the interface is served by the control plane, on one origin, which is
/// what the content security policy's `connect-src 'self'` allows and nothing else.
#[must_use]
pub fn origin() -> String {
    #[cfg(target_arch = "wasm32")]
    {
        web_sys::window()
            .and_then(|w| w.location().origin().ok())
            .unwrap_or_default()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        "http://localhost:3180".to_owned()
    }
}

#[derive(Debug, Clone)]
pub struct Api {
    base: String,
    http: reqwest::Client,
}

impl Default for Api {
    fn default() -> Self {
        Self {
            base: origin(),
            http: reqwest::Client::new(),
        }
    }
}

impl Api {
    async fn send<T: DeserializeOwned>(
        &self,
        request: reqwest::RequestBuilder,
        token: Option<&str>,
    ) -> ApiResult<T> {
        let request = match token {
            Some(token) => request.bearer_auth(token),
            None => request,
        };
        let response = request.send().await.map_err(|e| ApiFailure {
            status: 0,
            code: None,
            detail: e.to_string(),
        })?;
        let status = response.status().as_u16();
        if (200..300).contains(&status) {
            if status == 204 {
                return serde_json::from_str("null").map_err(|e| ApiFailure {
                    status,
                    code: None,
                    detail: e.to_string(),
                });
            }
            return response.json().await.map_err(|e| ApiFailure {
                status,
                code: None,
                detail: e.to_string(),
            });
        }
        let text = response.text().await.unwrap_or_default();
        Err(match serde_json::from_str::<Problem>(&text) {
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
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    async fn post<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
        token: Option<&str>,
    ) -> ApiResult<T> {
        self.send(self.http.post(self.url(path)).json(body), token)
            .await
    }

    async fn get<T: DeserializeOwned>(&self, path: &str, token: &str) -> ApiResult<T> {
        self.send(self.http.get(self.url(path)), Some(token)).await
    }

    async fn put<B: Serialize + ?Sized, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
        token: &str,
    ) -> ApiResult<T> {
        self.send(self.http.put(self.url(path)).json(body), Some(token))
            .await
    }

    async fn patch<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
        token: &str,
    ) -> ApiResult<T> {
        self.send(self.http.patch(self.url(path)).json(body), Some(token))
            .await
    }

    /// A deletion answered `204` — or, for the lifts, with the account as it now stands.
    async fn delete<T: DeserializeOwned>(&self, path: &str, token: &str) -> ApiResult<T> {
        self.send(self.http.delete(self.url(path)), Some(token))
            .await
    }

    /// `mfa_code` only once the server answered `account-throttled`: past the account's budget across
    /// clients, the second factor sent with the password is what lets the owner in from a new place.
    pub async fn login(
        &self,
        username: String,
        password: String,
        mfa_code: Option<String>,
    ) -> ApiResult<LoginResponse> {
        let body = LoginRequest {
            username: Some(username),
            password: Some(password),
            mfa_code,
        };
        self.post("/api/v1/auth/login", &body, None).await
    }

    /// Which ways in this deployment accepts: the password, a provider's button and its label.
    pub async fn sign_in_methods(&self) -> ApiResult<SignInMethods> {
        self.send(self.http.get(self.url("/api/v1/auth/methods")), None)
            .await
    }

    /// Trades the single sign-on's hand-off for a session. The hand-off is an `HttpOnly` cookie this page
    /// cannot read and does not try to: the browser sends it with this same-origin request, and the server
    /// reads it once and clears it.
    pub async fn complete_sign_on(&self) -> ApiResult<LoginResponse> {
        self.send(
            self.http.post(self.url("/api/v1/auth/session/exchange")),
            None,
        )
        .await
    }

    pub async fn me(&self, token: &str) -> ApiResult<UserSummary> {
        self.get("/api/v1/auth/me", token).await
    }

    pub async fn logout(&self, token: &str) -> ApiResult<()> {
        self.send(
            self.http.delete(self.url("/api/v1/auth/session")),
            Some(token),
        )
        .await
    }

    pub async fn change_password(
        &self,
        token: &str,
        current: String,
        next: String,
    ) -> ApiResult<PasswordChanged> {
        let body = ChangePasswordRequest {
            current_password: Some(current),
            new_password: Some(next),
        };
        self.post("/api/v1/auth/change-password", &body, Some(token))
            .await
    }

    pub async fn repositories(&self, token: &str) -> ApiResult<Vec<RepositorySummary>> {
        self.get("/api/v1/repositories", token).await
    }

    pub async fn credential_choices(&self, token: &str) -> ApiResult<CredentialChoices> {
        self.get("/api/v1/repositories/credentials", token).await
    }

    pub async fn create_repository(
        &self,
        token: &str,
        request: &RepositoryRequest,
    ) -> ApiResult<RepositorySummary> {
        self.post("/api/v1/repositories", request, Some(token))
            .await
    }

    pub async fn change_repository(
        &self,
        token: &str,
        id: i64,
        request: &RepositoryRequest,
    ) -> ApiResult<RepositorySummary> {
        self.patch(&format!("/api/v1/repositories/{id}"), request, token)
            .await
    }

    pub async fn delete_repository(&self, token: &str, id: i64) -> ApiResult<()> {
        self.delete(&format!("/api/v1/repositories/{id}"), token)
            .await
    }

    pub async fn scan_repository(&self, token: &str, id: i64) -> ApiResult<QueuedScan> {
        self.post(&format!("/api/v1/repositories/{id}/scan"), &(), Some(token))
            .await
    }

    pub async fn containers(&self, token: &str) -> ApiResult<Vec<ContainerSummary>> {
        self.get("/api/v1/containers", token).await
    }

    pub async fn create_container(
        &self,
        token: &str,
        request: &ContainerRequest,
    ) -> ApiResult<ContainerSummary> {
        self.post("/api/v1/containers", request, Some(token)).await
    }

    pub async fn change_container(
        &self,
        token: &str,
        id: i64,
        request: &ContainerRequest,
    ) -> ApiResult<ContainerSummary> {
        self.patch(&format!("/api/v1/containers/{id}"), request, token)
            .await
    }

    pub async fn delete_container(&self, token: &str, id: i64) -> ApiResult<()> {
        self.delete(&format!("/api/v1/containers/{id}"), token)
            .await
    }

    /// The SSH keys — never a private half.
    pub async fn ssh_keys(&self, token: &str) -> ApiResult<Vec<SshKeySummary>> {
        self.get("/api/v1/ssh-keys", token).await
    }

    /// Sends the private key once; the answer does not carry it.
    pub async fn add_ssh_key(
        &self,
        token: &str,
        request: &SshKeyRequest,
    ) -> ApiResult<SshKeySummary> {
        self.post("/api/v1/ssh-keys", request, Some(token)).await
    }

    pub async fn delete_ssh_key(&self, token: &str, id: uuid::Uuid) -> ApiResult<()> {
        self.delete(&format!("/api/v1/ssh-keys/{id}"), token).await
    }

    /// The HTTPS tokens — never a token.
    pub async fn git_tokens(&self, token: &str) -> ApiResult<Vec<GitTokenSummary>> {
        self.get("/api/v1/git-tokens", token).await
    }

    /// Sends the token once; the answer does not carry it.
    pub async fn add_git_token(
        &self,
        token: &str,
        request: &GitTokenRequest,
    ) -> ApiResult<GitTokenSummary> {
        self.post("/api/v1/git-tokens", request, Some(token)).await
    }

    pub async fn delete_git_token(&self, token: &str, id: uuid::Uuid) -> ApiResult<()> {
        self.delete(&format!("/api/v1/git-tokens/{id}"), token)
            .await
    }

    /// The projects a target may be filed into.
    pub async fn projects(&self, token: &str) -> ApiResult<Vec<ProjectChoice>> {
        self.get("/api/v1/projects", token).await
    }

    fn filing_path(project: i64, target: ScanTarget) -> String {
        match target {
            ScanTarget::Repository(id) => {
                format!("/api/v1/projects/{project}/repositories/{}", id.0)
            }
            ScanTarget::Container(id) => format!("/api/v1/projects/{project}/containers/{}", id.0),
        }
    }

    /// Files the target into the project, out of any other.
    pub async fn file_into_project(
        &self,
        token: &str,
        project: i64,
        target: ScanTarget,
    ) -> ApiResult<()> {
        self.send(
            self.http.put(self.url(&Self::filing_path(project, target))),
            Some(token),
        )
        .await
    }

    /// Takes the target out of the project, back to none.
    pub async fn remove_from_project(
        &self,
        token: &str,
        project: i64,
        target: ScanTarget,
    ) -> ApiResult<()> {
        self.delete(&Self::filing_path(project, target), token)
            .await
    }

    /// The solutions tree, as far as the caller may see it.
    pub async fn solution_tree(&self, token: &str) -> ApiResult<SolutionTree> {
        self.get("/api/v1/solutions", token).await
    }

    pub async fn create_solution(
        &self,
        token: &str,
        request: &NodeRequest,
    ) -> ApiResult<SolutionView> {
        self.post("/api/v1/solutions", request, Some(token)).await
    }

    /// An absent field is left alone; an empty description clears it.
    pub async fn update_solution(
        &self,
        token: &str,
        id: i64,
        request: &NodeRequest,
    ) -> ApiResult<SolutionView> {
        self.patch(&format!("/api/v1/solutions/{id}"), request, token)
            .await
    }

    /// Refused (409) while the solution still holds a project.
    pub async fn delete_solution(&self, token: &str, id: i64) -> ApiResult<()> {
        self.delete(&format!("/api/v1/solutions/{id}"), token).await
    }

    pub async fn create_project(
        &self,
        token: &str,
        solution: i64,
        request: &NodeRequest,
    ) -> ApiResult<ProjectView> {
        self.post(
            &format!("/api/v1/solutions/{solution}/projects"),
            request,
            Some(token),
        )
        .await
    }

    /// Renames, describes, or moves the project to another solution.
    pub async fn update_project(
        &self,
        token: &str,
        id: i64,
        request: &ProjectChangeRequest,
    ) -> ApiResult<ProjectView> {
        self.patch(&format!("/api/v1/projects/{id}"), request, token)
            .await
    }

    /// Its targets return to no project and every grant naming it is revoked.
    pub async fn delete_project(&self, token: &str, id: i64) -> ApiResult<()> {
        self.delete(&format!("/api/v1/projects/{id}"), token).await
    }

    /// One project; 404 for one that does not exist and one the caller sees nothing of alike.
    pub async fn project(&self, token: &str, id: i64) -> ApiResult<ProjectDetail> {
        self.get(&format!("/api/v1/projects/{id}"), token).await
    }

    /// The components of the project's visible targets, merged, with what was read of each target.
    pub async fn project_components(&self, token: &str, id: i64) -> ApiResult<ProjectComponents> {
        self.get(&format!("/api/v1/projects/{id}/components"), token)
            .await
    }

    pub async fn scan_container(&self, token: &str, id: i64) -> ApiResult<QueuedScan> {
        self.post(&format!("/api/v1/containers/{id}/scan"), &(), Some(token))
            .await
    }

    pub async fn audit_log(
        &self,
        token: &str,
        limit: u32,
        offset: u32,
    ) -> ApiResult<Page<AuditEntryView>> {
        self.get(
            &format!("/api/v1/audit-log?limit={limit}&offset={offset}"),
            token,
        )
        .await
    }

    pub async fn verify_audit(&self, token: &str) -> ApiResult<AuditVerification> {
        self.get("/api/v1/audit-log/verify", token).await
    }

    /// The compliance summary of the estate, or of one target (`repo:<id>`, `container:<id>`).
    pub async fn compliance_summary(
        &self,
        token: &str,
        target: Option<&str>,
    ) -> ApiResult<vectispire_domain::compliance::ComplianceSummary> {
        match target {
            // Written by this interface from the matrix it read: `repo:` or `container:` and a number.
            Some(target) => {
                self.get(
                    &format!("/api/v1/compliance/summary?targetId={target}"),
                    token,
                )
                .await
            }
            None => self.get("/api/v1/compliance/summary", token).await,
        }
    }

    pub async fn soa_statements(
        &self,
        token: &str,
    ) -> ApiResult<Vec<vectispire_domain::compliance::soa::SoaStatement>> {
        self.get("/api/v1/compliance/soa", token).await
    }

    pub async fn soa_reviews_overdue(
        &self,
        token: &str,
    ) -> ApiResult<Vec<vectispire_domain::compliance::soa::Declaration>> {
        self.get("/api/v1/compliance/soa/reviews/overdue", token)
            .await
    }

    pub async fn declare_control(
        &self,
        token: &str,
        framework: &str,
        control: &str,
        request: &vectispire_domain::compliance::soa::DeclarationRequest,
    ) -> ApiResult<vectispire_domain::compliance::soa::Declaration> {
        // The framework's wire name and a control id of its catalogue — nothing a person typed.
        self.put(
            &format!("/api/v1/compliance/soa/{framework}/{control}"),
            request,
            token,
        )
        .await
    }

    pub async fn gate_policies(&self, token: &str) -> ApiResult<PoliciesResponse> {
        self.get("/api/v1/gate/policies", token).await
    }

    pub async fn agents(&self, token: &str) -> ApiResult<Vec<AgentSummary>> {
        self.get("/api/v1/admin/agents", token).await
    }

    pub async fn declare_agent(
        &self,
        token: &str,
        request: &DeclareRequest,
    ) -> ApiResult<DeclaredAgent> {
        self.post("/api/v1/admin/agents", request, Some(token))
            .await
    }

    pub async fn change_agent(
        &self,
        token: &str,
        id: AgentId,
        request: &ChangeRequest,
    ) -> ApiResult<AgentSummary> {
        self.send(
            self.http
                .patch(self.url(&format!("/api/v1/admin/agents/{id}")))
                .json(request),
            Some(token),
        )
        .await
    }

    /// `"generate"` has a pair made by the server, blank removes the key pinned.
    pub async fn pin_signing_key(
        &self,
        token: &str,
        id: AgentId,
        public_key: &str,
    ) -> ApiResult<PinnedSigningKey> {
        let body = SigningKeyRequest {
            public_key: Some(public_key.to_owned()),
        };
        self.send(
            self.http
                .put(self.url(&format!("/api/v1/admin/agents/{id}/signing-key")))
                .json(&body),
            Some(token),
        )
        .await
    }

    pub async fn reset_sealing_key(&self, token: &str, id: AgentId) -> ApiResult<()> {
        self.send(
            self.http
                .delete(self.url(&format!("/api/v1/admin/agents/{id}/sealing-key"))),
            Some(token),
        )
        .await
    }

    pub async fn delete_agent(&self, token: &str, id: AgentId) -> ApiResult<()> {
        self.send(
            self.http
                .delete(self.url(&format!("/api/v1/admin/agents/{id}"))),
            Some(token),
        )
        .await
    }

    pub async fn issues(
        &self,
        token: &str,
        filter: &BacklogFilter,
        limit: u32,
        offset: u32,
    ) -> ApiResult<IssuePage> {
        self.send(
            self.http
                .get(self.url("/api/v1/issues"))
                .query(&filter.pairs(limit, offset)),
            Some(token),
        )
        .await
    }

    pub async fn issue(&self, token: &str, id: i64) -> ApiResult<IssueDetail> {
        self.get(&format!("/api/v1/issues/{id}"), token).await
    }

    pub async fn triage(
        &self,
        token: &str,
        id: i64,
        request: &TriageRequest,
    ) -> ApiResult<IssueView> {
        self.post(&format!("/api/v1/issues/{id}/triage"), request, Some(token))
            .await
    }

    pub async fn triage_many(
        &self,
        token: &str,
        request: &BulkTriageRequest,
    ) -> ApiResult<Vec<IssueView>> {
        self.post("/api/v1/issues/triage", request, Some(token))
            .await
    }

    pub async fn scans(&self, token: &str, limit: u32, offset: u32) -> ApiResult<Vec<ScanSummary>> {
        self.get(
            &format!("/api/v1/scans?limit={limit}&offset={offset}"),
            token,
        )
        .await
    }

    pub async fn scan(&self, token: &str, id: i64) -> ApiResult<ScanDetail> {
        self.get(&format!("/api/v1/scans/{id}"), token).await
    }

    /// One page of the accounts, with the total and the caller's own id.
    pub async fn accounts(
        &self,
        token: &str,
        limit: u32,
        offset: u32,
    ) -> ApiResult<AccountListing> {
        self.get(
            &format!("/api/v1/users?limit={limit}&offset={offset}"),
            token,
        )
        .await
    }

    /// Every account — for a team's members, which are picked among all of them.
    pub async fn all_accounts(&self, token: &str) -> ApiResult<AccountListing> {
        self.get("/api/v1/users", token).await
    }

    /// Applied (201) or, under four-eyes, filed for a second administrator (202).
    pub async fn create_account(
        &self,
        token: &str,
        request: &CreateAccountRequest,
    ) -> ApiResult<AccountOutcome> {
        self.post("/api/v1/users", request, Some(token)).await
    }

    /// Applied (200) or, under four-eyes, filed for a second administrator (202).
    pub async fn update_account(
        &self,
        token: &str,
        id: i64,
        request: &UpdateAccountRequest,
    ) -> ApiResult<AccountOutcome> {
        self.patch(&format!("/api/v1/users/{id}"), request, token)
            .await
    }

    pub async fn delete_account(&self, token: &str, id: i64) -> ApiResult<()> {
        self.delete(&format!("/api/v1/users/{id}"), token).await
    }

    pub async fn lift_password_requirement(
        &self,
        token: &str,
        id: i64,
    ) -> ApiResult<AccountSummary> {
        self.delete(
            &format!("/api/v1/users/{id}/password-change-requirement"),
            token,
        )
        .await
    }

    pub async fn reset_second_factor(&self, token: &str, id: i64) -> ApiResult<AccountSummary> {
        self.delete(&format!("/api/v1/users/{id}/second-factor"), token)
            .await
    }

    pub async fn account_grants(&self, token: &str, id: i64) -> ApiResult<Vec<TargetGrant>> {
        self.get(&format!("/api/v1/users/{id}/targets"), token)
            .await
    }

    /// Wholesale: every grant kept is sent again, and one left out is revoked.
    pub async fn replace_account_grants(
        &self,
        token: &str,
        id: i64,
        grants: &[Grant],
    ) -> ApiResult<Vec<TargetGrant>> {
        let body: Vec<GrantRequest> = grants.iter().copied().map(GrantRequest::from).collect();
        self.put(&format!("/api/v1/users/{id}/targets"), &body, token)
            .await
    }

    pub async fn teams(&self, token: &str) -> ApiResult<Vec<TeamSummary>> {
        self.get("/api/v1/teams", token).await
    }

    pub async fn create_team(&self, token: &str, request: &TeamRequest) -> ApiResult<TeamSummary> {
        self.post("/api/v1/teams", request, Some(token)).await
    }

    pub async fn change_team(
        &self,
        token: &str,
        id: i64,
        request: &TeamRequest,
    ) -> ApiResult<TeamSummary> {
        self.patch(&format!("/api/v1/teams/{id}"), request, token)
            .await
    }

    pub async fn delete_team(&self, token: &str, id: i64) -> ApiResult<()> {
        self.delete(&format!("/api/v1/teams/{id}"), token).await
    }

    pub async fn team_members(&self, token: &str, id: i64) -> ApiResult<Vec<i64>> {
        self.get(&format!("/api/v1/teams/{id}/members"), token)
            .await
    }

    pub async fn replace_team_members(
        &self,
        token: &str,
        id: i64,
        members: &[i64],
    ) -> ApiResult<Vec<i64>> {
        self.put(&format!("/api/v1/teams/{id}/members"), members, token)
            .await
    }

    pub async fn team_grants(&self, token: &str, id: i64) -> ApiResult<Vec<TargetGrant>> {
        self.get(&format!("/api/v1/teams/{id}/targets"), token)
            .await
    }

    pub async fn replace_team_grants(
        &self,
        token: &str,
        id: i64,
        grants: &[Grant],
    ) -> ApiResult<Vec<TargetGrant>> {
        let body: Vec<GrantRequest> = grants.iter().copied().map(GrantRequest::from).collect();
        self.put(&format!("/api/v1/teams/{id}/targets"), &body, token)
            .await
    }

    pub async fn api_keys(&self, token: &str) -> ApiResult<Vec<ApiKeySummary>> {
        self.get("/api/v1/api-keys", token).await
    }

    /// The only answer that carries the key's secret.
    pub async fn issue_api_key(&self, token: &str, request: &KeyRequest) -> ApiResult<IssuedKey> {
        self.post("/api/v1/api-keys", request, Some(token)).await
    }

    /// The repositories and images a key — or a grant — may name.
    pub async fn key_targets(&self, token: &str) -> ApiResult<KeyTargets> {
        self.get("/api/v1/api-keys/targets", token).await
    }

    pub async fn revoke_api_key(&self, token: &str, id: uuid::Uuid) -> ApiResult<()> {
        self.delete(&format!("/api/v1/api-keys/{id}"), token).await
    }

    pub async fn sarif_sources(&self, token: &str) -> ApiResult<Vec<SarifSourceView>> {
        self.get("/api/v1/sarif-sources", token).await
    }

    pub async fn declare_source(
        &self,
        token: &str,
        request: &DeclarationRequest,
    ) -> ApiResult<SarifSourceView> {
        self.post("/api/v1/sarif-sources", request, Some(token))
            .await
    }

    pub async fn set_source_enabled(
        &self,
        token: &str,
        id: i64,
        enabled: bool,
    ) -> ApiResult<SarifSourceView> {
        let body = EnabledRequest {
            enabled: Some(enabled),
        };
        self.put(&format!("/api/v1/sarif-sources/{id}/enabled"), &body, token)
            .await
    }

    pub async fn remove_source(&self, token: &str, id: i64) -> ApiResult<()> {
        self.delete(&format!("/api/v1/sarif-sources/{id}"), token)
            .await
    }
}
