//! The HTTP client: same origin, bearer token, problems read by their `code`.

use serde::Serialize;
use serde::de::DeserializeOwned;
use vectispire_domain::agent::AgentId;
use vectispire_domain::agent_admin::{
    AgentSummary, ChangeRequest, DeclareRequest, DeclaredAgent, PinnedSigningKey, SigningKeyRequest,
};
use vectispire_domain::api::PoliciesResponse;
use vectispire_domain::api::{
    AuditEntryView, AuditVerification, ChangePasswordRequest, LoginRequest, LoginResponse, Page,
    PasswordChanged, Problem, RepositorySummary, UserSummary,
};
use vectispire_domain::issue_view::{IssueDetail, IssuePage, IssueView};
use vectispire_domain::scan_view::{ScanDetail, ScanSummary};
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

    pub async fn login(&self, username: String, password: String) -> ApiResult<LoginResponse> {
        let body = LoginRequest {
            username: Some(username),
            password: Some(password),
            mfa_code: None,
        };
        self.post("/api/v1/auth/login", &body, None).await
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
        self.post("/api/v1/triage", request, Some(token)).await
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
}
