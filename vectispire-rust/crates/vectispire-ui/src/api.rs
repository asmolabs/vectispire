//! The HTTP client: same origin, bearer token, problems read by their `code`.

mod access;
mod asvs;
mod checklists;
mod configuration;
mod coverage;
mod evidence;
mod exploration;
mod governance;
mod integrations;
mod owasp;
mod posture;
mod triage_rules;
// Lot 4's calls: a project's reports and plugins, a repository's imports and badge, the scoped views.
mod projects;

pub use checklists::{
    Checked, EVIDENCE_LIMIT, PACKAGE_LIMIT, PickedFile, Refused, Step, TargetExport,
    WORKBOOK_LIMIT, WORKBOOK_TYPE,
};
pub use coverage::{COVERAGE_PAGE, CoverageQuery, forges_csv};
pub use evidence::{
    Document, EstateExport, PUBLIC_KEY, ScanExport, TargetDocument, VERDICT_PAGE, Verdict,
    VerdictCounts, VerdictPage, VerifyBody, history_pdf, scan_tool_output, verdicts_path,
};
pub use exploration::encoded;
pub use governance::{AuditFilter, PolicyTarget, TicketProvider};
pub use owasp::OwaspScope;
pub use projects::{DOCUMENT_STATUS_HEADER, RemediationScope, ReportPackage, WeeklyWindow};
pub use triage_rules::RuleGesture;

pub use access::AccountOutcome;

use crate::i18n::KnownProblem;
use crate::session::{Bearer, Credential, SessionEnd};
use serde::Serialize;
use serde::de::DeserializeOwned;
use vectispire_contracts::account_admin::{
    AccountListing, AccountSummary, CreateAccountRequest, UpdateAccountRequest,
};
use vectispire_contracts::agent_admin::{
    AgentSummary, ChangeRequest, DeclareRequest, DeclaredAgent, PinnedSigningKey, SigningKeyRequest,
};
use vectispire_contracts::api::PoliciesResponse;
use vectispire_contracts::api::{
    AuditVerification, BuildIdentity, ChangePasswordRequest, LoginRequest, LoginResponse,
    PasswordChanged, Problem, RepositorySummary, SignInMethods, UserSummary,
};
use vectispire_contracts::api_key_admin::{ApiKeySummary, IssuedKey, KeyRequest, KeyTargets};
use vectispire_contracts::credentials::{
    GitTokenRequest, GitTokenSummary, SshKeyRequest, SshKeySummary,
};
use vectispire_contracts::grants::{Grant, GrantRequest, TargetGrant};
use vectispire_contracts::issue_view::{IssueDetail, IssuePage, IssueView};
use vectispire_contracts::sarif_sources::{DeclarationRequest, EnabledRequest, SarifSourceView};
use vectispire_contracts::scan_evidence_bundle::ScanProvenance;
use vectispire_contracts::scan_view::QueuedScan;
use vectispire_contracts::scan_view::{LatestSbom, ScanDetail, ScanSummary};
use vectispire_contracts::solution_tree::{ProjectComponents, ProjectDetail, SolutionTree};
use vectispire_contracts::solutions::{
    NodeRequest, ProjectChangeRequest, ProjectView, SolutionView,
};
use vectispire_contracts::target::ScanTarget;
use vectispire_contracts::target_admin::{
    ContainerRequest, CredentialChoices, ProjectChoice, RepositoryRequest,
};
use vectispire_contracts::target_view::ContainerSummary;
use vectispire_contracts::team::{TeamRequest, TeamSummary};
use vectispire_contracts::triage::{BulkTriageRequest, TriageRequest};
use vectispire_kernel::ids::AgentId;
use vectispire_kernel::secret::Secret;

/// A scan's SBOM documents, each by its own route. Each path is written whole, so the test that checks every
/// path the interface names against the router reads it; the file name is the one the CLI's `sbom` writes,
/// so one scan saves under one name from the CLI or the screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanDocument {
    /// The SBOM as the cataloguer wrote it — Syft's JSON.
    Sbom,
    /// The scan's components in CycloneDX, with its VEX statements.
    CycloneDx,
}

impl ScanDocument {
    #[must_use]
    pub fn path(self, scan: i64) -> String {
        match self {
            Self::Sbom => format!("/api/v1/scans/{scan}/sbom"),
            Self::CycloneDx => format!("/api/v1/cyclonedx/scans/{scan}/cyclonedx-vex.json"),
        }
    }

    #[must_use]
    pub fn file(self, scan: i64) -> String {
        match self {
            Self::Sbom => format!("vectispire-scan-{scan}.sbom.json"),
            Self::CycloneDx => format!("vectispire-scan-{scan}.cyclonedx-vex.json"),
        }
    }
}

/// What a scan's state tab asks: the statuses still in flight count as one.
pub const SCAN_TABS: [&str; 3] = ["in_flight", "completed", "failed"];

/// The scan history's filters, as the screen holds them — and its address, `pages::scan_url`. Each absent or
/// `false` is no filter, and is not sent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanFilter {
    /// One of [`SCAN_TABS`]; `None`: every status.
    pub status: Option<String>,
    pub repository_id: Option<i64>,
    pub container_id: Option<i64>,
    /// Compared exactly by the server.
    pub branch: Option<String>,
    /// `YYYY-MM-DD`, both days included.
    pub from: Option<String>,
    pub to: Option<String>,
    /// Only the scans that opened an issue.
    pub new_issues: bool,
    /// One of the route's columns (`created`, `status`, `duration`, `findings`, `new_issues`), a leading `-`
    /// reversing it; `None`: the newest first.
    pub sort: Option<String>,
}

impl ScanFilter {
    /// The query string's pairs for `GET /api/v1/scans`.
    #[must_use]
    pub fn pairs(&self, limit: u32, offset: u32) -> Vec<(&'static str, String)> {
        let mut pairs = vec![("limit", limit.to_string()), ("offset", offset.to_string())];
        if let Some(status) = &self.status {
            let statuses = if status == "in_flight" {
                "pending,scanning".to_owned()
            } else {
                status.clone()
            };
            pairs.push(("status", statuses));
        }
        if let Some(id) = self.repository_id {
            pairs.push(("repo_id", id.to_string()));
        }
        if let Some(id) = self.container_id {
            pairs.push(("container_id", id.to_string()));
        }
        for (name, value) in [
            ("branch", &self.branch),
            ("from", &self.from),
            ("to", &self.to),
            ("sort", &self.sort),
        ] {
            if let Some(value) = value {
                pairs.push((name, value.clone()));
            }
        }
        if self.new_issues {
            pairs.push(("new_issues", "true".to_owned()));
        }
        pairs
    }

    /// Whether anything narrows the history — the order aside, which hides no scan.
    #[must_use]
    pub fn narrows(&self) -> bool {
        Self {
            sort: None,
            ..self.clone()
        } != Self::default()
    }
}

/// The backlog's filters, as the list screen holds them: each absent or `false` is no filter, and is not
/// sent — the server acts on `true` alone for the switches.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BacklogFilter {
    /// `open`, `resolved` or `all`.
    pub state: String,
    pub severity: Option<String>,
    pub kind: Option<String>,
    pub triage_status: Option<String>,
    /// The tool that reported the issue, one of `GET /issues/tools`.
    pub tool: Option<String>,
    pub search: String,
    pub only_kev: bool,
    pub overdue: bool,
    pub unsettled: bool,
    pub only_direct: bool,
    /// One target, a repository or an image — one of the two, never both: they are alternatives, and both
    /// would match nothing.
    pub repository_id: Option<i64>,
    pub container_id: Option<i64>,
    /// A project or a solution of the tree; both may be given, and the server applies both.
    pub project_id: Option<i64>,
    pub solution_id: Option<i64>,
    /// One identifier, matched exactly — what a link meaning "this CVE" carries; `search` matches a part.
    pub identifier: Option<String>,
    /// `A01`…`A10` as the OWASP grid places an issue, or `any` for every category at once.
    pub owasp_category: Option<String>,
    /// The dates of an issue's life the weekly OWASP view drills into: ISO days in UTC, `_to` included.
    pub open_at: Option<String>,
    pub first_seen_from: Option<String>,
    pub first_seen_to: Option<String>,
    pub resolved_from: Option<String>,
    pub resolved_to: Option<String>,
    pub reopened_from: Option<String>,
    pub reopened_to: Option<String>,
    /// The order a page is read in: one of `BACKLOG_SORTS`, a leading `-` reversing it. `None`: the most severe
    /// first. The server sorts, so that the fifty rows shown are the first fifty of the whole list.
    pub sort: Option<String>,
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
            ("tool", &self.tool),
            ("identifier", &self.identifier),
            ("owasp_category", &self.owasp_category),
            ("open_at", &self.open_at),
            ("first_seen_from", &self.first_seen_from),
            ("first_seen_to", &self.first_seen_to),
            ("resolved_from", &self.resolved_from),
            ("resolved_to", &self.resolved_to),
            ("reopened_from", &self.reopened_from),
            ("reopened_to", &self.reopened_to),
            ("sort", &self.sort),
        ] {
            if let Some(value) = value {
                pairs.push((name, value.clone()));
            }
        }
        if !self.search.trim().is_empty() {
            pairs.push(("search", self.search.trim().to_owned()));
        }
        for (name, id) in [
            ("repository_id", self.repository_id),
            ("container_id", self.container_id),
            ("project_id", self.project_id),
            ("solution_id", self.solution_id),
        ] {
            if let Some(id) = id {
                pairs.push((name, id.to_string()));
            }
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
    /// What the problem states beside its sentence, quoted by the French one.
    pub facts: Facts,
}

impl ApiFailure {
    /// A failure with nothing but its status and sentence: unreachable, or an answer that was no problem.
    #[must_use]
    pub fn plain(status: u16, detail: impl Into<String>) -> Self {
        Self {
            status,
            code: None,
            detail: detail.into(),
            facts: Facts::default(),
        }
    }

    /// The code, read once into what the interface knows; `None` for none, or one it does not know.
    #[must_use]
    pub fn known(&self) -> Option<KnownProblem> {
        self.code.as_deref().and_then(KnownProblem::from_wire)
    }
}

/// The members a problem carries that a French sentence quotes (`retryAfterSeconds`, `correlationId`, the
/// `integration` an `integration-disabled` names). Read with the problem: before, they were not, and the
/// French interface showed their placeholders.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    pub retry_after_seconds: Option<u64>,
    pub correlation_id: Option<String>,
    pub integration: Option<String>,
}

impl Facts {
    /// The facts as `fill` takes them, each under the name the problem gives it.
    #[must_use]
    pub fn named(&self) -> Vec<(&'static str, String)> {
        [
            (
                "retryAfterSeconds",
                self.retry_after_seconds.map(|s| s.to_string()),
            ),
            ("correlationId", self.correlation_id.clone()),
            ("integration", self.integration.clone()),
        ]
        .into_iter()
        .filter_map(|(name, value)| value.map(|value| (name, value)))
        .collect()
    }
}

impl From<&Problem> for Facts {
    fn from(problem: &Problem) -> Self {
        Self {
            retry_after_seconds: problem.retry_after_seconds,
            correlation_id: problem.correlation_id.clone(),
            integration: problem
                .members
                .get("integration")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned),
        }
    }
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
    /// Where a `401` on the session's token signs out; `None` outside the application (a test's client).
    end: Option<SessionEnd>,
}

impl Default for Api {
    fn default() -> Self {
        Self {
            base: origin(),
            http: reqwest::Client::new(),
            end: None,
        }
    }
}

/// The server could not be reached, or its answer could not be read.
fn unreadable(status: u16, error: &reqwest::Error) -> ApiFailure {
    ApiFailure::plain(status, error.to_string())
}

/// The token a request presents — refused here, before anything is sent, when the session is gone.
pub(crate) fn signed_in(token: &Bearer) -> ApiResult<&Secret> {
    token
        .secret()
        .ok_or_else(|| ApiFailure::plain(401, "Signed out: there is no session to send."))
}

impl Api {
    /// The client of the application, which signs out the session the server stopped accepting.
    #[must_use]
    pub fn ending(end: SessionEnd) -> Self {
        Self {
            end: Some(end),
            ..Self::default()
        }
    }

    /// A client of the server at `base` (`http://127.0.0.1:…`), which ends no session — a screen's render test
    /// (`tests/screens.rs`), whose answers come from a local stand-in rather than the page's own origin. Not for
    /// the application: there the origin is the page's, and a `401` signs out.
    #[must_use]
    pub fn at(base: impl Into<String>) -> Self {
        Self {
            base: base.into(),
            ..Self::default()
        }
    }

    /// **Every request goes through here**: the credential presented, and the session's end when the
    /// answer says the server no longer knows it. A screen sees the `401` as any failure, but by then the
    /// shell has already put the sign-in in its place.
    async fn exchange(
        &self,
        request: reqwest::RequestBuilder,
        credential: Credential<'_>,
    ) -> ApiResult<reqwest::Response> {
        let request = match credential.token() {
            Some(token) => request.bearer_auth(token.expose()),
            None => request,
        };
        let response = request.send().await.map_err(|e| unreadable(0, &e))?;
        if let (Some(end), Some(token)) =
            (self.end, credential.ended_by(response.status().as_u16()))
        {
            end.expired(token);
        }
        Ok(response)
    }

    /// A problem document read into a failure; anything else, its first 200 characters.
    fn refusal(status: u16, text: &str) -> ApiFailure {
        match serde_json::from_str::<Problem>(text) {
            Ok(problem) => ApiFailure {
                status,
                facts: Facts::from(&problem),
                code: problem.code,
                detail: problem.detail.unwrap_or_default(),
            },
            Err(_) => ApiFailure::plain(status, text.chars().take(200).collect::<String>()),
        }
    }

    async fn send<T: DeserializeOwned>(
        &self,
        request: reqwest::RequestBuilder,
        token: Option<&Bearer>,
    ) -> ApiResult<T> {
        let credential = match token {
            None => Credential::Anonymous,
            Some(token) => Credential::Session(signed_in(token)?),
        };
        self.send_as(request, credential).await
    }

    async fn send_as<T: DeserializeOwned>(
        &self,
        request: reqwest::RequestBuilder,
        credential: Credential<'_>,
    ) -> ApiResult<T> {
        let response = self.exchange(request, credential).await?;
        let status = response.status().as_u16();
        if (200..300).contains(&status) {
            if status == 204 {
                return serde_json::from_str("null")
                    .map_err(|e| ApiFailure::plain(status, e.to_string()));
            }
            return response.json().await.map_err(|e| unreadable(status, &e));
        }
        let text = response.text().await.unwrap_or_default();
        Err(Self::refusal(status, &text))
    }

    /// A text answer — a CSV, a document shown as written — or the refusal.
    async fn text(&self, request: reqwest::RequestBuilder, token: &Bearer) -> ApiResult<String> {
        let response = self
            .exchange(request, Credential::Session(signed_in(token)?))
            .await?;
        let status = response.status().as_u16();
        let text = response.text().await.map_err(|e| unreadable(status, &e))?;
        if (200..300).contains(&status) {
            return Ok(text);
        }
        Err(Self::refusal(status, &text))
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    async fn post<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
        token: Option<&Bearer>,
    ) -> ApiResult<T> {
        self.send(self.http.post(self.url(path)).json(body), token)
            .await
    }

    async fn get<T: DeserializeOwned>(&self, path: &str, token: &Bearer) -> ApiResult<T> {
        self.send(self.http.get(self.url(path)), Some(token)).await
    }

    async fn put<B: Serialize + ?Sized, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
        token: &Bearer,
    ) -> ApiResult<T> {
        self.send(self.http.put(self.url(path)).json(body), Some(token))
            .await
    }

    async fn patch<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
        token: &Bearer,
    ) -> ApiResult<T> {
        self.send(self.http.patch(self.url(path)).json(body), Some(token))
            .await
    }

    /// A deletion answered `204` — or, for the lifts, with the account as it now stands.
    async fn delete<T: DeserializeOwned>(&self, path: &str, token: &Bearer) -> ApiResult<T> {
        self.send(self.http.delete(self.url(path)), Some(token))
            .await
    }

    /// `mfa_code` only once the server answered `account-throttled`: past the account's budget across
    /// clients, the second factor sent with the password is what lets the owner in from a new place.
    pub async fn login(
        &self,
        username: String,
        password: Secret,
        mfa_code: Option<Secret>,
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

    pub async fn me(&self, token: &Bearer) -> ApiResult<UserSummary> {
        self.get("/api/v1/auth/me", token).await
    }

    /// The lines of the open checklists that ask the caller, one entry a project.
    pub async fn my_checklist_lines(
        &self,
        token: &Bearer,
    ) -> ApiResult<Vec<vectispire_contracts::my_work::ChecklistLinesForYou>> {
        self.get("/api/v1/me/checklist-lines", token).await
    }

    /// The security champions of the caller's teams, the CISOs, and the other contacts of its checklists.
    pub async fn who_to_ask(
        &self,
        token: &Bearer,
    ) -> ApiResult<vectispire_contracts::my_work::WhoToAsk> {
        self.get("/api/v1/me/who-to-ask", token).await
    }

    /// Keeps the view the account chose, for its next sign-in; the answer is the account as it now stands.
    pub async fn choose_view(
        &self,
        token: &Bearer,
        view: vectispire_contracts::view::ViewMode,
    ) -> ApiResult<UserSummary> {
        self.put(
            "/api/v1/auth/me/view",
            &vectispire_contracts::view::ViewChoice { view },
            token,
        )
        .await
    }

    /// Keeps the language the account chose, for its next sign-in from any browser.
    pub async fn choose_language(
        &self,
        token: &Bearer,
        language: vectispire_contracts::view::InterfaceLanguage,
    ) -> ApiResult<UserSummary> {
        self.put(
            "/api/v1/auth/me/language",
            &vectispire_contracts::view::LanguageChoice { language },
            token,
        )
        .await
    }

    /// Which build the server runs, for the footer: signed in only, as the route is.
    pub async fn build(&self, token: &Bearer) -> ApiResult<BuildIdentity> {
        self.get("/api/v1/build", token).await
    }

    /// One SBOM of Vectispire's own, as the image carries it.
    pub async fn own_sbom(
        &self,
        token: &Bearer,
        part: vectispire_contracts::api::SbomPart,
    ) -> Checked<Vec<u8>> {
        self.bytes(
            &format!("/api/v1/transparency/sbom/{}", part.wire_name()),
            token,
        )
        .await
    }

    /// The transparency dossier: the answer and the SBOMs under one signed manifest.
    pub async fn transparency_dossier(&self, token: &Bearer) -> Checked<Vec<u8>> {
        self.bytes("/api/v1/transparency/dossier.zip", token).await
    }

    /// What this installation runs, with what, isolated how — any account, the audit reader included.
    pub async fn transparency(
        &self,
        token: &Bearer,
    ) -> ApiResult<vectispire_contracts::api::Transparency> {
        self.get("/api/v1/transparency", token).await
    }

    pub async fn logout(&self, token: &Bearer) -> ApiResult<()> {
        self.send_as(
            self.http.delete(self.url("/api/v1/auth/session")),
            Credential::Leaving(signed_in(token)?),
        )
        .await
    }

    pub async fn change_password(
        &self,
        token: &Bearer,
        current: Secret,
        next: Secret,
    ) -> ApiResult<PasswordChanged> {
        let body = ChangePasswordRequest {
            current_password: current,
            new_password: next,
        };
        // A wrong current password is a `401` too: it answers the proof, the session stands.
        self.send_as(
            self.http
                .post(self.url("/api/v1/auth/change-password"))
                .json(&body),
            Credential::Proving(signed_in(token)?),
        )
        .await
    }

    pub async fn repositories(&self, token: &Bearer) -> ApiResult<Vec<RepositorySummary>> {
        self.get("/api/v1/repositories", token).await
    }

    pub async fn credential_choices(&self, token: &Bearer) -> ApiResult<CredentialChoices> {
        self.get("/api/v1/repositories/credentials", token).await
    }

    pub async fn create_repository(
        &self,
        token: &Bearer,
        request: &RepositoryRequest,
    ) -> ApiResult<RepositorySummary> {
        self.post("/api/v1/repositories", request, Some(token))
            .await
    }

    pub async fn change_repository(
        &self,
        token: &Bearer,
        id: i64,
        request: &RepositoryRequest,
    ) -> ApiResult<RepositorySummary> {
        self.patch(&format!("/api/v1/repositories/{id}"), request, token)
            .await
    }

    pub async fn delete_repository(&self, token: &Bearer, id: i64) -> ApiResult<()> {
        self.delete(&format!("/api/v1/repositories/{id}"), token)
            .await
    }

    pub async fn scan_repository(&self, token: &Bearer, id: i64) -> ApiResult<QueuedScan> {
        self.post(&format!("/api/v1/repositories/{id}/scan"), &(), Some(token))
            .await
    }

    pub async fn containers(&self, token: &Bearer) -> ApiResult<Vec<ContainerSummary>> {
        self.get("/api/v1/containers", token).await
    }

    pub async fn create_container(
        &self,
        token: &Bearer,
        request: &ContainerRequest,
    ) -> ApiResult<ContainerSummary> {
        self.post("/api/v1/containers", request, Some(token)).await
    }

    pub async fn change_container(
        &self,
        token: &Bearer,
        id: i64,
        request: &ContainerRequest,
    ) -> ApiResult<ContainerSummary> {
        self.patch(&format!("/api/v1/containers/{id}"), request, token)
            .await
    }

    pub async fn delete_container(&self, token: &Bearer, id: i64) -> ApiResult<()> {
        self.delete(&format!("/api/v1/containers/{id}"), token)
            .await
    }

    /// The SSH keys — never a private half.
    pub async fn ssh_keys(&self, token: &Bearer) -> ApiResult<Vec<SshKeySummary>> {
        self.get("/api/v1/ssh-keys", token).await
    }

    /// Sends the private key once; the answer does not carry it.
    pub async fn add_ssh_key(
        &self,
        token: &Bearer,
        request: &SshKeyRequest,
    ) -> ApiResult<SshKeySummary> {
        self.post("/api/v1/ssh-keys", request, Some(token)).await
    }

    pub async fn delete_ssh_key(&self, token: &Bearer, id: uuid::Uuid) -> ApiResult<()> {
        self.delete(&format!("/api/v1/ssh-keys/{id}"), token).await
    }

    /// The HTTPS tokens — never a token.
    pub async fn git_tokens(&self, token: &Bearer) -> ApiResult<Vec<GitTokenSummary>> {
        self.get("/api/v1/git-tokens", token).await
    }

    /// Sends the token once; the answer does not carry it.
    pub async fn add_git_token(
        &self,
        token: &Bearer,
        request: &GitTokenRequest,
    ) -> ApiResult<GitTokenSummary> {
        self.post("/api/v1/git-tokens", request, Some(token)).await
    }

    pub async fn delete_git_token(&self, token: &Bearer, id: uuid::Uuid) -> ApiResult<()> {
        self.delete(&format!("/api/v1/git-tokens/{id}"), token)
            .await
    }

    /// The projects a target may be filed into.
    pub async fn projects(&self, token: &Bearer) -> ApiResult<Vec<ProjectChoice>> {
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
        token: &Bearer,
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
        token: &Bearer,
        project: i64,
        target: ScanTarget,
    ) -> ApiResult<()> {
        self.delete(&Self::filing_path(project, target), token)
            .await
    }

    /// The solutions tree, as far as the caller may see it.
    pub async fn solution_tree(&self, token: &Bearer) -> ApiResult<SolutionTree> {
        self.get("/api/v1/solutions", token).await
    }

    pub async fn create_solution(
        &self,
        token: &Bearer,
        request: &NodeRequest,
    ) -> ApiResult<SolutionView> {
        self.post("/api/v1/solutions", request, Some(token)).await
    }

    /// An absent field is left alone; an empty description clears it.
    pub async fn update_solution(
        &self,
        token: &Bearer,
        id: i64,
        request: &NodeRequest,
    ) -> ApiResult<SolutionView> {
        self.patch(&format!("/api/v1/solutions/{id}"), request, token)
            .await
    }

    /// Refused (409) while the solution still holds a project.
    pub async fn delete_solution(&self, token: &Bearer, id: i64) -> ApiResult<()> {
        self.delete(&format!("/api/v1/solutions/{id}"), token).await
    }

    pub async fn create_project(
        &self,
        token: &Bearer,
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
        token: &Bearer,
        id: i64,
        request: &ProjectChangeRequest,
    ) -> ApiResult<ProjectView> {
        self.patch(&format!("/api/v1/projects/{id}"), request, token)
            .await
    }

    /// Its targets return to no project and every grant naming it is revoked.
    pub async fn delete_project(&self, token: &Bearer, id: i64) -> ApiResult<()> {
        self.delete(&format!("/api/v1/projects/{id}"), token).await
    }

    /// One project; 404 for one that does not exist and one the caller sees nothing of alike.
    pub async fn project(&self, token: &Bearer, id: i64) -> ApiResult<ProjectDetail> {
        self.get(&format!("/api/v1/projects/{id}"), token).await
    }

    /// The components of the project's visible targets, merged, with what was read of each target.
    pub async fn project_components(
        &self,
        token: &Bearer,
        id: i64,
    ) -> ApiResult<ProjectComponents> {
        self.get(&format!("/api/v1/projects/{id}/components"), token)
            .await
    }

    pub async fn scan_container(&self, token: &Bearer, id: i64) -> ApiResult<QueuedScan> {
        self.post(&format!("/api/v1/containers/{id}/scan"), &(), Some(token))
            .await
    }

    pub async fn verify_audit(&self, token: &Bearer) -> ApiResult<AuditVerification> {
        self.get("/api/v1/audit-log/verify", token).await
    }

    /// The compliance summary of the estate, or of one target (`repo:<id>`, `container:<id>`).
    pub async fn compliance_summary(
        &self,
        token: &Bearer,
        target: Option<&str>,
    ) -> ApiResult<vectispire_contracts::compliance::ComplianceSummary> {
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
        token: &Bearer,
    ) -> ApiResult<Vec<vectispire_contracts::compliance::soa::SoaStatement>> {
        self.get("/api/v1/compliance/soa", token).await
    }

    pub async fn soa_reviews_overdue(
        &self,
        token: &Bearer,
    ) -> ApiResult<Vec<vectispire_contracts::compliance::soa::Declaration>> {
        self.get("/api/v1/compliance/soa/reviews/overdue", token)
            .await
    }

    pub async fn declare_control(
        &self,
        token: &Bearer,
        framework: &str,
        control: &str,
        request: &vectispire_contracts::compliance::soa::DeclarationRequest,
    ) -> ApiResult<vectispire_contracts::compliance::soa::Declaration> {
        // The framework's wire name and a control id of its catalogue — nothing a person typed.
        self.put(
            &format!("/api/v1/compliance/soa/{framework}/{control}"),
            request,
            token,
        )
        .await
    }

    pub async fn gate_policies(&self, token: &Bearer) -> ApiResult<PoliciesResponse> {
        self.get("/api/v1/gate/policies", token).await
    }

    pub async fn agents(&self, token: &Bearer) -> ApiResult<Vec<AgentSummary>> {
        self.get("/api/v1/admin/agents", token).await
    }

    pub async fn declare_agent(
        &self,
        token: &Bearer,
        request: &DeclareRequest,
    ) -> ApiResult<DeclaredAgent> {
        self.post("/api/v1/admin/agents", request, Some(token))
            .await
    }

    pub async fn change_agent(
        &self,
        token: &Bearer,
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
        token: &Bearer,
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

    pub async fn reset_sealing_key(&self, token: &Bearer, id: AgentId) -> ApiResult<()> {
        self.send(
            self.http
                .delete(self.url(&format!("/api/v1/admin/agents/{id}/sealing-key"))),
            Some(token),
        )
        .await
    }

    pub async fn delete_agent(&self, token: &Bearer, id: AgentId) -> ApiResult<()> {
        self.send(
            self.http
                .delete(self.url(&format!("/api/v1/admin/agents/{id}"))),
            Some(token),
        )
        .await
    }

    pub async fn issues(
        &self,
        token: &Bearer,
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

    /// The tools that reported an issue the caller may see — the backlog's `tool` filter's choices.
    pub async fn issue_tools(&self, token: &Bearer) -> ApiResult<Vec<String>> {
        self.get("/api/v1/issues/tools", token).await
    }

    pub async fn issue(&self, token: &Bearer, id: i64) -> ApiResult<IssueDetail> {
        self.get(&format!("/api/v1/issues/{id}"), token).await
    }

    pub async fn triage(
        &self,
        token: &Bearer,
        id: i64,
        request: &TriageRequest,
    ) -> ApiResult<IssueView> {
        self.post(&format!("/api/v1/issues/{id}/triage"), request, Some(token))
            .await
    }

    pub async fn triage_many(
        &self,
        token: &Bearer,
        request: &BulkTriageRequest,
    ) -> ApiResult<Vec<IssueView>> {
        self.post("/api/v1/issues/triage", request, Some(token))
            .await
    }

    /// One page of the scan history, narrowed and ordered by `filter` on the server — the values bound by the
    /// client, never spliced into the URL.
    pub async fn scans(
        &self,
        token: &Bearer,
        filter: &ScanFilter,
        limit: u32,
        offset: u32,
    ) -> ApiResult<Vec<ScanSummary>> {
        self.send(
            self.http
                .get(self.url("/api/v1/scans"))
                .query(&filter.pairs(limit, offset)),
            Some(token),
        )
        .await
    }

    pub async fn scan(&self, token: &Bearer, id: i64) -> ApiResult<ScanDetail> {
        self.get(&format!("/api/v1/scans/{id}"), token).await
    }

    /// The scan a repository's latest SBOM comes from, or why there is none.
    pub async fn latest_sbom(&self, token: &Bearer, repository: i64) -> ApiResult<LatestSbom> {
        self.get(
            &format!("/api/v1/repositories/{repository}/sbom/latest"),
            token,
        )
        .await
    }

    /// One of a scan's SBOM documents, as its route serves it.
    pub async fn scan_document(
        &self,
        token: &Bearer,
        scan: i64,
        document: ScanDocument,
    ) -> Checked<Vec<u8>> {
        self.bytes(&document.path(scan), token).await
    }

    /// How a scan was made — its commit or image digest and each scanner's run (decision 0049 §4).
    pub async fn scan_provenance(&self, token: &Bearer, scan: i64) -> ApiResult<ScanProvenance> {
        self.get(&format!("/api/v1/scans/{scan}/provenance"), token)
            .await
    }

    /// A scan's signed evidence bundle, a zip — read with the session, refused 403 to the platform governor.
    pub async fn scan_evidence(&self, token: &Bearer, scan: i64) -> Checked<Vec<u8>> {
        self.bytes(&format!("/api/v1/scans/{scan}/evidence"), token)
            .await
    }

    /// One page of the accounts, with the total and the caller's own id.
    pub async fn accounts(
        &self,
        token: &Bearer,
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
    pub async fn all_accounts(&self, token: &Bearer) -> ApiResult<AccountListing> {
        self.get("/api/v1/users", token).await
    }

    /// Applied (201) or, under four-eyes, filed for a second administrator (202).
    pub async fn create_account(
        &self,
        token: &Bearer,
        request: &CreateAccountRequest,
    ) -> ApiResult<AccountOutcome> {
        self.post("/api/v1/users", request, Some(token)).await
    }

    /// Applied (200) or, under four-eyes, filed for a second administrator (202).
    pub async fn update_account(
        &self,
        token: &Bearer,
        id: i64,
        request: &UpdateAccountRequest,
    ) -> ApiResult<AccountOutcome> {
        self.patch(&format!("/api/v1/users/{id}"), request, token)
            .await
    }

    pub async fn delete_account(&self, token: &Bearer, id: i64) -> ApiResult<()> {
        self.delete(&format!("/api/v1/users/{id}"), token).await
    }

    pub async fn lift_password_requirement(
        &self,
        token: &Bearer,
        id: i64,
    ) -> ApiResult<AccountSummary> {
        self.delete(
            &format!("/api/v1/users/{id}/password-change-requirement"),
            token,
        )
        .await
    }

    pub async fn reset_second_factor(&self, token: &Bearer, id: i64) -> ApiResult<AccountSummary> {
        self.delete(&format!("/api/v1/users/{id}/second-factor"), token)
            .await
    }

    pub async fn account_grants(&self, token: &Bearer, id: i64) -> ApiResult<Vec<TargetGrant>> {
        self.get(&format!("/api/v1/users/{id}/targets"), token)
            .await
    }

    /// Wholesale: every grant kept is sent again, and one left out is revoked.
    pub async fn replace_account_grants(
        &self,
        token: &Bearer,
        id: i64,
        grants: &[Grant],
    ) -> ApiResult<Vec<TargetGrant>> {
        let body: Vec<GrantRequest> = grants.iter().copied().map(GrantRequest::from).collect();
        self.put(&format!("/api/v1/users/{id}/targets"), &body, token)
            .await
    }

    pub async fn teams(&self, token: &Bearer) -> ApiResult<Vec<TeamSummary>> {
        self.get("/api/v1/teams", token).await
    }

    pub async fn create_team(
        &self,
        token: &Bearer,
        request: &TeamRequest,
    ) -> ApiResult<TeamSummary> {
        self.post("/api/v1/teams", request, Some(token)).await
    }

    pub async fn change_team(
        &self,
        token: &Bearer,
        id: i64,
        request: &TeamRequest,
    ) -> ApiResult<TeamSummary> {
        self.patch(&format!("/api/v1/teams/{id}"), request, token)
            .await
    }

    pub async fn delete_team(&self, token: &Bearer, id: i64) -> ApiResult<()> {
        self.delete(&format!("/api/v1/teams/{id}"), token).await
    }

    pub async fn team_members(&self, token: &Bearer, id: i64) -> ApiResult<Vec<i64>> {
        self.get(&format!("/api/v1/teams/{id}/members"), token)
            .await
    }

    pub async fn replace_team_members(
        &self,
        token: &Bearer,
        id: i64,
        members: &[i64],
    ) -> ApiResult<Vec<i64>> {
        self.put(&format!("/api/v1/teams/{id}/members"), members, token)
            .await
    }

    pub async fn team_grants(&self, token: &Bearer, id: i64) -> ApiResult<Vec<TargetGrant>> {
        self.get(&format!("/api/v1/teams/{id}/targets"), token)
            .await
    }

    pub async fn replace_team_grants(
        &self,
        token: &Bearer,
        id: i64,
        grants: &[Grant],
    ) -> ApiResult<Vec<TargetGrant>> {
        let body: Vec<GrantRequest> = grants.iter().copied().map(GrantRequest::from).collect();
        self.put(&format!("/api/v1/teams/{id}/targets"), &body, token)
            .await
    }

    pub async fn api_keys(&self, token: &Bearer) -> ApiResult<Vec<ApiKeySummary>> {
        self.get("/api/v1/api-keys", token).await
    }

    /// The only answer that carries the key's secret.
    pub async fn issue_api_key(
        &self,
        token: &Bearer,
        request: &KeyRequest,
    ) -> ApiResult<IssuedKey> {
        self.post("/api/v1/api-keys", request, Some(token)).await
    }

    /// The repositories and images a key — or a grant — may name.
    pub async fn key_targets(&self, token: &Bearer) -> ApiResult<KeyTargets> {
        self.get("/api/v1/api-keys/targets", token).await
    }

    pub async fn revoke_api_key(&self, token: &Bearer, id: uuid::Uuid) -> ApiResult<()> {
        self.delete(&format!("/api/v1/api-keys/{id}"), token).await
    }

    pub async fn sarif_sources(&self, token: &Bearer) -> ApiResult<Vec<SarifSourceView>> {
        self.get("/api/v1/sarif-sources", token).await
    }

    pub async fn declare_source(
        &self,
        token: &Bearer,
        request: &DeclarationRequest,
    ) -> ApiResult<SarifSourceView> {
        self.post("/api/v1/sarif-sources", request, Some(token))
            .await
    }

    pub async fn set_source_enabled(
        &self,
        token: &Bearer,
        id: i64,
        enabled: bool,
    ) -> ApiResult<SarifSourceView> {
        let body = EnabledRequest {
            enabled: Some(enabled),
        };
        self.put(&format!("/api/v1/sarif-sources/{id}/enabled"), &body, token)
            .await
    }

    pub async fn remove_source(&self, token: &Bearer, id: i64) -> ApiResult<()> {
        self.delete(&format!("/api/v1/sarif-sources/{id}"), token)
            .await
    }
}

#[cfg(test)]
mod tests {
    //! The session's end, through the client and a server that answers: the decision is `Credential`'s,
    //! the wiring is `exchange`'s, and only a real answer proves the second.

    use super::Api;
    use crate::session::{
        Bearer, Credential, NoticeSignal, Session, SessionEnd, SessionNotice, SessionSignal,
    };
    use dioxus::prelude::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::Duration;
    use vectispire_contracts::api::UserSummary;
    use vectispire_kernel::secret::Secret;

    #[test]
    fn only_a_401_on_the_session_ends_it() {
        let t = Secret::new("t");
        assert_eq!(Credential::Session(&t).ended_by(401), Some(&t));
        for status in [0, 200, 204, 400, 403, 404, 409, 429, 500, 503] {
            assert_eq!(Credential::Session(&t).ended_by(status), None, "{status}");
        }
        // A wrong password at the sign-in, at the password change or at the enrolment; a sign-out.
        assert_eq!(Credential::Anonymous.ended_by(401), None);
        assert_eq!(Credential::Proving(&t).ended_by(401), None);
        assert_eq!(Credential::Leaving(&t).ended_by(401), None);
    }

    /// One answer per connection, `count` times.
    fn answering(status: u16, count: usize) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming().take(count) {
                let mut stream = stream.unwrap();
                let mut request = [0_u8; 8192];
                let _ = stream.read(&mut request);
                let body = format!(
                    r#"{{"type":"about:blank","title":"Refused","status":{status},"code":"authentication-required","detail":"Authentication required."}}"#
                );
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} Refused\r\ncontent-type: application/problem+json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        base
    }

    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Call {
        Read,
        ChangePassword,
        SignOut,
        SignIn,
    }

    #[component]
    fn Probe(base: String, call: Call, token: Secret) -> Element {
        let user = UserSummary {
            username: "ada".to_owned(),
            display_name: None,
            role: vectispire_contracts::role::Role::Auditor,
            must_change_password: false,
            mfa_enabled: false,
            second_factor_required: false,
            view: vectispire_contracts::view::ViewMode::Normal,
            language: None,
        };
        let session: SessionSignal = use_signal(|| {
            Some(Session {
                token: "current".into(),
                user,
            })
        });
        let notice: NoticeSignal = use_signal(|| None);
        let mut answered = use_signal(|| false);
        use_hook(move || {
            let api = Api {
                base,
                http: reqwest::Client::new(),
                end: Some(SessionEnd::new(session, notice)),
            };
            let token = Bearer::Session(token);
            spawn(async move {
                let _ = match call {
                    Call::Read => api.repositories(&token).await.map(drop),
                    Call::ChangePassword => api
                        .change_password(&token, "old".into(), "new".into())
                        .await
                        .map(drop),
                    Call::SignOut => api.logout(&token).await,
                    Call::SignIn => api
                        .login("ada".to_owned(), "wrong".into(), None)
                        .await
                        .map(drop),
                };
                answered.set(true);
            });
        });
        let signed_in = session.read().is_some();
        let expired = notice() == Some(SessionNotice::Expired);
        rsx! { p { "answered={answered()} signed_in={signed_in} expired={expired}" } }
    }

    fn after(status: u16, call: Call, token: &str) -> String {
        let base = answering(status, 1);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut dom = VirtualDom::new_with_props(
                Probe,
                ProbeProps {
                    base,
                    call,
                    token: token.into(),
                },
            );
            dom.rebuild_in_place();
            for _ in 0..50 {
                if dioxus_ssr::render(&dom).contains("answered=true") {
                    break;
                }
                let _ = tokio::time::timeout(Duration::from_millis(100), dom.wait_for_work()).await;
                dom.render_immediate(&mut dioxus::dioxus_core::NoOpMutations);
            }
            dioxus_ssr::render(&dom)
        })
    }

    #[test]
    fn a_401_on_the_session_signs_out_and_says_why() {
        assert!(
            after(401, Call::Read, "current")
                .contains("answered=true signed_in=false expired=true")
        );
    }

    #[test]
    fn any_other_answer_keeps_the_session() {
        for (status, call) in [
            (403, Call::Read),
            (500, Call::Read),
            (401, Call::ChangePassword),
            (401, Call::SignOut),
            (401, Call::SignIn),
        ] {
            let page = after(status, call, "current");
            assert!(
                page.contains("answered=true signed_in=true expired=false"),
                "{status} {call:?}: {page}"
            );
        }
    }

    /// A request with no session is refused by the client: nothing reaches the server — no `Bearer ` with an
    /// empty token, as `Secret::default()` once sent.
    #[test]
    fn a_request_without_a_session_is_never_sent() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let api = Api {
            base: format!("http://{}", listener.local_addr().unwrap()),
            ..Api::default()
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (read, gone) = runtime.block_on(async {
            (
                api.repositories(&Bearer::SignedOut).await,
                api.logout(&Bearer::SignedOut).await,
            )
        });
        assert_eq!(read.map(drop).map_err(|f| f.status), Err(401));
        assert_eq!(gone.map_err(|f| f.status), Err(401));
        listener.set_nonblocking(true).unwrap();
        assert!(
            listener.accept().is_err(),
            "a request without a session reached the server"
        );
    }

    #[test]
    fn a_late_401_on_an_older_token_leaves_the_new_session() {
        assert!(
            after(401, Call::Read, "older").contains("answered=true signed_in=true expired=false")
        );
    }
}
