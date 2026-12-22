//! The checklist screens' calls: the templates and their versions, a project's checklist and its lines,
//! proofs, measurements, transitions, document and contacts.
//!
//! **A refusal keeps what it carries beside its sentence.** A 409 on these routes names its cause by its
//! `code` and, for a submission or a sign-off, the lines that kept it (`lines`) or the cells a sign-off
//! could not write (`cells`): [`Refused`] holds them, so the screen marks the line and words the cause in
//! the reader's language rather than showing the server's English.
//!
//! **Files cross as bytes**: a workbook and a proof are sent as the raw body the routes read, under the
//! routes' own ceilings (said on the form and checked before sending), and a proof or a document comes
//! back as bytes the screen offers to save — never opened in the page.

use super::signed_in;
use super::{Api, ApiFailure, Facts, encoded};
use crate::session::{Bearer, Credential};
use serde::Serialize;
use serde::de::DeserializeOwned;
use vectispire_contracts::checklists::contacts::{Candidate, ContactsView};
use vectispire_contracts::checklists::progress::ProgressView;
use vectispire_contracts::checklists::requests::{
    AnswerRequest, AsMeasuredRequest, AsMeasuredView, ContactRequest, EditionRequest,
    ExcerptsRequest, ExcerptsView, FileQuery, LinkRequest, OpenRequest, ReturnRequest,
    SuggestRequest,
};
use vectispire_contracts::checklists::suggestions::{RequestView, SuggestionsView};
use vectispire_contracts::checklists::template::{
    DeriveRequest, EvidenceRequest, PairsRequest, PublishRequest, RulesRequest,
};
use vectispire_contracts::checklists::views::{
    ChecklistView, LayoutForm, LineHistory, MeasurementsView, OfferedVersion, Preview,
    ProjectContext, RevisionSummary, TemplateView, VersionView,
};
use vectispire_contracts::checklists::{Cause, IncompleteLine, MeasuredLine, UnrenderableCell};

/// The ceiling on a template's workbook, as the import route holds it (10 MB).
pub const WORKBOOK_LIMIT: usize = vectispire_contracts::checklists::template::WORKBOOK_LIMIT;
/// The same for a checklist package, which carries its workbook in base64.
pub const PACKAGE_LIMIT: usize = vectispire_contracts::checklists::template::PACKAGE_LIMIT;
/// The ceiling on a proof's file, as the route holds it (25 MB).
pub const EVIDENCE_LIMIT: usize = 25 * 1024 * 1024;
/// What a workbook is sent as.
pub const WORKBOOK_TYPE: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";

/// A checklist call refused: the failure, its cause when it is one of the checklists', and what the
/// problem carried beside its sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub failure: ApiFailure,
    pub cause: Option<Cause>,
    /// `lines` of a submission refused for lines not ready.
    pub incomplete: Vec<IncompleteLine>,
    /// `lines` of a write refused by a measurement.
    pub measured: Vec<MeasuredLine>,
    /// `cells` of a version no sign-off could fill in.
    pub cells: Vec<UnrenderableCell>,
}

#[derive(serde::Deserialize)]
struct Members {
    code: Option<String>,
    detail: Option<String>,
    #[serde(rename = "retryAfterSeconds", default)]
    retry_after_seconds: Option<u64>,
    #[serde(rename = "correlationId", default)]
    correlation_id: Option<String>,
    #[serde(default)]
    lines: Option<serde_json::Value>,
    #[serde(default)]
    cells: Option<Vec<UnrenderableCell>>,
}

impl Refused {
    /// A failure that carried no problem: unreachable, or an answer that could not be read.
    #[must_use]
    pub const fn plain(failure: ApiFailure) -> Self {
        Self {
            failure,
            cause: None,
            incomplete: Vec::new(),
            measured: Vec::new(),
            cells: Vec::new(),
        }
    }

    /// An answer that was not a success, read as its problem and its members — a pure function, so the
    /// reading is tested without a server.
    #[must_use]
    pub fn read(status: u16, text: &str) -> Self {
        let Ok(members) = serde_json::from_str::<Members>(text) else {
            return Self::plain(ApiFailure::plain(
                status,
                text.chars().take(200).collect::<String>(),
            ));
        };
        let cause = members.code.as_deref().and_then(Cause::from_wire);
        let lines = members.lines.unwrap_or(serde_json::Value::Null);
        let (incomplete, measured) = match cause {
            Some(Cause::Incomplete) => (
                serde_json::from_value(lines).unwrap_or_default(),
                Vec::new(),
            ),
            Some(Cause::MeasurementChanged | Cause::MeasurementContradicted) => (
                Vec::new(),
                serde_json::from_value(lines).unwrap_or_default(),
            ),
            _ => (Vec::new(), Vec::new()),
        };
        Self {
            failure: ApiFailure {
                status,
                code: members.code,
                detail: members.detail.unwrap_or_default(),
                facts: Facts {
                    retry_after_seconds: members.retry_after_seconds,
                    correlation_id: members.correlation_id,
                    integration: None,
                },
            },
            cause,
            incomplete,
            measured,
            cells: members.cells.unwrap_or_default(),
        }
    }
}

/// Boxed: a refusal carries its lines and cells, and most answers are successes.
pub type Checked<T> = Result<T, Box<Refused>>;

/// One of a target's complete exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetExport {
    /// `issues-complete.csv`.
    CompleteCsv,
    /// `issues-report.pdf`.
    Report,
}

impl TargetExport {
    /// The file it is saved as, after `vectispire-<kind>-<id>.`.
    #[must_use]
    pub const fn file(self) -> &'static str {
        match self {
            Self::CompleteCsv => "issues-complete.csv",
            Self::Report => "issues-report.pdf",
        }
    }
}

/// A file the person picked, read in the browser: what it is called, what it says it is, its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PickedFile {
    pub name: String,
    pub media_type: String,
    pub bytes: Vec<u8>,
}

fn unreachable(error: &reqwest::Error) -> Box<Refused> {
    Box::new(Refused::plain(ApiFailure::plain(0, error.to_string())))
}

impl Api {
    async fn checked<T: DeserializeOwned>(
        &self,
        request: reqwest::RequestBuilder,
        token: &Bearer,
    ) -> Checked<T> {
        let response = self
            .exchange(
                request,
                Credential::Session(
                    signed_in(token).map_err(|failure| Box::new(Refused::plain(failure)))?,
                ),
            )
            .await
            .map_err(|failure| Box::new(Refused::plain(failure)))?;
        let status = response.status().as_u16();
        let text = response.text().await.map_err(|e| unreachable(&e))?;
        if (200..300).contains(&status) {
            return serde_json::from_str(&text)
                .map_err(|e| Box::new(Refused::plain(ApiFailure::plain(status, e.to_string()))));
        }
        Err(Box::new(Refused::read(status, &text)))
    }

    async fn read<T: DeserializeOwned>(&self, path: &str, token: &Bearer) -> Checked<T> {
        self.checked(self.http.get(self.url(path)), token).await
    }

    async fn write<B: Serialize + ?Sized, T: DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: &B,
        token: &Bearer,
    ) -> Checked<T> {
        self.checked(self.http.request(method, self.url(path)).json(body), token)
            .await
    }

    /// Bytes served as an attachment — a proof's file, a checklist's document.
    pub(crate) async fn bytes(&self, path: &str, token: &Bearer) -> Checked<Vec<u8>> {
        let response = self
            .exchange(
                self.http.get(self.url(path)),
                Credential::Session(
                    signed_in(token).map_err(|failure| Box::new(Refused::plain(failure)))?,
                ),
            )
            .await
            .map_err(|failure| Box::new(Refused::plain(failure)))?;
        let status = response.status().as_u16();
        if (200..300).contains(&status) {
            return response
                .bytes()
                .await
                .map(|b| b.to_vec())
                .map_err(|e| unreachable(&e));
        }
        let text = response.text().await.unwrap_or_default();
        Err(Box::new(Refused::read(status, &text)))
    }

    // ------------------------------------------------------------------ templates

    pub async fn checklist_templates(&self, token: &Bearer) -> Checked<Vec<TemplateView>> {
        self.read("/api/v1/checklist-templates", token).await
    }

    pub async fn checklist_version(
        &self,
        token: &Bearer,
        slug: &str,
        ordinal: i64,
    ) -> Checked<VersionView> {
        self.read(&version_path(slug, ordinal, ""), token).await
    }

    /// The proposal, the confirmed layout, a sheet's cells — the layout's sheet when `sheet` is `None`.
    pub async fn checklist_preview(
        &self,
        token: &Bearer,
        slug: &str,
        ordinal: i64,
        sheet: Option<&str>,
    ) -> Checked<Preview> {
        let query = sheet.map_or_else(String::new, |s| format!("?sheet={}", encoded(s)));
        self.read(
            &version_path(slug, ordinal, &format!("/preview{query}")),
            token,
        )
        .await
    }

    /// A checklist package as its author wrote it — the file's bytes, never re-serialised here: what the
    /// server reads is what was reviewed.
    pub async fn install_package(&self, token: &Bearer, package: Vec<u8>) -> Checked<VersionView> {
        self.checked(
            self.http
                .post(self.url("/api/v1/checklist-packages"))
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(package),
            token,
        )
        .await
    }

    /// The workbook as the raw body: the template's next version, a draft.
    pub async fn import_workbook(
        &self,
        token: &Bearer,
        slug: &str,
        name: &str,
        label: &str,
        workbook: Vec<u8>,
    ) -> Checked<VersionView> {
        let mut query = Vec::new();
        for (key, value) in [("name", name), ("label", label)] {
            if !value.trim().is_empty() {
                query.push(format!("{key}={}", encoded(value.trim())));
            }
        }
        let path = format!(
            "/api/v1/checklist-templates/{}/versions{}{}",
            encoded(slug),
            if query.is_empty() { "" } else { "?" },
            query.join("&")
        );
        self.checked(
            self.http
                .post(self.url(&path))
                .header(reqwest::header::CONTENT_TYPE, WORKBOOK_TYPE)
                .body(workbook),
            token,
        )
        .await
    }

    pub async fn confirm_layout(
        &self,
        token: &Bearer,
        slug: &str,
        ordinal: i64,
        revision: i64,
        layout: &LayoutForm,
    ) -> Checked<VersionView> {
        let path = version_path(slug, ordinal, &format!("/layout?revision={revision}"));
        self.write(reqwest::Method::PUT, &path, layout, token).await
    }

    pub async fn pair_items(
        &self,
        token: &Bearer,
        slug: &str,
        ordinal: i64,
        revision: i64,
        pairs: &PairsRequest,
    ) -> Checked<VersionView> {
        let path = version_path(slug, ordinal, &format!("/pairs?revision={revision}"));
        self.write(reqwest::Method::PUT, &path, pairs, token).await
    }

    pub async fn set_evidence(
        &self,
        token: &Bearer,
        slug: &str,
        ordinal: i64,
        revision: i64,
        lines: &EvidenceRequest,
    ) -> Checked<VersionView> {
        let path = version_path(slug, ordinal, &format!("/evidence?revision={revision}"));
        self.write(reqwest::Method::PUT, &path, lines, token).await
    }

    pub async fn bind_rules(
        &self,
        token: &Bearer,
        slug: &str,
        ordinal: i64,
        revision: i64,
        lines: &RulesRequest,
    ) -> Checked<VersionView> {
        let path = version_path(slug, ordinal, &format!("/rules?revision={revision}"));
        self.write(reqwest::Method::PUT, &path, lines, token).await
    }

    pub async fn derive_version(
        &self,
        token: &Bearer,
        slug: &str,
        ordinal: i64,
        request: &DeriveRequest,
    ) -> Checked<VersionView> {
        let path = version_path(slug, ordinal, "/derive");
        self.write(reqwest::Method::POST, &path, request, token)
            .await
    }

    /// Publishes the draft's `revision` — the one shown on the page.
    pub async fn publish_version(
        &self,
        token: &Bearer,
        slug: &str,
        ordinal: i64,
        revision: i64,
    ) -> Checked<VersionView> {
        let path = version_path(slug, ordinal, "/publish");
        let request = PublishRequest {
            revision: Some(revision),
        };
        self.write(reqwest::Method::POST, &path, &request, token)
            .await
    }

    /// Retires a published version, or sets a draft aside.
    pub async fn retire_version(
        &self,
        token: &Bearer,
        slug: &str,
        ordinal: i64,
    ) -> Checked<VersionView> {
        let path = version_path(slug, ordinal, "/retire");
        self.write(reqwest::Method::POST, &path, &serde_json::json!({}), token)
            .await
    }

    // ------------------------------------------------------------------ a project's checklist

    pub async fn checklist_context(&self, token: &Bearer, project: i64) -> Checked<ProjectContext> {
        self.read(
            &format!("/api/v1/projects/{project}/checklists/context"),
            token,
        )
        .await
    }

    pub async fn checklist_revisions(
        &self,
        token: &Bearer,
        project: i64,
    ) -> Checked<Vec<RevisionSummary>> {
        self.read(&format!("/api/v1/projects/{project}/checklists"), token)
            .await
    }

    pub async fn offered_versions(
        &self,
        token: &Bearer,
        project: i64,
    ) -> Checked<Vec<OfferedVersion>> {
        self.read(
            &format!("/api/v1/projects/{project}/checklists/offered"),
            token,
        )
        .await
    }

    pub async fn checklist(
        &self,
        token: &Bearer,
        project: i64,
        revision: i64,
    ) -> Checked<ChecklistView> {
        self.read(&revision_path(project, revision, ""), token)
            .await
    }

    pub async fn checklist_measurements(
        &self,
        token: &Bearer,
        project: i64,
        revision: i64,
    ) -> Checked<MeasurementsView> {
        self.read(&revision_path(project, revision, "/measurements"), token)
            .await
    }

    pub async fn line_history(
        &self,
        token: &Bearer,
        project: i64,
        revision: i64,
        item: i64,
    ) -> Checked<LineHistory> {
        self.read(
            &revision_path(project, revision, &format!("/items/{item}/history")),
            token,
        )
        .await
    }

    /// Opens the project's checklist — or moves its latest revision — on a published version.
    pub async fn open_checklist(
        &self,
        token: &Bearer,
        project: i64,
        request: &OpenRequest,
    ) -> Checked<ChecklistView> {
        self.write(
            reqwest::Method::POST,
            &format!("/api/v1/projects/{project}/checklists"),
            request,
            token,
        )
        .await
    }

    pub async fn answer_line(
        &self,
        token: &Bearer,
        project: i64,
        revision: i64,
        item: i64,
        request: &AnswerRequest,
    ) -> Checked<ChecklistView> {
        let path = revision_path(project, revision, &format!("/items/{item}/answers"));
        self.write(reqwest::Method::POST, &path, request, token)
            .await
    }

    pub async fn answer_as_measured(
        &self,
        token: &Bearer,
        project: i64,
        revision: i64,
        request: &AsMeasuredRequest,
    ) -> Checked<AsMeasuredView> {
        let path = revision_path(project, revision, "/answers/as-measured");
        self.write(reqwest::Method::POST, &path, request, token)
            .await
    }

    pub async fn confirm_line(
        &self,
        token: &Bearer,
        project: i64,
        revision: i64,
        item: i64,
        edition: i64,
    ) -> Checked<ChecklistView> {
        let path = revision_path(project, revision, &format!("/items/{item}/confirmation"));
        let request = EditionRequest {
            edition: Some(edition),
        };
        self.write(reqwest::Method::POST, &path, &request, token)
            .await
    }

    pub async fn attach_link(
        &self,
        token: &Bearer,
        project: i64,
        revision: i64,
        item: i64,
        request: &LinkRequest,
    ) -> Checked<ChecklistView> {
        let path = revision_path(project, revision, &format!("/items/{item}/evidence/links"));
        self.write(reqwest::Method::POST, &path, request, token)
            .await
    }

    /// The file as the raw body; its declared media type is stored and shown, never used to serve it.
    pub async fn attach_file(
        &self,
        token: &Bearer,
        project: i64,
        revision: i64,
        item: i64,
        query: &FileQuery,
        file: PickedFile,
    ) -> Checked<ChecklistView> {
        let mut pairs = Vec::new();
        if let Some(name) = &query.name {
            pairs.push(format!("name={}", encoded(name)));
        }
        if let Some(day) = &query.performed_on {
            pairs.push(format!("performedOn={}", encoded(day)));
        }
        if let Some(edition) = query.edition {
            pairs.push(format!("edition={edition}"));
        }
        let path = revision_path(
            project,
            revision,
            &format!("/items/{item}/evidence/files?{}", pairs.join("&")),
        );
        let media_type = if file.media_type.trim().is_empty() {
            "application/octet-stream".to_owned()
        } else {
            file.media_type
        };
        self.checked(
            self.http
                .post(self.url(&path))
                .header(reqwest::header::CONTENT_TYPE, media_type)
                .body(file.bytes),
            token,
        )
        .await
    }

    pub async fn evidence_file(
        &self,
        token: &Bearer,
        project: i64,
        revision: i64,
        evidence: i64,
    ) -> Checked<Vec<u8>> {
        self.bytes(
            &revision_path(project, revision, &format!("/evidence/{evidence}/file")),
            token,
        )
        .await
    }

    pub async fn withdraw_evidence(
        &self,
        token: &Bearer,
        project: i64,
        revision: i64,
        evidence: i64,
        edition: i64,
    ) -> Checked<ChecklistView> {
        let path = revision_path(
            project,
            revision,
            &format!("/evidence/{evidence}/withdrawal"),
        );
        let request = EditionRequest {
            edition: Some(edition),
        };
        self.write(reqwest::Method::POST, &path, &request, token)
            .await
    }

    /// A transition naming only the edition read: `submission`, `sign-off` or `reopen`.
    pub async fn move_checklist(
        &self,
        token: &Bearer,
        project: i64,
        revision: i64,
        step: Step,
        edition: i64,
    ) -> Checked<ChecklistView> {
        let path = revision_path(project, revision, step.path());
        let request = EditionRequest {
            edition: Some(edition),
        };
        self.write(reqwest::Method::POST, &path, &request, token)
            .await
    }

    pub async fn return_checklist(
        &self,
        token: &Bearer,
        project: i64,
        revision: i64,
        request: &ReturnRequest,
    ) -> Checked<ChecklistView> {
        let path = revision_path(project, revision, "/return");
        self.write(reqwest::Method::POST, &path, request, token)
            .await
    }

    /// The signed package of a signed-off revision as stored, or any other rendered unsigned.
    /// A target's complete export in `language` (`en`, `fr`), of the issues in `state` (`all`, `open`,
    /// `resolved`). Each route is named whole, so the test that checks every path the interface names
    /// against the router reads it.
    pub async fn target_export(
        &self,
        token: &Bearer,
        target: vectispire_contracts::target::ScanTarget,
        export: TargetExport,
        language: &str,
        state: &str,
    ) -> Checked<Vec<u8>> {
        let (kind, id) = (target.kind().wire_name(), target.id());
        let path = match export {
            TargetExport::CompleteCsv => format!(
                "/api/v1/targets/{kind}/{id}/issues-complete.csv?language={language}&state={state}"
            ),
            TargetExport::Report => format!(
                "/api/v1/targets/{kind}/{id}/issues-report.pdf?language={language}&state={state}"
            ),
        };
        self.bytes(&path, token).await
    }

    pub async fn checklist_document(
        &self,
        token: &Bearer,
        project: i64,
        revision: i64,
    ) -> Checked<Vec<u8>> {
        self.bytes(&revision_path(project, revision, "/document"), token)
            .await
    }

    // ---------------------------------------------------------------- decision 0051

    /// A revision's suggestions: what may be asked, the requests made, each line's newest suggestion.
    pub async fn checklist_suggestions(
        &self,
        token: &Bearer,
        project: i64,
        revision: i64,
    ) -> Checked<SuggestionsView> {
        self.read(&revision_path(project, revision, "/suggestions"), token)
            .await
    }

    /// A model asked about `chapters` — the run goes on in the background.
    pub async fn request_suggestions(
        &self,
        token: &Bearer,
        project: i64,
        revision: i64,
        chapters: Vec<String>,
    ) -> Checked<RequestView> {
        let request = SuggestRequest {
            chapters: Some(chapters),
        };
        self.write(
            reqwest::Method::POST,
            &revision_path(project, revision, "/suggestion-requests"),
            &request,
            token,
        )
        .await
    }

    pub async fn dismiss_suggestion(
        &self,
        token: &Bearer,
        project: i64,
        revision: i64,
        suggestion: i64,
    ) -> Checked<SuggestionsView> {
        let path = revision_path(
            project,
            revision,
            &format!("/suggestions/{suggestion}/dismissal"),
        );
        self.checked(self.http.post(self.url(&path)), token).await
    }

    /// A request's exchanges with the model, signed, as bytes to save.
    pub async fn suggestion_exchange(
        &self,
        token: &Bearer,
        project: i64,
        revision: i64,
        request: i64,
    ) -> Checked<Vec<u8>> {
        self.bytes(
            &revision_path(
                project,
                revision,
                &format!("/suggestion-requests/{request}/exchange"),
            ),
            token,
        )
        .await
    }

    /// The revision's evidence bundle, as bytes to save.
    pub async fn checklist_bundle(
        &self,
        token: &Bearer,
        project: i64,
        revision: i64,
        exchanges: bool,
    ) -> Checked<Vec<u8>> {
        let rest = if exchanges {
            "/bundle?exchanges=true"
        } else {
            "/bundle"
        };
        self.bytes(&revision_path(project, revision, rest), token)
            .await
    }

    /// The progress of one template's revisions.
    pub async fn checklist_progress(
        &self,
        token: &Bearer,
        project: i64,
        template: &str,
    ) -> Checked<ProgressView> {
        self.read(
            &format!(
                "/api/v1/projects/{project}/checklists/progress?template={}",
                encoded(template)
            ),
            token,
        )
        .await
    }

    pub async fn checklist_excerpts(&self, token: &Bearer, project: i64) -> Checked<ExcerptsView> {
        self.read(
            &format!("/api/v1/projects/{project}/checklists/excerpts"),
            token,
        )
        .await
    }

    pub async fn set_checklist_excerpts(
        &self,
        token: &Bearer,
        project: i64,
        enabled: bool,
    ) -> Checked<ExcerptsView> {
        let request = ExcerptsRequest {
            enabled: Some(enabled),
        };
        self.write(
            reqwest::Method::PUT,
            &format!("/api/v1/projects/{project}/checklists/excerpts"),
            &request,
            token,
        )
        .await
    }

    pub async fn checklist_contacts(&self, token: &Bearer, project: i64) -> Checked<ContactsView> {
        self.read(
            &format!("/api/v1/projects/{project}/checklists/contacts"),
            token,
        )
        .await
    }

    pub async fn contact_candidates(
        &self,
        token: &Bearer,
        project: i64,
    ) -> Checked<Vec<Candidate>> {
        self.read(
            &format!("/api/v1/projects/{project}/checklists/contacts/candidates"),
            token,
        )
        .await
    }

    /// Links a profile to an account, or — `None` — unlinks it.
    pub async fn link_contact(
        &self,
        token: &Bearer,
        project: i64,
        profile: &str,
        account: Option<i64>,
    ) -> Checked<ContactsView> {
        let path = format!(
            "/api/v1/projects/{project}/checklists/contacts/{}",
            encoded(profile)
        );
        match account {
            Some(id) => {
                let request = ContactRequest {
                    account_id: Some(id),
                };
                self.write(reqwest::Method::PUT, &path, &request, token)
                    .await
            }
            None => self.checked(self.http.delete(self.url(&path)), token).await,
        }
    }
}

/// A transition that names only the edition read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Submit,
    SignOff,
    Reopen,
}

impl Step {
    const fn path(self) -> &'static str {
        match self {
            Self::Submit => "/submission",
            Self::SignOff => "/sign-off",
            Self::Reopen => "/reopen",
        }
    }
}

fn version_path(slug: &str, ordinal: i64, rest: &str) -> String {
    format!(
        "/api/v1/checklist-templates/{}/versions/{ordinal}{rest}",
        encoded(slug)
    )
}

fn revision_path(project: i64, revision: i64, rest: &str) -> String {
    format!("/api/v1/projects/{project}/checklists/{revision}{rest}")
}
