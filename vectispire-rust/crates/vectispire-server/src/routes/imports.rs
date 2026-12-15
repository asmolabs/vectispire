//! `/api/v1/repositories/{repositoryId}/{sarif,build-sbom,coverage,test-report}-imports` — a declared
//! internal source's documents, deposited for one repository, and their histories. **CI/CD contracts**:
//! Java's paths, records, statuses and sentences (`SarifImportsController`, `ReportImportsController`).
//!
//! **Only with a declared source's integration key.** A route admits a key holding `sarif_import` (or
//! `report_import`) through its signature, then refuses a session and anything its source was not
//! declared for, in 0017's order ([`vectispire_domain::imports::source`]). The account the key acts for
//! must be able to cause effects (`Writer`). The repository is resolved in the key's visibility and the
//! source's scope; outside either it answers 404, in the words of a repository that does not exist.
//!
//! **Scanned by the antivirus once admitted** ([`crate::antivirus`]), before a byte is parsed or stored: a
//! document with malware in it is refused 422 and audited, and an antivirus that gives no verdict refuses it 503.
//!
//! **The body is bounded before a byte is read**: a declared length past the route's ceiling is
//! refused first — before the credential is looked at, as Java's filter does — and a body that does not
//! declare one is counted as it is read ([`RawBody`]). The readers then bound the document again.

use crate::antivirus::{self, File, Upload, UploadKind};
use crate::auth::{
    Admission, AnyAccount, Caller, Credential, IntegrationKey, ReadScope, Session, Writer,
};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Params, RawBody};
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use vectispire_domain::api_key::ApiKeyScope;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::backlog::ImportObservation;
use vectispire_domain::imports::build_sbom::BuildSbom;
use vectispire_domain::imports::coverage::{self, CoverageFormat, CoverageReport};
use vectispire_domain::imports::sarif::SarifReport;
use vectispire_domain::imports::sarif_import::{self, NotImported, SarifImport};
use vectispire_domain::imports::source::{
    self, DeclaredSource, Family, Refusal, Refused, SourceKind, Stated,
};
use vectispire_domain::imports::test_report::{TestReport, TestReportFormat};
use vectispire_domain::imports::views::CoverageImportViewExt;
use vectispire_domain::imports::views::TestReportImportViewExt;
use vectispire_domain::imports::views::{
    BuildSbomView, CoverageImportView, SarifImportView, TestReportImportView,
};
use vectispire_domain::imports::{InvalidReport, InvalidSarif, TooLarge, ceilings};
use vectispire_domain::paging::ListWindow;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::query_param;
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::digest::sha256_hex;
use vectispire_kernel::ids::RepositoryId;
use vectispire_storage::imports::{self as stored, Provenance, SarifFigures};

pub const SARIF_LIMIT: usize = ceilings::SARIF;
pub const COVERAGE_LIMIT: usize = ceilings::COVERAGE;
pub const TEST_REPORT_LIMIT: usize = ceilings::TEST_REPORT;
pub const SBOM_LIMIT: usize = ceilings::SBOM;

macro_rules! import_scope {
    ($(#[$doc:meta])* $name:ident => $scope:expr) => {
        $(#[$doc])*
        #[derive(Debug)]
        pub struct $name;
        impl Admission for $name {
            type Credential = Credential;
            const SCOPE: Option<ApiKeyScope> = Some($scope);
            fn session(session: Session) -> Credential {
                Credential::Session(session)
            }
            fn key(key: IntegrationKey) -> Option<Credential> {
                Some(Credential::Key(key))
            }
        }
    };
}

import_scope!(
    /// `@AcceptsApiKey(SARIF_IMPORT)`: a session reaches the route too, to be refused in words.
    SarifImportScope => ApiKeyScope::SarifImport
);
import_scope!(
    /// `@AcceptsApiKey(REPORT_IMPORT)`: coverage, test reports, build SBOMs.
    ReportImportScope => ApiKeyScope::ReportImport
);

// ------------------------------------------------------------------------------------------ errors

/// A refusal of an import route: a problem, or Spring's 415 with the `Accept` it names.
#[derive(Debug)]
pub enum ImportError {
    Api(ApiError),
    Unsupported {
        content_type: String,
        accepted: &'static str,
    },
}

impl From<ApiError> for ImportError {
    fn from(error: ApiError) -> Self {
        Self::Api(error)
    }
}

impl From<vectispire_storage::StorageError> for ImportError {
    fn from(error: vectispire_storage::StorageError) -> Self {
        Self::Api(error.into())
    }
}

/// A problem, as every fallible route's — the 415 one too, with the `Accept` it names.
impl<T: crate::openapi::Responds> crate::openapi::Responds for ImportResult<T> {
    fn describe(
        operation: &mut crate::openapi::Operation,
        schemas: &mut crate::openapi::Generators,
    ) {
        T::describe(operation, schemas);
        operation.refusals(schemas);
    }
}

impl IntoResponse for ImportError {
    fn into_response(self) -> Response {
        match self {
            Self::Api(error) => error.into_response(),
            Self::Unsupported {
                content_type,
                accepted,
            } => {
                let mut response = ApiError::new(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    ProblemCode::UnsupportedMediaType,
                    format!("Content-Type '{content_type}' is not supported."),
                )
                .into_response();
                response
                    .headers_mut()
                    .insert(header::ACCEPT, HeaderValue::from_static(accepted));
                response
            }
        }
    }
}

type ImportResult<T> = Result<T, ImportError>;

impl From<InvalidSarif> for ApiError {
    fn from(error: InvalidSarif) -> Self {
        Self::bad_request(error.0)
    }
}

impl From<InvalidReport> for ApiError {
    fn from(error: InvalidReport) -> Self {
        Self::bad_request(error.0)
    }
}

impl From<TooLarge> for ApiError {
    fn from(error: TooLarge) -> Self {
        Self::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            ProblemCode::ContentTooLarge,
            error.0,
        )
    }
}

impl From<Refused> for ApiError {
    fn from(error: Refused) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            ProblemCode::ImportRefused,
            error.answer,
        )
    }
}

impl From<vectispire_storage::backlog::FoldError> for ApiError {
    fn from(error: vectispire_storage::backlog::FoldError) -> Self {
        Self::internal(&error)
    }
}

// ------------------------------------------------------------------------- the body, before all

/// Java's `RequestBodyLimitFilter` on the routes with their own ceiling: a declared `Content-Length`
/// past it is answered 413 before the credential is read. A body that declares none is counted by
/// [`RawBody`] as it is read.
pub async fn declared_within<const LIMIT: usize>(request: Request, next: Next) -> Response {
    let declared = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    if declared.is_some_and(|length| length > LIMIT as u64) {
        return ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            ProblemCode::ContentTooLarge,
            format!("The request body is larger than the {LIMIT} bytes this route accepts."),
        )
        .into_response();
    }
    next.run(request).await
}

/// An import's `POST`, its ceiling set twice: the declared length refused before anything else
/// ([`declared_within`]), and the body counted as it is read (the route's `DefaultBodyLimit`, which
/// [`RawBody`] answers in Java's words).
pub(super) fn bounded<const LIMIT: usize>(route: super::Endpoint) -> super::Endpoint {
    route
        .layer(axum::extract::DefaultBodyLimit::max(LIMIT))
        .layer(axum::middleware::from_fn(declared_within::<LIMIT>))
}

/// Spring's `consumes`: the request's media type among the route's, parameters aside; no
/// `Content-Type` at all reads as `application/octet-stream`.
fn consumes(headers: &HeaderMap, accepted: &'static str) -> ImportResult<Option<String>> {
    let raw = headers
        .get(header::CONTENT_TYPE)
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
    let spelled = raw.as_deref().map_or_else(
        || "application/octet-stream".to_owned(),
        |value| {
            let mut parts = value.split(';').map(str::trim);
            let essence = parts.next().unwrap_or("").to_ascii_lowercase();
            std::iter::once(essence)
                .chain(parts.filter(|p| !p.is_empty()).map(str::to_owned))
                .collect::<Vec<_>>()
                .join(";")
        },
    );
    let essence = spelled.split(';').next().unwrap_or("");
    if accepted.split(", ").any(|kind| kind == essence) {
        Ok(raw)
    } else {
        Err(ImportError::Unsupported {
            content_type: spelled,
            accepted,
        })
    }
}

const SARIF_TYPES: &str = "application/json, application/sarif+json";
const COVERAGE_TYPES: &str = "application/xml, text/xml, text/plain, application/octet-stream";
const TEST_REPORT_TYPES: &str = "application/xml, text/xml, application/zip";
const SBOM_TYPES: &str =
    "application/vnd.cyclonedx+json, application/json, application/octet-stream";

// ---------------------------------------------------------------------------------- admission

fn repository_of(path: &str) -> ApiResult<RepositoryId> {
    query_param::long("repositoryId", Some(path))?
        .map(RepositoryId)
        .ok_or_else(|| query_param::Unconvertible {
            name: "repositoryId",
            value: path.to_owned(),
        })
        .map_err(ApiError::from)
}

/// The repository, if it exists and the caller sees it: its project — 404 otherwise, one sentence for
/// both.
async fn visible_repository<R: crate::auth::Requirement, A: Admission>(
    state: &AppState,
    caller: &Caller<R, A>,
    repository: RepositoryId,
) -> ApiResult<Option<i64>> {
    let visible = caller.allowance(state).await?.visibility;
    let project = stored::repository_project(&state.db, repository).await?;
    match project {
        Some(project) if visible.permits(ScanTarget::Repository(repository)) => Ok(project),
        _ => Err(ApiError::not_found(source::no_repository(repository))),
    }
}

/// Records a refusal — the entry, and through it the SIEM event.
async fn audit_refusal<R: crate::auth::Requirement, A: Admission>(
    state: &AppState,
    caller: &Caller<R, A>,
    family: Family,
    repository: RepositoryId,
    refusal: &Refusal,
) {
    let operation = match family {
        Family::Sarif => AuditOperation::SarifImportRefused,
        Family::Report => AuditOperation::ReportImportRefused,
    };
    state
        .audit(caller.record(
            operation,
            repository.0.to_string(),
            refusal.described(family),
        ))
        .await;
}

/// Refuses after auditing: the answer the refusal carries, or the absent repository's.
async fn refuse<R: crate::auth::Requirement, A: Admission>(
    state: &AppState,
    caller: &Caller<R, A>,
    family: Family,
    repository: RepositoryId,
    refusal: Refusal,
) -> ApiError {
    audit_refusal(state, caller, family, repository, &refusal).await;
    match refusal.answer {
        Some(answer) => answer.into(),
        None => ApiError::not_found(source::no_repository(repository)),
    }
}

/// Steps 1 to 4, in 0017's order: a key and not a session; a source declared for it, enabled; the
/// kind among its kinds; the repository visible and inside the source's scope.
async fn admit<R: crate::auth::Requirement, A: Admission<Credential = Credential>>(
    state: &AppState,
    caller: &Caller<R, A>,
    family: Family,
    kind: SourceKind,
    repository: RepositoryId,
) -> ApiResult<(DeclaredSource, String)> {
    let Credential::Key(key) = &caller.credential else {
        return Err(source::session_refused(family).into());
    };
    let declared = stored::source_for_key(&state.db, &key.id)
        .await?
        .filter(|s| s.enabled);
    let Some(declared) = declared else {
        let refusal = source::undeclared_key(family, &key.name);
        return Err(refuse(state, caller, family, repository, refusal).await);
    };
    if !declared.delivers(kind) {
        let refusal = source::undeclared_kind(&declared, kind);
        return Err(refuse(state, caller, family, repository, refusal).await);
    }
    let project = visible_repository(state, caller, repository).await?;
    if !declared.scope.covers(repository, project) {
        let refusal = source::out_of_scope(&declared, repository);
        return Err(refuse(state, caller, family, repository, refusal).await);
    }
    Ok((declared, key.id.clone()))
}

// ---------------------------------------------------------------------------------------- SARIF

/// `POST …/sarif-imports`: a declared source's SARIF, folded into the repository's backlog.
pub async fn import_sarif(
    State(state): State<AppState>,
    caller: Caller<Writer, SarifImportScope>,
    Path(repository): Path<String>,
    headers: HeaderMap,
    RawBody(document): RawBody<SARIF_LIMIT>,
) -> ImportResult<(StatusCode, Json<SarifImportView>)> {
    consumes(&headers, SARIF_TYPES)?;
    let repository = repository_of(&repository)?;
    let (declared, key_id) = admit(
        &state,
        &caller,
        Family::Sarif,
        SourceKind::Sarif,
        repository,
    )
    .await?;
    if document.len() > SARIF_LIMIT {
        return Err(ApiError::from(TooLarge::sarif(SARIF_LIMIT)).into());
    }
    antivirus::screen(
        &state,
        &caller,
        &Upload::new(UploadKind::SarifReport, repository.0.to_string()),
        &[File::new(&document)],
    )
    .await?;
    // No absolute root: the producer's checkout is unknown here, so every location must be relative.
    let doc = document.clone();
    let report = tokio::task::spawn_blocking(move || SarifReport::read(&doc, SARIF_LIMIT, &[]))
        .await
        .map_err(|e| ApiError::internal(&e))?
        .map_err(ApiError::from)?;
    let plan = match SarifImport::plan(&report, &declared) {
        Ok(plan) => plan,
        Err(NotImported::Invalid(invalid)) => return Err(ApiError::from(invalid).into()),
        Err(NotImported::Refused(refusal)) => {
            return Err(refuse(&state, &caller, Family::Sarif, repository, refusal)
                .await
                .into());
        }
    };
    let sha256 = sha256_hex(&document);
    let imported_by = caller.actor();
    let provenance = Provenance {
        source: &declared,
        repository,
        document_sha256: &sha256,
        imported_at: state.clock.now(),
        imported_by: &imported_by,
        api_key_id: &key_id,
    };
    let observation = ImportObservation {
        target: ScanTarget::Repository(repository),
        source: declared.slug.clone(),
        findings: plan.findings(),
        tools: plan.scope(),
    };
    let figures = SarifFigures {
        tools: &plan.tools,
        tool_keys: &plan.tool_keys,
        results: plan.results,
    };
    let saved = stored::record_sarif(&state.db, &provenance, &figures, &observation)
        .await
        .map_err(ApiError::from)?;
    state
        .audit(caller.record(
            AuditOperation::SarifImported,
            repository.0.to_string(),
            sarif_import::described(
                &declared.slug,
                &plan.tools,
                repository.0,
                plan.results,
                saved.created_count,
                saved.resolved_count,
                &sha256,
            ),
        ))
        .await;
    Ok((StatusCode::CREATED, Json(saved)))
}

/// A history's window: `limit` and `offset` as Spring converts them, then `ListWindow.requested`.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct HistoryQuery {
    limit: Option<String>,
    offset: Option<String>,
}

/// The history routes' common part: the conversions first (Spring's), then the repository's 404, then
/// the window — a refused window says nothing of a repository the caller cannot see.
async fn history_window(
    state: &AppState,
    caller: &Caller<AnyAccount, ReadScope>,
    repository: &str,
    query: &HistoryQuery,
) -> ApiResult<(RepositoryId, Option<ListWindow>)> {
    let repository = repository_of(repository)?;
    let limit = query_param::integer("limit", query.limit.as_deref())?;
    let offset = query_param::integer("offset", query.offset.as_deref())?;
    visible_repository(state, caller, repository).await?;
    let window = ListWindow::requested(limit.map(i64::from), offset.map(i64::from))?;
    Ok((repository, window))
}

/// `GET …/sarif-imports`: the latest fifty, or the page asked for.
pub async fn sarif_history(
    State(state): State<AppState>,
    caller: Caller<AnyAccount, ReadScope>,
    Path(repository): Path<String>,
    Params(query): Params<HistoryQuery>,
) -> ApiResult<Json<Vec<SarifImportView>>> {
    let (repository, window) = history_window(&state, &caller, &repository, &query).await?;
    Ok(Json(
        stored::sarif_history(&state.db, repository, window).await?,
    ))
}

// ------------------------------------------------------------------------------------ the reports

/// The pipeline's word, and the coverage format, from the query string.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ReportQuery {
    format: Option<String>,
    commit: Option<String>,
    branch: Option<String>,
}

/// `POST …/coverage-imports`: a coverage report's figures, in the format the pipeline declares.
pub async fn import_coverage(
    State(state): State<AppState>,
    caller: Caller<Writer, ReportImportScope>,
    Path(repository): Path<String>,
    Params(query): Params<ReportQuery>,
    headers: HeaderMap,
    RawBody(document): RawBody<COVERAGE_LIMIT>,
) -> ImportResult<(StatusCode, Json<CoverageImportView>)> {
    consumes(&headers, COVERAGE_TYPES)?;
    let repository = repository_of(&repository)?;
    let (declared, key_id) = admit(
        &state,
        &caller,
        Family::Report,
        SourceKind::Coverage,
        repository,
    )
    .await?;
    within(&document, COVERAGE_LIMIT, "coverage report")?;
    antivirus::screen(
        &state,
        &caller,
        &Upload::new(UploadKind::CoverageReport, repository.0.to_string()),
        &[File::new(&document)],
    )
    .await?;
    let stated =
        Stated::parse(query.commit.as_deref(), query.branch.as_deref()).map_err(ApiError::from)?;
    let format = CoverageFormat::parse(query.format.as_deref()).map_err(ApiError::from)?;
    let doc = document.clone();
    let report =
        tokio::task::spawn_blocking(move || CoverageReport::read(format, &doc, COVERAGE_LIMIT))
            .await
            .map_err(|e| ApiError::internal(&e))?
            .map_err(ApiError::from)?;
    let sha256 = sha256_hex(&document);
    let imported_by = caller.actor();
    let provenance = provenance(
        &state,
        &declared,
        repository,
        &sha256,
        &imported_by,
        &key_id,
    );
    let saved = stored::record_coverage(&state.db, &provenance, &report, &stated).await?;
    state
        .audit(caller.record(
            AuditOperation::CoverageImported,
            repository.0.to_string(),
            saved.described(&coverage::packages_described(&report.packages)),
        ))
        .await;
    Ok((StatusCode::CREATED, Json(saved)))
}

/// `POST …/test-report-imports`: one JUnit document or a zip of them, as the media type declares.
pub async fn import_test_report(
    State(state): State<AppState>,
    caller: Caller<Writer, ReportImportScope>,
    Path(repository): Path<String>,
    Params(query): Params<ReportQuery>,
    headers: HeaderMap,
    RawBody(document): RawBody<TEST_REPORT_LIMIT>,
) -> ImportResult<(StatusCode, Json<TestReportImportView>)> {
    let media_type = consumes(&headers, TEST_REPORT_TYPES)?;
    let repository = repository_of(&repository)?;
    let (declared, key_id) = admit(
        &state,
        &caller,
        Family::Report,
        SourceKind::TestReport,
        repository,
    )
    .await?;
    within(&document, TEST_REPORT_LIMIT, "test report")?;
    antivirus::screen(
        &state,
        &caller,
        &Upload::new(UploadKind::TestReport, repository.0.to_string()),
        &[File::new(&document)],
    )
    .await?;
    let stated =
        Stated::parse(query.commit.as_deref(), query.branch.as_deref()).map_err(ApiError::from)?;
    let format = TestReportFormat::of_media_type(media_type.as_deref()).map_err(ApiError::from)?;
    let doc = document.clone();
    let report =
        tokio::task::spawn_blocking(move || TestReport::read(format, &doc, TEST_REPORT_LIMIT))
            .await
            .map_err(|e| ApiError::internal(&e))?
            .map_err(ApiError::from)?;
    let sha256 = sha256_hex(&document);
    let imported_by = caller.actor();
    let provenance = provenance(
        &state,
        &declared,
        repository,
        &sha256,
        &imported_by,
        &key_id,
    );
    let saved = stored::record_test_report(&state.db, &provenance, &report, &stated).await?;
    state
        .audit(caller.record(
            AuditOperation::TestReportImported,
            repository.0.to_string(),
            saved.described(),
        ))
        .await;
    Ok((StatusCode::CREATED, Json(saved)))
}

/// `POST …/build-sbom-imports`: a build's CycloneDX SBOM, kept, completing the newest scan.
pub async fn import_build_sbom(
    State(state): State<AppState>,
    caller: Caller<Writer, ReportImportScope>,
    Path(repository): Path<String>,
    Params(query): Params<ReportQuery>,
    headers: HeaderMap,
    RawBody(document): RawBody<SBOM_LIMIT>,
) -> ImportResult<(StatusCode, Json<BuildSbomView>)> {
    consumes(&headers, SBOM_TYPES)?;
    let repository = repository_of(&repository)?;
    let (declared, key_id) = admit(
        &state,
        &caller,
        Family::Report,
        SourceKind::Sbom,
        repository,
    )
    .await?;
    within(&document, SBOM_LIMIT, "SBOM")?;
    antivirus::screen(
        &state,
        &caller,
        &Upload::new(UploadKind::BuildSbom, repository.0.to_string()),
        &[File::new(&document)],
    )
    .await?;
    let stated =
        Stated::parse(query.commit.as_deref(), query.branch.as_deref()).map_err(ApiError::from)?;
    let doc = document.clone();
    let sbom = tokio::task::spawn_blocking(move || BuildSbom::read(&doc, SBOM_LIMIT))
        .await
        .map_err(|e| ApiError::internal(&e))?
        .map_err(ApiError::from)?;
    let sha256 = sha256_hex(&document);
    let imported_by = caller.actor();
    let provenance = provenance(
        &state,
        &declared,
        repository,
        &sha256,
        &imported_by,
        &key_id,
    );
    let saved = stored::record_build_sbom(&state.db, &provenance, &sbom, &stated).await?;
    state
        .audit(caller.record(
            AuditOperation::BuildSbomImported,
            repository.0.to_string(),
            saved.described(),
        ))
        .await;
    Ok((StatusCode::CREATED, Json(saved)))
}

fn within(document: &[u8], ceiling: usize, what: &str) -> ApiResult<()> {
    if document.len() > ceiling {
        return Err(TooLarge::report(what, ceiling).into());
    }
    Ok(())
}

fn provenance<'a>(
    state: &AppState,
    source: &'a DeclaredSource,
    repository: RepositoryId,
    sha256: &'a str,
    imported_by: &'a str,
    key_id: &'a str,
) -> Provenance<'a> {
    Provenance {
        source,
        repository,
        document_sha256: sha256,
        imported_at: state.clock.now(),
        imported_by,
        api_key_id: key_id,
    }
}

/// `GET …/coverage-imports`.
pub async fn coverage_history(
    State(state): State<AppState>,
    caller: Caller<AnyAccount, ReadScope>,
    Path(repository): Path<String>,
    Params(query): Params<HistoryQuery>,
) -> ApiResult<Json<Vec<CoverageImportView>>> {
    let (repository, window) = history_window(&state, &caller, &repository, &query).await?;
    Ok(Json(
        stored::coverage_history(&state.db, repository, window).await?,
    ))
}

/// `GET …/test-report-imports`.
pub async fn test_report_history(
    State(state): State<AppState>,
    caller: Caller<AnyAccount, ReadScope>,
    Path(repository): Path<String>,
    Params(query): Params<HistoryQuery>,
) -> ApiResult<Json<Vec<TestReportImportView>>> {
    let (repository, window) = history_window(&state, &caller, &repository, &query).await?;
    Ok(Json(
        stored::test_report_history(&state.db, repository, window).await?,
    ))
}

/// `GET …/build-sbom-imports`.
pub async fn build_sbom_history(
    State(state): State<AppState>,
    caller: Caller<AnyAccount, ReadScope>,
    Path(repository): Path<String>,
    Params(query): Params<HistoryQuery>,
) -> ApiResult<Json<Vec<BuildSbomView>>> {
    let (repository, window) = history_window(&state, &caller, &repository, &query).await?;
    Ok(Json(
        stored::build_sbom_history(&state.db, repository, window).await?,
    ))
}
