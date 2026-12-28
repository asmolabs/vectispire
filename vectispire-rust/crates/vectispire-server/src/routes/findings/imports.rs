//! `/api/v1/repositories/{repositoryId}/{sarif,build-sbom,coverage,test-report}-imports` — a declared
//! internal source's documents, deposited for one repository, and their histories. **CI/CD contracts**:
//! Java's paths, records, statuses and sentences (`SarifImportsController`, `ReportImportsController`).
//!
//! Each handler enforces content-type and body-size limits, extracts path/query/body, delegates to
//! [`crate::imports_service`] — handing it the allowance resolved as the caller was admitted (`Scoped`) — and
//! maps the outcome to an HTTP status and JSON body.

use crate::auth::{
    Admission, AnyAccount, Credential, IntegrationKey, ReadScope, Scoped, Session, Writer,
};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Params, RawBody};
use crate::imports_service as service;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use vectispire_domain::api_key::ApiKeyScope;
use vectispire_domain::imports::ceilings;
use vectispire_domain::imports::views::{
    BuildSbomView, CoverageImportView, SarifImportView, TestReportImportView,
};
use vectispire_domain::problem::ProblemCode;

pub(in crate::routes) const SARIF_LIMIT: usize = ceilings::SARIF;
pub(in crate::routes) const COVERAGE_LIMIT: usize = ceilings::COVERAGE;
pub(in crate::routes) const TEST_REPORT_LIMIT: usize = ceilings::TEST_REPORT;
pub(in crate::routes) const SBOM_LIMIT: usize = ceilings::SBOM;

macro_rules! import_scope {
    ($(#[$doc:meta])* $name:ident => $scope:expr) => {
        $(#[$doc])*
        #[derive(Debug)]
        pub(in crate::routes) struct $name;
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
pub(in crate::routes) enum ImportError {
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

// ------------------------------------------------------------------------- the body, before all

/// Java's `RequestBodyLimitFilter` on the routes with their own ceiling: a declared `Content-Length`
/// past it is answered 413 before the credential is read. A body that declares none is counted by
/// [`RawBody`] as it is read.
pub(in crate::routes) async fn declared_within<const LIMIT: usize>(
    request: Request,
    next: Next,
) -> Response {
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
pub(in crate::routes) fn bounded<const LIMIT: usize>(
    route: crate::routes::Endpoint,
) -> crate::routes::Endpoint {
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

/// `POST …/sarif-imports`: a declared source's SARIF, folded into the repository's backlog.
pub(in crate::routes) async fn import_sarif(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Writer, SarifImportScope>,
    Path(repository): Path<segment::Id>,
    headers: HeaderMap,
    RawBody(document): RawBody<SARIF_LIMIT>,
) -> ImportResult<(StatusCode, Json<SarifImportView>)> {
    consumes(&headers, SARIF_TYPES)?;
    Ok((
        StatusCode::CREATED,
        Json(service::import_sarif(&state, &caller, &allowance, &repository, document).await?),
    ))
}

/// A history's window: `limit` and `offset` as Spring converts them, then `ListWindow.requested`.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub(in crate::routes) struct HistoryQuery {
    limit: Option<String>,
    offset: Option<String>,
}

/// `GET …/sarif-imports`: the latest fifty, or the page asked for.
pub(in crate::routes) async fn sarif_history(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ReadScope>,
    Path(repository): Path<segment::Id>,
    Params(query): Params<HistoryQuery>,
) -> ApiResult<Json<Vec<SarifImportView>>> {
    Ok(Json(
        service::sarif_history(
            &state,
            &allowance,
            &repository,
            query.limit.as_deref(),
            query.offset.as_deref(),
        )
        .await?,
    ))
}

/// The pipeline's word, and the coverage format, from the query string.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub(in crate::routes) struct ReportQuery {
    format: Option<String>,
    commit: Option<String>,
    branch: Option<String>,
}

impl ReportQuery {
    fn said(&self) -> service::Said<'_> {
        service::Said {
            commit: self.commit.as_deref(),
            branch: self.branch.as_deref(),
        }
    }
}

/// `POST …/coverage-imports`: a coverage report's figures, in the format the pipeline declares.
pub(in crate::routes) async fn import_coverage(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Writer, ReportImportScope>,
    Path(repository): Path<segment::Id>,
    Params(query): Params<ReportQuery>,
    headers: HeaderMap,
    RawBody(document): RawBody<COVERAGE_LIMIT>,
) -> ImportResult<(StatusCode, Json<CoverageImportView>)> {
    consumes(&headers, COVERAGE_TYPES)?;
    Ok((
        StatusCode::CREATED,
        Json(
            service::import_coverage(
                &state,
                &caller,
                &allowance,
                &repository,
                query.format.as_deref(),
                query.said(),
                document,
            )
            .await?,
        ),
    ))
}

/// `POST …/test-report-imports`: one JUnit document or a zip of them, as the media type declares.
pub(in crate::routes) async fn import_test_report(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Writer, ReportImportScope>,
    Path(repository): Path<segment::Id>,
    Params(query): Params<ReportQuery>,
    headers: HeaderMap,
    RawBody(document): RawBody<TEST_REPORT_LIMIT>,
) -> ImportResult<(StatusCode, Json<TestReportImportView>)> {
    let media_type = consumes(&headers, TEST_REPORT_TYPES)?;
    Ok((
        StatusCode::CREATED,
        Json(
            service::import_test_report(
                &state,
                &caller,
                &allowance,
                &repository,
                media_type.as_deref(),
                query.said(),
                document,
            )
            .await?,
        ),
    ))
}

/// `POST …/build-sbom-imports`: a build's CycloneDX SBOM, kept, completing the newest scan.
pub(in crate::routes) async fn import_build_sbom(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Writer, ReportImportScope>,
    Path(repository): Path<segment::Id>,
    Params(query): Params<ReportQuery>,
    headers: HeaderMap,
    RawBody(document): RawBody<SBOM_LIMIT>,
) -> ImportResult<(StatusCode, Json<BuildSbomView>)> {
    consumes(&headers, SBOM_TYPES)?;
    Ok((
        StatusCode::CREATED,
        Json(
            service::import_build_sbom(
                &state,
                &caller,
                &allowance,
                &repository,
                query.said(),
                document,
            )
            .await?,
        ),
    ))
}

/// `GET …/coverage-imports`.
pub(in crate::routes) async fn coverage_history(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ReadScope>,
    Path(repository): Path<segment::Id>,
    Params(query): Params<HistoryQuery>,
) -> ApiResult<Json<Vec<CoverageImportView>>> {
    Ok(Json(
        service::coverage_history(
            &state,
            &allowance,
            &repository,
            query.limit.as_deref(),
            query.offset.as_deref(),
        )
        .await?,
    ))
}

/// `GET …/test-report-imports`.
pub(in crate::routes) async fn test_report_history(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ReadScope>,
    Path(repository): Path<segment::Id>,
    Params(query): Params<HistoryQuery>,
) -> ApiResult<Json<Vec<TestReportImportView>>> {
    Ok(Json(
        service::test_report_history(
            &state,
            &allowance,
            &repository,
            query.limit.as_deref(),
            query.offset.as_deref(),
        )
        .await?,
    ))
}

/// `GET …/build-sbom-imports`.
pub(in crate::routes) async fn build_sbom_history(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ReadScope>,
    Path(repository): Path<segment::Id>,
    Params(query): Params<HistoryQuery>,
) -> ApiResult<Json<Vec<BuildSbomView>>> {
    Ok(Json(
        service::build_sbom_history(
            &state,
            &allowance,
            &repository,
            query.limit.as_deref(),
            query.offset.as_deref(),
        )
        .await?,
    ))
}
