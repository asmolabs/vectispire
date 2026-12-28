//! The signed documents of a project — CI/CD contracts, kept identical to Java:
//!
//! - `GET /api/v1/projects/{projectId}/checklists/{revision}/document` — `ChecklistDocumentService.export`;
//! - `GET /api/v1/projects/{projectId}/export` — `ProjectExportService.export`;
//! - `GET /api/v1/schemas/project-export/{major}` — the schema of the export's major.
//!
//! Each accepts a session or an integration key with the `export` scope. **The whole project, or nothing**:
//! a project absent, hidden, or seen only in part — a key narrowed to one repository included — is "Project
//! not found." (404, never 403). The router names the path variable `{id}`; the 400 of a value Spring cannot
//! convert names it `projectId`, as Java's route does. The guard, the reads, the signature and the audit
//! entries are `project_documents_service`'s.

use crate::auth::{Actor, AnyAccount, Caller, ExportScope, Scoped};
use crate::error::{ApiError, ApiResult};
use crate::project_documents_service as service;
use crate::segment;
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use vectispire_domain::checklists::document;
use vectispire_domain::project_export as doc;
use vectispire_domain::query_param::{self, Unconvertible};

/// A path variable Spring converts to a number, refused in its words under its own name.
fn number(name: &'static str, raw: &str) -> Result<i64, Unconvertible> {
    query_param::long(name, Some(raw))?.ok_or_else(|| Unconvertible {
        name,
        value: raw.chars().take(256).collect(),
    })
}

/// An `int` path variable: past `int`, Spring cannot convert it either.
fn int(name: &'static str, raw: &str) -> Result<i64, Unconvertible> {
    let value = number(name, raw)?;
    i32::try_from(value)
        .map(i64::from)
        .map_err(|_| Unconvertible {
            name,
            value: raw.chars().take(256).collect(),
        })
}

/// `ContentDisposition.attachment().filename(name, UTF_8)` as Spring 7 writes it for an ASCII name.
fn attachment(name: &str) -> String {
    format!("attachment; filename=\"{name}\"; filename*=UTF-8''{name}")
}

fn zip(content: Vec<u8>, file_name: &str) -> Response {
    let mut response = (StatusCode::OK, content).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/zip"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(value) = HeaderValue::from_str(&attachment(file_name)) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    response
}

/// `GET /api/v1/projects/{projectId}/checklists/{revision}/document`: a signed-off revision's package as it
/// was signed, stored; any other revision rendered now, unsigned. Audited `CHECKLIST_EXPORTED`.
pub(in crate::routes) async fn checklist_document(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<AnyAccount, ExportScope>,
    Path((raw_project, raw_revision)): Path<(segment::Id, segment::Number)>,
) -> ApiResult<Response> {
    let project_id = number("projectId", &raw_project)?;
    let revision = int("revision", &raw_revision)?;
    let content = service::checklist_document(
        &state,
        &Actor::from(&caller),
        &allowance,
        project_id,
        revision,
    )
    .await?;
    Ok(zip(content, &document::file_name(project_id, revision)))
}

/// `GET /api/v1/projects/{projectId}/export`: `export.json` and `export.json.sig`, its detached signature by
/// the platform's key. Audited `PROJECT_EXPORTED` (signalled `VECTI-SEC-032`) once built.
pub(in crate::routes) async fn export(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<AnyAccount, ExportScope>,
    Path(raw): Path<segment::Id>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let project_id = number("projectId", &raw)?;
    let locale = doc::locale(
        headers
            .get(header::ACCEPT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
    );
    let content = service::export(&state, &caller, &allowance, project_id, locale).await?;
    Ok(zip(content, &format!("project-{project_id}-export.zip")))
}

/// `GET /api/v1/schemas/project-export/{major}`: the JSON Schema of a major this installation produces.
pub(in crate::routes) async fn schema(
    _caller: Caller<AnyAccount, ExportScope>,
    Path(raw): Path<segment::Number>,
) -> ApiResult<Response> {
    let major = int("major", &raw)?;
    let bytes = doc::schema(major).ok_or_else(|| ApiError::not_found(doc::no_schema(major)))?;
    let mut response = (StatusCode::OK, bytes.to_vec()).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/schema+json"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok(response)
}
