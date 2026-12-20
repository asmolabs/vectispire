//! The signed documents of a project — CI/CD contracts, kept identical to Java:
//!
//! - `GET /api/v1/projects/{projectId}/checklists/{revision}/document` — `ChecklistDocumentService.export`;
//! - `GET /api/v1/projects/{projectId}/export` — `ProjectExportService.export`;
//! - `GET /api/v1/schemas/project-export/{major}` — the schema of the export's major.
//!
//! Each accepts a session or an integration key with the `export` scope. **The whole project, or nothing**:
//! a project absent, hidden, or seen only in part — a key narrowed to one repository included — is "Project
//! not found." (404, never 403). The router names the path variable `{id}`; the 400 of a value Spring cannot
//! convert names it `projectId`, as Java's route does.

use crate::auth::{AnyAccount, Caller, ExportScope, Held as _};
use crate::checklist_document::{self, Project};
use crate::checklists::service::Context;
use crate::error::{ApiError, ApiResult};
use crate::project_export::{self, Requester};
use crate::segment;
use crate::signing::Store;
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::checklists::document;
use vectispire_domain::checklists::document_zip::{self, Entry};
use vectispire_domain::project_export::{self as doc, Bounds};
use vectispire_domain::query_param::{self, Unconvertible};
use vectispire_domain::solution_tree::Reader;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::digest::sha256_hex;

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

fn not_found() -> ApiError {
    ApiError::not_found("Project not found.")
}

/// `GET /api/v1/projects/{projectId}/checklists/{revision}/document`: a signed-off revision's package as it
/// was signed, stored; any other revision rendered now, unsigned. Audited `CHECKLIST_EXPORTED`.
pub(in crate::routes) async fn checklist_document(
    State(state): State<AppState>,
    caller: Caller<AnyAccount, ExportScope>,
    Path((raw_project, raw_revision)): Path<(segment::Id, segment::Number)>,
) -> ApiResult<Response> {
    let project_id = number("projectId", &raw_project)?;
    let revision = int("revision", &raw_revision)?;
    let members = vectispire_storage::solutions::project(&state.db, project_id)
        .await?
        .ok_or_else(not_found)?;
    let repositories: Vec<i64> = members
        .filed
        .iter()
        .filter_map(|t| match t.target {
            ScanTarget::Repository(r) => Some(r.0),
            ScanTarget::Container(_) => None,
        })
        .collect();
    let allowance = caller.allowance(&state).await?;
    let narrowed = caller.credential.restriction() != Visibility::Everything;
    let reader = Reader {
        visibility: &allowance.visibility,
        granted_projects: &allowance.granted_projects,
        narrowed_by_credential: narrowed,
    };
    if !reader.sees_whole_project(project_id, &repositories) {
        return Err(not_found());
    }
    let name = members.row.name.clone();
    let absent = || ApiError::not_found(document::absent(&name, revision));
    let checklist = vectispire_storage::checklists::revision(&state.db, project_id, revision)
        .await?
        .ok_or_else(absent)?;
    let status = checklist.status().map_err(|e| ApiError::internal(&e))?;
    // A closed revision's document carries the repositories of its stored measurements, which the project
    // may have dropped since: read by those who see each of them (decision 0042).
    if !status.is_open() {
        let (submission, sign_off) =
            checklist_document::closed_rows(&Context::from(&state), checklist.id).await?;
        let carried =
            document::carried(document::closed_measurements(&submission, &sign_off).into_values());
        if !document::seen_by(carried.as_ref(), &allowance.visibility, narrowed) {
            return Err(absent());
        }
    }
    let stored = vectispire_storage::checklists::document(&state.db, checklist.id).await?;
    let signed = stored.is_some();
    let content = match stored {
        Some(stored) => stored.content,
        None => {
            let project = Project {
                id: project_id,
                name: &name,
                repositories: &repositories,
            };
            let now = state.clock.now();
            let items =
                vectispire_storage::checklists::items(&state.db, checklist.template_version_id)
                    .await?;
            let measured = checklist_document::measured_for(
                &Context::from(&state),
                project,
                &checklist,
                &items,
                now,
            )
            .await?;
            let rendered = checklist_document::render(
                &Context::from(&state),
                project,
                &checklist,
                false,
                now,
                &measured,
            )
            .await?;
            checklist_document::package(&rendered, None)
        }
    };
    let sha256 = sha256_hex(&content);
    state
        .audit(caller.record(
            AuditOperation::ChecklistExported,
            format!("{project_id}/{revision}"),
            format!(
                "Checklist of project \"{name}\", revision {revision} ({}) downloaded: {}, SHA-256 {sha256}.",
                checklist.status,
                if signed {
                    "the package signed at its sign-off"
                } else {
                    "rendered unsigned"
                }
            ),
        ))
        .await;
    Ok(zip(content, &document::file_name(project_id, revision)))
}

/// `GET /api/v1/projects/{projectId}/export`: `export.json` and `export.json.sig`, its detached signature by
/// the platform's key. Audited `PROJECT_EXPORTED` (signalled `VECTI-SEC-032`) once built.
pub(in crate::routes) async fn export(
    State(state): State<AppState>,
    caller: Caller<AnyAccount, ExportScope>,
    Path(raw): Path<segment::Id>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let project_id = number("projectId", &raw)?;
    let allowance = caller.allowance(&state).await?;
    let locale = doc::locale(
        headers
            .get(header::ACCEPT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
    );
    let built = project_export::build(
        &state,
        project_id,
        Requester {
            account: &caller.account,
            visibility: &allowance.visibility,
            granted_projects: &allowance.granted_projects,
            narrowed_by_credential: caller.credential.restriction() != Visibility::Everything,
        },
        locale,
        Bounds::STANDARD,
    )
    .await?;
    let (signature, key_id) = state
        .documents
        .signing
        .sign(Store::from(&state), &built.json)
        .await?;
    let json_for_zip = built.json.clone();
    let content = tokio::task::spawn_blocking(move || {
        document_zip::write(&[
            Entry::of("export.json", json_for_zip),
            Entry::of("export.json.sig", signature.into_bytes()),
        ])
    })
    .await
    .map_err(|e| ApiError::internal(&e))?;
    let sha256 = sha256_hex(&built.json);
    // The digest first: the SIEM event carries the description bounded, and a long project name must not
    // push out the one value a SOC matches the file it later finds against.
    state
        .audit(caller.record(
            AuditOperation::ProjectExported,
            project_id.to_string(),
            format!(
                "Project export downloaded, export.json SHA-256 {sha256}: project \"{}\", {} {}, {} issue(s), {} component(s), signed with key {key_id}.",
                built.project_name,
                doc::NAME,
                doc::VERSION,
                built.issue_count,
                built.component_count
            ),
        ))
        .await;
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
