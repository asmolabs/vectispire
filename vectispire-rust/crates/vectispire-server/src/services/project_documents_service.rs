//! The signed documents of a project — what `routes::project_documents` answers with (Java's
//! `ChecklistDocumentService.export` and `ProjectExportService.export`): CI/CD contracts, their bytes Java's.
//!
//! **The whole project, or nothing**: a project absent, hidden, or seen only in part — a key narrowed to one
//! repository included — is "Project not found." (404, never 403), judged by the allowance the request was
//! admitted with.

use crate::auth::{Actor, Admission, AnyAccount, Caller, Held as _};
use crate::checklist_document::{self, Project};
use crate::checklists::service::Context;
use crate::error::{ApiError, ApiResult};
use crate::project_export::{self, Requester};
use crate::signing::Store;
use crate::state::AppState;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::checklists::document;
use vectispire_domain::checklists::document_zip::{self, Entry};
use vectispire_domain::project_export::{self as doc, Bounds};
use vectispire_domain::solution_tree::Reader;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::digest::sha256_hex;
use vectispire_storage::visibility::Allowance;

fn not_found() -> ApiError {
    ApiError::not_found("Project not found.")
}

/// A revision's package: a signed-off one's as it was signed, stored; any other rendered now, unsigned.
/// Audited `CHECKLIST_EXPORTED`.
pub(crate) async fn checklist_document(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    project_id: i64,
    revision: i64,
) -> ApiResult<Vec<u8>> {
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
    let narrowed = actor.narrowed_by_credential();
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
            checklist_document::closed_rows(&Context::from(state), checklist.id).await?;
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
                &Context::from(state),
                project,
                &checklist,
                &items,
                now,
            )
            .await?;
            let rendered = checklist_document::render(
                &Context::from(state),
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
        .audit(actor.record(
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
    Ok(content)
}

/// `export.json` and `export.json.sig`, its detached signature by the platform's key, zipped. Audited
/// `PROJECT_EXPORTED` (signalled `VECTI-SEC-032`) once built. The caller whole: the export is built for an
/// account, through its credential's narrowing.
pub(crate) async fn export<A: Admission>(
    state: &AppState,
    caller: &Caller<AnyAccount, A>,
    allowance: &Allowance,
    project_id: i64,
    locale: Option<String>,
) -> ApiResult<Vec<u8>> {
    let built = project_export::build(
        state,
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
        .sign(Store::from(state), &built.json)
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
    Ok(content)
}
