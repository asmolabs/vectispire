//! The exported documents — **CI/CD contracts** (`@AcceptsApiKey(EXPORT)`): a target's backlog as SARIF,
//! CSV, CSAF and OpenVEX and its posture as a PDF (`/api/v1/targets/{kind}/{id}/…`), a scan's and the
//! estate's as CSAF, OpenVEX and CycloneDX, and a project's consolidated CycloneDX SBOM. Java's paths,
//! problems, content types, attachment names and bytes — the PDF's words and layout, not its bytes
//! (`report::posture`); no ETag and no audit entry, as in Java.
//!
//! The reads are `exports_service`'s; a handler names the target or the scan, asks for what the document
//! is built from, builds it and attaches it.
//!
//! **An export is the widest read in the API** — a whole backlog in one file, reached by guessing a
//! number. A target or a scan the caller may not see is refused exactly as an absent one (404); an
//! aggregate is read through the caller's visibility, never filtered after the read.

use crate::auth::{Admission, AnyAccount, Caller, ExportScope, Scoped};
use crate::error::{ApiError, ApiResult};
use crate::exports_service as service;
use crate::extract::Params;
use crate::segment;
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use vectispire_domain::exports::csaf::{CsafDocument, CsafOptions};
use vectispire_domain::exports::csv;
use vectispire_domain::exports::cyclonedx::{CycloneDxDocument, Produced};
use vectispire_domain::exports::java::present;
use vectispire_domain::exports::openvex::{OpenVexDocument, OpenVexOptions};
use vectispire_domain::exports::sarif::{SarifLog, SarifOptions};
use vectispire_domain::query_param::{self, Unconvertible};
use vectispire_domain::report::posture;
use vectispire_domain::target::{ScanTarget, TargetKind};
use vectispire_kernel::jackson_json::to_jackson_vec;

/// The version every document states about its producer: this build's.
const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub(in crate::routes) struct AuthorQuery {
    author: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub(in crate::routes) struct StateQuery {
    state: Option<String>,
}

/// A `long` path variable, refused in Spring's words under its own name.
fn path_long(name: &'static str, value: &str) -> Result<i64, Unconvertible> {
    query_param::long(name, Some(value))?.ok_or_else(|| Unconvertible {
        name,
        value: value.chars().take(256).collect(),
    })
}

/// The document as an attachment. The file name is built from the kind and the numeric id, never from
/// a target's name: operator-supplied text in `Content-Disposition` is a header-injection point.
pub(in crate::routes) fn attachment(
    body: Vec<u8>,
    content_type: &'static str,
    filename: &str,
) -> ApiResult<Response> {
    let disposition = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
        .map_err(|e| ApiError::internal(&e))?;
    Ok((
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
            (header::CONTENT_DISPOSITION, disposition),
        ],
        body,
    )
        .into_response())
}

fn json<T: Serialize>(document: &T) -> ApiResult<Vec<u8>> {
    to_jackson_vec(document).map_err(|e| ApiError::internal(&e))
}

/// The target a path names, refused in Java's order: the id, then the kind. The visibility and the
/// existence come next, in the service.
fn target_of(kind: &str, id: &str) -> ApiResult<ScanTarget> {
    let id = query_param::path_id(id)?;
    let kind = TargetKind::from_wire(kind).ok_or_else(|| {
        ApiError::bad_request(format!(
            "Unknown target kind: {kind}. Expected \"repository\" or \"container\"."
        ))
    })?;
    Ok(ScanTarget::of(kind, id))
}

/// A target the caller may see, with its name, for a handler that still takes a bare `Caller`
/// (`routes::issue_reports`, in `HANDS_ITS_CALLER_ON`): the path's refusals, the caller's allowance resolved
/// here, then `exports_service::target_name`. It goes when that module takes `Scoped` and calls the service.
pub(in crate::routes) async fn visible_target<A: Admission>(
    state: &AppState,
    caller: &Caller<AnyAccount, A>,
    kind: &str,
    id: &str,
) -> ApiResult<(ScanTarget, String)> {
    let target = target_of(kind, id)?;
    let allowance = caller.allowance(state).await?;
    let name = service::target_name(state, &allowance, target).await?;
    Ok((target, name))
}

/// The file names of the per-target documents: `vectispire-<kind>-<id>.<extension>`.
pub(in crate::routes) fn target_file(target: ScanTarget, extension: &str) -> String {
    format!(
        "vectispire-{}-{}.{extension}",
        target.kind().wire_name(),
        target.id()
    )
}

/// `GET /api/v1/targets/{kind}/{id}/issues.sarif`: the open backlog, triaged issues as suppressions.
pub(in crate::routes) async fn target_sarif(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ExportScope>,
    Path((kind, id)): Path<(String, segment::Id)>,
) -> ApiResult<Response> {
    let target = target_of(&kind, &id)?;
    let (name, issues) = service::backlog(&state, &allowance, target, None).await?;
    let log = SarifLog::build(
        &issues,
        SarifOptions {
            target_name: &name,
            tool_version: Some(VERSION),
            information_uri: state.work.scanning.public_url.as_deref(),
        },
    );
    attachment(
        json(&log)?,
        "application/sarif+json",
        &target_file(target, "sarif"),
    )
}

/// `GET /api/v1/targets/{kind}/{id}/vex`: the triage decisions as OpenVEX; the caller may name the author.
pub(in crate::routes) async fn target_vex(
    State(state): State<AppState>,
    State(documents): State<std::sync::Arc<crate::state::Documents>>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ExportScope>,
    Path((kind, id)): Path<(String, segment::Id)>,
    Params(query): Params<AuthorQuery>,
) -> ApiResult<Response> {
    let target = target_of(&kind, &id)?;
    let (name, issues) = service::backlog(&state, &allowance, target, None).await?;
    let document_id = format!(
        "{}/vex/{}/{}",
        state
            .work
            .scanning
            .public_url
            .as_deref()
            .unwrap_or("urn:vectispire"),
        target.kind().wire_name(),
        target.id()
    );
    let document = OpenVexDocument::for_target(
        &issues,
        OpenVexOptions {
            author: present(query.author.as_deref()).unwrap_or(&documents.vex_author),
            product_id: &name,
            document_id: &document_id,
            timestamp: state.clock.now(),
        },
    );
    attachment(
        json(&document)?,
        "application/json",
        &target_file(target, "openvex.json"),
    )
}

/// `GET /api/v1/targets/{kind}/{id}/issues.csaf.json`: the triage decisions as CSAF 2.0 (VEX profile).
pub(in crate::routes) async fn target_csaf(
    State(state): State<AppState>,
    State(documents): State<std::sync::Arc<crate::state::Documents>>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ExportScope>,
    Path((kind, id)): Path<(String, segment::Id)>,
    Params(query): Params<AuthorQuery>,
) -> ApiResult<Response> {
    let target = target_of(&kind, &id)?;
    let (name, issues) = service::backlog(&state, &allowance, target, None).await?;
    let document = CsafDocument::for_target(
        &issues,
        CsafOptions {
            target_name: &name,
            author: present(query.author.as_deref()).unwrap_or(&documents.vex_author),
            tool_version: Some(VERSION),
            namespace: state.work.scanning.public_url.as_deref(),
            generated_at: state.clock.now(),
        },
    );
    attachment(
        json(&document)?,
        // Spring writes the parsed media type back without the space.
        "application/vnd.oasis.csaf+json;version=2.0",
        &target_file(target, "csaf.json"),
    )
}

/// `GET /api/v1/targets/{kind}/{id}/issues.csv`: every issue (`state`: one triage state, or `all`), one row
/// each, formulas neutralised.
pub(in crate::routes) async fn target_csv(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ExportScope>,
    Path((kind, id)): Path<(String, segment::Id)>,
    Params(query): Params<StateQuery>,
) -> ApiResult<Response> {
    let target = target_of(&kind, &id)?;
    // `all`, blank or absent: every state; anything else compared as the column compares.
    let filter = present(query.state.as_deref()).filter(|s| *s != "all");
    let (_, issues) = service::backlog(&state, &allowance, target, filter).await?;
    attachment(
        csv::build(&issues).into_bytes(),
        "text/csv;charset=utf-8",
        &target_file(target, "csv"),
    )
}

/// `GET /api/v1/targets/{kind}/{id}/posture.pdf`: the posture as a document a person reads — the verdict
/// beside the observation, the backlog's figures, every issue a row (`state`: one state, or `all`). The
/// verdict is the one the security screen computes, narrowed to this target: a second computation here
/// would let the document and the screen disagree.
pub(in crate::routes) async fn target_posture_pdf(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ExportScope>,
    Path((kind, id)): Path<(String, segment::Id)>,
    Params(query): Params<StateQuery>,
) -> ApiResult<Response> {
    let target = target_of(&kind, &id)?;
    let now = state.clock.now();
    let filter = present(query.state.as_deref()).filter(|s| *s != "all");
    let read = service::posture(&state, &allowance, target, filter).await?;
    let document = posture::document(
        &posture::Subject {
            target_name: &read.name,
            target_kind: target.kind(),
            passing: read.posture.passed,
            observation: read.posture.observation,
            policy: read.posture.policy.describe_source(),
            last_scan_at: read.posture.last_scan.map(|scan| scan.created_at),
            generated_at: now,
            brand: &state.documents.brand,
        },
        &read.issues,
        &read.sla,
    );
    attachment(
        crate::pdf::render_blocking(document).await?,
        "application/pdf",
        &target_file(target, "pdf"),
    )
}

fn produced(state: &AppState) -> Produced<'static> {
    Produced {
        serial: uuid::Uuid::new_v4(),
        at: state.clock.now(),
        tool_version: Some(VERSION),
    }
}

/// `GET /api/v1/csaf/scans/{scanId}/csaf.json`.
pub(in crate::routes) async fn scan_csaf(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ExportScope>,
    Path(scan_id): Path<segment::Id>,
) -> ApiResult<Response> {
    let id = path_long("scanId", &scan_id)?;
    let (scan, findings) = service::scan(&state, &allowance, id).await?;
    let document = CsafDocument::for_scan(&scan, &findings, Some(VERSION));
    attachment(
        json(&document)?,
        "application/json",
        &format!("scan-{}-csaf.json", scan.id),
    )
}

/// `GET /api/v1/csaf/aggregate.json`.
pub(in crate::routes) async fn aggregate_csaf(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ExportScope>,
) -> ApiResult<Response> {
    let issues = service::cves(&state, &allowance).await?;
    let document = CsafDocument::aggregate(&issues, state.clock.now(), Some(VERSION));
    attachment(
        json(&document)?,
        "application/json",
        "vectispire-aggregate-csaf.json",
    )
}

/// `GET /api/v1/vex/scans/{scanId}/openvex.json`.
pub(in crate::routes) async fn scan_openvex(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ExportScope>,
    Path(scan_id): Path<segment::Id>,
) -> ApiResult<Response> {
    let id = path_long("scanId", &scan_id)?;
    let (scan, findings) = service::scan(&state, &allowance, id).await?;
    let document = OpenVexDocument::for_scan(&scan, &findings);
    attachment(
        json(&document)?,
        "application/json",
        &format!("scan-{}-openvex.json", scan.id),
    )
}

/// `GET /api/v1/vex/aggregate.json`.
pub(in crate::routes) async fn aggregate_openvex(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ExportScope>,
) -> ApiResult<Response> {
    let issues = service::cves(&state, &allowance).await?;
    let document = OpenVexDocument::aggregate(&issues, state.clock.now());
    attachment(
        json(&document)?,
        "application/json",
        "vectispire-aggregate-openvex.json",
    )
}

/// `GET /api/v1/cyclonedx/scans/{scanId}/cyclonedx-vex.json`: each finding analysed from the issue of the
/// scan's target that carries its identifier.
pub(in crate::routes) async fn scan_cyclonedx(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ExportScope>,
    Path(scan_id): Path<segment::Id>,
) -> ApiResult<Response> {
    let id = path_long("scanId", &scan_id)?;
    let (scan, findings, analyses) = service::scan_analysed(&state, &allowance, id).await?;
    let document = CycloneDxDocument::for_scan(
        &scan,
        &findings,
        |identifier| analyses.get(identifier).cloned().flatten(),
        produced(&state),
    );
    attachment(
        json(&document)?,
        "application/json",
        &format!("scan-{}-cyclonedx-vex.json", scan.id),
    )
}

/// `GET /api/v1/cyclonedx/aggregate.json`.
pub(in crate::routes) async fn aggregate_cyclonedx(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ExportScope>,
) -> ApiResult<Response> {
    let issues = service::cves(&state, &allowance).await?;
    let document = CycloneDxDocument::aggregate(&issues, produced(&state));
    attachment(
        json(&document)?,
        "application/json",
        "vectispire-aggregate-cyclonedx-vex.json",
    )
}

/// `GET /api/v1/cyclonedx/projects/{projectId}/cyclonedx-vex.json`: the project's consolidated SBOM — the
/// newest completed scan of each target the caller sees, merged — with its CVE issues. "Project not
/// found." for a project absent and for one the caller sees nothing of.
pub(in crate::routes) async fn project_cyclonedx(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ExportScope>,
    Path(project_id): Path<segment::Id>,
) -> ApiResult<Response> {
    let id = path_long("projectId", &project_id)?;
    let (scope, inventory, issues) = service::project(&state, &allowance, id).await?;
    let document = CycloneDxDocument::for_project(&scope, &inventory, &issues, produced(&state));
    attachment(
        json(&document)?,
        "application/json",
        &format!("project-{id}-cyclonedx-vex.json"),
    )
}
