//! The exported documents — **CI/CD contracts** (`@AcceptsApiKey(EXPORT)`): a target's backlog as SARIF,
//! CSV, CSAF and OpenVEX and its posture as a PDF (`/api/v1/targets/{kind}/{id}/…`), a scan's and the
//! estate's as CSAF, OpenVEX and CycloneDX, and a project's consolidated CycloneDX SBOM. Java's paths,
//! problems, content types, attachment names and bytes — the PDF's words and layout, not its bytes
//! (`report::posture`); no ETag and no audit entry, as in Java.
//!
//! **An export is the widest read in the API** — a whole backlog in one file, reached by guessing a
//! number. A target or a scan the caller may not see is refused exactly as an absent one (404); an
//! aggregate is read through the caller's visibility, never filtered after the read.

use crate::auth::{AnyAccount, Caller, ExportScope};
use crate::error::{ApiError, ApiResult};
use crate::extract::Params;
use crate::segment;
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use vectispire_domain::exports::csaf::{CsafDocument, CsafOptions};
use vectispire_domain::exports::cyclonedx::{
    ConsolidatedInventory, CycloneDxDocument, Produced, ProjectNotFound, VisibleScope,
};
use vectispire_domain::exports::exportable::{ExportableIssue, SettledByRule};
use vectispire_domain::exports::java::present;
use vectispire_domain::exports::openvex::{OpenVexDocument, OpenVexOptions};
use vectispire_domain::exports::sarif::{SarifLog, SarifOptions};
use vectispire_domain::exports::{FindingRecord, csv};
use vectispire_domain::query_param::{self, Unconvertible};
use vectispire_domain::report::posture;
use vectispire_domain::scan_view::ScanRecord;
use vectispire_domain::target::{ScanTarget, TargetKind};
use vectispire_kernel::jackson_json::to_jackson_vec;
use vectispire_storage::{exports as store, scans, targets};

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

impl From<ProjectNotFound> for ApiError {
    fn from(refusal: ProjectNotFound) -> Self {
        Self::not_found(refusal.to_string())
    }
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

/// A target the caller may see, with its name — refused in Java's order: the id, the kind, the
/// visibility (404 "Target not found.", whether absent or hidden), then existence for a caller who
/// sees everything ("No repository with id 7.").
pub(in crate::routes) async fn visible_target(
    state: &AppState,
    caller: &Caller<AnyAccount, ExportScope>,
    kind: &str,
    id: &str,
) -> ApiResult<(ScanTarget, String)> {
    let id = query_param::path_id(id)?;
    let kind = TargetKind::from_wire(kind).ok_or_else(|| {
        ApiError::bad_request(format!(
            "Unknown target kind: {kind}. Expected \"repository\" or \"container\"."
        ))
    })?;
    let target = ScanTarget::of(kind, id);
    caller.allowance(state).await?.visibility.require(target)?;
    let names = targets::names(&state.db).await?;
    let name = match target {
        ScanTarget::Repository(_) => names.repositories.get(&id),
        ScanTarget::Container(_) => names.containers.get(&id),
    };
    let name = name
        .cloned()
        .ok_or_else(|| ApiError::not_found(format!("No {} with id {id}.", kind.wire_name())))?;
    Ok((target, name))
}

async fn exportable(
    state: &AppState,
    target: ScanTarget,
    state_filter: Option<&str>,
) -> ApiResult<Vec<ExportableIssue>> {
    let records = store::target_issues(&state.db, target, state_filter).await?;
    let ids: Vec<i64> = records
        .iter()
        .filter_map(|record| record.triage_rule_id)
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let rules = vectispire_storage::triage_rules::by_ids(&state.db, &ids).await?;
    Ok(records
        .iter()
        .map(|record| ExportableIssue {
            // The rule and its approver where a person would be named (decision 0050 §4).
            settled_by_rule: record
                .triage_rule_id
                .and_then(|id| rules.get(&id))
                .map(|rule| SettledByRule {
                    rule_id: rule.view.id,
                    approved_by: rule.view.approved_by.clone(),
                    approved_at: rule.view.approved_at,
                }),
            ..ExportableIssue::from(record)
        })
        .collect())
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
    caller: Caller<AnyAccount, ExportScope>,
    Path((kind, id)): Path<(String, segment::Id)>,
) -> ApiResult<Response> {
    let (target, name) = visible_target(&state, &caller, &kind, &id).await?;
    let issues = exportable(&state, target, None).await?;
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
    caller: Caller<AnyAccount, ExportScope>,
    Path((kind, id)): Path<(String, segment::Id)>,
    Params(query): Params<AuthorQuery>,
) -> ApiResult<Response> {
    let (target, name) = visible_target(&state, &caller, &kind, &id).await?;
    let issues = exportable(&state, target, None).await?;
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
    caller: Caller<AnyAccount, ExportScope>,
    Path((kind, id)): Path<(String, segment::Id)>,
    Params(query): Params<AuthorQuery>,
) -> ApiResult<Response> {
    let (target, name) = visible_target(&state, &caller, &kind, &id).await?;
    let issues = exportable(&state, target, None).await?;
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
    caller: Caller<AnyAccount, ExportScope>,
    Path((kind, id)): Path<(String, segment::Id)>,
    Params(query): Params<StateQuery>,
) -> ApiResult<Response> {
    let (target, _) = visible_target(&state, &caller, &kind, &id).await?;
    // `all`, blank or absent: every state; anything else compared as the column compares.
    let filter = present(query.state.as_deref()).filter(|s| *s != "all");
    let issues = exportable(&state, target, filter).await?;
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
    caller: Caller<AnyAccount, ExportScope>,
    Path((kind, id)): Path<(String, segment::Id)>,
    Params(query): Params<StateQuery>,
) -> ApiResult<Response> {
    let (target, name) = visible_target(&state, &caller, &kind, &id).await?;
    let now = state.clock.now();
    let sla = vectispire_storage::issues::remediation_sla(&state.db).await?;
    let overview = vectispire_storage::compliance::overview(
        &state.db,
        &vectispire_domain::visibility::Visibility::only([target]),
    )
    .await?;
    let posture = vectispire_domain::compliance::summary::overview(&overview)?
        .into_iter()
        .find(|posture| posture.target == target)
        .ok_or_else(|| {
            ApiError::not_found(format!(
                "No {} with id {}.",
                target.kind().wire_name(),
                target.id()
            ))
        })?;
    let filter = present(query.state.as_deref()).filter(|s| *s != "all");
    let issues = exportable(&state, target, filter).await?;
    let document = posture::document(
        &posture::Subject {
            target_name: &name,
            target_kind: target.kind(),
            passing: posture.passed,
            observation: posture.observation,
            policy: posture.policy.describe_source(),
            last_scan_at: posture.last_scan.map(|scan| scan.created_at),
            generated_at: now,
            brand: &state.documents.brand,
        },
        &issues,
        &sla,
    );
    attachment(
        crate::pdf::render_blocking(document).await?,
        "application/pdf",
        &target_file(target, "pdf"),
    )
}

/// A scan and its findings, or "Scan not found." — absent and hidden alike: ids are sequential, and two
/// wordings would let a restricted reader enumerate every scan.
async fn visible_scan(
    state: &AppState,
    caller: &Caller<AnyAccount, ExportScope>,
    scan_id: &str,
) -> ApiResult<(ScanRecord, Vec<FindingRecord>)> {
    let id = path_long("scanId", scan_id)?;
    let visible = caller.allowance(state).await?.visibility;
    let scan = scans::find(&state.db, vectispire_kernel::ids::ScanId(id))
        .await?
        .filter(|scan| visible.permits_row(scan.target()))
        .ok_or_else(|| ApiError::not_found("Scan not found."))?;
    let findings = store::scan_findings(&state.db, id).await?;
    Ok((scan, findings))
}

/// The estate's CVE issues within what the caller may see — narrowed in the statement, before anything
/// is built.
async fn visible_cves(
    state: &AppState,
    caller: &Caller<AnyAccount, ExportScope>,
) -> ApiResult<Vec<vectispire_domain::exports::exportable::IssueRecord>> {
    let visible = caller.allowance(state).await?.visibility;
    Ok(store::cve_issues(&state.db, &visible).await?)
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
    caller: Caller<AnyAccount, ExportScope>,
    Path(scan_id): Path<segment::Id>,
) -> ApiResult<Response> {
    let (scan, findings) = visible_scan(&state, &caller, &scan_id).await?;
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
    caller: Caller<AnyAccount, ExportScope>,
) -> ApiResult<Response> {
    let issues = visible_cves(&state, &caller).await?;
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
    caller: Caller<AnyAccount, ExportScope>,
    Path(scan_id): Path<segment::Id>,
) -> ApiResult<Response> {
    let (scan, findings) = visible_scan(&state, &caller, &scan_id).await?;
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
    caller: Caller<AnyAccount, ExportScope>,
) -> ApiResult<Response> {
    let issues = visible_cves(&state, &caller).await?;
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
    caller: Caller<AnyAccount, ExportScope>,
    Path(scan_id): Path<segment::Id>,
) -> ApiResult<Response> {
    let (scan, findings) = visible_scan(&state, &caller, &scan_id).await?;
    // One lookup per identifier, as Java asks per finding; the scan's target bounds what it may find.
    let mut analyses = std::collections::HashMap::new();
    for finding in &findings {
        let Some(identifier) = finding.identifier.as_deref() else {
            continue;
        };
        if !vectispire_domain::exports::java::is_cve(Some(identifier))
            || analyses.contains_key(identifier)
        {
            continue;
        }
        let issue =
            store::issue_of_scan_target(&state.db, identifier, scan.repo_id, scan.container_id)
                .await?;
        analyses.insert(
            identifier,
            issue.as_ref().map(CycloneDxDocument::analysis_of),
        );
    }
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
    caller: Caller<AnyAccount, ExportScope>,
) -> ApiResult<Response> {
    let issues = visible_cves(&state, &caller).await?;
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
    caller: Caller<AnyAccount, ExportScope>,
    Path(project_id): Path<segment::Id>,
) -> ApiResult<Response> {
    let id = path_long("projectId", &project_id)?;
    let allowance = caller.allowance(&state).await?;
    let (name, filed) = match store::project(&state.db, id).await? {
        Some((name, filed)) => (Some(name), filed),
        None => (None, std::collections::BTreeSet::new()),
    };
    let scope = VisibleScope::require(
        id,
        name,
        &filed,
        &allowance.visibility,
        allowance.granted_projects.contains(&id),
    )?;
    let newest = store::newest_completed(&state.db, &scope.targets).await?;
    let scans: Vec<i64> = newest.values().map(|scan| scan.scan_id).collect();
    let listed = store::components_of(&state.db, &scans).await?;
    let inventory = ConsolidatedInventory::of(&scope, &newest, &listed);
    let issues = store::cve_issues(&state.db, &scope.visibility()).await?;
    let document = CycloneDxDocument::for_project(&scope, &inventory, &issues, produced(&state));
    attachment(
        json(&document)?,
        "application/json",
        &format!("project-{id}-cyclonedx-vex.json"),
    )
}
