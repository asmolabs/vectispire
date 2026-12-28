//! `/api/v1/compliance` — the summary and one framework's evaluation. **CI/CD contracts** (an
//! integration key with the `read` scope, or a session): Java's paths, fields, `null`s and sentences.
//!
//! **Computed over what the caller sees and nothing else**: every read is narrowed to the caller's
//! visibility (`storage::compliance::estate`), so a restricted reader's summary is the summary of their
//! estate. A target the summary is asked for but the caller does not see is not refused — it reads
//! as a target with nothing, as Java answers it.
//!
//! The estate's reads, the declarations' and the scope's writes and their audit entries are
//! `compliance_service`'s; every caller whose visibility narrows a figure comes as [`Scoped`].

use crate::auth::{
    Actor, AnyAccount, Caller, ExportScope, GovernanceReader, ReadScope, Scoped, SecurityLead,
};
use crate::compliance_service as service;
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, Params};
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use vectispire_domain::compliance::framework::FrameworkExt;
use vectispire_domain::compliance::scope::{ScopeMembership, ScopeView};
use vectispire_domain::compliance::soa::{Declaration, DeclarationRequest, SoaStatement};
use vectispire_domain::compliance::summary::{self, MalformedTarget};
use vectispire_domain::compliance::{
    ComplianceEvaluation, ComplianceSummary, Framework, SummaryScope, UnknownFramework,
};
use vectispire_domain::query_param;
use vectispire_domain::report;
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::ids::{ContainerId, RepositoryId};

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub(in crate::routes) struct SummaryQuery {
    #[serde(rename = "targetId")]
    target_id: Option<String>,
}

impl From<MalformedTarget> for ApiError {
    fn from(error: MalformedTarget) -> Self {
        Self::bad_request(error.to_string())
    }
}

impl From<UnknownFramework> for ApiError {
    fn from(error: UnknownFramework) -> Self {
        Self::bad_request(error.to_string())
    }
}

/// `GET /api/v1/compliance/summary`: every framework, the MTTR, the counts and the per-target matrix —
/// of the estate, or of the target `targetId` names (`repository:<id>` or `container:<id>`).
pub(in crate::routes) async fn summary(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ReadScope>,
    Params(query): Params<SummaryQuery>,
) -> ApiResult<Json<ComplianceSummary>> {
    let scope = SummaryScope::parse(query.target_id.as_deref())?;
    Ok(Json(service::summary(&state, &allowance, scope).await?))
}

/// `GET /api/v1/compliance/export.pdf`: the executive report of the summary the caller may read — of the
/// estate, or of the target `targetId` names — as a document for an auditor (a session, or an `export` key).
/// **Audited `REPORT_EXPORTED` once the figures are read**, before it is drawn, naming the scope the summary
/// read: an absent, blank, `ALL`, `null` or `undefined` target is the whole estate, never a target so named.
pub(in crate::routes) async fn export_pdf(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<AnyAccount, ExportScope>,
    Params(query): Params<SummaryQuery>,
) -> ApiResult<Response> {
    let scope = SummaryScope::parse(query.target_id.as_deref())?;
    let summary = service::exported(
        &state,
        &Actor::from(&caller),
        &allowance,
        scope,
        summary::named_target(query.target_id.as_deref()),
    )
    .await?;
    let document = report::compliance::document(
        &report::compliance::Subject {
            generated_at: state.clock.now(),
            total_targets: summary.total_monitored_targets,
            passing_targets: summary.passing_gate_targets,
            overall_mttr_days: summary.mttr.overall_mttr_days,
            overdue_count: summary.overdue_count,
            brand: &state.documents.brand,
        },
        &summary.evaluations,
    );
    Ok((
        [
            (header::CONTENT_TYPE, "application/pdf"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"vectispire-compliance-report.pdf\"",
            ),
        ],
        crate::pdf::render_blocking(document).await?,
    )
        .into_response())
}

/// `GET /api/v1/compliance/frameworks/{framework}`: the estate's evaluation of one framework, named
/// as people spell it (`NIS2`, `iso-27001`, `EU_CRA`).
pub(in crate::routes) async fn framework(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ReadScope>,
    Path(framework): Path<String>,
) -> ApiResult<Json<ComplianceEvaluation>> {
    let framework = Framework::from_identifier(&framework)?;
    Ok(Json(
        service::framework(&state, &allowance, framework).await?,
    ))
}

// ------------------------------------------------------------------- the Statement of Applicability

/// `GET /api/v1/compliance/soa`: every framework's declaration, reconciled against the caller's view
/// of the estate. **The visibility narrows the measurement, never the declaration**: a declaration
/// belongs to the management system, not to anybody's estate. A governance reader's: a declaration
/// names no target for a visibility to narrow, so the role is the lock.
pub(in crate::routes) async fn statements(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<GovernanceReader>,
) -> ApiResult<Json<Vec<SoaStatement>>> {
    Ok(Json(service::statements(&state, &allowance).await?))
}

/// `GET /api/v1/compliance/soa/{framework}`: one framework's declaration, line by line.
pub(in crate::routes) async fn statement(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<GovernanceReader>,
    Path(framework): Path<String>,
) -> ApiResult<Json<SoaStatement>> {
    let framework = Framework::from_identifier(&framework)?;
    Ok(Json(
        service::statement(&state, &allowance, framework).await?,
    ))
}

/// `GET /api/v1/compliance/soa/reviews/overdue`: the lines whose review has lapsed, oldest first,
/// across every framework.
pub(in crate::routes) async fn reviews_overdue(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
) -> ApiResult<Json<Vec<Declaration>>> {
    Ok(Json(service::reviews_overdue(&state).await?))
}

/// `PUT /api/v1/compliance/soa/{framework}/{controlId}`: writes or revises one line — a claim recorded
/// under the security lead's name, audited `CONTROL_DECLARED`.
pub(in crate::routes) async fn declare(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path((framework, control_id)): Path<(String, String)>,
    Body(body): Body<DeclarationRequest>,
) -> ApiResult<Json<Declaration>> {
    let framework = Framework::from_identifier(&framework)?;
    Ok(Json(
        service::declare(&state, &Actor::from(&caller), framework, &control_id, &body).await?,
    ))
}

// ------------------------------------------------------------------------------ the certified scope

/// `GET /api/v1/compliance/scope`: the scope's statement, its coverage and its targets — those the
/// caller sees. **Governance readers only**, where Java serves any account and leaves the refusal to
/// its interface's route guard: the scope says which of the estate's assets an ISMS certification
/// covers and how many are left out, and an ordinary account had that answer by calling the route the
/// menu hid from it. A permission withheld by the client alone is not withheld.
pub(in crate::routes) async fn certified_scope(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<GovernanceReader>,
) -> ApiResult<Json<ScopeView>> {
    Ok(Json(service::certified_scope(&state, &allowance).await?))
}

/// `PUT /api/v1/compliance/scope/repositories/{id}`: a repository in or out of the certified scope — 404
/// for one the caller does not see, as for one that does not exist; audited `CERTIFIED_SCOPE_CHANGED` when
/// something changed.
pub(in crate::routes) async fn scope_repository(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<SecurityLead>,
    Path(id): Path<segment::Id>,
    Body(membership): Body<ScopeMembership>,
) -> ApiResult<Json<ScopeView>> {
    let target = ScanTarget::Repository(RepositoryId(query_param::path_id(&id)?));
    let actor = Actor::from(&caller);
    Ok(Json(
        service::set_scope(&state, &actor, &allowance, target, membership).await?,
    ))
}

/// `PUT /api/v1/compliance/scope/containers/{id}`: the same, for an image.
pub(in crate::routes) async fn scope_container(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<SecurityLead>,
    Path(id): Path<segment::Id>,
    Body(membership): Body<ScopeMembership>,
) -> ApiResult<Json<ScopeView>> {
    let target = ScanTarget::Container(ContainerId(query_param::path_id(&id)?));
    let actor = Actor::from(&caller);
    Ok(Json(
        service::set_scope(&state, &actor, &allowance, target, membership).await?,
    ))
}
