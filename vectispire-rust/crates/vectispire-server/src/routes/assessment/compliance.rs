//! `/api/v1/compliance` — the summary and one framework's evaluation. **CI/CD contracts** (an
//! integration key with the `read` scope, or a session): Java's paths, fields, `null`s and sentences.
//!
//! **Computed over what the caller sees and nothing else**: every read is narrowed to the caller's
//! visibility (`storage::compliance::estate`), so a restricted reader's summary is the summary of their
//! estate. A target the summary is asked for but the caller does not see is not refused — it reads
//! as a target with nothing, as Java answers it.

use crate::auth::{
    AnyAccount, Caller, ExportScope, GovernanceReader, ReadScope, Scoped, SecurityLead,
};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, Params};
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::compliance::framework::FrameworkExt;
use vectispire_domain::compliance::scope::ScopeViewExt;
use vectispire_domain::compliance::scope::{self, ScopeChange, ScopeMembership, ScopeView};
use vectispire_domain::compliance::soa::FrameworkSoaExt;
use vectispire_domain::compliance::soa::{
    self, Declaration, DeclarationError, DeclarationRequest, NewDeclaration, SoaStatement,
    UnknownControl,
};
use vectispire_domain::compliance::summary::{self, Estate, MalformedTarget};
use vectispire_domain::compliance::{
    ComplianceEvaluation, ComplianceSummary, Framework, PasswordAccounts, Platform, SummaryScope,
    UnknownFramework,
};
use vectispire_domain::query_param;
use vectispire_domain::report;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::{NotVisible, Visibility};
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_storage::{compliance, issues};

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

/// What this deployment has switched on. Vault is credited only while it answers ([`crate::kms::Kms::external_custody`]):
/// configured and unreachable caps the controls resting on it, as unconfigured does; the audit mirror is the writer's own (`VECTISPIRE_AUDIT_MIRROR`). The identity provider and the password door are
/// the sign-in's own (`SignInMethodPolicy`, as Java's compliance reads it).
async fn platform(
    state: &AppState,
    four_eyes_required: bool,
    accounts: PasswordAccounts,
) -> Platform {
    let methods = state.access.sign_on.methods();
    Platform {
        encryption_configured: state.keys.can_seal(),
        external_kms: state.keys.external_custody().await,
        audit_mirror_configured: state.audit.has_mirror(),
        four_eyes_required,
        single_sign_on_configured: methods.single_sign_on(),
        password_login_open: methods.password_allowed(),
        password_accounts: accounts,
    }
}

/// The estate a caller who sees `visible` is summarised over.
pub(crate) async fn estate(state: &AppState, visible: &Visibility) -> ApiResult<Estate> {
    let now = state.clock.now();
    let sla = issues::remediation_sla(&state.db).await?;
    let rows = compliance::estate(&state.db, visible, &sla, now).await?;
    Ok(Estate {
        postures: summary::overview(&rows.overview)?,
        open: rows.open,
        overdue: rows.overdue,
        resolved: rows.resolved,
        with_inventory: rows.with_inventory,
        freshness_days: rows.freshness_days,
        audit_chain_valid: rows.audit_chain_valid,
        platform: platform(state, rows.four_eyes_required, rows.password_accounts).await,
        now,
    })
}

/// `GET /api/v1/compliance/summary`: every framework, the MTTR, the counts and the per-target matrix —
/// of the estate, or of the target `targetId` names (`repository:<id>` or `container:<id>`).
pub(in crate::routes) async fn summary(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ReadScope>,
    Params(query): Params<SummaryQuery>,
) -> ApiResult<Json<ComplianceSummary>> {
    let scope = SummaryScope::parse(query.target_id.as_deref())?;
    let visible = allowance.visibility;
    Ok(Json(estate(&state, &visible).await?.summary(scope)))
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
    let visible = allowance.visibility;
    let summary = estate(&state, &visible).await?.summary(scope);
    state
        .audit(caller.record(
            AuditOperation::ReportExported,
            "compliance",
            format!(
                "Regulatory Compliance PDF report exported for {}",
                summary::named_target(query.target_id.as_deref()).unwrap_or("the whole estate")
            ),
        ))
        .await;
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
    let visible = allowance.visibility;
    let summary = estate(&state, &visible)
        .await?
        .summary(SummaryScope::Estate);
    summary
        .evaluations
        .into_iter()
        .find(|evaluation| evaluation.framework == framework)
        .map(Json)
        .ok_or_else(|| ApiError::internal(&"a framework the summary did not evaluate"))
}

// ------------------------------------------------------------------- the Statement of Applicability

impl From<DeclarationError> for ApiError {
    fn from(error: DeclarationError) -> Self {
        Self::bad_request(error.to_string())
    }
}

impl From<UnknownControl> for ApiError {
    fn from(error: UnknownControl) -> Self {
        Self::not_found(error.to_string())
    }
}

/// `GET /api/v1/compliance/soa`: every framework's declaration, reconciled against the caller's view
/// of the estate. **The visibility narrows the measurement, never the declaration**: a declaration
/// belongs to the management system, not to anybody's estate. A governance reader's: a declaration
/// names no target for a visibility to narrow, so the role is the lock.
pub(in crate::routes) async fn statements(
    State(state): State<AppState>,
    caller: Caller<GovernanceReader>,
) -> ApiResult<Json<Vec<SoaStatement>>> {
    let visible = caller.allowance(&state).await?.visibility;
    let evaluations = estate(&state, &visible)
        .await?
        .summary(SummaryScope::Estate)
        .evaluations;
    let declared = compliance::declarations(&state.db).await?;
    let now = state.clock.now();
    Ok(Json(
        evaluations
            .iter()
            .map(|evaluation| soa::reconcile(evaluation, &declared, now))
            .collect(),
    ))
}

/// `GET /api/v1/compliance/soa/{framework}`: one framework's declaration, line by line.
pub(in crate::routes) async fn statement(
    State(state): State<AppState>,
    caller: Caller<GovernanceReader>,
    Path(framework): Path<String>,
) -> ApiResult<Json<SoaStatement>> {
    let framework = Framework::from_identifier(&framework)?;
    let visible = caller.allowance(&state).await?.visibility;
    let evaluation = estate(&state, &visible)
        .await?
        .summary(SummaryScope::Estate)
        .evaluations
        .into_iter()
        .find(|evaluation| evaluation.framework == framework)
        .ok_or_else(|| ApiError::internal(&"a framework the summary did not evaluate"))?;
    let declared = compliance::declarations(&state.db).await?;
    Ok(Json(soa::reconcile(
        &evaluation,
        &declared,
        state.clock.now(),
    )))
}

/// `GET /api/v1/compliance/soa/reviews/overdue`: the lines whose review has lapsed, oldest first,
/// across every framework.
pub(in crate::routes) async fn reviews_overdue(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
) -> ApiResult<Json<Vec<Declaration>>> {
    Ok(Json(
        compliance::reviews_overdue(&state.db, state.clock.now()).await?,
    ))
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
    // Checked against the catalogue: a mistyped control was a declaration nobody would see again.
    let control = framework.control(&control_id)?;
    let now = state.clock.now();
    let line = NewDeclaration::parse(&body, now)?;
    let declared = compliance::declare(
        &state.db,
        framework.wire_name(),
        &control.id,
        &line,
        &caller.account.username,
        now,
    )
    .await?;
    state
        .audit(caller.record(
            AuditOperation::ControlDeclared,
            format!("{}/{}", framework.wire_name(), control.id),
            line.describe(framework.title(), &control.id),
        ))
        .await;
    Ok(Json(declared))
}

// ------------------------------------------------------------------------------ the certified scope

async fn scope_view(state: &AppState, visible: &Visibility) -> ApiResult<ScopeView> {
    let rows = compliance::scope(&state.db, visible).await?;
    Ok(ScopeView::of(
        rows.statement,
        rows.declared_assets,
        &rows.in_scope,
        &rows.last_scans,
        i64::from(rows.freshness_days),
        state.clock.now(),
    ))
}

/// `GET /api/v1/compliance/scope`: the scope's statement, its coverage and its targets — those the
/// caller sees. **Governance readers only**, where Java serves any account and leaves the refusal to
/// its interface's route guard: the scope says which of the estate's assets an ISMS certification
/// covers and how many are left out, and an ordinary account had that answer by calling the route the
/// menu hid from it. A permission withheld by the client alone is not withheld.
pub(in crate::routes) async fn certified_scope(
    State(state): State<AppState>,
    caller: Caller<GovernanceReader>,
) -> ApiResult<Json<ScopeView>> {
    let visible = caller.allowance(&state).await?.visibility;
    Ok(Json(scope_view(&state, &visible).await?))
}

/// `PUT /api/v1/compliance/scope/repositories/{id}` and `…/containers/{id}`: a target in or out of the
/// certified scope — 404 for one the caller does not see, as for one that does not exist; audited
/// `CERTIFIED_SCOPE_CHANGED` when something changed.
async fn set_scope(
    state: &AppState,
    caller: &Caller<SecurityLead>,
    target: ScanTarget,
    membership: ScopeMembership,
) -> ApiResult<Json<ScopeView>> {
    let visible = caller.allowance(state).await?.visibility;
    visible.require(target)?;
    match compliance::set_in_scope(&state.db, target, membership.in_scope).await? {
        ScopeChange::Absent => return Err(NotVisible.into()),
        ScopeChange::Unchanged => {}
        ScopeChange::Changed => {
            state
                .audit(caller.record(
                    AuditOperation::CertifiedScopeChanged,
                    target.id().to_string(),
                    scope::describe(target, membership.in_scope),
                ))
                .await;
        }
    }
    Ok(Json(scope_view(state, &visible).await?))
}

pub(in crate::routes) async fn scope_repository(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path(id): Path<segment::Id>,
    Body(membership): Body<ScopeMembership>,
) -> ApiResult<Json<ScopeView>> {
    let id = query_param::path_id(&id)?;
    set_scope(
        &state,
        &caller,
        ScanTarget::Repository(RepositoryId(id)),
        membership,
    )
    .await
}

pub(in crate::routes) async fn scope_container(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path(id): Path<segment::Id>,
    Body(membership): Body<ScopeMembership>,
) -> ApiResult<Json<ScopeView>> {
    let id = query_param::path_id(&id)?;
    set_scope(
        &state,
        &caller,
        ScanTarget::Container(ContainerId(id)),
        membership,
    )
    .await
}
