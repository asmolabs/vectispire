//! The compliance summary, the Statement of Applicability and the certified scope — what `routes::compliance`
//! calls (Java's `ComplianceController`, `SoaController`, `IsmsScopeController`).
//!
//! **Computed over what the caller sees and nothing else**: every read is narrowed to the caller's
//! visibility (`storage::compliance::estate`), so a restricted reader's summary is the summary of their
//! estate. A target the summary is asked for but the caller does not see is not refused — it reads
//! as a target with nothing, as Java answers it.

use crate::auth::Actor;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::compliance::scope::ScopeViewExt;
use vectispire_domain::compliance::scope::{self, ScopeChange, ScopeMembership, ScopeView};
use vectispire_domain::compliance::soa::FrameworkSoaExt;
use vectispire_domain::compliance::soa::{
    self, Declaration, DeclarationError, DeclarationRequest, NewDeclaration, SoaStatement,
    UnknownControl,
};
use vectispire_domain::compliance::summary::{self, Estate};
use vectispire_domain::compliance::{
    ComplianceEvaluation, ComplianceSummary, Framework, PasswordAccounts, Platform, SummaryScope,
};
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::{NotVisible, Visibility};
use vectispire_storage::visibility::Allowance;
use vectispire_storage::{compliance, issues};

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

/// The estate a caller who sees `visible` is summarised over — the routes', the posture's scopes', the
/// project export's and the monthly capture's.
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

/// Every framework, the MTTR, the counts and the per-target matrix — of the caller's estate, or of the
/// target `scope` names.
pub(crate) async fn summary(
    state: &AppState,
    allowance: &Allowance,
    scope: SummaryScope,
) -> ApiResult<ComplianceSummary> {
    Ok(estate(state, &allowance.visibility).await?.summary(scope))
}

/// The summary an executive report is drawn from. **Audited `REPORT_EXPORTED` once the figures are read**,
/// before it is drawn, naming the scope the summary read: `named` is the target the request named, `None`
/// for the whole estate.
pub(crate) async fn exported(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    scope: SummaryScope,
    named: Option<&str>,
) -> ApiResult<ComplianceSummary> {
    let summary = estate(state, &allowance.visibility).await?.summary(scope);
    state
        .audit(actor.record(
            AuditOperation::ReportExported,
            "compliance",
            format!(
                "Regulatory Compliance PDF report exported for {}",
                named.unwrap_or("the whole estate")
            ),
        ))
        .await;
    Ok(summary)
}

/// The caller's estate evaluated against one framework.
pub(crate) async fn framework(
    state: &AppState,
    allowance: &Allowance,
    framework: Framework,
) -> ApiResult<ComplianceEvaluation> {
    estate(state, &allowance.visibility)
        .await?
        .summary(SummaryScope::Estate)
        .evaluations
        .into_iter()
        .find(|evaluation| evaluation.framework == framework)
        .ok_or_else(|| ApiError::internal(&"a framework the summary did not evaluate"))
}

// ------------------------------------------------------------------- the Statement of Applicability

/// Every framework's declaration, reconciled against the caller's view of the estate. **The visibility
/// narrows the measurement, never the declaration**: a declaration belongs to the management system, not to
/// anybody's estate.
pub(crate) async fn statements(
    state: &AppState,
    allowance: &Allowance,
) -> ApiResult<Vec<SoaStatement>> {
    let evaluations = estate(state, &allowance.visibility)
        .await?
        .summary(SummaryScope::Estate)
        .evaluations;
    let declared = compliance::declarations(&state.db).await?;
    let now = state.clock.now();
    Ok(evaluations
        .iter()
        .map(|evaluation| soa::reconcile(evaluation, &declared, now))
        .collect())
}

/// One framework's declaration, line by line.
pub(crate) async fn statement(
    state: &AppState,
    allowance: &Allowance,
    wanted: Framework,
) -> ApiResult<SoaStatement> {
    let evaluation = framework(state, allowance, wanted).await?;
    let declared = compliance::declarations(&state.db).await?;
    Ok(soa::reconcile(&evaluation, &declared, state.clock.now()))
}

/// The lines whose review has lapsed, oldest first, across every framework.
pub(crate) async fn reviews_overdue(state: &AppState) -> ApiResult<Vec<Declaration>> {
    Ok(compliance::reviews_overdue(&state.db, state.clock.now()).await?)
}

/// One line written or revised — a claim recorded under the security lead's name, audited
/// `CONTROL_DECLARED`.
pub(crate) async fn declare(
    state: &AppState,
    actor: &Actor,
    framework: Framework,
    control_id: &str,
    body: &DeclarationRequest,
) -> ApiResult<Declaration> {
    // Checked against the catalogue: a mistyped control was a declaration nobody would see again.
    let control = framework.control(control_id)?;
    let now = state.clock.now();
    let line = NewDeclaration::parse(body, now)?;
    let declared = compliance::declare(
        &state.db,
        framework.wire_name(),
        &control.id,
        &line,
        &actor.username,
        now,
    )
    .await?;
    state
        .audit(actor.record(
            AuditOperation::ControlDeclared,
            format!("{}/{}", framework.wire_name(), control.id),
            line.describe(framework.title(), &control.id),
        ))
        .await;
    Ok(declared)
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

/// The scope's statement, its coverage and its targets — those the caller sees.
pub(crate) async fn certified_scope(
    state: &AppState,
    allowance: &Allowance,
) -> ApiResult<ScopeView> {
    scope_view(state, &allowance.visibility).await
}

/// A target in or out of the certified scope — 404 for one the caller does not see, as for one that does
/// not exist; audited `CERTIFIED_SCOPE_CHANGED` when something changed.
pub(crate) async fn set_scope(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    target: ScanTarget,
    membership: ScopeMembership,
) -> ApiResult<ScopeView> {
    let visible = &allowance.visibility;
    visible.require(target)?;
    match compliance::set_in_scope(&state.db, target, membership.in_scope).await? {
        ScopeChange::Absent => return Err(NotVisible.into()),
        ScopeChange::Unchanged => {}
        ScopeChange::Changed => {
            state
                .audit(actor.record(
                    AuditOperation::CertifiedScopeChanged,
                    target.id().to_string(),
                    scope::describe(target, membership.in_scope),
                ))
                .await;
        }
    }
    scope_view(state, visible).await
}
