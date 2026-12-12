//! `/api/v1/rule-sets` — uploading Semgrep rule sets and choosing which one runs beside the bundled
//! rules (Java's `RuleSetsController`). Read by the governance readers, changed by the security leads,
//! audited as Java audits it. **A screen's routes**: camelCase, `ListWindow` paging; the rules, the
//! sentences and the content hash — a stored, agent-visible value — are Java's.
//!
//! **Upload and activation are two calls**: activation is the destructive one, refused unless it carries
//! back the number of open issues it resolves (409 `rule-set-activation-loses-issues`, the count read
//! again in the activation's own transaction).
//!
//! **The upstream catalogue's preview and import fail closed** (503): they clone the upstream at a tag
//! and bind the acceptance to its licence's digest, and this build does not clone.

use super::accounts::{ListQuery, path_id};
use crate::auth::{Caller, GovernanceReader, SecurityLead};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, OptionalBody, Params};
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Serialize;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::rule_set::{
    self, AcceptedSet, ActivateRequest, Activated, Coverage, DeactivateRequest, Gesture,
    InvalidRuleSet, LOSES_ISSUES, LosesIssues, RuleSetSummary, TriageImpact, UploadRequest,
    Uploaded,
};
use vectispire_domain::rules::{StoredFile, read_files};
use vectispire_storage::rule_sets::{self as store, StoredSet};

impl From<InvalidRuleSet> for ApiError {
    fn from(error: InvalidRuleSet) -> Self {
        Self::bad_request(error.to_string())
    }
}

impl From<LosesIssues> for ApiError {
    fn from(refusal: LosesIssues) -> Self {
        let mut error = Self {
            code: LOSES_ISSUES.to_owned(),
            ..Self::new(StatusCode::CONFLICT, ProblemCode::Conflict, refusal.message)
        };
        error.members.insert(
            "affectedIssues".to_owned(),
            refusal.impact.affected_issues.into(),
        );
        error.members.insert(
            "losingIssues".to_owned(),
            refusal.impact.losing_issues.into(),
        );
        error
    }
}

/// What a refused change answers: the refusal, or a stored set that no longer reads back.
enum ChangeRefused {
    Loses(LosesIssues),
    Unreadable(InvalidRuleSet),
}

impl From<ChangeRefused> for ApiError {
    fn from(refused: ChangeRefused) -> Self {
        match refused {
            ChangeRefused::Loses(loses) => loses.into(),
            ChangeRefused::Unreadable(invalid) => invalid.into(),
        }
    }
}

fn no_such_set(id: i64) -> ApiError {
    ApiError::not_found(format!("No rule set with id {id}."))
}

/// A set's rules, or the refusal that they no longer read back.
fn rules_of(set: &StoredSet) -> Result<Vec<StoredFile>, InvalidRuleSet> {
    read_files(&set.files).ok_or_else(|| rule_set::unreadable(set.id))
}

/// `GET /api/v1/rule-sets`: newest first, without their rules.
pub async fn list(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<RuleSetSummary>>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    let every = store::list(&state.db).await?;
    Ok(Json(match window {
        Some(window) => window.cut(&every),
        None => every,
    }))
}

/// `POST /api/v1/rule-sets`: stored, never activated.
pub async fn upload(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Body(body): Body<UploadRequest>,
) -> ApiResult<(StatusCode, Json<Uploaded>)> {
    let set = AcceptedSet::try_from(&body)?;
    // Each file's content, as Semgrep will be handed it — not the JSON that carried it, whose escapes would hide a
    // signature — and each on its own.
    let files: Vec<crate::antivirus::File<'_>> = set
        .files
        .iter()
        .filter_map(|file| {
            file.content
                .as_deref()
                .map(|content| crate::antivirus::File {
                    name: file.original_name.as_deref(),
                    content: content.as_bytes(),
                })
        })
        .collect();
    crate::antivirus::screen(
        &state,
        &caller,
        &crate::antivirus::Upload::new(crate::antivirus::UploadKind::RuleSet, set.name.as_str()),
        &files,
    )
    .await?;
    let files = set.files_json().map_err(|e| ApiError::internal(&e))?;
    let id = store::store(
        &state.db,
        &set,
        &files,
        &caller.account.username,
        state.clock.now(),
    )
    .await?;
    state
        .audit(caller.record(
            AuditOperation::RuleSetUploaded,
            id.to_string(),
            format!(
                "Rule set \"{}\" uploaded: {} files, {} rules.",
                set.name, set.file_count, set.rule_count
            ),
        ))
        .await;
    Ok((
        StatusCode::CREATED,
        Json(Uploaded {
            id,
            content_hash: set.content_hash,
            rule_count: set.rule_count,
            file_count: set.file_count,
        }),
    ))
}

/// `GET /api/v1/rule-sets/coverage`: whether the installed rules reach the ecosystems in the estate.
pub async fn coverage(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
) -> ApiResult<Json<Coverage>> {
    let active = match store::active(&state.db).await? {
        Some(set) => rules_of(&set)?,
        None => Vec::new(),
    };
    let purls = store::purl_types(&state.db).await?;
    Ok(Json(Coverage::assess(&active, &purls)))
}

/// `GET /api/v1/rule-sets/{id}/impact`: what activating the set would cost — said before the button.
pub async fn impact(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
    Path(raw): Path<String>,
) -> ApiResult<Json<TriageImpact>> {
    let id = path_id(&raw, "rule set")?;
    let candidate = store::find(&state.db, id)
        .await?
        .ok_or_else(|| no_such_set(id))?;
    let candidate = rules_of(&candidate)?;
    let active = match store::active(&state.db).await? {
        Some(set) => Some(rules_of(&set)?),
        None => None,
    };
    let open = store::open_sast_by_rule(&state.db).await?;
    Ok(Json(rule_set::activation_impact(
        &candidate,
        active.as_deref(),
        &open,
    )))
}

/// `GET /api/v1/rule-sets/deactivate/impact`: what returning to the bundled rules alone would cost.
pub async fn deactivation_impact(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
) -> ApiResult<Json<TriageImpact>> {
    let active = match store::active(&state.db).await? {
        Some(set) => Some(rules_of(&set)?),
        None => None,
    };
    let open = store::open_sast_by_rule(&state.db).await?;
    Ok(Json(rule_set::deactivation_impact(
        active.as_deref(),
        &open,
    )))
}

/// `POST /api/v1/rule-sets/{id}/activate`: refused unless the loss it causes is the one accepted.
pub async fn activate(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path(raw): Path<String>,
    OptionalBody(body): OptionalBody<ActivateRequest>,
) -> ApiResult<Json<Activated>> {
    let id = path_id(&raw, "rule set")?;
    let request = body.unwrap_or_default();
    // 404 before the note: the path names a set that is not there.
    if store::find(&state.db, id).await?.is_none() {
        return Err(no_such_set(id));
    }
    let note = rule_set::activation_note(request.note.as_deref())?;
    let decided = store::activate(&state.db, id, note.as_deref(), |target, standing| {
        let candidate = rules_of(target).map_err(ChangeRefused::Unreadable)?;
        let active = match &standing.active {
            Some(set) => Some(rules_of(set).map_err(ChangeRefused::Unreadable)?),
            None => None,
        };
        let impact =
            rule_set::activation_impact(&candidate, active.as_deref(), &standing.open_sast_by_rule);
        rule_set::refuse_unless_accepted(&impact, request.accept_losing, Gesture::Activation)
            .map_err(ChangeRefused::Loses)?;
        Ok::<TriageImpact, ChangeRefused>(impact)
    })
    .await?
    .ok_or_else(|| no_such_set(id))?;
    let (activated, accepted) = decided?;
    state
        .audit(caller.record(
            AuditOperation::RuleSetActivated,
            activated.id.to_string(),
            format!(
                "Rule set \"{}\" activated. {} {}",
                activated.name,
                rule_set::accepted_loss(&accepted),
                activated
                    .activation_note
                    .as_deref()
                    .unwrap_or("No impact recorded.")
            ),
        ))
        .await;
    Ok(Json(Activated {
        id: activated.id,
        content_hash: activated.content_hash,
    }))
}

/// `POST /api/v1/rule-sets/deactivate`'s answer: no set is active.
#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct Deactivated {
    active: Option<i64>,
}

/// `POST /api/v1/rule-sets/deactivate`: back to the bundled rules alone, refused like an activation.
pub async fn deactivate(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    OptionalBody(body): OptionalBody<DeactivateRequest>,
) -> ApiResult<Json<Deactivated>> {
    let request = body.unwrap_or_default();
    let accepted = store::deactivate(&state.db, |standing| {
        let active = match &standing.active {
            Some(set) => Some(rules_of(set).map_err(ChangeRefused::Unreadable)?),
            None => None,
        };
        let impact = rule_set::deactivation_impact(active.as_deref(), &standing.open_sast_by_rule);
        rule_set::refuse_unless_accepted(&impact, request.accept_losing, Gesture::Deactivation)
            .map_err(ChangeRefused::Loses)?;
        Ok::<TriageImpact, ChangeRefused>(impact)
    })
    .await??;
    state
        .audit(caller.record(
            AuditOperation::RuleSetDeactivated,
            "all",
            format!(
                "Uploaded rule sets deactivated; scans fall back to the bundled rules. {}",
                rule_set::accepted_loss(&accepted)
            ),
        ))
        .await;
    Ok(Json(Deactivated { active: None }))
}

fn catalogue_unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        ProblemCode::Unavailable,
        "Fetching the upstream rule catalogue is not available in this version: upload the rules as a set of your own.",
    )
}

/// `GET /api/v1/rule-sets/catalogue`: fails closed — this build does not clone the upstream.
pub async fn catalogue(_caller: Caller<SecurityLead>) -> ApiResult<Json<()>> {
    Err(catalogue_unavailable())
}

/// `POST /api/v1/rule-sets/catalogue`: fails closed, for the same reason.
pub async fn import_catalogue(_caller: Caller<SecurityLead>) -> ApiResult<Json<()>> {
    Err(catalogue_unavailable())
}
