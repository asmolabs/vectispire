//! `/api/v1/rule-sets` — uploading Semgrep rule sets and choosing which one runs beside the bundled
//! rules (Java's `RuleSetsController`). Read by the governance readers, changed by the security leads,
//! audited as Java audits it. **A screen's routes**: camelCase, `ListWindow` paging; the rules, the
//! sentences and the content hash — a stored, agent-visible value — are Java's.
//!
//! **Upload and activation are two calls**: activation is the destructive one, refused unless it carries
//! back the number of open issues it resolves (409 `rule-set-activation-loses-issues`, the count read
//! again in the activation's own transaction).
//!
//! **The upstream catalogue** is previewed and imported through the outbound door ([`crate::rule_catalogue`]):
//! the acceptance is bound to the licence's digest, and the import lands as a set beside an uploaded one,
//! audited alike and never activated. An upstream that cannot be reached answers 502 with its reason.
//!
//! **The audit and low-confidence rules are left out by default**, rule by rule, from an import as Java leaves
//! them out (`e1df7550e`) — and from an upload, which Java keeps whole: the answer says how many were left out,
//! and `includeAuditRules` / `includeLowConfidenceRules` keep them.

use crate::auth::{Caller, GovernanceReader, SecurityLead};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, OptionalBody, Params};
use crate::routes::accounts::{ListQuery, path_id};
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Serialize;
use std::collections::BTreeSet;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::rule_catalogue::CatalogueRequestExt;
use vectispire_domain::rule_catalogue::{
    self as catalogue, CataloguePreview, CatalogueRequest, FetchFailure, Filters, filter_sentence,
};
use vectispire_domain::rule_set::CoverageExt;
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

impl From<FetchFailure> for ApiError {
    /// Java let it reach its catch-all, a 500 with a reference and no reason; the reason names the upstream
    /// and what failed — nothing of this deployment — and it is what the operator acts on.
    fn from(failure: FetchFailure) -> Self {
        Self::new(StatusCode::BAD_GATEWAY, ProblemCode::Unavailable, failure.0)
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
pub(in crate::routes) async fn list(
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

/// `POST /api/v1/rule-sets`: stored, never activated — the audit and low-confidence rules left out unless
/// the request keeps them.
pub(in crate::routes) async fn upload(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Body(body): Body<UploadRequest>,
) -> ApiResult<(StatusCode, Json<Uploaded>)> {
    // The gitleaks opt-in is the catalogue's alone: an upload has no such directory.
    let filters = Filters {
        include_gitleaks_duplicates: false,
        include_audit_rules: body.include_audit_rules == Some(true),
        include_low_confidence_rules: body.include_low_confidence_rules == Some(true),
    };
    let (set, filtered) = tokio::task::spawn_blocking(move || -> ApiResult<_> {
        // Refused as uploaded first — the name, the files' names and sizes — so a file the filters
        // would have dropped is still refused for what it is.
        AcceptedSet::try_from(&body)?;
        let filtered =
            catalogue::filter_upload(body.files.as_deref().unwrap_or_default(), filters)?;
        let set = AcceptedSet::try_from(&UploadRequest {
            name: body.name,
            files: Some(filtered.files.clone()),
            ..UploadRequest::default()
        })?;
        Ok((set, filtered))
    })
    .await
    .map_err(|e| ApiError::internal(&e))??;
    let left_out = filter_sentence(
        filtered.audit_rules,
        filters.include_audit_rules,
        "audit rules",
    ) + &filter_sentence(
        filtered.low_confidence_rules,
        filters.include_low_confidence_rules,
        "low-confidence rules",
    );
    let description = format!(
        "Rule set \"{}\" uploaded: {} files, {} rules.{left_out}",
        set.name, set.file_count, set.rule_count
    );
    let mut uploaded = stored(&state, &caller, &set, description).await?;
    uploaded.audit_rules_left_out =
        left_out_count(filtered.audit_rules, filters.include_audit_rules);
    uploaded.low_confidence_rules_left_out = left_out_count(
        filtered.low_confidence_rules,
        filters.include_low_confidence_rules,
    );
    Ok((StatusCode::CREATED, Json(uploaded)))
}

/// What a filter left out: nothing when its rules were kept on request.
const fn left_out_count(count: i32, included: bool) -> i32 {
    if included { 0 } else { count }
}

/// An accepted set screened by the antivirus, stored and audited under `description` — the one way a set is
/// stored, whether uploaded or fetched.
async fn stored(
    state: &AppState,
    caller: &Caller<SecurityLead>,
    set: &AcceptedSet,
    description: String,
) -> ApiResult<Uploaded> {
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
        state,
        caller,
        &crate::antivirus::Upload::new(crate::antivirus::UploadKind::RuleSet, set.name.as_str()),
        &files,
    )
    .await?;
    let files = set.files_json().map_err(|e| ApiError::internal(&e))?;
    let id = store::store(
        &state.db,
        set,
        &files,
        &caller.account.username,
        state.clock.now(),
    )
    .await?;
    state
        .audit(caller.record(AuditOperation::RuleSetUploaded, id.to_string(), description))
        .await;
    Ok(Uploaded {
        id,
        content_hash: set.content_hash.clone(),
        rule_count: set.rule_count,
        file_count: set.file_count,
        audit_rules_left_out: 0,
        low_confidence_rules_left_out: 0,
    })
}

/// `GET /api/v1/rule-sets/coverage`: whether the installed rules reach the ecosystems in the estate.
pub(in crate::routes) async fn coverage(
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
pub(in crate::routes) async fn impact(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
    Path(raw): Path<segment::Id>,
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
pub(in crate::routes) async fn deactivation_impact(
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
pub(in crate::routes) async fn activate(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path(raw): Path<segment::Id>,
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
pub(in crate::routes) struct Deactivated {
    active: Option<i64>,
}

/// `POST /api/v1/rule-sets/deactivate`: back to the bundled rules alone, refused like an activation.
pub(in crate::routes) async fn deactivate(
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

/// `GET /api/v1/rule-sets/catalogue`: what the upstream holds at the head of `main`, and under what terms —
/// fetched, not remembered: the licence is read from the archive, kept ten minutes. A security lead's, as the
/// import is: answering costs a download.
pub(in crate::routes) async fn catalogue(
    State(state): State<AppState>,
    _caller: Caller<SecurityLead>,
) -> ApiResult<Json<CataloguePreview>> {
    Ok(Json(state.egress.rule_catalogue.preview(&state).await?))
}

/// `POST /api/v1/rule-sets/catalogue`: fetches again, refuses unless the commit and the licence are still the
/// ones read, and stores the chosen languages as a set. Does not activate: a fetched set destroys triage
/// exactly as an uploaded one can, and goes through the same impact preview.
pub(in crate::routes) async fn import_catalogue(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Body(body): Body<CatalogueRequest>,
) -> ApiResult<(StatusCode, Json<Uploaded>)> {
    let commit = catalogue::require_commit(body.commit.as_deref())?;
    let fetched = state.egress.rule_catalogue.fetch(&state).await?;
    // **Both must still match.** The upstream is a moving branch: an acceptance that silently applied to
    // another commit, or to another text, would be worth nothing.
    if !fetched.commit.eq_ignore_ascii_case(commit) {
        return Err(ApiError::bad_request(format!(
            "The upstream moved between the preview and this request: you read {commit}, it is now {}. Read the catalogue again.",
            fetched.commit
        )));
    }
    if body.licence_sha256.as_deref() != Some(fetched.licence_sha256.as_str()) {
        return Err(ApiError::bad_request(
            "The licence changed between the preview and this request. Read it again before accepting: what you agreed to is not what this commit carries.",
        ));
    }
    let languages: BTreeSet<String> = body
        .languages
        .clone()
        .unwrap_or_default()
        .into_iter()
        .collect();
    let filters = body.filters();
    let fetched_commit = fetched.commit.clone();
    let fetched_licence_sha256 = fetched.licence_sha256.clone();
    let languages_for_build = languages.clone();
    let (set, duplicates_reached, audit_rules, low_confidence_rules) =
        tokio::task::spawn_blocking(move || -> ApiResult<_> {
            let contents = &fetched.contents;
            let files = catalogue::select(contents, &languages_for_build, filters)?;
            let duplicates_reached =
                catalogue::reaches_gitleaks_duplicates(contents, &languages_for_build);
            let audit_rules = catalogue::audit_rules_in(contents, &languages_for_build);
            let low_confidence_rules =
                catalogue::low_confidence_rules_in(contents, &languages_for_build);
            let set = AcceptedSet::try_from(&UploadRequest {
                name: Some(catalogue::name_for(
                    &fetched.commit,
                    &languages_for_build,
                    filters.include_gitleaks_duplicates && duplicates_reached,
                    filters.include_audit_rules && audit_rules > 0,
                    filters.include_low_confidence_rules && low_confidence_rules > 0,
                )),
                files: Some(files),
                ..UploadRequest::default()
            })?;
            Ok((set, duplicates_reached, audit_rules, low_confidence_rules))
        })
        .await
        .map_err(|e| ApiError::internal(&e))??;
    // **The licence digest first and the languages last**: the entry is cut at 255 characters, and the digest
    // is what the acceptance is bound to. The languages are also in the set's name.
    let duplicates = match (duplicates_reached, filters.include_gitleaks_duplicates) {
        (false, _) => "",
        (true, true) => " gitleaks duplicates included on request.",
        (true, false) => " gitleaks duplicates left out.",
    };
    let description = format!(
        "Fetched {} at commit {}: {} rules. Licence {} accepted, sha256 {}.{duplicates}{}{} Languages: {}.",
        catalogue::UPSTREAM,
        fetched_commit,
        set.rule_count,
        catalogue::LICENCE,
        fetched_licence_sha256,
        filter_sentence(audit_rules, filters.include_audit_rules, "audit rules"),
        filter_sentence(
            low_confidence_rules,
            filters.include_low_confidence_rules,
            "low-confidence rules"
        ),
        languages
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", "),
    );
    let mut uploaded = stored(&state, &caller, &set, description).await?;
    uploaded.audit_rules_left_out = left_out_count(audit_rules, filters.include_audit_rules);
    uploaded.low_confidence_rules_left_out =
        left_out_count(low_confidence_rules, filters.include_low_confidence_rules);
    Ok((StatusCode::CREATED, Json(uploaded)))
}
