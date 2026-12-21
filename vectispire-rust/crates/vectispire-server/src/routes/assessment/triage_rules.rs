//! `/api/v1/triage-rules` — standing triage rules (decision 0050): a triage decision written in advance for
//! the issues a scan or an import has not created yet, applied by the sync to the issues it creates and to
//! nothing else (`vectispire_storage::triage_rules::apply_in`). Java's `TriageRulesController` and
//! `TriageRuleService`.
//!
//! **No integration key, on any route.** A rule is a person's judgement, approved by another person: every
//! extractor here is session-only.
//!
//! **A rule is approved like the decision it repeats** (§3). Under four-eyes, a rule proposed by somebody who
//! cannot approve waits for an approver who sees its scope — never the proposer, never an account the proposer
//! administered within the independence window. With four-eyes off, its proposer activates it, as a manual
//! triage would settle directly. **A `secret` rule always takes two people**, whatever the setting (§5), and
//! its two people must be independent both ways. The governor proposes and approves nothing: `Caller<Writer>`
//! refuses it before anything is read, as it refuses the auditor.
//!
//! **The scope is authorized, not the role**, here and not in the router: a rule over a repository is the
//! caller's when the repository is visible; a rule over a project is read by a caller who sees the project, and
//! changed only by one who sees **every** target filed in it — a gesture on it decides issues on each of them.
//! A rule whose scope the caller may not see does not exist for them: 404, "Triage rule not found.", the words
//! of an absent one, never 403.
//!
//! **Writes, then the audit entry**, as everywhere: the entry is written after the gesture commits, so it never
//! records what rolled back.

use crate::auth::{AnyAccount, Caller, Writer};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, OptionalBody, Params};
use crate::routes::report_plugins::require_whole_project;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use std::collections::HashMap;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::query_param;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::triage_rules::ProposeTriageRuleRequestExt;
use vectispire_domain::triage_rules::TriageRuleStateExt;
use vectispire_domain::triage_rules::TriageRuleViewExt;
use vectispire_domain::triage_rules::{
    self as rules, EndTriageRuleRequest, InvalidRule, MAX_MATCHES, ProposeTriageRuleRequest,
    RuleRefusal, RuleScope, TriageRuleMatches, TriageRuleState, TriageRuleView, reason_suffix,
};
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_storage::triage_rules::{self as store, Ending, Gesture, Proposed, Rule};
use vectispire_storage::visibility::Allowance;

/// Candidates read per statement while the preview walks a target's backlog.
const MATCH_PAGE: i64 = 1_000;

impl From<InvalidRule> for ApiError {
    fn from(error: InvalidRule) -> Self {
        Self::bad_request(error.0)
    }
}

impl From<RuleRefusal> for ApiError {
    fn from(refusal: RuleRefusal) -> Self {
        match refusal {
            RuleRefusal::Invalid(invalid) => invalid.into(),
            RuleRefusal::NotFound(sentence) => Self::not_found(sentence),
            RuleRefusal::Forbidden(sentence) => Self::forbidden(sentence),
            // A 409 naming its cause, so a screen offers what the server accepts rather than parse a sentence.
            RuleRefusal::State(_)
            | RuleRefusal::ChangedMeanwhile
            | RuleRefusal::NotIndependent { .. }
            | RuleRefusal::AdministeredTheProposer { .. }
            | RuleRefusal::ApproverOutOfScope { .. }
            | RuleRefusal::RuleReservedToSeniors
            | RuleRefusal::IssueChangedMeanwhile => Self {
                code: refusal.code().to_owned(),
                ..Self::new(
                    StatusCode::CONFLICT,
                    ProblemCode::Conflict,
                    refusal.to_string(),
                )
            },
        }
    }
}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct ListParams {
    /// One state — `pending_approval`, `active`, `retired`, `revoked`, `lapsed`, `refused` — or every one.
    state: Option<String>,
}

// ------------------------------------------------------------------ reads

/// `GET /api/v1/triage-rules?state=`: the rules whose scope the caller sees — a repository it sees, or a
/// project the solutions tree shows it — newest first, in one state or all of them (400 for another value).
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Params(params): Params<ListParams>,
) -> ApiResult<Json<Vec<TriageRuleView>>> {
    let wanted = TriageRuleState::filter(params.state.as_deref())?;
    let allowance = caller.allowance(&state).await?;
    let mut seen_projects = HashMap::new();
    let mut listed = Vec::new();
    for rule in store::all(&state.db).await? {
        if wanted.is_some_and(|w| !rule.view.state.is(w)) {
            continue;
        }
        if sees_scope(&state, &rule.view, &allowance, &mut seen_projects).await? {
            listed.push(rule.view);
        }
    }
    Ok(Json(listed))
}

/// `GET /api/v1/triage-rules/{id}`: one rule — 404 for an absent one and one whose scope is hidden alike.
pub(in crate::routes) async fn get_one(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<TriageRuleView>> {
    let allowance = caller.allowance(&state).await?;
    Ok(Json(readable(&state, &raw, &allowance).await?.view))
}

/// `GET /api/v1/triage-rules/{id}/matches`: the open issues under review the rule would have matched, within
/// what the caller sees, at most 500 by id (`truncated` says there are more). A list to read: the rule never
/// applies to an issue that already exists, and settling these is a person's bulk triage,
/// `POST /api/v1/issues/triage`.
pub(in crate::routes) async fn matches(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<TriageRuleMatches>> {
    let allowance = caller.allowance(&state).await?;
    let rule = readable(&state, &raw, &allowance).await?.view;
    let Some(matching) = rule.matching() else {
        return Ok(Json(TriageRuleMatches {
            rule_id: rule.id,
            issues: Vec::new(),
            truncated: false,
        }));
    };
    let mut found = Vec::new();
    let mut truncated = false;
    'targets: for target in visible_targets_of(&state, &rule, &allowance.visibility).await? {
        let mut after = 0_i64;
        loop {
            let page =
                store::candidates(&state.db, target, &rule.finding_type, after, MATCH_PAGE).await?;
            let Some(last) = page.last().map(|issue| issue.id) else {
                break;
            };
            for issue in page {
                let candidate = rules::Candidate {
                    kind: issue.kind.as_str(),
                    identifier: issue.identifier.as_deref(),
                    path: issue.file_path.as_deref(),
                    tool: issue.tool.as_deref(),
                };
                if !matching.matches(&candidate) {
                    continue;
                }
                if found.len() == MAX_MATCHES {
                    truncated = true;
                    break 'targets;
                }
                found.push(issue);
            }
            after = last;
        }
    }
    Ok(Json(TriageRuleMatches {
        rule_id: rule.id,
        issues: found,
        truncated,
    }))
}

// ------------------------------------------------------------------ gestures

/// `POST /api/v1/triage-rules`: proposes a rule. Active at once when one person may settle alone (four-eyes
/// off, or a role that approves) and the rule is not about secrets; waiting for a second person otherwise.
/// 400 for anything the rule may not say; 404 for a scope that does not exist or that the caller does not
/// see whole.
pub(in crate::routes) async fn propose(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Body(request): Body<ProposeTriageRuleRequest>,
) -> ApiResult<Json<TriageRuleView>> {
    let now = state.clock.now();
    let terms = rules::validate(&request.proposal(), now)?;
    let scope = request.scope()?;
    let allowance = caller.allowance(&state).await?;
    require_scope(&state, scope, &allowance).await?;

    let saved = store::insert(
        &state.db,
        &Proposed {
            terms: &terms,
            scope,
            proposed_by: &caller.account.username,
            proposed_by_id: caller.account.id,
            at: now,
        },
        |saved| {
            vec![caller.record(
                AuditOperation::TriageRuleProposed,
                saved.view.id.to_string(),
                format!(
                    "Standing triage rule {} proposed: {} — waiting for a second person",
                    saved.view.id,
                    saved.view.describe(),
                ),
            )]
        },
    )
    .await?;
    state.chain(&saved.held).await;
    Ok(Json(saved.value.view))
}

/// `POST /api/v1/triage-rules/{id}/approve`: grants a waiting rule as proposed — active from now on. Takes a
/// role that approves triage (403 otherwise); never the proposer (400); under four-eyes — and for a secret
/// rule whatever the setting — never an account the proposer administered within the independence window
/// (409, `approver-not-independent`); for a secret rule, never one that administered the proposer either; and,
/// where `four_eyes_champion_approves` keeps the security champions to developers' requests, never a champion
/// for a rule somebody else than a developer proposed (409, `approver-out-of-scope`).
pub(in crate::routes) async fn approve(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<TriageRuleView>> {
    if !caller.account.role.can_approve_triage() {
        return Err(RuleRefusal::Forbidden(
            "Approving a standing triage rule takes a role that approves triage.".to_owned(),
        )
        .into());
    }
    let now = state.clock.now();
    let allowance = caller.allowance(&state).await?;
    let rule = changeable(&state, &raw, &allowance).await?;
    require_state(
        &rule,
        TriageRuleState::PendingApproval,
        "Only a rule waiting for approval can be approved.",
    )?;
    if is_proposer(&rule, &caller) {
        return Err(RuleRefusal::Invalid(InvalidRule(format!(
            "Four-eyes approval: this rule was proposed by {}, so it has to be approved by somebody else.",
            rule.view.proposed_by
        )))
        .into());
    }
    require_within_scope(&state, &rule, &caller).await?;
    require_independent(&state, &rule, &caller, now).await?;
    if rule.view.expires_at <= now {
        return Err(RuleRefusal::State(
            "This rule's review date has passed: it can no longer be approved. Propose it again with a new date."
                .to_owned(),
        )
        .into());
    }
    let approved = done(
        store::activate(
            &state.db,
            &rule,
            &caller.account.username,
            now,
            |approved| {
                vec![caller.record(
                    AuditOperation::TriageRuleApproved,
                    approved.view.id.to_string(),
                    format!(
                        "Standing triage rule {} approved as proposed by {}: {}",
                        approved.view.id,
                        approved.view.proposed_by,
                        approved.view.describe()
                    ),
                )]
            },
        )
        .await?,
    )?;
    state.chain(&approved.held).await;
    Ok(Json(approved.value.view))
}

/// `POST /api/v1/triage-rules/{id}/refuse`: turns a waiting rule down — by an approver, or by its proposer
/// withdrawing it (403 for anybody else). It never applied to anything.
pub(in crate::routes) async fn refuse(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path(raw): Path<segment::Id>,
    OptionalBody(body): OptionalBody<EndTriageRuleRequest>,
) -> ApiResult<Json<TriageRuleView>> {
    let why = rules::bounded_reason(body.and_then(|b| b.reason).as_deref())?;
    let now = state.clock.now();
    let allowance = caller.allowance(&state).await?;
    let rule = changeable(&state, &raw, &allowance).await?;
    require_state(
        &rule,
        TriageRuleState::PendingApproval,
        "Only a rule waiting for approval can be refused.",
    )?;
    if !caller.account.role.can_approve_triage() && !is_proposer(&rule, &caller) {
        return Err(RuleRefusal::Forbidden(
            "Refusing a standing triage rule takes a role that approves triage, or being its proposer."
                .to_owned(),
        )
        .into());
    }
    let refused = done(
        store::end(
            &state.db,
            &rule,
            Ending {
                state: TriageRuleState::Refused,
                actor: Some(&caller.account.username),
                at: now,
                reason: why.as_deref(),
            },
            |refused| {
                vec![caller.record(
                    AuditOperation::TriageRuleRefused,
                    refused.view.id.to_string(),
                    format!(
                        "Standing triage rule {} refused{}: {}",
                        refused.view.id,
                        reason_suffix(why.as_deref()),
                        refused.view.describe()
                    ),
                )]
            },
        )
        .await?,
    )?;
    state.chain(&refused.held).await;
    Ok(Json(refused.value.view))
}

/// `POST /api/v1/triage-rules/{id}/retire`: stops an active rule — it settles nothing new, and the issues it
/// settled keep their decision until their own review date, the rule's, which each took.
pub(in crate::routes) async fn retire(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path(raw): Path<segment::Id>,
    OptionalBody(body): OptionalBody<EndTriageRuleRequest>,
) -> ApiResult<Json<TriageRuleView>> {
    let why = rules::bounded_reason(body.and_then(|b| b.reason).as_deref())?;
    let now = state.clock.now();
    let allowance = caller.allowance(&state).await?;
    let rule = changeable(&state, &raw, &allowance).await?;
    require_state(
        &rule,
        TriageRuleState::Active,
        "Only an active rule can be retired.",
    )?;
    let retired = done(
        store::end(
            &state.db,
            &rule,
            Ending {
                state: TriageRuleState::Retired,
                actor: Some(&caller.account.username),
                at: now,
                reason: why.as_deref(),
            },
            |retired| {
                vec![caller.record(
                    AuditOperation::TriageRuleRetired,
                    retired.view.id.to_string(),
                    format!(
                        "Standing triage rule {} retired{}; the issues it settled keep their decision until their review date: {}",
                        retired.view.id,
                        reason_suffix(why.as_deref()),
                        retired.view.describe()
                    ),
                )]
            },
        )
        .await?,
    )?;
    state.chain(&retired.held).await;
    Ok(Json(retired.value.view))
}

/// `POST /api/v1/triage-rules/{id}/revoke`: withdraws an active or retired rule — it settles nothing new, and
/// every issue still carrying its decision goes back under review now, each with a `review` entry naming the
/// rule. 409 `issue-changed-meanwhile` when a scan or a person wrote one of them meanwhile: nothing is revoked.
pub(in crate::routes) async fn revoke(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path(raw): Path<segment::Id>,
    OptionalBody(body): OptionalBody<EndTriageRuleRequest>,
) -> ApiResult<Json<TriageRuleView>> {
    let why = rules::bounded_reason(body.and_then(|b| b.reason).as_deref())?;
    let now = state.clock.now();
    let allowance = caller.allowance(&state).await?;
    let rule = changeable(&state, &raw, &allowance).await?;
    if !matches!(
        rule.view.known_state(),
        Some(TriageRuleState::Active | TriageRuleState::Retired)
    ) {
        return Err(RuleRefusal::State(format!(
            "Only an active or a retired rule can be revoked: this one is {}.",
            rule.view.state
        ))
        .into());
    }
    let comment = format!(
        "Standing rule {} revoked{}",
        rule.view.id,
        reason_suffix(why.as_deref())
    );
    let ending = Ending {
        state: TriageRuleState::Revoked,
        actor: Some(&caller.account.username),
        at: now,
        reason: why.as_deref(),
    };
    let audit = |revoked: &Rule, returned: usize| {
        vec![caller.record(
            AuditOperation::TriageRuleRevoked,
            revoked.view.id.to_string(),
            format!(
                "Standing triage rule {} revoked{}; {returned} issue{} back under review: {}",
                revoked.view.id,
                reason_suffix(why.as_deref()),
                if returned == 1 { "" } else { "s" },
                revoked.view.describe()
            ),
        )]
    };
    let revoked = match store::revoke(&state.db, &rule, ending, &comment, audit).await? {
        Gesture::Done(done) => done,
        Gesture::ChangedMeanwhile => return Err(RuleRefusal::ChangedMeanwhile.into()),
        Gesture::IssueChangedMeanwhile => return Err(RuleRefusal::IssueChangedMeanwhile.into()),
    };
    state.chain(&revoked.held).await;
    Ok(Json(revoked.value.0.view))
}

// ------------------------------------------------------------------ scope

/// A rule the caller may read: one whose scope it sees. 404 otherwise, and for an absent one.
async fn readable(state: &AppState, raw: &str, allowance: &Allowance) -> ApiResult<Rule> {
    let id = query_param::path_id(raw)?;
    let rule = store::find(&state.db, id)
        .await?
        .ok_or_else(RuleRefusal::not_found)?;
    if !sees_scope(state, &rule.view, allowance, &mut HashMap::new()).await? {
        return Err(RuleRefusal::not_found().into());
    }
    Ok(rule)
}

/// A rule the caller may change: one whose scope it sees whole — the repository, or every target filed in the
/// project now. A gesture on a rule decides on each of them.
async fn changeable(state: &AppState, raw: &str, allowance: &Allowance) -> ApiResult<Rule> {
    let id = query_param::path_id(raw)?;
    let rule = store::find(&state.db, id)
        .await?
        .ok_or_else(RuleRefusal::not_found)?;
    if !sees_whole_scope(state, &rule.view, allowance).await? {
        return Err(RuleRefusal::not_found().into());
    }
    Ok(rule)
}

/// The tree's rule for a project (`SolutionQueryService.visibleProject`): seen when the caller sees everything,
/// holds the project granted as such, or sees one target filed in it.
async fn sees_scope(
    state: &AppState,
    rule: &TriageRuleView,
    allowance: &Allowance,
    seen_projects: &mut HashMap<i64, bool>,
) -> ApiResult<bool> {
    if allowance.visibility == Visibility::Everything {
        return Ok(true);
    }
    match rule.scope() {
        Some(RuleScope::Repository(id)) => Ok(allowance
            .visibility
            .permits(ScanTarget::Repository(RepositoryId(id)))),
        Some(RuleScope::Project(id)) => {
            if let Some(seen) = seen_projects.get(&id) {
                return Ok(*seen);
            }
            let seen = allowance.granted_projects.contains(&id)
                || project_targets(state, id)
                    .await?
                    .into_iter()
                    .any(|target| allowance.visibility.permits(target));
            seen_projects.insert(id, seen);
            Ok(seen)
        }
        None => Ok(false),
    }
}

async fn sees_whole_scope(
    state: &AppState,
    rule: &TriageRuleView,
    allowance: &Allowance,
) -> ApiResult<bool> {
    if allowance.visibility == Visibility::Everything {
        return Ok(true);
    }
    match rule.scope() {
        Some(RuleScope::Repository(id)) => Ok(allowance
            .visibility
            .permits(ScanTarget::Repository(RepositoryId(id)))),
        Some(RuleScope::Project(id)) => match require_whole_project(state, allowance, id).await {
            Ok(_) => Ok(true),
            Err(error) if error.status == StatusCode::NOT_FOUND => Ok(false),
            Err(error) => Err(error),
        },
        None => Ok(false),
    }
}

/// Whether the caller sees every target a rule's count covers — what the exceptions register lists a rule by:
/// a count over a project seen in part would tell a restricted reader how many settled exceptions sit on the
/// targets hidden from it.
pub(in crate::routes) async fn sees_whole(
    state: &AppState,
    rule: &TriageRuleView,
    allowance: &Allowance,
) -> ApiResult<bool> {
    sees_whole_scope(state, rule, allowance).await
}

/// The scope a proposal names: existing, and seen whole — "Repository not found." or "Project not found."
/// otherwise, absent and hidden alike.
async fn require_scope(state: &AppState, scope: RuleScope, allowance: &Allowance) -> ApiResult<()> {
    match scope {
        RuleScope::Repository(id) => {
            let visible = allowance
                .visibility
                .permits(ScanTarget::Repository(RepositoryId(id)));
            if !visible
                || !vectispire_storage::api_inventory::repository_exists(
                    &state.db,
                    RepositoryId(id),
                )
                .await?
            {
                return Err(ApiError::not_found("Repository not found."));
            }
            Ok(())
        }
        RuleScope::Project(id) => require_whole_project(state, allowance, id).await.map(drop),
    }
}

async fn project_targets(state: &AppState, project: i64) -> ApiResult<Vec<ScanTarget>> {
    let (repositories, containers) =
        vectispire_storage::report_plugins::project_targets(&state.db, project).await?;
    Ok(repositories
        .into_iter()
        .map(|id| ScanTarget::Repository(RepositoryId(id)))
        .chain(
            containers
                .into_iter()
                .map(|id| ScanTarget::Container(ContainerId(id))),
        )
        .collect())
}

/// The targets the preview reads: the rule's repository, or the project's targets the caller sees now.
async fn visible_targets_of(
    state: &AppState,
    rule: &TriageRuleView,
    visibility: &Visibility,
) -> ApiResult<Vec<ScanTarget>> {
    let targets = match rule.scope() {
        Some(RuleScope::Repository(id)) => vec![ScanTarget::Repository(RepositoryId(id))],
        Some(RuleScope::Project(id)) => project_targets(state, id).await?,
        None => Vec::new(),
    };
    Ok(targets
        .into_iter()
        .filter(|target| visibility.permits(*target))
        .collect())
}

// ------------------------------------------------------------------ rules of the gestures

fn require_state(
    rule: &Rule,
    expected: TriageRuleState,
    sentence: &str,
) -> Result<(), RuleRefusal> {
    if rule.view.state.is(expected) {
        Ok(())
    } else {
        Err(RuleRefusal::state(sentence, &rule.view.state))
    }
}

/// By id when the row has one, by name otherwise — trimmed and case-folded, as Java compares them.
fn is_proposer<R: crate::auth::Requirement>(rule: &Rule, caller: &Caller<R>) -> bool {
    if rule.proposed_by_id == Some(caller.account.id) {
        return true;
    }
    vectispire_kernel::text::java_equals_ignore_case(
        vectispire_kernel::text::java_trim(&rule.view.proposed_by),
        vectispire_kernel::text::java_trim(&caller.account.username),
    )
}

/// The role the rule's proposer holds now, for the champion's scope: by the account the row names, and by
/// name for a row older than that column — as a triage request's requester is read. `None`: no such account.
pub(in crate::routes) async fn proposer_role(
    state: &AppState,
    rule: &Rule,
) -> ApiResult<Option<vectispire_domain::role::Role>> {
    Ok(match rule.proposed_by_id {
        Some(id) => vectispire_storage::triage::role_of(&state.db, id).await?,
        None => {
            let name = rule.view.proposed_by.as_str();
            vectispire_storage::triage::requester_roles(&state.db, &[name])
                .await?
                .remove(name)
                .flatten()
        }
    })
}

/// The champion's scope (`four_eyes_champion_approves`), as a triage approval asks it: a rule is an exception
/// standing for every issue it will settle, so two champions approving each other's rules would be the same
/// peer approval by another door. The proposer's role is read only for an approver the scope can hold back.
async fn require_within_scope(
    state: &AppState,
    rule: &Rule,
    caller: &Caller<Writer>,
) -> ApiResult<()> {
    let scope = vectispire_storage::triage::four_eyes(&state.db)
        .await?
        .champion_approves;
    if scope.endorses(caller.account.role) {
        return Err(RuleRefusal::RuleReservedToSeniors.into());
    }
    if scope.admits(caller.account.role, None) {
        return Ok(());
    }
    let role = proposer_role(state, rule).await?;
    if scope.admits(caller.account.role, role) {
        return Ok(());
    }
    Err(RuleRefusal::ApproverOutOfScope {
        requester: rule.view.proposed_by.clone(),
        known: role.is_some(),
    }
    .into())
}

/// `ApproverIndependence`, **asked both ways**: did either hold the other's account in their hands within the
/// window? An approver the proposer administered is refused, and so is an approver who created the
/// proposer's account or reset its password — the administrator who proposes under a developer's account and
/// approves under their own is one person. Under four-eyes for every rule; whatever the setting for a secret
/// one, which nobody activates alone.
async fn require_independent(
    state: &AppState,
    rule: &Rule,
    caller: &Caller<Writer>,
    now: vectispire_kernel::instant::Instant,
) -> ApiResult<()> {
    let Some(proposer) = rule.proposed_by_id else {
        return Ok(());
    };
    let four_eyes = vectispire_storage::triage::four_eyes(&state.db).await?;
    let secret = rule.view.is_secret();
    if !four_eyes.required && !secret {
        return Ok(());
    }
    if four_eyes.independence_days <= 0 {
        return Ok(());
    }
    let since = now - vectispire_kernel::instant::Duration::days(four_eyes.independence_days);
    if let Some(gesture) =
        store::administered(&state.db, proposer, caller.account.id, since).await?
    {
        return Err(RuleRefusal::NotIndependent {
            requester: rule.view.proposed_by.clone(),
            gesture,
            window_days: four_eyes.independence_days,
        }
        .into());
    }
    if let Some(gesture) =
        store::administered(&state.db, caller.account.id, proposer, since).await?
    {
        return Err(RuleRefusal::AdministeredTheProposer {
            requester: rule.view.proposed_by.clone(),
            gesture,
            window_days: four_eyes.independence_days,
        }
        .into());
    }
    Ok(())
}

/// A gesture's write, in its own words when somebody else's gesture on the rule committed first: the rule's
/// revision refuses the second writer rather than letting it win.
fn done<T>(gesture: Gesture<T>) -> Result<T, RuleRefusal> {
    match gesture {
        Gesture::Done(rule) => Ok(rule),
        Gesture::ChangedMeanwhile | Gesture::IssueChangedMeanwhile => {
            Err(RuleRefusal::ChangedMeanwhile)
        }
    }
}
