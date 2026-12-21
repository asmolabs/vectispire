//! Standing triage rules (decision 0050), as the application layer: Java's `TriageRuleService`. The reads and
//! the writes of each gesture, in order, around the decisions the domain takes
//! (`vectispire_domain::triage_rules::gestures`) — no request, no extractor, so a gesture is called and
//! tested without HTTP (A-3). The routes (`routes::triage_rules`) parse, call one function here, and answer.
//!
//! **A rule is approved like the decision it repeats** (§3). Under four-eyes, a rule proposed by somebody who
//! cannot approve waits for an approver who sees its scope — never the proposer, never an account the proposer
//! administered within the independence window. **A `secret` rule always takes two people**, whatever the
//! setting (§5), and its two people must be independent both ways.
//!
//! **The scope is authorized, not the role**: a rule over a repository is the caller's when the repository
//! is visible; a rule over a project is read by a caller who sees the project, and changed only by one who
//! sees **every** target filed in it — a gesture on it decides issues on each of them. A rule whose scope the
//! caller may not see does not exist for them: 404, "Triage rule not found.", the words of an absent one,
//! never 403. **Every function here that reaches a rule takes the caller's [`Allowance`]**: there is no way
//! to a rule that does not pass it (A-6).
//!
//! **A rule is named by its path segment as it was sent** (`raw`), read where the handlers always read it:
//! after the role's refusal, so an account that may not approve is told so whatever it put in the path.
//!
//! **Writes, then the audit entry is chained**: the entry is held in the gesture's transaction and chained
//! after it commits, so it never records what rolled back.

use crate::auth::Actor;
use crate::error::{ApiError, ApiResult};
use crate::project_scope::{self, require_whole_project};
use crate::state::AppState;
use axum::http::StatusCode;
use std::collections::HashMap;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::query_param;
use vectispire_domain::role::Role;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::triage_rules::gestures::{self, Person, ScopeAnswer, sentence};
use vectispire_domain::triage_rules::{
    self as rules, InvalidRule, MAX_MATCHES, ProposeTriageRuleRequest, ProposeTriageRuleRequestExt,
    RuleRefusal, RuleScope, TriageRuleMatches, TriageRuleState, TriageRuleView, TriageRuleViewExt,
};
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::RepositoryId;
use vectispire_kernel::instant::Instant;
use vectispire_storage::triage_rules::{self as store, Ending, Gesture, Proposed, Reader, Rule};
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

fn person(actor: &Actor) -> Person<'_> {
    Person {
        id: actor.id,
        username: &actor.username,
        role: actor.role,
    }
}

// ------------------------------------------------------------------ reads

/// The rules whose scope the caller sees — a repository it sees, or a project the solutions tree shows it —
/// newest first, in one state or all of them. Narrowed in the statement (`store::seen`).
pub(crate) async fn list(
    state: &AppState,
    allowance: &Allowance,
    wanted: Option<TriageRuleState>,
) -> ApiResult<Vec<TriageRuleView>> {
    let reader = Reader {
        visibility: &allowance.visibility,
        granted_projects: &allowance.granted_projects,
    };
    Ok(store::seen(&state.db, wanted, reader)
        .await?
        .into_iter()
        .map(|rule| rule.view)
        .collect())
}

/// One rule — 404 for an absent one and one whose scope is hidden alike.
pub(crate) async fn get_one(
    state: &AppState,
    allowance: &Allowance,
    raw: &str,
) -> ApiResult<TriageRuleView> {
    Ok(readable(state, raw, allowance).await?.view)
}

/// The open issues under review the rule would have matched, within what the caller sees, at most
/// [`MAX_MATCHES`] by id (`truncated` says there are more). A list to read: the rule never applies to an
/// issue that already exists, and settling these is a person's bulk triage.
pub(crate) async fn matches(
    state: &AppState,
    allowance: &Allowance,
    raw: &str,
) -> ApiResult<TriageRuleMatches> {
    let rule = readable(state, raw, allowance).await?.view;
    let Some(matching) = rule.matching() else {
        return Ok(TriageRuleMatches {
            rule_id: rule.id,
            issues: Vec::new(),
            truncated: false,
        });
    };
    let mut found = Vec::new();
    let mut truncated = false;
    'targets: for target in visible_targets_of(state, &rule, &allowance.visibility).await? {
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
    Ok(TriageRuleMatches {
        rule_id: rule.id,
        issues: found,
        truncated,
    })
}

// ------------------------------------------------------------------ gestures

/// Proposes a rule: always waiting for a second person (lot I §4). 400 for anything the rule may not say;
/// 404 for a scope that does not exist or that the caller does not see whole.
pub(crate) async fn propose(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    request: &ProposeTriageRuleRequest,
) -> ApiResult<TriageRuleView> {
    let now = state.clock.now();
    let terms = rules::validate(&request.proposal(), now)?;
    let scope = request.scope()?;
    require_scope(state, scope, allowance).await?;

    let saved = store::insert(
        &state.db,
        &Proposed {
            terms: &terms,
            scope,
            proposed_by: &actor.username,
            proposed_by_id: actor.id,
            at: now,
        },
        |saved| {
            vec![actor.record(
                AuditOperation::TriageRuleProposed,
                saved.view.id.to_string(),
                sentence::proposed(&saved.view),
            )]
        },
    )
    .await?;
    state.chain(&saved.held).await;
    Ok(saved.value.view)
}

/// Grants a waiting rule as proposed — active from now on. The refusals, in the order they are answered: a
/// role that does not approve triage (403, before anything is read); a rule absent or not seen whole (404);
/// one that does not wait (409); its proposer (400); the champion's scope (409, `approver-out-of-scope`); an
/// approver not independent of the proposer, either way (409, `approver-not-independent`); a review date
/// already past (409).
pub(crate) async fn approve(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    raw: &str,
) -> ApiResult<TriageRuleView> {
    let approver = person(actor);
    gestures::require_approver_role(approver.role)?;
    let now = state.clock.now();
    let rule = changeable(state, raw, allowance).await?;
    gestures::require_approvable(&rule.view, rule.proposed_by_id, &approver)?;
    require_within_scope(state, &rule, approver.role).await?;
    require_independent(state, &rule, approver.id, now).await?;
    gestures::require_not_lapsed(&rule.view, now)?;
    let approved = done(
        store::activate(&state.db, &rule, &actor.username, now, |approved| {
            vec![actor.record(
                AuditOperation::TriageRuleApproved,
                approved.view.id.to_string(),
                sentence::approved(&approved.view),
            )]
        })
        .await?,
    )?;
    state.chain(&approved.held).await;
    Ok(approved.value.view)
}

/// Turns a waiting rule down — by an approver, or by its proposer withdrawing it (403 for anybody else). It
/// never applied to anything.
pub(crate) async fn refuse(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    raw: &str,
    why: Option<&str>,
) -> ApiResult<TriageRuleView> {
    let now = state.clock.now();
    let rule = changeable(state, raw, allowance).await?;
    gestures::require_refusable(&rule.view, rule.proposed_by_id, &person(actor))?;
    let refused = done(
        store::end(
            &state.db,
            &rule,
            Ending {
                state: TriageRuleState::Refused,
                actor: Some(&actor.username),
                at: now,
                reason: why,
            },
            |refused| {
                vec![actor.record(
                    AuditOperation::TriageRuleRefused,
                    refused.view.id.to_string(),
                    sentence::refused(&refused.view, why),
                )]
            },
        )
        .await?,
    )?;
    state.chain(&refused.held).await;
    Ok(refused.value.view)
}

/// Stops an active rule — it settles nothing new, and the issues it settled keep their decision until their
/// own review date, the rule's, which each took.
pub(crate) async fn retire(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    raw: &str,
    why: Option<&str>,
) -> ApiResult<TriageRuleView> {
    let now = state.clock.now();
    let rule = changeable(state, raw, allowance).await?;
    gestures::require_retirable(&rule.view)?;
    let retired = done(
        store::end(
            &state.db,
            &rule,
            Ending {
                state: TriageRuleState::Retired,
                actor: Some(&actor.username),
                at: now,
                reason: why,
            },
            |retired| {
                vec![actor.record(
                    AuditOperation::TriageRuleRetired,
                    retired.view.id.to_string(),
                    sentence::retired(&retired.view, why),
                )]
            },
        )
        .await?,
    )?;
    state.chain(&retired.held).await;
    Ok(retired.value.view)
}

/// Withdraws an active or retired rule — it settles nothing new, and every issue still carrying its decision
/// goes back under review now, each with a `review` entry naming the rule. 409 `issue-changed-meanwhile` when
/// a scan or a person wrote one of them meanwhile: nothing is revoked.
pub(crate) async fn revoke(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    raw: &str,
    why: Option<&str>,
) -> ApiResult<TriageRuleView> {
    let now = state.clock.now();
    let rule = changeable(state, raw, allowance).await?;
    gestures::require_revocable(&rule.view)?;
    let comment = gestures::revocation_comment(rule.view.id, why);
    let ending = Ending {
        state: TriageRuleState::Revoked,
        actor: Some(&actor.username),
        at: now,
        reason: why,
    };
    let audit = |revoked: &Rule, returned: usize| {
        vec![actor.record(
            AuditOperation::TriageRuleRevoked,
            revoked.view.id.to_string(),
            sentence::revoked(&revoked.view, why, returned),
        )]
    };
    let revoked = match store::revoke(&state.db, &rule, ending, &comment, audit).await? {
        Gesture::Done(done) => done,
        Gesture::ChangedMeanwhile => return Err(RuleRefusal::ChangedMeanwhile.into()),
        Gesture::IssueChangedMeanwhile => return Err(RuleRefusal::IssueChangedMeanwhile.into()),
    };
    state.chain(&revoked.held).await;
    Ok(revoked.value.0.view)
}

// ------------------------------------------------------------------ scope

/// A rule the caller may read: one whose scope it sees. 404 otherwise, and for an absent one.
async fn readable(state: &AppState, raw: &str, allowance: &Allowance) -> ApiResult<Rule> {
    let id = query_param::path_id(raw)?;
    let rule = store::find(&state.db, id)
        .await?
        .ok_or_else(RuleRefusal::not_found)?;
    if !sees_scope(state, &rule.view, allowance).await? {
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
    if !sees_whole(state, &rule.view, allowance).await? {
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
) -> ApiResult<bool> {
    if allowance.visibility == Visibility::Everything {
        return Ok(true);
    }
    match rule.scope() {
        Some(RuleScope::Repository(id)) => Ok(allowance
            .visibility
            .permits(ScanTarget::Repository(RepositoryId(id)))),
        Some(RuleScope::Project(id)) => Ok(allowance.granted_projects.contains(&id)
            || project_scope::targets(state, id)
                .await?
                .into_iter()
                .any(|target| allowance.visibility.permits(target))),
        None => Ok(false),
    }
}

/// Whether the caller sees every target a rule covers — what a gesture asks, and what the exceptions register
/// lists a rule by: a count over a project seen in part would tell a restricted reader how many settled
/// exceptions sit on the targets hidden from it.
pub(crate) async fn sees_whole(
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

/// The rules in one of `states` whose scope the caller sees whole, newest first, each project asked once.
pub(crate) async fn seen_whole_in(
    state: &AppState,
    allowance: &Allowance,
    states: &[TriageRuleState],
) -> ApiResult<Vec<Rule>> {
    let mut projects: HashMap<i64, bool> = HashMap::new();
    let mut seen = Vec::new();
    for rule in store::in_states(&state.db, states).await? {
        let whole = match rule.view.scope() {
            Some(RuleScope::Project(id)) if allowance.visibility != Visibility::Everything => {
                if let Some(known) = projects.get(&id) {
                    *known
                } else {
                    let whole = sees_whole(state, &rule.view, allowance).await?;
                    projects.insert(id, whole);
                    whole
                }
            }
            _ => sees_whole(state, &rule.view, allowance).await?,
        };
        if whole {
            seen.push(rule);
        }
    }
    Ok(seen)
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

/// The targets the preview reads: the rule's repository, or the project's targets the caller sees now.
async fn visible_targets_of(
    state: &AppState,
    rule: &TriageRuleView,
    visibility: &Visibility,
) -> ApiResult<Vec<ScanTarget>> {
    let targets = match rule.scope() {
        Some(RuleScope::Repository(id)) => vec![ScanTarget::Repository(RepositoryId(id))],
        Some(RuleScope::Project(id)) => project_scope::targets(state, id).await?,
        None => Vec::new(),
    };
    Ok(targets
        .into_iter()
        .filter(|target| visibility.permits(*target))
        .collect())
}

// ------------------------------------------------------------------ what an approval reads

/// The role the rule's proposer holds now, for the champion's scope: by the account the row names, and by
/// name for a row older than that column — as a triage request's requester is read. `None`: no such account.
pub(crate) async fn proposer_role(state: &AppState, rule: &Rule) -> ApiResult<Option<Role>> {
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

/// The champion's scope, the proposer's role read only for an approver the scope can hold back.
async fn require_within_scope(state: &AppState, rule: &Rule, approver: Role) -> ApiResult<()> {
    let scope = vectispire_storage::triage::four_eyes(&state.db)
        .await?
        .champion_approves;
    match gestures::scope_of_approver(scope, approver)? {
        ScopeAnswer::Admitted => Ok(()),
        ScopeAnswer::AsksTheProposersRole => {
            let role = proposer_role(state, rule).await?;
            Ok(gestures::require_within_scope(
                scope, approver, &rule.view, role,
            )?)
        }
    }
}

/// The approver's independence, asked both ways — nothing is read for a rule whose row names no proposing
/// account, nor where the setting asks for none.
async fn require_independent(
    state: &AppState,
    rule: &Rule,
    approver: i64,
    now: Instant,
) -> ApiResult<()> {
    let Some(proposer) = rule.proposed_by_id else {
        return Ok(());
    };
    let four_eyes = vectispire_storage::triage::four_eyes(&state.db).await?;
    let Some(since) = gestures::independence_since(four_eyes, &rule.view, now) else {
        return Ok(());
    };
    let window = four_eyes.independence_days;
    // One read then the other, the second only when the first found nothing: as the refusal is worded.
    let by_proposer = store::administered(&state.db, proposer, approver, since).await?;
    gestures::require_independent(&rule.view, window, by_proposer, None)?;
    let by_approver = store::administered(&state.db, approver, proposer, since).await?;
    Ok(gestures::require_independent(
        &rule.view,
        window,
        None,
        by_approver,
    )?)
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
