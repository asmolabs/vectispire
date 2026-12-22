//! The published security badge — what `routes::badges` calls (Java's `ScorecardBadgeService`): the grade a
//! published token reads, and a repository's badge read, published and revoked.
//!
//! **Two readers, two allowances.** The anonymous reader's whole allowance is the published token — the one
//! repository it names. The screen's three gestures take the caller's [`Allowance`]: publishing says that the
//! repository's posture may be read by anyone holding the link, so it is a decision a person with the
//! repository in sight makes — audited once per decision, not once per click.

use crate::auth::Actor;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::license_policy;
use vectispire_domain::scorecard::BadgeStateExt;
use vectispire_domain::scorecard::{self, BadgeState, Counts, SecurityGrade};
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::ids::RepositoryId;
use vectispire_storage::scorecard as store;
use vectispire_storage::visibility::Allowance;

/// The grade the badge under `token` shows: an unknown token and a revoked one are the same 404, since
/// telling them apart would say a repository once had a badge. `None`: the repository vanished between the
/// token's lookup and now.
pub(crate) async fn published(state: &AppState, token: &str) -> ApiResult<Option<SecurityGrade>> {
    let Some(repository) = store::repository_with_badge(&state.db, token).await? else {
        return Err(ApiError::not_found("No badge under this token."));
    };
    grade(state, repository).await
}

/// The repository's grade, its own card's: `None` when the repository vanished between the token's
/// lookup and now. The published token is the reader's whole allowance — the one repository it names.
async fn grade(state: &AppState, repository: i64) -> ApiResult<Option<SecurityGrade>> {
    if store::badge_token(&state.db, repository).await?.is_none() {
        return Ok(None);
    }
    if !store::has_completed_scan(&state.db, repository).await? {
        // No data, whatever is open: decided before any score exists.
        return Ok(Some(SecurityGrade::NoData));
    }
    let rows = store::grading_rows(&state.db, repository).await?;
    let read = store::licence_rows(&state.db, repository).await?;
    let (licences, unreadable) =
        license_policy::licences(&read.scans, &read.components, &read.findings);
    for sbom in unreadable {
        tracing::warn!(
            scan = sbom.scan_id,
            "SBOM unreadable, its licences are missing from the inventory"
        );
    }
    let policy = store::license_policy(&state.db).await?;
    let counts = Counts::of(&rows, license_policy::violations(&policy, &licences));
    Ok(Some(scorecard::repository_grade(true, counts)))
}

/// The repository's badge as it stands.
pub(crate) async fn state_of(
    state: &AppState,
    allowance: &Allowance,
    id: i64,
) -> ApiResult<BadgeState> {
    visible(allowance, id)?;
    Ok(BadgeState::of(token_of(state, id).await?))
}

/// Publishes, or answers the badge already published — the same token, so a README already carrying it keeps
/// working. Rotation is a revoke and a publish, two deliberate acts.
pub(crate) async fn publish(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    id: i64,
) -> ApiResult<BadgeState> {
    visible(allowance, id)?;
    if let Some(token) = token_of(state, id).await? {
        return Ok(BadgeState::of(Some(token)));
    }
    let raw = vectispire_crypto::random_bytes(32).map_err(|e| ApiError::internal(&e))?;
    let token = URL_SAFE_NO_PAD.encode(raw);
    if store::set_badge_token(&state.db, id, Some(&token)).await? {
        state
            .audit(actor.record(
                AuditOperation::BadgePublished,
                format!("repository:{id}:badge"),
                format!(
                    "Security badge published for repository {id}: its grade is now readable by anyone holding the badge URL."
                ),
            ))
            .await;
        return Ok(BadgeState::of(Some(token)));
    }
    // Somebody published first, or the repository went: the badge as it stands.
    Ok(BadgeState::of(token_of(state, id).await?))
}

/// Revokes: every README carrying the old URL answers 404.
pub(crate) async fn revoke(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    id: i64,
) -> ApiResult<BadgeState> {
    visible(allowance, id)?;
    token_of(state, id).await?;
    if store::set_badge_token(&state.db, id, None).await? {
        state
            .audit(actor.record(
                AuditOperation::BadgePublished,
                format!("repository:{id}:badge"),
                format!("Security badge revoked for repository {id}."),
            ))
            .await;
    }
    Ok(BadgeState::of(None))
}

/// The allowance first, then the row: a hidden repository is refused as a hidden target before
/// anything is read, so no lookup tells it from one the reader may see.
fn visible(allowance: &Allowance, id: i64) -> ApiResult<()> {
    allowance
        .visibility
        .require(ScanTarget::Repository(RepositoryId(id)))?;
    Ok(())
}

/// The published token, the repository refused as absent when it does not exist.
async fn token_of(state: &AppState, id: i64) -> ApiResult<Option<String>> {
    store::badge_token(&state.db, id)
        .await?
        .ok_or_else(|| ApiError::not_found("Repository not found."))
}
