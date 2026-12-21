//! `/api/v1/api-keys` — the integration keys' administration screen, administrators only. **A screen's
//! routes**: camelCase, `ListWindow` paging, 201 on an issue; the rules, the refusals and the audit
//! sentences are Java's (`ApiKeyAdministrationService`, `ApiKeys`).
//!
//! **A key acts for the account that issued it** (decision 0024): its role, its visibility narrowed by
//! the key's restriction, and nothing once the account is deactivated. **Its secret is shown once**, in
//! the answer to its issue; only its Argon2id hash and its prefix are stored.
//!
//! **An agent's key is not this screen's**: it is created with its agent, belongs to it, and is revoked
//! with it by the agents' administration. It is not listed here, and revoking one here is a 404.

use crate::auth::{Administrator, Caller};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, Params};
use crate::routes::accounts::ListQuery;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use std::collections::BTreeSet;
use vectispire_domain::account_admin;
use vectispire_domain::api_key_admin::{
    ApiKeySummary, IssuedKey, KeyIssue, KeyRequest, KeyRequestError, KeyTargetOption, KeyTargets,
    target_label,
};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::target::{ScanTarget, TargetKind};
use vectispire_domain::target_names::TargetNames;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;
use vectispire_storage::api_key_admin::{self as store, AdministeredKey, NewKey};
use vectispire_storage::{grants as grant_store, targets, visibility};

impl From<KeyRequestError> for ApiError {
    fn from(error: KeyRequestError) -> Self {
        Self::bad_request(error.to_string())
    }
}

fn not_found() -> ApiError {
    ApiError::not_found("Key not found.")
}

fn summary(key: &AdministeredKey, names: &TargetNames, now: Instant) -> ApiKeySummary {
    let target_label = match (&key.target_kind, key.target_id) {
        (Some(kind), Some(id)) => {
            let found = match kind.known() {
                Some(TargetKind::Repository) => names.repositories.get(&id),
                Some(TargetKind::Container) => names.containers.get(&id),
                None => None,
            };
            Some(target_label(kind.as_str(), id, found.map(String::as_str)))
        }
        _ => None,
    };
    ApiKeySummary {
        id: key.id,
        name: key.name.clone(),
        prefix: key.prefix.clone(),
        scopes: if key.scopes.is_empty() {
            Vec::new()
        } else {
            key.scopes.split(',').map(Lenient::read).collect()
        },
        target_kind: key.target_kind.clone(),
        target_id: key.target_id,
        target_label,
        owner: key.owner.as_ref().map(|owner| owner.username.clone()),
        created_at: key.created_at,
        last_used_at: key.last_used_at,
        expires_at: key.expires_at,
        expired: key.expires_at.is_some_and(|expiry| expiry <= now),
    }
}

/// The names of the targets these keys are restricted to — and of no other.
async fn names_for(state: &AppState, keys: &[AdministeredKey]) -> ApiResult<TargetNames> {
    let restricted: BTreeSet<ScanTarget> = keys
        .iter()
        .filter_map(AdministeredKey::restricted_to)
        .collect();
    Ok(targets::names_of(&state.db, &restricted).await?)
}

/// `GET /api/v1/api-keys`: the integration keys, newest first, all of them or one page — never a hash.
/// Paged by the statement once the agents' keys are left out, and only the page's targets named.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<ApiKeySummary>>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    let page = store::integration_keys(&state.db, window).await?;
    let names = names_for(&state, &page).await?;
    let now = state.clock.now();
    Ok(Json(
        page.iter().map(|key| summary(key, &names, now)).collect(),
    ))
}

/// `POST /api/v1/api-keys`: a key acting for the caller — **the only answer that carries its secret**.
pub(in crate::routes) async fn issue(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Body(body): Body<KeyRequest>,
) -> ApiResult<(StatusCode, Json<IssuedKey>)> {
    let request = KeyIssue::try_from(&body)?;
    if let Some(target) = request.restriction {
        // Not a hole otherwise — the account's visibility is intersected with the restriction at each
        // use — but a key restricted to nothing its account can reach would pass and then list nothing.
        // Absent and hidden get one answer, or issuing a key would probe which ids exist.
        let seen = visibility::allowance(&state.db, caller.account.id, caller.account.role)
            .await?
            .visibility
            .permits(target);
        let (kind, id) = match target {
            ScanTarget::Repository(id) => (TargetKind::Repository, id.0),
            ScanTarget::Container(id) => (TargetKind::Container, id.0),
        };
        if !(seen && grant_store::exists(&state.db, target.into()).await?) {
            return Err(KeyRequestError::NoSuchTarget { kind, id }.into());
        }
    }
    let issued = vectispire_crypto::issue_api_key().map_err(|e| ApiError::internal(&e))?;
    let hash = state.hash_password(issued.key.clone()).await?;
    let now = state.clock.now();
    let id = uuid::Uuid::new_v4();
    let scopes = request.stored_scopes();
    let record = caller.record(
        AuditOperation::ApiKeyCreated,
        id.to_string(),
        format!("API key issued: {} ({scopes})", request.name),
    );
    let held = store::insert(
        &state.db,
        &NewKey {
            id,
            name: &request.name,
            hash: &hash,
            prefix: &issued.prefix,
            scopes: &scopes,
            owner: caller.account.id,
            restriction: request.restriction,
            expires_at: request.lifetime.map(|lifetime| now + lifetime),
        },
        now,
        &[record],
    )
    .await?;
    state.chain(&held).await;
    let key = store::find(&state.db, id).await?.ok_or_else(not_found)?;
    let names = names_for(&state, std::slice::from_ref(&key)).await?;
    Ok((
        StatusCode::CREATED,
        Json(IssuedKey {
            key: summary(&key, &names, now),
            secret: issued.key,
        }),
    ))
}

/// `DELETE /api/v1/api-keys/{id}`: the row goes. **A governor's key is administered by a governor**, as
/// its account is: an administrator could otherwise stop the pipeline of the role that lifts the rules.
pub(in crate::routes) async fn revoke(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Uuid>,
) -> ApiResult<StatusCode> {
    let id = uuid::Uuid::parse_str(&raw).map_err(|_| {
        ApiError::bad_request(format!(
            "Invalid key id: \"{}\".",
            raw.chars().take(40).collect::<String>()
        ))
    })?;
    let key = store::find(&state.db, id)
        .await?
        .filter(|key| !key.is_agents())
        .ok_or_else(not_found)?;
    // **A governor's key is administered by a governor**, as its account is: an administrator who could
    // not reset a governor's password could otherwise still revoke the key the governor's pipeline signs
    // in with — a denial of the role that lifts the rules, one request away (Java's audit of 10 October 2026).
    if let Some(owner) = &key.owner {
        account_admin::refuse_governor_administration(caller.account.role, Some(owner.role), None)?;
    }
    let record = caller.record(
        AuditOperation::ApiKeyDeleted,
        id.to_string(),
        format!("API key revoked: {}", key.name),
    );
    let Some(held) = store::delete(&state.db, id, &[record], state.clock.now()).await? else {
        return Err(not_found());
    };
    state.access.verified_keys.forget(&id.to_string());
    state.chain(&held).await;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/v1/api-keys/targets`: what a key may be restricted to, named, in the order the targets
/// were created.
pub(in crate::routes) async fn restriction_targets(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
) -> ApiResult<Json<KeyTargets>> {
    let names = targets::names(&state.db).await?;
    let options = |named: &std::collections::HashMap<i64, String>| {
        let mut options: Vec<KeyTargetOption> = named
            .iter()
            .map(|(id, label)| KeyTargetOption {
                id: *id,
                label: label.clone(),
            })
            .collect();
        options.sort_by_key(|option| option.id);
        options
    };
    Ok(Json(KeyTargets {
        repositories: options(&names.repositories),
        containers: options(&names.containers),
    }))
}
