//! `/api/v1/account-requests` — the account changes waiting for a second administrator under four-eyes:
//! listed, approved, rejected. Administrators only. **A screen's routes**: camelCase, `ListWindow` paging;
//! the rules, the refusals, their problem codes and the audit sentences are Java's
//! (`AccountRequestService`, `ApproverIndependence`).
//!
//! The approval applies the change as the approver, judged again on the account as it now stands, and
//! records both administrators as having administered it — in the transaction that decides the request
//! ([`vectispire_storage::account_requests::approve`]). The audit entries follow the commit.

use crate::auth::{Administrator, Caller};
use crate::error::{ApiError, ApiResult};
use crate::extract::Params;
use crate::routes::accounts::{ListQuery, account_records, path_id};
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use vectispire_domain::account_admin::AccountSummary;
use vectispire_domain::account_admin::AccountSummaryExt;
use vectispire_domain::account_requests::{
    AccountRequestListing, DecisionRefusal, FilingRefusal, sentences,
};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::problem::ProblemCode;
use vectispire_storage::account_requests::{self as store, Administrator as Person, Written};
use vectispire_storage::{accounts, triage as four_eyes_store};

/// A refusal that names a gesture and a window carries them as members, so a screen words it without
/// parsing the sentence.
fn with_window(
    mut error: ApiError,
    gesture: vectispire_domain::account_admin::AccountGesture,
    window_days: i64,
) -> ApiError {
    error
        .members
        .insert("gesture".to_owned(), gesture.wire_name().into());
    error
        .members
        .insert("windowDays".to_owned(), window_days.into());
    error
}

fn conflict(cause: Option<&str>, detail: String) -> ApiError {
    let error = ApiError::new(StatusCode::CONFLICT, ProblemCode::Conflict, detail);
    match cause {
        Some(code) => ApiError {
            code: code.to_owned(),
            ..error
        },
        None => error,
    }
}

impl From<DecisionRefusal> for ApiError {
    fn from(refusal: DecisionRefusal) -> Self {
        let detail = refusal.to_string();
        let cause = refusal.cause();
        match refusal {
            DecisionRefusal::NotFound | DecisionRefusal::AccountGone => Self::not_found(detail),
            DecisionRefusal::OwnAccount | DecisionRefusal::Rule(_) => Self::bad_request(detail),
            DecisionRefusal::NotIndependent {
                gesture,
                window_days,
                ..
            }
            | DecisionRefusal::PasswordKnown {
                gesture,
                window_days,
                ..
            } => with_window(conflict(cause, detail), gesture, window_days),
            DecisionRefusal::AlreadyDecided { .. }
            | DecisionRefusal::OwnRequest
            | DecisionRefusal::RequesterGone(_)
            | DecisionRefusal::RoleMoved(_) => conflict(cause, detail),
        }
    }
}

impl From<FilingRefusal> for ApiError {
    fn from(refusal: FilingRefusal) -> Self {
        let detail = refusal.to_string();
        match refusal {
            FilingRefusal::AccountGone => Self::not_found(detail),
            FilingRefusal::Rule(_) => Self::bad_request(detail),
            FilingRefusal::PasswordKnown {
                gesture,
                window_days,
                ..
            } => with_window(
                conflict(Some("password-known-to-administrator"), detail),
                gesture,
                window_days,
            ),
            FilingRefusal::ChangeWaiting(_) | FilingRefusal::CreationWaiting(_) => {
                conflict(None, detail)
            }
        }
    }
}

/// `GET /api/v1/account-requests`: the requests waiting, oldest first — all of them or one page — and
/// how many wait. A decided request is in the audit log, not here.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<AccountRequestListing>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    let every = store::pending(&state.db).await?;
    let total = every.len() as u64;
    Ok(Json(AccountRequestListing {
        requests: match window {
            Some(window) => window.cut(&every),
            None => every,
        },
        total,
    }))
}

/// `POST /api/v1/account-requests/{id}/approve`: applies the request as the caller and answers the
/// account as it now stands.
pub(in crate::routes) async fn approve(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<AccountSummary>> {
    let id = path_id(&raw, "account request")?;
    let four_eyes = four_eyes_store::four_eyes(&state.db).await?;
    let approver = Person {
        id: caller.account.id,
        username: &caller.account.username,
        role: caller.account.role,
    };
    let audit = |approved: &store::Approved| {
        let mut records = vec![caller.record(
            AuditOperation::AccountRequestApproved,
            id.to_string(),
            sentences::approved(id, &approved.requester),
        )];
        let provenance = sentences::provenance(&approved.requester, &caller.account.username, id);
        match &approved.written {
            Written::Created { id, username, role } => records.push(caller.record(
                AuditOperation::UserUpdated,
                id.to_string(),
                format!("Account created: {username} ({role}){provenance}"),
            )),
            Written::Changed(changed) => {
                records.extend(account_records(&caller, changed, &provenance));
            }
        }
        records
    };
    let approved =
        store::approve(&state.db, id, approver, four_eyes, state.clock.now(), audit).await??;
    state.chain(&approved.held).await;
    let account = match approved.value.written {
        Written::Created { id, .. } => id,
        Written::Changed(changed) => changed.after.id,
    };
    let after = accounts::find(&state.db, account)
        .await?
        .ok_or_else(|| ApiError::not_found("Account not found."))?;
    let sessions = accounts::active_sessions(&state.db, account, state.clock.now()).await?;
    Ok(Json(AccountSummary::of(&after, sessions)))
}

/// `POST /api/v1/account-requests/{id}/reject`: drops the request, applying nothing; its requester may,
/// which withdraws it.
pub(in crate::routes) async fn reject(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<StatusCode> {
    let id = path_id(&raw, "account request")?;
    let rejected = store::reject(
        &state.db,
        id,
        &caller.account.username,
        state.clock.now(),
        |requester| {
            vec![caller.record(
                AuditOperation::AccountRequestRejected,
                id.to_string(),
                sentences::rejected(id, requester, &caller.account.username),
            )]
        },
    )
    .await??;
    state.chain(&rejected.held).await;
    Ok(StatusCode::NO_CONTENT)
}
