//! `GET /api/v1/gate/verdicts` — the gate's register, newest first, within what the caller may see.
//! **A CI/CD contract** (`@AcceptsApiKey(READ)`): Java's parameters (`limit`, 100 by default, brought
//! within 1–500; `cursor`, an unreadable one read as the first page), names, `null`s and cursor format.

use crate::auth::{AnyAccount, Caller, ReadScope};
use crate::error::ApiResult;
use crate::extract::Params;
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use serde::Deserialize;
use vectispire_domain::gate_register::{
    DEFAULT_VERDICTS, MAX_VERDICTS, RegisterCursor, VerdictRegister,
};
use vectispire_domain::query_param;
use vectispire_storage::{gate_register, targets};

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct RegisterQuery {
    limit: Option<String>,
    cursor: Option<String>,
}

/// `GET /api/v1/gate/verdicts`.
pub async fn register(
    State(state): State<AppState>,
    caller: Caller<AnyAccount, ReadScope>,
    Params(query): Params<RegisterQuery>,
) -> ApiResult<Json<VerdictRegister>> {
    let limit =
        query_param::int("limit", query.limit.as_deref(), DEFAULT_VERDICTS)?.clamp(1, MAX_VERDICTS);
    let cursor = RegisterCursor::parse(query.cursor.as_deref());
    let visible = caller.allowance(&state).await?.visibility;
    let read =
        gate_register::verdicts(&state.db, &visible, cursor.as_ref(), i64::from(limit)).await?;
    let names = targets::names(&state.db).await?;
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    Ok(Json(VerdictRegister::page(&read, limit, &visible, &names)))
}
