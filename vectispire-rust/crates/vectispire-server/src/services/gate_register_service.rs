//! The gate's register (`GET /api/v1/gate/verdicts`): the verdicts on the targets its reader sees, newest
//! first, each named as the estate names its target now.

use crate::error::ApiResult;
use crate::state::AppState;
use vectispire_domain::gate_register::{RegisterCursor, VerdictRegister};
use vectispire_storage::visibility::Allowance;
use vectispire_storage::{gate_register, targets};

/// One page of `limit` verdicts after `cursor`, within `allowance`: narrowed in the statement, before the
/// page is cut.
pub(crate) async fn page(
    state: &AppState,
    allowance: &Allowance,
    cursor: Option<&RegisterCursor>,
    limit: i32,
) -> ApiResult<VerdictRegister> {
    let visible = &allowance.visibility;
    let read = gate_register::verdicts(&state.db, visible, cursor, i64::from(limit)).await?;
    let names = targets::names(&state.db).await?;
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    Ok(VerdictRegister::page(&read, limit, visible, &names))
}
