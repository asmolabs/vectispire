//! `GET /api/v1/attestations/scans/{scanId}` — Java's `AttestationController` and `AttestationService`: the
//! in-toto statement of one scan (`vectispire_domain::in_toto`), in Java's shape.
//!
//! **Refused before anything is read** (`attestations_service`): the scan is looked up through the caller's
//! visibility, and an absent scan and a hidden one are the same "Scan not found." (404) — ids are sequential.

use crate::auth::{AnyAccount, Scoped};
use crate::error::ApiResult;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use vectispire_domain::in_toto::InTotoStatement;
use vectispire_domain::query_param::{self, Unconvertible};

pub(in crate::routes) async fn scan(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<InTotoStatement>> {
    let id = query_param::long("scanId", Some(&raw))?.ok_or_else(|| Unconvertible {
        name: "scanId",
        value: raw.chars().take(256).collect(),
    })?;
    Ok(Json(
        crate::attestations_service::scan(&state, &allowance, id).await?,
    ))
}
