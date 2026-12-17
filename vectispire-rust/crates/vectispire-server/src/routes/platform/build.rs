//! `GET /api/v1/build` — which build this installation runs, for the footer every screen shows (Java's
//! `BuildController`, `e6d42fb30`).
//!
//! **Signed in, not anonymous**, as Java: `/api/v1/auth/methods` already serves the sign-in page, and the version
//! would have been one member more there. It is not put there: the exact version and commit tell somebody who has
//! not signed in which published defects this server still carries, and the sign-in page has no use for them. Any
//! account may read it — an auditor or a developer reporting a defect needs it as much as an administrator does.
//! It names nothing of a target, so no visibility is resolved.

use crate::auth::{AnyAccount, Caller};
use axum::Json;
use vectispire_domain::api::BuildIdentity;

/// The commit `build.rs` froze into the binary, or `None` when the build could not tell.
#[must_use]
pub(in crate::routes) fn commit() -> Option<&'static str> {
    Some(env!("VECTISPIRE_BUILD_COMMIT")).filter(|commit| *commit != "unknown")
}

pub(in crate::routes) async fn identity(_caller: Caller<AnyAccount>) -> Json<BuildIdentity> {
    Json(BuildIdentity {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        commit: commit().map(str::to_owned),
    })
}
