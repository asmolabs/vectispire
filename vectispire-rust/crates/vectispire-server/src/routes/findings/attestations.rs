//! `GET /api/v1/attestations/scans/{scanId}` — Java's `AttestationController` and `AttestationService`: the
//! in-toto statement of one scan (`vectispire_domain::in_toto`), in Java's shape.
//!
//! **Refused here, before anything is read**: the scan is looked up through the caller's visibility, and an
//! absent scan and a hidden one are the same "Scan not found." (404) — ids are sequential.

use crate::auth::{AnyAccount, Caller};
use crate::error::{ApiError, ApiResult};
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use vectispire_domain::in_toto::{AttestedScan, InTotoStatement, NotAttestable};
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::query_param::{self, Unconvertible};
use vectispire_domain::target::ScanTarget;
use vectispire_storage::{attestation as store, scans};

/// The version every signed or attested document states.
const VERSION: &str = env!("CARGO_PKG_VERSION");

impl From<NotAttestable> for ApiError {
    fn from(refusal: NotAttestable) -> Self {
        Self::new(
            StatusCode::CONFLICT,
            ProblemCode::NotAttestable,
            refusal.to_string(),
        )
    }
}

pub(in crate::routes) async fn scan(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<InTotoStatement>> {
    let id = query_param::long("scanId", Some(&raw))?.ok_or_else(|| Unconvertible {
        name: "scanId",
        value: raw.chars().take(256).collect(),
    })?;
    let visible = caller.allowance(&state).await?.visibility;
    let scan = scans::find(&state.db, vectispire_kernel::ids::ScanId(id))
        .await?
        .filter(|scan| visible.permits_row(scan.target()))
        .ok_or_else(|| ApiError::not_found("Scan not found."))?;
    let target = scan.target();
    let target_name =
        match target {
            Some(target) => store::target_name(&state.db, target)
                .await?
                .unwrap_or_else(|| match target {
                    ScanTarget::Repository(r) => format!("repository-{}", r.0),
                    ScanTarget::Container(c) => format!("container-{}", c.0),
                }),
            None => String::new(),
        };
    let sbom = scans::sbom(&state.db, vectispire_kernel::ids::ScanId(id)).await?;
    let attested = AttestedScan {
        id: scan.id,
        status: scan.status.clone(),
        target_kind: target.map(|t| match t {
            ScanTarget::Repository(_) => "repository",
            ScanTarget::Container(_) => "container",
        }),
        target_name,
        branch: &scan.branch,
        created_at: scan.created_at,
        sbom: sbom.as_deref(),
    };
    // Refused before the window is read: a scan that cannot be attested has no verdict to look for.
    InTotoStatement::of(&attested, Some(VERSION), None, Default::default())?;
    let (verdict, findings) = match target {
        Some(target) => {
            // The verdict that judged the backlog this scan left: recorded between it and the target's next
            // completed scan. An empty window with a later scan means "not asked".
            let next = store::next_completed_after(&state.db, target, scan.created_at).await?;
            (
                store::last_verdict(&state.db, target, scan.created_at, next).await?,
                store::finding_counts(&state.db, id).await?,
            )
        }
        None => (None, Default::default()),
    };
    Ok(Json(InTotoStatement::of(
        &attested,
        Some(VERSION),
        verdict.as_ref(),
        findings,
    )?))
}
