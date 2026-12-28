//! The in-toto statement of one scan — what `routes::attestations` calls (Java's `AttestationService`).
//!
//! **Refused before anything else is read**: the scan is looked up through the caller's visibility, and an
//! absent scan and a hidden one are the same "Scan not found." (404) — ids are sequential.

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::http::StatusCode;
use vectispire_domain::in_toto::{AttestedScan, InTotoStatement, NotAttestable};
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::ids::ScanId;
use vectispire_storage::visibility::Allowance;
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

/// The statement of scan `id`, with the verdict that judged the backlog it left and its findings counted.
pub(crate) async fn scan(
    state: &AppState,
    allowance: &Allowance,
    id: i64,
) -> ApiResult<InTotoStatement> {
    let scan = scans::find(&state.db, ScanId(id))
        .await?
        .filter(|scan| allowance.visibility.permits_row(scan.target()))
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
    let sbom = scans::sbom(&state.db, ScanId(id)).await?;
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
    Ok(InTotoStatement::of(
        &attested,
        Some(VERSION),
        verdict.as_ref(),
        findings,
    )?)
}
