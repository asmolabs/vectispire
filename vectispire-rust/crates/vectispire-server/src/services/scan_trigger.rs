//! A scan requested of a repository or an image — the two triggers' one path, so neither can forget
//! the visibility, the refusal of a second waiting scan, or the audit entry.

use crate::auth::{Admission, Caller, Requirement};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::http::StatusCode;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::scan_view::QueuedScan;
use vectispire_domain::target::{ScanTarget, redact_url};
use vectispire_domain::target_view::image_reference;
use vectispire_storage::scans::{self, Requested, Trigger};
use vectispire_storage::visibility::Allowance;

/// Queues a scan of `target` for `caller`: 404 when the caller may not see it or it does not exist, in
/// one sentence; 409 while a scan of it is already waiting; audited once queued.
pub(crate) async fn queue<R: Requirement, A: Admission>(
    state: &AppState,
    caller: &Caller<R, A>,
    allowance: &Allowance,
    target: ScanTarget,
) -> ApiResult<QueuedScan> {
    // A key restricted to one target triggers that one only; another answers as absent.
    allowance.visibility.require(target)?;
    match scans::trigger(&state.db, target, state.clock.now()).await? {
        Trigger::NoSuchTarget => Err(vectispire_domain::visibility::NotVisible.into()),
        Trigger::AlreadyQueued => Err(ApiError::new(
            StatusCode::CONFLICT,
            ProblemCode::AlreadyQueued,
            "A scan of this target is already queued.",
        )),
        Trigger::Queued { scan, target } => {
            let described = match &target {
                Requested::Repository { url } => redact_url(url).into_owned(),
                Requested::Image {
                    registry,
                    image_name,
                    tag,
                } => image_reference(registry.as_deref(), image_name, tag),
            };
            state
                .audit(caller.record(
                    AuditOperation::ScanTriggered,
                    scan.id.to_string(),
                    format!("Scan requested: {described}"),
                ))
                .await;
            Ok(scan)
        }
    }
}
