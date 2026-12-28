//! A scan's result taken in — Java's `ScanDispatcher.record`, where **both executors' results pass**: an
//! agent's upload (`POST /api/v1/agent/jobs/{id}/result`) and the built-in worker's run ([`crate::worker`]).
//! One path, so a scan the control plane ran itself is folded exactly as an agent's is — the feeds' flags,
//! the licences and end of life examined when Java examines them, the backlog folded and the scan completed
//! in one transaction, the reactions queued in it.

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use vectispire_domain::ingest;
use vectispire_domain::outbox::Outgoing;
use vectispire_domain::scan_artifacts::ScanArtifacts;
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_kernel::instant::Instant;
use vectispire_storage::{queue, results, settings, threat_intel};

/// What became of a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Taken {
    /// Written, with what was to commit beside it.
    Accepted,
    /// The scan is no longer the worker's — taken over while it ran, or gone: the results are discarded,
    /// so they cannot overwrite the successor's.
    NoLongerYours,
}

/// Folds `artifacts` into the scan's target, if `worker` still holds the scan. `alongside` writes what
/// commits with the result — an agent's audit entry —, read at the moment the transaction is about to open.
///
/// # Errors
/// The database: the write rolled back whole, and the scan is still the worker's.
pub(crate) async fn take(
    state: &AppState,
    scan: i64,
    worker: &str,
    artifacts: &ScanArtifacts,
    alongside: impl FnOnce(Instant) -> ApiResult<Vec<Outgoing>>,
) -> ApiResult<Taken> {
    let target = match queue::scan_target(&state.db, scan).await? {
        Some(queue::ScanTarget {
            repo_id: Some(id), ..
        }) => ScanTarget::Repository(RepositoryId(id)),
        Some(queue::ScanTarget {
            container_id: Some(id),
            ..
        }) => ScanTarget::Container(ContainerId(id)),
        _ => return Ok(Taken::NoLongerYours),
    };

    // Looked up before the transaction opens, never inside it: a write must not hold the scan's row
    // for as long as a read of the feeds takes. And before the write, not after: findings written
    // without their exploited-in-the-wild flag are a green verdict on an actively exploited flaw.
    let identifiers = ingest::vulnerability_identifiers(artifacts);
    let enrichment = if identifiers.is_empty()
        || settings::get(&state.db, "enrichment_enabled")
            .await?
            .is_some_and(|v| v != "true")
    {
        None
    } else {
        let found = threat_intel::enrichment(&state.db, &identifiers).await?;
        Some(ingest::Enrichment {
            epss_scores: found.epss_scores,
            exploited: found.exploited,
        })
    };
    // End of life asks a public catalogue and licences read the SBOM: both before the transaction,
    // and each declared examined only when Java declares it — a failed lookup is not "nothing found".
    let prepared = crate::prepare::prepare(state, &state.egress.end_of_life, artifacts).await?;
    let observed = ingest::observe_with(
        scan,
        target,
        artifacts,
        enrichment.as_ref(),
        prepared.extra(),
    );

    let now = state.clock.now();
    let alongside = alongside(now)?;
    let submission = results::Submission {
        scan_id: scan,
        worker,
        artifacts,
        observed: &observed,
        alongside: &alongside,
        lease_until: now + state.work.queue.lease,
        mail_relay: state.mail_relay(),
        evidence_raw_cap: state.work.evidence_raw_cap,
    };
    match results::record(&state.db, &submission, now)
        .await
        .map_err(|error| ApiError::internal(&error))?
    {
        results::Recorded::NoLongerYours => Ok(Taken::NoLongerYours),
        results::Recorded::Accepted { .. } => {
            // After the scan's own commit, and never failing it (decision 0051 §4).
            if let (ScanTarget::Repository(repository), Some(excerpts)) =
                (target, artifacts.asvs_excerpts.as_ref())
            {
                crate::checklists::suggestions::keep_excerpts(state, scan, repository.0, excerpts)
                    .await;
            }
            Ok(Taken::Accepted)
        }
    }
}
