//! The container probe. Anonymous by design: a probe holds no session. It says up or down and
//! nothing else — a metrics page names internal structure and is not for whoever reaches the port. Down when
//! the database does not answer, when a background job is crash-looping, when one has stopped beating — hung
//! on a pass (`maintenance::JobHealth`) — and when Vault refuses the token of its custody (`kms::Kms::token_refused`).

use crate::state::{AppState, Work};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use vectispire_domain::api::Health;

/// `UP` while the database answers and no background job is crash-looping or stalled; `DOWN` (503) otherwise. The shape
/// is Java's (`{"status":…}`), the external contract's: what failed is said in the log, never to the probe. The
/// image's `HEALTHCHECK` and the composition read this one; it is the readiness probe's answer too.
///
/// What it reads is all it extracts — the database and the jobs' sub-state, each through `FromRef`.
pub(in crate::routes) async fn health(
    State(db): State<vectispire_storage::Database>,
    State(work): State<std::sync::Arc<Work>>,
    State(keys): State<crate::kms::Kms>,
) -> (StatusCode, Json<Health>) {
    answer(Probe::Readiness, &work, Some((&db, &keys))).await
}

/// `GET /actuator/health/readiness`: whether to route requests here — [`health`]'s answer, under the name
/// Kubernetes' readiness probe asks for. A pod that lost its database stops receiving traffic and is not killed.
pub(in crate::routes) async fn readiness(
    State(db): State<vectispire_storage::Database>,
    State(work): State<std::sync::Arc<Work>>,
    State(keys): State<crate::kms::Kms>,
) -> (StatusCode, Json<Health>) {
    answer(Probe::Readiness, &work, Some((&db, &keys))).await
}

/// `GET /actuator/health/liveness`: whether only a restart would help — `DOWN` while a background job is hung on a
/// pass, and for nothing else. **The database is not asked**: a liveness probe that failed with it restarted every
/// pod at once whenever MySQL went away, each restart a cold start against a database still not answering, and
/// the requests in flight cut. A crash-looping job is not a reason either: its supervisor already restarts it, with
/// a back-off, and a process restart would cut the requests in flight to run the same failing turn again.
pub(in crate::routes) async fn liveness(
    State(work): State<std::sync::Arc<Work>>,
) -> (StatusCode, Json<Health>) {
    answer(Probe::Liveness, &work, None).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Probe {
    Liveness,
    Readiness,
}

async fn answer(
    probe: Probe,
    work: &Work,
    // What readiness asks besides the jobs; liveness asks neither — a restart fixes neither a database away nor a
    // token Vault refuses, which the `vault-token` job already reads afresh every minute.
    ready: Option<(&vectispire_storage::Database, &crate::kms::Kms)>,
) -> (StatusCode, Json<Health>) {
    let up = |up: bool| {
        let (status, word) = if up {
            (StatusCode::OK, "UP")
        } else {
            (StatusCode::SERVICE_UNAVAILABLE, "DOWN")
        };
        (
            status,
            Json(Health {
                status: word.to_owned(),
            }),
        )
    };
    let stalled = work.jobs.stalled();
    let failing = work.jobs.failing();
    if !stalled.is_empty() {
        // Hung on an await: from outside, a job that never ends its pass looks like one that runs.
        tracing::error!(jobs = ?stalled, "health: background jobs have stopped beating — hung on a pass");
    }
    if probe == Probe::Readiness && !failing.is_empty() {
        // A relay or a lease reclaim that keeps panicking leaves the instance serving requests and doing none
        // of what they queue: that is not an instance to route to.
        tracing::warn!(jobs = ?failing, "health: background jobs are failing");
    }
    if let Some(verdict) = judged(probe, !stalled.is_empty(), !failing.is_empty()) {
        return up(verdict);
    }
    let Some((db, keys)) = ready else {
        return up(true);
    };
    if keys.token_refused() {
        // Expired or revoked: no secret is sealed or opened — second factors, deploy keys, integrations. A restart
        // reads the token afresh; one that still holds a dead token stops at start, loudly.
        tracing::error!("health: Vault refuses the token of its custody");
        return up(false);
    }
    match db.ping().await {
        Ok(()) => up(true),
        Err(error) => {
            tracing::warn!(%error, "health: the database does not answer");
            up(false)
        }
    }
}

/// What the jobs alone decide: down while one is stalled, whichever the probe; up for liveness otherwise; down for
/// readiness while one is crash-looping; `None` when the database is to be asked.
const fn judged(probe: Probe, stalled: bool, failing: bool) -> Option<bool> {
    match (probe, stalled, failing) {
        (_, true, _) => Some(false),
        (Probe::Liveness, false, _) => Some(true),
        (Probe::Readiness, false, true) => Some(false),
        (Probe::Readiness, false, false) => None,
    }
}

/// `GET /actuator/encryption`: which key every sealed store depends on — what the rotation procedure reads to
/// say a rotation of `ENCRYPTION_KEY` is finished. An administrator's own session only, as Java's
/// `ActuatorAccess` allows: not a key, not a session owing a new password (`Caller`'s default admission and
/// requirement). How many values stand where, never what they hold.
pub(in crate::routes) async fn encryption(
    State(state): State<AppState>,
    _caller: crate::auth::Caller<crate::auth::Administrator>,
) -> crate::error::ApiResult<Json<vectispire_domain::encryption_census::EncryptionReport>> {
    Ok(Json(crate::encryption_census::take(&state).await?.into()))
}

#[cfg(test)]
mod tests {
    use super::{Probe, judged};

    #[test]
    fn liveness_is_down_for_a_hung_job_only_and_readiness_for_any_trouble() {
        assert_eq!(judged(Probe::Liveness, true, false), Some(false));
        assert_eq!(judged(Probe::Liveness, false, true), Some(true));
        assert_eq!(judged(Probe::Liveness, false, false), Some(true));
        assert_eq!(judged(Probe::Readiness, true, false), Some(false));
        assert_eq!(judged(Probe::Readiness, false, true), Some(false));
        assert_eq!(judged(Probe::Readiness, false, false), None);
    }
}
