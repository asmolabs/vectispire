//! The agent protocol's reads and writes — what `routes::platform::agent` calls. **An external contract**
//! (an agent of the previous release keeps working against it), so the decisions stay where they were and
//! this module only carries the storage out of the route: every refusal, sentence and status is the route's.
//!
//! The last route file to leave `NOT_YET_MOVED` (A-3): it waited for S-14, which rewrote its result upload.

use crate::error::ApiResult;
use crate::state::AppState;
use vectispire_domain::scan::ScanStatus;
use vectispire_kernel::ids::AgentId;
use vectispire_kernel::instant::Instant;
use vectispire_storage::tasks::StoredRules;
use vectispire_storage::{agent_admin, agents, queue, tasks};

/// What an agent says of itself at `hello`, and the audit entry its reports leave — named here so that the
/// route reaches neither through the storage.
pub(crate) use vectispire_storage::agents::Announcement;
pub(crate) use vectispire_storage::audit::Record;

/// A sign of life, written only when the last one is older than `stale_before`.
pub(crate) async fn record_seen(
    state: &AppState,
    agent: AgentId,
    at: Instant,
    stale_before: Instant,
) -> ApiResult<()> {
    Ok(agents::record_seen(&state.db, agent, at, stale_before).await?)
}

pub(crate) async fn record_heartbeat(
    state: &AppState,
    agent: AgentId,
    said: &Announcement<'_>,
) -> ApiResult<()> {
    Ok(agents::record_heartbeat(&state.db, agent, state.clock.now(), said).await?)
}

/// The architectures of the enabled agents, for the warning a mixed fleet earns at `hello`.
pub(crate) async fn enabled_platforms(state: &AppState) -> ApiResult<Vec<String>> {
    Ok(agent_admin::enabled_platforms(&state.db).await?)
}

/// `false` when `generation` is not newer than the key already accepted.
pub(crate) async fn accept_sealing_key(
    state: &AppState,
    agent: AgentId,
    key: &str,
    generation: i64,
) -> ApiResult<bool> {
    Ok(agents::accept_sealing_key(&state.db, agent, key, generation).await?)
}

pub(crate) async fn rules_by_hash(state: &AppState, hash: &str) -> ApiResult<Option<StoredRules>> {
    Ok(tasks::rules_by_hash(&state.db, hash).await?)
}

pub(crate) async fn record_executors(
    state: &AppState,
    agent: AgentId,
    executors: &str,
) -> ApiResult<()> {
    Ok(agents::record_executors(&state.db, agent, executors, state.clock.now()).await?)
}

/// `false` when the lease is no longer `worker`'s.
pub(crate) async fn renew_lease(
    state: &AppState,
    scan: i64,
    worker: &str,
    until: Instant,
) -> ApiResult<bool> {
    Ok(queue::renew_lease(&state.db, scan, worker, until).await?)
}

pub(crate) async fn held_attempt(
    state: &AppState,
    scan: i64,
    worker: &str,
) -> ApiResult<Option<i32>> {
    Ok(queue::held_attempt(&state.db, scan, worker).await?)
}

/// `false` when the attempt is no longer `worker`'s: the report was applied already, or the lease taken over.
pub(crate) async fn release_attempt(
    state: &AppState,
    scan: i64,
    worker: &str,
    attempt: i32,
    to: ScanStatus,
    error: &str,
    not_before: Option<Instant>,
) -> ApiResult<bool> {
    Ok(queue::release_attempt(&state.db, scan, worker, attempt, to, error, not_before).await?)
}
