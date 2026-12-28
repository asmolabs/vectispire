//! The periodic rescan — Java's `SchedulerService` and `SchedulingTickTask`, every minute.
//!
//! **The loop that gives the rest of the product its point**: new vulnerabilities appear in unchanged code,
//! and a target examined once is not watched. A scheduled scan and a manual one are the same row in the
//! queue, claimed by the same agents.
//!
//! **One instance schedules**: the one holding Java's `scheduler` lease (so a Java control plane beside
//! this one does not schedule too); an instance that cannot reach the lease table skips the tick rather
//! than assume it is alone. And each target is taken up under its row lock and judged again
//! (`storage::scheduler::take_up`), so even two instances believing themselves leader queue it once.
//!
//! **A missed tick is caught up, once**: a cron target is due when an occurrence has passed since its last
//! round — counted from the round, not from now — so the nightly scan missed during a restart at two runs
//! at the first tick after, and a week of missed nights is one scan, not seven.

use crate::state::AppState;
use std::sync::LazyLock;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_storage::scheduler::{self as store, Round, SCHEDULER_LEASE};
use vectispire_storage::targets;

/// `vectispire.jobs.scheduler-interval`: a minute.
pub(crate) const TICK: std::time::Duration = std::time::Duration::from_secs(60);

/// `vectispire.leader.lease`'s default: comfortably longer than the tick that renews it, so a slow tick
/// does not hand the work over, and short enough that a dead leader is replaced in three minutes.
pub(crate) const LEASE: Duration = Duration::seconds(180);

/// This process, for its life — `LeaderElection.INSTANCE_ID`. Not the host name (two instances on one host
/// must differ), not persisted (a restarted instance has forgotten what it was doing).
pub(crate) static INSTANCE_ID: LazyLock<String> =
    LazyLock::new(|| uuid::Uuid::new_v4().simple().to_string());

/// One tick at `at`, as `holder`: how many scans were queued. **Never fails**: a failure is logged, and a
/// target that fails does not take the others with it — the next tick sees it again.
pub async fn run_once(state: &AppState, holder: &str, at: Instant) -> usize {
    // The same instant for the lease and the due check: two clocks in one tick would let one decide who
    // writes and the other what.
    match store::acquire_lease(&state.db, SCHEDULER_LEASE, holder, at, LEASE).await {
        Ok(true) => {}
        Ok(false) => return 0,
        Err(error) => {
            tracing::warn!(%error, "scheduler: the lease table is unreachable — tick skipped");
            return 0;
        }
    }
    // Read once per tick: a default changed mid-tick must not judge half the estate by each value.
    let (default_interval, every) = match (
        targets::default_interval(&state.db).await,
        store::schedules(&state.db).await,
    ) {
        (Ok(default_interval), Ok(every)) => (default_interval, every),
        (Err(error), _) | (_, Err(error)) => {
            tracing::error!(%error, "scheduler: the targets' schedules could not be read");
            return 0;
        }
    };
    let mut queued = 0;
    for row in every
        .iter()
        .filter(|row| row.scheduled().is_due(default_interval, at))
    {
        match store::take_up(&state.db, row.target, default_interval, at).await {
            Ok(Round::Queued(_)) => queued += 1,
            Ok(Round::AlreadyUnderWay | Round::NotDue | Round::Gone) => {}
            Err(error) => {
                tracing::error!(%error, target = %row.target, "scheduler: the target could not be queued");
            }
        }
    }
    if queued > 0 {
        tracing::info!(queued, "scheduler: scan(s) queued");
    }
    queued
}

/// The tick, for the life of the process — the first at start, so a target due while the control plane
/// was down is taken up at once.
pub(crate) fn spawn(
    state: AppState,
    pulse: crate::maintenance::Pulse,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            pulse.beat(tick.period());
            run_once(&state, &INSTANCE_ID, state.clock.now()).await;
        }
    })
}
