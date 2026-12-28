//! Every background task of the control plane, started in one place — Java's maintenance tick, and its
//! `MaintenanceJobsTest`.
//!
//! `IssueTriageService.expireStale` was called by nothing for as long as it existed: its javadoc named
//! a caller that did not exist, and every test of the service passed. A task is only wired when the
//! composition starts it, so `main` starts [`spawn`] and a test runs it against a database.
//!
//! **Each job runs under a supervisor** ([`supervise`]). The handles used to be logged and dropped: a panic
//! in the outbox relay or the lease reclaim stopped it, silently, for the life of the process — no message
//! delivered, no dead agent's scan given back, and nothing anywhere saying so. Now a panic is logged at
//! error level with the job's name, the job is started again after a capped exponential pause, and while it
//! is failing the health probe answers `DOWN` ([`JobHealth`]). The supervisor stops with the process: when
//! [`crate::state::Inner::shutdown`] is cancelled, each job is aborted at its next await and the supervisor
//! returns, so `main` can wait for them, bounded ([`stop`]). An abort cannot cut an audit entry in half —
//! the writer runs each append in a task of its own (`vectispire_storage::audit`) — and every job's write is
//! conditional or idempotent, so the turn cut short is done again by the next start.
//!
//! **A job that returns is a job that stopped.** Every job is a loop for the life of the process; one that
//! returns without having said it is idle by design ([`Pulse::idle`] — the built-in worker where it is off) is
//! restarted and reported as a panic is: before, any return was read as "idle" and the job stayed stopped,
//! healthy in the probe's eyes. **A job that hangs is seen** by its heartbeat: each pass begins with
//! [`Pulse::beat`], saying when the next is due; a job whose next pass is [`LIVENESS_FACTOR`] times overdue
//! (and [`LIVENESS_SLACK`] more) is reported stalled, at error level, and the probe answers `DOWN` — a relay
//! stuck on an await looks, from outside, exactly like one that runs.

use crate::state::AppState;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration as StdDuration;
use tokio::task::{JoinError, JoinHandle};
use tokio::time::Instant as Monotonic;
use tokio_util::sync::CancellationToken;

/// How a job is started: once at boot, and again after each panic or unexpected return. It beats its
/// [`Pulse`] at each pass.
pub(crate) type Start = fn(AppState, Pulse) -> JoinHandle<()>;

/// A job is stalled once its next pass is this many times later than it said, and [`LIVENESS_SLACK`] more.
pub(crate) const LIVENESS_FACTOR: u32 = 3;
/// Added to the factor's allowance: a minute-long cadence must not read a slow database as a hang.
pub(crate) const LIVENESS_SLACK: StdDuration = StdDuration::from_secs(5 * 60);
/// What a job is allowed before its first beat, at each (re)start: every job beats before its first wait.
pub(crate) const FIRST_BEAT_WITHIN: StdDuration = StdDuration::from_secs(10 * 60);
/// How often a supervisor looks at its job's heartbeat, to say a stall in the log.
const LIVENESS_WATCH: StdDuration = StdDuration::from_secs(60);

/// A job's line to its supervisor: a beat at each pass, or the word that it has nothing to do here.
#[derive(Debug, Clone)]
pub struct Pulse {
    name: &'static str,
    health: Arc<JobHealth>,
}

impl Pulse {
    /// A pulse reporting to `health` under `name` — the supervisor's; a test's own.
    #[must_use]
    pub(crate) const fn new(name: &'static str, health: Arc<JobHealth>) -> Self {
        Self { name, health }
    }

    /// A pass begins; the next one is due within `next_within` — the job's cadence, and what a pass may take.
    pub(crate) fn beat(&self, next_within: StdDuration) {
        self.health.beat(self.name, Monotonic::now(), next_within);
    }

    /// The job returns by design: it has nothing to do on this instance (the built-in worker where it is off).
    /// Any other return is a stop, and is restarted.
    pub(crate) fn idle(&self) {
        self.health.declare_idle(self.name);
    }
}

/// One supervised task, named for the log and for the test that asserts the composition. Aborting
/// `handle` stops the supervisor **and the job it runs**.
#[derive(Debug)]
pub struct Job {
    pub name: &'static str,
    pub handle: JoinHandle<()>,
}

/// Starts every job of [`JOBS`] under its supervisor, reporting to the state's [`JobHealth`] and stopped by
/// its shutdown token.
#[must_use]
pub fn spawn(state: &AppState) -> Vec<Job> {
    JOBS.iter()
        .map(|&(name, start)| Job {
            name,
            handle: supervise(
                name,
                start,
                state.clone(),
                Arc::clone(&state.work.jobs),
                state.work.shutdown.clone(),
                Supervision::default(),
            ),
        })
        .collect()
}

/// Waits for the supervisors once the shutdown token is cancelled, at most `within`; what is still running
/// then is aborted. Never fails: the process is ending.
pub async fn stop(jobs: Vec<Job>, within: StdDuration) {
    let names: Vec<&str> = jobs.iter().map(|job| job.name).collect();
    let mut handles: Vec<JoinHandle<()>> = jobs.into_iter().map(|job| job.handle).collect();
    let waited = tokio::time::timeout(within, async {
        for handle in &mut handles {
            let _ = handle.await;
        }
    })
    .await;
    if waited.is_err() {
        tracing::warn!(jobs = ?names, "background jobs still running at the end of the shutdown's grace: aborted");
        for handle in &handles {
            handle.abort();
        }
    }
}

/// How a supervisor restarts what panicked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Supervision {
    /// The pause after the first panic; doubled at each panic that follows, up to `max_backoff`.
    pub first_backoff: StdDuration,
    pub max_backoff: StdDuration,
    /// How long a restarted job must run without panicking to be healthy again.
    pub stable_after: StdDuration,
}

impl Default for Supervision {
    fn default() -> Self {
        Self {
            first_backoff: StdDuration::from_secs(1),
            max_backoff: StdDuration::from_secs(300),
            stable_after: StdDuration::from_secs(120),
        }
    }
}

impl Supervision {
    /// The pause after the `panics`-th panic in a row.
    #[must_use]
    pub(crate) fn backoff(&self, panics: u32) -> StdDuration {
        let doublings = panics.saturating_sub(1).min(16);
        self.first_backoff
            .saturating_mul(1_u32 << doublings)
            .min(self.max_backoff)
    }
}

/// What a supervised job is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JobState {
    Running,
    /// Returned by design, as it said ([`Pulse::idle`]) — the built-in worker where it is off, the report worker
    /// without an executor.
    Idle,
    /// Panicked — or returned unannounced — `panics` times in a row and not yet run
    /// [`Supervision::stable_after`] since.
    Failing {
        panics: u32,
    },
    /// Stopped by the shutdown.
    Stopped,
}

/// When a job last began a pass, and when it said the next would begin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Beat {
    at: Monotonic,
    next_within: StdDuration,
}

impl Beat {
    /// Overdue past the factor and the slack at `now`.
    fn stalled_at(&self, now: Monotonic) -> bool {
        let allowance = self
            .next_within
            .saturating_mul(LIVENESS_FACTOR)
            .saturating_add(LIVENESS_SLACK);
        now.saturating_duration_since(self.at) > allowance
    }
}

/// Every supervised job's state and heartbeat, read by the health probe.
#[derive(Debug, Default)]
pub struct JobHealth {
    states: Mutex<BTreeMap<&'static str, JobState>>,
    beats: Mutex<BTreeMap<&'static str, Beat>>,
    idle: Mutex<BTreeSet<&'static str>>,
}

impl JobHealth {
    fn set(&self, name: &'static str, state: JobState) {
        self.states
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name, state);
    }

    fn beat(&self, name: &'static str, at: Monotonic, next_within: StdDuration) {
        self.beats
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name, Beat { at, next_within });
    }

    fn declare_idle(&self, name: &'static str) {
        self.idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name);
    }

    /// Whether the job said it returns by design, and clears the word: each start says it again.
    fn take_idle(&self, name: &'static str) -> bool {
        self.idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(name)
    }

    /// The running jobs whose next pass is overdue past [`LIVENESS_FACTOR`] and [`LIVENESS_SLACK`] at `now`:
    /// what makes the probe answer `DOWN` too.
    #[must_use]
    pub(crate) fn stalled_at(&self, now: Monotonic) -> Vec<&'static str> {
        let states = self
            .states
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        self.beats
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(name, _)| matches!(states.get(*name), Some(JobState::Running)))
            .filter(|(_, beat)| beat.stalled_at(now))
            .map(|(name, _)| *name)
            .collect()
    }

    /// [`Self::stalled_at`] now.
    #[must_use]
    pub(crate) fn stalled(&self) -> Vec<&'static str> {
        self.stalled_at(Monotonic::now())
    }

    #[must_use]
    #[cfg(test)]
    pub(crate) fn state_of(&self, name: &str) -> Option<JobState> {
        self.states
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .copied()
    }

    /// The jobs crash-looping now: what makes the probe answer `DOWN`.
    #[must_use]
    pub fn failing(&self) -> Vec<&'static str> {
        self.states
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, state)| matches!(state, JobState::Failing { .. }))
            .map(|(name, _)| *name)
            .collect()
    }
}

/// The running job, aborted when the supervisor is dropped or aborted itself: a test aborting a [`Job`]'s
/// handle stops the job too, not only its supervisor.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Runs `start(context)` until `shutdown`, starting it again after each panic and each return it did not
/// announce ([`Pulse::idle`]).
pub fn supervise<C: Clone + Send + 'static>(
    name: &'static str,
    start: fn(C, Pulse) -> JoinHandle<()>,
    context: C,
    health: Arc<JobHealth>,
    shutdown: CancellationToken,
    policy: Supervision,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut panics: u32 = 0;
        health.set(name, JobState::Running);
        loop {
            // The first beat is the start's: a job that hangs before its first pass is seen too.
            health.beat(name, Monotonic::now(), FIRST_BEAT_WITHIN);
            let _ = health.take_idle(name);
            let mut run = AbortOnDrop(start(
                context.clone(),
                Pulse::new(name, Arc::clone(&health)),
            ));
            let stable = tokio::time::sleep(policy.stable_after);
            tokio::pin!(stable);
            let mut settled = panics == 0;
            // Said once per stall, whether or not a probe asks: the probe's `DOWN` is the orchestrator's, the
            // line is the operator's.
            let mut watch = tokio::time::interval(LIVENESS_WATCH);
            let mut said_stalled = false;
            let outcome = loop {
                tokio::select! {
                    () = shutdown.cancelled() => {
                        run.0.abort();
                        let _ = (&mut run.0).await;
                        health.set(name, JobState::Stopped);
                        return;
                    }
                    () = &mut stable, if !settled => {
                        settled = true;
                        panics = 0;
                        health.set(name, JobState::Running);
                        tracing::info!(job = name, "background job running again");
                    }
                    _ = watch.tick() => {
                        let stalled = health.stalled().contains(&name);
                        if stalled && !said_stalled {
                            tracing::error!(job = name, "background job has stopped beating: hung on a pass, the probe answers DOWN");
                        } else if !stalled && said_stalled {
                            tracing::info!(job = name, "background job is beating again");
                        }
                        said_stalled = stalled;
                    }
                    outcome = &mut run.0 => break outcome,
                }
            };
            let failure = match outcome {
                Ok(()) if health.take_idle(name) => {
                    tracing::debug!(job = name, "background job has nothing to do here");
                    health.set(name, JobState::Idle);
                    shutdown.cancelled().await;
                    health.set(name, JobState::Stopped);
                    return;
                }
                // A loop that ended: whatever ended it — a `return` on a branch, a `?` — the job has stopped.
                Ok(()) => "it returned, which a background job never does".to_owned(),
                Err(failure) if failure.is_panic() => panic_message(failure),
                // Cancelled from outside: only an abort does that, and it means stop.
                Err(_) => {
                    health.set(name, JobState::Stopped);
                    return;
                }
            };
            panics = panics.saturating_add(1);
            let pause = policy.backoff(panics);
            tracing::error!(
                job = name,
                panics,
                restart_in_ms = u64::try_from(pause.as_millis()).unwrap_or(u64::MAX),
                failure = %failure,
                "background job stopped; it is started again"
            );
            health.set(name, JobState::Failing { panics });
            tokio::select! {
                () = shutdown.cancelled() => {
                    health.set(name, JobState::Stopped);
                    return;
                }
                () = tokio::time::sleep(pause) => {}
            }
        }
    })
}

fn panic_message(failure: JoinError) -> String {
    let payload = failure.into_panic();
    payload
        .downcast_ref::<&str>()
        .map(|text| (*text).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "a panic without a message".to_owned())
}

/// Runs one claimed unit of work (`job`, `run_id`) holding `permit` from the worker's concurrency semaphore,
/// tracked on `tasks` (`state.work.tasks`) and stopped when `shutdown` (`state.work.shutdown`) is cancelled.
///
/// Running `work` in an inner task under [`AbortOnDrop`] guarantees two properties that bare `fetch_add` /
/// `fetch_sub` around `tokio::spawn` lacked:
/// 1. If `work` panics, its stack unwinds first (aborting any `Drop`-guarded lease keeper or container), the panic
///    is logged at `tracing::error!`, and `permit` drops afterwards — never leaking a concurrency slot while the
///    outer ticker keeps beating green.
/// 2. When `shutdown` is cancelled, `work` is aborted and awaited before the tracked outer task finishes, so
///    `pipeline::drain` only returns once every stopped run's drop guards have queued their container removals for
///    `settle`.
pub(crate) fn spawn_in_slot<F>(
    tasks: &tokio_util::task::TaskTracker,
    shutdown: CancellationToken,
    permit: tokio::sync::OwnedSemaphorePermit,
    job: &'static str,
    run_id: i64,
    work: F,
) -> JoinHandle<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    tasks.spawn(async move {
        let _permit = permit;
        let mut inner = AbortOnDrop(tokio::spawn(work));
        let outcome = tokio::select! {
            () = shutdown.cancelled() => {
                inner.0.abort();
                let _ = (&mut inner.0).await;
                return;
            }
            outcome = &mut inner.0 => outcome,
        };
        if let Err(failure) = outcome {
            if failure.is_panic() {
                let reason = panic_message(failure);
                tracing::error!(
                    job,
                    run = run_id,
                    failure = %reason,
                    "worker task panicked; its concurrency slot was released"
                );
            } else {
                tracing::error!(
                    job,
                    run = run_id,
                    error = %failure,
                    "worker task was cancelled unexpectedly; its concurrency slot was released"
                );
            }
        }
    })
}

/// Every task, started on every instance — each one's write is conditional, so two instances do it once.
pub(crate) const JOBS: &[(&str, Start)] = &[
    // The outbox's relay: the claim keeps two instances off one message.
    ("outbox-relay", crate::relay::spawn),
    // A scan whose agent died goes back to the queue, or fails once its attempts are spent.
    ("lease-reclaim", crate::dispatch::spawn_reclaim),
    // The decisions past their review date returned under review, then the remediation deadlines
    // passed told to the SOC — after, so a lapsed acceptance's deadline is announced in the same turn.
    // Each mark is written over the issue as read, so two instances announce a breach once.
    ("triage-expiry", crate::triage::spawn),
    // The scans' payloads past their retention, the repository rows keyed, the authentication tables,
    // the verdicts and build SBOMs past the evidence window, the rows of deleted targets: hourly, in
    // Java's order. Every write is idempotent or conditional on the row as read.
    ("housekeeping", crate::housekeeping::spawn),
    // The periodic rescan: the lease elects one instance, and each target is taken up under its row
    // lock, so two instances queue it once.
    ("scan-scheduler", crate::scheduler::spawn),
    // Tickets opened for what would fail a build and closed once resolved, and the tracker token's
    // expiry read: hourly. The issue's claim keeps two instances off one ticket.
    ("ticket-sweep", crate::tracker::spawn),
    // The forges' discoveries, on every instance whatever runs the scans: the conditional take gives each run
    // to one of them, and a run whose instance died is resumed by the next turn of either.
    ("forge-discovery", crate::forges::worker::spawn),
    // Each forge connection's token expiry compared with the clock, hourly, every instance: the conditional
    // update of what was said lets one of them announce each change.
    ("forge-token-watch", crate::forges::token_watch::spawn),
    // How changes reach the branches the checklists' change_review lines ask about, read through each
    // repository's forge connection, hourly: each reading is claimed by a conditional update first, so one
    // instance calls the forge.
    ("change-reviews", crate::forges::reviews::spawn),
    // This month's compliance capture, rewritten at every pass, and the captures past the evidence
    // window purged: hourly. The unique key on period and framework keeps two instances to one row.
    ("compliance-history", crate::compliance_history::spawn),
    // The OWASP grid's weekly record, rewritten when six hours old (the unique key arbitrates two
    // instances), purged past the evidence window, and the model reviews a stopped process left running
    // settled as failed: hourly.
    ("owasp-weekly", crate::owasp::spawn),
    // CISA's KEV catalogue every six hours and FIRST's EPSS file daily, asked hourly: the sync row's
    // conditional claim gives each due synchronisation to one instance.
    ("threat-feeds", crate::threat_feeds::spawn),
    // The weekly posture report, offered hourly: the audit log's entry since Monday says whether it went.
    ("posture-digest", crate::posture_digest::spawn),
    // The weekly checklist reminders, offered hourly: one audit entry per recipient and week.
    ("checklist-reminders", crate::reminders::spawn),
    // The built-in worker: claims and runs scans on this instance's own executor when switched on, through
    // the queue and the result path an agent uses; idle where it is off. Its claims are conditional, so two
    // instances take a scan once.
    ("built-in-worker", crate::worker::spawn),
    // Scans needing a credential that no executor able to be handed it serves, said in the log once a
    // quarter hour while it holds — each instance counting its own built-in worker.
    ("credentialed-backlog", crate::credentialed_backlog::spawn),
    // The report plugins' worker: idle where there is no executor; the conditional take gives each run to
    // one instance, renewed while it is carried out.
    ("report-worker", crate::reports::spawn),
    // The runs no executor holds or will claim, failed — on every instance, executor or not, each minute.
    ("report-run-sweep", crate::reports::spawn_sweep),
    // The exports and documents of report runs past the evidence window, purged hourly.
    ("report-evidence-retention", crate::reports::spawn_retention),
    // Vault's token looked at each minute: its file read again, renewed at half its life, a refused one put in
    // the probe. Idle where Vault holds no custody; each instance tends its own token.
    ("vault-token", crate::kms::spawn_token_watch),
    // The audit chain's head stamped by the configured time-stamping authority, at its interval; idle without
    // one. Two instances may stamp one head twice: a duplicate anchor, harmless to every reader.
    ("audit-anchoring", crate::audit_anchoring::spawn),
    // The audit entries governance actions held in their transactions and nobody chained — a process stopped
    // between its commit and the chaining: each minute from the start. Moving one deletes its row under the
    // chain's lock, so two instances chain it once.
    ("audit-held", crate::audit_held::spawn),
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static STARTS: AtomicU32 = AtomicU32::new(0);

    /// Panics at its first two starts, then runs until stopped.
    fn flaky(_: (), _: Pulse) -> JoinHandle<()> {
        tokio::spawn(async {
            let start = STARTS.fetch_add(1, Ordering::SeqCst);
            assert!(start >= 2, "a job's turn went wrong");
            std::future::pending::<()>().await;
        })
    }

    fn quick() -> Supervision {
        Supervision {
            first_backoff: StdDuration::from_millis(10),
            max_backoff: StdDuration::from_millis(40),
            stable_after: StdDuration::from_millis(200),
        }
    }

    async fn until(health: &JobHealth, wanted: impl Fn(Option<JobState>) -> bool) -> bool {
        for _ in 0..300 {
            if wanted(health.state_of("flaky")) {
                return true;
            }
            tokio::time::sleep(StdDuration::from_millis(5)).await;
        }
        false
    }

    #[tokio::test]
    async fn a_panicking_job_is_reported_restarted_and_healthy_once_it_holds() {
        let health = Arc::new(JobHealth::default());
        let shutdown = CancellationToken::new();
        let supervisor = supervise(
            "flaky",
            flaky,
            (),
            Arc::clone(&health),
            shutdown.clone(),
            quick(),
        );
        assert!(
            until(&health, |state| state
                == Some(JobState::Failing { panics: 2 }))
            .await,
            "two panics in a row are reported: {:?}",
            health.state_of("flaky")
        );
        assert_eq!(health.failing(), vec!["flaky"]);
        // Started a third time, it holds: healthy once it has run the stable window.
        assert!(until(&health, |state| state == Some(JobState::Running)).await);
        assert_eq!(STARTS.load(Ordering::SeqCst), 3);
        assert!(health.failing().is_empty());

        shutdown.cancel();
        tokio::time::timeout(StdDuration::from_secs(2), supervisor)
            .await
            .map(drop)
            .unwrap_or_else(|_| panic!("the supervisor did not stop with the shutdown"));
        assert_eq!(health.state_of("flaky"), Some(JobState::Stopped));
    }

    #[tokio::test]
    async fn aborting_the_supervisor_stops_its_job() {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let held = Arc::new(Mutex::new(Some(tx)));
        let health = Arc::new(JobHealth::default());
        fn holds(
            sender: Arc<Mutex<Option<tokio::sync::oneshot::Sender<()>>>>,
            _: Pulse,
        ) -> JoinHandle<()> {
            tokio::spawn(async move {
                // Dropped — and the receiver told — only when this task ends.
                let _kept = sender.lock().unwrap_or_else(PoisonError::into_inner).take();
                std::future::pending::<()>().await;
            })
        }
        let supervisor = supervise(
            "holder",
            holds,
            held,
            health,
            CancellationToken::new(),
            quick(),
        );
        tokio::time::sleep(StdDuration::from_millis(20)).await;
        supervisor.abort();
        assert!(
            tokio::time::timeout(StdDuration::from_secs(2), rx)
                .await
                .is_ok(),
            "the job outlived its supervisor"
        );
    }

    static RETURNS: AtomicU32 = AtomicU32::new(0);

    /// Returns at once — a loop's `break` or `return` on a branch — without saying it is idle by design.
    fn returns(_: (), pulse: Pulse) -> JoinHandle<()> {
        tokio::spawn(async move {
            pulse.beat(StdDuration::from_secs(1));
            RETURNS.fetch_add(1, Ordering::SeqCst);
        })
    }

    #[tokio::test]
    async fn a_job_that_returns_unannounced_is_restarted_and_reported() {
        let health = Arc::new(JobHealth::default());
        let shutdown = CancellationToken::new();
        let supervisor = supervise(
            "returns",
            returns,
            (),
            Arc::clone(&health),
            shutdown.clone(),
            quick(),
        );
        let mut reported = false;
        for _ in 0..300 {
            if matches!(health.state_of("returns"), Some(JobState::Failing { panics }) if panics >= 2)
            {
                reported = true;
                break;
            }
            tokio::time::sleep(StdDuration::from_millis(5)).await;
        }
        assert!(reported, "{:?}", health.state_of("returns"));
        assert!(RETURNS.load(Ordering::SeqCst) >= 2, "started again");
        assert_eq!(health.failing(), vec!["returns"]);
        shutdown.cancel();
        let _ = tokio::time::timeout(StdDuration::from_secs(2), supervisor).await;
    }

    /// Says it has nothing to do here, then returns: the built-in worker where it is off.
    fn idles(_: (), pulse: Pulse) -> JoinHandle<()> {
        tokio::spawn(async move { pulse.idle() })
    }

    #[tokio::test]
    async fn a_job_idle_by_design_is_idle_and_not_restarted() {
        let health = Arc::new(JobHealth::default());
        let shutdown = CancellationToken::new();
        let supervisor = supervise(
            "idles",
            idles,
            (),
            Arc::clone(&health),
            shutdown.clone(),
            quick(),
        );
        let mut idle = false;
        for _ in 0..300 {
            if health.state_of("idles") == Some(JobState::Idle) {
                idle = true;
                break;
            }
            tokio::time::sleep(StdDuration::from_millis(5)).await;
        }
        assert!(idle, "{:?}", health.state_of("idles"));
        assert!(health.failing().is_empty());
        shutdown.cancel();
        let _ = tokio::time::timeout(StdDuration::from_secs(2), supervisor).await;
        assert_eq!(health.state_of("idles"), Some(JobState::Stopped));
    }

    /// Beats once, saying its next pass is a second away, then hangs on an await for ever.
    fn hangs(_: (), pulse: Pulse) -> JoinHandle<()> {
        tokio::spawn(async move {
            pulse.beat(StdDuration::from_secs(1));
            std::future::pending::<()>().await;
        })
    }

    #[tokio::test]
    async fn a_job_hung_on_an_await_is_reported_stalled_once_its_beat_is_overdue() {
        let health = Arc::new(JobHealth::default());
        let shutdown = CancellationToken::new();
        let supervisor = supervise(
            "hangs",
            hangs,
            (),
            Arc::clone(&health),
            shutdown.clone(),
            quick(),
        );
        // Its beat, not the start's ten minutes, is what it is held to.
        let mut beaten = false;
        for _ in 0..300 {
            if health
                .beats
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get("hangs")
                .is_some_and(|beat| beat.next_within == StdDuration::from_secs(1))
            {
                beaten = true;
                break;
            }
            tokio::time::sleep(StdDuration::from_millis(5)).await;
        }
        assert!(beaten);
        let now = Monotonic::now();
        assert!(health.stalled_at(now).is_empty(), "within its allowance");
        let allowance = StdDuration::from_secs(1) * LIVENESS_FACTOR + LIVENESS_SLACK;
        assert!(
            health
                .stalled_at(now + allowance - StdDuration::from_secs(1))
                .is_empty(),
            "not before the factor and the slack"
        );
        assert_eq!(
            health.stalled_at(now + allowance + StdDuration::from_secs(1)),
            vec!["hangs"]
        );
        // A job that is not running — stopped, idle — is never stalled.
        shutdown.cancel();
        let _ = tokio::time::timeout(StdDuration::from_secs(2), supervisor).await;
        assert!(health.stalled_at(now + allowance * 10).is_empty());
    }

    #[test]
    fn the_pause_doubles_up_to_its_cap() {
        let policy = Supervision::default();
        assert_eq!(policy.backoff(1), StdDuration::from_secs(1));
        assert_eq!(policy.backoff(2), StdDuration::from_secs(2));
        assert_eq!(policy.backoff(5), StdDuration::from_secs(16));
        assert_eq!(policy.backoff(40), StdDuration::from_secs(300));
    }

    #[test]
    fn every_job_is_composed_once() {
        let names: Vec<&str> = JOBS.iter().map(|(name, _)| *name).collect();
        let distinct: std::collections::BTreeSet<&str> = names.iter().copied().collect();
        assert_eq!(names.len(), distinct.len(), "{names:?}");
        assert_eq!(names.len(), 22, "{names:?}");
    }
}
