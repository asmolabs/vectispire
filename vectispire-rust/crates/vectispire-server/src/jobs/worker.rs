//! The built-in worker: this control plane claims scans and runs them itself — Java's `ScanWorker`,
//! `ScanDispatcher.dispatch` and `BuiltInWorker`, switched by `VECTISPIRE_EMBEDDED_WORKER` (on by default).
//!
//! **It has no privilege.** It claims as an agent does — the same queue, the same lease, the same ownership
//! check, the same retries — and its result goes through the one path an agent's upload takes
//! ([`crate::results::take`]), so a scan run here is folded exactly as an agent's is. What differs is where the
//! task's credential and supplies come from: it runs in this process, so the task's key is opened here and
//! never sealed, and the rule set and the plugin manifests are read from the tables rather than fetched over
//! the protocol ([`Stored`]). The executor is the scanning library's, as on an agent — Docker, behind
//! [`vectispire_scanning::runner::ContainerExecutor`].
//!
//! **Wired, or it is not a worker.** Java's built-in worker claimed nothing for as long as it existed, because
//! no bean supplied its runner: every scan stayed `pending`, silently. Here the executor is composed by `main`
//! from the switch ([`BuiltInWorker::on`]), started by [`crate::maintenance::spawn`], and a test runs that
//! composition until a queued scan completes.
//!
//! **Asked before the claim**: a round asks its executor first, as an agent's does, and a daemon that does not
//! answer claims nothing — the agents screen shows its answer (`GET /api/v1/admin/agents/built-in-worker`).
//! **Its room is its own**: `VECTISPIRE_SCAN_MAX_CONCURRENT` less the scans it holds, whatever the agents run.
//! **One round at a time**, sequential: how much fits was decided by the number claimed, and five scans at once
//! on a machine that supports one make five time out. **Renewed while it runs**, every third of the lease.

use crate::dispatch::{self, Attempt};
use crate::results::{self, Taken};
use crate::state::AppState;
use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use vectispire_domain::agent::{Executor as Reported, ExecutorTarget, Executors};
use vectispire_domain::agent_activity::{BuiltInTaker, BuiltInWorkerState};
use vectispire_domain::failure::FailureKind;
use vectispire_domain::plugins::PluginManifest;
use vectispire_domain::plugins::PluginManifestExt;
use vectispire_domain::rules::{self, StoredFile};
use vectispire_domain::scan_artifacts::ScanArtifacts;
use vectispire_domain::task::{PluginRef, ScanTask, Target};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::secret::Secret;
use vectispire_scanning::executor::{
    Assignment, Credentials, ExecutionError, Executor, Fetched, HttpsToken, Probe, Source,
    Supplies, SupplyError,
};
use vectispire_storage::{Database, plugins, queue, tasks};

/// Where a failed attempt of this worker is said to have failed, in the scan's sentence.
const PLACE: &str = "on the built-in worker";

/// `vectispire.worker.*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerSettings {
    /// `VECTISPIRE_EMBEDDED_WORKER`, on by default: off, this control plane scans nothing itself.
    pub enabled: bool,
    /// `VECTISPIRE_SCAN_MAX_CONCURRENT`: how many scans this host runs at once, two by default, at least one —
    /// refused at start below that, never read as another number.
    pub max_concurrent: u32,
    /// `VECTISPIRE_WORKER_LABELS`: this host's capabilities. Empty by default, so it takes only work that
    /// requires no label — "matches everything" would make targeting useless on a single-instance install.
    pub labels: Vec<String>,
    /// `VECTISPIRE_WORKER_INTERVAL`: the pause between two rounds, fifteen seconds by default.
    pub interval: std::time::Duration,
}

impl Default for WorkerSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            max_concurrent: 2,
            labels: Vec::new(),
            interval: std::time::Duration::from_secs(15),
        }
    }
}

/// A boxed future, as [`ScanExecutor`] returns one.
pub(crate) type Boxed<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// An agent crate [`Executor`] behind a pointer: chosen once at start, held by the state.
pub trait ScanExecutor: Send + Sync + std::fmt::Debug {
    fn kind(&self) -> &'static str;
    fn probe(&self) -> Boxed<'_, Probe>;
    fn run<'a>(
        &'a self,
        assignment: &'a Assignment,
        supplies: &'a Supplies,
    ) -> Boxed<'a, Result<ScanArtifacts, ExecutionError>>;

    /// The Docker daemon it starts its containers on, when it does: what the worker labels with its identity,
    /// sweeps of a previous process's leftovers and waits for at shutdown. `None` for an executor that starts
    /// nothing of its own (a test's).
    fn docker(&self) -> Option<&vectispire_scanning::docker::Docker> {
        None
    }
}

/// The executor `main` composes: the scanning library's on a Docker daemon, which it names to the worker.
#[derive(Debug)]
pub(crate) struct DockerScans(
    vectispire_scanning::runner::ContainerExecutor<vectispire_scanning::docker::Docker>,
);

impl ScanExecutor for DockerScans {
    fn kind(&self) -> &'static str {
        Executor::kind(&self.0)
    }

    fn probe(&self) -> Boxed<'_, Probe> {
        Box::pin(Executor::probe(&self.0))
    }

    fn run<'a>(
        &'a self,
        assignment: &'a Assignment,
        supplies: &'a Supplies,
    ) -> Boxed<'a, Result<ScanArtifacts, ExecutionError>> {
        Box::pin(Executor::run(&self.0, assignment, supplies))
    }

    fn docker(&self) -> Option<&vectispire_scanning::docker::Docker> {
        Some(self.0.containers())
    }
}

impl<E: Executor + std::fmt::Debug> ScanExecutor for E {
    fn kind(&self) -> &'static str {
        Executor::kind(self)
    }

    fn probe(&self) -> Boxed<'_, Probe> {
        Box::pin(Executor::probe(self))
    }

    fn run<'a>(
        &'a self,
        assignment: &'a Assignment,
        supplies: &'a Supplies,
    ) -> Boxed<'a, Result<ScanArtifacts, ExecutionError>> {
        Box::pin(Executor::run(self, assignment, supplies))
    }
}

/// The executor `main` composes when the switch is on — Java's `ScanningConfiguration.scanRunner`: the agent's
/// Docker executor on the daemon `VECTISPIRE_DOCKER_HOST` or `DOCKER_HOST` names, with the control plane's
/// own settings — the scanner images (`VECTISPIRE_IMAGE_*`, blank keeps the pinned digest), the plugins'
/// mirror and signer requirement, the matcher's database directory, a host key accepted on first contact and
/// refused once changed, and a repository with no key cloned with this host's own SSH unless
/// `VECTISPIRE_HOST_SSH=false`. **Refused at start**, naming the setting, rather than discovered at the first
/// scan: a misconfigured executor that started would claim scans and fail every one.
///
/// # Errors
/// The setting refused, in a sentence.
pub fn docker_executor(
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Arc<dyn ScanExecutor>, String> {
    use vectispire_scanning::clone::{HostKeyPolicy, WithoutKey};
    use vectispire_scanning::container::Limits;
    use vectispire_scanning::docker::Docker;
    use vectispire_scanning::images::ScannerImages;
    use vectispire_scanning::plugins::{PluginSettings, require_mirror};
    use vectispire_scanning::runner::{ContainerExecutor, ScanSettings};
    use vectispire_scanning::vulnerability_db::VulnerabilityDatabase;
    let text = |name: &str| {
        env(name)
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    };
    let flag = |name: &'static str, default: bool| {
        crate::config::boolean(env, name, default).map_err(|refused| refused.to_string())
    };
    let images = ScannerImages::pinned().with_overrides(env);
    let registry_mirror = text("VECTISPIRE_PLUGIN_REGISTRY")
        .map(|mirror| require_mirror(&mirror))
        .transpose()
        .map_err(|refused| format!("VECTISPIRE_PLUGIN_REGISTRY: {refused}"))?;
    let database_root = text("VECTISPIRE_VULNERABILITY_DB_DIR").map_or_else(
        VulnerabilityDatabase::default_root,
        std::path::PathBuf::from,
    );
    let home = text("HOME")
        .map(std::path::PathBuf::from)
        .unwrap_or_default();
    let settings = ScanSettings {
        database: VulnerabilityDatabase::new(&images.grype, &database_root),
        images,
        plugins: PluginSettings {
            registry_mirror,
            signature_required: flag("VECTISPIRE_PLUGIN_SIGNATURE_REQUIRED", true)?,
        },
        host_keys: HostKeyPolicy::AcceptNew(home.join(".ssh").join("known_hosts")),
        without_key: if flag("VECTISPIRE_HOST_SSH", true)? {
            WithoutKey::HostSsh
        } else {
            WithoutKey::None
        },
        // The control plane's own rules are the bundled ones, or the uploaded set a task names.
        operator_rules: None,
        evidence_raw_cap: vectispire_domain::scan_evidence::raw_cap(
            text(vectispire_domain::scan_evidence::RAW_CAP_VARIABLE).as_deref(),
        )
        .map_err(|refused| {
            format!(
                "{}: {refused}",
                vectispire_domain::scan_evidence::RAW_CAP_VARIABLE
            )
        })?,
    };
    let docker = Docker::from_env(env, Limits::default_for_host())
        .map_err(|refused| format!("the built-in worker's container endpoint: {refused}"))?;
    Ok(Arc::new(DockerScans(ContainerExecutor::new(
        "docker", docker, settings,
    ))))
}

/// What the executor said at a round, and when it was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Check {
    executors: Executors,
    at: Instant,
}

/// The worker as this instance runs it.
#[derive(Debug)]
struct Running {
    executor: Arc<dyn ScanExecutor>,
    settings: WorkerSettings,
    /// What it calls itself in `claimed_by`: the host **and** a unique suffix — two instances on one host
    /// sharing an identity would steal each other's leases without the ownership check noticing. Its containers
    /// carry it too ([`vectispire_scanning::docker::WORKER_LABEL`]).
    identity: String,
    /// The host the identity begins with (`HOSTNAME`), when known: whose leftovers a sweep looks at. Unknown,
    /// nothing is swept — every such process calls itself `control-plane/…`, and one installation's could be
    /// another's on a shared daemon.
    host: Option<String>,
    /// The last round's answer, this instance's own: every instance runs its own worker.
    check: Mutex<Option<Check>>,
}

/// The built-in worker: off, or on with its executor. Cheap to clone. Off by default — the state a test
/// starts from; `main` composes it from [`WorkerSettings`].
#[derive(Debug, Clone, Default)]
pub struct BuiltInWorker(Option<Arc<Running>>);

impl BuiltInWorker {
    #[must_use]
    pub const fn off() -> Self {
        Self(None)
    }

    /// Switched on, with the executor that runs its scans.
    #[must_use]
    pub fn on(executor: Arc<dyn ScanExecutor>, settings: WorkerSettings) -> Self {
        Self::on_instance(executor, settings, &crate::state::Instance::default())
    }

    /// [`Self::on`], its claims taken under this process's name (`HOSTNAME`, read once by the configuration).
    #[must_use]
    pub fn on_instance(
        executor: Arc<dyn ScanExecutor>,
        settings: WorkerSettings,
        instance: &crate::state::Instance,
    ) -> Self {
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let identity = format!("{}/{}", instance.host_or_default(200), &suffix[..8]);
        if let Some(docker) = executor.docker() {
            docker.serve_built_in(&identity);
        }
        Self(Some(Arc::new(Running {
            executor,
            identity,
            host: instance.host().map(|host| host.chars().take(200).collect()),
            settings,
            check: Mutex::new(None),
        })))
    }

    /// Waits, at most `within`, for the removal of the containers its stopped scans left — the shutdown's last
    /// step. `true` when there is nothing left to wait for.
    pub async fn settle(&self, within: std::time::Duration) -> bool {
        match self
            .0
            .as_deref()
            .and_then(|running| running.executor.docker())
        {
            Some(docker) => docker.settle(within).await,
            None => true,
        }
    }

    /// Switched on with an executor: the one case in which it claims anything.
    #[must_use]
    pub(crate) const fn runs(&self) -> bool {
        self.0.is_some()
    }

    /// What it writes in `claimed_by`; `None` when it does not run.
    #[must_use]
    pub fn identity(&self) -> Option<&str> {
        self.0.as_deref().map(|running| running.identity.as_str())
    }

    fn last_check(&self) -> Option<Check> {
        self.0.as_deref().and_then(|running| {
            running
                .check
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        })
    }

    /// How the queue counts it — `None` when it does not run: its labels, and the kinds of target it can be
    /// handed now, every kind before its first round has asked.
    #[must_use]
    pub fn taker(&self) -> Option<BuiltInTaker> {
        let running = self.0.as_deref()?;
        Some(BuiltInTaker {
            labels: running.settings.labels.iter().cloned().collect(),
            targets: Executors::claimable(self.last_check().as_ref().map(|c| &c.executors)),
        })
    }

    /// For the agents screen.
    #[must_use]
    pub fn state(&self) -> BuiltInWorkerState {
        let check = self.last_check();
        BuiltInWorkerState {
            enabled: self.runs(),
            runs_scans: self.runs(),
            executors: check
                .as_ref()
                .map(|c| c.executors.0.clone())
                .unwrap_or_default(),
            checked_at: check.map(|c| c.at),
        }
    }
}

/// What one round did: claimed, of which completed and failed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Dispatched {
    pub claimed: usize,
    pub completed: usize,
    pub failed: usize,
}

/// The worker's supplies from this control plane's own tables: the rule set a task names by its hash, the
/// manifest a plugin reference names — **checked against its digest**, as an agent checks what it fetches.
#[derive(Debug, Clone)]
pub(crate) struct Stored(pub Database);

impl Source for Stored {
    fn rule_set<'a>(&'a self, hash: &'a str) -> Fetched<'a, Vec<StoredFile>> {
        Box::pin(async move {
            let unavailable = |why: String| SupplyError::Unavailable(why);
            let stored = tasks::rules_by_hash(&self.0, hash)
                .await
                .map_err(|e| unavailable(e.to_string()))?
                .ok_or_else(|| unavailable(format!("No rule set with hash {hash}.")))?;
            rules::read_files(&stored.files).ok_or_else(|| {
                unavailable(format!(
                    "The stored rules of set {} cannot be read back.",
                    stored.id
                ))
            })
        })
    }

    fn plugin<'a>(&'a self, reference: &'a PluginRef) -> Fetched<'a, PluginManifest> {
        Box::pin(async move {
            let absent = || {
                SupplyError::Unavailable(format!(
                    "No plugin {} with manifest {} is registered.",
                    reference.id, reference.digest
                ))
            };
            let stored = plugins::manifest(&self.0, &reference.id, &reference.digest)
                .await
                .map_err(|e| SupplyError::Unavailable(e.to_string()))?
                .ok_or_else(absent)?;
            PluginManifest::named_by(&stored, &reference.digest)
                .map_err(|e| SupplyError::Unavailable(e.to_string()))?
                .ok_or_else(absent)
        })
    }
}

/// The executor's answer as the agents screen and the claim read it: one executor, bounded as an agent's
/// report is.
fn reported(kind: &str, probe: &Probe) -> Executors {
    Executors(vec![Reported {
        kind: Some(kind.to_owned()),
        available: probe.unavailable.is_none(),
        targets: probe
            .targets
            .iter()
            .map(|t| t.wire_name().to_owned())
            .collect(),
        detail: probe.unavailable.clone(),
    }])
    .bounded()
}

/// One round: the executor asked, then what this worker has room for claimed and run, one after the other.
/// Nothing when the worker is off. Never fails: a passing database outage is logged, and the next round
/// tries again.
pub async fn round(state: &AppState) -> Dispatched {
    let Some(running) = state.work.worker.0.as_deref() else {
        return Dispatched::default();
    };
    match dispatch_round(state, running).await {
        Ok(done) => {
            if done.claimed > 0 {
                tracing::info!(
                    claimed = done.claimed,
                    completed = done.completed,
                    failed = done.failed,
                    "built-in worker round"
                );
            }
            done
        }
        Err(error) => {
            tracing::error!(?error, "the built-in worker's round failed");
            Dispatched::default()
        }
    }
}

async fn dispatch_round(
    state: &AppState,
    running: &Running,
) -> Result<Dispatched, crate::error::ApiError> {
    let probe = running.executor.probe().await;
    let executors = reported(running.executor.kind(), &probe);
    let runnable = Executors::claimable(Some(&executors));
    let previous = {
        let mut check = running
            .check
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        check.replace(Check {
            executors: executors.clone(),
            at: state.clock.now(),
        })
    };
    if runnable.is_empty() {
        // Said when the answer changes, not at every round of a daemon that stays down.
        if previous.is_none_or(|p| p.executors != executors) {
            tracing::warn!(
                detail = probe.unavailable.as_deref().unwrap_or(""),
                "the built-in worker claims nothing: its executor cannot run a scan"
            );
        }
        return Ok(Dispatched::default());
    }

    // This worker's own scans, not the queue's: a fleet holding a hundred left it idle on a machine doing
    // nothing. A lapsed lease is not counted — nobody runs it.
    let held = queue::count_held(&state.db, &running.identity, state.clock.now()).await?;
    let room = usize::try_from(i64::from(running.settings.max_concurrent) - held).unwrap_or(0);
    if room == 0 {
        return Ok(Dispatched::default());
    }
    let claimed = claim(state, running, room, &runnable).await?;
    let supplies = Supplies::from_source(Arc::new(Stored(state.db.clone())));
    let mut done = Dispatched {
        claimed: claimed.len(),
        ..Dispatched::default()
    };
    for (scan, attempt) in claimed {
        if execute(state, running, &supplies, scan, attempt).await {
            done.completed += 1;
        } else {
            done.failed += 1;
        }
    }
    Ok(done)
}

/// Up to `room` pending scans this worker's labels and executor allow, in claim order, each taken by a
/// conditional update — a scan another worker took meanwhile is read again, a bounded number of times.
async fn claim(
    state: &AppState,
    running: &Running,
    room: usize,
    runnable: &BTreeSet<ExecutorTarget>,
) -> Result<Vec<(i64, i32)>, crate::error::ApiError> {
    let mut claimed = Vec::new();
    for _ in 0..state.work.queue.claim_attempts {
        let now = state.clock.now();
        let page = queue::candidates(&state.db, &running.settings.labels, now, None).await?;
        let wanted: Vec<i64> = page
            .iter()
            .filter(|c| runnable.contains(&dispatch::target_of(c)))
            .filter(|c| !claimed.iter().any(|(id, _)| *id == c.id))
            .take(room - claimed.len())
            .map(|c| c.id)
            .collect();
        if wanted.is_empty() {
            break;
        }
        for scan in wanted {
            if let Some(attempt) = queue::take(
                &state.db,
                scan,
                &running.identity,
                now,
                now + state.work.queue.lease,
            )
            .await?
            {
                claimed.push((scan, attempt));
            }
        }
        if claimed.len() >= room {
            break;
        }
    }
    Ok(claimed)
}

/// The lease of a running scan renewed every third of its length, so two renewals can be lost before it
/// lapses; stopped when dropped. A failed renewal is logged and the next one tried: the scan is not
/// interrupted, and if it was taken over the write says so.
struct LeaseKeeper(tokio::task::JoinHandle<()>);

impl LeaseKeeper {
    fn start(state: &AppState, scan: i64, worker: &str) -> Self {
        let (state, worker) = (state.clone(), worker.to_owned());
        let lease = state.work.queue.lease;
        let period = std::time::Duration::from_millis(
            u64::try_from(lease.whole_milliseconds() / 3)
                .unwrap_or(1_000)
                .max(1_000),
        );
        Self(tokio::spawn(async move {
            let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            loop {
                tick.tick().await;
                let until = state.clock.now() + lease;
                match queue::renew_lease(&state.db, scan, &worker, until).await {
                    Ok(true) => {}
                    Ok(false) => tracing::warn!(
                        scan,
                        "the scan is no longer this worker's — its results will be discarded"
                    ),
                    Err(error) => tracing::warn!(scan, %error, "lease renewal failed"),
                }
            }
        }))
    }
}

impl Drop for LeaseKeeper {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The task's credentials taken out into the executor's, held for this run only; the clear values kept
/// beside them, for scrubbing a failure's reason.
fn assignment(scan: i64, attempt: i32, mut task: ScanTask) -> (Assignment, Vec<Secret>) {
    let mut credentials = Credentials::default();
    let mut secrets = Vec::new();
    if let Target::Repository(repository) = &mut task.target {
        if let Some(key) = repository.private_key.take() {
            secrets.push(key.clone());
            credentials.deployment_key = Some(key);
        }
        if let Some(https) = repository.https.take() {
            secrets.push(https.token.clone());
            credentials.https = Some(HttpsToken {
                host: https.host,
                username: https.username,
                token: https.token,
            });
        }
    }
    (
        Assignment {
            scan_id: scan,
            attempt,
            task,
            credentials,
        },
        secrets,
    )
}

/// Runs one claimed scan and writes its result; `true` when it finished normally.
async fn execute(
    state: &AppState,
    running: &Running,
    supplies: &Supplies,
    scan: i64,
    attempt: i32,
) -> bool {
    let worker = running.identity.as_str();
    let held = Attempt {
        scan,
        worker,
        attempt,
    };
    let fail = |kind: FailureKind, reason: String, secrets: Vec<Secret>| async move {
        let secrets: Vec<&str> = secrets.iter().map(Secret::expose).collect();
        if let Err(error) =
            dispatch::end_attempt(state, &held, kind, PLACE, &reason, &secrets).await
        {
            tracing::error!(
                scan,
                ?error,
                "the failed attempt could not be ended; its lease will lapse"
            );
        }
        false
    };
    // Renewed before it starts: a round claims several scans and runs them one after the other, all leased
    // from the claim — the third could lapse before it began, be reclaimed elsewhere, and run twice.
    match queue::renew_lease(
        &state.db,
        scan,
        worker,
        state.clock.now() + state.work.queue.lease,
    )
    .await
    {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!(scan, "the scan was taken over before it started — skipped");
            return false;
        }
        Err(error) => {
            tracing::warn!(scan, %error, "the scan's lease could not be renewed before it started");
            return false;
        }
    }
    let keeper = LeaseKeeper::start(state, scan, worker);
    // The built-in worker runs inside the control plane and always receives the key.
    let task = match dispatch::task(state, scan, true).await {
        Ok(Ok(task)) => task,
        Ok(Err(refused)) => return fail(FailureKind::Permanent, refused, Vec::new()).await,
        Err(error) => return fail(FailureKind::Transient, error.detail, Vec::new()).await,
    };
    let (assignment, secrets) = assignment(scan, attempt, task);
    // Outside a transaction, deliberately: a run lasts minutes.
    let ran = running.executor.run(&assignment, supplies).await;
    drop(keeper);
    let artifacts = match ran {
        Ok(artifacts) => artifacts,
        // The agents' rule: a step that failed inside a scan that ran is in the artifacts, absent; this is a
        // scan that could not run at all, and the kind decides between waiting and failing.
        Err(failed) => return fail(failed.kind, failed.reason, secrets).await,
    };
    let command_entries = artifacts
        .evidence
        .as_ref()
        .map(vectispire_domain::scan_evidence::audit_command_entries)
        .unwrap_or_default();
    let audit = |now| {
        let mut messages = Vec::with_capacity(1 + command_entries.len());
        let accepted = vectispire_domain::outbox::agent_result_audit::Queued {
            scan_id: scan,
            description: format!("Result accepted from agent \"built-in-worker\" at {now}."),
            agent_name: "built-in-worker".to_owned(),
            ip_address: None,
            user_agent: None,
        };
        messages.push(
            vectispire_domain::outbox::Outgoing::new(
                vectispire_domain::outbox::agent_result_audit::TYPE,
                &accepted,
            )
            .map_err(|error| crate::error::ApiError::internal(&error))?,
        );
        for entry in &command_entries {
            let queued = vectispire_domain::outbox::agent_result_audit::Queued {
                scan_id: scan,
                description: entry.clone(),
                agent_name: "built-in-worker".to_owned(),
                ip_address: None,
                user_agent: None,
            };
            messages.push(
                vectispire_domain::outbox::Outgoing::new(
                    vectispire_domain::outbox::agent_result_audit::TYPE,
                    &queued,
                )
                .map_err(|error| crate::error::ApiError::internal(&error))?,
            );
        }
        Ok(messages)
    };
    match results::take(state, scan, worker, &artifacts, audit).await {
        Ok(Taken::Accepted) => true,
        Ok(Taken::NoLongerYours) => {
            tracing::warn!(
                scan,
                "the scan was taken over by another worker while it ran — results discarded"
            );
            true
        }
        // The write rolled back and the scan is still this worker's, as an agent's is when its upload fails:
        // a transient failure, without the lapse's wait.
        Err(error) => fail(FailureKind::Transient, error.detail, secrets).await,
    }
}

/// The containers a previous process of this host's built-in worker left — killed, or stopped before its
/// removals ended — removed, each identity only once no live lease is held under it: an identity holding one
/// is another instance's, running, on the same host and database. How many containers went. Never fails: a
/// daemon or a database that does not answer leaves them for the next sweep.
pub async fn sweep_leftovers(state: &AppState) -> usize {
    let Some(running) = state.work.worker.0.as_deref() else {
        return 0;
    };
    let Some(docker) = running.executor.docker() else {
        return 0;
    };
    let Some(host) = running.host.as_deref() else {
        return 0;
    };
    let identities = match docker.built_in_leftovers(host).await {
        Ok(identities) => identities,
        Err(failed) => {
            tracing::warn!(%failed, "the built-in worker's leftover containers could not be listed");
            return 0;
        }
    };
    let mut swept = 0;
    for identity in identities {
        match queue::count_held(&state.db, &identity, state.clock.now()).await {
            Ok(0) => {}
            Ok(_) => continue,
            Err(error) => {
                tracing::warn!(%error, identity, "a leftover's lease could not be read; it is kept");
                continue;
            }
        }
        match docker.sweep_built_in(&identity).await {
            Ok(removed) => swept += removed,
            Err(failed) => tracing::warn!(%failed, identity, "a leftover could not be removed"),
        }
    }
    if swept > 0 {
        tracing::info!(
            swept,
            "removed the scanner containers a previous run of this host's built-in worker left"
        );
    }
    swept
}

/// How many rounds pass between two sweeps after the first, at start: a process killed moments ago still
/// holds its lease, and its containers are swept once it lapses.
const SWEEP_EVERY: u32 = 20;

/// What one scan of a round is allowed before the worker's heartbeat calls it stalled: a dozen steps of the
/// scanner timeout's fifteen minutes, with room. A round runs its scans one after the other.
const SCAN_ALLOWANCE: std::time::Duration = std::time::Duration::from_secs(3 * 3_600);

/// The worker's turns, one at a time, `interval` apart — on every instance whose worker runs; idle where it
/// does not. Its first act is to sweep what a previous process left ([`sweep_leftovers`]). A round never fails:
/// a passing outage must not stop the schedule.
pub(crate) fn spawn(
    state: AppState,
    pulse: crate::maintenance::Pulse,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Some((interval, room)) = state
            .work
            .worker
            .0
            .as_deref()
            .map(|r| (r.settings.interval, r.settings.max_concurrent))
        else {
            pulse.idle();
            return;
        };
        let round_within = interval.saturating_add(SCAN_ALLOWANCE.saturating_mul(room.max(1)));
        let mut rounds: u32 = 0;
        loop {
            pulse.beat(round_within);
            if rounds.is_multiple_of(SWEEP_EVERY) {
                sweep_leftovers(&state).await;
            }
            rounds = rounds.wrapping_add(1);
            tokio::time::sleep(interval).await;
            round(&state).await;
        }
    })
}
