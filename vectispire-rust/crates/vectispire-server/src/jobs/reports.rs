//! The report plugins' executor at work (decision 0035 §2) — Java's `ReportExecutor`, `ReportWorker`,
//! `ReportQueue`, `ReportExecution`, `ReportPackager`, `ReportRunSweepTask` and `ReportEvidenceRetentionTask`.
//!
//! **On the control plane's own container endpoint, never an agent** — the Docker endpoint
//! `VECTISPIRE_DOCKER_HOST` or `DOCKER_HOST` names (the socket proxy of the shipped composition), under the
//! built-in worker's switch, `VECTISPIRE_EMBEDDED_WORKER`: switched off, this control plane has no executor, a
//! request is refused `report-executor-unavailable`, and the worker claims nothing it could not run.
//!
//! **A claimed run, carried out** ([`execute`]): what the request could not settle is settled again — the
//! plugin still on, enabled and approved, its manifest reading an export major this build produces, the
//! requester still active and seeing the whole project —, the export built for the requester as they see the
//! project *now*, the plugin run, the file held to its declared type ([`report_output`]), then signed and
//! packaged with its provenance ([`report_package`]) and stored with the run's end **in one transaction**.
//! Every write names the run's state and its claimant: an executor whose lease lapsed writes nothing.
//!
//! **A lease, renewed, and no retry**: a run in hand is renewed every third of its lease; one past it was left
//! by an executor that stopped — failed `executor_lost`, never requeued (a report describes the instant it was
//! asked for). A run nobody claims for a whole lease while no executor is at work is failed
//! `executor_unavailable`. Both sweeps run on **every** instance, executor or not ([`spawn_sweep`]).
//!
//! **Audited** in the requester's name: `PROJECT_EXPORTED` (`VECTI-SEC-032`) once the export reached the
//! plugin's container, then `REPORT_PRODUCED`, `REPORT_FAILED` or `REPORT_REFUSED` (`VECTI-SEC-033`).

use crate::error::ApiError;
use crate::project_export::{self, Requester};
use crate::state::AppState;
use axum::http::StatusCode;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tokio::sync::Semaphore;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::project_export as doc;
use vectispire_domain::report_output::{self, Verdict};
use vectispire_domain::report_package::{self as report_package, PAYLOAD_TYPE, Provenance};
use vectispire_domain::report_plugins::ReportPluginManifestExt;
use vectispire_domain::report_plugins::{
    EXPORT_MAJOR, EXPORT_NAME, MAX_TIMEOUT_SECONDS, ReportPluginManifest,
};
use vectispire_domain::report_runs::{
    Outcome, RunReason, RunState, bounded_detail, ceiling, sweep,
};
use vectispire_kernel::digest::sha256_hex;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_storage::audit::Record;
use vectispire_storage::report_runs::{self as store, Claimed, Ending, Kept};

/// A boxed future, as the executor's trait object returns one.
pub type Rendering<'a> = Pin<Box<dyn Future<Output = Outcome> + Send + 'a>>;

/// Where a report plugin runs: renders the export with the plugin — its signer verified, in the closed
/// shape — and says what came of it. A trait so that a test hands in its own.
pub trait ReportExecutor: Send + Sync + std::fmt::Debug {
    fn render<'a>(&'a self, manifest: &'a ReportPluginManifest, export: &'a [u8]) -> Rendering<'a>;

    /// Waits, at most `grace`, for the removal of the containers its stopped runs left; `true` when there is
    /// nothing left to wait for.
    fn settle(
        &self,
        _grace: std::time::Duration,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        Box::pin(std::future::ready(true))
    }
}

/// The control plane's container endpoint: the Docker backend the agent's executor uses.
#[derive(Debug)]
pub struct DockerExecutor {
    docker: vectispire_scanning::docker::Docker,
    /// `VECTISPIRE_PLUGIN_REGISTRY`: the scanner plugins' mirror, which must carry the signatures too. The
    /// scanner plugins' `plugin-signature-required` is deliberately not read: a report plugin's signer is
    /// required whatever it says.
    mirror: Option<String>,
}

impl DockerExecutor {
    /// The daemon `VECTISPIRE_DOCKER_HOST` or `DOCKER_HOST` names, or the first socket found.
    ///
    /// # Errors
    /// A daemon address that cannot be spoken to.
    pub fn from_env(
        env: &dyn Fn(&str) -> Option<String>,
        mirror: Option<String>,
    ) -> Result<Self, String> {
        let docker = vectispire_scanning::docker::Docker::from_env(
            env,
            vectispire_scanning::container::Limits::default_for_host(),
        )
        .map_err(|refused| refused.to_string())?;
        Ok(Self { docker, mirror })
    }

    /// Waits, at most `grace`, for the removal of the containers its stopped runs left.
    pub async fn settle(&self, grace: std::time::Duration) -> bool {
        self.docker.settle(grace).await
    }
}

impl ReportExecutor for DockerExecutor {
    fn render<'a>(&'a self, manifest: &'a ReportPluginManifest, export: &'a [u8]) -> Rendering<'a> {
        Box::pin(vectispire_scanning::report::render(
            &self.docker,
            self.mirror.as_deref(),
            manifest,
            export,
        ))
    }

    fn settle(
        &self,
        grace: std::time::Duration,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        Box::pin(self.docker.settle(grace))
    }
}

/// `vectispire.reports.*` and the built-in worker's switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportSettings {
    /// `VECTISPIRE_EMBEDDED_WORKER` (on by default): whether this control plane has a container endpoint.
    pub executor: bool,
    /// `VECTISPIRE_REPORT_CONCURRENCY`: runs carried out at once, two by default, at least one.
    pub concurrency: usize,
    /// `VECTISPIRE_REPORT_INTERVAL`: how often the worker looks for waiting runs, ten seconds by default.
    pub interval: std::time::Duration,
    /// `VECTISPIRE_PLUGIN_REGISTRY`, checked as a mirror.
    pub mirror: Option<String>,
}

impl Default for ReportSettings {
    fn default() -> Self {
        Self {
            executor: true,
            concurrency: 2,
            interval: std::time::Duration::from_secs(10),
            mirror: None,
        }
    }
}

/// `ReportQueue.LEASE`: the longest timeout a manifest may declare, the verifier's two minutes before it,
/// and the ten minutes decision 0035 gives a lost executor.
#[must_use]
pub fn standard_lease() -> Duration {
    Duration::seconds(i64::from(MAX_TIMEOUT_SECONDS)) + Duration::minutes(12)
}

/// The executor this instance has, and how its worker turns.
#[derive(Debug, Clone)]
pub struct Reports {
    executor: Option<Arc<dyn ReportExecutor>>,
    interval: std::time::Duration,
    lease: Duration,
    /// What this executor calls itself in `claimed_by`: the host and a unique suffix, so two instances on
    /// one host never share a claim; the name cut to what the column holds with the suffix.
    owner: String,
    slots: Arc<Semaphore>,
}

impl Default for Reports {
    /// No executor: requests refused, nothing claimed — the state a test starts from.
    fn default() -> Self {
        Self::new(None, &ReportSettings::default())
    }
}

impl Reports {
    #[must_use]
    pub fn new(executor: Option<Arc<dyn ReportExecutor>>, settings: &ReportSettings) -> Self {
        Self::of_instance(executor, settings, &crate::state::Instance::default())
    }

    /// [`Self::new`], its claims taken under this process's name (`HOSTNAME`, read once by the configuration).
    #[must_use]
    pub fn of_instance(
        executor: Option<Arc<dyn ReportExecutor>>,
        settings: &ReportSettings,
        instance: &crate::state::Instance,
    ) -> Self {
        let concurrency = settings.concurrency.max(1);
        Self {
            executor,
            interval: settings.interval,
            lease: standard_lease(),
            owner: instance.claimant("report"),
            slots: Arc::new(Semaphore::new(concurrency)),
        }
    }

    /// `vectispire.reports.lease`: a shorter lease, for the test that waits for one to lapse.
    #[must_use]
    pub fn with_lease(mut self, lease: Duration) -> Self {
        self.lease = lease;
        self
    }

    /// Whether a request may be queued here.
    #[must_use]
    pub fn has_executor(&self) -> bool {
        self.executor.is_some()
    }

    /// What this executor calls itself in `claimed_by`.
    #[must_use]
    pub fn identity(&self) -> &str {
        &self.owner
    }

    #[must_use]
    pub const fn lease(&self) -> Duration {
        self.lease
    }

    /// Waits, at most `grace`, for the removal of the containers its stopped runs left — alongside the built-in
    /// worker's at shutdown. `true` when there is nothing left to wait for.
    pub async fn settle(&self, grace: std::time::Duration) -> bool {
        match &self.executor {
            Some(executor) => executor.settle(grace).await,
            None => true,
        }
    }
}

// ------------------------------------------------------------------------------------------- the queue

/// Takes the oldest waiting run for this executor: its id, or `None` when none was left to take.
///
/// # Errors
/// A read or a write failed.
pub async fn claim(state: &AppState) -> vectispire_storage::Result<Option<i64>> {
    // `started_at` is signed in the provenance, read back from the row: kept at the column's precision.
    let now = state.clock.now().truncated_to_micros();
    for id in store::waiting(&state.db).await? {
        if store::take(
            &state.db,
            id,
            &state.work.reports.owner,
            now,
            now + state.work.reports.lease,
        )
        .await?
        {
            return Ok(Some(id));
        }
    }
    Ok(None)
}

/// Fails every running run whose lease lapsed, `executor_lost`, each audited `REPORT_FAILED` in its
/// requester's name: the ids it failed.
///
/// # Errors
/// A read or a write failed.
pub async fn fail_lapsed(state: &AppState) -> vectispire_storage::Result<Vec<i64>> {
    let now = state.clock.now();
    let mut failed = Vec::new();
    for id in store::lapsed(&state.db, now).await? {
        if store::fail_lapsed(&state.db, id, sweep::LOST, now).await? {
            failed.push(id);
            if let Some(run) = store::claimed(&state.db, id).await? {
                state
                    .audit(
                        Record::new(
                            AuditOperation::ReportFailed,
                            id.to_string(),
                            sweep::lost_audit(id, &run.run.plugin_id, run.run.project_id),
                        )
                        .by(run.run.requested_by),
                    )
                    .await;
            }
        }
    }
    Ok(failed)
}

/// Fails every run still waiting a whole lease after it was asked while no executor ran or started anything
/// within that lease, `executor_unavailable`: the ids it failed.
///
/// # Errors
/// A read or a write failed.
pub async fn fail_unclaimed(state: &AppState) -> vectispire_storage::Result<Vec<i64>> {
    let now = state.clock.now();
    let since = now - state.work.reports.lease;
    if store::executors_seen_since(&state.db, since).await? > 0 {
        return Ok(Vec::new());
    }
    let minutes = (state.work.reports.lease.whole_seconds() / 60).max(1);
    let detail = sweep::unclaimed(minutes);
    let mut failed = Vec::new();
    for id in store::unclaimed(&state.db, since).await? {
        if store::fail_unclaimed(&state.db, id, &detail, now).await? {
            failed.push(id);
            if let Some(run) = store::claimed(&state.db, id).await? {
                state
                    .audit(
                        Record::new(
                            AuditOperation::ReportFailed,
                            id.to_string(),
                            sweep::unclaimed_audit(id, &run.run.plugin_id, run.run.project_id),
                        )
                        .by(run.run.requested_by),
                    )
                    .await;
            }
        }
    }
    Ok(failed)
}

/// The turn on the calling task, run to the end of the queue: the lapsed runs failed, then every waiting
/// run claimed and carried out one after the other — what the worker does, without its pool, so that a test
/// observes the same claim and the same execution. How many runs it carried out; none without an executor.
///
/// # Errors
/// A read or a write of the queue failed.
pub async fn drain(state: &AppState) -> vectispire_storage::Result<usize> {
    if !state.work.reports.has_executor() {
        return Ok(0);
    }
    fail_lapsed(state).await?;
    let mut carried = 0;
    while let Some(id) = claim(state).await? {
        carry_out(state, id).await;
        carried += 1;
    }
    Ok(carried)
}

/// The lease of a running report renewed at a fixed period until it ends; stopped on drop so a panic in
/// [`execute`] or an aborted [`carry_out`] cannot leave a background task renewing a dead run's lease forever.
struct LeaseKeeper(tokio::task::JoinHandle<()>);

impl LeaseKeeper {
    fn start<R, Fut>(period: std::time::Duration, mut renew: R) -> Self
    where
        R: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Self(tokio::spawn(async move {
            let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            loop {
                tick.tick().await;
                renew().await;
            }
        }))
    }
}

impl Drop for LeaseKeeper {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn renewal_period(lease: Duration) -> std::time::Duration {
    let period = (lease.whole_milliseconds() / 3).max(1_000);
    std::time::Duration::from_millis(u64::try_from(period).unwrap_or(1_000))
}

async fn carry_out_every<R, Fut, W>(period: std::time::Duration, renew: R, work: W)
where
    R: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
    W: Future<Output = ()>,
{
    let _keeper = LeaseKeeper::start(period, renew);
    work.await;
}

/// Carries the run out, its lease renewed every third of it until it ends — on a task of its own, which the
/// run's long container cannot hold up.
async fn carry_out(state: &AppState, run_id: i64) {
    let period = renewal_period(state.work.reports.lease);
    let renewal_state = state.clone();
    carry_out_every(
        period,
        move || {
            let state = renewal_state.clone();
            async move {
                let until = state.clock.now() + state.work.reports.lease;
                match store::renew(&state.db, run_id, &state.work.reports.owner, until).await {
                    Ok(true) => {}
                    Ok(false) => tracing::warn!(
                        run = run_id,
                        "Report run is no longer this executor's: what it produces will not be recorded."
                    ),
                    // Logged, and the next renewal tried: the run is not interrupted.
                    Err(error) => tracing::warn!(run = run_id, %error, "Lease renewal failed"),
                }
            }
        },
        execute(state, run_id, &state.work.reports.owner),
    )
    .await;
}

/// The worker: claims what the pool has room for and hands each run over; returns at once. Idle where there
/// is no executor — it claims nothing it could not run.
pub fn spawn(state: AppState, pulse: crate::maintenance::Pulse) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if !state.work.reports.has_executor() {
            pulse.idle();
            return;
        }
        let mut tick = tokio::time::interval(state.work.reports.interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            pulse.beat(tick.period());
            if let Err(error) = fail_lapsed(&state).await {
                // Logged and swallowed: a passing database outage must not stop the schedule.
                tracing::error!(%error, "The report turn failed");
                continue;
            }
            let slots = Arc::clone(&state.work.reports.slots);
            while let Ok(permit) = Arc::clone(&slots).try_acquire_owned() {
                match claim(&state).await {
                    Ok(Some(id)) => {
                        let run_state = state.clone();
                        crate::maintenance::spawn_in_slot(
                            &state.work.tasks,
                            state.work.shutdown.clone(),
                            permit,
                            "report-worker",
                            id,
                            async move {
                                carry_out(&run_state, id).await;
                            },
                        );
                    }
                    Ok(None) => break,
                    Err(error) => {
                        tracing::error!(%error, "The report turn failed");
                        break;
                    }
                }
            }
        }
    })
}

/// The runs no executor holds or will claim, failed — on **every** instance, the scheduler's minute: the
/// worker turns idle where there is no executor, which is where they are. Both sweeps are conditional, so
/// two instances fail a run once.
pub fn spawn_sweep(
    state: AppState,
    pulse: crate::maintenance::Pulse,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            pulse.beat(tick.period());
            sweep_once(&state).await;
        }
    })
}

/// One pass of [`spawn_sweep`]: never fails. How many runs it failed lost, and unclaimed.
pub async fn sweep_once(state: &AppState) -> (usize, usize) {
    let lost = fail_lapsed(state).await.unwrap_or_else(|error| {
        tracing::warn!(%error, "report run sweep skipped");
        Vec::new()
    });
    let unclaimed = fail_unclaimed(state).await.unwrap_or_else(|error| {
        tracing::warn!(%error, "report run sweep skipped");
        Vec::new()
    });
    if !lost.is_empty() || !unclaimed.is_empty() {
        tracing::warn!(
            lost = lost.len(),
            unclaimed = unclaimed.len(),
            "Report runs failed: their executor stopped answering, or no executor claimed them."
        );
    }
    (lost.len(), unclaimed.len())
}

/// The exports runs were given and the documents they produced, purged past the evidence window
/// (`evidence_retention_days`, the dial of the other evidence; zero purges nothing) — hourly.
pub fn spawn_retention(
    state: AppState,
    pulse: crate::maintenance::Pulse,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(3_600));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            pulse.beat(tick.period());
            purge(&state).await;
        }
    })
}

/// One pass of [`spawn_retention`]: each table on its own, never failing — the next turn removes what this
/// one left. How many exports and documents it removed.
pub async fn purge(state: &AppState) -> (u64, u64) {
    use vectispire_domain::settings::Setting;
    let days = match vectispire_storage::settings_admin::snapshot(&state.db).await {
        Ok(snapshot) => vectispire_domain::sla::java_parse_int(vectispire_kernel::text::java_trim(
            snapshot.value(Setting::EvidenceRetentionDays),
        )),
        Err(error) => {
            tracing::warn!(%error, "Report evidence purge skipped");
            return (0, 0);
        }
    };
    let Some(days) = days else {
        tracing::warn!("Report evidence purge skipped: evidence_retention_days is not a number");
        return (0, 0);
    };
    if days <= 0 {
        return (0, 0);
    }
    let cutoff = state.clock.now() - Duration::days(days);
    let mut purged = [0_u64; 2];
    for (count, (which, what)) in purged.iter_mut().zip([
        (store::Evidence::Exports, "export"),
        (store::Evidence::Documents, "document"),
    ]) {
        match store::purge_before(&state.db, which, cutoff).await {
            Ok(removed) => {
                *count = removed;
                if removed > 0 {
                    tracing::info!(
                        removed,
                        "maintenance: report {what}(s) past the evidence window removed"
                    );
                }
            }
            Err(error) => tracing::warn!(%error, "Report {what} purge skipped"),
        }
    }
    (purged[0], purged[1])
}

// --------------------------------------------------------------------------------- the execution

/// What the run learnt on its way, whatever became of it: what its row records.
#[derive(Debug, Default)]
struct Learnt {
    manifest: Option<(String, ReportPluginManifest)>,
    exported_at: Option<Instant>,
    export: Option<project_export::Built>,
}

impl Learnt {
    fn manifest_digest(&self) -> Option<&str> {
        self.manifest.as_ref().map(|(digest, _)| digest.as_str())
    }

    fn image_digest(&self) -> Option<&str> {
        self.manifest.as_ref().map(|(_, m)| m.image_digest())
    }
}

/// A fault of the control plane's own while it carried a run out — not something the plugin did.
#[derive(Debug, thiserror::Error)]
enum Fault {
    #[error("{0}")]
    Storage(#[from] vectispire_storage::StorageError),
    #[error("{0}")]
    Api(String),
    #[error("Stored report plugin manifest {0} is unreadable.")]
    Unreadable(String),
}

impl From<ApiError> for Fault {
    fn from(error: ApiError) -> Self {
        Self::Api(error.detail)
    }
}

fn requester_not_allowed(detail: &str) -> Outcome {
    Outcome::failed(
        RunReason::RequesterNotAllowed,
        format!("{detail} Nothing was run."),
        false,
    )
}

/// Carries out run `run_id`, claimed by `owner`. Never fails: what goes wrong is the run's failure, recorded
/// if the run is still this owner's.
pub async fn execute(state: &AppState, run_id: i64, owner: &str) {
    let claimed = match store::claimed(&state.db, run_id).await {
        Ok(Some(claimed)) => claimed,
        Ok(None) => return,
        Err(error) => {
            // Left running: its lease lapses and the next turn fails it as lost.
            tracing::error!(run = run_id, %error, "Report run could not be read");
            return;
        }
    };
    let mut learnt = Learnt::default();
    let outcome = match decide(state, &claimed, &mut learnt).await {
        Ok(outcome) => outcome,
        Err(fault) => {
            tracing::error!(run = run_id, %fault, "Report run could not be carried out");
            Outcome::failed(
                RunReason::ExecutorError,
                format!("The control plane could not carry it out: {fault}"),
                learnt.export.is_some(),
            )
        }
    };
    if let Err(fault) = finish(state, &claimed, owner, &learnt, outcome).await {
        tracing::error!(run = run_id, %fault, "Report run could not be carried out");
        let fallback = Outcome::failed(
            RunReason::ExecutorError,
            format!("The control plane could not carry it out: {fault}"),
            learnt.export.is_some(),
        );
        if let Err(unrecorded) = finish(state, &claimed, owner, &learnt, fallback).await {
            // Left running: its lease lapses and the next turn fails it as lost.
            tracing::error!(run = run_id, %unrecorded, "Report run: its failure could not be recorded either");
        }
    }
}

/// Everything up to the plugin's outcome: the run's conditions settled again, the export built, the plugin run.
async fn decide(
    state: &AppState,
    claimed: &Claimed,
    learnt: &mut Learnt,
) -> Result<Outcome, Fault> {
    let run = &claimed.run;
    let Some(executor) = state.work.reports.executor.clone() else {
        return Ok(Outcome::failed(
            RunReason::ExecutorError,
            "This control plane has no container endpoint to run it on.",
            false,
        ));
    };
    let Some((digest, stored)) =
        store::approved_manifest(&state.db, &run.plugin_id, run.project_id).await?
    else {
        return Ok(Outcome::failed(
            RunReason::PluginUnavailable,
            format!(
                "Since the request, report plugin \"{}\" was switched off for this project, disabled, or left without an approved manifest; nothing was run.",
                run.plugin_id
            ),
            false,
        ));
    };
    let manifest = ReportPluginManifest::read(&stored)
        .ok()
        .filter(|m| m.validated().is_ok())
        .ok_or_else(|| Fault::Unreadable(digest.clone()))?;
    learnt.manifest = Some((digest, manifest.clone()));
    let major = manifest.export_schema().unwrap_or_default();
    if major != EXPORT_MAJOR {
        return Ok(Outcome::refused(
            RunReason::ExportSchemaUnavailable,
            format!(
                "Its manifest reads {EXPORT_NAME} major {major}, which this installation no longer produces (it produces major {EXPORT_MAJOR}); it is never handed another."
            ),
        ));
    }

    let Some(account) = vectispire_storage::users::find_by_id(
        &state.db,
        vectispire_kernel::ids::UserId(claimed.requested_by_id),
    )
    .await?
    .filter(|a| a.active) else {
        return Ok(requester_not_allowed(
            "The account that requested it is no longer active.",
        ));
    };
    // Lowered to what the database keeps in one row: refused now rather than produced and then unrecordable.
    let largest = store::largest_statement_bytes(&state.db).await?;
    let bounds = ceiling::bounds(largest);
    // A session's: a report is asked through a session, so no credential narrows the requester.
    let allowance =
        vectispire_storage::visibility::allowance(&state.db, account.id, account.role).await?;
    let built = project_export::build(
        state,
        run.project_id,
        Requester {
            account: &account,
            visibility: &allowance.visibility,
            granted_projects: &allowance.granted_projects,
            narrowed_by_credential: false,
        },
        claimed.requester_locale.clone(),
        bounds,
    )
    .await;
    let built = match built {
        Ok(built) => built,
        // The project's 404 and the role's 403: the export is built for the requester alone.
        Err(refused)
            if refused.status == StatusCode::NOT_FOUND
                || refused.status == StatusCode::FORBIDDEN =>
        {
            return Ok(requester_not_allowed(
                "Its requester no longer sees the whole project, or no longer holds a role that may request a report; the export is built for the requester alone.",
            ));
        }
        Err(too_large) if too_large.code == "project-export-too-large" => {
            return Ok(Outcome::failed(
                RunReason::ExportTooLarge,
                format!("{}{}", too_large.detail, ceiling::why(bounds)),
                false,
            ));
        }
        Err(failed) => return Err(failed.into()),
    };
    // The export's own `generated_at`, not a second reading of the clock: the provenance states it beside
    // the export it describes. Already at the precision the columns keep.
    learnt.exported_at = Some(built.about.generated_at.truncated_to_micros());

    // The file's ceiling lowered the same way: its signed package is a row of its own.
    let output_ceiling = ceiling::output_bytes(largest, manifest.max_output_bytes());
    let given = if output_ceiling < manifest.max_output_bytes() {
        manifest.with_max_output_bytes(output_ceiling)
    } else {
        manifest.clone()
    };
    let mut outcome = executor.render(&given, &built.json).await;
    if let Outcome::Failed {
        reason: RunReason::OutputFull,
        detail,
        ..
    } = &mut outcome
    {
        detail.push_str(&ceiling::why_output(
            output_ceiling,
            manifest.max_output_bytes(),
        ));
    }
    if outcome.export_handed_over() {
        // The digest first: the SIEM event carries the description bounded, and the digest is what a SOC
        // matches a file it later finds against.
        state
            .audit(
                Record::new(
                    AuditOperation::ProjectExported,
                    run.project_id.to_string(),
                    format!(
                        "Project export handed to report plugin \"{}\", export.json SHA-256 {}: run {}, manifest {}, project \"{}\", {EXPORT_NAME} {}, {} issue(s), {} component(s).",
                        run.plugin_id,
                        sha256_hex(&built.json),
                        run.id,
                        learnt.manifest_digest().unwrap_or("null"),
                        built.project_name,
                        doc::VERSION,
                        built.issue_count,
                        built.component_count
                    ),
                )
                .by(run.requested_by.clone()),
            )
            .await;
    }
    learnt.export = Some(built);
    Ok(outcome)
}

/// What a run's row records of its state, once the outcome is judged.
struct Judged {
    state: RunState,
    reason: Option<RunReason>,
    detail: Option<String>,
    output: Option<Vec<u8>>,
    media_type: Option<&'static str>,
    signing_key_id: Option<String>,
    packed: Option<report_package::Packed>,
}

/// Records the outcome — the run's row, and for a produced run its export and its package — if `owner`
/// still holds the run, then audits it. A produced output is checked here, and signed and packaged once it
/// passes.
async fn finish(
    state: &AppState,
    claimed: &Claimed,
    owner: &str,
    learnt: &Learnt,
    outcome: Outcome,
) -> Result<(), Fault> {
    let run = &claimed.run;
    let now = state.clock.now().truncated_to_micros();
    let judged = judge(state, claimed, learnt, outcome, now).await?;
    // The signer cosign verified, once the plugin ran: a refused output names who vouched for the image too.
    let signer = judged
        .output
        .as_ref()
        .and(learnt.manifest.as_ref())
        .and_then(|(_, m)| m.signature());
    let export = learnt.export.as_ref();
    let output_sha256 = judged.output.as_deref().map(sha256_hex);
    let output_size = judged
        .output
        .as_ref()
        .map(|o| i64::try_from(o.len()).unwrap_or(i64::MAX));
    let export_sha256 = export.map(|e| sha256_hex(&e.json));
    let targets = export.map(|e| {
        e.targets
            .iter()
            .map(|t| t.fingerprint_key())
            .collect::<Vec<_>>()
            .join(" ")
    });
    let key_sha256 = signer.and_then(|s| s.public_key()).map(sha256_hex);
    let ending = Ending {
        state: Some(judged.state),
        reason: judged.reason,
        detail: judged.detail.as_deref(),
        finished_at: Some(now),
        project_name: export
            .map(|e| e.project_name.as_str())
            .or(run.project_name.as_deref()),
        exported_at: learnt.exported_at,
        manifest_digest: learnt.manifest_digest(),
        image_digest: learnt.image_digest(),
        signer_identity: signer.and_then(|s| s.identity()),
        signer_issuer: signer.and_then(|s| s.issuer()),
        signer_key_sha256: key_sha256.as_deref(),
        export_schema_version: export.map(|_| doc::VERSION),
        export_sha256: export_sha256.as_deref(),
        export_size: export.map(|e| i64::try_from(e.json.len()).unwrap_or(i64::MAX)),
        export_targets: targets.as_deref(),
        exit_code: judged.output.as_ref().map(|_| 0),
        output_size,
        output_sha256: output_sha256.as_deref(),
        product_version: Some(crate::checklist_document::PRODUCT_VERSION),
        output_media_type: judged.media_type,
        signing_key_id: judged.signing_key_id.as_deref(),
        package_sha256: judged.packed.as_ref().map(|p| p.sha256.as_str()),
    };
    let kept = match (&judged.packed, export, &export_sha256) {
        (Some(packed), Some(export), Some(export_sha256)) if judged.state == RunState::Produced => {
            Some(Kept {
                export: &export.json,
                export_sha256,
                package: &packed.content,
                package_sha256: &packed.sha256,
            })
        }
        _ => None,
    };
    if !store::finish(&state.db, run.id, owner, &ending, kept).await? {
        tracing::warn!(
            run = run.id,
            state = judged.state.wire_name(),
            "Report run was no longer this executor's when it ended: its outcome is not recorded."
        );
        return Ok(());
    }

    let about = format!(
        "Report run {} of report plugin \"{}\" for project {}",
        run.id, run.plugin_id, run.project_id
    );
    let reason = judged.reason.map_or("null", RunReason::wire_name);
    let detail = judged.detail.as_deref().unwrap_or("null");
    let (operation, description) = match judged.state {
        // The digests first: the description is bounded where it is stored, and they are what a reader
        // matches a document, its package, its input and its code against.
        RunState::Produced => (
            AuditOperation::ReportProduced,
            format!(
                "Report run {} produced: output {}, package {}, manifest {}, export {}; report plugin \"{}\", project {}, image {}, {} bytes of {}, checked and signed with key {}.",
                run.id,
                output_sha256.as_deref().unwrap_or("null"),
                judged.packed.as_ref().map_or("null", |p| p.sha256.as_str()),
                learnt.manifest_digest().unwrap_or("null"),
                export_sha256.as_deref().unwrap_or("null"),
                run.plugin_id,
                run.project_id,
                learnt.image_digest().unwrap_or("null"),
                output_size.unwrap_or_default(),
                judged.media_type.unwrap_or("null"),
                judged.signing_key_id.as_deref().unwrap_or("null")
            ),
        ),
        RunState::Refused => (
            AuditOperation::ReportRefused,
            format!(
                "{about} refused, {reason}{}{}: {detail}",
                output_sha256
                    .as_deref()
                    .map_or_else(String::new, |o| format!(", output {o}")),
                learnt
                    .manifest_digest()
                    .map_or_else(String::new, |m| format!(", manifest {m}"))
            ),
        ),
        _ => (
            AuditOperation::ReportFailed,
            format!("{about} failed, {reason}: {detail}"),
        ),
    };
    state
        .audit(Record::new(operation, run.id.to_string(), description).by(run.requested_by.clone()))
        .await;
    Ok(())
}

/// The outcome as the run records it: a produced file held to its declared type, and signed and packaged
/// once it passes — unless its manifest was withdrawn while it ran.
async fn judge(
    state: &AppState,
    claimed: &Claimed,
    learnt: &Learnt,
    outcome: Outcome,
    now: Instant,
) -> Result<Judged, Fault> {
    let ended = |state, reason, detail: String| Judged {
        state,
        reason: Some(reason),
        detail: Some(bounded_detail(&detail)),
        output: None,
        media_type: None,
        signing_key_id: None,
        packed: None,
    };
    match outcome {
        Outcome::Failed { reason, detail, .. } => Ok(ended(RunState::Failed, reason, detail)),
        Outcome::Refused { reason, detail } => Ok(ended(RunState::Refused, reason, detail)),
        Outcome::Produced(output) => {
            let (Some((digest, manifest)), Some(export)) = (&learnt.manifest, &learnt.export)
            else {
                return Err(Fault::Api(
                    "A run produced without a manifest or an export.".to_owned(),
                ));
            };
            let Some(media_type) = manifest.media_type() else {
                return Err(Fault::Unreadable(digest.clone()));
            };
            let mut judged = Judged {
                state: RunState::Produced,
                reason: None,
                detail: None,
                output: None,
                media_type: Some(media_type.wire_name()),
                signing_key_id: None,
                packed: None,
            };
            match report_output::check(media_type, &output, manifest.max_output_bytes()) {
                Verdict::Refused(why) => {
                    judged.state = RunState::Refused;
                    judged.reason = Some(RunReason::OutputRefused);
                    judged.detail = Some(bounded_detail(&format!(
                        "{why} Nothing was signed, and the file was discarded."
                    )));
                }
                // Withdrawn while it ran: the installation's key does not sign what its governor has just
                // disowned.
                Verdict::Accepted if store::manifest_withdrawn(&state.db, digest).await? => {
                    judged.state = RunState::Failed;
                    judged.reason = Some(RunReason::PluginUnavailable);
                    judged.detail = Some(format!(
                        "Its manifest {digest} was withdrawn while it ran: nothing was signed, and the file was discarded."
                    ));
                }
                Verdict::Accepted => {
                    let store_handle = crate::signing::Store::from(state);
                    let key_id = state
                        .documents
                        .signing
                        .key_id(store_handle)
                        .await
                        .map_err(|e| Fault::Api(e.to_string()))?;
                    let provenance =
                        provenance(claimed, learnt, manifest, export, &output, now, &key_id);
                    let statement = provenance
                        .statement()
                        .map_err(|e| Fault::Api(e.to_string()))?;
                    let envelope = state
                        .documents
                        .signing
                        .dsse(crate::signing::Store::from(state), PAYLOAD_TYPE, &statement)
                        .await
                        .map_err(|e| Fault::Api(e.to_string()))?;
                    let packed =
                        report_package::package(manifest.output(), &output, &provenance, &envelope)
                            .map_err(|e| Fault::Api(e.to_string()))?;
                    judged.signing_key_id = Some(key_id);
                    judged.packed = Some(packed);
                }
            }
            judged.output = Some(output);
            Ok(judged)
        }
    }
}

/// What the package states of the run, every field one the run records (decision 0035 §3).
fn provenance(
    claimed: &Claimed,
    learnt: &Learnt,
    manifest: &ReportPluginManifest,
    export: &project_export::Built,
    output: &[u8],
    finished_at: Instant,
    signing_key_id: &str,
) -> Provenance {
    use vectispire_domain::report_package as p;
    let run = &claimed.run;
    let signer = manifest.signature();
    Provenance::of(p::Predicate {
        run: p::Run {
            id: run.id,
            requested_at: run.requested_at,
            started_at: run.started_at,
            exported_at: learnt.exported_at,
            finished_at,
        },
        project: p::Project {
            id: run.project_id,
            name: export.project_name.clone(),
        },
        requester: p::Requester {
            account_id: claimed.requested_by_id,
            display_name: export.about.requester.display_name.clone(),
        },
        plugin: p::Plugin {
            id: run.plugin_id.clone(),
            manifest_digest: learnt.manifest_digest().unwrap_or_default().to_owned(),
            image: manifest.image().to_owned(),
            image_digest: manifest.image_digest().to_owned(),
            signer: p::Signer {
                identity: signer.and_then(|s| s.identity()).map(str::to_owned),
                issuer: signer.and_then(|s| s.issuer()).map(str::to_owned),
                public_key_sha256: signer.and_then(|s| s.public_key()).map(sha256_hex),
            },
        },
        export: p::Export {
            schema: EXPORT_NAME.to_owned(),
            schema_version: doc::VERSION.to_owned(),
            id: export.about.id.clone(),
            sha256: sha256_hex(&export.json),
            size: i64::try_from(export.json.len()).unwrap_or(i64::MAX),
        },
        output: p::Output {
            name: manifest.output().to_owned(),
            media_type: manifest
                .media_type()
                .map_or("", |m| m.wire_name())
                .to_owned(),
            sha256: sha256_hex(output),
            size: i64::try_from(output.len()).unwrap_or(i64::MAX),
        },
        producer: p::Producer {
            product_version: Some(crate::checklist_document::PRODUCT_VERSION.to_owned()),
            signing_key_id: signing_key_id.to_owned(),
        },
        claim: report_package::CLAIM,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic)]

    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio_util::sync::CancellationToken;
    use tokio_util::task::TaskTracker;

    #[derive(Debug)]
    struct StubExecutor {
        removals: TaskTracker,
    }

    impl ReportExecutor for StubExecutor {
        fn render<'a>(&'a self, _: &'a ReportPluginManifest, _: &'a [u8]) -> Rendering<'a> {
            Box::pin(std::future::ready(Outcome::Produced(Vec::new())))
        }

        fn settle(
            &self,
            grace: std::time::Duration,
        ) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
            Box::pin(async move {
                self.removals.close();
                let settled = tokio::time::timeout(grace, self.removals.wait())
                    .await
                    .is_ok();
                self.removals.reopen();
                settled
            })
        }
    }

    #[tokio::test]
    async fn a_panicking_report_task_releases_its_slot_and_aborts_its_lease_keeper_on_drop() {
        let executor: Arc<dyn ReportExecutor> = Arc::new(StubExecutor {
            removals: TaskTracker::new(),
        });
        let reports = Reports::new(
            Some(executor),
            &ReportSettings {
                concurrency: 1,
                ..ReportSettings::default()
            },
        );
        let tasks = TaskTracker::new();
        let shutdown = CancellationToken::new();
        let renewals = Arc::new(AtomicUsize::new(0));
        let renewed = Arc::clone(&renewals);

        let permit = Arc::clone(&reports.slots)
            .try_acquire_owned()
            .expect("initial slot available");
        assert!(
            Arc::clone(&reports.slots).try_acquire_owned().is_err(),
            "concurrency=1 pool is saturated while run is in flight"
        );

        let handle = crate::maintenance::spawn_in_slot(
            &tasks,
            shutdown.clone(),
            permit,
            "report-worker",
            77,
            async move {
                carry_out_every(
                    std::time::Duration::from_millis(15),
                    move || {
                        let renewed = Arc::clone(&renewed);
                        async move {
                            renewed.fetch_add(1, Ordering::SeqCst);
                        }
                    },
                    async {
                        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                        panic!("simulated report execution panic");
                    },
                )
                .await;
            },
        );

        handle.await.expect("outer tracked task catches panic");
        let count_at_panic = renewals.load(Ordering::SeqCst);
        assert!(
            count_at_panic >= 1,
            "lease keeper renewed at least once before panic"
        );

        // Slot must be released immediately after the panic finishes unwinding.
        let next_permit = Arc::clone(&reports.slots)
            .try_acquire_owned()
            .expect("panicking task must release its concurrency slot");
        drop(next_permit);

        // LeaseKeeper must have been aborted on drop: waiting several periods produces zero further renewals.
        tokio::time::sleep(std::time::Duration::from_millis(75)).await;
        assert_eq!(
            renewals.load(Ordering::SeqCst),
            count_at_panic,
            "aborted LeaseKeeper must stop renewing after panic"
        );
        assert!(crate::pipeline::drain(&tasks, std::time::Duration::from_secs(1)).await);
    }

    #[tokio::test]
    async fn settle_waits_for_tracked_container_removals() {
        // 1. Without an executor, settle succeeds immediately.
        assert!(
            Reports::default()
                .settle(std::time::Duration::from_millis(10))
                .await
        );

        // 2. Delegating through `ReportExecutor::settle` awaits in-flight removals and respects the grace bound.
        let removals = TaskTracker::new();
        let release = Arc::new(tokio::sync::Notify::new());
        let finished = Arc::new(AtomicBool::new(false));
        {
            let release = Arc::clone(&release);
            let finished = Arc::clone(&finished);
            removals.spawn(async move {
                release.notified().await;
                finished.store(true, Ordering::SeqCst);
            });
        }
        let reports = Reports::new(
            Some(Arc::new(StubExecutor { removals })),
            &ReportSettings::default(),
        );
        assert!(
            !reports.settle(std::time::Duration::from_millis(20)).await,
            "still waiting on blocked removal past short grace"
        );
        assert!(!finished.load(Ordering::SeqCst));

        let release_bg = Arc::clone(&release);
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            release_bg.notify_waiters();
        });
        assert!(
            reports.settle(std::time::Duration::from_secs(1)).await,
            "settle waits until tracked removal finishes"
        );
        assert!(finished.load(Ordering::SeqCst));

        // 3. `DockerExecutor` itself delegates `settle` to `vectispire_scanning::docker::Docker::settle`:
        //    start a container create against a local HTTP stub, drop the run mid-create so `Docker`'s drop guard
        //    spawns `DELETE /containers/...` onto `Docker::removals`, and prove `Reports::settle` waits for that
        //    `DELETE` request to finish.
        use axum::http::StatusCode;
        use axum::routing::{delete, get, post};
        use vectispire_scanning::container::{ContainerRun, Containers as _, RunAs};

        let create_reached = Arc::new(tokio::sync::Notify::new());
        let create_reached_handler = Arc::clone(&create_reached);
        let allow_delete = Arc::new(tokio::sync::Notify::new());
        let allow_delete_handler = Arc::clone(&allow_delete);
        let delete_completed = Arc::new(AtomicBool::new(false));
        let delete_completed_handler = Arc::clone(&delete_completed);

        let fake_daemon = axum::Router::new()
            .route(
                "/info",
                get(|| async { axum::Json(serde_json::json!({ "NCPU": 4 })) }),
            )
            .route(
                "/images/{image}/json",
                get(|| async {
                    axum::Json(serde_json::json!({ "Id": "sha256:abc", "RepoDigests": [] }))
                }),
            )
            .route(
                "/containers/create",
                post(move || {
                    let reached = Arc::clone(&create_reached_handler);
                    async move {
                        reached.notify_waiters();
                        std::future::pending::<StatusCode>().await
                    }
                }),
            )
            .route(
                "/containers/{id}",
                delete(move || {
                    let allow = Arc::clone(&allow_delete_handler);
                    let done = Arc::clone(&delete_completed_handler);
                    async move {
                        allow.notified().await;
                        done.store(true, Ordering::SeqCst);
                        StatusCode::NO_CONTENT
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake daemon");
        let port = listener.local_addr().expect("addr").port();
        let daemon_task = tokio::spawn(async move {
            let _ = axum::serve(listener, fake_daemon).await;
        });

        let host = format!("tcp://127.0.0.1:{port}");
        let docker_executor = DockerExecutor::from_env(
            &|name| (name == "VECTISPIRE_DOCKER_HOST").then(|| host.clone()),
            None,
        )
        .expect("docker executor");

        // Trigger a dropped container run directly on `docker_executor.docker`.
        let create_wait = create_reached.notified();
        let mut run_req = ContainerRun::of(
            "busybox:latest",
            vec!["true".to_owned()],
            Vec::new(),
            "report-settle-test",
        );
        run_req.run_as = RunAs::User("1000:1000".to_owned());
        let mut in_flight = Box::pin(docker_executor.docker.run(run_req));
        tokio::select! {
            () = create_wait => {}
            _ = &mut in_flight => panic!("create is pending"),
        }
        drop(in_flight);

        let docker_reports =
            Reports::new(Some(Arc::new(docker_executor)), &ReportSettings::default());
        assert!(
            !docker_reports
                .settle(std::time::Duration::from_millis(20))
                .await,
            "Docker::settle must still be waiting while DELETE /containers is blocked"
        );
        assert!(!delete_completed.load(Ordering::SeqCst));

        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            allow_delete.notify_waiters();
        });
        assert!(
            docker_reports
                .settle(std::time::Duration::from_secs(2))
                .await,
            "Reports::settle waits for DockerExecutor's in-flight container removal"
        );
        assert!(delete_completed.load(Ordering::SeqCst));
        daemon_task.abort();
    }
}
