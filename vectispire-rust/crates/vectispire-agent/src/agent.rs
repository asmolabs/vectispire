//! The agent: announce, then claim, run and hand back — up to the limit its row sets — until told to
//! stop. Java's `AgentRunner`, `AgentLoop` and `ExecutorWatch`.
//!
//! This file carries **decisions** — when to give up, when to stay quiet, what a lost lease does, how
//! many scans to hold — and they are tested against a fake control plane and, end to end, against the
//! server on a real database.

use crate::config::{AgentConfig, RETRY_BACKOFF_CEILING, Timing};
use crate::protocol::{
    Client, Description, ExecutorReport, FailureReport, FailureReported, Lease, ProtocolError,
    SealingKeyOutcome, Submitted,
};
use crate::recipient::Recipient;
use crate::slots::{Slot, Slots};
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::task::JoinSet;
use vectispire_domain::agent::{self, CredentialsMode, Executors};
use vectispire_domain::api::HelloResponse;
use vectispire_domain::failure::{self, FailureKind};
use vectispire_domain::scan_artifacts::MAX_RESULT_BYTES;
use vectispire_domain::task::Target;
use vectispire_kernel::ids::AgentId;
use vectispire_kernel::secret::Secret;
use vectispire_scanning::budget::MemoryBudget;
use vectispire_scanning::executor::{Assignment, Executor, Probe, Supplies};

/// What became of the scans one [`Agent::serve`] ran.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Served {
    /// Handed back and accepted.
    pub completed: u32,
    /// Not run (a failure reported, or not even that) or not delivered.
    pub failed: u32,
    /// The lease was lost: aborted, or its result discarded.
    pub abandoned: u32,
}

/// How one scan ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    Completed,
    Failed,
    Abandoned,
    /// Still running when the stop's drain deadline passed: reported as a transient failure.
    Interrupted,
}

/// How long the scans interrupted at the drain deadline have to say so before they are cut off too: a
/// report is one small signed request.
const REPORT_GRACE: Duration = Duration::from_secs(15);

/// What the agent learnt from the control plane, kept between calls.
#[derive(Debug)]
struct Known {
    agent: Option<AgentId>,
    /// The last announcement's outcome: a withheld credential announces again only after an
    /// acceptance — a refused key announced on every claim would fill the audit log.
    sealing: SealingKeyOutcome,
}

/// What the executors were last reported as — Java's `ExecutorWatch`. Reported on a change, not on
/// every poll; a report that did not arrive is sent again at the next probe; a control plane without
/// the route (404) is not asked again.
#[derive(Debug, Default)]
struct Watch {
    probed_at: Option<tokio::time::Instant>,
    /// The last answer, reported or not: an executor that cannot run is said once, when that changes,
    /// not at every probe.
    probed: Option<Executors>,
    reported: Option<Executors>,
    unsupported: bool,
}

impl Watch {
    /// Keeps `current` as the last answer, and says so when it is a change to "cannot run".
    fn probed(&mut self, kind: &str, current: &Executors) {
        if self.probed.as_ref() != Some(current) {
            for executor in current.0.iter().filter(|e| !e.available) {
                let why = executor.detail.as_deref().unwrap_or("no reason given");
                tracing::warn!(executor = kind, "the executor cannot run scans: {why}");
            }
        }
        self.probed_at = Some(tokio::time::Instant::now());
        self.probed = Some(current.clone());
    }
}

/// The agent, once configured: the protocol, an executor, and what it learns as it runs.
pub struct Agent<E> {
    inner: Arc<Inner<E>>,
}

struct Inner<E> {
    client: Arc<Client>,
    executor: E,
    supplies: Supplies,
    recipient: Recipient,
    token: Secret,
    signing_key: Option<Secret>,
    timing: Timing,
    slots: Arc<Slots>,
    known: Mutex<Known>,
    watch: tokio::sync::Mutex<Watch>,
    /// The result's bytes are held within it, shared with the executor's output reads.
    budget: MemoryBudget,
    /// Set once the drain deadline has passed: every scan still executing stops and reports.
    interrupt: tokio::sync::watch::Sender<bool>,
}

impl<E> std::fmt::Debug for Agent<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Agent")
            .field("timing", &self.inner.timing)
            .finish_non_exhaustive()
    }
}

impl<E: Executor> Agent<E> {
    /// `generation` is when this process's sealing pair is made, in epoch milliseconds — the caller's
    /// clock, so a test can fix it.
    pub fn new(config: &AgentConfig, executor: E, generation: i64) -> Result<Self, ProtocolError> {
        let client = Arc::new(Client::new(config)?);
        Ok(Self {
            inner: Arc::new(Inner {
                supplies: Supplies::from_source(client.clone()),
                client,
                executor,
                recipient: Recipient::generate(generation),
                token: config.token.clone(),
                signing_key: config.signing_key.clone(),
                timing: config.timing,
                slots: Slots::new(agent::concurrency::DEFAULT),
                known: Mutex::new(Known {
                    agent: None,
                    sealing: SealingKeyOutcome::Unsignable,
                }),
                watch: tokio::sync::Mutex::default(),
                budget: config.executor.budget.clone(),
                interrupt: tokio::sync::watch::Sender::new(false),
            }),
        })
    }

    /// The executor this agent runs scans with.
    #[must_use]
    pub fn executor(&self) -> &E {
        &self.inner.executor
    }

    /// The limit scans are held to now.
    #[must_use]
    pub fn concurrency(&self) -> i32 {
        self.inner.slots.limit()
    }

    /// The hello — what the executor can run in it — then, for an agent handed credentials, the signed
    /// sealing key. A refused key or a contract gap is an error: the agent does not start.
    pub async fn announce(
        &self,
        hostname: &str,
        platform: &str,
        version: &str,
    ) -> Result<HelloResponse, ProtocolError> {
        let inner = &self.inner;
        let executors = inner.probe().await;
        let identity = inner
            .client
            .hello(
                &Description {
                    hostname: hostname.to_owned(),
                    platform: platform.to_owned(),
                    version: version.to_owned(),
                    scanner_engine: inner.executor.kind().to_owned(),
                    executors: Some(executors.clone()),
                },
                inner.recipient.public_key(),
            )
            .await?;
        {
            let mut watch = inner.watch.lock().await;
            watch.probed(inner.executor.kind(), &executors);
            watch.reported = Some(executors);
        }
        inner.known().agent = Some(AgentId(identity.id));
        // Before the first claim: what a previous run of this agent left behind goes now, and what this
        // one starts carries its id.
        inner.executor.adopt(&AgentId(identity.id)).await;
        inner.slots.resize(identity.max_concurrent);
        tracing::info!(
            agent = %identity.name,
            contract = %identity.contract_version,
            credentials = %identity.credentials_mode,
            concurrency = inner.slots.limit(),
            "announced to the control plane"
        );
        if inner.signing_key.is_none() {
            // Said once, at start: the alternative is an operator who believes the results attested.
            tracing::info!(
                "no result-signing key configured: results are accepted on this agent's key alone; pin one from the \
                 agents administration screen to change that"
            );
        }
        if CredentialsMode::read(&identity.credentials_mode).delivers_credentials() {
            inner.announce_sealing_key().await?;
        }
        Ok(identity)
    }

    /// Claims and runs scans until `stop` completes, at most the limit at a time, then waits for every
    /// scan it started to be handed back — for [`Timing::drain`] at most.
    ///
    /// **One claim in flight, never more**: a slot is taken before the poll and given back when the
    /// poll brings nothing, so the agent never asks for work it has no room for, and a full agent does
    /// not poll. **A stop waits first**: the protocol has no call to give a scan back unrun, and a scan
    /// near its end is worth finishing. A claim answered after the stop is run too: the scan is this
    /// agent's from that moment. **Then it interrupts**: at the drain deadline every scan still executing
    /// is stopped and reported a transient failure — it spends an attempt, and goes back to the queue at
    /// once rather than lie under a lease nobody renews for twenty minutes, which is what an orchestrator's
    /// kill would leave. A scan still uploading or reporting [`REPORT_GRACE`] later is cut off.
    ///
    /// **A failed claim backs off**: each failure in a row doubles the wait from [`Timing::retry_delay`]
    /// up to [`RETRY_BACKOFF_CEILING`], each wait drawn up to half again longer so a fleet that lost the
    /// control plane together does not come back on it together.
    ///
    /// Returns an error for a refused key or a contract gap, once the running scans are handed back.
    pub async fn serve(&self, stop: impl Future<Output = ()>) -> Result<Served, ProtocolError> {
        let inner = &self.inner;
        tokio::pin!(stop);
        let mut running = JoinSet::new();
        let mut served = Served::default();
        let mut fatal = None;
        let mut failed_claims = 0_u32;
        loop {
            while let Some(ended) = running.try_join_next() {
                served.count(ended);
            }
            let slot = tokio::select! {
                biased;
                () = &mut stop => break,
                slot = inner.slots.acquire() => slot,
            };
            let Some(slot) = slot else { break };
            match inner.claim().await {
                Turn::Run(assignment) => {
                    failed_claims = 0;
                    running.spawn(Inner::run(inner.clone(), *assignment, slot));
                }
                Turn::Nothing => {
                    failed_claims = 0;
                    drop(slot);
                }
                Turn::Failed => {
                    drop(slot);
                    failed_claims = failed_claims.saturating_add(1);
                    let wait = backoff(inner.timing.retry_delay, failed_claims, jitter());
                    tokio::select! {
                        biased;
                        () = &mut stop => break,
                        () = tokio::time::sleep(wait) => {}
                    }
                }
                Turn::Fatal(error) => {
                    fatal = Some(error);
                    break;
                }
            }
        }
        inner.slots.close();
        inner.drain(&mut running, &mut served).await;
        fatal.map_or(Ok(served), Err)
    }
}

/// The wait after the `failures`-th failed claim in a row: [`Timing::retry_delay`] doubled for each
/// failure before it, held to [`RETRY_BACKOFF_CEILING`] (or the configured delay, when longer), then
/// lengthened by up to half — `jitter` in `[0, 1)` — so that waits never fall under the configured one.
fn backoff(first: Duration, failures: u32, jitter: f64) -> Duration {
    let ceiling = RETRY_BACKOFF_CEILING.max(first);
    let doubled = first.saturating_mul(1_u32 << failures.saturating_sub(1).min(16));
    let held = doubled.min(ceiling);
    held + held.mul_f64(jitter.clamp(0.0, 1.0) / 2.0)
}

/// A number in `[0, 1]`, different at each call: std's per-hasher random keys — a spread, not a secret.
fn jitter() -> f64 {
    use std::hash::{BuildHasher, Hasher};
    let bits = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    f64::from(u32::try_from(bits >> 32).unwrap_or(0)) / f64::from(u32::MAX)
}

impl Served {
    fn count(&mut self, ended: Result<Ended, tokio::task::JoinError>) {
        match ended {
            Ok(Ended::Completed) => self.completed += 1,
            Ok(Ended::Abandoned) => self.abandoned += 1,
            // A scan task that panicked, or was cut off past the drain's grace, is a scan not handed
            // back: its lease lapses. An interrupted one said so, and is a failure too.
            Ok(Ended::Failed | Ended::Interrupted) | Err(_) => self.failed += 1,
        }
    }
}

/// How the executor's part of a scan ended.
enum Executed {
    /// Boxed: a result's artifacts weigh hundreds of bytes beside two empty variants.
    Ran(
        Box<
            Result<
                vectispire_domain::scan_artifacts::ScanArtifacts,
                vectispire_scanning::executor::ExecutionError,
            >,
        >,
    ),
    LeaseLost,
    Interrupted,
}

/// One claim's outcome, for the loop.
enum Turn {
    Run(Box<Assignment>),
    Nothing,
    /// The claim failed — the network, a 5xx, a withheld credential: wait, then claim again. The
    /// control plane keeps the scan queued; another agent, or this one next turn, takes it.
    Failed,
    Fatal(ProtocolError),
}

impl<E: Executor> Inner<E> {
    /// Waits for the running scans until [`Timing::drain`], then interrupts the ones still executing
    /// and gives them [`REPORT_GRACE`] to report, then cuts off whatever is left.
    async fn drain(&self, running: &mut JoinSet<Ended>, served: &mut Served) {
        if running.is_empty() {
            return;
        }
        let deadline = self.timing.drain;
        tracing::info!(
            running = running.len(),
            deadline = ?deadline,
            "no new scans: waiting for the running ones to be handed back"
        );
        let waited = tokio::time::timeout(deadline, async {
            while let Some(ended) = running.join_next().await {
                served.count(ended);
            }
        })
        .await;
        if waited.is_ok() {
            return;
        }
        tracing::warn!(
            running = running.len(),
            deadline = ?deadline,
            "the drain deadline passed: the running scans are interrupted and reported, back to the queue"
        );
        self.interrupt.send_replace(true);
        let reported = tokio::time::timeout(REPORT_GRACE, async {
            while let Some(ended) = running.join_next().await {
                served.count(ended);
            }
        })
        .await;
        if reported.is_err() {
            tracing::warn!(
                running = running.len(),
                "scans still not handed back after the interruption are cut off; their leases lapse"
            );
            running.abort_all();
            while let Some(ended) = running.join_next().await {
                served.count(ended);
            }
        }
    }

    /// Completes once the drain deadline has passed.
    async fn interrupted(&self) {
        let mut interrupt = self.interrupt.subscribe();
        // `Err` is the sender gone, which `self` holds: never.
        let _ = interrupt.wait_for(|&set| set).await;
    }

    fn known(&self) -> std::sync::MutexGuard<'_, Known> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every secret this process holds for a scan — the scrub masks them by value, since the control
    /// plane, scrubbing again by shape, cannot know what this side was handed.
    fn scrubbed(
        &self,
        raw: &str,
        credentials: Option<&vectispire_scanning::executor::Credentials>,
    ) -> String {
        let secrets: Vec<&str> = std::iter::once(&self.token)
            .chain(self.signing_key.iter())
            .chain(credentials.into_iter().flat_map(|c| c.secrets()))
            .map(Secret::expose)
            .collect();
        failure::scrub(raw, &secrets)
    }

    async fn probe(&self) -> Executors {
        let Probe {
            targets,
            unavailable,
        } = self.executor.probe().await;
        Executors(vec![agent::Executor {
            kind: Some(self.executor.kind().to_owned()),
            available: unavailable.is_none(),
            targets: targets.iter().map(|t| t.wire_name().to_owned()).collect(),
            detail: unavailable,
        }])
        // Scrubbed and clipped as a failure's reason is: it is the executor's own words, on a screen.
        .bounded()
    }

    /// Before a claim: probes again once `executor_probe` has passed, and reports a change.
    async fn watch_executors(&self) -> Result<(), ProtocolError> {
        let mut watch = self.watch.lock().await;
        if watch
            .probed_at
            .is_some_and(|at| at.elapsed() < self.timing.executor_probe)
        {
            return Ok(());
        }
        let current = self.probe().await;
        watch.probed(self.executor.kind(), &current);
        if watch.unsupported || watch.reported.as_ref() == Some(&current) {
            return Ok(());
        }
        match self.client.report_executors(&current).await {
            Ok(ExecutorReport::Accepted) => {
                tracing::info!(executors = ?current, "executors reported");
                watch.reported = Some(current);
            }
            Ok(ExecutorReport::NotSupported) => {
                tracing::info!(
                    "the control plane predates executor reports: it hands this agent work whatever its executor says"
                );
                watch.unsupported = true;
            }
            Ok(ExecutorReport::Failed) => {
                tracing::warn!(
                    "the control plane did not record this agent's executors; sent again at the next probe"
                );
            }
            Err(error) if error.is_fatal() => return Err(error),
            Err(error) => {
                tracing::warn!(
                    "this agent's executors could not be reported ({error}); sent again at the next probe"
                );
            }
        }
        Ok(())
    }

    /// Announces the sealing key and says what the answer asks of the operator. **Never fatal but for
    /// a refused key**: an image scan needs no credential, and a repository scan whose credential is
    /// withheld fails its claim with the control plane's reason, in this log, every time.
    async fn announce_sealing_key(&self) -> Result<SealingKeyOutcome, ProtocolError> {
        let agent = self.known().agent;
        let announcement = agent
            .zip(self.signing_key.as_ref())
            .and_then(|(agent, seed)| self.recipient.announcement(agent, seed));
        let outcome = match announcement {
            None => SealingKeyOutcome::Unsignable,
            Some(announcement) => match self.client.announce_sealing_key(&announcement).await {
                Ok(outcome) => outcome,
                Err(error) if error.is_fatal() => return Err(error),
                Err(error) => {
                    tracing::warn!(
                        "the sealing key could not be announced ({error}); delegated credentials are withheld until it is"
                    );
                    SealingKeyOutcome::Unsignable
                }
            },
        };
        self.known().sealing = outcome;
        match outcome {
            SealingKeyOutcome::Accepted => tracing::info!(
                "sealing key verified by the control plane: delegated credentials are sealed for this process alone"
            ),
            SealingKeyOutcome::NotSupported => tracing::info!(
                "the control plane predates signed sealing keys and seals for the key in the hello; upgrade it to take a \
                 TLS-terminating proxy out of the trust boundary"
            ),
            SealingKeyOutcome::NotPinned => tracing::warn!(
                "no signing key is pinned for this agent on the control plane, so it hands this agent no delegated \
                 credential; pin one from the agents administration screen and set its private half as \
                 VECTISPIRE_AGENT_SIGNING_KEY"
            ),
            SealingKeyOutcome::Refused => tracing::error!(
                "the control plane refused this agent's sealing key: VECTISPIRE_AGENT_SIGNING_KEY is not the key pinned \
                 for it; no delegated credential will be handed to it"
            ),
            SealingKeyOutcome::Stale => tracing::error!(
                "the control plane holds a newer sealing key than this process made: this host's clock is behind; correct \
                 it, or have an administrator reset this agent's sealing key"
            ),
            SealingKeyOutcome::Unsignable => tracing::warn!(
                "this agent receives delegated credentials but has no VECTISPIRE_AGENT_SIGNING_KEY to sign its sealing \
                 key with: a current control plane hands it none"
            ),
        }
        Ok(outcome)
    }

    /// Asks for a task, and takes the limit the answer carries.
    async fn claim(&self) -> Turn {
        if let Err(error) = self.watch_executors().await {
            return Turn::Fatal(error);
        }
        let claim = match self.client.claim(self.timing.claim_wait).await {
            Ok(claim) => claim,
            Err(error) if error.is_fatal() => return Turn::Fatal(error),
            Err(ProtocolError::CredentialWithheld(detail)) => {
                // After an accepted announcement, the key was forgotten since — an administrator's
                // reset, a signing key pinned anew: announced once more, and the next claim takes the
                // scan, which went back to the queue.
                let accepted = self.known().sealing == SealingKeyOutcome::Accepted;
                if accepted && let Err(error) = self.announce_sealing_key().await {
                    return Turn::Fatal(error);
                }
                tracing::warn!("could not claim: {detail}");
                return Turn::Failed;
            }
            Err(error) => {
                tracing::warn!("could not claim: {error}");
                return Turn::Failed;
            }
        };
        if let Some(limit) = claim.max_concurrent
            && limit != self.slots.limit()
        {
            tracing::info!(was = self.slots.limit(), now = limit, "concurrent scans");
            self.slots.resize(limit);
        }
        let Some(task) = claim.task else {
            return Turn::Nothing;
        };
        let (scan_id, attempt) = (task.scan_id, task.attempt);
        match self.recipient.open(task) {
            Ok(assignment) => Turn::Run(Box::new(assignment)),
            Err(unusable) => {
                // Claimed on the control plane's side, unusable on this one: reported rather than left
                // to its lease — and permanent, since the next claim would hand over the same envelope.
                self.report_failure(scan_id, attempt, &unusable.0, FailureKind::Permanent, None)
                    .await;
                Turn::Nothing
            }
        }
    }

    /// Runs one claimed scan and hands its result back. Each scan reports on its own: one whose upload
    /// fails, or whose lease was taken over, costs the others nothing.
    async fn run(self: Arc<Self>, assignment: Assignment, _slot: Slot) -> Ended {
        let scan = assignment.scan_id;
        tracing::info!(scan, target = %describe(&assignment.task.target), attempt = assignment.attempt, "scan claimed");
        let executed = tokio::select! {
            executed = self.executor.run(&assignment, &self.supplies) => Executed::Ran(Box::new(executed)),
            () = self.lease_lost(scan) => Executed::LeaseLost,
            () = self.interrupted() => Executed::Interrupted,
        };
        let artifacts = match executed {
            // The executor's future is dropped here, and the scan with it: the scan is another agent's
            // now, and its result would overwrite the successor's, which is more recent.
            Executed::LeaseLost => {
                tracing::warn!(
                    scan,
                    "the lease was taken over during execution: the scan is abandoned"
                );
                return Ended::Abandoned;
            }
            // The executor's future dropped as for a lost lease — its containers removed — and the scan
            // said transient, so the control plane hands it to the next agent now.
            Executed::Interrupted => {
                let reason = format!(
                    "The agent was stopped and its scans had {}s to finish; this one had not: it goes back to the queue.",
                    self.timing.drain.as_secs()
                );
                self.report_failure(
                    scan,
                    assignment.attempt,
                    &reason,
                    FailureKind::Transient,
                    Some(&assignment.credentials),
                )
                .await;
                return Ended::Interrupted;
            }
            Executed::Ran(ran) => match *ran {
                // **No result is handed back.** An empty result after a failed run would resolve the
                // whole backlog of the types nobody looked at; a failure report resolves nothing and
                // spends the attempt the lapsing lease would have spent — now, with the reason.
                Err(failed) => {
                    self.report_failure(
                        scan,
                        assignment.attempt,
                        &failed.reason,
                        failed.kind,
                        Some(&assignment.credentials),
                    )
                    .await;
                    return Ended::Failed;
                }
                Ok(artifacts) => artifacts,
            },
        };
        // The result's ceiling reserved before it is written, what it weighs kept until it is sent: the
        // body of every slot at once is the other half of what the budget bounds.
        let mut held = self.budget.reserve(MAX_RESULT_BYTES as u64).await;
        let body = artifacts.to_body().into_bytes();
        drop(artifacts);
        held.keep(body.len() as u64);
        if let Some(reason) = over_the_ceiling(body.len()) {
            self.report_failure(
                scan,
                assignment.attempt,
                &reason,
                FailureKind::Permanent,
                None,
            )
            .await;
            return Ended::Failed;
        }
        let submitted = self
            .client
            .submit(scan, body, self.signing_key.as_ref())
            .await;
        drop(held);
        match submitted {
            Ok(Submitted::Accepted) => {
                tracing::info!(scan, "result submitted");
                Ended::Completed
            }
            Ok(Submitted::NoLongerYours) => {
                tracing::warn!(
                    scan,
                    "result discarded: the lease was no longer this agent's"
                );
                Ended::Abandoned
            }
            // The work is done and could not be handed back. Retrying the upload would keep the agent
            // busy on a result whose lease is lapsing anyway.
            Err(error) => {
                let error = self.scrubbed(&error.to_string(), Some(&assignment.credentials));
                tracing::warn!(scan, "result not delivered: {error}");
                Ended::Failed
            }
        }
    }

    /// Completes when a heartbeat is answered "no longer yours". **Periodic, not tied to the
    /// scanner's steps**: a beat per step would go silent for the minutes a SAST run takes on a large
    /// tree. A missed beat is not a lost lease: the lease lasts many intervals, and abandoning a valid
    /// scan over a passing incident would throw its work away.
    async fn lease_lost(&self, scan: i64) {
        let period = self.timing.heartbeat;
        let mut beats = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        beats.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            beats.tick().await;
            match self.client.heartbeat(scan).await {
                Ok(Lease::Held) => {}
                Ok(Lease::Lost) => return,
                Err(error) => tracing::warn!(scan, "missed heartbeat: {error}"),
            }
        }
    }

    /// Tells the control plane a claimed scan could not run, or says in the log why it could not be
    /// told. Whatever the answer, nothing more is done with the scan here.
    async fn report_failure(
        &self,
        scan_id: i64,
        attempt: i32,
        raw: &str,
        kind: FailureKind,
        credentials: Option<&vectispire_scanning::executor::Credentials>,
    ) {
        let reason = self.scrubbed(raw, credentials);
        let report = FailureReport {
            scan_id,
            attempt,
            reason: &reason,
            kind,
        };
        match self
            .client
            .report_failure(&report, self.signing_key.as_ref())
            .await
        {
            Ok(FailureReported::Retried) => tracing::warn!(
                scan = scan_id,
                "could not run, reported; back in the queue, it waits before its next attempt: {reason}"
            ),
            Ok(FailureReported::Failed) => tracing::warn!(
                scan = scan_id,
                kind = %kind,
                "could not run, reported; the scan failed: {reason}"
            ),
            Ok(FailureReported::NotYours) => tracing::warn!(
                scan = scan_id,
                "could not run, and was no longer this agent's to report: {reason}"
            ),
            Ok(FailureReported::NotSupported) => tracing::warn!(
                scan = scan_id,
                "abandoned: {reason} — the control plane takes no failure report; the scan goes back to the queue \
                 when its lease lapses"
            ),
            Err(error) => {
                let error = self.scrubbed(&error.to_string(), credentials);
                tracing::warn!(
                    scan = scan_id,
                    "abandoned: {reason} — the failure could not be reported ({error}); the scan goes back to the queue \
                     when its lease lapses"
                );
            }
        }
    }
}

/// Why a result is not sent: over the control plane's ceiling it would be refused unread and the work
/// lost to a lapsing lease, three attempts over — the same target weighs the same next time, so the
/// failure is reported permanent, with the size, at once.
fn over_the_ceiling(length: usize) -> Option<String> {
    (length > MAX_RESULT_BYTES).then(|| {
        format!(
            "The scan's result weighs {length} bytes, over the control plane's ceiling of {MAX_RESULT_BYTES}: it was not sent."
        )
    })
}

/// A target as the log names it: a repository's URL without its credentials.
fn describe(target: &Target) -> String {
    match target {
        Target::Repository(repository) => format!(
            "{} ({})",
            vectispire_domain::target::redact_url(&repository.url),
            repository.branch
        ),
        Target::Image(image) => {
            let reference = &image.reference;
            match &reference.registry {
                Some(registry) => format!("{registry}/{}:{}", reference.image_name, reference.tag),
                None => format!("{}:{}", reference.image_name, reference.tag),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_claim_backs_off_doubling_to_a_ceiling_never_under_the_configured_wait() {
        let first = Duration::from_secs(10);
        let no_jitter: Vec<u64> = (1..=8).map(|n| backoff(first, n, 0.0).as_secs()).collect();
        assert_eq!(no_jitter, [10, 20, 40, 80, 120, 120, 120, 120]);
        // Jitter lengthens by up to half, never shortens: the configured delay stays the floor.
        assert_eq!(backoff(first, 1, 1.0), Duration::from_secs(15));
        assert_eq!(backoff(first, 9, 1.0), Duration::from_secs(180));
        assert_eq!(backoff(first, 1, 0.5), Duration::from_millis(12_500));
        // A configured delay over the ceiling is kept: an operator asked for it.
        assert_eq!(
            backoff(Duration::from_secs(300), 3, 0.0),
            Duration::from_secs(300)
        );
        // A long outage does not overflow.
        assert_eq!(backoff(first, u32::MAX, 0.0), RETRY_BACKOFF_CEILING);
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "a jitter is from 0 to 1"
        )]
        let spread: std::collections::BTreeSet<u64> =
            (0..32).map(|_| (jitter() * 1e6) as u64).collect();
        assert!(spread.len() > 16, "the jitter varies: {spread:?}");
        assert!(
            (0..1000)
                .map(|_| jitter())
                .all(|j| (0.0..=1.0).contains(&j))
        );
    }

    #[test]
    fn a_result_over_the_ceiling_is_not_sent() {
        assert_eq!(
            over_the_ceiling(MAX_RESULT_BYTES),
            None,
            "the ceiling itself is sent"
        );
        let refused = over_the_ceiling(MAX_RESULT_BYTES + 1).expect("refused");
        assert!(refused.contains("268435457 bytes"), "{refused}");
    }
}
