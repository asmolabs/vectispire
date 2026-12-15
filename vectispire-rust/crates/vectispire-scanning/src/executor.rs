//! The execution boundary: what runs a claimed scan, and what it is handed.
//!
//! The loop owns the protocol — claim, heartbeat, report, submit, sign — and an [`Executor`] owns the
//! work: clone or pull, run the scanners, read their output into [`ScanArtifacts`]. The Java agent
//! drew the same line around its `ScanRunner`, shared with the built-in worker. The executors that run
//! scans are this crate's — Docker and Kubernetes, behind [`crate::Chosen`] — and [`Scripted`] is the
//! loop's test executor. The protocol is the agent's alone: a [`Source`] is all this crate knows of where
//! its supplies come from.

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use vectispire_domain::agent::ExecutorTarget;
use vectispire_domain::failure::FailureKind;
use vectispire_domain::plugins::PluginManifest;
use vectispire_domain::rules::StoredFile;
use vectispire_domain::scan_artifacts::ScanArtifacts;
use vectispire_domain::task::{PluginRef, ScanTask, Step};
use vectispire_kernel::secret::Secret;

/// A claimed scan, its credentials opened — what an executor runs.
#[derive(Debug)]
pub struct Assignment {
    pub scan_id: i64,
    /// Which attempt of the scan this claim is; a failure report names it.
    pub attempt: i32,
    /// The task as the control plane wrote it, **its sealed envelopes taken out**: a repository's
    /// `private_key` and `https` are `None` here, and what they opened to is in [`Self::credentials`].
    pub task: ScanTask,
    pub credentials: Credentials,
}

/// The credentials a repository task carried, opened for this process only. Wiped when dropped,
/// never printed.
#[derive(Debug, Default)]
pub struct Credentials {
    /// An SSH deployment key, for a clone over SSH.
    pub deployment_key: Option<Secret>,
    pub https: Option<HttpsToken>,
}

/// A token for an HTTPS clone, **bound to the host and user name it arrived with** — the envelope
/// opened only under them, so an executor must present it to that host as that user and no other.
#[derive(Debug)]
pub struct HttpsToken {
    pub host: String,
    /// `None` when the forge wants no user name, which is not the empty name.
    pub username: Option<String>,
    pub token: Secret,
}

impl Credentials {
    /// What a failure's reason is scrubbed of, by value.
    pub fn secrets(&self) -> impl Iterator<Item = &Secret> {
        self.deployment_key
            .iter()
            .chain(self.https.iter().map(|h| &h.token))
    }
}

/// Why a scan could not run, as the executor that failed knows it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{reason}")]
pub struct ExecutionError {
    /// Whether another attempt could pass — decided here, where the failure is known (Java's
    /// `FailureKind.of`): a host key that changed, a repository that is not there, a credential that
    /// will not open are permanent; the network, a timeout, a daemon that did not answer, and
    /// whatever nobody classified, transient — the cheaper mistake when in doubt.
    pub kind: FailureKind,
    /// For a person: scrubbed of this process's secrets before it leaves.
    pub reason: String,
}

impl ExecutionError {
    #[must_use]
    pub fn permanent(reason: impl Into<String>) -> Self {
        Self {
            kind: FailureKind::Permanent,
            reason: reason.into(),
        }
    }

    #[must_use]
    pub fn transient(reason: impl Into<String>) -> Self {
        Self {
            kind: FailureKind::Transient,
            reason: reason.into(),
        }
    }
}

/// What an executor can run now — Java's `ContainerExecutor.whyUnavailable` and `exportsImages`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    /// What it scans when available: repositories, and containers when it can export an image.
    pub targets: BTreeSet<ExecutorTarget>,
    /// Why it cannot run anything now — a daemon down, a cluster unreachable — or `None`. The control
    /// plane hands an agent nothing its executors cannot run, and the agents screen shows this.
    pub unavailable: Option<String>,
}

/// What runs scans on this agent.
///
/// **Absent, never empty** (decision 0007): an analyzer that did not run, or failed, leaves its field
/// of [`ScanArtifacts`] `None`, with a [`vectispire_domain::scan_artifacts::Failure`] naming the step;
/// `Some(vec![])` is the claim "ran, found nothing", and resolves the target's whole backlog of that
/// type. A run that could not examine the target at all returns an [`ExecutionError`] — the loop then
/// reports a failure and posts no result.
pub trait Executor: Send + Sync + 'static {
    /// `docker`, `kubernetes`: the executor's name as the hello and the executors report carry it.
    fn kind(&self) -> &'static str;

    /// Asked before the hello and then before a claim, at most every fifteen seconds. An executor that
    /// cannot tell says unavailable: an unknown is not "available", and a claim it allowed would fail
    /// on the scan.
    fn probe(&self) -> impl Future<Output = Probe> + Send;

    /// Runs one scan.
    ///
    /// **The future is dropped when the lease is lost** (a heartbeat answered 409) or the process is
    /// killed: the scan is another agent's from then on, and its result would overwrite the
    /// successor's. An executor holding a container must therefore stop it when dropped — a guard
    /// whose `Drop` hands the removal to a task — rather than leave it running.
    fn run(
        &self,
        assignment: &Assignment,
        supplies: &Supplies,
    ) -> impl Future<Output = Result<ScanArtifacts, ExecutionError>> + Send;

    /// Told once who this agent is, after the hello and before the first claim: an executor that marks
    /// what it starts with the agent's id sweeps here what a previous run of the same agent left.
    fn adopt(&self, agent: &vectispire_kernel::ids::AgentId) -> impl Future<Output = ()> + Send {
        let _ = agent;
        std::future::ready(())
    }

    /// Waits for any background container or pod removals in flight when the process stops, at most `within`.
    fn settle(&self, within: std::time::Duration) -> impl Future<Output = bool> + Send {
        let _ = within;
        std::future::ready(true)
    }
}

/// Where an executor's supplies come from: the control plane over the protocol on an agent (its
/// `protocol::Client`), the control plane's own tables on its built-in worker. **Each source checks what it
/// hands over** — a hash that is not one, a manifest that does not hash to the digest its task named —
/// so an executor runs exactly what the task named or nothing.
pub trait Source: Send + Sync + std::fmt::Debug {
    /// The rule set a content hash names.
    fn rule_set<'a>(&'a self, hash: &'a str) -> Fetched<'a, Vec<StoredFile>>;
    /// The manifest a plugin reference names, already checked against its digest.
    fn plugin<'a>(&'a self, reference: &'a PluginRef) -> Fetched<'a, PluginManifest>;
}

/// A boxed fetch, as a [`Source`] trait object returns one.
pub type Fetched<'a, T> = Pin<Box<dyn Future<Output = Result<T, SupplyError>> + Send + 'a>>;

/// Why a supply could not be had: the step that needed it is then absent, never run on something else.
#[derive(Debug, thiserror::Error)]
pub enum SupplyError {
    /// The source's own failure, kept whole: on an agent, the control plane's answer over the protocol
    /// (its `ProtocolError`, which a caller reaches with `downcast_ref`). This crate does not speak the
    /// protocol, so it cannot name the type.
    #[error(transparent)]
    Source(Box<dyn std::error::Error + Send + Sync + 'static>),
    /// The control plane's own tables, on its built-in worker: not there, or not readable.
    #[error("{0}")]
    Unavailable(String),
}

/// What an executor fetches during a run — the rule set and the plugin manifests its task named, each
/// **cached by what names its content** (a hash, an id with a digest), so the cache never needs
/// invalidating: a new set is a hash not yet held. In memory, not on disk: a restarted agent fetches a
/// few megabytes once, which is cheaper than a disk cache to lock and purge.
#[derive(Debug, Clone)]
pub struct Supplies {
    source: Arc<dyn Source>,
    rule_sets: Cache<String, Arc<[StoredFile]>>,
    /// By plugin id and manifest digest.
    plugins: Cache<(String, String), Arc<PluginManifest>>,
}

type Cache<K, V> = Arc<Mutex<HashMap<K, V>>>;

impl Supplies {
    /// From any source: the agent's protocol client, or the control plane's own tables on its built-in
    /// worker.
    #[must_use]
    pub fn from_source(source: Arc<dyn Source>) -> Self {
        Self {
            source,
            rule_sets: Arc::default(),
            plugins: Arc::default(),
        }
    }

    /// The rule set a task's `rulesHash` names. A failure is the SAST step's, which is then absent —
    /// never the bundled rules alone, whose shorter list would read as issues fixed.
    ///
    /// # Errors
    /// [`SupplyError`]: the set could not be had.
    pub async fn rules(&self, hash: &str) -> Result<Arc<[StoredFile]>, SupplyError> {
        if let Some(cached) = lock(&self.rule_sets).get(hash) {
            return Ok(cached.clone());
        }
        let files: Arc<[StoredFile]> = self.source.rule_set(hash).await?.into();
        lock(&self.rule_sets).insert(hash.to_owned(), files.clone());
        Ok(files)
    }

    /// The manifest a task's plugin reference names, checked against its digest — a failure leaves the
    /// plugin absent, never replaced by something else.
    ///
    /// # Errors
    /// [`SupplyError`]: the manifest could not be had.
    pub async fn plugin(&self, reference: &PluginRef) -> Result<Arc<PluginManifest>, SupplyError> {
        let key = (reference.id.clone(), reference.digest.clone());
        if let Some(cached) = lock(&self.plugins).get(&key) {
            return Ok(cached.clone());
        }
        let manifest = Arc::new(self.source.plugin(reference).await?);
        lock(&self.plugins).insert(key, manifest.clone());
        Ok(manifest)
    }
}

/// A poisoned cache is still a cache of content-named values: a panic elsewhere left nothing half
/// written in a `HashMap` insert.
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// **A test executor**: answers every scan with what it was given, after an optional delay, and
/// records what it was handed. For the loop's tests and the end-to-end test against the server; the
/// binary never runs it.
#[derive(Debug)]
pub struct Scripted {
    outcome: Result<ScanArtifacts, ExecutionError>,
    delay: std::time::Duration,
    /// Fetch the task's rule set before answering, as a SAST step would.
    fetch_rules: bool,
    seen: Mutex<Vec<Seen>>,
    adopted: Mutex<Option<vectispire_kernel::ids::AgentId>>,
}

/// What [`Scripted`] was handed for one scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    pub scan_id: i64,
    pub attempt: i32,
    pub deployment_key: Option<Secret>,
    pub https_token: Option<Secret>,
    pub rule_files: Option<usize>,
    /// The steps the task asked for.
    pub steps: BTreeSet<Step>,
}

impl Scripted {
    #[must_use]
    pub fn answering(outcome: Result<ScanArtifacts, ExecutionError>) -> Self {
        Self {
            outcome,
            delay: std::time::Duration::ZERO,
            fetch_rules: false,
            seen: Mutex::default(),
            adopted: Mutex::default(),
        }
    }

    #[must_use]
    pub const fn after(mut self, delay: std::time::Duration) -> Self {
        self.delay = delay;
        self
    }

    #[must_use]
    pub const fn fetching_rules(mut self) -> Self {
        self.fetch_rules = true;
        self
    }

    #[must_use]
    pub fn seen(&self) -> Vec<Seen> {
        lock(&self.seen).clone()
    }

    /// The agent id it was told it serves, if any.
    #[must_use]
    pub fn adopted(&self) -> Option<vectispire_kernel::ids::AgentId> {
        *lock(&self.adopted)
    }
}

impl Executor for Scripted {
    fn kind(&self) -> &'static str {
        "docker"
    }

    async fn probe(&self) -> Probe {
        Probe {
            targets: [ExecutorTarget::Repository, ExecutorTarget::Container].into(),
            unavailable: None,
        }
    }

    async fn run(
        &self,
        assignment: &Assignment,
        supplies: &Supplies,
    ) -> Result<ScanArtifacts, ExecutionError> {
        let rule_files = match (&assignment.task.rules_hash, self.fetch_rules) {
            (Some(hash), true) => Some(
                supplies
                    .rules(hash)
                    .await
                    .map_err(|e| ExecutionError::transient(e.to_string()))?
                    .len(),
            ),
            _ => None,
        };
        lock(&self.seen).push(Seen {
            scan_id: assignment.scan_id,
            attempt: assignment.attempt,
            deployment_key: assignment.credentials.deployment_key.clone(),
            https_token: assignment
                .credentials
                .https
                .as_ref()
                .map(|h| h.token.clone()),
            rule_files,
            steps: assignment.task.steps.clone(),
        });
        tokio::time::sleep(self.delay).await;
        self.outcome.clone()
    }

    async fn adopt(&self, agent: &vectispire_kernel::ids::AgentId) {
        *lock(&self.adopted) = Some(*agent);
    }
}
