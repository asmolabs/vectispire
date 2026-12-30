//! Running a scanner container on a Docker daemon — Java's `ContainerRunner`.
//!
//! **These containers analyse hostile input by definition**: no capability, no new privilege, a
//! read-only root with a `noexec` scratch tmpfs, a memory, process and CPU ceiling, no network unless
//! the request asks, the workspace owner's user, a label. **None of them sees the Docker socket**: an
//! image is exported by this process and handed to the cataloguer as one read-only file.
//!
//! **Removed whatever ends the run.** A container — and a bounded output's holder with its volume — is
//! held by a guard: removed explicitly when the run ends, and, when the scan's future is dropped
//! mid-run (a lost lease, a shutdown), removed from the guard's `Drop` by a task of its own. A forgotten
//! container holds its workspace, hence the whole clone, and keeps running a hostile tree. **What no
//! guard could remove** — the process killed, a panic, the runtime gone before the task ran — carries
//! the agent's id ([`AGENT_LABEL`]) and is swept when that agent next starts ([`Docker::adopt`]), as the
//! Kubernetes executor sweeps its pods: Java's Docker agent never swept, and its orphans ran on. The control
//! plane's built-in worker has no agent id: its containers carry its own claim identity ([`WORKER_LABEL`],
//! `host/suffix`, a new suffix at every start), and the worker sweeps those of a previous process on its host
//! whose identity holds no live lease ([`Docker::built_in_leftovers`], [`Docker::sweep_built_in`]). **Every removal
//! is tracked** ([`Docker::settle`]): the explicit one at a run's end runs in a task of its own, as the one a
//! dropped run hands over, so neither is cut by an abort, and a stopping process waits for them, bounded.
//!
//! **The two streams are kept apart**, read after the container has finished: a follow-stream attached
//! before the start completes at once, on output that does not exist yet — read as "found nothing".

mod api;
mod archive;
pub mod credentials;

pub use api::{DockerApi, DockerError, resolve_host};

use super::budget::MemoryBudget;
use super::container::{
    BoundedOutput, CollectedOutput, ContainerResult, ContainerRun, Containers, Limits, Network,
    OutputFile, REGISTRY_LOGIN_MOUNT, RegistryAccess, ResolvedImage, SCANNER_ENVIRONMENT,
    SCANNER_LABEL, SCRATCH_HOME, SCRATCH_MEGABYTES, STDERR_BYTES, ScanUser, StepFailure,
    all_but_one,
};
use api::{encode, encode_reference, expect, json};
use http::Method;
use http_body_util::BodyExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

/// The agent a container was started for — its id on the control plane, unique to it: the sweep at its
/// next start removes exactly these. **The id, not a name**: two agents sharing a daemon under the default
/// name would sweep each other's running scans. A container started by no adopted executor (the control
/// plane's built-in worker) carries none, and no agent's sweep touches it.
pub const AGENT_LABEL: &str = "dev.vectispire.agent";

/// The built-in worker a container was started for — its claim identity, `host/suffix`, unique to the process
/// ([`Docker::serve_built_in`]). Never on an agent's containers, never with [`AGENT_LABEL`].
pub const WORKER_LABEL: &str = "dev.vectispire.worker";

/// How long a holder outlives its tool's timeout if nothing removes it — a crash of this process.
const HOLDER_GRACE: Duration = Duration::from_secs(10 * 60);

/// A Docker daemon running scans.
#[derive(Debug)]
pub struct Docker {
    api: DockerApi,
    limits: Limits,
    /// Where the pulls' credentials are read — the executor's own Docker configuration.
    configuration: Option<PathBuf>,
    /// The CPU quota the daemon will accept, resolved at the first run: a daemon not running at start
    /// is the first scan's failure, not the agent's.
    nano_cpus: tokio::sync::OnceCell<i64>,
    /// This process's `uid:gid`: who a run naming no user runs as — never root ([`ContainerRun::scan_user`]).
    default_user: Option<String>,
    /// The agent's id once [`Self::adopt`] knows it, on every container and volume started after.
    owner: OnceLock<String>,
    /// The built-in worker's claim identity once [`Self::serve_built_in`] knows it, likewise.
    worker: OnceLock<String>,
    /// The removals in flight: what [`Self::settle`] waits for.
    removals: tokio_util::task::TaskTracker,
    /// What a run's output may hold in memory, shared with every other run and with the result's upload.
    budget: MemoryBudget,
}

impl Docker {
    /// The daemon `VECTISPIRE_DOCKER_HOST` or `DOCKER_HOST` names, or the first socket found.
    ///
    /// # Errors
    /// See [`DockerApi::connect_to`].
    pub fn from_env(
        env: &dyn Fn(&str) -> Option<String>,
        limits: Limits,
    ) -> Result<Self, DockerError> {
        let host = resolve_host(env);
        Ok(Self {
            api: DockerApi::connect_to(&host, env)?,
            limits,
            configuration: credentials::configuration_file(env),
            nano_cpus: tokio::sync::OnceCell::new(),
            default_user: super::container::process_user(),
            owner: OnceLock::new(),
            worker: OnceLock::new(),
            removals: tokio_util::task::TaskTracker::new(),
            budget: MemoryBudget::default(),
        })
    }

    /// Reads every run's output within `budget` — the agent's, shared by its slots.
    #[must_use]
    pub fn with_budget(mut self, budget: MemoryBudget) -> Self {
        self.budget = budget;
        self
    }

    /// Labels every container and volume started from now on with `agent`, then **sweeps what a previous
    /// run of that agent left**: the containers a crash kept, running or not, and their holders' volumes.
    /// Called once the control plane has said who this agent is, before its first claim; a second call
    /// keeps the first agent. A sweep that fails is said, not fatal — the orphans wait for the next start.
    pub async fn adopt(&self, agent: &str) {
        let owner = self.owner.get_or_init(|| agent.to_owned());
        if owner != agent {
            tracing::warn!(
                was = %owner,
                now = agent,
                "the executor already serves another agent id; its containers keep that label"
            );
            return;
        }
        match self.sweep().await {
            Ok(0) => {}
            Ok(swept) => tracing::info!(
                swept,
                "removed the scanner containers a previous run of this agent left"
            ),
            Err(failed) => tracing::warn!(
                "the scanner containers a previous run left could not be swept: {failed}"
            ),
        }
    }

    /// Labels every container and volume started from now on with the built-in worker's claim identity
    /// (`host/suffix`, [`WORKER_LABEL`]). A second call keeps the first identity. Sweeps nothing: which of the
    /// identities left on the daemon are dead is the control plane's to say, from its leases.
    pub fn serve_built_in(&self, identity: &str) {
        let kept = self.worker.get_or_init(|| identity.to_owned());
        if kept != identity {
            tracing::warn!(
                was = %kept,
                now = identity,
                "the executor already serves another built-in worker; its containers keep that label"
            );
        }
    }

    /// The built-in worker identities of `host` (`host/…`) that containers or volumes on this daemon still
    /// carry, this process's own aside: the candidates of a sweep, whose leases the caller reads.
    ///
    /// # Errors
    /// The daemon could not list or did not answer.
    pub async fn built_in_leftovers(
        &self,
        host: &str,
    ) -> Result<std::collections::BTreeSet<String>, DockerError> {
        let filters =
            encode(&serde_json::json!({ "label": [SCANNER_LABEL, WORKER_LABEL] }).to_string());
        let containers = json(
            self.api
                .call(
                    Method::GET,
                    &format!("/containers/json?all=true&filters={filters}"),
                    None,
                    &[200],
                )
                .await?,
        )
        .await?;
        let volumes = self.labelled_volumes(&filters).await?;
        let mine = self.worker.get();
        let prefix = format!("{host}/");
        Ok(containers
            .as_array()
            .into_iter()
            .flatten()
            .chain(
                volumes
                    .as_ref()
                    .and_then(|volumes| volumes.get("Volumes"))
                    .and_then(serde_json::Value::as_array)
                    .into_iter()
                    .flatten(),
            )
            .filter_map(|listed| listed.get("Labels")?.get(WORKER_LABEL)?.as_str())
            // `host/…`: another host's worker, even one whose name begins with this one's, is not ours.
            .filter(|identity| {
                identity
                    .strip_prefix(&prefix)
                    .is_some_and(|suffix| !suffix.is_empty())
            })
            .filter(|identity| mine.is_none_or(|mine| mine != identity))
            .map(str::to_owned)
            .collect())
    }

    /// Removes every container — then every volume — carrying both [`SCANNER_LABEL`] and the built-in worker
    /// identity `identity`, and answers how many containers went. The caller has read that the identity holds no
    /// live lease: this removes running containers too.
    ///
    /// # Errors
    /// The daemon could not list or did not answer.
    pub async fn sweep_built_in(&self, identity: &str) -> Result<usize, DockerError> {
        if self.worker.get().is_some_and(|mine| mine == identity) {
            return Ok(0);
        }
        self.sweep_matching(&serde_json::json!({
            "label": [SCANNER_LABEL, format!("{WORKER_LABEL}={identity}")]
        }))
        .await
    }

    /// Waits for the removals in flight — a run's own at its end, and those a dropped run handed over — at most
    /// `within`; `true` when every one finished. Called by a stopping process: what it leaves would wait for the
    /// next start's sweep, still running a hostile tree.
    pub async fn settle(&self, within: Duration) -> bool {
        self.removals.close();
        let settled = tokio::time::timeout(within, self.removals.wait())
            .await
            .is_ok();
        self.removals.reopen();
        if !settled {
            tracing::warn!(
                pending = self.removals.len(),
                "scanner containers still being removed when the process stopped: the next start sweeps them"
            );
        }
        settled
    }

    /// Removes every container — then every volume — carrying both [`SCANNER_LABEL`] and this agent's
    /// [`AGENT_LABEL`], and answers how many containers went. Nothing when no agent was adopted.
    ///
    /// # Errors
    /// The daemon could not list or did not answer.
    pub async fn sweep(&self) -> Result<usize, DockerError> {
        let Some(owner) = self.owner.get() else {
            return Ok(0);
        };
        self.sweep_matching(&sweep_filters(owner)).await
    }

    /// Every container, then every volume, `filters` lists, removed; how many containers went.
    async fn sweep_matching(&self, filters: &serde_json::Value) -> Result<usize, DockerError> {
        let filters = encode(&filters.to_string());
        let listed = json(
            self.api
                .call(
                    Method::GET,
                    &format!("/containers/json?all=true&filters={filters}"),
                    None,
                    &[200],
                )
                .await?,
        )
        .await?;
        let ids: Vec<String> = listed
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|container| container.get("Id")?.as_str().map(str::to_owned))
            .collect();
        for id in &ids {
            self.api
                .call(
                    Method::DELETE,
                    &format!("/containers/{id}?force=true&v=true"),
                    None,
                    &[204, 404],
                )
                .await?;
        }
        // A holder's volume outlives a container removed without `v`, and a crash between the two.
        let volumes = self.labelled_volumes(&filters).await?;
        for name in volumes
            .as_ref()
            .and_then(|volumes| volumes.get("Volumes"))
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|volume| volume.get("Name")?.as_str())
        {
            // 409: still in use — by nothing of ours now, so by someone else's; left alone.
            let _ = self
                .api
                .call(
                    Method::DELETE,
                    &format!("/volumes/{}", encode(name)),
                    None,
                    &[204, 404, 409],
                )
                .await;
        }
        Ok(ids.len())
    }

    /// The volumes `filters` (already encoded) lists, or `None` where the daemon's endpoint refuses `/volumes`.
    ///
    /// **A socket proxy closing that section is the shipped composition's choice** (`VOLUMES: 0`, both proxies):
    /// listing every volume on the host is not this process's to do. It answered 403, and the listing's error
    /// threw away the containers already listed — the built-in worker's leftovers were never swept through the
    /// composition (12/12/2026). The containers carry the identities and their removal with `v` takes their
    /// anonymous volumes; what a refusal leaves is a crashed holder's volume, said here.
    async fn labelled_volumes(
        &self,
        filters: &str,
    ) -> Result<Option<serde_json::Value>, DockerError> {
        let response = self
            .api
            .call(
                Method::GET,
                &format!("/volumes?filters={filters}"),
                None,
                &[200, 403],
            )
            .await?;
        if response.status() == http::StatusCode::FORBIDDEN {
            tracing::debug!(
                "the daemon's endpoint refuses /volumes: the scanners' volumes are not swept here"
            );
            return Ok(None);
        }
        Ok(Some(json(response).await?))
    }

    /// Every label a container or volume of this executor carries: the scanner's mark, and the agent's id
    /// once adopted.
    fn labels(&self, label: &str) -> serde_json::Value {
        let mut labels = serde_json::json!({ SCANNER_LABEL: label });
        if let Some(owner) = self.owner.get() {
            labels[AGENT_LABEL] = owner.as_str().into();
        }
        if let Some(worker) = self.worker.get() {
            labels[WORKER_LABEL] = worker.as_str().into();
        }
        labels
    }

    #[must_use]
    pub const fn api(&self) -> &DockerApi {
        &self.api
    }

    /// The quota, clamped to the machine that will honour it: the daemon refuses a create asking for
    /// more CPUs than it has ("Range of CPUs is from 0.01 to 4.00"), and only the daemon knows how many.
    async fn acceptable_nano_cpus(&self) -> i64 {
        *self
            .nano_cpus
            .get_or_init(|| async {
                let cores = match self.api.call(Method::GET, "/info", None, &[200]).await {
                    Ok(answer) => json(answer)
                        .await
                        .ok()
                        .and_then(|info| info.get("NCPU")?.as_i64()),
                    Err(_) => None,
                };
                cores
                    .filter(|&cores| cores > 0)
                    .map_or(self.limits.nano_cpus, |cores| {
                        self.limits.nano_cpus.min(all_but_one(cores))
                    })
            })
            .await
    }

    /// The closed shape every container is created in — a tool's and a holder's alike.
    async fn closed_host_config(&self, binds: &[String], network: Network) -> serde_json::Value {
        let scratch = format!("rw,noexec,nosuid,mode=1777,size={SCRATCH_MEGABYTES}m");
        serde_json::json!({
            "Binds": binds,
            "NetworkMode": match network { Network::None => "none", Network::Bridge => "bridge" },
            "Memory": self.limits.memory_bytes,
            "NanoCpus": self.acceptable_nano_cpus().await,
            "PidsLimit": self.limits.pids,
            "CapDrop": ["ALL"],
            "SecurityOpt": ["no-new-privileges"],
            // The image's own filesystem is not the scanner's to modify; scratch space it cannot execute
            // from is not somewhere to stage a payload. `mode=1777`: the daemon copies the image's own
            // mode onto the tmpfs, and the matcher's image ships a `/tmp` only root may write.
            "ReadonlyRootfs": true,
            "Tmpfs": { "/tmp": scratch, SCRATCH_HOME: scratch },
            // Removed explicitly: an interrupted scan must not leave dead containers behind.
            "AutoRemove": false,
        })
    }

    /// Created — not started — labelled, with the scratch environment, as `user`, **under `name`**: the caller's
    /// guard holds the name before the call, so a run dropped while the daemon is creating the container still
    /// removes it. Held only once the id came back, a drop in that window left a container behind, created and
    /// never started, with nothing to remove it but the next start's sweep.
    async fn create(
        &self,
        Naming { name, label }: Naming<'_>,
        image: &str,
        command: &[String],
        user: ScanUser,
        host_config: serde_json::Value,
        environment: &[String],
    ) -> Result<String, StepFailure> {
        let env: Vec<String> = SCANNER_ENVIRONMENT
            .iter()
            .map(|&variable| variable.to_owned())
            .chain(environment.iter().cloned())
            .collect();
        // Always a numeric `uid:gid`: an absent `User` is the image's own, root for several scanners.
        let body = serde_json::json!({
            "Image": image,
            "Cmd": command,
            "Labels": self.labels(label),
            "Env": env,
            "HostConfig": host_config,
            "User": user.to_string(),
        });
        let created = self
            .api
            .call(
                Method::POST,
                &format!("/containers/create?name={}", encode(name)),
                Some(body),
                &[200, 201],
            )
            .await
            .map_err(|e| StepFailure::of(label, e.to_string()))?;
        json(created)
            .await
            .ok()
            .and_then(|answer| answer.get("Id")?.as_str().map(str::to_owned))
            .ok_or_else(|| {
                StepFailure::of(
                    label,
                    "The Docker daemon created a container and did not say which.",
                )
            })
    }

    async fn start(&self, id: &str, label: &str) -> Result<(), StepFailure> {
        self.api
            .call(
                Method::POST,
                &format!("/containers/{id}/start"),
                None,
                &[204, 304],
            )
            .await
            .map(drop)
            .map_err(|e| StepFailure::of(label, e.to_string()))
    }

    /// Pulls the image if the host does not have it — the API does not pull on create, and a fresh host
    /// would otherwise fail its first scan on a digest and nothing else. Inspect first: pulling on every
    /// run would add a registry round trip to every scan.
    ///
    /// Answers the image as the daemon holds it, for the scan's evidence (decision 0049 §1): what a tag or
    /// an override resolved to on this host, not what the configuration named — `None` when an inspect
    /// after the pull went unanswered, which costs the run its digest, never the run.
    async fn ensure_image_present(
        &self,
        image: &str,
        label: &str,
    ) -> Result<Option<ResolvedImage>, StepFailure> {
        match self.inspect_image(image).await {
            Ok(inspected) => return Ok(Some(ResolvedImage::of_inspect(image, &inspected))),
            Err(absent) if absent.status() == Some(404) => {}
            Err(other) => return Err(StepFailure::of(label, other.to_string())),
        }
        self.pull(image, None).await.map_err(|failure| {
            StepFailure::of(
                label,
                format!(
                    "The scanner image {image} is not on this host and could not be fetched: {failure} Pre-pull it, or point the corresponding image setting at a registry this machine can reach."
                ),
            )
        })?;
        Ok(self
            .inspect_image(image)
            .await
            .ok()
            .map(|inspected| ResolvedImage::of_inspect(image, &inspected)))
    }

    /// `GET /images/{name}/json`, read.
    async fn inspect_image(&self, image: &str) -> Result<serde_json::Value, DockerError> {
        let answer = self
            .api
            .call(
                Method::GET,
                &format!("/images/{}/json", encode_reference(image)),
                None,
                &[200],
            )
            .await?;
        json(answer).await
    }

    /// `POST /images/create`, with the pull's own credentials, read to its end: the daemon answers 200
    /// and reports a failure inside the stream.
    async fn pull(&self, reference: &str, platform: Option<&str>) -> Result<(), DockerError> {
        // The repository in `fromImage`, the digest or the tag in `tag`, as the Docker CLI sends them:
        // a digest inside `fromImage` is refused ("cannot overwrite digest") once a platform is named.
        let (repository, tag) = split_reference(reference);
        let mut query = format!("/images/create?fromImage={}", encode(repository));
        if let Some(tag) = tag {
            query.push_str(&format!("&tag={}", encode(tag)));
        }
        if let Some(platform) = platform {
            query.push_str(&format!("&platform={}", encode(platform)));
        }
        let registry = credentials::registry_of(reference);
        let headers: Vec<(&str, String)> =
            credentials::of(self.configuration.as_deref(), reference)
                .map(|held| vec![("X-Registry-Auth", held.header(&registry))])
                .unwrap_or_default();
        let response = self.api.send(Method::POST, &query, None, &headers).await?;
        let mut body = expect(response, &[200]).await?.into_body();
        const MAX_PULL_LINE_BYTES: usize = 1024 * 1024;
        let mut pending = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame
                .map_err(|e| DockerError::Unreachable(format!("The pull was interrupted: {e}")))?;
            if let Some(data) = frame.data_ref() {
                if pending.len().saturating_add(data.len()) > MAX_PULL_LINE_BYTES {
                    return Err(DockerError::Unreachable(
                        "The Docker daemon's pull progress line exceeded the limit.".to_owned(),
                    ));
                }
                pending.extend_from_slice(data);
                while let Some(end) = pending.iter().position(|&b| b == b'\n') {
                    let line: Vec<u8> = pending.drain(..=end).collect();
                    if let Ok(progress) = serde_json::from_slice::<serde_json::Value>(&line)
                        && let Some(error) = progress.get("error").and_then(|e| e.as_str())
                    {
                        return Err(DockerError::Refused {
                            status: 200,
                            message: error.to_owned(),
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// Waits for the end, or stops the container: abandoning the wait would leave it running while
    /// Vectispire considers the scan finished.
    async fn wait_for(&self, id: &str, timeout: Duration, label: &str) -> Result<i64, StepFailure> {
        let waited = tokio::time::timeout(timeout, async {
            let answer = self
                .api
                .call_within(
                    Method::POST,
                    &format!("/containers/{id}/wait"),
                    None,
                    &[200],
                    timeout,
                )
                .await
                .ok()?;
            json(answer).await.ok()?.get("StatusCode")?.as_i64()
        })
        .await;
        match waited {
            Ok(Some(code)) => Ok(code),
            _ => {
                let _ = self
                    .api
                    .call(
                        Method::POST,
                        &format!("/containers/{id}/stop?t=5"),
                        None,
                        &[204, 304, 404],
                    )
                    .await;
                Err(StepFailure::timed_out(label, timeout))
            }
        }
    }

    /// The container's two streams, demultiplexed — standard output bounded (past it, `None`), the error
    /// stream cut.
    async fn logs(
        &self,
        id: &str,
        stdout_limit: u64,
        stderr_limit: u64,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>, DockerError> {
        let response = self
            .api
            .call(
                Method::GET,
                &format!("/containers/{id}/logs?stdout=true&stderr=true&tail=all"),
                None,
                &[200],
            )
            .await?;
        let mut body = response.into_body();
        let (mut stdout, mut stderr, mut pending) = (Vec::new(), Vec::new(), Vec::new());
        while let Some(frame) = body.frame().await {
            let frame = frame
                .map_err(|e| DockerError::Unreachable(format!("The logs were interrupted: {e}")))?;
            let Some(data) = frame.data_ref() else {
                continue;
            };
            pending.extend_from_slice(data);
            // `[stream, 0, 0, 0, size (u32, big-endian)]`, then the payload.
            while pending.len() >= 8 {
                let size =
                    u32::from_be_bytes([pending[4], pending[5], pending[6], pending[7]]) as usize;
                if pending.len() < 8 + size {
                    break;
                }
                let stream = pending[0];
                let payload: Vec<u8> = pending.drain(..8 + size).skip(8).collect();
                if stream == 2 {
                    let room = usize::try_from(stderr_limit)
                        .unwrap_or(usize::MAX)
                        .saturating_sub(stderr.len());
                    stderr.extend_from_slice(&payload[..payload.len().min(room)]);
                } else {
                    if (stdout.len() + payload.len()) as u64 > stdout_limit {
                        // Stops reading the daemon's stream: reading the rest only to discard it is the
                        // cost this avoids.
                        return Ok(None);
                    }
                    stdout.extend_from_slice(&payload);
                }
            }
        }
        Ok(Some((stdout, stderr)))
    }

    /// Starts the container that owns a bounded output: it sleeps until stopped, then prints what the
    /// kernel says of the directory — `df` in bytes and in inodes — the one measurement of "full" that
    /// does not guess. It expires on its own after the tool's timeout and a grace.
    async fn start_holder(
        &self,
        bounded: &BoundedOutput,
        user: ScanUser,
        label: &str,
        timeout: Duration,
        guard: &mut Removal,
    ) -> Result<String, StepFailure> {
        let holder_label = format!("{label} (output)");
        let report = format!("df -P -k {0}; df -P -i {0}", bounded.target);
        let command = vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "trap '{report}; exit 0' TERM; sleep {} & wait",
                (timeout + HOLDER_GRACE).as_secs()
            ),
        ];
        let mut host_config = self.closed_host_config(&[], Network::None).await;
        host_config["Mounts"] = serde_json::json!([{
            "Type": "volume",
            "Target": bounded.target,
            "VolumeOptions": {
                // Labelled like the containers, so a sweep can find a volume a crash left behind.
                "Labels": self.labels(&holder_label),
                "DriverConfig": {
                    "Name": "local",
                    "Options": {
                        "type": "tmpfs",
                        "device": "tmpfs",
                        "o": format!(
                            "size={},nr_inodes={},uid={},gid={},mode=0700,noexec,nosuid,nodev",
                            bounded.bytes, bounded.inodes, user.uid(), user.gid()
                        ),
                    },
                },
            },
        }]);
        let name = container_name();
        guard.holder = Some(name.clone());
        let holder = self
            .create(
                Naming {
                    name: &name,
                    label: &holder_label,
                },
                &bounded.holder_image,
                &command,
                user,
                host_config,
                &[],
            )
            .await?;
        self.start(&holder, label).await.map_err(|refused| {
            StepFailure::of(
                label,
                format!(
                    "Its output directory could not be created: {}",
                    refused.message
                ),
            )
        })?;
        Ok(holder)
    }

    /// Reads the file back from the holder, then stops it and reads what the kernel said — in that
    /// order: stopping it unmounts the tmpfs, and what was in it is gone.
    async fn collect(
        &self,
        holder: &str,
        bounded: &BoundedOutput,
        label: &str,
    ) -> Result<CollectedOutput, StepFailure> {
        let ceiling = bounded.bytes.min(self.limits.output_bytes);
        let path = format!("{}/{}", bounded.target, bounded.file);
        let file = match self
            .api
            .call(
                Method::GET,
                &format!("/containers/{holder}/archive?path={}", encode(&path)),
                None,
                &[200],
            )
            .await
        {
            Err(absent) if absent.status() == Some(404) => OutputFile::Missing,
            Err(unreadable) => {
                return Err(StepFailure::of(
                    label,
                    format!("Its output could not be read back: {unreadable}"),
                ));
            }
            Ok(answer) => {
                // The archive's headers and the file, at most: past it the header already said too large.
                let cap = usize::try_from(ceiling)
                    .unwrap_or(usize::MAX)
                    .saturating_add(1024 * 1024);
                let tar = read_prefix(answer.into_body(), cap).await;
                archive::read(&tar, &bounded.file, ceiling).map_err(|unreadable| {
                    StepFailure::of(
                        label,
                        format!("Its output could not be read back: {unreadable}"),
                    )
                })?
            }
        };
        let _ = self
            .api
            .call(
                Method::POST,
                &format!("/containers/{holder}/stop?t=10"),
                None,
                &[204, 304, 404],
            )
            .await;
        let printed = self
            .logs(holder, 64 * 1024, 64 * 1024)
            .await
            .ok()
            .flatten()
            .map(|(stdout, _)| String::from_utf8_lossy(&stdout).into_owned())
            .unwrap_or_default();
        CollectedOutput::measured(bounded, &printed, file).ok_or_else(|| {
            StepFailure::of(
                label,
                "Its output directory could not be measured, so whether a write was refused is unknown; the report is not believed.",
            )
        })
    }
}

/// What a container is called by the daemon (`name`) and by the label every run's container carries (`label`).
#[derive(Debug, Clone, Copy)]
struct Naming<'a> {
    name: &'a str,
    label: &'a str,
}

/// A container's name, chosen before it is created: `vectispire-scan-` and 32 random hex digits.
fn container_name() -> String {
    format!("vectispire-scan-{}", uuid::Uuid::new_v4().simple())
}

/// What a sweep lists: Vectispire's scanner mark **and** this agent's id — both, so a container of
/// another agent, of the built-in worker or of nobody we know is never among them.
fn sweep_filters(owner: &str) -> serde_json::Value {
    serde_json::json!({ "label": [SCANNER_LABEL, format!("{AGENT_LABEL}={owner}")] })
}

/// A reference's repository and its digest or tag — `name@sha256:…` or `name:tag`, a port's colon kept
/// in the repository.
#[must_use]
pub fn split_reference(reference: &str) -> (&str, Option<&str>) {
    if let Some((repository, digest)) = reference.split_once('@') {
        return (repository, Some(digest));
    }
    let name_start = reference.rfind('/').map_or(0, |slash| slash + 1);
    match reference[name_start..].rfind(':') {
        Some(colon) => (
            &reference[..name_start + colon],
            Some(&reference[name_start + colon + 1..]),
        ),
        None => (reference, None),
    }
}

/// The body's first `cap` bytes; what follows is not read.
async fn read_prefix(mut body: hyper::body::Incoming, cap: usize) -> Vec<u8> {
    let mut read = Vec::new();
    while let Some(Ok(frame)) = body.frame().await {
        if let Some(data) = frame.data_ref() {
            let room = cap.saturating_sub(read.len());
            read.extend_from_slice(&data[..data.len().min(room)]);
            if read.len() >= cap {
                break;
            }
        }
    }
    read
}

/// What a run started, removed when the run ends — explicitly at its end, or from `Drop` when the scan's
/// future was dropped before it: the tool first, then its holder with its volume (the other order would
/// leave the volume in use and its removal refused), then the registry login, which outlives the run by
/// nothing.
struct Removal {
    api: DockerApi,
    /// The executor's tracker: every removal runs as one of its tasks ([`Docker::settle`]).
    removals: tokio_util::task::TaskTracker,
    container: Option<String>,
    holder: Option<String>,
    login: Option<PathBuf>,
}

impl Removal {
    fn new(api: &DockerApi, removals: &tokio_util::task::TaskTracker) -> Self {
        Self {
            api: api.clone(),
            removals: removals.clone(),
            container: None,
            holder: None,
            login: None,
        }
    }

    async fn remove_all(api: DockerApi, container: Option<String>, holder: Option<String>) {
        for (id, volumes) in [(container, false), (holder, true)] {
            if let Some(id) = id {
                let _ = api
                    .call(
                        Method::DELETE,
                        &format!("/containers/{id}?force=true&v={volumes}"),
                        None,
                        &[204, 404],
                    )
                    .await;
            }
        }
    }

    /// The removal at the run's end, **in a task of its own**: awaited here, but a run aborted while it waits —
    /// a stopping process aborts its jobs — still has its containers removed, and tracked.
    async fn finish(mut self) {
        let removal = Self::remove_all(self.api.clone(), self.container.take(), self.holder.take());
        let _ = self.removals.spawn(removal).await;
        if let Some(login) = self.login.take() {
            credentials::erase(&login);
        }
    }
}

impl Drop for Removal {
    fn drop(&mut self) {
        if let Some(login) = self.login.take() {
            credentials::erase(&login);
        }
        let (container, holder) = (self.container.take(), self.holder.take());
        if container.is_none() && holder.is_none() {
            return;
        }
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                let removal = Self::remove_all(self.api.clone(), container, holder);
                runtime.spawn(self.removals.track_future(removal));
            }
            Err(_) => tracing::warn!(
                ?container,
                ?holder,
                "a scanner container was left behind: no runtime to remove it from; it carries the label {SCANNER_LABEL}, and this agent's next start sweeps it"
            ),
        }
    }
}

impl Containers for Docker {
    fn output_bytes(&self) -> u64 {
        self.limits.output_bytes
    }

    fn scanner_timeout(&self) -> Duration {
        self.limits.timeout
    }

    /// A ping, and the client's own words when it is not answered.
    async fn why_unavailable(&self) -> Option<String> {
        match self.api.call(Method::GET, "/_ping", None, &[200]).await {
            Ok(_) => None,
            Err(unreachable) => Some(format!(
                "The Docker daemon did not answer a ping: {unreachable}"
            )),
        }
    }

    fn exports_images(&self) -> bool {
        true
    }

    fn runtime_name(&self) -> &'static str {
        "docker"
    }

    /// Pulls the image — **the platform mandatory on the pull**: without it the daemon answers with its
    /// own architecture, the inventory of a variant nobody asked to audit — and writes it out as an
    /// archive. This replaces the Docker socket mounted into the cataloguer.
    async fn export_image(
        &self,
        reference: &str,
        platform: Option<&str>,
        destination: &Path,
    ) -> Result<Option<String>, StepFailure> {
        let label = format!("syft (SBOM of image {reference})");
        self.pull(reference, platform).await.map_err(|failure| {
            StepFailure::of(&label, format!("could not pull {reference}: {failure}"))
        })?;
        let answer = self
            .api
            .call(
                Method::GET,
                &format!("/images/{}/get", encode_reference(reference)),
                None,
                &[200],
            )
            .await
            .map_err(|failure| {
                StepFailure::of(&label, format!("could not export {reference}: {failure}"))
            })?;
        const MAX_EXPORT_BYTES: u64 = 8 * 1024 * 1024 * 1024;
        let exported = async {
            let mut file = tokio::fs::File::create(destination).await?;
            let mut body = answer.into_body();
            let mut written: u64 = 0;
            while let Some(frame) = body.frame().await {
                let frame = frame.map_err(std::io::Error::other)?;
                if let Some(data) = frame.data_ref() {
                    written = written.saturating_add(data.len() as u64);
                    if written > MAX_EXPORT_BYTES {
                        return Err(std::io::Error::other(
                            "exported image archive exceeded the maximum allowed size",
                        ));
                    }
                    file.write_all(data).await?;
                }
            }
            file.flush().await
        }
        .await;
        exported
            .map_err(|e| StepFailure::of(&label, format!("could not export {reference}: {e}")))?;
        // What the pull resolved the reference to — the scan's own evidence of which image it inventoried
        // (decision 0049 §1). Asked after the export, and failing quietly: the inventory is taken, and an
        // unanswered inspect costs the scan its digest, never its findings.
        Ok(self
            .inspect_image(reference)
            .await
            .ok()
            .and_then(|inspected| ResolvedImage::of_inspect(reference, &inspected).digest))
    }

    async fn run(&self, request: ContainerRun) -> Result<ContainerResult, StepFailure> {
        let label = request.label.clone();
        let timeout = request.timeout.unwrap_or(self.limits.timeout);
        // The rule Kubernetes applies too: never root, numeric, this process's own user when the request
        // names none. A bounded output's directory is created owned by it, mode 0700.
        let user = request.scan_user(self.default_user.as_deref())?;
        let resolved = self.ensure_image_present(&request.image, &label).await?;

        let mut guard = Removal::new(&self.api, &self.removals);
        let mut binds: Vec<String> = request
            .mounts
            .iter()
            .map(super::container::Mount::bind)
            .collect();
        let mut environment = Vec::new();
        let mut sent = None;
        if let Some(login) = &request.login
            && let Some(held) = credentials::of(self.configuration.as_deref(), &login.reference)
        {
            let registry = credentials::registry_of(&login.reference);
            let directory =
                credentials::write(&held, &registry, &login.directory).map_err(|unwritable| {
                    // The error names a path, never the credentials.
                    StepFailure::of(
                        &label,
                        format!("The registry credentials could not be handed to it: {unwritable}"),
                    )
                })?;
            guard.login = Some(directory.clone());
            binds.push(format!("{}:{REGISTRY_LOGIN_MOUNT}:ro", directory.display()));
            environment.push(format!("DOCKER_CONFIG={REGISTRY_LOGIN_MOUNT}"));
            sent = Some(held);
        }
        let mut host_config = self.closed_host_config(&binds, request.network).await;
        let holder = match &request.output {
            Some(bounded) => {
                self.ensure_image_present(&bounded.holder_image, &label)
                    .await?;
                let holder = self
                    .start_holder(bounded, user, &label, timeout, &mut guard)
                    .await?;
                host_config["VolumesFrom"] = serde_json::json!([format!("{holder}:rw")]);
                // **No file larger than the directory**, sparse ones included: the daemon archives the
                // apparent size, and `truncate -s 1T` would be read back as a terabyte of zeros.
                host_config["Ulimits"] = serde_json::json!([{ "Name": "fsize", "Soft": bounded.bytes, "Hard": bounded.bytes }]);
                Some(holder)
            }
            None => None,
        };
        let outcome = async {
            let name = container_name();
            guard.container = Some(name.clone());
            let id = self
                .create(
                    Naming { name: &name, label: &label },
                    &request.image,
                    &request.command,
                    user,
                    host_config,
                    &environment,
                )
                .await?;
            self.start(&id, &label).await?;
            let exit_code = self.wait_for(&id, timeout, &label).await?;
            // The output's ceilings reserved whole before a byte is read, and what was not read given back
            // after: sixteen scans reading 256 MiB each would otherwise hold gigabytes at once.
            let collected_ceiling = request
                .output
                .as_ref()
                .map_or(0, |bounded| bounded.bytes.min(self.limits.output_bytes) + 1024 * 1024);
            let mut held = self
                .budget
                .reserve(self.limits.output_bytes + STDERR_BYTES + collected_ceiling)
                .await;
            let (stdout, stderr) = self
                .logs(&id, self.limits.output_bytes, STDERR_BYTES)
                .await
                .map_err(|e| StepFailure::of(&label, format!("Interrupted while reading the scanner's output: {e}")))?
                // Failed, not truncated: a truncated report is not a smaller report.
                .ok_or_else(|| {
                    StepFailure::of(
                        &label,
                        format!(
                            "Scanner \"{label}\" wrote more than {} bytes of output; it was stopped and its output discarded.",
                            self.limits.output_bytes
                        ),
                    )
                })?;
            let output = match (&holder, &request.output) {
                (Some(holder), Some(bounded)) => Some(self.collect(holder, bounded, &label).await?),
                _ => None,
            };
            let file_bytes = match output.as_ref().map(|collected| &collected.file) {
                Some(OutputFile::Read(file)) => file.len(),
                _ => 0,
            };
            held.keep((stdout.len() + stderr.len() + file_bytes) as u64);
            // Converted in place where it is UTF-8 already — a copy of 256 MiB is 256 MiB more — and
            // redacted only when there is something to redact.
            let redact = |bytes: Vec<u8>| {
                let text = String::from_utf8(bytes)
                    .unwrap_or_else(|invalid| String::from_utf8_lossy(invalid.as_bytes()).into_owned());
                match &sent {
                    Some(held) => held.redact(&text),
                    None => text,
                }
            };
            let result = ContainerResult {
                stdout: redact(stdout),
                stderr: redact(stderr),
                exit_code,
                output,
                image: resolved,
            };
            drop(held);
            Ok(result)
        }
        .await;
        guard.finish().await;
        outcome
    }

    fn registry_access_for(&self, reference: &str) -> RegistryAccess {
        RegistryAccess {
            registry: credentials::registry_of(reference),
            credentials_held: credentials::of(self.configuration.as_deref(), reference).is_some(),
        }
    }

    async fn settle(&self, within: Duration) -> bool {
        Self::settle(self, within).await
    }
}

#[cfg(test)]
mod tests {
    use super::{AGENT_LABEL, SCANNER_LABEL, WORKER_LABEL, split_reference, sweep_filters};

    /// A daemon behind a proxy that closes `/volumes`, as the shipped composition's do: one leftover container of
    /// a dead built-in worker, its removal accepted, every volume request answered 403. Hands back the requests.
    async fn proxy_without_volumes() -> (String, tokio::task::JoinHandle<Vec<String>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a port");
        let address = format!("tcp://{}", listener.local_addr().expect("its address"));
        let served = tokio::spawn(async move {
            let mut asked = Vec::new();
            while let Ok(Ok((mut stream, _))) =
                tokio::time::timeout(std::time::Duration::from_secs(2), listener.accept()).await
            {
                let mut head = vec![0; 8192];
                let read = stream.read(&mut head).await.unwrap_or(0);
                let line = String::from_utf8_lossy(&head[..read])
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                let (status, body) = if line.contains("/volumes") {
                    ("403 Forbidden", r#"{"message":"forbidden"}"#.to_owned())
                } else if line.starts_with("GET /containers/json") {
                    let listed = serde_json::json!([{ "Id": "c0ffee", "Labels": {
                        SCANNER_LABEL: "x", WORKER_LABEL: "node-1/dead0001" } }]);
                    ("200 OK", listed.to_string())
                } else if line.starts_with("DELETE /containers/c0ffee") {
                    ("204 No Content", String::new())
                } else {
                    ("404 Not Found", r#"{"message":"no"}"#.to_owned())
                };
                let answer = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(answer.as_bytes()).await;
                asked.push(line);
            }
            asked
        });
        (address, served)
    }

    #[tokio::test]
    async fn a_proxy_refusing_volumes_still_lets_the_leftover_containers_be_listed_and_swept() {
        let (address, served) = proxy_without_volumes().await;
        let docker = super::Docker::from_env(
            &|name| (name == "DOCKER_HOST").then(|| address.clone()),
            super::Limits::default_for_host(),
        )
        .expect("a daemon address");
        let leftovers = docker.built_in_leftovers("node-1").await.expect("listed");
        assert_eq!(
            leftovers.into_iter().collect::<Vec<_>>(),
            vec!["node-1/dead0001"]
        );
        assert_eq!(
            docker
                .sweep_built_in("node-1/dead0001")
                .await
                .expect("swept"),
            1
        );
        let asked = served.await.expect("the stub");
        assert!(
            asked
                .iter()
                .any(|line| line.starts_with("DELETE /containers/c0ffee")),
            "{asked:?}"
        );
        assert!(
            asked.iter().any(|line| line.contains("/volumes")),
            "{asked:?}"
        );
    }

    #[test]
    fn a_sweep_lists_only_this_agent_s_scanner_containers() {
        assert_eq!(
            sweep_filters("6f1c1a52-6a0e-4a35-9a43-0d3c2b1a0001"),
            serde_json::json!({ "label": [
                "dev.vectispire.scanner",
                "dev.vectispire.agent=6f1c1a52-6a0e-4a35-9a43-0d3c2b1a0001",
            ] })
        );
        assert_eq!(
            (SCANNER_LABEL, AGENT_LABEL),
            ("dev.vectispire.scanner", "dev.vectispire.agent")
        );
    }

    #[test]
    fn a_pull_names_the_repository_and_the_digest_apart() {
        assert_eq!(
            split_reference("busybox@sha256:ab"),
            ("busybox", Some("sha256:ab"))
        );
        assert_eq!(
            split_reference("registry:5000/team/api:1.0"),
            ("registry:5000/team/api", Some("1.0"))
        );
        assert_eq!(
            split_reference("registry:5000/team/api"),
            ("registry:5000/team/api", None)
        );
        assert_eq!(split_reference("alpine"), ("alpine", None));
    }
}
