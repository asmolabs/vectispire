//! Each run as a pod, in a namespace of its own, on a cluster with no Docker — Java's
//! `KubernetesExecutor` and `ExecutorChoice.kubernetes` (decision 0045).
//!
//! **The closed shape, as far as a pod expresses it**: no capability, no new privilege, a read-only root,
//! the workspace owner's uid, seccomp `RuntimeDefault`, memory and CPU limits, no token, a fresh pod
//! deleted after its run — and the namespace's Pod Security `restricted` refuses anything wider whatever
//! this asks. **Mounts are copied, not bound**: in over `exec` before the scanner starts, a writable
//! mount's new files back after it ends ([`archives`]).
//!
//! **Refused at start**: the agent does not start unless the scans' namespace refuses a privileged pod,
//! and — unless isolation is explicitly not required — unless a probe pod, offline and online, cannot
//! reach the API server: a CNI that ignores NetworkPolicy is otherwise invisible.
//!
//! **Never empty**: every way Kubernetes has of not running the scanner — an image that cannot be
//! pulled, a pod nobody schedules, one evicted or killed for its memory, the deadline, a read past its
//! ceiling — is a [`StepFailure`]. **Never left behind**: the pod is deleted when the run ends, and from
//! `Drop` when the scan's future is dropped mid-run; what a crash left is swept at the next start.

pub mod api;
pub mod archives;
pub mod pods;

use crate::budget::MemoryBudget;
use crate::container::{
    Access, CollectedOutput, ContainerResult, ContainerRun, Containers, Limits, Mount, OutputFile,
    REGISTRY_LOGIN_MOUNT, RegistryAccess, ResolvedImage, STDERR_BYTES, StepFailure,
};
use crate::docker::credentials;
use api::{ExecResult, KubernetesApi, KubernetesError, Sink};
use pods::MountSource;
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The static busybox the wrapper runs, pinned by digest — musl, so it needs nothing of the scanner's
/// image. Java's `KubernetesExecutor.HELPER_IMAGE`.
pub const HELPER_IMAGE: &str =
    "busybox@sha256:5cec3fc171c87218698e85a52af7087de727372aae264a787b8112901a5b0092";

const POLL: Duration = Duration::from_millis(500);
/// How long a new pod may take to come under its namespace's policies: a CNI may add a pod's own chains a
/// moment after it has its address.
pub const ISOLATION_SETTLES: Duration = Duration::from_secs(30);
/// A metadata answer, a `df`: small.
const SMALL: u64 = 64 * 1024;
/// The slowest a copy through the API server's exec stream is assumed to run.
const TRANSFER_FLOOR_BYTES_PER_SECOND: u64 = 8 * 1024 * 1024;

/// Where the matcher's database generations are kept for scan pods: a claim in the scans' namespace, each
/// generation copied once and mounted read-only after (0045 §7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatcherCache {
    pub claim: String,
    /// The agent's own `generations` directory: a read-only mount of one of its entries is served from
    /// the cache.
    pub generations: PathBuf,
    /// The agent's node, where every pod mounting the ReadWriteOnce claim goes.
    pub node: Option<String>,
}

/// The executor's settings, checked when made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KubernetesSettings {
    pub namespace: String,
    /// This agent's name on every pod it starts, as a label value: what its start sweeps.
    pub agent: String,
    pub helper_image: String,
    /// `uid:gid` for a run that names none — the agent's own, the owner of every workspace it clones.
    pub default_user: String,
    /// How long a pod may take to be scheduled, pull its images and receive its workspace.
    pub start_timeout: Duration,
    pub limits: Limits,
    /// `nodeSelector`, `tolerations`, `affinity` — where the pod goes, never what it may do.
    pub placement: Map<String, Value>,
    pub cache: Option<MatcherCache>,
    pub require_isolation: bool,
    /// The `address:port` the isolation probe tries — configured, or the API server's.
    pub probe_target: Option<String>,
    /// Every scan pod must be refused this `address:port` before its scanner starts.
    pub cut_off_from: Option<String>,
    /// A Docker configuration directory — the pull secret the chart mounts — whose entry for a registry
    /// a tool reading that registry is handed.
    pub registry_credentials: Option<PathBuf>,
}

/// A setting refused, and the variable an operator sets it with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub variable: &'static str,
    pub reason: String,
}

/// What placement may set.
const PLACEMENT: [&str; 3] = ["nodeSelector", "tolerations", "affinity"];

impl KubernetesSettings {
    /// # Errors
    /// A placement setting anything but where the pod goes, an unreadable own user, a probe target that
    /// is not an address and a port.
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        namespace: &str,
        agent: &str,
        helper_image: &str,
        user: Option<String>,
        start_timeout: Duration,
        memory_mib: u64,
        cpu_millis: u64,
        placement: Map<String, Value>,
        cache: Option<MatcherCache>,
        require_isolation: bool,
        probe_target: Option<String>,
        registry_credentials: Option<PathBuf>,
    ) -> Result<Self, Refused> {
        if let Some(field) = placement
            .keys()
            .find(|field| !PLACEMENT.contains(&field.as_str()))
        {
            return Err(Refused {
                variable: "VECTISPIRE_KUBERNETES_PLACEMENT",
                reason: format!(
                    "The scan pods' placement sets nodeSelector, tolerations and affinity, not \"{field}\"."
                ),
            });
        }
        if let Some(target) = &probe_target
            && !is_probe_target(target)
        {
            return Err(Refused {
                variable: "VECTISPIRE_KUBERNETES_PROBE_TARGET",
                reason: format!(
                    "\"{target}\": an IP address and a port, as 10.43.0.1:443 or [fd00::1]:443. The agent does not start."
                ),
            });
        }
        let default_user = match user {
            Some(user) => user,
            None => crate::container::process_user().ok_or_else(|| Refused {
                variable: "VECTISPIRE_KUBERNETES_SCAN_USER",
                reason: "This file system reports no owner: set the scan user.".to_owned(),
            })?,
        };
        let defaults = Limits::default_for_host();
        Ok(Self {
            namespace: namespace.to_owned(),
            agent: pods::label_value(agent),
            helper_image: helper_image.to_owned(),
            default_user,
            start_timeout,
            // The pod's own resources, never this process's CPU count.
            limits: Limits {
                memory_bytes: i64::try_from(memory_mib.saturating_mul(1024 * 1024))
                    .unwrap_or(i64::MAX),
                nano_cpus: i64::try_from(cpu_millis.saturating_mul(1_000_000)).unwrap_or(i64::MAX),
                ..defaults
            },
            placement,
            cache,
            require_isolation,
            probe_target,
            cut_off_from: None,
            registry_credentials,
        })
    }
}

/// An IP literal (IPv6 in brackets) and a port.
fn is_probe_target(target: &str) -> bool {
    let Some((host, port)) = target.rsplit_once(':') else {
        return false;
    };
    let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
    let literal = match bare {
        Some(v6) => v6.parse::<std::net::Ipv6Addr>().is_ok(),
        None => host.parse::<std::net::Ipv4Addr>().is_ok(),
    };
    literal && port.len() <= 5 && port.parse::<u16>().is_ok_and(|p| p >= 1)
}

/// What a probe found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Isolation {
    Enforced,
    NotEnforced,
}

/// The executor.
#[derive(Debug)]
pub struct KubernetesExecutor {
    api: KubernetesApi,
    settings: KubernetesSettings,
    /// One seeding at a time: two matcher pods must not both copy the same generation onto the volume.
    seeding: Arc<tokio::sync::Mutex<()>>,
    /// What a run's output may hold in memory, shared with every other run and with the result's upload.
    budget: MemoryBudget,
    /// Background pod deletions handed over by [`Deleted::drop`], waited for by [`Self::settle`].
    removals: tokio_util::task::TaskTracker,
}

impl KubernetesExecutor {
    /// The executor of `settings` on the cluster this agent runs in, **after the checks a misconfigured
    /// cluster fails at start**: what a crash left is swept, the namespace must refuse a privileged pod,
    /// and scan pods must be cut off from the API server unless isolation is explicitly not required.
    ///
    /// # Errors
    /// Not in a pod, a check failed, or a check could not be made — an unknown is not a proof.
    pub async fn start(
        mut settings: KubernetesSettings,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self, api::KubernetesStartError> {
        let api = KubernetesApi::in_cluster(env).await?;
        if settings.require_isolation && settings.probe_target.is_none() {
            let (host, port) = api::cluster_address(env).await?;
            settings.probe_target = Some(if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            });
        }
        Self::start_on(api, settings).await
    }

    /// [`Self::start`] on an API already reached: the sweep and the start's refusals, the isolation probe
    /// aimed at `settings.probe_target` — which must then be set when isolation is required.
    ///
    /// # Errors
    /// A check failed, or could not be made.
    pub async fn start_on(
        api: KubernetesApi,
        mut settings: KubernetesSettings,
    ) -> Result<Self, api::KubernetesStartError> {
        if settings.require_isolation {
            settings.cut_off_from = Some(settings.probe_target.clone().ok_or_else(|| {
                api::KubernetesStartError("Isolation is required and no address was given to probe it against. The agent does not start.".to_owned())
            })?);
        }
        let executor = Self::with(api, settings);
        executor.sweep().await;
        executor.require_pod_security().await?;
        match executor.settings.cut_off_from.clone() {
            Some(target) => executor.require_isolation(&target).await?,
            None => tracing::warn!(
                "isolation is not required: whether scan pods are cut off from the network is not checked; scanners read hostile trees"
            ),
        }
        Ok(executor)
    }

    #[must_use]
    pub fn with(api: KubernetesApi, settings: KubernetesSettings) -> Self {
        Self {
            api,
            settings,
            seeding: Arc::default(),
            budget: MemoryBudget::default(),
            removals: tokio_util::task::TaskTracker::new(),
        }
    }

    /// Waits for any background pod deletions handed over by dropped runs, at most `within`.
    pub async fn settle(&self, within: Duration) -> bool {
        self.removals.close();
        let settled = tokio::time::timeout(within, self.removals.wait())
            .await
            .is_ok();
        self.removals.reopen();
        if !settled {
            tracing::warn!(
                pending = self.removals.len(),
                "scan pods still being deleted when the process stopped: the next start sweeps them"
            );
        }
        settled
    }

    /// Reads every run's output within `budget` — the agent's, shared by its slots.
    #[must_use]
    pub fn with_budget(mut self, budget: MemoryBudget) -> Self {
        self.budget = budget;
        self
    }

    /// Deletes every pod this agent left: a crash between a pod's creation and its deletion.
    pub async fn sweep(&self) {
        let selector = format!("{}={}", pods::LABEL_AGENT, self.settings.agent);
        if let Err(failed) = self
            .api
            .delete_pods(&self.settings.namespace, &selector)
            .await
        {
            tracing::warn!("the pods a previous run left could not be swept: {failed}");
        }
    }

    async fn require_pod_security(&self) -> Result<(), api::KubernetesStartError> {
        let namespace = &self.settings.namespace;
        match self.pod_security().await {
            Ok(Isolation::Enforced) => {
                tracing::info!(namespace = %namespace, "the scans' namespace refuses a privileged pod: Pod Security restricted is enforced");
                Ok(())
            }
            Ok(Isolation::NotEnforced) => Err(api::KubernetesStartError(format!(
                "The scans' namespace {namespace} would admit a privileged pod: label it pod-security.kubernetes.io/enforce=restricted. The agent does not start; its Role creates pods there."
            ))),
            Err(unknown) => Err(api::KubernetesStartError(format!(
                "Whether the scans' namespace {namespace} refuses a privileged pod could not be checked: {unknown} The agent does not start."
            ))),
        }
    }

    /// **Does the scans' namespace refuse a privileged pod?** A dry run of the widest pod there is —
    /// privileged, root, the host's filesystem, network and PIDs. Only Pod Security's own refusal counts.
    ///
    /// # Errors
    /// Any other answer: an unknown.
    pub async fn pod_security(&self) -> Result<Isolation, KubernetesError> {
        let mut spec = Map::new();
        for (field, value) in &self.settings.placement {
            spec.insert(field.clone(), value.clone());
        }
        spec.insert("automountServiceAccountToken".into(), false.into());
        spec.insert("hostNetwork".into(), true.into());
        spec.insert("hostPID".into(), true.into());
        spec.insert(
            "volumes".into(),
            json!([{"name": "host", "hostPath": {"path": "/"}}]),
        );
        spec.insert(
            "containers".into(),
            json!([{
                "name": "probe",
                "image": self.settings.helper_image,
                "securityContext": {"privileged": true, "runAsUser": 0},
                "volumeMounts": [{"name": "host", "mountPath": "/host"}],
            }]),
        );
        let pod = json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "vs-pod-security-probe"}, "spec": spec});
        match self
            .api
            .create_pod_dry_run(&self.settings.namespace, &pod)
            .await
        {
            Ok(()) => Ok(Isolation::NotEnforced),
            Err(refused) if refused.status == 403 && refused.message.contains("PodSecurity") => {
                Ok(Isolation::Enforced)
            }
            Err(other) => Err(other),
        }
    }

    async fn require_isolation(&self, target: &str) -> Result<(), api::KubernetesStartError> {
        let (host, port) = target
            .rsplit_once(':')
            .map(|(h, p)| {
                (
                    h.trim_start_matches('[').trim_end_matches(']').to_owned(),
                    p.parse::<u16>().unwrap_or(0),
                )
            })
            .unwrap_or_default();
        for online in [false, true] {
            match self.probe(&host, port, online).await {
                Ok(Isolation::Enforced) => {}
                Ok(Isolation::NotEnforced) => {
                    return Err(api::KubernetesStartError(format!(
                        "An {} scan pod reached the API server at {target}: scan pods are not cut off. This cluster's CNI does not enforce NetworkPolicy, or the chart's policies for the scans' namespace are missing. The agent does not start; scanners read hostile trees.",
                        if online { "online" } else { "offline" }
                    )));
                }
                Err(unknown) => {
                    return Err(api::KubernetesStartError(format!(
                        "Whether scan pods are cut off from the network could not be checked: {} The agent does not start.",
                        unknown.message
                    )));
                }
            }
        }
        tracing::info!(
            target,
            "scan pods are cut off from the API server, offline and online: the policies are enforced"
        );
        Ok(())
    }

    /// Runs a scan pod — offline, or `online` — that tries to open a TCP connection to `host:port`, after
    /// one on its own loopback that must succeed (a broken `nc` would read as "blocked").
    ///
    /// # Errors
    /// The probe did not run, or said something else: an unknown.
    pub async fn probe(
        &self,
        host: &str,
        port: u16,
        online: bool,
    ) -> Result<Isolation, StepFailure> {
        if !host
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'.' || b == b':')
            || port == 0
        {
            return Err(StepFailure::of(
                "network probe",
                format!("The probe's target is an address and a port, not \"{host}:{port}\"."),
            ));
        }
        let script = format!(
            "nc -l -p 7777 -s 127.0.0.1 >/dev/null 2>&1 & sleep 1; if ! nc -w 2 127.0.0.1 7777 </dev/null >/dev/null 2>&1; then echo NO-CONTROL; exit 0; fi; {}",
            until_refused(host, port, 5)
        );
        let mut probe = ContainerRun::of(
            &self.settings.helper_image,
            vec!["sh".to_owned(), "-c".to_owned(), script],
            Vec::new(),
            "network probe",
        )
        .with_entrypoint(&[])
        .with_timeout(Duration::from_secs(120));
        if online {
            probe = probe.with_network();
        }
        let said = self.run_pod(probe, false).await?;
        match said.stdout.trim() {
            "BLOCKED" => Ok(Isolation::Enforced),
            "REACHED" => Ok(Isolation::NotEnforced),
            other => Err(StepFailure::of(
                "network probe",
                format!(
                    "The probe said \"{other}\", which is neither: whether scan pods are cut off is unknown."
                ),
            )),
        }
    }

    /// The run, its registry login handed over when it asks for one.
    async fn run_with_login(
        &self,
        request: ContainerRun,
        gated: bool,
    ) -> Result<ContainerResult, StepFailure> {
        let held = match &request.login {
            Some(login) => self
                .settings
                .registry_credentials
                .as_deref()
                .and_then(|directory| {
                    credentials::of(Some(&directory.join("config.json")), &login.reference)
                }),
            None => None,
        };
        let (Some(held), Some(login)) = (held, request.login.clone()) else {
            return self.run_pod(request, gated).await;
        };
        let registry = credentials::registry_of(&login.reference);
        let directory =
            credentials::write(&held, &registry, &login.directory).map_err(|unwritable| {
                StepFailure::of(
                    &request.label,
                    format!("The registry credentials could not be handed to it: {unwritable}"),
                )
            })?;
        let erase = ErasedWhenDropped(directory.clone());
        let mut with_login = request.clone();
        with_login
            .mounts
            .push(Mount::read_only(&directory, REGISTRY_LOGIN_MOUNT));
        let outcome = self.run_pod(with_login, gated).await;
        drop(erase);
        match outcome {
            Ok(result) => Ok(ContainerResult {
                stdout: held.redact(&result.stdout),
                stderr: held.redact(&result.stderr),
                ..result
            }),
            // A registry quoting what it was sent must not carry it to the scan's failures.
            Err(failed) => Err(StepFailure {
                message: held.redact(&failed.message),
                ..failed
            }),
        }
    }

    async fn run_pod(
        &self,
        request: ContainerRun,
        gated: bool,
    ) -> Result<ContainerResult, StepFailure> {
        let label = request.label.clone();
        let timeout = request.timeout.unwrap_or(self.settings.limits.timeout);
        // The rule Docker applies too (`ContainerRun::scan_user`): never root, numeric, the executor's
        // own user when the request names none.
        let user = request.scan_user(Some(&self.settings.default_user))?;
        let (uid, gid) = (i64::from(user.uid()), i64::from(user.gid()));
        let mut sources = Vec::with_capacity(request.mounts.len());
        for mount in &request.mounts {
            if std::fs::symlink_metadata(&mount.source).is_err() {
                return Err(StepFailure::of(
                    &label,
                    format!("Its mount {} does not exist.", mount.source.display()),
                ));
            }
            if self.cached_generation(mount) {
                sources.push(MountSource {
                    cached: true,
                    name: mount
                        .source
                        .file_name()
                        .map(|name| name.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                });
                continue;
            }
            let name = archives::name_of(&mount.source);
            if mount.access != Access::ReadOnly && !name.is_empty() {
                return Err(StepFailure::of(
                    &label,
                    format!(
                        "A writable mount is a directory here: {}.",
                        mount.source.display()
                    ),
                ));
            }
            sources.push(MountSource {
                cached: false,
                name,
            });
        }
        let sizes: Vec<u64> = request
            .mounts
            .iter()
            .map(|mount| bytes(&mount.source))
            .collect();
        let copied: u64 = sizes
            .iter()
            .zip(&sources)
            .filter(|(_, source)| !source.cached)
            .map(|(size, _)| size)
            .sum();
        let moved: u64 = request
            .mounts
            .iter()
            .zip(&sizes)
            .map(|(mount, size)| {
                size + if mount.access == Access::ReadOnly {
                    0
                } else {
                    pods::ceiling(mount, &self.settings.limits)
                }
            })
            .sum();
        let pod = pod_name(&label);
        let manifest = pods::pod(
            &pod,
            &request,
            &self.settings,
            uid,
            gid,
            &sources,
            copied,
            timeout,
            transfer_time(moved),
        );
        self.api
            .create_pod(&self.settings.namespace, &manifest)
            .await
            .map_err(|refused| {
                StepFailure::of(&label, format!("Its pod could not be created: {refused}"))
            })?;
        let deleted = Deleted {
            api: self.api.clone(),
            namespace: self.settings.namespace.clone(),
            pod: Some(pod.clone()),
            removals: self.removals.clone(),
        };
        let outcome = self
            .drive(&pod, &request, &sources, &sizes, timeout, gated)
            .await
            .map_err(|failed| match failed {
                Failure::Step(step) => step,
                Failure::Kubernetes(kubernetes) => {
                    StepFailure::of(&label, format!("Kubernetes failed it: {kubernetes}"))
                }
            });
        deleted.finish().await;
        outcome
    }

    /// Everything between the pod's creation and its deletion.
    async fn drive(
        &self,
        pod: &str,
        request: &ContainerRun,
        sources: &[MountSource],
        sizes: &[u64],
        timeout: Duration,
        gated: bool,
    ) -> Result<ContainerResult, Failure> {
        let label = &request.label;
        self.await_receiving(pod, label).await?;
        for (index, ((mount, source), size)) in
            request.mounts.iter().zip(sources).zip(sizes).enumerate()
        {
            if source.cached {
                self.seed(pod, &mount.source, *size, label).await?;
            } else {
                self.copy_in(pod, index, &mount.source, *size, label)
                    .await?;
            }
        }
        if gated {
            self.await_cut_off(pod, label).await?;
        }
        self.exec(pod, pods::RECEIVE, &["touch", pods::RECEIVED], SMALL, label)
            .await?;

        let (terminated, image_id) = self.await_scanner(pod, timeout, label).await?;
        if pods::killed(&terminated) {
            let limit = format!(
                "(its limit is {} MiB)",
                self.settings.limits.memory_bytes / (1024 * 1024)
            );
            return Err(Failure::Step(StepFailure::of(
                label,
                if terminated.path("reason").text() == "OOMKilled" {
                    format!("Scanner \"{label}\" ran out of memory {limit} and was stopped.")
                } else {
                    format!(
                        "Scanner \"{label}\" was killed (exit {}, SIGKILL), most likely for running out of memory {limit} — the runtime does not always say so.",
                        pods::KILLED
                    )
                },
            )));
        }
        let exit_code = i64::from(terminated.path("exitCode").as_int(0));
        // The output's ceilings reserved whole before a byte is read, and what was not read given back
        // after, as on Docker: sixteen pods' outputs read at once would otherwise be gigabytes here.
        let ceilings = request.entrypoint.as_ref().map_or(STDERR_BYTES, |_| {
            self.settings.limits.output_bytes + STDERR_BYTES
        }) + request.output.as_ref().map_or(0, |bounded| {
            bounded.bytes.min(self.settings.limits.output_bytes)
        });
        let mut held = self.budget.reserve(ceilings).await;
        let (stdout, stderr) = if request.entrypoint.is_some() {
            let out = self
                .exec_into(
                    pod,
                    pods::HOLDER,
                    &["cat", pods::STDOUT],
                    Sink::Memory,
                    self.settings.limits.output_bytes,
                )
                .await?;
            if out.over_ceiling {
                return Err(Failure::Step(StepFailure::of(
                    label,
                    format!(
                        "Scanner \"{label}\" wrote more than {} bytes of output; it was stopped and its output discarded.",
                        self.settings.limits.output_bytes
                    ),
                )));
            }
            let err = self
                .exec_into(
                    pod,
                    pods::HOLDER,
                    &["head", "-c", &STDERR_BYTES.to_string(), pods::STDERR],
                    Sink::Memory,
                    STDERR_BYTES,
                )
                .await?;
            if out.exit_code != 0 || err.exit_code != 0 {
                // An output that could not be read is absent, not empty (0007).
                return Err(Failure::Step(StepFailure::of(
                    label,
                    format!(
                        "Scanner \"{label}\"'s output could not be read back: {}",
                        excerpt(&format!("{}{}", out.stderr, err.stderr))
                    ),
                )));
            }
            // In place where it is UTF-8 already: a copy of 256 MiB is 256 MiB more.
            let text = |bytes: Vec<u8>| {
                String::from_utf8(bytes).unwrap_or_else(|invalid| {
                    String::from_utf8_lossy(invalid.as_bytes()).into_owned()
                })
            };
            (text(out.stdout), text(err.stdout))
        } else {
            // No entrypoint declared, so no wrapper: the tool wrote to its log, a diagnostic only.
            let log = match self
                .api
                .log(&self.settings.namespace, pod, pods::SCANNER, STDERR_BYTES)
                .await
            {
                Ok(log) => log,
                Err(unreadable) => format!("(its log could not be read: {unreadable})"),
            };
            (String::new(), log)
        };
        let output = match &request.output {
            Some(bounded) => Some(self.collect(pod, bounded, label).await?),
            None => None,
        };
        let file_bytes = match output.as_ref().map(|collected| &collected.file) {
            Some(OutputFile::Read(file)) => file.len(),
            _ => 0,
        };
        held.keep((stdout.len() + stderr.len() + file_bytes) as u64);
        for (index, mount) in request.mounts.iter().enumerate() {
            if mount.access != Access::ReadOnly {
                self.copy_back(
                    pod,
                    index,
                    &mount.source,
                    pods::ceiling(mount, &self.settings.limits),
                    label,
                )
                .await?;
            }
        }
        Ok(ContainerResult {
            stdout,
            stderr,
            exit_code,
            output,
            // The image as the kubelet started it (decision 0049 §1): no inspect reaches a node's runtime
            // from here, and no label either — a tool that does not print its version has none on this
            // executor.
            image: Some(ResolvedImage {
                digest: image_id
                    .as_deref()
                    .and_then(vectispire_domain::scan_evidence::digest_of_image_id),
                label_version: None,
            }),
        })
    }

    /// A read-only mount of one of the agent's database generations, with a cache to serve it from.
    fn cached_generation(&self, mount: &Mount) -> bool {
        let Some(cache) = &self.settings.cache else {
            return false;
        };
        if mount.access != Access::ReadOnly {
            return false;
        }
        let absolute = std::path::absolute(&mount.source).unwrap_or_else(|_| mount.source.clone());
        absolute.parent() == Some(cache.generations.as_path())
            && std::fs::symlink_metadata(&absolute).is_ok_and(|m| m.is_dir())
            && absolute
                .file_name()
                .is_some_and(|name| generation_name(&name.to_string_lossy()))
    }

    async fn await_receiving(&self, pod: &str, label: &str) -> Result<(), Failure> {
        let deadline = Instant::now() + self.settings.start_timeout;
        let mut last = None;
        while Instant::now() < deadline {
            let state = self
                .api
                .pod(&self.settings.namespace, pod)
                .await?
                .ok_or_else(|| {
                    StepFailure::of(label, "Its pod was deleted before the scanner started.")
                })?;
            if let Some(failure) = pods::failure(&state) {
                return Err(
                    StepFailure::of(label, format!("Its pod could not run: {failure}")).into(),
                );
            }
            if pods::receiving(&state) {
                return Ok(());
            }
            last = Some(state);
            tokio::time::sleep(POLL).await;
        }
        Err(StepFailure::of(
            label,
            format!(
                "Its pod was not ready to receive the workspace within {}s ({}).",
                self.settings.start_timeout.as_secs(),
                last.as_ref()
                    .map_or_else(|| "never read".to_owned(), pods::pending)
            ),
        )
        .into())
    }

    async fn await_scanner(
        &self,
        pod: &str,
        timeout: Duration,
        label: &str,
    ) -> Result<(vectispire_domain::json_tree::JsonNode, Option<String>), Failure> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let state = self
                .api
                .pod(&self.settings.namespace, pod)
                .await?
                .ok_or_else(|| {
                    StepFailure::of(label, "Its pod was deleted while the scanner ran.")
                })?;
            if let Some(terminated) = pods::scanner_terminated(&state) {
                return Ok((terminated, pods::scanner_image_id(&state)));
            }
            if let Some(failure) = pods::failure(&state) {
                return Err(
                    StepFailure::of(label, format!("Its pod could not run: {failure}")).into(),
                );
            }
            tokio::time::sleep(POLL).await;
        }
        // Deleted by the caller, which stops it: abandoning the wait alone would leave it running.
        Err(StepFailure::timed_out(label, timeout).into())
    }

    /// **The scanner starts only once its own pod is refused the probe's target**: the probe at start
    /// proves the policies are enforced, not that they already cover a pod created since.
    async fn await_cut_off(&self, pod: &str, label: &str) -> Result<(), Failure> {
        let target = self.settings.cut_off_from.clone().unwrap_or_default();
        let (host, port) = target
            .rsplit_once(':')
            .map(|(h, p)| {
                (
                    h.trim_start_matches('[').trim_end_matches(']').to_owned(),
                    p.parse::<u16>().unwrap_or(0),
                )
            })
            .unwrap_or_default();
        let result = self
            .exec(
                pod,
                pods::RECEIVE,
                &["sh", "-c", &until_refused(&host, port, 2)],
                SMALL,
                label,
            )
            .await?;
        let said = String::from_utf8_lossy(&result.stdout).trim().to_owned();
        if result.exit_code != 0 || said != "BLOCKED" {
            return Err(StepFailure::of(
                label,
                format!(
                    "Its pod was not cut off from {target} within {}s of starting (it said \"{}\"), so the scanner was not started.",
                    ISOLATION_SETTLES.as_secs(),
                    excerpt(&said)
                ),
            )
            .into());
        }
        Ok(())
    }

    /// A mount sent into the pod's work volume, the archive written on a blocking thread as it is sent.
    async fn copy_in(
        &self,
        pod: &str,
        index: usize,
        source: &Path,
        size: u64,
        label: &str,
    ) -> Result<(), Failure> {
        let directory = format!("{}/m{index}", pods::WORK);
        let (stdin, unreadable) = archive_stream(source.to_path_buf());
        let script = format!("mkdir -p {directory} && tar -x -C {directory}");
        let result = self
            .api
            .exec(
                &self.settings.namespace,
                pod,
                pods::RECEIVE,
                &args(&["sh", "-c", &script]),
                Some(stdin),
                Sink::Memory,
                SMALL,
                self.transfer_timeout(size),
            )
            .await?;
        if let Some(failed) = unreadable.await.ok().flatten() {
            return Err(StepFailure::of(
                label,
                format!("Its workspace could not be read: {failed}"),
            )
            .into());
        }
        if result.exit_code != 0 {
            return Err(StepFailure::of(
                label,
                format!(
                    "Its workspace could not be received (tar exited {}): {}",
                    result.exit_code,
                    excerpt(&result.stderr)
                ),
            )
            .into());
        }
        Ok(())
    }

    /// Puts a database generation on the cache volume unless it is there already — received into a
    /// directory of its own, renamed into place, then marked complete — and removes the generations the
    /// agent no longer holds.
    async fn seed(
        &self,
        pod: &str,
        generation: &Path,
        size: u64,
        label: &str,
    ) -> Result<(), Failure> {
        let name = generation
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if !generation_name(&name) {
            return Err(
                StepFailure::of(label, "The matcher's database is not a generation.").into(),
            );
        }
        let root = format!("{}/{}", pods::CACHE, pods::GENERATIONS);
        let _seeding = self.seeding.lock().await;
        let complete = self
            .exec(
                pod,
                pods::RECEIVE,
                &["test", "-f", &format!("{root}/{name}.complete")],
                SMALL,
                label,
            )
            .await?;
        if complete.exit_code != 0 {
            let partial = format!("{root}/.{name}.partial");
            let (stdin, unreadable) = archive_stream(generation.to_path_buf());
            let script = format!(
                "rm -rf {root}/{name} {partial} && mkdir -p {partial} && tar -x -C {partial}"
            );
            let received = self
                .api
                .exec(
                    &self.settings.namespace,
                    pod,
                    pods::RECEIVE,
                    &args(&["sh", "-c", &script]),
                    Some(stdin),
                    Sink::Memory,
                    SMALL,
                    self.transfer_timeout(size),
                )
                .await?;
            let unreadable = unreadable.await.ok().flatten();
            if unreadable.is_some() || received.exit_code != 0 {
                return Err(StepFailure::of(
                    label,
                    format!(
                        "The matcher's database could not be put on its volume: {}",
                        unreadable.unwrap_or_else(|| excerpt(&received.stderr))
                    ),
                )
                .into());
            }
            let marked = self
                .exec(
                    pod,
                    pods::RECEIVE,
                    &[
                        "sh",
                        "-c",
                        &format!("mv {partial} {root}/{name} && touch {root}/{name}.complete"),
                    ],
                    SMALL,
                    label,
                )
                .await?;
            if marked.exit_code != 0 {
                return Err(StepFailure::of(
                    label,
                    "The matcher's database could not be marked complete on its volume.",
                )
                .into());
            }
        }
        self.prune(pod, &name, label).await
    }

    /// Removes from the volume every generation the agent no longer holds.
    async fn prune(&self, pod: &str, using: &str, label: &str) -> Result<(), Failure> {
        let Some(cache) = &self.settings.cache else {
            return Ok(());
        };
        let mut held = std::collections::BTreeSet::from([using.to_owned()]);
        let Ok(entries) = std::fs::read_dir(&cache.generations) else {
            // Nothing removed: a generation kept too long costs space, one removed too early a scan.
            return Ok(());
        };
        held.extend(
            entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| generation_name(name)),
        );
        let mut script = format!(
            "cd {}/{} && for entry in * .*.partial; do case \"$entry\" in",
            pods::CACHE,
            pods::GENERATIONS
        );
        for generation in &held {
            script.push_str(&format!(" {generation}|{generation}.complete) ;;"));
        }
        script.push_str(" '*'|'.*.partial') ;; *) rm -rf \"$entry\" ;; esac; done");
        self.exec(pod, pods::RECEIVE, &["sh", "-c", &script], SMALL, label)
            .await
            .map(drop)
    }

    /// What the scanner wrote into a writable mount, and nothing else.
    async fn copy_back(
        &self,
        pod: &str,
        index: usize,
        destination: &Path,
        ceiling: u64,
        label: &str,
    ) -> Result<(), Failure> {
        let directory = format!("{}/m{index}", pods::WORK);
        // tar refuses an empty list, so nothing written sends nothing; a name with a line break is
        // refused before the list is built — the list is one name per line.
        let script = format!(
            "cd {directory} && nl=$(printf '\\nx') && nl=${{nl%x}} && if [ -n \"$(find . -name \"*$nl*\")\" ]; then echo 'a name with a line break' >&2; exit 3; fi && if [ -n \"$(find . -type f -mtime -1)\" ]; then find . -type f -mtime -1 | tar -c -T -; fi"
        );
        let received = std::env::temp_dir().join(format!(
            "vectispire-written-{}.tar",
            uuid::Uuid::new_v4().simple()
        ));
        let _removed = RemovedWhenDropped(received.clone());
        let unwritable = |e: std::io::Error| {
            Failure::Step(StepFailure::of(
                label,
                format!("What it wrote was not brought back: {e}"),
            ))
        };
        let mut file = tokio::fs::File::create(&received)
            .await
            .map_err(unwritable)?;
        let result = self
            .api
            .exec(
                &self.settings.namespace,
                pod,
                pods::HOLDER,
                &args(&["sh", "-c", &script]),
                None,
                Sink::File(&mut file),
                ceiling,
                self.transfer_timeout(ceiling),
            )
            .await?;
        if result.over_ceiling {
            return Err(StepFailure::of(
                label,
                format!("It wrote more than {ceiling} bytes into its workspace."),
            )
            .into());
        }
        if result.exit_code != 0 {
            return Err(StepFailure::of(
                label,
                format!(
                    "What it wrote could not be read back (exit {}): {}",
                    result.exit_code,
                    excerpt(&result.stderr)
                ),
            )
            .into());
        }
        drop(file);
        let destination = destination.to_path_buf();
        let archive = received.clone();
        tokio::task::spawn_blocking(move || {
            let mut file = std::fs::File::open(&archive)?;
            if file.metadata()?.len() == 0 {
                return Ok(Vec::new());
            }
            archives::extract_written(&mut file, &destination, ceiling)
        })
        .await
        .map_err(|e| unwritable(std::io::Error::other(e)))?
        .map(drop)
        .map_err(unwritable)
    }

    /// The bounded output's file and what the kernel says of its directory, read from the holder — the
    /// answer the Docker executor gives, so the plugins read it the same way.
    async fn collect(
        &self,
        pod: &str,
        bounded: &crate::container::BoundedOutput,
        label: &str,
    ) -> Result<CollectedOutput, Failure> {
        let file = format!("{}/{}", bounded.target, bounded.file);
        let ceiling = bounded.bytes.min(self.settings.limits.output_bytes);
        let probe = format!(
            "df -P -k {0}; df -P -i {0}; f={file}; if [ -L \"$f\" ]; then echo kind=other; elif [ ! -e \"$f\" ]; then echo kind=missing; elif [ ! -f \"$f\" ]; then echo kind=other; else echo kind=file size=$(wc -c < \"$f\"); fi",
            bounded.target
        );
        let answer = String::from_utf8_lossy(
            &self
                .exec(pod, pods::HOLDER, &["sh", "-c", &probe], SMALL, label)
                .await?
                .stdout,
        )
        .into_owned();
        let read = if answer.contains("kind=missing") {
            OutputFile::Missing
        } else if let Some(at) = answer.find("kind=file size=") {
            let size: u64 = answer[at + 15..].trim().parse().unwrap_or(u64::MAX);
            if size > ceiling {
                OutputFile::TooLarge(size)
            } else {
                let content = self
                    .exec_into(pod, pods::HOLDER, &["cat", &file], Sink::Memory, ceiling)
                    .await?;
                if content.over_ceiling {
                    OutputFile::TooLarge(ceiling + 1)
                } else {
                    OutputFile::Read(content.stdout)
                }
            }
        } else {
            OutputFile::NotRegular
        };
        CollectedOutput::measured(bounded, &answer, read).ok_or_else(|| {
            StepFailure::of(
                label,
                "Its output directory could not be measured, so whether a write was refused is unknown; the report is not believed.",
            )
            .into()
        })
    }

    /// A small command, its answer bounded to [`SMALL`]; more is refused.
    async fn exec(
        &self,
        pod: &str,
        container: &str,
        command: &[&str],
        ceiling: u64,
        label: &str,
    ) -> Result<ExecResult, Failure> {
        let result = self
            .exec_into(pod, container, command, Sink::Memory, ceiling)
            .await?;
        if result.over_ceiling && ceiling == SMALL {
            return Err(StepFailure::of(
                label,
                format!(
                    "Its pod answered more than expected to {}.",
                    command.first().unwrap_or(&"")
                ),
            )
            .into());
        }
        Ok(result)
    }

    async fn exec_into(
        &self,
        pod: &str,
        container: &str,
        command: &[&str],
        sink: Sink<'_>,
        ceiling: u64,
    ) -> Result<ExecResult, KubernetesError> {
        self.api
            .exec(
                &self.settings.namespace,
                pod,
                container,
                &args(command),
                None,
                sink,
                ceiling,
                self.settings.start_timeout,
            )
            .await
    }

    fn transfer_timeout(&self, bytes: u64) -> Duration {
        self.settings.start_timeout + transfer_time(bytes)
    }
}

/// A run's failure inside its pod: a step's own, or the API's.
enum Failure {
    Step(StepFailure),
    Kubernetes(KubernetesError),
}

impl From<StepFailure> for Failure {
    fn from(step: StepFailure) -> Self {
        Self::Step(step)
    }
}

impl From<KubernetesError> for Failure {
    fn from(kubernetes: KubernetesError) -> Self {
        Self::Kubernetes(kubernetes)
    }
}

/// The pod, deleted when the run ends — explicitly, or from `Drop` when the scan was dropped mid-run.
struct Deleted {
    api: KubernetesApi,
    namespace: String,
    pod: Option<String>,
    removals: tokio_util::task::TaskTracker,
}

impl Deleted {
    async fn finish(mut self) {
        if let Some(pod) = self.pod.take()
            && let Err(failed) = self.api.delete_pod(&self.namespace, &pod).await
        {
            // Said, not swallowed: the pod runs on until its deadline or the next start's sweep.
            tracing::warn!(pod, "a scan pod could not be deleted: {failed}");
        }
    }
}

impl Drop for Deleted {
    fn drop(&mut self) {
        let Some(pod) = self.pod.take() else {
            return;
        };
        let (api, namespace) = (self.api.clone(), self.namespace.clone());
        match tokio::runtime::Handle::try_current() {
            Ok(_) => {
                self.removals.spawn(async move {
                    if let Err(failed) = api.delete_pod(&namespace, &pod).await {
                        tracing::warn!(pod, "a dropped run's pod could not be deleted: {failed}");
                    }
                });
            }
            Err(_) => tracing::warn!(pod, "a scan pod was left behind; the next start sweeps it"),
        }
    }
}

struct ErasedWhenDropped(PathBuf);

impl Drop for ErasedWhenDropped {
    fn drop(&mut self) {
        credentials::erase(&self.0);
    }
}

struct RemovedWhenDropped(PathBuf);

impl Drop for RemovedWhenDropped {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The mount's archive as a stream of chunks, written on a blocking thread; the second half says
/// whether the tree could not be read.
fn archive_stream(
    source: PathBuf,
) -> (
    tokio::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
    tokio::task::JoinHandle<Option<String>>,
) {
    let (sender, receiver) = tokio::sync::mpsc::channel(16);
    let writer = tokio::task::spawn_blocking(move || {
        struct Chunks(tokio::sync::mpsc::Sender<std::io::Result<Vec<u8>>>, Vec<u8>);
        impl std::io::Write for Chunks {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                self.1.extend_from_slice(data);
                if self.1.len() >= 1024 * 1024 {
                    self.flush()?;
                }
                Ok(data.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                if !self.1.is_empty() {
                    self.0
                        .blocking_send(Ok(std::mem::take(&mut self.1)))
                        .map_err(|_| std::io::Error::other("the exec stopped reading"))?;
                }
                Ok(())
            }
        }
        let mut chunks = Chunks(sender, Vec::new());
        let written =
            archives::write(&source, &mut chunks).and_then(|()| std::io::Write::flush(&mut chunks));
        written.err().map(|failed| failed.to_string())
    });
    (receiver, writer)
}

/// What a mount holds, links not followed: what its copy sends.
fn bytes(source: &Path) -> u64 {
    let Ok(metadata) = std::fs::symlink_metadata(source) else {
        return 0;
    };
    if metadata.is_file() {
        return metadata.len();
    }
    if !metadata.is_dir() {
        return 0;
    }
    std::fs::read_dir(source)
        .map(|entries| entries.flatten().map(|entry| bytes(&entry.path())).sum())
        .unwrap_or(0)
}

/// What moving `bytes` through the exec stream may take at the assumed floor.
#[must_use]
pub fn transfer_time(bytes: u64) -> Duration {
    Duration::from_secs(bytes / TRANSFER_FLOOR_BYTES_PER_SECOND)
}

/// `vs-<label>-<10 hex>`.
fn pod_name(label: &str) -> String {
    let slug: String = pods::label_value(label)
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .take(40)
        .collect();
    let slug = slug.trim_matches('-');
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    format!("vs-{slug}-{}", &suffix[..10])
}

/// A generation's name, as the database writes it: nothing a shell or a path could misread.
fn generation_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Tries `host:port` once a second until refused, and says `BLOCKED`, or `REACHED` when it was still
/// answered after [`ISOLATION_SETTLES`].
#[must_use]
pub fn until_refused(host: &str, port: u16, connect_seconds: u32) -> String {
    format!(
        "i=0; while nc -w {connect_seconds} {host} {port} </dev/null >/dev/null 2>&1; do i=$((i+1)); if [ $i -ge {} ]; then echo REACHED; exit 0; fi; sleep 1; done; echo BLOCKED",
        ISOLATION_SETTLES.as_secs()
    )
}

fn excerpt(text: &str) -> String {
    if text.chars().count() > 500 {
        format!("{}…", text.chars().take(500).collect::<String>())
    } else {
        text.to_owned()
    }
}

fn args(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|&part| part.to_owned()).collect()
}

impl Containers for KubernetesExecutor {
    fn output_bytes(&self) -> u64 {
        self.settings.limits.output_bytes
    }

    fn scanner_timeout(&self) -> Duration {
        self.settings.limits.timeout
    }

    fn runtime_name(&self) -> &'static str {
        "kubernetes"
    }

    /// Can this agent's service account list pods in its namespace, and create one? **Only RBAC's own
    /// refusal counts against it**: a pod an admission policy turns away was still a request the Role
    /// allowed.
    async fn why_unavailable(&self) -> Option<String> {
        let namespace = &self.settings.namespace;
        let selector = format!("{}={}", pods::LABEL_AGENT, self.settings.agent);
        if let Err(unreachable) = self.api.pods(namespace, &selector).await {
            return Some(format!(
                "The Kubernetes API did not list pods in {namespace}: {unreachable}"
            ));
        }
        let mut spec = Map::new();
        for (field, value) in &self.settings.placement {
            spec.insert(field.clone(), value.clone());
        }
        spec.insert("automountServiceAccountToken".into(), false.into());
        spec.insert(
            "containers".into(),
            json!([{"name": "probe", "image": self.settings.helper_image}]),
        );
        let pod = json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "vs-availability-probe"}, "spec": spec});
        match self.api.create_pod_dry_run(namespace, &pod).await {
            Err(refused) if refused.status == 0 => Some(format!(
                "The Kubernetes API did not answer a pod's dry run in {namespace}: {refused}"
            )),
            Err(refused)
                if refused.status == 403 && refused.message.contains("cannot create resource") =>
            {
                Some(format!(
                    "The Kubernetes API refused to create a pod in {namespace}: {refused}"
                ))
            }
            _ => None,
        }
    }

    /// Image targets need the copy step of decision 0045 §8, which is not built.
    fn exports_images(&self) -> bool {
        false
    }

    async fn export_image(
        &self,
        reference: &str,
        _: Option<&str>,
        _: &Path,
    ) -> Result<Option<String>, StepFailure> {
        Err(StepFailure::of(
            "image export",
            format!(
                "Image targets are not scanned by the Kubernetes executor yet: the copy step of decision 0045 §8 is not built. {reference} was not examined."
            ),
        ))
    }

    async fn run(&self, request: ContainerRun) -> Result<ContainerResult, StepFailure> {
        let gated = self.settings.cut_off_from.is_some();
        self.run_with_login(request, gated).await
    }

    fn registry_access_for(&self, reference: &str) -> RegistryAccess {
        RegistryAccess {
            registry: credentials::registry_of(reference),
            credentials_held: self
                .settings
                .registry_credentials
                .as_deref()
                .and_then(|directory| {
                    credentials::of(Some(&directory.join("config.json")), reference)
                })
                .is_some(),
        }
    }

    async fn settle(&self, within: Duration) -> bool {
        KubernetesExecutor::settle(self, within).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_probe_target_is_an_address_and_a_port() {
        assert!(is_probe_target("10.43.0.1:443"));
        assert!(is_probe_target("[fd00::1]:443"));
        assert!(!is_probe_target("kubernetes.default.svc:443"));
        assert!(!is_probe_target("10.43.0.1"));
        assert!(!is_probe_target("10.43.0.1:0"));
        assert!(!is_probe_target("fd00::1:443"));
    }

    #[test]
    fn a_scan_pod_s_name_says_its_tool() {
        let name = pod_name("syft (directory SBOM)");
        assert!(
            name.starts_with("vs-syft-directory-sbom-")
                && name.len() == "vs-syft-directory-sbom-".len() + 10,
            "{name}"
        );
        assert_eq!(transfer_time(80 * 1024 * 1024), Duration::from_secs(10));
        assert!(until_refused("10.43.0.1", 443, 5).starts_with("i=0; while nc -w 5 10.43.0.1 443"));
    }

    #[test]
    fn placement_says_where_a_pod_goes_never_what_it_may_do() {
        let mut placement = Map::new();
        placement.insert("hostNetwork".into(), true.into());
        let refused = KubernetesSettings::new(
            "scans",
            "agent",
            HELPER_IMAGE,
            Some("1000:1000".into()),
            Duration::from_secs(300),
            2048,
            2000,
            placement,
            None,
            true,
            None,
            None,
        )
        .expect_err("refused");
        assert_eq!(refused.variable, "VECTISPIRE_KUBERNETES_PLACEMENT");
    }
}
