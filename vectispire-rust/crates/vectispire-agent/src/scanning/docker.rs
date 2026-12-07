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
//! container holds its workspace, hence the whole clone, and keeps running a hostile tree.
//!
//! **The two streams are kept apart**, read after the container has finished: a follow-stream attached
//! before the start completes at once, on output that does not exist yet — read as "found nothing".

mod api;
mod archive;
pub mod credentials;

pub use api::{DockerApi, DockerError, resolve_host};

use super::container::{
    BoundedOutput, CollectedOutput, ContainerResult, ContainerRun, Containers, Limits, Network,
    OutputFile, REGISTRY_LOGIN_MOUNT, RegistryAccess, RunAs, SCANNER_ENVIRONMENT, SCANNER_LABEL,
    SCRATCH_HOME, SCRATCH_MEGABYTES, STDERR_BYTES, StepFailure, all_but_one,
};
use api::{encode, expect, json};
use http::Method;
use http_body_util::BodyExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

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
        })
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

    /// Created — not started — labelled, with the scratch environment, as `user`.
    async fn create(
        &self,
        image: &str,
        command: &[String],
        label: &str,
        user: Option<&str>,
        host_config: serde_json::Value,
        environment: &[String],
    ) -> Result<String, StepFailure> {
        let env: Vec<String> = SCANNER_ENVIRONMENT
            .iter()
            .map(|&variable| variable.to_owned())
            .chain(environment.iter().cloned())
            .collect();
        let mut body = serde_json::json!({
            "Image": image,
            "Cmd": command,
            "Labels": { SCANNER_LABEL: label },
            "Env": env,
            "HostConfig": host_config,
        });
        if let Some(user) = user {
            body["User"] = user.into();
        }
        let created = self
            .api
            .call(Method::POST, "/containers/create", Some(body), &[200, 201])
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
    async fn ensure_image_present(&self, image: &str, label: &str) -> Result<(), StepFailure> {
        match self
            .api
            .call(Method::GET, &format!("/images/{image}/json"), None, &[200])
            .await
        {
            Ok(_) => return Ok(()),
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
        })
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
        let mut pending = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame
                .map_err(|e| DockerError::Unreachable(format!("The pull was interrupted: {e}")))?;
            if let Some(data) = frame.data_ref() {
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
                .call(
                    Method::POST,
                    &format!("/containers/{id}/wait"),
                    None,
                    &[200],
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
        user: &str,
        label: &str,
        timeout: Duration,
        guard: &mut Removal,
    ) -> Result<String, StepFailure> {
        let owner = user
            .split_once(':')
            .filter(|(uid, gid)| {
                !uid.is_empty()
                    && !gid.is_empty()
                    && uid.bytes().all(|b| b.is_ascii_digit())
                    && gid.bytes().all(|b| b.is_ascii_digit())
            })
            .ok_or_else(|| {
                StepFailure::of(
                    label,
                    format!("A bounded output belongs to a numeric uid:gid, not \"{user}\"."),
                )
            })?;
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
                "Labels": { SCANNER_LABEL: holder_label },
                "DriverConfig": {
                    "Name": "local",
                    "Options": {
                        "type": "tmpfs",
                        "device": "tmpfs",
                        "o": format!(
                            "size={},nr_inodes={},uid={},gid={},mode=0700,noexec,nosuid,nodev",
                            bounded.bytes, bounded.inodes, owner.0, owner.1
                        ),
                    },
                },
            },
        }]);
        let holder = self
            .create(
                &bounded.holder_image,
                &command,
                &holder_label,
                Some(user),
                host_config,
                &[],
            )
            .await?;
        guard.holder = Some(holder.clone());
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
    container: Option<String>,
    holder: Option<String>,
    login: Option<PathBuf>,
}

impl Removal {
    fn new(api: &DockerApi) -> Self {
        Self {
            api: api.clone(),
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

    async fn finish(mut self) {
        Self::remove_all(self.api.clone(), self.container.take(), self.holder.take()).await;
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
                runtime.spawn(Self::remove_all(self.api.clone(), container, holder));
            }
            Err(_) => tracing::warn!(
                ?container,
                ?holder,
                "a scanner container was left behind: no runtime to remove it from; it carries the label {SCANNER_LABEL}"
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

    /// Pulls the image — **the platform mandatory on the pull**: without it the daemon answers with its
    /// own architecture, the inventory of a variant nobody asked to audit — and writes it out as an
    /// archive. This replaces the Docker socket mounted into the cataloguer.
    async fn export_image(
        &self,
        reference: &str,
        platform: Option<&str>,
        destination: &Path,
    ) -> Result<(), StepFailure> {
        let label = format!("syft (SBOM of image {reference})");
        self.pull(reference, platform).await.map_err(|failure| {
            StepFailure::of(&label, format!("could not pull {reference}: {failure}"))
        })?;
        let answer = self
            .api
            .call(
                Method::GET,
                &format!("/images/{reference}/get"),
                None,
                &[200],
            )
            .await
            .map_err(|failure| {
                StepFailure::of(&label, format!("could not export {reference}: {failure}"))
            })?;
        let exported = async {
            let mut file = tokio::fs::File::create(destination).await?;
            let mut body = answer.into_body();
            while let Some(frame) = body.frame().await {
                let frame = frame.map_err(std::io::Error::other)?;
                if let Some(data) = frame.data_ref() {
                    file.write_all(data).await?;
                }
            }
            file.flush().await
        }
        .await;
        exported.map_err(|e| StepFailure::of(&label, format!("could not export {reference}: {e}")))
    }

    async fn run(&self, request: ContainerRun) -> Result<ContainerResult, StepFailure> {
        let label = request.label.clone();
        let timeout = request.timeout.unwrap_or(self.limits.timeout);
        let user = match &request.run_as {
            RunAs::User(user) => Some(user.clone()),
            RunAs::Root => Some("0:0".to_owned()),
            RunAs::Image => None,
        };
        if request.output.is_some() && !matches!(request.run_as, RunAs::User(_)) {
            // The directory is created owned by this uid:gid, mode 0700: without one it would be root's.
            return Err(StepFailure::of(
                &label,
                "A bounded output needs the user it belongs to.",
            ));
        }
        self.ensure_image_present(&request.image, &label).await?;

        let mut guard = Removal::new(&self.api);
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
        let holder = match (&request.output, &user) {
            (Some(bounded), Some(user)) => {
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
            _ => None,
        };
        let outcome = async {
            let id = self
                .create(&request.image, &request.command, &label, user.as_deref(), host_config, &environment)
                .await?;
            guard.container = Some(id.clone());
            self.start(&id, &label).await?;
            let exit_code = self.wait_for(&id, timeout, &label).await?;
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
            let redact = |bytes: &[u8]| {
                let text = String::from_utf8_lossy(bytes).into_owned();
                sent.as_ref().map_or_else(|| text.clone(), |held| held.redact(&text))
            };
            Ok(ContainerResult {
                stdout: redact(&stdout),
                stderr: redact(&stderr),
                exit_code,
                output,
            })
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
}

#[cfg(test)]
mod tests {
    use super::split_reference;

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
