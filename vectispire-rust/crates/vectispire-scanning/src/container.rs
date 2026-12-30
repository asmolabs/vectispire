//! What a scan needs to run its scanners — Java's `ContainerExecutor`, `ContainerRun` and
//! `ContainerRunner`'s result types: one run at a time in a **closed shape**, and an image exported for
//! the cataloguer to read.
//!
//! **The contract is the closed shape, not Docker** (decision 0045). A backend runs the request with no
//! capability, no new privilege, a read-only root, as the user the request names, with no network unless
//! the request asks for it, within the limits and the timeout, in a fresh container removed after the
//! run — and it fails ([`StepFailure`], never an empty result) when it cannot (decision 0007). Every
//! scanner, the vulnerability database, the signature check and the plugins take [`Containers`], so the
//! backend is chosen once, where the agent is composed.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;
use vectispire_domain::json_tree::JsonNode;
use vectispire_domain::scan_artifacts::Refusal;

/// The mark placed on every container Vectispire launches, so an operator or a sweep can tell them apart
/// from the rest of a shared host's.
pub const SCANNER_LABEL: &str = "dev.vectispire.scanner";

/// The scratch space a scanner may write, the read-only root taken away: a tmpfs, counted against the
/// container's memory.
pub const SCRATCH_MEGABYTES: u32 = 512;

/// A writable `HOME`, because several scanner images set none and fail on a read-only root.
pub const SCRATCH_HOME: &str = "/home/scanner";

/// Where the matcher's database is mounted, and what `GRYPE_DB_CACHE_DIR` names: one constant, so the
/// variable and the mount cannot disagree.
pub const DATABASE_CACHE_MOUNT: &str = "/cache";

/// Where a [`RegistryLogin`] is mounted, read-only, and what `DOCKER_CONFIG` names.
pub const REGISTRY_LOGIN_MOUNT: &str = "/trust/registry";

/// The environment every scanner container starts with, whatever backend runs it — Java's
/// `ContainerRunner.SCANNER_ENVIRONMENT`, one list so two backends cannot drift.
pub const SCANNER_ENVIRONMENT: [&str; 6] = [
    "HOME=/home/scanner",
    "TMPDIR=/tmp",
    "XDG_CACHE_HOME=/home/scanner/.cache",
    // Every container gets it though only the matcher reads it: a scanner that does not know the name
    // ignores it, and only the matcher mounts anything there.
    "GRYPE_DB_CACHE_DIR=/cache",
    // The matcher never fetches its database while it matches: it reads the generation
    // `vulnerability_db` published, read-only and offline.
    "GRYPE_DB_AUTO_UPDATE=false",
    "GRYPE_CHECK_FOR_APP_UPDATE=false",
];

/// The files a bounded output holds by default: a report and what a tool leaves beside it. Each inode is
/// kernel memory no size limit counts.
pub const OUTPUT_INODES: u32 = 4096;

/// How much of a scanner's error stream is kept: failures quote its first 2,000 characters.
pub const STDERR_BYTES: u64 = 1024 * 1024;

/// What a container may consume before it is killed — Java's `ScannerLimits`. These containers analyse
/// hostile input by definition: no new privileges, no capabilities, a memory ceiling instead of an
/// out-of-memory kill on the host, a process ceiling instead of a fork bomb, a share of the CPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub memory_bytes: i64,
    pub pids: i64,
    pub timeout: Duration,
    /// In the daemon's nano-CPU units.
    pub nano_cpus: i64,
    /// How much of a scanner's standard output is kept; past it the step fails rather than fill memory.
    pub output_bytes: u64,
}

const ONE_CPU: i64 = 1_000_000_000;

impl Limits {
    /// 256 MiB of output: thirty-five times the largest legitimate SBOM measured (a 3.8 GB image's), and
    /// still a bound.
    pub const DEFAULT_OUTPUT_BYTES: u64 = 256 * 1024 * 1024;

    /// Java's `ScannerLimits.DEFAULT`: 2 GiB, 512 processes, fifteen minutes, every core but one of this
    /// machine (clamped to the daemon's own at the first run), 256 MiB of output.
    #[must_use]
    pub fn default_for_host() -> Self {
        let cores = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
        Self {
            memory_bytes: 2048 * 1024 * 1024,
            pids: 512,
            timeout: Duration::from_secs(15 * 60),
            nano_cpus: all_but_one(i64::try_from(cores).unwrap_or(1)),
            output_bytes: Self::DEFAULT_OUTPUT_BYTES,
        }
    }
}

/// Every core but one, floored at one: a quota of zero means "no limit" to the daemon — the one value
/// that would silently restore what the limit exists to remove — and the last core is the one that
/// keeps the host answering while a hostile tree is scanned.
#[must_use]
pub const fn all_but_one(cores: i64) -> i64 {
    let kept = if cores - 1 > 1 { cores - 1 } else { 1 };
    kept * ONE_CPU
}

/// Whether a run reaches the network. **Cut off unless the tool genuinely has somewhere to look**: the
/// cataloguer of an image and the matcher's database download do, the secrets scanner and the IaC
/// checker never.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    None,
    Bridge,
}

/// Who the tool runs as — **never root, on either backend**: [`ContainerRun::scan_user`] is the one
/// place a request becomes a user, and Docker and Kubernetes both run what it answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunAs {
    /// The executor's scan user: this process's own `uid:gid` — the owner of every workspace it makes —
    /// or, on Kubernetes, `VECTISPIRE_KUBERNETES_SCAN_USER`.
    Default,
    /// `uid:gid` — the owner of the directory the tool reads or writes, so what it writes stays
    /// deletable by this process.
    User(String),
}

impl RunAs {
    /// The owner of `directory` — the workspace, as a rule — and the executor's scan user where the file
    /// system reports none. **The owner, because only the owner reads it**: with every capability
    /// dropped, even root has no `CAP_DAC_OVERRIDE`, and a 0700 workspace refuses anyone else.
    #[must_use]
    pub fn owner_of(directory: &Path) -> Self {
        owner_of(directory).map_or(Self::Default, Self::User)
    }
}

/// The `uid:gid` a scanner runs as: numeric, and **never uid 0**. Java ran a scanner as root on Docker
/// wherever the file system reported no owner or the agent itself ran as root, and as the image's own
/// user — root, for several — when a request named none, while its Kubernetes executor refused root
/// outright: the same scan was confined differently by the backend that ran it. Here both run this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanUser {
    uid: u32,
    gid: u32,
}

/// Why a user is not one a scanner runs as.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotAScanUser {
    #[error(
        "It would run as root, which a scanner never does on any executor: run the agent as an unprivileged user \
         — the owner of its workspaces, 1000:1000 in its image — or name one."
    )]
    Root,
    #[error("It runs as \"{0}\", and a scanner runs as a numeric uid:gid.")]
    NotNumeric(String),
    #[error(
        "This file system reports no owner for the agent's files, so there is no user to run the scanner as: run the \
         agent on a file system that does."
    )]
    Unknown,
}

impl ScanUser {
    /// `uid:gid`, or a bare `uid` whose group is the same number — never the root group by omission, as
    /// Docker would read a bare uid.
    ///
    /// # Errors
    /// Root, or anything but numbers.
    pub fn parse(text: &str) -> Result<Self, NotAScanUser> {
        let (uid, gid) = text.split_once(':').unwrap_or((text, text));
        let number = |part: &str| {
            (!part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
                .then(|| part.parse::<u32>().ok())
                .flatten()
        };
        match (number(uid), number(gid)) {
            (Some(0), Some(_)) => Err(NotAScanUser::Root),
            (Some(uid), Some(gid)) => Ok(Self { uid, gid }),
            _ => Err(NotAScanUser::NotNumeric(text.to_owned())),
        }
    }

    #[must_use]
    pub const fn uid(self) -> u32 {
        self.uid
    }

    #[must_use]
    pub const fn gid(self) -> u32 {
        self.gid
    }
}

impl std::fmt::Display for ScanUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.uid, self.gid)
    }
}

/// This process's `uid:gid`, read off a directory it creates — the owner of every workspace it will
/// make, so the scan user a request naming none runs as.
#[must_use]
pub fn process_user() -> Option<String> {
    let probe =
        crate::workspace::private_directory(&std::env::temp_dir(), "vectispire-owner-").ok()?;
    let owner = owner_of(&probe);
    crate::workspace::remove_tree(&probe);
    owner
}

/// `uid:gid` of a directory, not following a link; `None` when the file system reports no owner.
#[must_use]
pub fn owner_of(directory: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(directory)
            .ok()
            .map(|metadata| format!("{}:{}", metadata.uid(), metadata.gid()))
    }
    #[cfg(not(unix))]
    {
        let _ = directory;
        None
    }
}

/// A host directory or file mounted into the container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub source: PathBuf,
    pub target: String,
    pub access: Access,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Explicit, and wherever it can be.
    ReadOnly,
    /// What the tool may write into it: `None` is the executor's output ceiling. A bind mount carries
    /// no size, so the Docker executor cannot hold it; a backend that copies the mount back can.
    Writable { bytes: Option<u64> },
}

impl Mount {
    #[must_use]
    pub fn read_only(source: impl Into<PathBuf>, target: &str) -> Self {
        Self {
            source: source.into(),
            target: target.to_owned(),
            access: Access::ReadOnly,
        }
    }

    #[must_use]
    pub fn writable(source: impl Into<PathBuf>, target: &str) -> Self {
        Self {
            source: source.into(),
            target: target.to_owned(),
            access: Access::Writable { bytes: None },
        }
    }

    /// A writable mount the tool may fill past the output ceiling — the matcher's database download.
    #[must_use]
    pub fn writable_up_to(source: impl Into<PathBuf>, target: &str, bytes: u64) -> Self {
        Self {
            source: source.into(),
            target: target.to_owned(),
            access: Access::Writable { bytes: Some(bytes) },
        }
    }

    /// `source:target[:ro]`, Docker's bind form.
    #[must_use]
    pub fn bind(&self) -> String {
        let suffix = match self.access {
            Access::ReadOnly => ":ro",
            Access::Writable { .. } => "",
        };
        format!("{}:{}{suffix}", self.source.display(), self.target)
    }
}

/// A directory the tool may write into that **cannot hold more than `bytes`** — Java's
/// `ContainerRun.BoundedOutput`. A bind mount carries no size, and a plugin could fill the host's disk
/// through one; a size-limited tmpfs volume, kept mounted by a holder container, is the bound the kernel
/// enforces. The one file named is read back from the holder once the tool has exited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedOutput {
    pub target: String,
    pub bytes: u64,
    /// The image that keeps the directory mounted, pinned by digest like any other.
    pub holder_image: String,
    /// The one file read back: a bare name in `target`.
    pub file: String,
    /// The files and directories it may hold, itself included.
    pub inodes: u32,
}

/// Why a [`BoundedOutput`] cannot be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BoundedOutputError {
    #[error("A bounded output holds a positive number of bytes.")]
    NoBytes,
    #[error("The file read back is a bare name in the output directory.")]
    NotABareName,
    #[error("A bounded output holds at least its directory and one file.")]
    TooFewInodes,
}

impl BoundedOutput {
    /// # Errors
    /// No room, a file that is not a bare name, fewer than two inodes.
    pub fn new(
        target: &str,
        bytes: u64,
        holder_image: &str,
        file: &str,
        inodes: u32,
    ) -> Result<Self, BoundedOutputError> {
        if bytes == 0 {
            return Err(BoundedOutputError::NoBytes);
        }
        if file.is_empty() || file.contains('/') || file.starts_with('.') {
            return Err(BoundedOutputError::NotABareName);
        }
        if inodes < 2 {
            return Err(BoundedOutputError::TooFewInodes);
        }
        Ok(Self {
            target: target.to_owned(),
            bytes,
            holder_image: holder_image.to_owned(),
            file: file.to_owned(),
            inodes,
        })
    }
}

/// The pull credentials for one image's registry, **named, never carried**: the backend resolves them
/// from the configuration its own pulls read, writes them into `directory` readable by their owner
/// alone, mounts that read-only and erases it with the container. No caller holds them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryLogin {
    pub reference: String,
    pub directory: PathBuf,
}

/// What to run, and everything it may reach. **The defaults are the closed ones**: every field that
/// widens what a scanner can do is set deliberately.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerRun {
    pub image: String,
    pub command: Vec<String>,
    pub mounts: Vec<Mount>,
    pub label: String,
    pub network: Network,
    pub run_as: RunAs,
    /// `None`: the executor's scanner timeout.
    pub timeout: Option<Duration>,
    pub output: Option<BoundedOutput>,
    pub login: Option<RegistryLogin>,
    /// The image's own entrypoint, declared by the scanner that knows the tool: Docker applies the
    /// image's and ignores this; a backend that wraps the program to capture its output names it.
    pub entrypoint: Option<Vec<String>>,
    /// The scanner whose run this is, for the scan's evidence (decision 0049 §1) — `None` for a run that is
    /// no scanner's: a plugin, a signature check, the matcher's database download. Named by the scanner
    /// that starts it, never read from the label or the image: an image can be overridden to anything,
    /// two tools to one mirror path included.
    pub evidence: Option<vectispire_domain::scan_evidence::EvidenceTool>,
}

impl ContainerRun {
    /// The closed shape: no network, the executor's scan user, the default timeout.
    #[must_use]
    pub fn of(image: &str, command: Vec<String>, mounts: Vec<Mount>, label: &str) -> Self {
        Self {
            image: image.to_owned(),
            command,
            mounts,
            label: label.to_owned(),
            network: Network::None,
            run_as: RunAs::Default,
            timeout: None,
            output: None,
            login: None,
            entrypoint: None,
            evidence: None,
        }
    }

    /// A run of `tool`, recorded in the scan's evidence by the executor in front of the backend.
    #[must_use]
    pub const fn recorded_as(
        mut self,
        tool: vectispire_domain::scan_evidence::EvidenceTool,
    ) -> Self {
        self.evidence = Some(tool);
        self
    }

    #[must_use]
    pub fn with_network(mut self) -> Self {
        self.network = Network::Bridge;
        self
    }

    #[must_use]
    pub fn running_as(mut self, run_as: RunAs) -> Self {
        self.run_as = run_as;
        self
    }

    #[must_use]
    pub fn running_as_owner_of(self, directory: &Path) -> Self {
        self.running_as(RunAs::owner_of(directory))
    }

    /// Who the tool runs as, `default` being the executor's scan user — **the rule both backends apply**,
    /// so a run is confined the same way whichever one runs it.
    ///
    /// # Errors
    /// Root, a user that is not numeric, or no user known.
    pub fn scan_user(&self, default: Option<&str>) -> Result<ScanUser, StepFailure> {
        match &self.run_as {
            RunAs::User(user) => ScanUser::parse(user),
            RunAs::Default => default.map_or(Err(NotAScanUser::Unknown), ScanUser::parse),
        }
        .map_err(|refused| StepFailure::of(&self.label, refused.to_string()))
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    #[must_use]
    pub fn with_bounded_output(mut self, output: BoundedOutput) -> Self {
        self.output = Some(output);
        self
    }

    #[must_use]
    pub fn with_registry_login_for(mut self, reference: &str, directory: PathBuf) -> Self {
        self.login = Some(RegistryLogin {
            reference: reference.to_owned(),
            directory,
        });
        self
    }

    #[must_use]
    pub fn with_entrypoint(mut self, entrypoint: &[&str]) -> Self {
        self.entrypoint = Some(entrypoint.iter().map(|&part| part.to_owned()).collect());
        self
    }
}

/// What a run wrote: its two streams kept apart — one combined stream would corrupt the JSON on
/// standard output, and silencing the other would lose the scanner's own explanation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerResult {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i64,
    /// What a bounded output held, for a run that had one.
    pub output: Option<CollectedOutput>,
    /// The image the runtime started, as it said — `None` when it said nothing.
    pub image: Option<ResolvedImage>,
}

/// What the runtime said of the image it started (decision 0049 §1) — Java's `ResolvedImage`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedImage {
    /// The registry digest: from the image's `RepoDigests` on Docker, the pod's `imageID` on Kubernetes.
    /// `None` when the runtime gave none — an image built locally and never pushed has no registry digest,
    /// and its local id is not one an auditor can look up.
    pub digest: Option<String>,
    /// The image's `org.opencontainers.image.version` label, for a tool that does not print its version.
    pub label_version: Option<String>,
}

impl ResolvedImage {
    /// The label OCI images carry their version under.
    pub const VERSION_LABEL: &'static str = "org.opencontainers.image.version";

    /// What Docker's `GET /images/{name}/json` says of `reference`.
    #[must_use]
    pub fn of_inspect(reference: &str, inspected: &serde_json::Value) -> Self {
        let repo_digests: Vec<String> = inspected
            .get("RepoDigests")
            .and_then(serde_json::Value::as_array)
            .map(|digests| {
                digests
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        Self {
            digest: vectispire_domain::scan_evidence::digest_of(reference, &repo_digests),
            label_version: inspected
                .pointer("/Config/Labels")
                .and_then(|labels| labels.get(Self::VERSION_LABEL))
                .and_then(serde_json::Value::as_str)
                .filter(|version| !version.trim().is_empty())
                .map(str::to_owned),
        }
    }
}

/// The one file read back from a bounded output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutputFile {
    /// The tool wrote no file of that name.
    Missing,
    /// A link, a directory, a FIFO — anything but a regular file; not read.
    NotRegular,
    /// Larger than its ceiling; not read.
    TooLarge(u64),
    Read(Vec<u8>),
}

/// What a bounded output held when its tool exited, in the kernel's words (`df`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectedOutput {
    pub capacity: u64,
    pub available_bytes: u64,
    pub available_inodes: u64,
    pub file: OutputFile,
}

impl CollectedOutput {
    /// Less than a page left, or no inode: a write was refused, or the next would have been.
    #[must_use]
    pub const fn full(&self) -> bool {
        self.available_bytes < 4096 || self.available_inodes == 0
    }

    /// The holder's `df -P -k` and `df -P -i` lines for the directory, or `None` when either is missing —
    /// a holder that died printed nothing, and a guess would be believed.
    #[must_use]
    pub fn measured(bounded: &BoundedOutput, printed: &str, file: OutputFile) -> Option<Self> {
        let suffix = format!(" {}", bounded.target);
        let available: Vec<u64> = printed
            .lines()
            .map(vectispire_kernel::text::java_strip)
            .filter(|line| line.ends_with(&suffix))
            .filter_map(|line| {
                let columns: Vec<&str> = line.split_ascii_whitespace().collect();
                let column = *columns.get(3)?;
                (columns.len() == 6
                    && !column.is_empty()
                    && column.len() < 19
                    && column.bytes().all(|b| b.is_ascii_digit()))
                .then(|| column.parse().ok())
                .flatten()
            })
            .collect();
        match available[..] {
            [kib, inodes] => Some(Self {
                capacity: bounded.bytes,
                available_bytes: kib.saturating_mul(1024),
                available_inodes: inodes,
                file,
            }),
            _ => None,
        }
    }
}

/// What an executor holds to read a registry — never the credentials — so a tool's refusal can say
/// which of "none held" and "the ones held were refused" it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryAccess {
    pub registry: String,
    pub credentials_held: bool,
}

/// A step that did not produce a usable result — Java's `ScannerFailureException` and its two
/// subclasses, which a caller tells apart by type, never by the sentence.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct StepFailure {
    pub label: String,
    pub message: String,
    pub kind: StepFailureKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepFailureKind {
    Failed,
    /// Stopped at its timeout.
    TimedOut,
    /// A plugin the executor would not start: refused, never absent.
    Refused(Refusal),
}

impl StepFailure {
    /// A failure the scanner's own output does not explain.
    #[must_use]
    pub fn of(label: &str, message: impl Into<String>) -> Self {
        Self {
            label: label.to_owned(),
            message: message.into(),
            kind: StepFailureKind::Failed,
        }
    }

    /// `Scanner "<label>" exceeded <n>s and was stopped.`
    #[must_use]
    pub fn timed_out(label: &str, timeout: Duration) -> Self {
        Self {
            label: label.to_owned(),
            message: format!(
                "Scanner \"{label}\" exceeded {}s and was stopped.",
                timeout.as_secs()
            ),
            kind: StepFailureKind::TimedOut,
        }
    }

    /// The scanner exited on a code nobody expected: its own words included, cut at 2,000 characters —
    /// a verbose checker's first lines carry the cause.
    #[must_use]
    pub fn exited(label: &str, exit_code: i64, stderr: &str) -> Self {
        let output = vectispire_kernel::text::java_strip(stderr);
        Self::of(
            label,
            format!(
                "Scanner \"{label}\" exited with {exit_code}. {}",
                vectispire_kernel::text::truncate_utf16(output, 2000)
            ),
        )
    }

    #[must_use]
    pub fn refused(label: &str, refusal: Refusal, message: impl Into<String>) -> Self {
        Self {
            label: label.to_owned(),
            message: message.into(),
            kind: StepFailureKind::Refused(refusal),
        }
    }
}

/// A backend that runs [`ContainerRun`]s: Docker ([`crate::docker`]) or a pod per run
/// ([`crate::kubernetes`]).
pub trait Containers: Send + Sync {
    /// The ceiling on what a scanner may hand back — its standard output, and a plugin's report file.
    fn output_bytes(&self) -> u64;

    /// How long a scanner may run before it is stopped.
    fn scanner_timeout(&self) -> Duration;

    /// Why it cannot run anything now, in its own words, or `None` when it can. Asked before a claim,
    /// as often as the agent polls: as cheap as the backend allows.
    fn why_unavailable(&self) -> impl Future<Output = Option<String>> + Send;

    /// Whether [`Self::export_image`] works here — so whether this backend scans a container image at
    /// all. Said here rather than only by a failed export: the claim reads it.
    fn exports_images(&self) -> bool;

    /// The runtime executing containers (`"docker"`, `"kubernetes"`, or `"container"` in stubs), recorded
    /// honestly alongside each scanner's sanitized command line for auditors.
    fn runtime_name(&self) -> &'static str {
        "container"
    }

    /// Writes `reference` for `platform` to `destination` as an archive the cataloguer reads offline, and
    /// answers the registry digest the pull resolved it to — `None` when the runtime did not say, which no
    /// export fails for: the inventory is taken, and the digest is the evidence's (decision 0049 §1).
    fn export_image(
        &self,
        reference: &str,
        platform: Option<&str>,
        destination: &Path,
    ) -> impl Future<Output = Result<Option<String>, StepFailure>> + Send;

    /// Runs one request in the closed shape. **The future may be dropped** — a lost lease, a shutdown —
    /// and the backend then removes what it started.
    fn run(
        &self,
        request: ContainerRun,
    ) -> impl Future<Output = Result<ContainerResult, StepFailure>> + Send;

    /// What this executor holds to read `reference`'s registry.
    fn registry_access_for(&self, reference: &str) -> RegistryAccess;

    /// The report a scanner read back from a file rather than from its standard output — Gitleaks' — handed
    /// to whatever records the scan's evidence, which redacts it at once (`crate::evidence`). The text holds
    /// every secret in the clear: a backend keeps none of it, and so does this default.
    fn report_read(&self, tool: vectispire_domain::scan_evidence::EvidenceTool, content: &str) {
        let _ = (tool, content);
    }

    /// Waits for any background container or pod removals in flight when the process stops, at most `within`.
    fn settle(&self, within: Duration) -> impl Future<Output = bool> + Send {
        let _ = within;
        std::future::ready(true)
    }
}

/// A scanner's JSON output, or `None` when it printed nothing or not JSON — Java's
/// `ContainerRunner.parseJson`. **`None`, never an empty list, on failure**: the distinction decides the
/// fate of the whole backlog of the type (decision 0007). An exit code not accepted is a failure.
///
/// Read as Jackson's `readTree` reads: the first value, whatever follows it ignored.
///
/// # Errors
/// An exit code not in `accepted`, with the scanner's error stream.
pub fn parse_json(
    result: &ContainerResult,
    label: &str,
    accepted: &[i64],
) -> Result<Option<serde_json::Value>, StepFailure> {
    if !accepted.contains(&result.exit_code) {
        return Err(StepFailure::exited(label, result.exit_code, &result.stderr));
    }
    Ok(first_json_value(vectispire_kernel::text::java_strip(
        &result.stdout,
    )))
}

/// [`parse_json`], read as Jackson's `readTree` reads it ([`JsonNode`]) — for the reports whose fields
/// are read with `path` and `asText`, so every coercion is Jackson's.
///
/// # Errors
/// An exit code not in `accepted`.
pub fn parse_tree(
    result: &ContainerResult,
    label: &str,
    accepted: &[i64],
) -> Result<Option<JsonNode>, StepFailure> {
    if !accepted.contains(&result.exit_code) {
        return Err(StepFailure::exited(label, result.exit_code, &result.stderr));
    }
    let payload = vectispire_kernel::text::java_strip(&result.stdout);
    if payload.is_empty() {
        return Ok(None);
    }
    Ok(JsonNode::read(payload).ok())
}

/// The first JSON value of a text, or `None` for nothing or not JSON. A `null` is a value: Jackson's
/// `readTree` answers a `NullNode` for it, present.
#[must_use]
pub fn first_json_value(text: &str) -> Option<serde_json::Value> {
    if text.is_empty() {
        return None;
    }
    serde_json::Deserializer::from_str(text)
        .into_iter::<serde_json::Value>()
        .next()?
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bounded() -> BoundedOutput {
        BoundedOutput::new(
            "/repo/output",
            1 << 20,
            "busybox@sha256:x",
            "results.sarif",
            16,
        )
        .expect("bounded")
    }

    #[test]
    fn a_scanner_never_runs_as_root_whoever_asks() {
        let run = |run_as: RunAs| {
            ContainerRun::of("img", Vec::new(), Vec::new(), "tool").running_as(run_as)
        };
        let user = |run_as: RunAs, default: Option<&str>| {
            run(run_as)
                .scan_user(default)
                .map(|user| user.to_string())
                .map_err(|refused| refused.message)
        };
        assert_eq!(
            user(RunAs::User("1000:1001".into()), Some("5:5")),
            Ok("1000:1001".into())
        );
        assert_eq!(user(RunAs::Default, Some("501:20")), Ok("501:20".into()));
        // A bare uid is its own group, never the root group Docker would give it.
        assert_eq!(
            user(RunAs::User("1000".into()), None),
            Ok("1000:1000".into())
        );
        // Root refused as a request, as the owner of a directory, and as the executor's own user.
        let root = NotAScanUser::Root.to_string();
        assert_eq!(user(RunAs::User("0:0".into()), None), Err(root.clone()));
        assert_eq!(user(RunAs::User("0:1000".into()), None), Err(root.clone()));
        assert_eq!(user(RunAs::User("0".into()), None), Err(root.clone()));
        assert_eq!(user(RunAs::Default, Some("0:0")), Err(root));
        assert_eq!(
            user(RunAs::User("root".into()), None),
            Err(NotAScanUser::NotNumeric("root".into()).to_string())
        );
        assert_eq!(
            user(RunAs::User("1000:".into()), None),
            Err(NotAScanUser::NotNumeric("1000:".into()).to_string())
        );
        assert_eq!(
            user(RunAs::User("-1:5".into()), None),
            Err(NotAScanUser::NotNumeric("-1:5".into()).to_string())
        );
        assert_eq!(
            user(RunAs::Default, None),
            Err(NotAScanUser::Unknown.to_string())
        );
        // A directory nobody owns is run as the executor's user, never as root.
        assert_eq!(
            RunAs::owner_of(Path::new("/no/such/directory/anywhere")),
            RunAs::Default
        );
    }

    #[test]
    fn a_quota_is_never_zero_and_leaves_a_core() {
        assert_eq!(all_but_one(1), ONE_CPU);
        assert_eq!(all_but_one(2), ONE_CPU);
        assert_eq!(all_but_one(10), 9 * ONE_CPU);
        assert_eq!(all_but_one(0), ONE_CPU);
    }

    #[test]
    fn the_holder_s_df_is_read_on_its_two_lines_or_not_at_all() {
        let printed = "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
                       tmpfs 1024 10 1014 1% /repo/output\n\
                       Filesystem Inodes IUsed IFree IUse% Mounted on\n\
                       tmpfs 16 3 13 19% /repo/output\n";
        let measured =
            CollectedOutput::measured(&bounded(), printed, OutputFile::Missing).expect("measured");
        assert_eq!(measured.available_bytes, 1014 * 1024);
        assert_eq!(measured.available_inodes, 13);
        assert!(!measured.full());
        let one_line = "tmpfs 1024 10 1014 1% /repo/output\n";
        assert_eq!(
            CollectedOutput::measured(&bounded(), one_line, OutputFile::Missing),
            None
        );
        let full = "tmpfs 1024 1021 3 99% /repo/output\ntmpfs 16 3 13 19% /repo/output\n";
        assert!(
            CollectedOutput::measured(&bounded(), full, OutputFile::Missing)
                .expect("measured")
                .full()
        );
    }

    #[test]
    fn a_bounded_output_names_one_bare_file() {
        assert_eq!(
            BoundedOutput::new("/o", 1, "h", "a/b", 16),
            Err(BoundedOutputError::NotABareName)
        );
        assert_eq!(
            BoundedOutput::new("/o", 1, "h", ".hidden", 16),
            Err(BoundedOutputError::NotABareName)
        );
        assert_eq!(
            BoundedOutput::new("/o", 0, "h", "r", 16),
            Err(BoundedOutputError::NoBytes)
        );
        assert_eq!(
            BoundedOutput::new("/o", 1, "h", "r", 1),
            Err(BoundedOutputError::TooFewInodes)
        );
    }

    #[test]
    fn json_is_read_as_read_tree_reads_it() {
        let result = |stdout: &str, exit_code| ContainerResult {
            stdout: stdout.to_owned(),
            stderr: "boom".to_owned(),
            exit_code,
            output: None,
            image: None,
        };
        assert_eq!(
            parse_json(&result(" {\"a\":1} trailing", 0), "t", &[0]).expect("ran"),
            Some(serde_json::json!({"a": 1}))
        );
        assert_eq!(parse_json(&result("  ", 0), "t", &[0]).expect("ran"), None);
        assert_eq!(
            parse_json(&result("not json", 0), "t", &[0]).expect("ran"),
            None
        );
        let failed = parse_json(&result("{}", 2), "syft", &[0]).expect_err("exit 2");
        assert_eq!(failed.message, "Scanner \"syft\" exited with 2. boom");
    }
}
