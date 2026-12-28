//! Cloning a repository to scan — Java's `GitClone`, where an operator-supplied URL and a credential
//! meet.
//!
//! **The `git` binary, given its arguments as a vector — never a shell.** A branch is a branch, a URL a
//! URL: both are single arguments, the URL after `--`, the branch as `--branch=<name>`. Every transport
//! but HTTPS, SSH and `git://` is refused by git itself (`protocol.allow=never`) — `git://` by the URL's
//! own check unless it names this machine's loopback —, redirects are not
//! followed, no hook, template, system or user configuration is read, and the child is killed if the
//! scan is dropped.
//!
//! **The URL is checked again here**, then its host resolved and refused if it leads to a link-local or
//! metadata address: the clone is the one outbound request the control plane's SSRF guard never sees.
//!
//! **Credentials**: an HTTPS token is presented **only to its own host**, as an `Authorization` header
//! git scopes to that host's URL, handed through git's environment (readable by this user only, never on
//! a command line `ps` shows) — and refused before the network when the URL names another host. A
//! deployment key is written 0600 into a directory of its own, 0700, outside the workspace the scanners
//! mount, and removed when the clone ends; ssh reads no configuration, no agent and no other identity
//! than that key.
//!
//! **What stopped a clone is a kind**, read from what git and ssh print with `LC_ALL=C`; the kind
//! decides whether another attempt could pass, and a failure nobody classified is transient — the
//! cheaper mistake when in doubt.

use crate::executor::HttpsToken;
use crate::workspace::{private_directory, remove_tree};
use base64::Engine;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use vectispire_domain::failure::FailureKind;
use vectispire_domain::repository_url::{self, RepositoryUrl};
use vectispire_domain::target::redact_url;
use vectispire_kernel::secret::Secret;

/// What a token is sent as when the forge wants no particular user name.
pub const TOKEN_USER: &str = "x-access-token";

/// How host keys are checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyPolicy {
    /// Accept an unknown host on first contact, **refuse one whose key has changed** — the policy that
    /// detects interception, and only because the file outlives the clone. A file this process cannot
    /// write is an operator's pin: matched against, never added to.
    AcceptNew(PathBuf),
    /// Accept anything, every time — no interception detection at all, named plainly.
    TrustEveryHost,
}

/// What to do when no deployment key came with the task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WithoutKey {
    /// No identity at all: a public repository clones, a private one is refused.
    None,
    /// The host's own git access — its `~/.ssh`, config and agent — what `local` credentials mode means
    /// for a remote agent. It removes the per-repository scoping, and that is the trade.
    HostSsh,
}

/// What stopped a clone, each with what another attempt could change — Java's `CloneFailureException.Kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloneFailureKind {
    HostKey,
    Authentication,
    NotFound,
    BranchAbsent,
    Credential,
    UrlRefused,
    SubPath,
    Timeout,
    Network,
    Unavailable,
    Unclassified,
}

impl CloneFailureKind {
    #[must_use]
    pub const fn failure_kind(self) -> FailureKind {
        match self {
            Self::HostKey
            | Self::Authentication
            | Self::NotFound
            | Self::BranchAbsent
            | Self::Credential
            | Self::UrlRefused
            | Self::SubPath => FailureKind::Permanent,
            Self::Timeout | Self::Network | Self::Unavailable | Self::Unclassified => {
                FailureKind::Transient
            }
        }
    }
}

/// A clone that did not happen, its sentence for the scan and the screen, and git's own words — the URL
/// in them masked — for the log.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct CloneFailure {
    pub kind: CloneFailureKind,
    pub message: String,
    pub stderr: String,
}

impl CloneFailure {
    #[must_use]
    pub fn new(kind: CloneFailureKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            stderr: String::new(),
        }
    }
}

/// One clone.
#[derive(Debug)]
pub struct CloneRequest<'a> {
    pub url: &'a str,
    pub branch: &'a str,
    pub into: &'a Path,
    pub key: Option<&'a Secret>,
    pub https: Option<&'a HttpsToken>,
    /// How long the forge may stay silent: the connection, and a transfer that makes no progress.
    pub timeout: Duration,
    pub host_keys: &'a HostKeyPolicy,
    pub without_key: WithoutKey,
}

impl CloneRequest<'_> {
    fn has_key(&self) -> bool {
        self.key
            .is_some_and(|key| !vectispire_kernel::text::java_strip(key.expose()).is_empty())
    }

    fn has_token(&self) -> bool {
        self.https.is_some_and(|https| {
            !vectispire_kernel::text::java_strip(https.token.expose()).is_empty()
        })
    }
}

/// A clone of one branch at depth 1, into `request.into`.
///
/// # Errors
/// See [`CloneFailure`]; its kind says whether another attempt could pass.
pub async fn clone(request: &CloneRequest<'_>) -> Result<(), CloneFailure> {
    let url = RepositoryUrl::parse(request.url).map_err(|refused| {
        CloneFailure::new(
            CloneFailureKind::UrlRefused,
            format!("Repository URL refused: {refused}"),
        )
    })?;
    // The literal was refused above; a name is only known to point there once resolved, and resolving is
    // this machine's business — the agent's network, not the control plane's.
    if resolves_to_link_local(url.host(), url.port()).await {
        return Err(CloneFailure::new(
            CloneFailureKind::UrlRefused,
            "Repository URL refused: its host resolves to a link-local or cloud metadata address, where the instance metadata lives.",
        ));
    }
    if request.has_token()
        && let Some(https) = request.https
        && (!repository_url::is_https(request.url)
            || !repository_url::has_host(request.url, &https.host))
    {
        // Refused before the network, with the reason: the forge would only say "authentication
        // required".
        return Err(CloneFailure::new(
            CloneFailureKind::Credential,
            format!(
                "The HTTPS token is issued for {} and is sent to no other host; {} names another.",
                https.host,
                redact_url(request.url)
            ),
        ));
    }
    // The key and the ssh settings live outside the workspace: the workspace's root is mounted into
    // every scanner.
    let private = Private::create()?;
    let key = if request.has_key() {
        Some(
            private
                .key(request.key.map(Secret::expose).unwrap_or_default())
                .await?,
        )
    } else {
        None
    };
    let command = git_command(request, &url, &private, key.as_deref())?;
    run(command, request, &url).await
}

/// The commit `HEAD` names in a fresh clone, as its full hexadecimal id — what the scan examined, recorded
/// in its evidence (decision 0049 §1).
///
/// **Read from the clone's files, not by running git in it**: a detached `HEAD` is the id itself, a branch
/// is `ref: refs/heads/…` and its id is in its loose file or in `packed-refs`. A reference that leaves
/// `refs/`, or anything that is not an object id, is not followed.
///
/// **`None` rather than a failure when it cannot be read.** The tree is on disk and the scanners can read
/// it; failing the scan for want of its commit id would trade every finding for one line of provenance.
/// Absent is what the evidence then says (decision 0007), never a guess or a branch name.
#[must_use]
pub fn head_commit(clone: &Path) -> Option<String> {
    let git = clone.join(".git");
    let read = |name: &str| -> Option<String> {
        let path = git.join(name);
        // Bounded, and never through a link: the directory is the clone's, written by git from the forge.
        let metadata = std::fs::symlink_metadata(&path).ok()?;
        if !metadata.is_file() || metadata.len() > 64 * 1024 * 1024 {
            return None;
        }
        std::fs::read_to_string(path).ok()
    };
    let head = read("HEAD")?;
    let head = head.trim();
    if vectispire_domain::scan_evidence::is_commit(head) {
        return Some(head.to_owned());
    }
    let reference = head.strip_prefix("ref: ")?.trim();
    let safe = reference.starts_with("refs/")
        && reference
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..");
    if !safe {
        return None;
    }
    if let Some(loose) = read(reference) {
        let id = loose.trim();
        return vectispire_domain::scan_evidence::is_commit(id).then(|| id.to_owned());
    }
    read("packed-refs")?.lines().find_map(|line| {
        let (id, name) = line.split_once(' ')?;
        (name.trim() == reference && vectispire_domain::scan_evidence::is_commit(id))
            .then(|| id.to_owned())
    })
}

/// The private directory a clone's key and its `HOME` live in, removed with the clone.
struct Private(PathBuf);

impl Private {
    fn create() -> Result<Self, CloneFailure> {
        private_directory(&std::env::temp_dir(), "vectispire-clone-")
            .map(Self)
            .map_err(|e| {
                CloneFailure::new(
                    CloneFailureKind::Unclassified,
                    format!("The clone's private directory could not be created: {e}"),
                )
            })
    }

    /// The key written 0600 — its last line terminated, which ssh requires and a copy out of a browser
    /// loses — and **read before anything reaches the network**: an unreadable key would otherwise look
    /// like one the forge refused, and send the operator to the provider's settings.
    async fn key(&self, material: &str) -> Result<PathBuf, CloneFailure> {
        let path = self.0.join("deployment-key");
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let written = options.open(&path).and_then(|mut file| {
            use std::io::Write;
            file.write_all(material.as_bytes())?;
            if !material.ends_with('\n') {
                file.write_all(b"\n")?;
            }
            Ok(())
        });
        let unreadable = |why: &str| {
            CloneFailure::new(
                CloneFailureKind::Credential,
                format!("The deployment key attached to this repository could not be read: {why}"),
            )
        };
        written.map_err(|e| unreadable(&e.to_string()))?;
        let checked = tokio::process::Command::new("ssh-keygen")
            .args(["-y", "-P", "", "-f"])
            .arg(&path)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|e| {
                CloneFailure::new(
                    CloneFailureKind::Unclassified,
                    format!("The deployment key could not be checked: ssh-keygen could not be run on this agent ({e})."),
                )
            })?;
        if !checked.status.success() {
            return Err(unreadable(
                "no key recognized in it, or one protected by a passphrase. Expected an OpenSSH or PEM private key.",
            ));
        }
        Ok(path)
    }
}

impl Drop for Private {
    fn drop(&mut self) {
        remove_tree(&self.0);
    }
}

/// Whether the host is, or resolves to, a link-local or metadata address. A name that does not resolve
/// is not refused here: the clone then fails on it, as a network failure.
async fn resolves_to_link_local(host: &str, port: u32) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if vectispire_domain::net::is_link_local_literal(bare) {
        return true;
    }
    let port = u16::try_from(port).unwrap_or(0);
    tokio::net::lookup_host((bare, port))
        .await
        .is_ok_and(|mut addresses| {
            addresses.any(|address| {
                vectispire_domain::net::is_link_local(address.ip())
                    || vectispire_domain::net::is_metadata(address.ip())
            })
        })
}

/// `'…'`, a single quote written `'\''`: for the paths of this process's own files in `GIT_SSH_COMMAND`,
/// which git hands to a shell. Nothing of the repository is ever written into it.
fn shell_quoted(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', r"'\''"))
}

/// Makes sure a known-hosts file exists, whoever gets there first.
fn prepare_known_hosts(known_hosts: &Path) -> Result<(), CloneFailure> {
    let prepared = known_hosts
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(known_hosts)
            {
                Ok(_) => Ok(()),
                Err(present) if present.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
                Err(other) => Err(other),
            }
        });
    prepared.map_err(|e| {
        CloneFailure::new(
            CloneFailureKind::Unclassified,
            format!("The known-hosts file could not be prepared: {e}"),
        )
    })
}

/// Whether a known-hosts file is the operator's pin — matched against, never added to. Read from the
/// file's own bits as well as from an attempt to open it for writing: root opens a `r--r--r--` file all
/// the same, and would learn into the operator's pin.
#[must_use]
pub fn is_pinned(known_hosts: &Path) -> bool {
    if std::fs::OpenOptions::new()
        .append(true)
        .open(known_hosts)
        .is_err()
    {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(known_hosts).is_ok_and(|m| m.permissions().mode() & 0o200 == 0)
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn git_command(
    request: &CloneRequest<'_>,
    url: &RepositoryUrl,
    private: &Private,
    key: Option<&Path>,
) -> Result<tokio::process::Command, CloneFailure> {
    let host_ssh = key.is_none() && request.without_key == WithoutKey::HostSsh;
    let seconds = request.timeout.as_secs().max(1);
    let mut ssh = vec![
        "ssh".to_owned(),
        "-o BatchMode=yes".to_owned(),
        "-o PreferredAuthentications=publickey".to_owned(),
        format!("-o ConnectTimeout={seconds}"),
        "-o ServerAliveInterval=30".to_owned(),
        format!("-o ServerAliveCountMax={}", (seconds / 30).max(1)),
    ];
    if !host_ssh {
        // **With a key, or none at all, nothing of the host is used**: no ssh configuration (a
        // `HostName` there would send the clone where the URL checks never looked), no agent, no
        // identity but the one this repository was given.
        ssh.splice(1..1, ["-F /dev/null".to_owned()]);
        ssh.push("-o IdentitiesOnly=yes".to_owned());
        ssh.push("-o IdentityAgent=none".to_owned());
        ssh.push(match key {
            Some(key) => format!("-o IdentityFile={}", shell_quoted(key)),
            None => "-o IdentityFile=none".to_owned(),
        });
        match request.host_keys {
            HostKeyPolicy::TrustEveryHost => {
                ssh.push("-o StrictHostKeyChecking=no".to_owned());
                ssh.push("-o UserKnownHostsFile=/dev/null".to_owned());
            }
            HostKeyPolicy::AcceptNew(known_hosts) => {
                prepare_known_hosts(known_hosts)?;
                let checking = if is_pinned(known_hosts) {
                    "yes"
                } else {
                    "accept-new"
                };
                ssh.push(format!("-o StrictHostKeyChecking={checking}"));
                ssh.push(format!(
                    "-o UserKnownHostsFile={}",
                    shell_quoted(known_hosts)
                ));
                ssh.push("-o GlobalKnownHostsFile=/dev/null".to_owned());
                ssh.push("-o HashKnownHosts=no".to_owned());
            }
        }
    }

    let mut command = tokio::process::Command::new("git");
    command
        .args([
            "-c",
            "protocol.allow=never",
            "-c",
            "protocol.https.allow=always",
            "-c",
            "protocol.ssh.allow=always",
            // `git://` reaches git only to loopback: the URL's check above refuses it to any other host
            // (`UrlRefusal::CleartextGit`), as nothing would prove the tree is the forge's. `file`, `ext`
            // and the rest stay refused by git itself.
            "-c",
            "protocol.git.allow=always",
            "-c",
            "http.followRedirects=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.protectNTFS=true",
            "-c",
            "core.protectHFS=true",
            "-c",
            "credential.helper=",
            "-c",
            "http.lowSpeedLimit=1",
        ])
        .arg("-c")
        .arg(format!("http.lowSpeedTime={seconds}"))
        .args([
            "clone",
            "--quiet",
            "--depth=1",
            "--single-branch",
            "--no-tags",
            "--no-recurse-submodules",
            "--template=",
        ])
        .arg(format!("--branch={}", request.branch))
        .arg("--")
        .arg(url.as_str())
        .arg(request.into)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for passed in [
        "PATH",
        "TMPDIR",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "NO_PROXY",
        "no_proxy",
    ] {
        if let Some(value) = std::env::var_os(passed) {
            command.env(passed, value);
        }
    }
    command
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_SSH_VARIANT", "ssh")
        .env("GIT_SSH_COMMAND", ssh.join(" "));
    if host_ssh {
        // The host's configuration whole — identities, `config`, agent and `known_hosts`.
        for passed in ["HOME", "SSH_AUTH_SOCK"] {
            if let Some(value) = std::env::var_os(passed) {
                command.env(passed, value);
            }
        }
    } else {
        command.env("HOME", &private.0);
    }
    // **Through the environment, not a credential helper reading a pipe.** The variable is git's for its
    // lifetime, readable by this user and root only (`/proc/<pid>/environ` is 0400 and ptrace-checked) —
    // the same who could read a helper's pipe or a file in the 0700 key directory — and a file would
    // outlive a SIGKILL on disk. A helper answers only after a 401, which costs a round trip and changes
    // nothing of who may read the token; `env_clear` keeps `GIT_TRACE` from logging the header.
    if request.has_token()
        && let Some(https) = request.https
    {
        let user = https
            .username
            .as_deref()
            .filter(|user| !vectispire_kernel::text::java_strip(user).is_empty())
            .unwrap_or(TOKEN_USER);
        let basic = base64::engine::general_purpose::STANDARD
            .encode(format!("{user}:{}", https.token.expose()));
        // Scoped to the token's own host and port: git sends the header to no other URL.
        command
            .env("GIT_CONFIG_COUNT", "1")
            .env(
                "GIT_CONFIG_KEY_0",
                format!("http.https://{}:{}/.extraHeader", url.host(), url.port()),
            )
            .env(
                "GIT_CONFIG_VALUE_0",
                format!("Authorization: Basic {basic}"),
            );
    }
    Ok(command)
}

/// A clone that makes no progress for the timeout is stopped by git itself; this is the bound on one
/// that makes some, forever.
const WALL_CLOCK_FACTOR: u32 = 6;

async fn run(
    mut command: tokio::process::Command,
    request: &CloneRequest<'_>,
    url: &RepositoryUrl,
) -> Result<(), CloneFailure> {
    let redacted = url.redacted().into_owned();
    let child = command.spawn().map_err(|e| {
        CloneFailure::new(
            CloneFailureKind::Unclassified,
            format!("The clone of {redacted} failed: git could not be run on this agent ({e})."),
        )
    })?;
    let output = tokio::time::timeout(
        request.timeout * WALL_CLOCK_FACTOR,
        child.wait_with_output(),
    )
    .await
    .map_err(|_| {
        CloneFailure::new(
            CloneFailureKind::Timeout,
            format!(
                "The clone of {redacted} timed out. Is the repository reachable from this machine?"
            ),
        )
    })?
    .map_err(|e| {
        CloneFailure::new(
            CloneFailureKind::Unclassified,
            format!("The clone of {redacted} failed: {e}"),
        )
    })?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).replace(url.as_str(), &redacted);
    let kind = diagnose(&stderr, request.branch, request.url);
    Err(CloneFailure {
        kind,
        message: sentence(request, kind, &redacted, &stderr),
        stderr,
    })
}

/// The kind of a failed clone, from what git, curl and ssh print under `LC_ALL=C`.
#[must_use]
pub fn diagnose(stderr: &str, branch: &str, url: &str) -> CloneFailureKind {
    let has = |needle: &str| stderr.contains(needle);
    if has("Host key verification failed")
        || has("REMOTE HOST IDENTIFICATION HAS CHANGED")
        || has("host key is known for")
    {
        return CloneFailureKind::HostKey;
    }
    if has(&format!("Remote branch {branch} not found")) {
        return CloneFailureKind::BranchAbsent;
    }
    if let Some(status) = http_status(stderr) {
        return match status {
            300..=399 => CloneFailureKind::UrlRefused,
            401 | 403 => CloneFailureKind::Authentication,
            404 | 410 => CloneFailureKind::NotFound,
            429 | 500..=599 => CloneFailureKind::Unavailable,
            _ => CloneFailureKind::Unclassified,
        };
    }
    if has("Permission denied (publickey")
        || has("Authentication failed for")
        || has("could not read Username")
        || has("could not read Password")
        || has("HTTP Basic: Access denied")
    {
        return CloneFailureKind::Authentication;
    }
    if has("Repository not found")
        || has("does not appear to be a git repository")
        // git daemon's refusal of a path it does not serve — on its own transport only: over SSH or
        // HTTPS an error line is whatever the forge chose to say.
        || (url.starts_with("git://") && has("access denied or repository not exported"))
        || (has("repository '") && has("' not found"))
    {
        return CloneFailureKind::NotFound;
    }
    if has("timed out") || has("Operation too slow") || has("Timeout, server") {
        return CloneFailureKind::Timeout;
    }
    if has("Could not resolve host")
        || has("Could not resolve hostname")
        || has("unable to look up")
        || has("Connection refused")
        || has("No route to host")
        || has("Network is unreachable")
        || has("Connection reset")
        || has("Couldn't connect to server")
        || has("unable to connect to")
        || has("Connection closed by")
    {
        return CloneFailureKind::Network;
    }
    CloneFailureKind::Unclassified
}

/// `The requested URL returned error: 403`.
fn http_status(stderr: &str) -> Option<u16> {
    let marker = "The requested URL returned error: ";
    let at = stderr.find(marker)? + marker.len();
    stderr[at..].get(..3)?.parse().ok()
}

/// The sentence a kind is told with — Java's `GitClone.sentence`, word for word: git's raw message is
/// correct and unusable, and the error lands in an agent's log hours after the action that caused it.
fn sentence(request: &CloneRequest<'_>, kind: CloneFailureKind, url: &str, stderr: &str) -> String {
    match kind {
        CloneFailureKind::BranchAbsent => {
            format!("Branch \"{}\" does not exist on {url}.", request.branch)
        }
        CloneFailureKind::NotFound => format!("{url} could not be found."),
        CloneFailureKind::Authentication if request.has_token() => format!(
            "Authentication refused by {url}. Is the HTTPS token still valid, and allowed to read this repository?"
        ),
        CloneFailureKind::Authentication if request.has_key() => format!(
            "Authentication refused by {url}. Is the deployment key attached to it declared with the provider?"
        ),
        CloneFailureKind::Authentication => format!(
            "{url} requires authentication. Attach {} to this repository.",
            if repository_url::is_https(request.url) {
                "an HTTPS token"
            } else {
                "an SSH key"
            }
        ),
        CloneFailureKind::HostKey
            if !request.has_key() && request.without_key == WithoutKey::HostSsh =>
        {
            format!(
                "The host key of {url} was refused by this machine's own known_hosts: the host is not listed there, or its key has changed. Check it is the right server, then add its key."
            )
        }
        CloneFailureKind::HostKey => match request.host_keys {
            HostKeyPolicy::AcceptNew(known_hosts) if is_pinned(known_hosts) => format!(
                "The host key of {url} is not the one listed in {}, or the host is not listed there: that file is read-only, so it is matched against and never added to.",
                known_hosts.display()
            ),
            _ => format!(
                "The host key of {url} has changed since the last clone. Check it is the same server before running again."
            ),
        },
        CloneFailureKind::Timeout => {
            format!("The clone of {url} timed out. Is the repository reachable from this machine?")
        }
        CloneFailureKind::Network => format!(
            "The clone of {url} could not reach its host. Is the repository reachable from this machine?"
        ),
        CloneFailureKind::Unavailable => format!(
            "The forge answered the clone of {url} with an error of its own; the next attempt may succeed."
        ),
        CloneFailureKind::UrlRefused => format!(
            "The repository at {} answered with a redirect ({}). A clone follows no redirect, because the host it would reach was never checked: use the address the forge redirects to as the repository URL.",
            repository_url::host(request.url).unwrap_or_default(),
            http_status(stderr).unwrap_or_default()
        ),
        CloneFailureKind::Credential
        | CloneFailureKind::SubPath
        | CloneFailureKind::Unclassified => {
            format!("The clone of {url} failed.")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failure_is_told_by_what_git_prints() {
        let kind = |stderr: &str| diagnose(stderr, "main", "https://git.example/a.git");
        assert_eq!(
            kind("fatal: Remote branch main not found in upstream origin"),
            CloneFailureKind::BranchAbsent
        );
        assert_eq!(
            kind("fatal: unable to access 'x': The requested URL returned error: 403"),
            CloneFailureKind::Authentication
        );
        assert_eq!(
            kind("fatal: unable to access 'x': The requested URL returned error: 503"),
            CloneFailureKind::Unavailable
        );
        assert_eq!(
            kind("fatal: unable to access 'x': The requested URL returned error: 301"),
            CloneFailureKind::UrlRefused
        );
        assert_eq!(
            kind("fatal: could not read Username for 'https://x': terminal prompts disabled"),
            CloneFailureKind::Authentication
        );
        assert_eq!(
            kind("git@x: Permission denied (publickey)."),
            CloneFailureKind::Authentication
        );
        assert_eq!(
            kind("remote: Repository not found.\nfatal: repository 'https://x/' not found"),
            CloneFailureKind::NotFound
        );
        assert_eq!(
            kind("Host key verification failed."),
            CloneFailureKind::HostKey
        );
        assert_eq!(
            kind("fatal: unable to access 'x': Could not resolve host: x"),
            CloneFailureKind::Network
        );
        assert_eq!(
            kind("ssh: connect to host x port 22: Operation timed out"),
            CloneFailureKind::Timeout
        );
        assert_eq!(kind("something new"), CloneFailureKind::Unclassified);
        assert_eq!(
            diagnose(
                "fatal: remote error: access denied or repository not exported: /a.git",
                "main",
                "git://h/a.git"
            ),
            CloneFailureKind::NotFound
        );
        assert_eq!(
            diagnose(
                "fatal: remote error: access denied or repository not exported: /a.git",
                "main",
                "ssh://h/a.git"
            ),
            CloneFailureKind::Unclassified,
            "an error line over SSH is whatever the forge chose to say"
        );
        assert_eq!(
            CloneFailureKind::Unclassified.failure_kind(),
            FailureKind::Transient
        );
        assert_eq!(
            CloneFailureKind::HostKey.failure_kind(),
            FailureKind::Permanent
        );
    }

    #[tokio::test]
    async fn a_url_and_a_token_are_refused_before_the_network() {
        let policy = HostKeyPolicy::TrustEveryHost;
        let into = std::env::temp_dir().join("vectispire-never-cloned");
        let request = |url: &'static str, https: Option<&'static HttpsToken>| CloneRequest {
            url,
            branch: "main",
            into: &into,
            key: None,
            https,
            timeout: Duration::from_secs(5),
            host_keys: &policy,
            without_key: WithoutKey::None,
        };
        let refused = clone(&request("file:///etc", None))
            .await
            .expect_err("refused");
        assert_eq!(refused.kind, CloneFailureKind::UrlRefused);
        assert!(
            refused
                .message
                .starts_with("Repository URL refused: Scheme \"file\""),
            "{}",
            refused.message
        );
        let metadata = clone(&request("https://169.254.169.254/x.git", None))
            .await
            .expect_err("refused");
        assert_eq!(metadata.kind, CloneFailureKind::UrlRefused);
        static TOKEN: std::sync::LazyLock<HttpsToken> = std::sync::LazyLock::new(|| HttpsToken {
            host: "git.example".to_owned(),
            username: None,
            token: Secret::new("glpat-secret".to_owned()),
        });
        let elsewhere = clone(&request("https://other.example/a.git", Some(&TOKEN)))
            .await
            .expect_err("refused");
        assert_eq!(elsewhere.kind, CloneFailureKind::Credential);
        assert_eq!(
            elsewhere.message,
            "The HTTPS token is issued for git.example and is sent to no other host; https://other.example/a.git names another."
        );
        assert!(!into.exists());
    }

    #[test]
    fn a_path_is_quoted_for_the_shell_git_hands_it_to() {
        assert_eq!(
            shell_quoted(Path::new("/tmp/it's here")),
            r"'/tmp/it'\''s here'"
        );
    }
}
