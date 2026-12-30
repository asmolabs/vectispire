//! One scan's evidence, recorded around every scanner run — Java's `EvidenceRecorder` (decision 0049 §1).
//!
//! **A backend in front of the scan's backend**, made for one scan and handed to its scanners: it sees every
//! run they start — the request, the clock around it, the result or the failure — without a scanner having
//! to report anything. A run is recorded when its request names its tool ([`ContainerRun::recorded_as`]);
//! the plugins, the signature check and the matcher's database download name none, and leave no record.
//!
//! **It never fails a scan.** Recording is bookkeeping beside the analysis: whatever goes wrong here leaves
//! the record with a reason, and the scanner's result or failure goes on exactly as it would have.
//!
//! **What leaves is redacted here, on the executor** (`vectispire_domain::scan_evidence::redaction`), before
//! the output is hashed and compressed: Gitleaks' report reduced to the fields that locate a finding,
//! Semgrep's without the source it quotes, Checkov's without its code blocks.

use crate::container::{
    Access, ContainerResult, ContainerRun, Containers, DATABASE_CACHE_MOUNT, Network,
    REGISTRY_LOGIN_MOUNT, RegistryAccess, RunAs, StepFailure,
};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use vectispire_domain::scan_evidence::{EvidenceTool, Kept, ScanEvidence, ToolRun, keep};
use vectispire_kernel::instant::Instant;

/// A scan's recorder, in front of `inner`.
#[derive(Debug)]
pub struct Recorder<'a, C> {
    inner: &'a C,
    /// The compressed size past which an output is not kept (`VECTISPIRE_EVIDENCE_RAW_MAX_BYTES`).
    cap: u64,
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    /// Details known before a tool's next run starts — the configuration placed for it.
    pending: BTreeMap<EvidenceTool, Map<String, Value>>,
    runs: Vec<Run>,
    scanned_commit: Option<String>,
    image_digest: Option<String>,
}

/// One run as it is being recorded; its output may arrive after it — Gitleaks writes a file.
#[derive(Debug)]
struct Run {
    tool: EvidenceTool,
    image_ref: String,
    started_at: Instant,
    ended_at: Instant,
    exit_code: Option<i32>,
    image_digest: Option<String>,
    tool_version: Option<String>,
    details: Map<String, Value>,
    kept: Option<Kept>,
}

impl<'a, C: Containers> Recorder<'a, C> {
    #[must_use]
    pub fn new(inner: &'a C, cap: u64) -> Self {
        Self {
            inner,
            cap,
            state: Mutex::new(State::default()),
        }
    }

    /// The state, whatever a panic elsewhere left it as: the recorder is bookkeeping, and a poisoned lock
    /// must not fail a scan.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The commit the clone checked out — `None` when it could not say.
    pub fn scanned_commit(&self, commit: Option<String>) {
        self.state().scanned_commit = commit;
    }

    /// A detail of what `tool`'s next run depends on, known before it starts. Kept only if the tool runs: a
    /// step that did not run has no record (decision 0007).
    pub fn detail(&self, tool: EvidenceTool, name: &str, value: impl Into<Value>) {
        self.state()
            .pending
            .entry(tool)
            .or_default()
            .insert(name.to_owned(), value.into());
    }

    /// The evidence recorded so far — the scan's, once its steps are done. A Gitleaks run without a report
    /// read back says so rather than claiming an output it never had.
    pub fn evidence(&self) -> ScanEvidence {
        let state = self.state();
        ScanEvidence {
            scanned_commit: state.scanned_commit.clone(),
            image_digest: state.image_digest.clone(),
            tools: state.runs.iter().map(record).collect(),
        }
    }

    fn keep_into(&self, run: &mut Run, output: &str) {
        let kept = keep(run.tool, output, self.cap);
        if !kept.removed.is_empty() {
            run.details.insert(
                "redactedFields".to_owned(),
                kept.removed.iter().cloned().map(Value::String).collect(),
            );
        }
        run.kept = Some(kept);
    }
}

fn record(run: &Run) -> ToolRun {
    let kept = run.kept.clone().unwrap_or_else(|| {
        Kept::absent(if run.exit_code.is_none() {
            "The run did not complete; no output was read."
        } else {
            "No report was read back from the run."
        })
    });
    ToolRun {
        tool: run.tool.wire_name().to_owned(),
        image_ref: run.image_ref.clone(),
        image_digest: run.image_digest.clone(),
        tool_version: run.tool_version.clone(),
        started_at: run.started_at,
        ended_at: run.ended_at,
        exit_code: run.exit_code,
        details: run.details.clone(),
        raw: kept.gzip,
        raw_sha256: kept.sha256,
        raw_bytes: kept.bytes,
        raw_absent_reason: kept.absent_reason,
    }
}

impl<C: Containers> Containers for Recorder<'_, C> {
    fn output_bytes(&self) -> u64 {
        self.inner.output_bytes()
    }

    fn scanner_timeout(&self) -> Duration {
        self.inner.scanner_timeout()
    }

    async fn why_unavailable(&self) -> Option<String> {
        self.inner.why_unavailable().await
    }

    fn exports_images(&self) -> bool {
        self.inner.exports_images()
    }

    fn runtime_name(&self) -> &'static str {
        self.inner.runtime_name()
    }

    async fn export_image(
        &self,
        reference: &str,
        platform: Option<&str>,
        destination: &Path,
    ) -> Result<Option<String>, StepFailure> {
        let digest = self
            .inner
            .export_image(reference, platform, destination)
            .await?;
        self.state().image_digest = digest
            .clone()
            .filter(|d| vectispire_domain::scan_evidence::is_registry_digest(d));
        Ok(digest)
    }

    async fn run(&self, request: ContainerRun) -> Result<ContainerResult, StepFailure> {
        let Some(tool) = request.evidence else {
            return self.inner.run(request).await;
        };
        let image_ref = request.image.clone();
        let (command_tokens, command_line) = recorded_command(self.inner.runtime_name(), &request);
        let database = request
            .mounts
            .iter()
            .find(|mount| mount.target == DATABASE_CACHE_MOUNT)
            .and_then(|mount| mount.source.file_name())
            .map(|name| name.to_string_lossy().into_owned());
        let started_at = Instant::now();
        let outcome = self.inner.run(request).await;
        let mut details = self.state().pending.remove(&tool).unwrap_or_default();
        details.insert(
            "command".to_owned(),
            Value::Array(command_tokens.into_iter().map(Value::String).collect()),
        );
        details.insert("commandLine".to_owned(), Value::String(command_line));
        let mut run = Run {
            tool,
            image_ref,
            started_at,
            ended_at: Instant::now(),
            exit_code: None,
            image_digest: None,
            tool_version: None,
            details,
            kept: None,
        };
        // Stopped before it exited — a timeout, a kill, an image that could not be fetched: the record keeps
        // when, and that it has no exit code; the failure is the step's to report, unchanged.
        if let Ok(result) = &outcome {
            self.describe(&mut run, result, database);
        }
        self.state().runs.push(run);
        outcome
    }

    fn registry_access_for(&self, reference: &str) -> RegistryAccess {
        self.inner.registry_access_for(reference)
    }

    /// Gitleaks' report, as read back: redacted at once, attached to its last run.
    fn report_read(&self, tool: EvidenceTool, content: &str) {
        let mut state = self.state();
        if let Some(run) = state.runs.iter_mut().rev().find(|run| run.tool == tool) {
            self.keep_into(run, content);
        }
    }
}

impl<C: Containers> Recorder<'_, C> {
    fn describe(&self, run: &mut Run, result: &ContainerResult, database: Option<String>) {
        run.exit_code = Some(i32::try_from(result.exit_code).unwrap_or(i32::MAX));
        run.image_digest = result
            .image
            .as_ref()
            .and_then(|image| image.digest.clone())
            .filter(|d| vectispire_domain::scan_evidence::is_registry_digest(d));
        let top = match run.tool {
            EvidenceTool::Syft | EvidenceTool::Grype | EvidenceTool::Semgrep => {
                top_level(&result.stdout)
            }
            EvidenceTool::Checkov | EvidenceTool::Gitleaks => None,
        };
        let printed = match run.tool {
            EvidenceTool::Syft | EvidenceTool::Grype => top
                .as_ref()
                .and_then(|document| text(document.pointer("/descriptor/version"))),
            EvidenceTool::Semgrep => top
                .as_ref()
                .and_then(|document| text(document.get("version"))),
            EvidenceTool::Checkov => checkov_version(&result.stdout),
            EvidenceTool::Gitleaks => None,
        };
        run.tool_version = printed.or_else(|| {
            result
                .image
                .as_ref()
                .and_then(|image| image.label_version.clone())
        });
        if run.tool == EvidenceTool::Grype {
            // The database as the matcher itself describes it — built, schema and checksum, whatever shape
            // its version writes — and the generation this executor mounted, which names it on the host.
            if let Some(described) = top
                .as_ref()
                .and_then(|document| document.pointer("/descriptor/db"))
                .filter(|db| !db.is_null())
            {
                run.details.insert("database".to_owned(), described.clone());
            }
            if let Some(generation) = database {
                run.details
                    .insert("databaseGeneration".to_owned(), Value::String(generation));
            }
        }
        // Gitleaks writes its report to a file, read back by the scanner and handed here.
        if run.tool != EvidenceTool::Gitleaks {
            self.keep_into(run, &result.stdout);
        }
    }
}

/// The report's `version` and `descriptor` members, or `None` for an output that is not one JSON object.
/// The cataloguer's report is the SBOM, routinely tens of megabytes, already read once by its scanner;
/// what is kept here is two members of it.
fn top_level(stdout: &str) -> Option<Value> {
    let document = crate::container::first_json_value(vectispire_kernel::text::java_strip(stdout))?;
    let object = document.as_object()?;
    let mut kept = Map::new();
    for name in ["version", "descriptor"] {
        if let Some(value) = object.get(name) {
            kept.insert(name.to_owned(), value.clone());
        }
    }
    Some(Value::Object(kept))
}

/// Checkov's version: in each report's summary, or at the top of the bare summary it prints for nothing.
fn checkov_version(stdout: &str) -> Option<String> {
    let report = crate::container::first_json_value(vectispire_kernel::text::java_strip(stdout))?;
    let first = match report {
        Value::Array(reports) => reports.into_iter().next()?,
        other => other,
    };
    text(first.pointer("/summary/checkov_version")).or_else(|| text(first.get("checkov_version")))
}

fn text(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .filter(|text| !text.trim().is_empty())
        .map(str::to_owned)
}

/// SHA-256 of a directory tree as placed — Java's `EvidenceRecorder.treeDigest`: for each regular file, in
/// the order of its path relative to `root` with `/` separators, the line `<path>\0<sha256 of its
/// content>\n`; then the digest of those lines, and how many files went into it. Links are not followed —
/// the placement copies files, and a link would be something else's content.
///
/// A rule set's identity as the analyser read it, which the task's own `rulesHash` cannot be: it names the
/// uploaded set, not the bundled rules beside it nor what the operator's directory held that day. `None`
/// when there is no such directory, or it cannot be read.
#[must_use]
pub fn tree_digest(root: &Path) -> Option<(String, usize)> {
    fn walk(
        root: &Path,
        directory: &Path,
        files: &mut Vec<(String, std::path::PathBuf)>,
    ) -> Option<()> {
        for entry in std::fs::read_dir(directory).ok()? {
            let entry = entry.ok()?;
            let kind = entry.file_type().ok()?;
            let path = entry.path();
            if kind.is_dir() {
                walk(root, &path, files)?;
            } else if kind.is_file() {
                let relative = path.strip_prefix(root).ok()?;
                let name = relative
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/");
                files.push((name, path));
            }
        }
        Some(())
    }
    if !std::fs::symlink_metadata(root).ok()?.is_dir() {
        return None;
    }
    let mut files = Vec::new();
    walk(root, root, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut lines = String::new();
    for (name, path) in &files {
        let content = std::fs::read(path).ok()?;
        lines.push_str(name);
        lines.push('\0');
        lines.push_str(&vectispire_kernel::digest::sha256_hex(&content));
        lines.push('\n');
    }
    Some((
        vectispire_kernel::digest::sha256_hex(lines.as_bytes()),
        files.len(),
    ))
}

/// Maximum rendered length kept for one recorded command line so hostile arguments cannot bloat evidence.
const MAX_COMMAND_LINE_CHARS: usize = 2048;

/// Maximum tokens kept in `details["command"]` so huge argument vectors cannot bloat scan evidence.
const MAX_COMMAND_TOKENS: usize = 64;

/// Builds the sanitized command tokens and shell-quoted command line recorded for auditors.
///
/// Never records host temporary credential paths (`REGISTRY_LOGIN_MOUNT` is replaced with `<registry-auth>`)
/// and scrubs secret-looking flags (long and short forms), `-e KEY=VAL` / `--env=KEY=VAL` / `-eKEY=VAL`,
/// `entrypoint` arguments, URL userinfo and sensitive query parameters, plus control/ANSI/bidi sequences.
#[must_use]
pub fn recorded_command(runtime: &str, request: &ContainerRun) -> (Vec<String>, String) {
    let mut tokens: Vec<String> = match runtime {
        "docker" => vec![
            "docker",
            "run",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--network",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
        "kubernetes" => vec!["kubernetes-pod".to_owned(), "--network".to_owned()],
        _ => vec!["container-run".to_owned(), "--network".to_owned()],
    };
    tokens.push(
        match request.network {
            Network::None => "none",
            Network::Bridge => "bridge",
        }
        .to_owned(),
    );
    if let RunAs::User(user) = &request.run_as {
        tokens.push("--user".to_owned());
        tokens.push(vectispire_domain::scan_evidence::sanitize_audit_text(user));
    }
    if let Some(entrypoint) = &request.entrypoint
        && !entrypoint.is_empty()
    {
        tokens.push("--entrypoint".to_owned());
        tokens.push(scrub_command_args(entrypoint).join(" "));
    }
    for mount in &request.mounts {
        let source = if mount.target == REGISTRY_LOGIN_MOUNT {
            "<registry-auth>".to_owned()
        } else {
            mount.source.file_name().map_or_else(
                || "<mount>".to_owned(),
                |name| name.to_string_lossy().into_owned(),
            )
        };
        let mode = match mount.access {
            Access::ReadOnly => "ro",
            Access::Writable { .. } => "rw",
        };
        tokens.push("-v".to_owned());
        tokens.push(vectispire_domain::scan_evidence::sanitize_audit_text(
            &format!("{source}:{}:{mode}", mount.target),
        ));
    }
    tokens.push(vectispire_domain::scan_evidence::scrub_command_urls(
        &vectispire_domain::scan_evidence::sanitize_audit_text(&request.image),
    ));
    tokens.extend(scrub_command_args(&request.command));
    if tokens.len() > MAX_COMMAND_TOKENS {
        tokens.truncate(MAX_COMMAND_TOKENS - 1);
        tokens.push("…".to_owned());
    }
    let line = join_within_chars(&tokens, MAX_COMMAND_LINE_CHARS);
    (tokens, line)
}

/// Joins shell-quoted tokens without exceeding `max_chars` and without splitting a quoted token in half.
fn join_within_chars(tokens: &[String], max_chars: usize) -> String {
    let mut out = String::new();
    for token in tokens {
        let quoted = shell_quote(token);
        let sep = if out.is_empty() { 0 } else { 1 };
        let needed = out.chars().count() + sep + quoted.chars().count();
        if needed <= max_chars {
            if sep == 1 {
                out.push(' ');
            }
            out.push_str(&quoted);
            continue;
        }
        // Leave room for trailing ` …` (or standalone `…` if the first token alone overflows).
        if out.is_empty() {
            return "…".to_owned();
        }
        if out.chars().count() + 2 <= max_chars {
            out.push_str(" …");
            return out;
        }
        out.pop();
        out.push('…');
        return out;
    }
    out
}

fn scrub_command_args(args: &[String]) -> Vec<String> {
    let mut scrubbed = Vec::with_capacity(args.len());
    let mut redact_next = false;
    let mut env_next = false;
    for raw in args {
        let arg = vectispire_domain::scan_evidence::sanitize_audit_text(raw);
        if redact_next {
            scrubbed.push("***".to_owned());
            redact_next = false;
            continue;
        }
        if env_next {
            scrubbed.push(redact_env_assignment(&arg));
            env_next = false;
            continue;
        }
        if matches!(arg.as_str(), "-e" | "--env") {
            scrubbed.push(arg);
            env_next = true;
            continue;
        }
        if let Some(rest) = arg.strip_prefix("--env=") {
            scrubbed.push(format!("--env={}", redact_env_assignment(rest)));
            continue;
        }
        if let Some(rest) = arg.strip_prefix("-e")
            && !rest.is_empty()
            && rest.contains('=')
        {
            scrubbed.push(format!("-e{}", redact_env_assignment(rest)));
            continue;
        }
        if let Some((flag, _)) = arg.split_once('=')
            && vectispire_domain::scan_evidence::is_sensitive_command_flag(flag)
        {
            scrubbed.push(format!("{flag}=***"));
            continue;
        }
        if vectispire_domain::scan_evidence::is_sensitive_command_flag(&arg) {
            scrubbed.push(arg);
            redact_next = true;
            continue;
        }
        if matches!(arg.get(..2), Some("-H" | "-u" | "-p")) && arg.len() > 2 {
            scrubbed.push(format!("{}***", &arg[..2]));
            continue;
        }
        scrubbed.push(vectispire_domain::scan_evidence::scrub_command_urls(&arg));
    }
    scrubbed
}

fn redact_env_assignment(value: &str) -> String {
    match value.split_once('=') {
        Some((key, _)) => format!("{key}=***"),
        None => value.to_owned(),
    }
}

fn shell_quote(token: &str) -> String {
    if !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./:=@+,".contains(&b))
    {
        return token.to_owned();
    }
    format!("'{}'", token.replace('\'', "'\"'\"'"))
}

/// SHA-256 of one regular file's content, or `None` when there is none.
#[must_use]
pub fn file_digest(file: &Path) -> Option<String> {
    if !std::fs::symlink_metadata(file).ok()?.is_file() {
        return None;
    }
    std::fs::read(file)
        .ok()
        .map(|content| vectispire_kernel::digest::sha256_hex(&content))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::Mount;

    #[test]
    fn recorded_command_formats_docker_flags_and_redacts_secrets() {
        let request = ContainerRun::of(
            "anchore/grype@sha256:0123456789abcdef",
            vec![
                "dir:/src".to_owned(),
                "-o".to_owned(),
                "json".to_owned(),
                "--api-token".to_owned(),
                "super-secret-value".to_owned(),
                "--password=pw".to_owned(),
                "-e".to_owned(),
                "REGISTRY_TOKEN=tok".to_owned(),
                "--env=API_KEY=inline-env".to_owned(),
                "-eSHORT_ENV=short-tok".to_owned(),
                "-H".to_owned(),
                "Authorization: Bearer hdr-tok".to_owned(),
                "-u".to_owned(),
                "alice:pass".to_owned(),
                "https://alice:hunter2@git.example.com/org/repo.git?token=qtok&ref=main".to_owned(),
                "https://a:b@one.example https://c:d@two.example".to_owned(),
                "pattern with spaces".to_owned(),
            ],
            vec![
                Mount::read_only("/tmp/run-999/workspace", "/src"),
                Mount::read_only("/tmp/run-999/docker-cfg", REGISTRY_LOGIN_MOUNT),
            ],
            "grype",
        )
        .running_as(RunAs::User("1000:1000".to_owned()))
        .with_entrypoint(&["/bin/tool", "--secret=entry-sec"]);

        let (tokens, line) = recorded_command("docker", &request);
        assert_eq!(tokens[0], "docker");
        assert!(line.starts_with(
            "docker run --read-only --cap-drop=ALL --security-opt=no-new-privileges --network none --user 1000:1000"
        ));
        assert!(line.contains("-v workspace:/src:ro"));
        assert!(
            line.contains("-v '<registry-auth>:/docker-config:ro'")
                || line.contains("<registry-auth>:")
        );
        for leaked in [
            "/tmp/run-999",
            "super-secret-value",
            "hunter2",
            "=pw",
            "=tok",
            "inline-env",
            "short-tok",
            "hdr-tok",
            "alice:pass",
            "qtok",
            "a:b@",
            "c:d@",
            "entry-sec",
        ] {
            assert!(!line.contains(leaked), "leaked {leaked:?} in {line}");
        }
        assert!(line.contains("--api-token '***'"));
        assert!(line.contains("'--password=***'"));
        assert!(line.contains("-e 'REGISTRY_TOKEN=***'"));
        assert!(line.contains("'--env=API_KEY=***'"));
        assert!(line.contains("'-eSHORT_ENV=***'"));
        assert!(line.contains("-H '***'"));
        assert!(line.contains("-u '***'"));
        assert!(
            line.contains("'--entrypoint' '/bin/tool --secret=***'")
                || line.contains("--entrypoint '/bin/tool --secret=***'")
        );
        assert!(line.contains("ref=main"));
        assert!(line.contains("'https://***@one.example https://***@two.example'"));
        assert!(line.contains("'pattern with spaces'"));

        let (_, k8s_line) = recorded_command("kubernetes", &request);
        assert!(k8s_line.starts_with("kubernetes-pod --network none "));

        let huge = ContainerRun::of(
            "example/tool@sha256:00",
            vec!["arg with spaces ".repeat(200)],
            vec![],
            "syft",
        );
        let (_, clipped) = recorded_command("docker", &huge);
        assert!(clipped.chars().count() <= MAX_COMMAND_LINE_CHARS);
        assert!(clipped.ends_with(" …"));
        assert_eq!(
            clipped.matches('\'').count() % 2,
            0,
            "unbalanced quote: {clipped}"
        );
    }
}
