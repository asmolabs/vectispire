//! The measurement itself: each source fetched at its commit and checked to be it, each benchmark served to
//! **the shipped executor** — [`ContainerExecutor`] over Docker, the pinned images, the clone, the closed
//! containers, the parsers — exactly as an agent scans a repository. Nothing here runs a scanner itself: what
//! is measured is what ships.
//!
//! **Nothing is skipped.** A source that cannot be fetched, a commit that is not the pinned one, a truth
//! whose digest moved, a measured step that came back absent: each fails the run, by name. A report with a
//! benchmark missing would still read as a report.

use crate::manifest::{Benchmark, Manifest, Pinned, Truth};
use crate::report::{BenchmarkReport, Measured, Outcome, Report, Scanner, Source, TruthSummary};
use crate::rules::{self, Choice, Placed};
use crate::score::{self, Finding, Vulnerable};
use crate::truth::{self, Curated, Kind};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use vectispire_domain::plugins::PluginManifest;
use vectispire_domain::rules::StoredFile;
use vectispire_domain::scan_artifacts::ScanArtifacts;
use vectispire_domain::task::{PluginRef, RepositoryTarget, ScanTask, Step, Target};
use vectispire_scanning::clone::{HostKeyPolicy, WithoutKey};
use vectispire_scanning::container::Limits;
use vectispire_scanning::docker::Docker;
use vectispire_scanning::executor::{
    Assignment, Credentials, Executor, Fetched, Source as Supply, Supplies, SupplyError,
};
use vectispire_scanning::images::ScannerImages;
use vectispire_scanning::plugins::PluginSettings;
use vectispire_scanning::runner::{ContainerExecutor, ScanSettings};
use vectispire_scanning::vulnerability_db::VulnerabilityDatabase;

/// Where the run works and what it reads.
#[derive(Debug, Clone)]
pub(crate) struct Paths {
    /// The manifest; a curated truth's path is relative to its directory.
    pub manifest: PathBuf,
    /// Checkouts and served repositories, created and removed by the caller.
    pub work: PathBuf,
}

fn git(args: &[&str], at: &Path) -> Result<String, String> {
    let output = Command::new("git")
        .args([
            "-c",
            "core.autocrlf=false",
            "-c",
            "transfer.fsckObjects=true",
            "-c",
            "advice.detachedHead=false",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .current_dir(at)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("git {args:?}: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "git {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// Fetches `pinned` into `into` — that one commit, no history — and **checks that the tree checked out is
/// it**. The objects are checked as they arrive (`transfer.fsckObjects`), and a commit id names its whole
/// tree, so a matching id is a matching tree.
///
/// # Errors
/// The fetch failed, or `HEAD` is not the pinned commit.
pub(crate) fn fetch(pinned: &Pinned, into: &Path) -> Result<(), String> {
    std::fs::create_dir_all(into).map_err(|e| format!("{}: {e}", into.display()))?;
    git(&["init", "-q"], into)?;
    git(
        &[
            "fetch",
            "-q",
            "--depth",
            "1",
            "--no-tags",
            &pinned.url,
            &pinned.commit,
        ],
        into,
    )
    .map_err(|e| format!("{} at {}: {e}", pinned.url, pinned.commit))?;
    git(&["checkout", "-q", "--detach", "FETCH_HEAD"], into)?;
    let head = git(&["rev-parse", "HEAD"], into)?;
    if head != pinned.commit {
        return Err(format!(
            "{} answered {head} for the pinned commit {}",
            pinned.url, pinned.commit
        ));
    }
    Ok(())
}

/// The branch a served benchmark is scanned on.
const BRANCH: &str = "benchmark";

/// A checkout served by `git daemon` on the loopback — the executor clones it through every check a real
/// URL meets. This process's child, stopped by its own PID when dropped.
#[derive(Debug)]
struct Served {
    url: String,
    daemon: std::process::Child,
}

impl Served {
    fn start(checkout: &Path, root: &Path) -> Result<Self, String> {
        git(&["branch", "-f", BRANCH, "HEAD"], checkout)?;
        std::fs::create_dir_all(root).map_err(|e| format!("{}: {e}", root.display()))?;
        let bare = root.join("repo.git");
        let source = checkout.to_string_lossy().into_owned();
        let target = bare.to_string_lossy().into_owned();
        git(
            &[
                "clone",
                "-q",
                "--bare",
                "--no-local",
                "--branch",
                BRANCH,
                &source,
                &target,
            ],
            root,
        )?;
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .map_err(|e| format!("no free port: {e}"))?
            .port();
        let daemon = Command::new("git")
            .args([
                "daemon",
                "--export-all",
                "--reuseaddr",
                "--listen=127.0.0.1",
            ])
            .arg(format!("--port={port}"))
            .arg(format!("--base-path={}", root.display()))
            .arg(root)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("git daemon: {e}"))?;
        let served = Self {
            url: format!("git://127.0.0.1:{port}/repo.git"),
            daemon,
        };
        for _ in 0..200 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return Ok(served);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err(format!("git daemon did not listen on {port}"))
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
    }
}

/// The rule sets the scans name, by hash — what the control plane serves an agent.
#[derive(Debug, Default)]
struct RuleSets(BTreeMap<String, Vec<StoredFile>>);

impl Supply for RuleSets {
    fn rule_set<'a>(&'a self, hash: &'a str) -> Fetched<'a, Vec<StoredFile>> {
        let found = self.0.get(hash).cloned();
        Box::pin(async move {
            found.ok_or_else(|| SupplyError::Unavailable(format!("no rule set {hash}")))
        })
    }

    fn plugin<'a>(&'a self, _: &'a PluginRef) -> Fetched<'a, PluginManifest> {
        Box::pin(async { Err(SupplyError::Unavailable("no plugin is measured".to_owned())) })
    }
}

const fn step_of(kind: Kind) -> Step {
    match kind {
        Kind::Sast => Step::Sast,
        Kind::Secrets => Step::Secrets,
        Kind::Dependencies => Step::Dependencies,
    }
}

const fn scanner_of(kind: Kind) -> &'static str {
    match kind {
        Kind::Sast => "semgrep",
        Kind::Secrets => "gitleaks",
        Kind::Dependencies => "syft + grype",
    }
}

/// What the scans found, read out of the artifacts — **absent is an error**: the step did not run, and
/// scoring it would publish "found nothing".
fn absent(artifacts: &ScanArtifacts, step: &str) -> String {
    let reasons: Vec<String> = artifacts
        .failures
        .iter()
        .map(|f| {
            format!(
                "{}: {}",
                f.step.as_deref().unwrap_or("?"),
                f.reason.as_deref().unwrap_or("?")
            )
        })
        .collect();
    format!("the {step} step came back absent ({})", reasons.join("; "))
}

fn sast_findings(artifacts: &ScanArtifacts, placed: &Placed) -> Result<Vec<Finding>, String> {
    let found = artifacts
        .sast
        .as_ref()
        .ok_or_else(|| absent(artifacts, "SAST"))?;
    Ok(found
        .iter()
        .map(|f| {
            let rule = f.rule_id.clone().unwrap_or_default();
            Finding {
                file: f.file.clone().unwrap_or_default(),
                line: f.line,
                cwes: placed.cwes.get(&rule).cloned().unwrap_or_default(),
                rule,
            }
        })
        .collect())
}

fn secret_findings(artifacts: &ScanArtifacts) -> Result<Vec<Finding>, String> {
    let found = artifacts
        .secrets
        .as_ref()
        .ok_or_else(|| absent(artifacts, "secrets"))?;
    Ok(found
        .iter()
        .map(|f| Finding {
            file: f.file.clone().unwrap_or_default(),
            line: f.line,
            cwes: BTreeSet::new(),
            rule: f.rule.clone().unwrap_or_default(),
        })
        .collect())
}

fn vulnerable(artifacts: &ScanArtifacts) -> Result<Vec<Vulnerable>, String> {
    let found = artifacts
        .dependencies
        .as_ref()
        .ok_or_else(|| absent(artifacts, "dependencies"))?;
    Ok(found
        .iter()
        .map(|f| Vulnerable {
            package: f.package_name.clone().unwrap_or_default(),
            version: f.installed_version.clone().unwrap_or_default(),
            identifier: f.identifier.clone().unwrap_or_default(),
        })
        .collect())
}

/// The run's whole state.
pub(crate) struct Run {
    executor: ContainerExecutor<Docker>,
    paths: Paths,
    scanners: BTreeSet<Scanner>,
    next_scan: i64,
}

impl std::fmt::Debug for Run {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Run")
            .field("paths", &self.paths)
            .finish_non_exhaustive()
    }
}

impl Run {
    /// The executor an agent composes from its defaults: Docker from the environment, the pinned images, the
    /// matcher's database where the agent keeps it.
    ///
    /// # Errors
    /// No daemon address.
    pub(crate) fn new(paths: Paths) -> Result<Self, String> {
        let docker = Docker::from_env(&|name| std::env::var(name).ok(), Limits::default_for_host())
            .map_err(|refused| refused.to_string())?;
        let images = ScannerImages::pinned();
        let settings = ScanSettings {
            database: VulnerabilityDatabase::new(
                &images.grype,
                &VulnerabilityDatabase::default_root(),
            ),
            images,
            plugins: PluginSettings::default(),
            // The loopback daemon this run started: there is no host key to check over `git://`.
            host_keys: HostKeyPolicy::TrustEveryHost,
            without_key: WithoutKey::None,
            operator_rules: None,
            evidence_raw_cap: vectispire_domain::scan_evidence::DEFAULT_RAW_CAP_BYTES,
        };
        Ok(Self {
            executor: ContainerExecutor::new("docker", docker, settings),
            paths,
            scanners: BTreeSet::new(),
            next_scan: 1,
        })
    }

    async fn scan(
        &mut self,
        url: &str,
        steps: BTreeSet<Step>,
        placed: &Placed,
    ) -> Result<ScanArtifacts, String> {
        let mut sets = RuleSets::default();
        if let Some(hash) = &placed.hash {
            sets.0.insert(hash.clone(), placed.files.clone());
        }
        let supplies = Supplies::from_source(Arc::new(sets));
        let assignment = Assignment {
            scan_id: self.next_scan,
            attempt: 1,
            task: ScanTask {
                target: Target::Repository(RepositoryTarget {
                    url: url.to_owned(),
                    branch: BRANCH.to_owned(),
                    sub_path: String::new(),
                    private_key: None,
                    https: None,
                }),
                rules_hash: placed.hash.clone(),
                steps,
                plugins: Vec::new(),
                // The measured scanners only: no excerpts for a model.
                asvs_excerpts: false,
            },
            credentials: Credentials::default(),
        };
        self.next_scan += 1;
        let artifacts = self
            .executor
            .run(&assignment, &supplies)
            .await
            .map_err(|failed| format!("the scan failed: {}", failed.reason))?;
        if let Some(evidence) = &artifacts.evidence {
            for tool in &evidence.tools {
                self.scanners.insert(Scanner {
                    tool: tool.tool.clone(),
                    version: tool.tool_version.clone(),
                    image: tool.image_ref.clone(),
                    image_digest: tool.image_digest.clone(),
                });
            }
        }
        Ok(artifacts)
    }

    /// Measures every benchmark of `manifest`.
    ///
    /// # Errors
    /// The first thing that keeps the report from being whole.
    pub(crate) async fn measure(
        mut self,
        manifest: &Manifest,
        measured_on: String,
        progress: &dyn Fn(&str),
    ) -> Result<Report, String> {
        let catalogue_root = self.paths.work.join("catalogue");
        progress(&format!(
            "fetching {} at {}",
            manifest.catalogue.url, manifest.catalogue.commit
        ));
        fetch(&manifest.catalogue, &catalogue_root)?;
        let entries =
            rules::entries_of(&catalogue_root).map_err(|e| format!("the catalogue: {e}"))?;
        let licence = vectispire_domain::rule_catalogue::licence_of(&entries).map_err(|e| e.0)?;
        let catalogue = vectispire_domain::rule_catalogue::describe(entries, licence);

        let mut benchmarks = Vec::new();
        for benchmark in &manifest.benchmarks {
            benchmarks.push(self.benchmark(benchmark, &catalogue, progress).await?);
        }
        Ok(Report {
            format: 1,
            vectispire_version: env!("CARGO_PKG_VERSION").to_owned(),
            measured_on,
            platform: format!(
                "linux/{}",
                match std::env::consts::ARCH {
                    "aarch64" => "arm64",
                    "x86_64" => "amd64",
                    other => other,
                }
            ),
            scanners: self.scanners.into_iter().collect(),
            catalogue: Source {
                url: manifest.catalogue.url.clone(),
                commit: manifest.catalogue.commit.clone(),
            },
            benchmarks,
        })
    }

    async fn benchmark(
        &mut self,
        benchmark: &Benchmark,
        catalogue: &vectispire_domain::rule_catalogue::Contents,
        progress: &dyn Fn(&str),
    ) -> Result<BenchmarkReport, String> {
        let id = benchmark.id.as_str();
        let checkout = self.paths.work.join(id).join("checkout");
        progress(&format!(
            "{id}: fetching {} at {}",
            benchmark.url, benchmark.commit
        ));
        fetch(&benchmark.source(), &checkout).map_err(|e| format!("{id}: {e}"))?;

        let (truth, cases, curated) = self.truth(benchmark, &checkout)?;
        let served = Served::start(&checkout, &self.paths.work.join(id).join("served"))
            .map_err(|e| format!("{id}: {e}"))?;
        let languages: BTreeSet<String> = benchmark.languages.iter().cloned().collect();
        let measures_sast = benchmark.measured.contains(&Kind::Sast);
        let choices: Vec<Choice> = if measures_sast {
            Choice::ALL.to_vec()
        } else {
            vec![Choice::Bundled]
        };

        let mut results = Vec::new();
        for (index, choice) in choices.into_iter().enumerate() {
            let placed =
                rules::place(choice, catalogue, &languages).map_err(|e| format!("{id}: {e}"))?;
            // The other steps do not read the rules: they run once, with the first configuration.
            let kinds: Vec<Kind> = benchmark
                .measured
                .iter()
                .copied()
                .filter(|kind| index == 0 || *kind == Kind::Sast)
                .collect();
            let steps = kinds.iter().copied().map(step_of).collect();
            progress(&format!(
                "{id}: scanning ({}; rules {}, {} rules)",
                kinds
                    .iter()
                    .map(|k| scanner_of(*k))
                    .collect::<Vec<_>>()
                    .join(", "),
                choice.name(),
                placed.rules
            ));
            let artifacts = self
                .scan(&served.url, steps, &placed)
                .await
                .map_err(|e| format!("{id}: {e}"))?;
            for kind in kinds {
                // The scan's own words are "did not run, or covered too few files", which in a published report
                // reads as a failure nobody explained: the reason says why nothing was there to examine.
                let unexamined =
                    (kind == Kind::Sast && choice == Choice::Bundled && artifacts.sast.is_none())
                        .then(|| rules::bundled_reads_none_of(&languages))
                        .flatten();
                let outcome = match (kind, &cases, &curated) {
                    _ if unexamined.is_some() => Outcome::NotRun {
                        reason: unexamined.unwrap_or_default(),
                    },
                    (Kind::Sast, Some(cases), _) => Outcome::ExpectedResults(score::benchmark(
                        cases,
                        &sast_findings(&artifacts, &placed)?,
                    )),
                    (Kind::Sast, None, Some(curated)) => Outcome::Curated(score::located(
                        &curated.entries,
                        Kind::Sast,
                        &sast_findings(&artifacts, &placed)?,
                    )),
                    (Kind::Secrets, None, Some(curated)) => Outcome::Curated(score::located(
                        &curated.entries,
                        Kind::Secrets,
                        &secret_findings(&artifacts)?,
                    )),
                    (Kind::Dependencies, None, Some(curated)) => Outcome::Curated(
                        score::dependencies(&curated.entries, &vulnerable(&artifacts)?),
                    ),
                    _ => return Err(format!("{id}: no truth scores {kind:?}")),
                };
                let sast = kind == Kind::Sast;
                results.push(Measured {
                    kind,
                    scanner: scanner_of(kind).to_owned(),
                    rules: sast.then_some(choice),
                    rule_count: sast.then_some(placed.rules),
                    outcome,
                });
            }
        }
        drop(served);
        results.sort_by_key(|m| (m.kind, m.rules));
        Ok(BenchmarkReport {
            id: id.to_owned(),
            name: benchmark.name.clone(),
            release: benchmark.release.clone(),
            source: Source {
                url: benchmark.url.clone(),
                commit: benchmark.commit.clone(),
            },
            truth,
            results,
        })
    }

    /// The benchmark's truth, read and checked.
    #[expect(clippy::type_complexity)] // three shapes of one answer, used once
    fn truth(
        &self,
        benchmark: &Benchmark,
        checkout: &Path,
    ) -> Result<
        (
            TruthSummary,
            Option<Vec<truth::BenchmarkCase>>,
            Option<Curated>,
        ),
        String,
    > {
        let id = benchmark.id.as_str();
        match &benchmark.truth {
            Truth::ExpectedResults { file, sha256 } => {
                let bytes =
                    std::fs::read(checkout.join(file)).map_err(|e| format!("{id}: {file}: {e}"))?;
                let digest = vectispire_kernel::digest::sha256_hex(&bytes);
                if &digest != sha256 {
                    return Err(format!(
                        "{id}: {file} has SHA-256 {digest}, the manifest pins {sha256}"
                    ));
                }
                let cases = truth::benchmark_cases(&String::from_utf8_lossy(&bytes))
                    .map_err(|e| format!("{id}: {e}"))?;
                let real = cases.iter().filter(|c| c.real).count();
                let categories: BTreeSet<&str> =
                    cases.iter().map(|c| c.category.as_str()).collect();
                Ok((
                    TruthSummary {
                        file: file.clone(),
                        sha256: digest,
                        cases: cases.len(),
                        covers: format!(
                            "every test case of the Benchmark: {} real vulnerabilities and {} cases built to look like one, in {} categories, each with its CWE — the only truth here with negatives, so the only one where false positives are counted.",
                            real,
                            cases.len() - real,
                            categories.len()
                        ),
                        does_not_cover: "anything but source analysis of Java servlets: the Benchmark holds no secret, no vulnerable dependency worth scoring and no infrastructure code; its cases are synthetic, small and of eleven kinds, so a score here says little about a framework the rules do not model.".to_owned(),
                    },
                    Some(cases),
                    None,
                ))
            }
            Truth::Curated { file } => {
                let path = self
                    .paths
                    .manifest
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(file);
                let text = std::fs::read_to_string(&path)
                    .map_err(|e| format!("{id}: {}: {e}", path.display()))?;
                let curated = Curated::parse(&text).map_err(|e| format!("{id}: {e}"))?;
                for kind in &benchmark.measured {
                    if !curated.entries.iter().any(|e| e.kind == *kind) {
                        return Err(format!(
                            "{id}: {kind:?} is measured and the truth names no such flaw"
                        ));
                    }
                }
                // Each location must exist in the tree fetched: a truth that drifted from the commit would
                // score misses that are the list's, not the scanner's.
                for entry in &curated.entries {
                    for location in entry.locations()? {
                        let lines = std::fs::read_to_string(checkout.join(&location.file))
                            .map_err(|e| format!("{id}: {}: {}: {e}", entry.id, location.file))?
                            .lines()
                            .count();
                        if usize::try_from(location.line).unwrap_or(usize::MAX) > lines {
                            return Err(format!(
                                "{id}: {}: {} has {lines} lines, not {}",
                                entry.id, location.file, location.line
                            ));
                        }
                    }
                }
                Ok((
                    TruthSummary {
                        file: format!("vectispire-rust/precision/{file}"),
                        sha256: vectispire_kernel::digest::sha256_hex(text.as_bytes()),
                        cases: curated.entries.len(),
                        covers: curated.covers.clone(),
                        does_not_cover: curated.does_not_cover.clone(),
                    },
                    None,
                    Some(curated),
                ))
            }
        }
    }
}
