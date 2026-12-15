//! Running a scan: clone, launch the scanners, read their output into [`ScanArtifacts`] — Java's
//! `ScanRunner`, step for step and in its order.
//!
//! **Each step is independent of the others.** One scanner failing does not sink the scan: its field
//! stays absent — "not looked at", never "found nothing" — and the failure is recorded under the step's
//! name (decision 0007). Only the clone, the removal of the scanners' configuration files and the
//! directory the scan is limited to stop the scan: with no tree, or a tree the target still configures,
//! there is nothing to analyse.

use super::api_discovery;
use super::census::{self, Census};
use super::clone::{self, CloneRequest, HostKeyPolicy, WithoutKey};
use super::config_files;
use super::container::{Containers, StepFailure};
use super::dependencies;
use super::evidence::{self, Recorder};
use super::excerpts;
use super::iac;
use super::images::ScannerImages;
use super::manifest;
use super::plugins::{self, PluginSettings, PluginSource};
use super::rules::{self, RuleSetSource};
use super::sast;
use super::secrets;
use super::source_files::{self, WithinError};
use super::vulnerability_db::VulnerabilityDatabase;
use super::workspace::Workspace;
use crate::executor::{Assignment, ExecutionError, Executor, Probe, Supplies};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use vectispire_domain::agent::ExecutorTarget;
use vectispire_domain::failure::FailureKind;
use vectispire_domain::plugins::PluginManifest;
use vectispire_domain::rules::StoredFile;
use vectispire_domain::scan_artifacts::{
    DependencyFinding, Failure, PluginStep, Sbom, ScanArtifacts, ScanDuration,
};
use vectispire_domain::scan_evidence::EvidenceTool;
use vectispire_domain::task::{ImageReference, PluginRef, RepositoryTarget, Step, Target};

/// How long the forge may stay silent during a clone.
const CLONE_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// What a scan runs with, decided once where the agent is composed.
#[derive(Debug, Clone)]
pub struct ScanSettings {
    pub images: ScannerImages,
    pub plugins: PluginSettings,
    pub host_keys: HostKeyPolicy,
    /// What a repository with no deployment key is cloned with. An agent: the host's own access, which
    /// is what `local` credentials mean.
    pub without_key: WithoutKey,
    /// `VECTISPIRE_SEMGREP_RULES_DIR`: the operator's rules, when no uploaded set is active.
    pub operator_rules: Option<PathBuf>,
    pub database: VulnerabilityDatabase,
    /// `VECTISPIRE_EVIDENCE_RAW_MAX_BYTES`: the compressed size past which a scanner's output is not kept
    /// in the scan's evidence — its digest and size are (decision 0049 §2).
    pub evidence_raw_cap: u64,
}

/// An [`Executor`] that runs every step in containers of one backend — Docker, or a pod per run.
#[derive(Debug)]
pub struct ContainerExecutor<C> {
    kind: &'static str,
    containers: C,
    settings: ScanSettings,
}

impl<C: Containers> ContainerExecutor<C> {
    #[must_use]
    pub const fn new(kind: &'static str, containers: C, settings: ScanSettings) -> Self {
        Self {
            kind,
            containers,
            settings,
        }
    }

    #[must_use]
    pub const fn containers(&self) -> &C {
        &self.containers
    }
}

impl<C: Containers + 'static> Executor for ContainerExecutor<C> {
    fn kind(&self) -> &'static str {
        self.kind
    }

    async fn probe(&self) -> Probe {
        let mut targets = BTreeSet::from([ExecutorTarget::Repository]);
        if self.containers.exports_images() {
            targets.insert(ExecutorTarget::Container);
        }
        Probe {
            targets,
            unavailable: self.containers.why_unavailable().await,
        }
    }

    async fn settle(&self, within: Duration) -> bool {
        self.containers.settle(within).await
    }

    async fn run(
        &self,
        assignment: &Assignment,
        supplies: &Supplies,
    ) -> Result<ScanArtifacts, ExecutionError> {
        let started = Instant::now();
        let workspace = Workspace::create().map_err(|e| {
            ExecutionError::transient(format!("could not create a scan workspace: {e}"))
        })?;
        let mut artifacts = Collected::default();
        // Made for this scan: two scans of one executor must not write into each other's evidence.
        let recorder = Recorder::new(&self.containers, self.settings.evidence_raw_cap);
        match &assignment.task.target {
            Target::Image(image) => {
                self.image(
                    &recorder,
                    &workspace,
                    &image.reference,
                    image.platform.as_deref(),
                    &mut artifacts,
                )
                .await;
            }
            Target::Repository(repository) => {
                clone::clone(&CloneRequest {
                    url: &repository.url,
                    branch: &repository.branch,
                    into: &workspace.source(),
                    key: assignment.credentials.deployment_key.as_ref(),
                    https: assignment.credentials.https.as_ref(),
                    timeout: CLONE_TIMEOUT,
                    host_keys: &self.settings.host_keys,
                    without_key: self.settings.without_key,
                })
                .await
                .map_err(|failed| {
                    if !failed.stderr.is_empty() {
                        tracing::warn!(
                            scan = assignment.scan_id,
                            "the clone failed: {}",
                            failed.stderr.trim()
                        );
                    }
                    ExecutionError {
                        kind: failed.kind.failure_kind(),
                        reason: failed.message,
                    }
                })?;
                recorder.scanned_commit(clone::head_commit(&workspace.source()));
                self.analyse(
                    &recorder,
                    assignment,
                    repository,
                    &workspace,
                    supplies,
                    &mut artifacts,
                )
                .await?;
            }
        }
        let mut built = artifacts.build(started.elapsed());
        built.evidence = Some(recorder.evidence());
        Ok(built)
    }
}

/// What the steps produced so far — Java's `ScanArtifacts.Builder`.
#[derive(Debug, Default)]
struct Collected {
    sbom: Option<Sbom>,
    project: Option<vectispire_domain::scan_artifacts::Project>,
    languages: Option<BTreeSet<String>>,
    dependencies: Option<Vec<DependencyFinding>>,
    secrets: Option<Vec<vectispire_domain::scan_artifacts::SecretFinding>>,
    iac: Option<Vec<vectispire_domain::scan_artifacts::IacFinding>>,
    sast: Option<Vec<vectispire_domain::scan_artifacts::SastFinding>>,
    api_endpoints: Option<Vec<vectispire_domain::scan_artifacts::ApiEndpoint>>,
    api_contracts: Option<Vec<vectispire_domain::scan_artifacts::ApiContract>>,
    plugins: Vec<PluginStep>,
    failures: Vec<Failure>,
    asvs_excerpts: Option<vectispire_domain::asvs_excerpts::AsvsExcerpts>,
}

impl Collected {
    fn failed(&mut self, step: &str, reason: String) {
        self.failures.push(Failure {
            step: Some(step.to_owned()),
            reason: Some(reason),
        });
    }

    /// A step's outcome: its value, or its failure remembered under the step's name — the scan goes on,
    /// and the step's field stays absent.
    fn record<T>(&mut self, name: &str, outcome: Result<T, StepFailure>) -> Option<T> {
        match outcome {
            Ok(value) => Some(value),
            Err(failure) => {
                self.failed(name, failure.message);
                None
            }
        }
    }

    fn build(self, elapsed: Duration) -> ScanArtifacts {
        ScanArtifacts {
            asvs_excerpts: self.asvs_excerpts,
            sbom: self.sbom,
            project: self.project,
            languages: self.languages,
            dependencies: self.dependencies,
            secrets: self.secrets,
            iac: self.iac,
            sast: self.sast,
            api_endpoints: self.api_endpoints,
            api_contracts: self.api_contracts,
            plugins: self.plugins,
            failures: self.failures,
            duration: Some(ScanDuration::from_millis(
                i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX),
            )),
            evidence: None,
        }
    }
}

/// The result of a scanner that reports its own failure by returning nothing: the step fails with the
/// reason, and its field stays absent by the same path as any other failure.
fn ran<T>(result: Result<Option<T>, StepFailure>, reason: &str) -> Result<T, StepFailure> {
    result?.ok_or_else(|| StepFailure::of("", reason))
}

/// A blocking walk of the tree, off the runtime's threads.
async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    tokio::task::spawn_blocking(work).await.ok()
}

impl<C: Containers> ContainerExecutor<C> {
    /// Scanning a container image: **one step only**. There is no tree to clone; secrets, IaC and
    /// source analysis do not apply and stay absent — "we did not look", which is the truth.
    async fn image(
        &self,
        containers: &Recorder<'_, C>,
        workspace: &Workspace,
        reference: &ImageReference,
        platform: Option<&str>,
        artifacts: &mut Collected,
    ) {
        let formatted = format_reference(reference);
        let sbom = ran(
            dependencies::sbom_of_image(
                containers,
                &self.settings.images.syft,
                workspace,
                &formatted,
                platform,
            )
            .await,
            "the image could not be fetched, or its dependencies could not be inventoried.",
        );
        let Some(sbom) = artifacts.record("dependencies", sbom) else {
            return;
        };
        let matched = ran(
            dependencies::match_standalone_sbom(
                containers,
                &self.settings.images.grype,
                &self.settings.database,
                &sbom,
            )
            .await,
            "the inventory was taken but could not be matched against known vulnerabilities.",
        );
        artifacts.sbom = Some(sbom);
        artifacts.dependencies = artifacts.record("dependencies", matched);
    }

    /// Everything after the clone, on the tree in `workspace.source()`.
    async fn analyse(
        &self,
        containers: &Recorder<'_, C>,
        assignment: &Assignment,
        repository: &RepositoryTarget,
        workspace: &Workspace,
        supplies: &Supplies,
        artifacts: &mut Collected,
    ) -> Result<(), ExecutionError> {
        let task = &assignment.task;
        // **Before anything reads the tree**: checkov, gitleaks and semgrep each read a file of their own
        // from it, and that file is the target's.
        let source = workspace.source();
        let removed = blocking(move || config_files::remove_from(&source))
            .await
            .and_then(Result::ok)
            .ok_or_else(|| {
                ExecutionError::transient(
                    "The scanners' configuration files could not be removed from the clone.",
                )
            })?;
        if !removed.is_empty() {
            // A signal, not a finding: removed, the file changes nothing a gate should judge.
            tracing::info!(
                scan = assignment.scan_id,
                ?removed,
                "the tree carried scanner configuration files; removed before any scanner ran"
            );
        }

        let sub_path =
            source_files::normalized_sub_path(&repository.sub_path).map_err(|refused| {
                ExecutionError::permanent(format!(
                    "The repository's sub-path is refused: {refused}"
                ))
            })?;
        let scan_root = scan_root(&workspace.source(), &sub_path, &repository.branch)?;

        // **Not steps**: reading a manifest and counting file names are no analysis; their absence is
        // an ordinary property of a repository, not a scanner that failed.
        let root = scan_root.clone();
        artifacts.project = blocking(move || manifest::read(&root)).await.flatten();
        let root = scan_root.clone();
        let census = blocking(move || census::of(&root, &BTreeSet::new()))
            .await
            .unwrap_or(Census {
                found: BTreeSet::new(),
                complete: false,
            });
        // An incomplete census records nothing: a walk stopped at its bound has not seen the rest.
        if census.complete {
            artifacts.languages = Some(
                census
                    .found
                    .iter()
                    .map(|l| l.wire_name().to_owned())
                    .collect(),
            );
        }

        let root = scan_root.clone();
        let discovered = blocking(move || api_discovery::scan(&root))
            .await
            .unwrap_or_else(|| {
                Err(StepFailure::of(
                    "api discovery",
                    "The API discovery was interrupted.",
                ))
            });
        if let Some(discovery) = artifacts.record("api discovery", discovered) {
            artifacts.api_endpoints = Some(discovery.endpoints);
            artifacts.api_contracts = Some(discovery.contracts);
        }

        // Decision 0051 §4: the excerpts a model may be shown, read from the tree as it was cloned — before any
        // scanner writes into the workspace. Off unless the project asked for them.
        if task.asvs_excerpts {
            let root = scan_root.clone();
            let read = blocking(move || excerpts::read(&root))
                .await
                .unwrap_or_else(|| {
                    Err(StepFailure::of(
                        "asvs-excerpts",
                        "The excerpts' walk was interrupted.",
                    ))
                });
            artifacts.asvs_excerpts = artifacts.record("asvs-excerpts", read);
        }

        let images = &self.settings.images;
        if task.steps.contains(&Step::Dependencies) {
            let sbom = ran(
                dependencies::sbom_of_directory(containers, &images.syft, workspace, &sub_path)
                    .await,
                "the inventory of the tree's dependencies could not be taken.",
            );
            if let Some(sbom) = artifacts.record("dependencies", sbom) {
                let matched = ran(
                    dependencies::match_sbom(
                        containers,
                        &images.grype,
                        &self.settings.database,
                        workspace,
                        &sbom,
                    )
                    .await,
                    "the inventory was taken but could not be matched against known vulnerabilities.",
                );
                artifacts.sbom = Some(sbom);
                artifacts.dependencies = artifacts.record("dependencies", matched);
            }
        }

        // **Before the scanners, not inside SAST**: the secrets scanner's configuration has to come from
        // here rather than from the analysed tree.
        rules::place_bundled(workspace).map_err(|e| {
            ExecutionError::transient(format!("could not place the bundled rules: {e}"))
        })?;
        // The configuration the secrets scanner is handed, as placed: what an override of the bundled file
        // would change, recorded with the run (decision 0049 §1).
        if let Some(sha256) =
            evidence::file_digest(&workspace.rules().join("gitleaks").join("gitleaks.toml"))
        {
            containers.detail(EvidenceTool::Gitleaks, "configSha256", sha256);
        }

        if task.steps.contains(&Step::Secrets) {
            // **Both, or neither**: one engine, whose failure leaves the field absent — never another
            // engine's findings presented as the whole.
            let found = ran(
                secrets::scan(containers, &images.gitleaks, workspace, &sub_path).await,
                "the search for hardcoded secrets did not complete.",
            );
            artifacts.secrets = artifacts.record("secrets", found);
        }
        if task.steps.contains(&Step::Iac) {
            let found = iac::scan(containers, &images.checkov, workspace, &sub_path).await;
            artifacts.iac = artifacts.record("IaC", found);
        }
        if task.steps.contains(&Step::Sast) {
            // **Inside the step, and before the scan**: a rule set that cannot be had fails SAST alone,
            // and never lets semgrep run with the bundled rules and report a shorter list.
            let placed = rules::place_rule_set(
                workspace,
                task.rules_hash.as_deref(),
                supplies,
                self.settings.operator_rules.as_deref(),
            )
            .await
            .map_err(|unavailable| StepFailure::of("SAST", unavailable.0));
            let found = match placed {
                Ok(()) => ran(
                    {
                        record_rules(containers, task.rules_hash.as_deref(), workspace);
                        sast::scan(containers, &images.semgrep, workspace, &sub_path).await
                    },
                    "the source analysis did not run, or covered too few files to be worth reading.",
                ),
                Err(failure) => Err(failure),
            };
            artifacts.sast = artifacts.record("SAST", found);
        }

        // Last, and each on its own.
        if !task.plugins.is_empty() {
            for step in plugins::run(
                &self.containers,
                &self.settings.plugins,
                supplies,
                &task.plugins,
                workspace,
                &scan_root,
                &census,
            )
            .await
            {
                match &step {
                    // Refused is a failure of the scan too: nothing was examined, and somebody has to act.
                    PluginStep::Absent {
                        plugin_id, reason, ..
                    }
                    | PluginStep::Refused {
                        plugin_id, reason, ..
                    } => artifacts.failures.push(Failure {
                        step: Some(format!("plugin {}", plugin_id.as_deref().unwrap_or("null"))),
                        reason: reason.clone(),
                    }),
                    PluginStep::Produced(_) | PluginStep::NotApplicable { .. } => {}
                }
                artifacts.plugins.push(step);
            }
        }
        Ok(())
    }
}

/// The rule set the analyser is about to read: the task's own hash of its uploaded set, and the digest of
/// the whole tree as placed — bundled rules, uploaded set and operator directory alike, which no hash the
/// control plane holds describes. A tree that cannot be read for its digest leaves it absent; the analysis
/// itself is not this function's to fail.
fn record_rules<C: Containers>(
    recorder: &Recorder<'_, C>,
    rules_hash: Option<&str>,
    workspace: &Workspace,
) {
    if let Some(hash) = rules_hash {
        recorder.detail(EvidenceTool::Semgrep, "rulesHash", hash);
    }
    if let Some((sha256, files)) = evidence::tree_digest(&workspace.rules().join("semgrep")) {
        recorder.detail(EvidenceTool::Semgrep, "ruleTreeSha256", sha256);
        recorder.detail(EvidenceTool::Semgrep, "ruleTreeFiles", files);
    }
}

/// The directory the scan examines, proven to lie inside the clone and to be there. **An absent one
/// fails the scan, for good**: the branch holds no such directory, and no later attempt on the same
/// commit will find one.
fn scan_root(source: &Path, sub_path: &str, branch: &str) -> Result<PathBuf, ExecutionError> {
    let root = source_files::within(source, sub_path).map_err(|refused| match refused {
        WithinError::Unresolvable(_) => ExecutionError::transient(refused.to_string()),
        WithinError::Refused(_) | WithinError::Outside(_) => {
            ExecutionError::permanent(refused.to_string())
        }
    })?;
    if !root.is_dir() {
        return Err(ExecutionError {
            kind: FailureKind::Permanent,
            reason: format!(
                "The sub-path \"{sub_path}\" is not a directory of branch \"{branch}\"."
            ),
        });
    }
    Ok(root)
}

/// `ImageReference.format()`: a digest joins with `@`, a tag with `:`.
#[must_use]
pub fn format_reference(reference: &ImageReference) -> String {
    let base = match reference.registry.as_deref().filter(|r| !r.is_empty()) {
        Some(registry) => format!("{registry}/{}", reference.image_name),
        None => reference.image_name.clone(),
    };
    if reference.tag.starts_with("sha256:") {
        format!("{base}@{}", reference.tag)
    } else {
        format!("{base}:{}", reference.tag)
    }
}

impl RuleSetSource for Supplies {
    async fn rule_set(&self, hash: &str) -> Result<Arc<[StoredFile]>, String> {
        self.rules(hash).await.map_err(|e| e.to_string())
    }
}

impl PluginSource for Supplies {
    async fn plugin(&self, reference: &PluginRef) -> Result<Arc<PluginManifest>, String> {
        Supplies::plugin(self, reference)
            .await
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_image_reference_is_formatted_as_java_formats_it() {
        let reference = |registry: Option<&str>, tag: &str| ImageReference {
            registry: registry.map(str::to_owned),
            image_name: "team/api".to_owned(),
            tag: tag.to_owned(),
        };
        assert_eq!(format_reference(&reference(None, "1.0")), "team/api:1.0");
        assert_eq!(
            format_reference(&reference(Some("registry.example"), "sha256:ab")),
            "registry.example/team/api@sha256:ab"
        );
        assert_eq!(
            format_reference(&reference(Some(""), "latest")),
            "team/api:latest"
        );
    }

    #[derive(Debug)]
    struct EmptySource;

    impl crate::executor::Source for EmptySource {
        fn rule_set<'a>(&'a self, _hash: &'a str) -> crate::executor::Fetched<'a, Vec<StoredFile>> {
            Box::pin(async { Err(crate::executor::SupplyError::Unavailable("unused".into())) })
        }

        fn plugin<'a>(
            &'a self,
            _reference: &'a PluginRef,
        ) -> crate::executor::Fetched<'a, PluginManifest> {
            Box::pin(async { Err(crate::executor::SupplyError::Unavailable("unused".into())) })
        }
    }

    struct FailingCheckov;

    impl Containers for FailingCheckov {
        fn output_bytes(&self) -> u64 {
            1024 * 1024
        }

        fn scanner_timeout(&self) -> Duration {
            Duration::from_secs(60)
        }

        async fn why_unavailable(&self) -> Option<String> {
            None
        }

        fn exports_images(&self) -> bool {
            false
        }

        async fn export_image(
            &self,
            _reference: &str,
            _platform: Option<&str>,
            _destination: &Path,
        ) -> Result<Option<String>, StepFailure> {
            Err(StepFailure::of("export", "unused"))
        }

        async fn run(
            &self,
            request: crate::container::ContainerRun,
        ) -> Result<crate::container::ContainerResult, StepFailure> {
            Err(StepFailure::timed_out(
                &request.label,
                Duration::from_secs(45),
            ))
        }

        fn registry_access_for(&self, reference: &str) -> crate::container::RegistryAccess {
            crate::container::RegistryAccess {
                registry: reference.to_owned(),
                credentials_held: false,
            }
        }
    }

    fn test_executor() -> ContainerExecutor<FailingCheckov> {
        ContainerExecutor::new(
            "test",
            FailingCheckov,
            ScanSettings {
                images: ScannerImages::pinned(),
                plugins: PluginSettings::default(),
                host_keys: HostKeyPolicy::TrustEveryHost,
                without_key: WithoutKey::None,
                operator_rules: None,
                database: VulnerabilityDatabase::new("grype@sha256:x", &std::env::temp_dir()),
                evidence_raw_cap: 1024 * 1024,
            },
        )
    }

    fn repository_assignment(
        steps: BTreeSet<Step>,
        asvs_excerpts: bool,
    ) -> (Assignment, RepositoryTarget) {
        let repository = RepositoryTarget {
            url: "https://git.example/team/api.git".to_owned(),
            branch: "main".to_owned(),
            sub_path: String::new(),
            private_key: None,
            https: None,
        };
        let assignment = Assignment {
            scan_id: 7,
            attempt: 1,
            task: vectispire_domain::task::ScanTask {
                target: Target::Repository(repository.clone()),
                rules_hash: None,
                steps,
                plugins: Vec::new(),
                asvs_excerpts,
            },
            credentials: crate::executor::Credentials::default(),
        };
        (assignment, repository)
    }

    #[tokio::test]
    async fn container_executor_carries_asvs_excerpts_into_built_artifacts_when_requested() {
        let executor = test_executor();
        let supplies = Supplies::from_source(Arc::new(EmptySource));

        // Requested (`task.asvs_excerpts = true`): extracted excerpts survive `Collected::build`.
        let workspace = Workspace::create().expect("workspace");
        std::fs::create_dir_all(workspace.source().join("src")).expect("src");
        std::fs::write(
            workspace.source().join("src/session.rs"),
            "cookie.set_http_only(true);\n",
        )
        .expect("session.rs");
        let (assignment, repository) = repository_assignment(BTreeSet::new(), true);
        let recorder = Recorder::new(executor.containers(), 1024 * 1024);
        let mut collected = Collected::default();
        executor
            .analyse(
                &recorder,
                &assignment,
                &repository,
                &workspace,
                &supplies,
                &mut collected,
            )
            .await
            .expect("analyse");
        let artifacts = collected.build(Duration::from_millis(12));
        let excerpts = artifacts
            .asvs_excerpts
            .expect("excerpts carried into ScanArtifacts");
        let v7 = excerpts.chapter("V7").expect("V7 chapter");
        assert!(
            v7.excerpts.iter().any(|e| e.path == "src/session.rs"),
            "{v7:?}"
        );

        // Unrequested (`task.asvs_excerpts = false`): `asvs_excerpts` stays `None`.
        let (off_assignment, off_repo) = repository_assignment(BTreeSet::new(), false);
        let mut off_collected = Collected::default();
        executor
            .analyse(
                &recorder,
                &off_assignment,
                &off_repo,
                &workspace,
                &supplies,
                &mut off_collected,
            )
            .await
            .expect("analyse");
        assert!(
            off_collected
                .build(Duration::from_millis(5))
                .asvs_excerpts
                .is_none()
        );
    }

    #[tokio::test]
    async fn container_executor_records_iac_step_failure_diagnostics() {
        let executor = test_executor();
        let supplies = Supplies::from_source(Arc::new(EmptySource));
        let workspace = Workspace::create().expect("workspace");
        std::fs::create_dir_all(workspace.source()).expect("source");
        let (assignment, repository) = repository_assignment(BTreeSet::from([Step::Iac]), false);
        let recorder = Recorder::new(executor.containers(), 1024 * 1024);
        let mut collected = Collected::default();
        executor
            .analyse(
                &recorder,
                &assignment,
                &repository,
                &workspace,
                &supplies,
                &mut collected,
            )
            .await
            .expect("analyse");
        let artifacts = collected.build(Duration::from_millis(10));
        assert!(artifacts.iac.is_none(), "failed IaC stays absent");
        assert_eq!(artifacts.failures.len(), 1, "{:?}", artifacts.failures);
        assert_eq!(artifacts.failures[0].step.as_deref(), Some("IaC"));
        let reason = artifacts.failures[0].reason.as_deref().unwrap_or_default();
        assert!(
            reason.contains("checkov (IaC analysis)") && reason.contains("exceeded 45s"),
            "diagnostic preserved: {reason}"
        );
    }
}
