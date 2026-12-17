//! What runs a scan — Java's `vectispire-common/scanning`: the executors (Docker, Kubernetes), every scanner they
//! run, the clone, the memory budget and the executor's settings. Two processes link it: the remote agent
//! (`vectispire-agent`), which wraps it in the protocol, and the control plane's built-in worker, which hands it
//! its supplies from its own tables instead of over the protocol ([`executor::Source`]).
//!
//! **It holds no database connection, and cannot**: `vectispire-storage`, `sqlx` and every driver are outside
//! its graph, as they are outside the agent's — the agent links this crate whole, so a database crate here
//! would be one there (decision 0003). `vectispire-agent`'s `tests/isolation.rs` reads both graphs, and
//! `deny.toml`'s wrappers refuse storage and the drivers to any crate but their own.
//!
//! | module | what it holds |
//! |---|---|
//! | [`executor`] | the execution boundary — the trait, what it is handed, where its supplies come from, the test executor |
//! | [`config`] | the executor's settings as the agent's variables carry them, refused at start |
//! | [`container`] | the closed shape of a run, what it returns, the backend trait |
//! | [`docker`] | the Docker backend: the Engine API over the socket, removal on drop |
//! | [`kubernetes`] | the Kubernetes backend's settings and the pod each run becomes (decision 0045) |
//! | [`runner`] | the scan, step by step, and the [`executor::Executor`] over a backend |
//! | [`clone`] | the `git` clone, its credentials and its diagnosis |
//! | [`dependencies`], [`vulnerability_db`], [`secrets`], [`iac`], [`sast`], [`plugins`] | each analysis: its command line, and its output read into [`vectispire_domain::scan_artifacts`] |
//! | [`report`] | a report plugin's run, closed: the export in, the document out |
//! | [`api_discovery`], [`manifest`], [`census`], [`config_files`], [`source_files`] | what this process reads of the tree itself |
//! | [`rules`], [`images`], [`paths`], [`workspace`] | what every step shares |
//! | [`budget`] | how much output every scan together may hold in memory |

pub mod api_discovery;
pub mod budget;
pub mod census;
pub mod clone;
pub mod config;
pub mod config_files;
pub mod container;
pub mod dependencies;
pub mod docker;
pub mod evidence;
pub mod excerpts;
pub mod executor;
pub mod iac;
pub mod images;
pub mod kubernetes;
pub mod manifest;
pub mod paths;
pub mod plugins;
pub mod report;
pub mod rules;
pub mod runner;
pub mod sast;
pub mod secrets;
pub mod source_files;
pub mod vulnerability_db;
pub mod workspace;

use crate::config::{ExecutorConfig, ExecutorKind};
use crate::executor::{Assignment, ExecutionError, Executor, Probe, Supplies};
use docker::Docker;
use kubernetes::KubernetesExecutor;
use runner::ContainerExecutor;
use vectispire_domain::scan_artifacts::ScanArtifacts;
use vectispire_kernel::ids::AgentId;

/// The executor the configuration chose, once at start — Java's `ExecutorChoice`.
#[derive(Debug)]
pub enum Chosen {
    Docker(Box<ContainerExecutor<Docker>>),
    Kubernetes(Box<ContainerExecutor<KubernetesExecutor>>),
}

/// Why the configured scan executor could not start.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ExecutorStartError(pub String);

impl From<kubernetes::api::KubernetesStartError> for ExecutorStartError {
    fn from(error: kubernetes::api::KubernetesStartError) -> Self {
        Self(error.0)
    }
}

impl Chosen {
    /// The executor `config` names, **refused at start** rather than at the first scan: a daemon address
    /// that cannot be spoken to, a cluster whose namespace would admit a privileged pod or whose scan pods
    /// reach the API server.
    ///
    /// # Errors
    /// Why the agent does not start.
    pub async fn from_config(
        config: &ExecutorConfig,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self, ExecutorStartError> {
        match &config.kind {
            ExecutorKind::Docker => {
                let docker = Docker::from_env(env, container::Limits::default_for_host())
                    .map_err(|refused| ExecutorStartError(refused.to_string()))?
                    .with_budget(config.budget.clone());
                Ok(Self::Docker(Box::new(ContainerExecutor::new(
                    "docker",
                    docker,
                    config.scan.clone(),
                ))))
            }
            ExecutorKind::Kubernetes(settings) => {
                let executor = KubernetesExecutor::start(settings.as_ref().clone(), env)
                    .await?
                    .with_budget(config.budget.clone());
                Ok(Self::Kubernetes(Box::new(ContainerExecutor::new(
                    "kubernetes",
                    executor,
                    config.scan.clone(),
                ))))
            }
        }
    }
}

impl Executor for Chosen {
    fn kind(&self) -> &'static str {
        match self {
            Self::Docker(executor) => executor.kind(),
            Self::Kubernetes(executor) => executor.kind(),
        }
    }

    async fn probe(&self) -> Probe {
        match self {
            Self::Docker(executor) => executor.probe().await,
            Self::Kubernetes(executor) => executor.probe().await,
        }
    }

    /// Docker labels its containers with the agent's id and sweeps what a previous run left; Kubernetes
    /// swept at its start already, by the agent's name, which its network policy selects on.
    async fn adopt(&self, agent: &AgentId) {
        if let Self::Docker(executor) = self {
            executor.containers().adopt(&agent.to_string()).await;
        }
    }

    async fn run(
        &self,
        assignment: &Assignment,
        supplies: &Supplies,
    ) -> Result<ScanArtifacts, ExecutionError> {
        match self {
            Self::Docker(executor) => executor.run(assignment, supplies).await,
            Self::Kubernetes(executor) => executor.run(assignment, supplies).await,
        }
    }

    async fn settle(&self, within: std::time::Duration) -> bool {
        match self {
            Self::Docker(executor) => executor.settle(within).await,
            Self::Kubernetes(executor) => executor.settle(within).await,
        }
    }
}

impl Chosen {
    /// Waits for any background container or pod removals in flight when the process stops, at most `within`.
    pub async fn settle(&self, within: std::time::Duration) -> bool {
        Executor::settle(self, within).await
    }
}
