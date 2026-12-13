//! What runs the scanners on this agent, and with what — Java's `AgentProperties.images`,
//! `vulnerability-db-dir` and `executor`, and `ExecutorChoice`'s refusals.
//!
//! **Refused at start, never discovered at the first scan**: an unknown executor, a Kubernetes executor
//! with no namespace, a placement that is not JSON, a limit that is not positive — each stops the agent
//! with the variable named. A misconfigured executor that started would claim scans and fail every one.
//!
//! Read here, beside what it configures, by the agent's start (its `AgentConfig`); the control plane's built-in
//! worker builds its [`ScanSettings`] from its own configuration.

use crate::budget::{self, MemoryBudget};
use crate::clone::{HostKeyPolicy, WithoutKey};
use crate::images::ScannerImages;
use crate::kubernetes::{HELPER_IMAGE, KubernetesSettings, MatcherCache};
use crate::plugins::{PluginSettings, require_mirror};
use crate::runner::ScanSettings;
use crate::vulnerability_db::{GENERATIONS, VulnerabilityDatabase};
use std::path::PathBuf;
use std::time::Duration;

/// A setting refused at start, by the variable it was read from — the agent's `ConfigError::Invalid`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{name}: {reason}")]
pub struct Refused {
    pub name: &'static str,
    pub reason: String,
}

/// `30s`, `5m`, `1h`, `500ms`, or a bare number of seconds — every duration the agent's variables carry.
///
/// **A bare number is seconds here**, where Spring read it as milliseconds: `30` was the Java agent's
/// commonest misconfiguration — thirty milliseconds, refused by the floor — and it means what its
/// author meant here. A unit is still the way to write it for both.
#[must_use]
pub fn parse_duration(text: &str) -> Option<Duration> {
    let text = text.trim();
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let number: u64 = number.parse().ok()?;
    match unit.trim() {
        "" | "s" => Some(Duration::from_secs(number)),
        "ms" => Some(Duration::from_millis(number)),
        "m" => number.checked_mul(60).map(Duration::from_secs),
        "h" => number.checked_mul(3600).map(Duration::from_secs),
        _ => None,
    }
}

/// Which backend runs the scanners (decision 0045).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutorKind {
    /// The Docker daemon this agent reaches.
    Docker,
    /// A pod per scanner run, in a namespace of its own.
    Kubernetes(Box<KubernetesSettings>),
}

/// The executor and the scanners' settings.
#[derive(Debug, Clone)]
pub struct ExecutorConfig {
    pub kind: ExecutorKind,
    pub scan: ScanSettings,
    /// `VECTISPIRE_AGENT_MEMORY_BUDGET_MIB`: what every scan's output and result together may hold in
    /// memory at once — shared by the backend and the agent's uploads, so one budget across the slots.
    pub budget: MemoryBudget,
}

impl ExecutorConfig {
    /// # Errors
    /// The first setting refused, by its variable.
    pub fn from_lookup(env: &dyn Fn(&str) -> Option<String>) -> Result<Self, Refused> {
        let text = |name: &str| {
            env(name)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        let images = ScannerImages::pinned().with_overrides(env);
        let registry_mirror = text("VECTISPIRE_PLUGIN_REGISTRY")
            .map(|mirror| require_mirror(&mirror))
            .transpose()
            .map_err(|refused| Refused {
                name: "VECTISPIRE_PLUGIN_REGISTRY",
                reason: refused.to_string(),
            })?;
        let plugins = PluginSettings {
            registry_mirror,
            signature_required: flag(env, "VECTISPIRE_PLUGIN_SIGNATURE_REQUIRED", true)?,
        };
        let database_root = text("VECTISPIRE_VULNERABILITY_DB_DIR")
            .map_or_else(VulnerabilityDatabase::default_root, PathBuf::from);
        let home = text("HOME").map(PathBuf::from).unwrap_or_default();
        let kind = match text("VECTISPIRE_AGENT_EXECUTOR")
            .map(|kind| kind.to_lowercase())
            .as_deref()
        {
            None | Some("docker") => ExecutorKind::Docker,
            Some("kubernetes") => ExecutorKind::Kubernetes(Box::new(kubernetes(
                env,
                &database_root.join(GENERATIONS),
            )?)),
            Some(other) => {
                return Err(Refused {
                    name: "VECTISPIRE_AGENT_EXECUTOR",
                    reason: format!("\"{other}\": docker or kubernetes. The agent does not start."),
                });
            }
        };
        let budget_mib = positive(
            env,
            "VECTISPIRE_AGENT_MEMORY_BUDGET_MIB",
            budget::DEFAULT_MIB,
        )?;
        if budget_mib < budget::FLOOR_MIB {
            // Under the largest single buffer, the largest reader would be clamped to the budget and
            // read past it: the bound would not be one.
            return Err(Refused {
                name: "VECTISPIRE_AGENT_MEMORY_BUDGET_MIB",
                reason: format!(
                    "{budget_mib} is under {}, the largest single buffer (a scanner's whole output, a result at the control plane's ceiling). The agent does not start.",
                    budget::FLOOR_MIB
                ),
            });
        }
        Ok(Self {
            kind,
            budget: MemoryBudget::of_mib(budget_mib),
            scan: ScanSettings {
                database: VulnerabilityDatabase::new(&images.grype, &database_root),
                images,
                plugins,
                // A first contact accepted and written down, a changed key refused — in the agent's own
                // `known_hosts`, which outlives every clone.
                host_keys: HostKeyPolicy::AcceptNew(home.join(".ssh").join("known_hosts")),
                // What `local` credentials have always meant for a remote agent: its own git access.
                without_key: WithoutKey::HostSsh,
                operator_rules: text("VECTISPIRE_SEMGREP_RULES_DIR").map(PathBuf::from),
                evidence_raw_cap: vectispire_domain::scan_evidence::raw_cap(
                    text(vectispire_domain::scan_evidence::RAW_CAP_VARIABLE).as_deref(),
                )
                .map_err(|reason| Refused {
                    name: vectispire_domain::scan_evidence::RAW_CAP_VARIABLE,
                    reason: format!("{reason}. The agent does not start."),
                })?,
            },
        })
    }
}

/// `true` or `false`, as Spring binds them; anything else stops the start.
fn flag(
    env: &dyn Fn(&str) -> Option<String>,
    name: &'static str,
    default: bool,
) -> Result<bool, Refused> {
    match env(name).map(|v| v.trim().to_lowercase()).as_deref() {
        None | Some("") => Ok(default),
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(other) => Err(Refused {
            name,
            reason: format!("\"{other}\" is neither true nor false"),
        }),
    }
}

fn positive(
    env: &dyn Fn(&str) -> Option<String>,
    name: &'static str,
    default: u64,
) -> Result<u64, Refused> {
    let refused = || {
        Refused {
        name,
        reason: "positive: a scan pod with no limit is not in the closed shape. The agent does not start.".to_owned(),
    }
    };
    match env(name)
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
    {
        None => Ok(default),
        Some(text) => text
            .parse::<u64>()
            .ok()
            .filter(|&n| n > 0)
            .ok_or_else(refused),
    }
}

/// Every Kubernetes setting checked before the cluster is asked for anything.
fn kubernetes(
    env: &dyn Fn(&str) -> Option<String>,
    generations: &std::path::Path,
) -> Result<KubernetesSettings, Refused> {
    let text = |name: &str| {
        env(name)
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    };
    let namespace = text("VECTISPIRE_SCANS_NAMESPACE").ok_or_else(|| Refused {
        name: "VECTISPIRE_SCANS_NAMESPACE",
        reason: "required with the Kubernetes executor: the namespace whose Role this agent holds. The agent does not start."
            .to_owned(),
    })?;
    let placement = match text("VECTISPIRE_KUBERNETES_PLACEMENT") {
        None => serde_json::Map::new(),
        Some(json) => match serde_json::from_str::<serde_json::Value>(&json) {
            Ok(serde_json::Value::Object(object)) => object,
            _ => {
                return Err(Refused {
                    name: "VECTISPIRE_KUBERNETES_PLACEMENT",
                    reason: "a JSON object of nodeSelector, tolerations and affinity. The agent does not start."
                        .to_owned(),
                });
            }
        },
    };
    let start_timeout = match text("VECTISPIRE_KUBERNETES_START_TIMEOUT") {
        None => Duration::from_secs(300),
        Some(value) => parse_duration(&value).ok_or_else(|| Refused {
            name: "VECTISPIRE_KUBERNETES_START_TIMEOUT",
            reason: format!("{value:?} is not a duration: write 5m"),
        })?,
    };
    let cpu_millis = positive(env, "VECTISPIRE_KUBERNETES_SCAN_CPU_MILLIS", 2000)?;
    let memory_mib = positive(env, "VECTISPIRE_KUBERNETES_SCAN_MEMORY_MIB", 2048)?;
    let registry_credentials =
        text("VECTISPIRE_KUBERNETES_REGISTRY_CREDENTIALS").map(PathBuf::from);
    if let Some(directory) = &registry_credentials
        && std::fs::File::open(directory.join("config.json")).is_err()
    {
        // At start, not at the first plugin: a secret mounted under another key would read as "no
        // credentials held" on the day a plugin is verified, the refusal blaming the registry.
        return Err(Refused {
            name: "VECTISPIRE_KUBERNETES_REGISTRY_CREDENTIALS",
            reason: format!(
                "names {}, which holds no readable config.json: mount the pull secret's .dockerconfigjson there as config.json. The agent does not start.",
                directory.display()
            ),
        });
    }
    KubernetesSettings::new(
        &namespace,
        &text("VECTISPIRE_AGENT_NAME").unwrap_or_else(|| "vectispire-agent".to_owned()),
        &text("VECTISPIRE_KUBERNETES_HELPER_IMAGE").unwrap_or_else(|| HELPER_IMAGE.to_owned()),
        text("VECTISPIRE_KUBERNETES_SCAN_USER"),
        start_timeout,
        memory_mib,
        cpu_millis,
        placement,
        text("VECTISPIRE_KUBERNETES_MATCHER_CACHE_CLAIM").map(|claim| MatcherCache {
            claim,
            generations: generations.to_path_buf(),
            node: text("VECTISPIRE_KUBERNETES_NODE_NAME"),
        }),
        flag(env, "VECTISPIRE_KUBERNETES_REQUIRE_ISOLATION", true)?,
        text("VECTISPIRE_KUBERNETES_PROBE_TARGET"),
        registry_credentials,
    )
    .map_err(|refused| Refused {
        name: refused.variable,
        reason: refused.reason,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn config(vars: &[(&str, &str)]) -> Result<ExecutorConfig, Refused> {
        let vars: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        ExecutorConfig::from_lookup(&|n| vars.get(n).cloned())
    }

    #[test]
    fn docker_by_default_with_the_pinned_images_and_a_signer_required() {
        let chosen = config(&[("HOME", "/home/agent")]).expect("valid");
        assert_eq!(chosen.kind, ExecutorKind::Docker);
        assert_eq!(chosen.scan.images, ScannerImages::pinned());
        assert!(chosen.scan.plugins.signature_required);
        assert_eq!(
            chosen.scan.host_keys,
            HostKeyPolicy::AcceptNew(PathBuf::from("/home/agent/.ssh/known_hosts"))
        );
        assert_eq!(chosen.scan.without_key, WithoutKey::HostSsh);
        assert_eq!(
            chosen.budget.total_bytes(),
            budget::DEFAULT_MIB * 1024 * 1024
        );
    }

    #[test]
    fn the_memory_budget_holds_at_least_the_largest_buffer() {
        let mib = |value: &str| {
            config(&[("VECTISPIRE_AGENT_MEMORY_BUDGET_MIB", value)])
                .map(|c| c.budget.total_bytes() / (1024 * 1024))
        };
        assert_eq!(mib("512").expect("valid"), 512);
        assert_eq!(mib("256").expect("the floor itself"), 256);
        for refused in ["255", "0", "lots"] {
            assert!(
                matches!(
                    mib(refused),
                    Err(Refused {
                        name: "VECTISPIRE_AGENT_MEMORY_BUDGET_MIB",
                        ..
                    })
                ),
                "{refused}"
            );
        }
    }

    #[test]
    fn a_misconfigured_executor_stops_the_start_naming_its_variable() {
        let refused = |vars: &[(&str, &str)]| match config(vars) {
            Err(Refused { name, .. }) => name,
            other => panic!("not refused: {other:?}"),
        };
        assert_eq!(
            refused(&[("VECTISPIRE_AGENT_EXECUTOR", "podman")]),
            "VECTISPIRE_AGENT_EXECUTOR"
        );
        assert_eq!(
            refused(&[("VECTISPIRE_AGENT_EXECUTOR", "kubernetes")]),
            "VECTISPIRE_SCANS_NAMESPACE"
        );
        assert_eq!(
            refused(&[
                ("VECTISPIRE_AGENT_EXECUTOR", "kubernetes"),
                ("VECTISPIRE_SCANS_NAMESPACE", "scans"),
                ("VECTISPIRE_KUBERNETES_PLACEMENT", "[1]")
            ]),
            "VECTISPIRE_KUBERNETES_PLACEMENT"
        );
        assert_eq!(
            refused(&[
                ("VECTISPIRE_AGENT_EXECUTOR", "kubernetes"),
                ("VECTISPIRE_SCANS_NAMESPACE", "scans"),
                ("VECTISPIRE_KUBERNETES_SCAN_MEMORY_MIB", "0")
            ]),
            "VECTISPIRE_KUBERNETES_SCAN_MEMORY_MIB"
        );
        assert_eq!(
            refused(&[("VECTISPIRE_PLUGIN_SIGNATURE_REQUIRED", "maybe")]),
            "VECTISPIRE_PLUGIN_SIGNATURE_REQUIRED"
        );
        assert_eq!(
            refused(&[("VECTISPIRE_PLUGIN_REGISTRY", "https://mirror")]),
            "VECTISPIRE_PLUGIN_REGISTRY"
        );
        let kubernetes = config(&[
            ("VECTISPIRE_AGENT_EXECUTOR", "Kubernetes"),
            ("VECTISPIRE_SCANS_NAMESPACE", "scans"),
        ])
        .expect("valid");
        assert!(matches!(kubernetes.kind, ExecutorKind::Kubernetes(_)));
    }
}
