//! The wire side of the domain's `agent_activity`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::agent_activity`.

use crate::target::TargetKind;
use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct PendingScan {
    pub scan_id: i64,
    pub target_kind: TargetKind,
    pub target_id: i64,
    pub target_name: String,
    pub branch: Option<String>,
    pub required_label: Option<String>,
    pub queued_at: Instant,
    pub wait_seconds: i64,
    /// Some enabled, online agent carries its label (or it requires none).
    pub routable: bool,
    pub position_in_queue: usize,
    /// Some online, enabled worker serving its label can run its kind of target now.
    pub executor_available: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct QueueStats {
    pub total_agents: usize,
    pub online_agents: usize,
    pub busy_agents: usize,
    pub idle_agents: usize,
    pub running_scans: usize,
    pub pending_scans: usize,
    pub completed_last_24h: i64,
    pub average_duration_seconds: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Activity {
    pub running: Vec<RunningScan>,
    pub pending: Vec<PendingScan>,
    pub stats: QueueStats,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct UnroutableLabel {
    pub label: String,
    pub queued: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct UnservedCredentialedScans {
    pub scans: i64,
    /// Sorted, the empty string standing for "no label".
    pub labels: Vec<String>,
    /// The enabled agents that would take them but hold no sealing key signed by their pinned key.
    pub kept_agents: Vec<String>,
}

impl UnservedCredentialedScans {
    /// The warning's sentence, Java's words.
    #[must_use]
    pub fn warning(&self) -> String {
        let labels: Vec<&str> = self
            .labels
            .iter()
            .map(|label| if label.is_empty() { "none" } else { label })
            .collect();
        let kept = if self.kept_agents.is_empty() {
            "No enabled agent serves them.".to_owned()
        } else {
            format!(
                "Enabled agents that would take them but hold no verified sealing key: {}.",
                self.kept_agents.join(", ")
            )
        };
        format!(
            "{} scan(s) of repositories carrying a credential are waiting, and no executor able to be handed it \
             serves them (required label: {}). {kept} Pin a signing key and update a delegated agent, or run a local \
             agent or the built-in worker; the gauge vectispire.scans.credential.unserved counts them.",
            self.scans,
            labels.join(", ")
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RunningScan {
    pub scan_id: i64,
    pub target_kind: TargetKind,
    pub target_id: i64,
    pub target_name: String,
    pub branch: Option<String>,
    pub agent_id: Option<String>,
    pub agent_name: String,
    pub claimed_at: Instant,
    pub duration_seconds: i64,
    pub required_label: Option<String>,
}
