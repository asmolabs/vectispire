//! What the queue is doing, and why a scan waits — the agents screen's activity, the labels nobody serves
//! and the credentialed scans no capable executor can take (Java's `AgentAdministrationService.activity`,
//! `unroutable`, `builtInWorker` and `CredentialedBacklog`).
//!
//! **Without these the wait is silent**: a scan requiring a label no enabled agent carries, or a credential
//! no agent can be handed, queues for ever while the repositories page says "waiting".
//!
//! **The built-in worker counts only when it runs** ([`BuiltInTaker`], Java's `BuiltInWorker`): switched on, it
//! serves its labels and takes the kinds of target its executor ran at its last round; switched off it serves
//! nothing — counting its labels anyway hid the scans that wait for ever behind a label only it carries.
//!
//! **A screen's routes**: camelCase, the scans' target kind as `repository`/`container`.

use crate::agent::{Executor, ExecutorTarget, Executors, labels};
use crate::agent_admin::is_online;
use crate::target::TargetKind;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use vectispire_kernel::instant::{Duration, Instant};

/// An agent row as the activity reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRow {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub labels: Option<String>,
    pub executors: Option<String>,
    pub last_seen_at: Option<Instant>,
    /// Whether a credential can be handed to it: it receives none, or holds a usable sealing key — decided
    /// by the server, which holds the key reader.
    pub seals_credentials: bool,
}

/// The built-in worker as the queue counts it, **while it runs** — `None` everywhere it does not: the labels
/// it serves (its configuration's) and the kinds of target it can be handed now (every kind before its first
/// round has asked its executor, as for an agent that never said).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BuiltInTaker {
    pub labels: BTreeSet<String>,
    pub targets: BTreeSet<ExecutorTarget>,
}

/// What the activity calls a scan's claimant that is no agent: the built-in worker, whose claimant is its
/// host and a suffix (`host/1a2b3c4d`) — an agent's is its id, which carries no slash.
fn claimant_name(id: &str) -> String {
    if id.eq_ignore_ascii_case("worker") || id.eq_ignore_ascii_case("built-in") {
        return "Built-in Worker".to_owned();
    }
    match id.split_once('/') {
        Some((host, _)) => format!("Built-in Worker ({host})"),
        None => format!("Agent {id}"),
    }
}

/// A scan queued or running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveScan {
    pub id: i64,
    pub scanning: bool,
    pub repository_id: Option<i64>,
    pub container_id: Option<i64>,
    pub target_name: Option<String>,
    pub branch: Option<String>,
    pub required_label: Option<String>,
    pub claimed_by: Option<String>,
    pub claimed_at: Option<Instant>,
    pub created_at: Instant,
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

/// The last day's completed scans, as the store counts them.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LastDay {
    pub completed: i64,
    pub average_duration_ms: Option<f64>,
}

const fn kind_of(target: ExecutorTarget) -> TargetKind {
    match target {
        ExecutorTarget::Repository => TargetKind::Repository,
        ExecutorTarget::Container => TargetKind::Container,
    }
}

fn required(label: Option<&String>) -> Option<&str> {
    label
        .map(String::as_str)
        .filter(|l| !vectispire_kernel::text::java_strip(l).is_empty())
}

impl Activity {
    /// The queue as it stands at `now`: running scans and pending ones oldest first, each pending scan with
    /// whether anybody could take it.
    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub fn of(
        agents: &[AgentRow],
        worker: Option<&BuiltInTaker>,
        scans: Vec<ActiveScan>,
        last_day: LastDay,
        now: Instant,
    ) -> Self {
        let mut online = 0;
        let mut served: HashSet<String> = HashSet::new();
        let mut takers: Vec<(HashSet<String>, BTreeSet<TargetKind>)> = Vec::new();
        let names: HashMap<&str, &str> = agents
            .iter()
            .map(|a| (a.id.as_str(), a.name.as_str()))
            .collect();
        for agent in agents.iter().filter(|a| is_online(a.last_seen_at, now)) {
            online += 1;
            if agent.enabled {
                let carried: HashSet<String> =
                    labels(agent.labels.as_deref()).into_iter().collect();
                served.extend(carried.iter().cloned());
                let runs =
                    Executors::claimable(Executors::read(agent.executors.as_deref()).as_ref())
                        .into_iter()
                        .map(kind_of)
                        .collect();
                takers.push((carried, runs));
            }
        }
        if let Some(worker) = worker {
            served.extend(worker.labels.iter().cloned());
            takers.push((
                worker.labels.iter().cloned().collect(),
                worker.targets.iter().copied().map(kind_of).collect(),
            ));
        }
        let mut running = Vec::new();
        let mut pending = Vec::new();
        let mut busy: HashSet<String> = HashSet::new();
        for scan in scans {
            let (target_kind, target_id) = match (scan.repository_id, scan.container_id) {
                (Some(id), _) => (TargetKind::Repository, id),
                (None, Some(id)) => (TargetKind::Container, id),
                (None, None) => continue,
            };
            let target_name = scan
                .target_name
                .clone()
                .unwrap_or_else(|| match target_kind {
                    TargetKind::Repository => format!("Repository #{target_id}"),
                    TargetKind::Container => format!("Container #{target_id}"),
                });
            if scan.scanning {
                let agent_name = scan.claimed_by.as_deref().map_or_else(
                    || "Unknown Worker".to_owned(),
                    |id| {
                        names
                            .get(id)
                            .map_or_else(|| claimant_name(id), |name| (*name).to_owned())
                    },
                );
                if let Some(id) = &scan.claimed_by {
                    busy.insert(id.clone());
                }
                running.push(RunningScan {
                    scan_id: scan.id,
                    target_kind,
                    target_id,
                    target_name,
                    branch: scan.branch,
                    agent_id: scan.claimed_by,
                    agent_name,
                    claimed_at: scan.claimed_at.unwrap_or(scan.created_at),
                    duration_seconds: scan
                        .claimed_at
                        .map_or(0, |at| (now - at).whole_seconds().max(0)),
                    required_label: scan.required_label,
                });
            } else {
                let label = required(scan.required_label.as_ref());
                pending.push(PendingScan {
                    scan_id: scan.id,
                    target_kind,
                    target_id,
                    target_name,
                    branch: scan.branch.clone(),
                    queued_at: scan.created_at,
                    wait_seconds: (now - scan.created_at).whole_seconds().max(0),
                    routable: label.is_none_or(|l| served.contains(l)),
                    position_in_queue: pending.len() + 1,
                    executor_available: takers.iter().any(|(carried, runs)| {
                        label.is_none_or(|l| carried.contains(l)) && runs.contains(&target_kind)
                    }),
                    required_label: scan.required_label,
                });
            }
        }
        let busy_agents = agents
            .iter()
            .filter(|a| busy.contains(&a.id) && is_online(a.last_seen_at, now))
            .count();
        Self {
            stats: QueueStats {
                total_agents: agents.len(),
                online_agents: online,
                busy_agents,
                idle_agents: online.saturating_sub(busy_agents),
                running_scans: running.len(),
                pending_scans: pending.len(),
                completed_last_24h: last_day.completed,
                average_duration_seconds: last_day
                    .average_duration_ms
                    .map_or(0, |ms| (ms / 1000.0).round() as i64),
            },
            running,
            pending,
        }
    }
}

/// The day the activity's figures cover.
#[must_use]
pub fn last_day_since(now: Instant) -> Instant {
    now - Duration::hours(24)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct UnroutableLabel {
    pub label: String,
    pub queued: i64,
}

/// The pending scans nobody can take, by the label they require: no enabled agent carries it, nor the
/// built-in worker while it runs. A scan requiring no label is anybody's.
#[must_use]
pub fn unroutable(
    agents: &[AgentRow],
    worker: Option<&BuiltInTaker>,
    pending_by_label: &[(String, i64)],
) -> Vec<UnroutableLabel> {
    let served: HashSet<String> = agents
        .iter()
        .filter(|a| a.enabled)
        .flat_map(|a| labels(a.labels.as_deref()))
        .chain(worker.into_iter().flat_map(|w| w.labels.iter().cloned()))
        .collect();
    pending_by_label
        .iter()
        .filter(|(label, _)| !served.contains(label))
        .map(|(label, queued)| UnroutableLabel {
            label: label.clone(),
            queued: *queued,
        })
        .collect()
}

/// Waiting repository scans, grouped by repository and required label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitingScans {
    pub required_label: Option<String>,
    pub repository_id: i64,
    pub scans: i64,
    /// The repository has a deploy key or a token.
    pub carries_credentials: bool,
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

/// `CredentialedBacklog.unserved`: the waiting repository scans carrying a credential that no executor able to
/// be handed one serves — an enabled agent that receives none or holds a verified sealing key, and the
/// built-in worker while it runs, which runs in this process and is handed every credential. An executor
/// that is enabled but silent still counts: whether it is up is the agents screen's question.
#[must_use]
pub fn unserved(
    agents: &[AgentRow],
    worker: Option<&BuiltInTaker>,
    waiting: &[WaitingScans],
) -> UnservedCredentialedScans {
    let enabled: Vec<&AgentRow> = agents.iter().filter(|a| a.enabled).collect();
    let capable: Vec<&&AgentRow> = enabled.iter().filter(|a| a.seals_credentials).collect();
    let served: HashSet<String> = capable
        .iter()
        .flat_map(|a| labels(a.labels.as_deref()))
        .chain(worker.into_iter().flat_map(|w| w.labels.iter().cloned()))
        .collect();
    // A scan requiring no label goes to anybody, so any capable executor serves it; one requiring a label
    // goes only to an executor carrying it — the claim's own `is null or in (labels)`.
    let any_capable = worker.is_some() || !capable.is_empty();
    let needing: Vec<&WaitingScans> = waiting
        .iter()
        .filter(|row| {
            !any_capable
                || row
                    .required_label
                    .as_ref()
                    .is_some_and(|l| !served.contains(l))
        })
        .filter(|row| row.carries_credentials)
        .collect();
    if needing.is_empty() {
        return UnservedCredentialedScans::default();
    }
    let labels_needed: BTreeSet<String> = needing
        .iter()
        .map(|row| row.required_label.clone().unwrap_or_default())
        .collect();
    let mut kept: Vec<String> = enabled
        .iter()
        .filter(|a| !a.seals_credentials)
        .filter(|a| {
            let carried = labels(a.labels.as_deref());
            needing.iter().any(|row| {
                row.required_label
                    .as_ref()
                    .is_none_or(|l| carried.contains(l))
            })
        })
        .map(|a| a.name.clone())
        .collect();
    kept.sort();
    UnservedCredentialedScans {
        scans: needing.iter().map(|row| row.scans).sum(),
        labels: labels_needed.into_iter().collect(),
        kept_agents: kept,
    }
}

/// The built-in worker's state, for the agents screen: it is not a row of the agents table, and its executor
/// is this instance's daemon — another instance of the control plane answers for its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct BuiltInWorkerState {
    /// `VECTISPIRE_EMBEDDED_WORKER`.
    pub enabled: bool,
    /// Switched on with an executor: the one case in which it claims anything.
    pub runs_scans: bool,
    /// What its executor answered at its last round — empty before the first.
    pub executors: Vec<Executor>,
    /// When that was; `None` with no answer yet.
    pub checked_at: Option<Instant>,
}

impl BuiltInWorkerState {
    /// Switched off: scanning nothing, with no executor to ask.
    #[must_use]
    pub const fn absent() -> Self {
        Self {
            enabled: false,
            runs_scans: false,
            executors: Vec::new(),
            checked_at: None,
        }
    }
}

/// How long a warning about the same credentialed backlog stays said — Java's `CredentialedBacklogTask.QUIET`.
pub const BACKLOG_QUIET: Duration = Duration::minutes(15);

/// What a turn of the credentialed backlog's watch says in the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Say {
    /// Said already, or nothing to say.
    Nothing,
    Warning,
    /// The backlog fell back to zero after a warning: the last word in the log is the true one.
    Cleared,
}

/// The watch's memory of what it last said — Java's `CredentialedBacklogTask.decide`. **Rate-limited**: a
/// minute-by-minute warning about a state that lasts until somebody updates an agent teaches people to filter
/// the logger out. Said again when the quiet passed or the count grew, and once when it falls back to zero.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BacklogWarning {
    last_warned: Option<Instant>,
    count: i64,
}

impl BacklogWarning {
    pub fn decide(&mut self, scans: i64, now: Instant) -> Say {
        if scans == 0 {
            if self.last_warned.take().is_none() {
                return Say::Nothing;
            }
            self.count = 0;
            return Say::Cleared;
        }
        let due = self
            .last_warned
            .is_none_or(|warned| now >= warned + BACKLOG_QUIET || scans > self.count);
        if !due {
            return Say::Nothing;
        }
        self.last_warned = Some(now);
        self.count = scans;
        Say::Warning
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn at(second: u8) -> Instant {
        Instant::utc(2026, 6, 1, 12, 0, second).expect("instant")
    }

    fn agent(id: &str, labels: Option<&str>, online: bool, seals: bool) -> AgentRow {
        AgentRow {
            id: id.into(),
            name: format!("agent-{id}"),
            enabled: true,
            labels: labels.map(str::to_owned),
            executors: None,
            last_seen_at: online.then(|| at(0)),
            seals_credentials: seals,
        }
    }

    fn scan(id: i64, scanning: bool, label: Option<&str>, claimed_by: Option<&str>) -> ActiveScan {
        ActiveScan {
            id,
            scanning,
            repository_id: Some(1),
            container_id: None,
            target_name: None,
            branch: Some("main".into()),
            required_label: label.map(str::to_owned),
            claimed_by: claimed_by.map(str::to_owned),
            claimed_at: claimed_by.map(|_| at(10)),
            created_at: at(5),
        }
    }

    #[test]
    fn a_pending_scan_says_whether_anybody_could_take_it() {
        let agents = [
            agent("a", Some("eu"), true, true),
            agent("b", Some("us"), false, true),
        ];
        let scans = vec![
            scan(1, true, None, Some("a")),
            scan(2, false, Some("eu"), None),
            scan(3, false, Some("us"), None),
            scan(4, false, None, None),
        ];
        let activity = Activity::of(
            &agents,
            None,
            scans,
            LastDay {
                completed: 3,
                average_duration_ms: Some(1_500.0),
            },
            at(30),
        );
        assert_eq!(activity.running[0].agent_name, "agent-a");
        assert_eq!(activity.running[0].duration_seconds, 20);
        let routable: Vec<(i64, bool, bool, usize)> = activity
            .pending
            .iter()
            .map(|p| {
                (
                    p.scan_id,
                    p.routable,
                    p.executor_available,
                    p.position_in_queue,
                )
            })
            .collect();
        assert_eq!(
            routable,
            vec![(2, true, true, 1), (3, false, false, 2), (4, true, true, 3)]
        );
        assert_eq!(activity.pending[0].target_name, "Repository #1");
        assert_eq!(
            activity.stats,
            QueueStats {
                total_agents: 2,
                online_agents: 1,
                busy_agents: 1,
                idle_agents: 0,
                running_scans: 1,
                pending_scans: 3,
                completed_last_24h: 3,
                average_duration_seconds: 2,
            }
        );
    }

    #[test]
    fn a_label_nobody_enabled_carries_is_unroutable() {
        let mut off = agent("c", Some("asia"), true, true);
        off.enabled = false;
        let agents = [agent("a", Some("eu"), false, true), off];
        let found = unroutable(&agents, None, &[("eu".into(), 2), ("asia".into(), 5)]);
        assert_eq!(
            found,
            vec![UnroutableLabel {
                label: "asia".into(),
                queued: 5
            }]
        );
    }

    #[test]
    fn a_credentialed_scan_waits_for_a_capable_executor() {
        let waiting = [
            WaitingScans {
                required_label: None,
                repository_id: 1,
                scans: 2,
                carries_credentials: true,
            },
            WaitingScans {
                required_label: Some("eu".into()),
                repository_id: 2,
                scans: 1,
                carries_credentials: true,
            },
            WaitingScans {
                required_label: None,
                repository_id: 3,
                scans: 4,
                carries_credentials: false,
            },
        ];
        // Nobody capable: every credentialed scan waits, and the delegated agent without a key is named.
        let none = unserved(&[agent("a", None, true, false)], None, &waiting);
        assert_eq!(none.scans, 3);
        assert_eq!(none.labels, vec!["".to_owned(), "eu".to_owned()]);
        assert_eq!(none.kept_agents, vec!["agent-a".to_owned()]);
        // A capable agent without the label: only the labelled scan waits.
        let some = unserved(
            &[
                agent("b", None, true, true),
                agent("c", Some("eu"), true, false),
            ],
            None,
            &waiting,
        );
        assert_eq!(
            (some.scans, some.labels.clone(), some.kept_agents.clone()),
            (1, vec!["eu".into()], vec!["agent-c".into()])
        );
        assert_eq!(
            unserved(&[agent("d", Some("eu"), true, true)], None, &waiting),
            UnservedCredentialedScans::default()
        );
    }

    fn worker(labels: &[&str], targets: &[ExecutorTarget]) -> BuiltInTaker {
        BuiltInTaker {
            labels: labels.iter().map(|l| (*l).to_owned()).collect(),
            targets: targets.iter().copied().collect(),
        }
    }

    #[test]
    fn the_built_in_worker_counts_only_while_it_runs() {
        // Java's UnroutableWorkerTest and CredentialedBacklogTest: switched off, the worker's labels are served
        // by nobody; running, it serves them, and it takes every credential.
        let pending = [("dmz".to_owned(), 3)];
        assert_eq!(unroutable(&[], None, &pending).len(), 1);
        let running = worker(&["dmz"], &[ExecutorTarget::Repository]);
        assert!(unroutable(&[], Some(&running), &pending).is_empty());

        let waiting = [
            WaitingScans {
                required_label: None,
                repository_id: 1,
                scans: 1,
                carries_credentials: true,
            },
            WaitingScans {
                required_label: Some("dmz".into()),
                repository_id: 2,
                scans: 1,
                carries_credentials: true,
            },
        ];
        let edge = agent("e", Some("dmz"), true, false);
        assert_eq!(
            unserved(std::slice::from_ref(&edge), None, &waiting).scans,
            2
        );
        // Running without the label: the unlabelled scan is its, the dmz one waits and the agent is named.
        let unlabelled = worker(&[], &[]);
        assert_eq!(
            unserved(std::slice::from_ref(&edge), Some(&unlabelled), &waiting),
            UnservedCredentialedScans {
                scans: 1,
                labels: vec!["dmz".into()],
                kept_agents: vec!["agent-e".into()],
            }
        );
        assert_eq!(
            unserved(&[edge], Some(&running), &waiting),
            UnservedCredentialedScans::default()
        );
    }

    #[test]
    fn a_pending_scan_the_running_worker_can_take_is_available_and_its_claim_is_named() {
        let mut image = scan(2, false, None, None);
        image.repository_id = None;
        image.container_id = Some(9);
        let scans = vec![
            scan(1, true, None, Some("ci-host/1a2b3c4d")),
            image,
            scan(3, false, None, None),
        ];
        let last_day = LastDay {
            completed: 0,
            average_duration_ms: None,
        };
        let repositories_only = worker(&[], &[ExecutorTarget::Repository]);
        let activity = Activity::of(
            &[],
            Some(&repositories_only),
            scans.clone(),
            last_day,
            at(30),
        );
        assert_eq!(activity.running[0].agent_name, "Built-in Worker (ci-host)");
        let available: Vec<bool> = activity
            .pending
            .iter()
            .map(|p| p.executor_available)
            .collect();
        assert_eq!(
            available,
            vec![false, true],
            "the image waits for an executor exporting images"
        );
        let idle = Activity::of(&[], None, scans, last_day, at(30));
        assert!(idle.pending.iter().all(|p| !p.executor_available));
    }

    #[test]
    fn the_backlog_warning_is_said_once_a_quarter_hour_again_when_it_grows_and_once_cleared() {
        let mut watch = BacklogWarning::default();
        assert_eq!(watch.decide(0, at(0)), Say::Nothing);
        assert_eq!(watch.decide(2, at(0)), Say::Warning);
        assert_eq!(watch.decide(2, at(59)), Say::Nothing);
        assert_eq!(watch.decide(1, at(59)), Say::Nothing, "fewer is not news");
        assert_eq!(watch.decide(3, at(59)), Say::Warning, "more is");
        let later = at(59) + BACKLOG_QUIET;
        assert_eq!(watch.decide(3, later - Duration::seconds(1)), Say::Nothing);
        assert_eq!(watch.decide(3, later), Say::Warning);
        assert_eq!(watch.decide(0, later), Say::Cleared);
        assert_eq!(watch.decide(0, later), Say::Nothing);
    }

    #[test]
    fn the_backlog_warning_says_java_s_sentence() {
        let unserved = UnservedCredentialedScans {
            scans: 2,
            labels: vec![String::new(), "dmz".into()],
            kept_agents: vec!["edge".into()],
        };
        assert_eq!(
            unserved.warning(),
            "2 scan(s) of repositories carrying a credential are waiting, and no executor able to be handed it serves \
             them (required label: none, dmz). Enabled agents that would take them but hold no verified sealing key: \
             edge. Pin a signing key and update a delegated agent, or run a local agent or the built-in worker; the \
             gauge vectispire.scans.credential.unserved counts them."
        );
        let nobody = UnservedCredentialedScans {
            kept_agents: Vec::new(),
            ..unserved
        };
        assert!(
            nobody
                .warning()
                .contains("(required label: none, dmz). No enabled agent serves them. Pin")
        );
    }
}
