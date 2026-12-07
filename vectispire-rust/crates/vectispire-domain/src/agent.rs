//! What an agent and the control plane must agree on — Java's `AgentContract`.
//!
//! The control plane serves an agent of its own minor and of the previous one (decision 0043
//! §2), so the contract is a range. A change the previous agent would not understand is made in
//! two releases: the first raises [`CURRENT`] and keeps the old form beside the new, the next
//! raises [`OLDEST_SERVED`] and deletes it. Never both in one release.

use crate::text::java_trim;
use std::collections::BTreeSet;

pub const CURRENT: u32 = 1;
pub const OLDEST_SERVED: u32 = 1;

/// The announced number, read strictly: `[1-9][0-9]{0,8}` once trimmed.
#[must_use]
pub fn parse(announced: &str) -> Option<u32> {
    let trimmed = java_trim(announced);
    let well_formed = (1..=9).contains(&trimmed.len())
        && trimmed.bytes().all(|b| b.is_ascii_digit())
        && !trimmed.starts_with('0');
    well_formed.then(|| trimmed.parse().ok()).flatten()
}

#[must_use]
pub fn is_compatible(announced: &str) -> bool {
    parse(announced).is_some_and(|n| (OLDEST_SERVED..=CURRENT).contains(&n))
}

/// The range served, as an error message names it.
#[must_use]
pub fn served() -> String {
    if OLDEST_SERVED == CURRENT {
        CURRENT.to_string()
    } else {
        format!("{OLDEST_SERVED} to {CURRENT}")
    }
}

/// What the operator of a refused agent should do.
#[must_use]
pub fn remedy(announced: &str) -> &'static str {
    if parse(announced).is_some_and(|n| n > CURRENT) {
        "Upgrade the control plane first, then its agents."
    } else {
        "Update the agent."
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_number_is_read_strictly() {
        assert_eq!(parse(" 1 "), Some(1));
        assert_eq!(parse("01"), None);
        assert_eq!(parse("+1"), None);
        assert_eq!(parse("1234567890"), None);
        assert!(is_compatible("1"));
        assert!(!is_compatible("2"));
        assert_eq!(
            remedy("2"),
            "Upgrade the control plane first, then its agents."
        );
        assert_eq!(remedy("x"), "Update the agent.");
    }

    #[test]
    fn the_limit_header_is_read_as_java_reads_it() {
        use super::concurrency::parse_header;
        assert_eq!(parse_header(Some(" 4 ")), Some(4));
        assert_eq!(parse_header(Some("+3")), Some(3));
        assert_eq!(parse_header(Some("0")), Some(1), "clamped, never a pause");
        assert_eq!(parse_header(Some("99")), Some(16));
        assert_eq!(parse_header(Some("four")), None);
        assert_eq!(parse_header(Some(" ")), None);
        assert_eq!(parse_header(None), None);
    }
}

// ---- the agent, as the protocol knows it ---------------------------------------------------

use serde::{Deserialize, Serialize};

/// An agent's id: a UUID, written in `t_agent.id` as its 36 characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AgentId(pub uuid::Uuid);

impl std::fmt::Display for AgentId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// How many scans an agent runs at once — Java's `AgentConcurrency`.
pub mod concurrency {
    pub const MIN: i32 = 1;
    pub const MAX: i32 = 16;
    pub const DEFAULT: i32 = 1;

    /// The header every answer to a poll carries the agent's limit in.
    pub const HEADER: &str = "X-Vectispire-Max-Concurrent";

    /// What a stored value means: absent or below the floor is the default, above the ceiling the
    /// ceiling.
    #[must_use]
    pub fn effective(stored: Option<i32>) -> i32 {
        match stored {
            Some(n) if n >= MIN => n.min(MAX),
            _ => DEFAULT,
        }
    }

    /// The header as the agent reads it — Java's `AgentConcurrency.parse`: trimmed, `Integer.parseInt`
    /// (a sign accepted), then clamped as a stored value is. `None` when absent or unreadable: an older
    /// control plane sent none and applied no limit, and the agent keeps what its hello said.
    #[must_use]
    pub fn parse_header(header: Option<&str>) -> Option<i32> {
        let text = crate::text::java_trim(header?);
        let n: i32 = text.parse().ok()?;
        Some(effective(Some(n)))
    }
}

wire_enum! {
    /// Whether an agent is handed a repository's own credential (`delegated`) or clones with its
    /// machine's (`local`).
    pub enum CredentialsMode {
        Local => "local",
        Delegated => "delegated",
    }
}

impl CredentialsMode {
    /// An unreadable mode reads as `local` — never `delegated`: the safe reading of "I do not know
    /// what this agent is allowed" is "not the deployment key".
    #[must_use]
    pub fn read(stored: &str) -> Self {
        Self::from_wire(stored).unwrap_or(Self::Local)
    }

    #[must_use]
    pub const fn delivers_credentials(self) -> bool {
        matches!(self, Self::Delegated)
    }
}

wire_enum! {
    /// What an executor can scan.
    pub enum ExecutorTarget {
        Repository => "repository",
        Container => "container",
    }
}

/// One way an agent can run scanners, as it reports it. **Stored as Java's Jackson writes it** —
/// `t_agent.executors`, which the Java control plane reads to decide what the agent may claim — so
/// the fields keep that order and an absent `detail` is written `null`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Executor {
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub available: bool,
    /// As sent: unknown names are dropped when bounded, never refused.
    #[serde(default, deserialize_with = "nulls_dropped")]
    pub targets: Vec<String>,
    #[serde(default)]
    pub detail: Option<String>,
}

fn nulls_dropped<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<String>, D::Error> {
    let values: Option<Vec<Option<String>>> = Option::deserialize(deserializer)?;
    Ok(values.unwrap_or_default().into_iter().flatten().collect())
}

/// What an agent reports it can run — Java's `WorkerExecutors`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Executors(pub Vec<Executor>);

impl Executors {
    pub const MAX_EXECUTORS: usize = 8;
    pub const MAX_KIND_LENGTH: usize = 20;
    pub const MAX_DETAIL_LENGTH: usize = 500;

    /// Clipped, never refused: an agent describing itself cannot be corrected from this side, and
    /// refusing would drop its heartbeat over a display field. A detail is scrubbed of secrets.
    #[must_use]
    pub fn bounded(&self) -> Self {
        Self(
            self.0
                .iter()
                .take(Self::MAX_EXECUTORS)
                .map(|executor| {
                    let kind = executor
                        .kind
                        .as_deref()
                        .map(crate::text::java_strip)
                        .unwrap_or_default();
                    let detail = executor
                        .detail
                        .as_deref()
                        .map(|d| crate::failure::scrub(d, &[]))
                        .unwrap_or_default();
                    Executor {
                        kind: Some(clip(kind, Self::MAX_KIND_LENGTH)),
                        available: executor.available,
                        targets: executor
                            .known_targets()
                            .iter()
                            .map(|t| t.wire_name().to_owned())
                            .collect(),
                        detail: (!detail.is_empty())
                            .then(|| clip(&detail, Self::MAX_DETAIL_LENGTH)),
                    }
                })
                .collect(),
        )
    }

    /// The stored form: a JSON array, as Jackson writes the list.
    #[must_use]
    pub fn to_stored(&self) -> String {
        serde_json::to_string(&self.0).unwrap_or_else(|_| "[]".to_owned())
    }
}

impl Executors {
    /// The stored column read back — Java's `WorkerExecutors.read`. Unreadable reads as absent, and
    /// the agent then claims as before: only the control plane writes the column, so an unreadable
    /// value is a row edited by hand, and keeping an agent from every scan over it would be worse.
    #[must_use]
    pub fn read(stored: Option<&str>) -> Option<Self> {
        let stored = stored.filter(|s| !s.trim().is_empty())?;
        serde_json::from_str::<Vec<Executor>>(stored).ok().map(Self)
    }

    /// What an agent may be handed: every kind of target when it never said (an agent older than
    /// the announcement claims as it always did, decision 0043 §2), else what its available
    /// executors run. Empty claims nothing.
    #[must_use]
    pub fn claimable(announced: Option<&Self>) -> BTreeSet<ExecutorTarget> {
        match announced {
            None => [ExecutorTarget::Repository, ExecutorTarget::Container].into(),
            Some(executors) => executors
                .0
                .iter()
                .filter(|e| e.available)
                .flat_map(Executor::known_targets)
                .collect(),
        }
    }
}

/// An agent's labels, as Java's `AgentLabels.parse` reads them: split on commas, trimmed, lower
/// case, blanks dropped — "Production" typed on one screen and "production" on another must meet,
/// or a scan waits for ever for an agent that is right there.
#[must_use]
pub fn labels(raw: Option<&str>) -> Vec<String> {
    raw.map(|raw| {
        raw.split(',')
            .map(|label| crate::text::java_trim(label).to_lowercase())
            .filter(|label| !label.is_empty())
            .collect()
    })
    .unwrap_or_default()
}

impl Executor {
    /// The targets this build knows, in order, once each.
    #[must_use]
    pub fn known_targets(&self) -> Vec<ExecutorTarget> {
        let mut known = Vec::new();
        for target in self
            .targets
            .iter()
            .filter_map(|t| ExecutorTarget::from_wire(t))
        {
            if !known.contains(&target) {
                known.push(target);
            }
        }
        known
    }
}

/// Java's `substring(0, max)`: UTF-16 units, a pair kept whole.
fn clip(text: &str, max: usize) -> String {
    crate::text::truncate_utf16(text, max).to_owned()
}
