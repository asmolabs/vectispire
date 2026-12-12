//! What an agent and the control plane must agree on — Java's `AgentContract`.
//!
//! The control plane serves an agent of its own minor and of the previous one (decision 0043
//! §2), so the contract is a range. A change the previous agent would not understand is made in
//! two releases: the first raises [`CURRENT`] and keeps the old form beside the new, the next
//! raises [`OLDEST_SERVED`] and deletes it. Never both in one release.

use std::collections::BTreeSet;
use std::ops::RangeInclusive;
use vectispire_kernel::text::java_trim;
use vectispire_kernel::wire_enum;

/// The newest contract this control plane speaks — what its own agent announces.
pub const CURRENT: u32 = 1;
/// The oldest contract this control plane still serves: the previous release's agent's.
pub const OLDEST_SERVED: u32 = 1;

// The two-release rule, held where it is written — a build failure, not a test: the range is never
// empty, never starts at 0 (no number reads as 0), and spans at most two numbers, since a release
// raises `CURRENT` or `OLDEST_SERVED`, never both.
const _: () = assert!(
    OLDEST_SERVED >= 1 && OLDEST_SERVED <= CURRENT && CURRENT <= OLDEST_SERVED + 1,
    "the agent's contract range is one or two numbers, from 1"
);

/// The numbers served, oldest first.
pub const SERVED: RangeInclusive<u32> = OLDEST_SERVED..=CURRENT;

/// The announced number, read strictly: `[1-9][0-9]{0,8}` once trimmed.
#[must_use]
pub fn parse(announced: &str) -> Option<u32> {
    let trimmed = java_trim(announced);
    let well_formed = (1..=9).contains(&trimmed.len())
        && trimmed.bytes().all(|b| b.is_ascii_digit())
        && !trimmed.starts_with('0');
    well_formed.then(|| trimmed.parse().ok()).flatten()
}

/// A contract this control plane serves: the number an agent announced, inside [`SERVED`]. What a
/// task or an answer is shaped by when two forms live side by side — the only way to get one is
/// [`served`], so no form is ever chosen from a number nobody checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Contract(u32);

impl Contract {
    #[must_use]
    pub const fn number(self) -> u32 {
        self.0
    }
}

/// Why an announced contract is not served. Each has its own remedy, because each has its own
/// operator: an agent left behind is updated, a control plane left behind is upgraded first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Nothing announced — or, at a claim, no hello ever recorded one.
    Absent,
    /// Announced, but not a number this protocol writes.
    Unreadable(String),
    /// Older than [`OLDEST_SERVED`]: the agent is more than one release behind.
    Older(u32),
    /// Newer than [`CURRENT`]: the agent was upgraded before its control plane.
    Newer(u32),
}

impl Refusal {
    /// What the operator of the refused agent should do.
    #[must_use]
    pub const fn remedy(&self) -> &'static str {
        match self {
            Self::Newer(_) => "Upgrade the control plane first, then its agents.",
            Self::Absent | Self::Unreadable(_) | Self::Older(_) => "Update the agent.",
        }
    }

    /// The number as the refusal shows it.
    #[must_use]
    pub fn shown(&self) -> String {
        match self {
            Self::Absent => "unknown".to_owned(),
            Self::Unreadable(text) => text.chars().take(32).collect(),
            Self::Older(n) | Self::Newer(n) => n.to_string(),
        }
    }

    /// The hello's sentence — an operator's first diagnostic, so it names both sides and the fix.
    #[must_use]
    pub fn at_hello(&self) -> String {
        format!(
            "This agent speaks contract \"{}\" and Vectispire serves contract {}. {}",
            self.shown(),
            served_range(),
            self.remedy()
        )
    }

    /// The claim's sentence: the number is the one the agent's last hello recorded, since a claim
    /// announces none. Reached by an agent left running across an upgrade that dropped its contract.
    #[must_use]
    pub fn at_claim(&self) -> String {
        match self {
            Self::Absent => format!(
                "This agent never announced its contract, and Vectispire serves contract {}: it says hello \
                 before it claims work. {}",
                served_range(),
                self.remedy()
            ),
            _ => format!(
                "This agent last announced contract \"{}\" and Vectispire serves contract {}, so no work is \
                 handed to it. {}",
                self.shown(),
                served_range(),
                self.remedy()
            ),
        }
    }
}

/// The contract an agent's announcement names, when this control plane serves it.
pub fn served(announced: Option<&str>) -> Result<Contract, Refusal> {
    served_within(announced, &SERVED)
}

/// [`served`] against any range — what the tests hold to a range wider than one number.
fn served_within(
    announced: Option<&str>,
    range: &RangeInclusive<u32>,
) -> Result<Contract, Refusal> {
    let Some(text) = announced.map(java_trim).filter(|t| !t.is_empty()) else {
        return Err(Refusal::Absent);
    };
    let Some(n) = parse(text) else {
        return Err(Refusal::Unreadable(text.to_owned()));
    };
    if n < *range.start() {
        Err(Refusal::Older(n))
    } else if n > *range.end() {
        Err(Refusal::Newer(n))
    } else {
        Ok(Contract(n))
    }
}

/// The range served, as an error message names it.
#[must_use]
pub fn served_range() -> String {
    range_text(&SERVED)
}

fn range_text(range: &RangeInclusive<u32>) -> String {
    if range.start() == range.end() {
        range.end().to_string()
    } else {
        format!("{} to {}", range.start(), range.end())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_number_is_read_strictly() {
        assert_eq!(parse(" 1 "), Some(1));
        assert_eq!(parse("123456789"), Some(123_456_789));
        assert_eq!(parse("01"), None);
        assert_eq!(parse("+1"), None);
        assert_eq!(parse("0"), None);
        assert_eq!(parse("1234567890"), None);
        assert_eq!(parse(""), None);
    }

    /// A range of two, as a release that keeps the old form beside the new serves.
    const TWO: RangeInclusive<u32> = 3..=4;

    #[test]
    fn inside_the_range_the_announced_number_is_the_contract() {
        assert_eq!(served_within(Some("3"), &TWO).map(Contract::number), Ok(3));
        assert_eq!(
            served_within(Some(" 4 "), &TWO).map(Contract::number),
            Ok(4)
        );
    }

    #[test]
    fn below_the_range_the_agent_is_told_to_update() {
        let refused = served_within(Some("2"), &TWO).expect_err("older");
        assert_eq!(refused, Refusal::Older(2));
        assert_eq!(refused.remedy(), "Update the agent.");
    }

    #[test]
    fn above_the_range_the_control_plane_is_upgraded_first() {
        let refused = served_within(Some("5"), &TWO).expect_err("newer");
        assert_eq!(refused, Refusal::Newer(5));
        assert_eq!(
            refused.remedy(),
            "Upgrade the control plane first, then its agents."
        );
    }

    #[test]
    fn absent_or_unreadable_is_refused_never_read_as_the_oldest() {
        for absent in [None, Some(""), Some("   ")] {
            assert_eq!(
                served_within(absent, &TWO),
                Err(Refusal::Absent),
                "{absent:?}"
            );
        }
        assert_eq!(
            served_within(Some(" 03 "), &TWO),
            Err(Refusal::Unreadable("03".to_owned()))
        );
        assert_eq!(Refusal::Absent.remedy(), "Update the agent.");
        assert_eq!(
            Refusal::Unreadable("x".into()).remedy(),
            "Update the agent."
        );
    }

    #[test]
    fn the_range_is_named_as_a_range_once_it_is_one() {
        assert_eq!(range_text(&TWO), "3 to 4");
        assert_eq!(range_text(&(2..=2)), "2");
    }

    /// The agent built from this tree is one the control plane built from it serves, and so is the
    /// oldest — the range's shape itself is a compile-time assertion beside the constants.
    #[test]
    fn this_release_serves_its_own_agent_and_at_most_the_previous_one() {
        assert_eq!(
            served(Some(&CURRENT.to_string())).map(Contract::number),
            Ok(CURRENT)
        );
        assert_eq!(
            served(Some(&OLDEST_SERVED.to_string())).map(Contract::number),
            Ok(OLDEST_SERVED)
        );
        assert_eq!(
            served(Some(&(CURRENT + 1).to_string())),
            Err(Refusal::Newer(CURRENT + 1))
        );
    }

    #[test]
    fn the_sentences_name_both_sides_and_the_fix() {
        assert_eq!(
            Refusal::Newer(2).at_hello(),
            format!(
                "This agent speaks contract \"2\" and Vectispire serves contract {}. Upgrade the control plane \
                 first, then its agents.",
                served_range()
            )
        );
        assert_eq!(
            Refusal::Absent.at_hello(),
            format!(
                "This agent speaks contract \"unknown\" and Vectispire serves contract {}. Update the agent.",
                served_range()
            )
        );
        assert!(
            Refusal::Older(1)
                .at_claim()
                .starts_with("This agent last announced contract \"1\"")
        );
        assert!(
            Refusal::Absent
                .at_claim()
                .contains("it says hello before it claims work")
        );
        assert_eq!(Refusal::Unreadable("y".repeat(40)).shown().len(), 32);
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
        let text = vectispire_kernel::text::java_trim(header?);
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
                        .map(vectispire_kernel::text::java_strip)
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
            .map(|label| vectispire_kernel::text::java_trim(label).to_lowercase())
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
    vectispire_kernel::text::truncate_utf16(text, max).to_owned()
}
