//! The wire side of the domain's `agent`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::agent`.

use vectispire_kernel::wire_enum;

use serde::Deserialize;
use serde::Serialize;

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

pub fn nulls_dropped<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<String>, D::Error> {
    let values: Option<Vec<Option<String>>> = Option::deserialize(deserializer)?;
    Ok(values.unwrap_or_default().into_iter().flatten().collect())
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
        let text = vectispire_kernel::text::java_trim(header?);
        let n: i32 = text.parse().ok()?;
        Some(effective(Some(n)))
    }
}
