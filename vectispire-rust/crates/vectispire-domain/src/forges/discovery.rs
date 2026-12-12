//! A connection's discoveries (decision 0037 §3): queued, claimed by a control-plane instance under a lease,
//! listing the forge page by page into the connection's snapshot, and ended in the state what happened calls
//! for. **Only `completed` marks a repository gone**, and not even that in a namespace the token could not
//! read: a refusal is not an absence, and a partial listing proves nothing about what it did not reach.
//!
//! **Unknown is not zero** (decision 0007's rule on metadata): a value the forge did not give is stored
//! `null` and shown unknown, never read as small, language-less, not a fork or inactive.

use serde::{Deserialize, Serialize};
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::text::truncate_utf16;
use vectispire_kernel::wire_enum;

/// A run's lease: longer than anything between two renewals.
pub const LEASE: Duration = Duration::minutes(3);
/// How often, at most, a run renews its lease between pages.
pub const RENEWAL: Duration = Duration::seconds(15);
/// How many times a run is taken before a lost one is failed rather than resumed.
pub const MAX_ATTEMPTS: i32 = 3;
/// How many waiting runs a claim reads before it gives up for the turn.
pub const CANDIDATES: i64 = 8;
/// A connection's runs a listing answers when no page is asked.
pub const LISTED: u32 = 50;
/// Thirty minutes per run.
pub const MAX_DURATION: Duration = Duration::minutes(30);
/// Twenty thousand repositories per run: a larger estate is discovered per group.
pub const MAX_REPOSITORIES: usize = 20_000;
/// A rate-limit wait up to a minute is slept inside the run.
pub const MAX_RATE_LIMIT_WAIT: Duration = Duration::seconds(60);

wire_enum! {
    /// Where a discovery stands; exactly one at a time.
    pub enum DiscoveryState {
        Pending => "pending",
        Running => "running",
        Completed => "completed",
        Partial => "partial",
        Failed => "failed",
    }
}

impl DiscoveryState {
    /// Repositories are selected from a run that ended with something to choose from.
    #[must_use]
    pub const fn selectable(self) -> bool {
        matches!(self, Self::Completed | Self::Partial)
    }
}

wire_enum! {
    /// Why a run ended short of `completed`: a closed word a screen reads without parsing a sentence.
    pub enum DiscoveryReason {
        TimeBound => "time_bound",
        RepositoryBound => "repository_bound",
        RateLimited => "rate_limited",
        TokenRejected => "token_rejected",
        DestinationBlocked => "destination_blocked",
        CrossOriginPage => "cross_origin_page",
        ForgeUnavailable => "forge_unavailable",
        ForgeRefused => "forge_refused",
        ConnectionUnusable => "connection_unusable",
        Unsupported => "unsupported",
        ExecutorLost => "executor_lost",
        InternalError => "internal_error",
    }
}

impl DiscoveryReason {
    /// The partial ones are bounds; the failed ones say what to fix.
    #[must_use]
    pub const fn state(self) -> DiscoveryState {
        match self {
            Self::TimeBound | Self::RepositoryBound | Self::RateLimited => DiscoveryState::Partial,
            _ => DiscoveryState::Failed,
        }
    }

    /// A next page elsewhere, an address the guard refuses: how a forge pointing the token elsewhere, or a
    /// name rebound to the internal network, shows itself — recorded `FORGE_CONNECTION_REFUSED`.
    #[must_use]
    pub const fn security_event(self) -> bool {
        matches!(self, Self::CrossOriginPage | Self::DestinationBlocked)
    }
}

/// A namespace the token could not read, and why; `path` `None` for namespaces a forge withheld unnamed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct UnreadableNamespace {
    pub path: Option<String>,
    pub reason: String,
}

/// How many a run records; past it the rest are counted in the last one's place.
const MAX_RECORDED: usize = 100;
const REASON_LENGTH: usize = 500;

fn flat(value: &str) -> String {
    value.replace(['\t', '\r', '\n'], " ").trim().to_owned()
}

impl UnreadableNamespace {
    #[must_use]
    pub fn new(path: Option<&str>, reason: &str) -> Self {
        Self {
            path: path.filter(|p| !p.trim().is_empty()).map(flat),
            reason: truncate_utf16(&flat(reason), REASON_LENGTH).to_owned(),
        }
    }

    /// The column's form: one per line, the path and the reason separated by a tab.
    #[must_use]
    pub fn encode(namespaces: &[Self]) -> Option<String> {
        if namespaces.is_empty() {
            return None;
        }
        let mut kept: Vec<Self> = namespaces.to_vec();
        if kept.len() > MAX_RECORDED {
            let dropped = kept.len() - MAX_RECORDED + 1;
            kept.truncate(MAX_RECORDED - 1);
            kept.push(Self::new(
                None,
                &format!("{dropped} more namespaces could not be read; their repositories are not marked gone either."),
            ));
        }
        Some(
            kept.iter()
                .map(|n| format!("{}\t{}", n.path.as_deref().unwrap_or_default(), n.reason))
                .collect::<Vec<_>>()
                .join("\n"),
        )
    }

    /// The column read back.
    #[must_use]
    pub fn decode(stored: Option<&str>) -> Vec<Self> {
        let Some(stored) = stored.filter(|s| !s.trim().is_empty()) else {
            return Vec::new();
        };
        stored
            .split('\n')
            .map(|line| match line.split_once('\t') {
                Some((path, reason)) => Self::new(Some(path), reason),
                None => Self::new(None, line),
            })
            .collect()
    }
}

/// One discovery as a route shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeDiscoveryView {
    pub id: i64,
    pub connection_id: uuid::Uuid,
    pub state: DiscoveryState,
    pub reason: Option<DiscoveryReason>,
    pub detail: Option<String>,
    pub requested_at: Instant,
    pub requested_by: String,
    pub attempts: i32,
    pub started_at: Option<Instant>,
    pub finished_at: Option<Instant>,
    pub namespaces_seen: i32,
    pub repositories_seen: i32,
    pub repositories_skipped: i32,
    pub requests_made: i32,
    pub rate_limit_wait_seconds: i64,
    pub rate_limit_reset_at: Option<Instant>,
    pub new_count: Option<i32>,
    pub changed_count: Option<i32>,
    /// Written by a completed run only.
    pub gone_count: Option<i32>,
    pub unreadable_namespaces: Vec<UnreadableNamespace>,
}

/// One repository of a connection's snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeRepositoryView {
    pub id: i64,
    pub connection_id: uuid::Uuid,
    pub forge_id: String,
    pub full_path: String,
    pub namespace_path: String,
    pub personal: bool,
    pub name: String,
    pub default_branch: Option<String>,
    pub archived: Option<bool>,
    pub fork: Option<bool>,
    pub visibility: Option<String>,
    pub last_activity_at: Option<Instant>,
    pub language: Option<String>,
    /// Which of the tracked branches the last reading found, sorted; empty when it found none of them, `None`
    /// when the forge did not answer for every one or they were never read — unknown, never none. The default
    /// branch is present whatever this says.
    pub tracked_branches: Option<Vec<String>>,
    /// The tracked names that reading asked about, as the column holds them: the discovery's bookkeeping, which
    /// qualifies `trackedBranches` and is not published.
    #[serde(skip)]
    pub branches_asked: Option<String>,
    /// The repository's last activity when its branches were read: a later one asks them again. Not published.
    #[serde(skip)]
    pub branches_read_activity_at: Option<Instant>,
    pub size_bytes: Option<i64>,
    pub http_url: Option<String>,
    pub ssh_url: Option<String>,
    pub web_url: Option<String>,
    pub first_seen_by: i64,
    pub first_seen_at: Instant,
    pub last_seen_by: i64,
    pub last_seen_at: Instant,
    pub changed_by: Option<i64>,
    pub change_summary: Option<String>,
    pub gone_by: Option<i64>,
    pub gone_at: Option<Instant>,
}

/// One page of a run's repositories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RepositoryPage {
    pub items: Vec<ForgeRepositoryView>,
    pub total: i64,
    pub limit: u32,
    pub offset: u32,
}

wire_enum! {
    /// Which repositories of a run a reader asks for.
    pub enum Change {
        All => "all",
        New => "new",
        Changed => "changed",
        Gone => "gone",
    }
}

impl Change {
    /// A reader's word; blank is `all`.
    ///
    /// # Errors
    /// [`super::FormRefusal`] naming the words.
    pub fn parse(raw: Option<&str>) -> Result<Self, super::FormRefusal> {
        let Some(raw) = raw.filter(|r| !r.trim().is_empty()) else {
            return Ok(Self::All);
        };
        Self::from_wire(&raw.trim().to_lowercase()).ok_or_else(|| {
            super::FormRefusal(format!(
                "\"{}\" is not a change: all, new, changed or gone.",
                raw.trim().chars().take(40).collect::<String>()
            ))
        })
    }
}

/// The widths of the snapshot's columns.
pub const FORGE_ID_LENGTH: usize = 64;
pub const PATH_LENGTH: usize = 1000;
pub const NAME_LENGTH: usize = 255;
const BRANCH_LENGTH: usize = 255;
const VISIBILITY_LENGTH: usize = 20;
pub const LANGUAGE_LENGTH: usize = 100;
const URL_LENGTH: usize = 1024;

/// One repository as a forge listed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredRepository {
    /// The forge's own id — stable across renames and moves, what the snapshot is keyed by.
    pub forge_id: String,
    pub full_path: String,
    pub namespace_path: String,
    /// Held in a user's own namespace: listed, flagged, offered unticked.
    pub personal: bool,
    pub name: String,
    pub default_branch: Option<String>,
    pub archived: Option<bool>,
    pub fork: Option<bool>,
    pub visibility: Option<String>,
    pub last_activity_at: Option<Instant>,
    pub language: Option<String>,
    pub size_bytes: Option<i64>,
    pub http_url: Option<String>,
    pub ssh_url: Option<String>,
    pub web_url: Option<String>,
}

fn within(value: Option<String>, length: usize) -> Option<String> {
    value.filter(|v| !v.trim().is_empty() && v.encode_utf16().count() <= length)
}

impl DiscoveredRepository {
    /// Why it cannot be kept: an id, a path or a name longer than its column — kept cut, a path would name
    /// another repository, so it is skipped and counted.
    #[must_use]
    pub fn unstorable(&self) -> Option<String> {
        let length = |v: &str| v.encode_utf16().count();
        if self.forge_id.trim().is_empty() || length(&self.forge_id) > FORGE_ID_LENGTH {
            return Some(format!(
                "its id is empty or longer than {FORGE_ID_LENGTH} characters"
            ));
        }
        if self.full_path.trim().is_empty()
            || length(&self.full_path) > PATH_LENGTH
            || length(&self.namespace_path) > PATH_LENGTH
        {
            return Some(format!(
                "its path is empty or longer than {PATH_LENGTH} characters"
            ));
        }
        if self.name.trim().is_empty() || length(&self.name) > NAME_LENGTH {
            return Some(format!(
                "its name is empty or longer than {NAME_LENGTH} characters"
            ));
        }
        None
    }

    /// The same repository, every optional value its column cannot hold made unknown: a branch cut short
    /// would be a wrong value, and a wrong value is worse than an unknown one.
    #[must_use]
    pub fn bounded(self) -> Self {
        let earliest = Instant::utc(1970, 1, 2, 0, 0, 0);
        let latest = Instant::utc(9999, 12, 30, 0, 0, 0);
        Self {
            default_branch: within(self.default_branch, BRANCH_LENGTH),
            visibility: within(self.visibility, VISIBILITY_LENGTH).map(|v| v.to_lowercase()),
            last_activity_at: self.last_activity_at.filter(|at| {
                earliest.is_some_and(|e| *at >= e) && latest.is_some_and(|l| *at <= l)
            }),
            language: within(self.language, LANGUAGE_LENGTH),
            size_bytes: self.size_bytes.filter(|size| *size >= 0),
            http_url: within(self.http_url, URL_LENGTH),
            ssh_url: within(self.ssh_url, URL_LENGTH),
            web_url: within(self.web_url, URL_LENGTH),
            ..self
        }
    }

    /// What changed since the snapshot's previous reading, in words. **An unknown is not a change.**
    #[must_use]
    pub fn changes_since(
        &self,
        previous_path: Option<&str>,
        previous_branch: Option<&str>,
        previous_archived: Option<bool>,
        was_gone: bool,
    ) -> Vec<String> {
        let mut changes = Vec::new();
        if was_gone {
            changes.push("seen again after it was gone".to_owned());
        }
        if let Some(path) = previous_path.filter(|path| *path != self.full_path) {
            changes.push(format!("renamed or moved from {path}"));
        }
        if let (Some(before), Some(now)) = (previous_branch, self.default_branch.as_deref())
            && before != now
        {
            changes.push(format!("default branch {before} → {now}"));
        }
        if let (Some(before), Some(now)) = (previous_archived, self.archived)
            && before != now
        {
            changes.push(if now { "archived" } else { "unarchived" }.to_owned());
        }
        changes
    }
}

/// The change summary as its column holds it.
#[must_use]
pub fn change_summary(changes: &[String]) -> String {
    truncate_utf16(&changes.join("; "), 1500).to_owned()
}

/// A detail as its column holds it.
#[must_use]
pub fn detail_column(detail: &str) -> String {
    truncate_utf16(detail, 2000).to_owned()
}

/// A run's detail for one that otherwise completed: what it could not read — so that a screen reading the
/// detail alone does not take a refused organisation for an empty one.
#[must_use]
pub fn unreadable_detail(recorded: &[UnreadableNamespace]) -> Option<String> {
    if recorded.is_empty() {
        return None;
    }
    Some(format!(
        "{} could not be read with this token, and none of their repositories is marked gone: {}",
        if recorded.len() == 1 {
            "1 namespace".to_owned()
        } else {
            format!("{} namespaces", recorded.len())
        },
        recorded
            .iter()
            .map(|n| match &n.path {
                Some(path) => format!("{path} — {}", n.reason),
                None => n.reason.clone(),
            })
            .collect::<Vec<_>>()
            .join("; ")
    ))
}

/// `FORGE_DISCOVERY_REQUESTED`'s sentence.
#[must_use]
pub fn requested_description(
    discovery: i64,
    name: &str,
    connection: uuid::Uuid,
    kind: super::ForgeKind,
    base_url: &str,
) -> String {
    format!(
        "Forge discovery {discovery} requested of connection {name} ({connection}, {} at {base_url}): queued for the control plane.",
        kind.wire_name()
    )
}
