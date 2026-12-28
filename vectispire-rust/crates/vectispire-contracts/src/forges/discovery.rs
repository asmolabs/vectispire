//! The wire side of the domain's `forges::discovery`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::forges::discovery`.

use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::wire_enum;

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

/// A namespace the token could not read, and why; `path` `None` for namespaces a forge withheld unnamed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct UnreadableNamespace {
    pub path: Option<String>,
    pub reason: String,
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
