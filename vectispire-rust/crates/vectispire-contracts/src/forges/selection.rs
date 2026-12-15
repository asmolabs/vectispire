//! The wire side of the domain's `forges::selection`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::forges::selection`.

use super::discovery::ForgeRepositoryView;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use uuid::Uuid;
use vectispire_kernel::instant::Duration;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// The filters that may meet a value the forge did not give.
    pub enum Judged {
        Archived => "archived",
        Fork => "fork",
        Activity => "activity",
        Language => "language",
        Visibility => "visibility",
        Branch => "branch",
    }
}

/// The selection table's filters as a request spells them; blank is each one's default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SelectionFilters {
    #[serde(default)]
    pub archived: Option<String>,
    #[serde(default)]
    pub forks: Option<String>,
    #[serde(default)]
    pub inactive_days: Option<i32>,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub visibility: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub personal: Option<String>,
    #[serde(default)]
    pub present: Option<String>,
    /// Tracked branch names: only repositories having any one of them — not all: "has master or develop" is the
    /// question a person importing both asks. A repository whose branches the forge did not say is left out and
    /// counted unjudged, unless one of the names is its default branch, which needs no reading.
    #[serde(default)]
    pub branches: Option<Vec<String>>,
}

wire_enum! {
    /// Why a discovered repository is not offered, or not imported, as a new target.
    pub enum ImportSkip {
        AlreadyImported => "already_imported",
        AlreadyPresent => "already_present",
        NoDefaultBranch => "no_default_branch",
        NoCloneUrl => "no_clone_url",
        DuplicateInSelection => "duplicate_in_selection",
        /// An import asked for a tracked branch the discovery read as absent from this repository: no target on a
        /// branch nobody saw.
        BranchAbsent => "branch_absent",
        /// An import asked for a tracked branch the forge did not say whether this repository has — a token that
        /// may not read its branches, an error, a discovery that has not asked yet. Unknown is neither absent nor
        /// present: no target is created on it until a discovery has seen it.
        BranchUnknown => "branch_unknown",
    }
}

/// One repository as the selection table shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeCandidate {
    pub repository: ForgeRepositoryView,
    pub present_as: Vec<i64>,
    /// The first target an import from this connection made of it.
    pub imported_as: Option<i64>,
    /// Every target the imports from this connection made of it, one per branch imported.
    pub imported_targets: Vec<i64>,
    pub selectable: bool,
    pub not_selectable: Option<ImportSkip>,
    /// Proposed ticked: selectable, kept by the default filters, not in a personal namespace.
    pub offered: bool,
    pub proposed_solution: Option<String>,
    pub proposed_project: Option<String>,
}

/// One page of the table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeCandidatePage {
    pub discovery_id: i64,
    pub items: Vec<ForgeCandidate>,
    pub total: usize,
    pub limit: u32,
    pub offset: u32,
    pub listed: usize,
    pub unjudged: BTreeMap<Judged, usize>,
    /// The branch names discoveries read on this installation, which the branch filter and an import's
    /// `branches` may name.
    pub tracked_branches: Vec<String>,
}

/// A change to the selection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SelectionChange {
    #[serde(default)]
    pub filters: Option<SelectionFilters>,
    #[serde(default)]
    pub selected: Option<Vec<String>>,
    #[serde(default)]
    pub operation: Option<String>,
    #[serde(default)]
    pub forge_ids: Option<Vec<String>>,
}

/// The selection after a change, in the table's order; `dropped` the ids that may not stay ticked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeSelection {
    pub discovery_id: i64,
    pub selected: Vec<String>,
    pub count: usize,
    pub dropped: Vec<String>,
}

/// What a preview and an import are given — the same body for both.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportRequest {
    #[serde(default)]
    pub discovery_id: Option<i64>,
    #[serde(default)]
    pub forge_ids: Option<Vec<String>>,
    #[serde(default)]
    pub mapping: Option<Vec<MappingRule>>,
    #[serde(default)]
    pub credentials: Option<Vec<CredentialChoice>>,
    #[serde(default)]
    pub first_scan: Option<bool>,
    #[serde(default)]
    pub spacing_seconds: Option<i32>,
    #[serde(default)]
    pub required_agent_label: Option<String>,
    /// The branches to import of each repository, one target per branch: `default` for its default branch
    /// whatever it is called, or a tracked name; one it does not have is skipped `branch_absent`, one the forge
    /// did not say `branch_unknown`. Absent or empty: one target on the default branch, the repository judged
    /// whole, as before branches could be named.
    #[serde(default)]
    pub branches: Option<Vec<String>>,
    /// The rescan schedule of every target the import creates: `daily`, `weekly` or `monthly` (thirty
    /// days), an interval of its own; `default`, as absent, the installation's default. Any other word is 400.
    #[serde(default)]
    pub schedule: Option<String>,
}

wire_enum! {
    /// The rescan schedule an import gives every target it creates (decision 0037 §5): the installation's
    /// default, or one interval of their own.
    ///
    /// **Intervals, not cron expressions.** An interval counts from each target's own last round, so a
    /// thousand targets imported in one gesture keep the slots the import gives them; one expression for
    /// all of them would start a thousand clones of one forge in the same minute, every day.
    ///
    /// **Monthly is thirty days**, not a calendar month: an interval is a number of minutes on the
    /// target's row, which is what the repository form stores too.
    pub enum ImportSchedule {
        /// No interval of the target's own: the installation's default, at the target's slot within it.
        Default => "default",
        Daily => "daily",
        Weekly => "weekly",
        Monthly => "monthly",
    }
}

impl ImportSchedule {
    /// The interval written on each new target, in minutes; `None` for [`Self::Default`].
    #[must_use]
    pub const fn interval_minutes(self) -> Option<i32> {
        match self {
            Self::Default => None,
            Self::Daily => Some(1_440),
            Self::Weekly => Some(10_080),
            Self::Monthly => Some(43_200),
        }
    }

    /// The instant stamped on the k-th of `n` new targets as its last scheduled round, which its
    /// schedule counts from (`ImportPlanner.scheduledFrom`). Never left empty: a target never taken up is
    /// due at the scheduler's next tick, and a thousand imported targets would all be cloned in that
    /// minute — "no first scan" would have been a lie, and a forge's abuse detection the answer.
    ///
    /// - **The default**: the import's instant. The default rule anchors each target on a slot of its
    ///   own within the interval, so the crowd comes apart by itself.
    /// - **An interval of its own, with a first scan**: when that scan may start — the interval counts
    ///   from it, and the rounds keep the first scans' spacing.
    /// - **An interval of its own, without one**: spread over the coming interval, the k-th's first
    ///   round falling at `(k + 1) / n` of it. An interval counts from the last round, unlike the
    ///   default, so targets stamped with one instant would come due in the same minute at every round,
    ///   for ever. The stamp is then in the past: the reference the schedule counts from, no scan claimed.
    ///   Whole microseconds, what the column keeps, so the stamp reads back as written.
    #[must_use]
    pub fn scheduled_from(
        self,
        at: Instant,
        first_scan_not_before: Option<Instant>,
        k: usize,
        n: usize,
    ) -> Instant {
        let Some(minutes) = self.interval_minutes() else {
            return at;
        };
        if let Some(first) = first_scan_not_before {
            return first;
        }
        let interval = Duration::minutes(i64::from(minutes));
        let k = i128::try_from(k).unwrap_or(i128::MAX - 1);
        let n = i128::try_from(n.max(1)).unwrap_or(i128::MAX);
        let slot = interval.whole_microseconds().saturating_mul(k + 1) / n;
        at - interval + Duration::microseconds(i64::try_from(slot).unwrap_or(i64::MAX))
    }
}

/// A repository the import would refuse — the form's refusal, or a mapping it cannot apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeRefusedImport {
    pub forge_id: String,
    pub full_path: String,
    pub refusal: String,
}

/// What an import would do, nothing written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeImportPreview {
    pub connection_id: Uuid,
    pub discovery_id: i64,
    pub targets: Vec<ForgePlannedTarget>,
    pub skipped: Vec<ForgeSkippedImport>,
    pub refused: Vec<ForgeRefusedImport>,
    pub solutions: Vec<ForgeSolutionPlan>,
    pub projects: Vec<ForgeProjectPlan>,
    pub credentials: Vec<ForgeHostCredential>,
    /// The installation's default schedule, in days; 0 for none — what the new targets take when the
    /// request gives them none of their own (`scheduleIntervalMinutes` null).
    pub default_interval_days: i64,
    /// The rescan interval every new target is given, in minutes — 1440, 10080 or 43200 for a daily,
    /// weekly or monthly schedule; null when they take the installation's default.
    pub schedule_interval_minutes: Option<i32>,
    /// `everyone` or `assigned`.
    pub visibility_mode: String,
    pub first_scans: Option<ForgeFirstScans>,
}

/// What an import did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeImportResult {
    pub connection_id: Uuid,
    pub discovery_id: i64,
    pub created: Vec<ForgeImportedTarget>,
    pub skipped: Vec<ForgeSkippedImport>,
    pub solutions_created: Vec<String>,
    pub projects_created: Vec<String>,
    pub first_scans: Option<ForgeFirstScans>,
}

/// A change to the proposed mapping, per namespace (and below) or per repository.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MappingRule {
    #[serde(default)]
    pub namespace_path: Option<String>,
    #[serde(default)]
    pub forge_id: Option<String>,
    #[serde(default)]
    pub solution: Option<String>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub no_project: Option<bool>,
}

/// The credential for the repositories cloned from one host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialChoice {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub ssh_key_id: Option<String>,
    #[serde(default)]
    pub https_token_id: Option<String>,
}

/// The credential applied to one host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeHostCredential {
    pub host: String,
    pub credential: ForgeCredentialView,
    /// Chosen by the proposal rather than by the request.
    pub proposed: bool,
    pub repositories: usize,
}

/// One target the import creates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgePlannedTarget {
    pub forge_id: String,
    pub full_path: String,
    pub url: String,
    pub branch: String,
    pub credential: ForgeCredentialView,
    pub solution: Option<String>,
    pub project: Option<String>,
    /// Who will see it, in words.
    pub visible_to: String,
    pub first_scan_not_before: Option<Instant>,
    /// A private repository with no credential fails its first scan with "requires authentication".
    pub warning: Option<String>,
}

/// A repository asked for and not imported, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeSkippedImport {
    pub forge_id: String,
    pub full_path: String,
    pub reason: ImportSkip,
    pub repository_ids: Vec<i64>,
    /// The branch skipped, when the import named branches and judged this one apart; `None` when the whole
    /// repository is skipped.
    pub branch: Option<String>,
}

/// A solution the import files into: `existingId` when reused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeSolutionPlan {
    pub name: String,
    pub existing_id: Option<i64>,
}

/// A project the import files into: reused with the grants it carries, or created with none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeProjectPlan {
    pub solution: String,
    pub name: String,
    pub existing_id: Option<i64>,
    pub accounts: i64,
    pub teams: i64,
    pub targets: usize,
}

/// The first scans: one every `spacingSeconds`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeFirstScans {
    pub count: usize,
    pub spacing_seconds: i64,
    pub first_at: Option<Instant>,
    pub last_at: Option<Instant>,
}

/// One target an import created.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeImportedTarget {
    pub forge_id: String,
    pub full_path: String,
    pub repository_id: i64,
    pub url: String,
    pub solution: Option<String>,
    pub project: Option<String>,
    pub first_scan_id: Option<i64>,
    pub first_scan_not_before: Option<Instant>,
    /// The branch the target scans.
    pub branch: String,
}

/// A clone credential as the preview and the result name it — never the secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeCredentialView {
    pub kind: CredentialUse,
    pub id: Option<Uuid>,
    pub name: Option<String>,
}

wire_enum! {
    /// A clone credential's kind, as the preview names it.
    pub enum CredentialUse {
        SshKey => "ssh_key",
        HttpsToken => "https_token",
        None => "none",
    }
}
