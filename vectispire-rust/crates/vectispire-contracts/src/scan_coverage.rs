//! The wire side of the domain's `scan_coverage`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::scan_coverage`.

use crate::forges::ForgeKind;
use crate::scan_evidence::EvidenceTool;
use crate::target::TargetKind;
use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::wire_enum;

/// The scanners whose coverage is reported: the five built-in ones, as the evidence names them (decision 0049).
pub type Scanner = EvidenceTool;

/// `staleAfterDays` when the request names none: a month, the certified scope's freshness default.
pub const DEFAULT_STALE_AFTER_DAYS: i64 = 30;

/// The longest window accepted: ten years. Past it the question is no longer whether a scan is recent.
pub const MAX_STALE_AFTER_DAYS: i64 = 3_650;

wire_enum! {
    /// How the latest attempt of a scanner ended.
    pub enum Outcome {
        /// Its result was recorded — an empty result is a result.
        Succeeded => "succeeded",
        /// Its result is absent and the step, or the scan, failed.
        Failed => "failed",
    }
}

wire_enum! {
    /// A scanner's standing on a target, against the report's window.
    pub enum ScannerState {
        /// Succeeded within the window.
        Current => "current",
        /// Last succeeded before the window, and its latest attempt did not fail: no longer asked, or the
        /// target no longer scanned.
        Stale => "stale",
        /// No success within the window, and its latest attempt failed.
        Failing => "failing",
        /// Never succeeded and never failed: not one finished scan ran it.
        NeverRun => "never_run",
    }
}

wire_enum! {
    /// What a target is flagged for — the report's filters.
    pub enum Flag {
        /// Not one finished scan.
        NeverScanned => "never_scanned",
        /// Scanned, but at least one of its scanners never ran.
        ScannerNeverRun => "scanner_never_run",
        /// At least one scanner without a success in the window whose latest attempt failed.
        Failing => "failing",
        /// At least one scanner whose last success is older than the window.
        Stale => "stale",
    }
}

wire_enum! {
    /// The report's `state` filter: a flag, or none of them.
    pub enum StateFilter {
        NeverScanned => "never_scanned",
        ScannerNeverRun => "scanner_never_run",
        Failing => "failing",
        Stale => "stale",
        /// Every scanner current.
        Covered => "covered",
    }
}

impl StateFilter {
    #[must_use]
    pub fn admits(self, flags: &[Flag]) -> bool {
        match self {
            Self::Covered => flags.is_empty(),
            Self::NeverScanned => flags.contains(&Flag::NeverScanned),
            Self::ScannerNeverRun => flags.contains(&Flag::ScannerNeverRun),
            Self::Failing => flags.contains(&Flag::Failing),
            Self::Stale => flags.contains(&Flag::Stale),
        }
    }
}

/// One scanner on one target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScannerCoverage {
    pub scanner: Scanner,
    pub state: ScannerState,
    /// How its latest attempt ended; `None` when it never ran.
    pub last_outcome: Option<Outcome>,
    pub last_success_at: Option<Instant>,
    pub last_failure_at: Option<Instant>,
}

/// One target's coverage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TargetCoverage {
    pub kind: TargetKind,
    pub id: i64,
    pub name: String,
    /// The repository's URL with any credential removed, or the image's reference.
    pub location: String,
    pub last_scan_at: Option<Instant>,
    /// Empty when every scanner is current.
    pub flags: Vec<Flag>,
    /// The scanners its kind is examined by, in a fixed order.
    pub scanners: Vec<ScannerCoverage>,
}

/// How many of the targets read carry each flag — over every target the reader sees, whatever the filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct CoverageCounts {
    pub targets: usize,
    pub covered: usize,
    pub never_scanned: usize,
    pub scanner_never_run: usize,
    pub failing: usize,
    pub stale: usize,
}

/// The report: the counts, then one page of the targets the filter admits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct CoverageReport {
    pub generated_at: Instant,
    pub stale_after_days: i64,
    pub counts: CoverageCounts,
    /// How many targets the filter admits.
    pub total: usize,
    pub limit: u32,
    pub offset: u32,
    pub items: Vec<TargetCoverage>,
}

wire_enum! {
    /// What a forge's latest listing lets the report say.
    pub enum InventoryStatus {
        /// A completed listing that read every namespace: what it lists missing is all that is missing.
        Complete => "complete",
        /// A listing that stopped at a bound or could not read some namespaces: what it lists missing is
        /// missing, and there may be more.
        Incomplete => "incomplete",
        /// No listing finished, or the latest failed — the forge did not answer: nothing is known, **never**
        /// "nothing missing".
        Unknown => "unknown",
    }
}

/// One forge connection's inventory against the targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeInventory {
    pub connection_id: uuid::Uuid,
    pub name: String,
    pub kind: ForgeKind,
    pub base_url: String,
    pub status: InventoryStatus,
    /// Why the status is not `complete`: the listing's own words, or that none finished.
    pub reason: Option<String>,
    /// The listing read: its id and when it finished.
    pub discovery_id: Option<i64>,
    pub listed_at: Option<Instant>,
    /// The listing finished before the report's window.
    pub listing_stale: bool,
    /// A listing is queued or running now.
    pub listing_in_progress: bool,
    /// How many repositories the listing holds; `None` when unknown.
    pub listed: Option<usize>,
    /// The forge's repositories no target files — by import or by the same clone address. **`None` when the
    /// status is `unknown`**: an empty list would say that nothing is missing.
    pub missing: Option<Vec<MissingRepository>>,
}

/// The inventory section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeInventoryReport {
    pub generated_at: Instant,
    pub stale_after_days: i64,
    pub forges: Vec<ForgeInventory>,
}

/// A repository of the forge that no target files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct MissingRepository {
    pub full_path: String,
    pub web_url: Option<String>,
    pub default_branch: Option<String>,
    pub archived: Option<bool>,
    pub fork: Option<bool>,
    pub last_activity_at: Option<Instant>,
}
