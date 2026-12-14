//! Is the perimeter complete? — the scan coverage report (lot I §2): for every target a reader sees, the last
//! scan in which **each scanner** succeeded, and for every imported forge, the repositories it holds that were
//! never imported.
//!
//! **A green verdict that hides a scan never made is the risk an auditor names first.** A target's verdict reads
//! its open issues; a target whose secret detector has failed for three months has no open secret, and passes.
//! This report says, scanner by scanner, when each last produced a result, so that the absence shows.
//!
//! **Three states, never two** (decision 0007, `ScanArtifacts`' `Option` fields): a scanner that *ran* — its
//! result recorded, an empty one included: "ran, found nothing" is a success —, a scanner that *failed* — its
//! field absent and its step named among the scan's failures, or the whole scan failed —, and a scanner that
//! *did not run* — absent with no failure: not asked, or nothing for it to read. Flattening the second into the
//! first is exactly the defect the report exists to expose, and [`ScannerSightings`] keeps them apart.
//!
//! **Read from what every finished scan already stores**, Java's and Rust's alike, no migration: the examined
//! finding types (`t_scan.examined_types`, written for a step whose result was present), the failures
//! (`t_scan.error`, `step: reason | …`) and the SBOM. Each scanner's footprint is [`footprint`]. A scan from
//! before `examined_types` existed proves nothing but its SBOM — never coverage it cannot show.

use crate::forges::discovery::{DiscoveryState, ForgeDiscoveryView, ForgeRepositoryView};
use crate::forges::{ForgeKind, StoredConnection};
use crate::issue::FindingType;
use crate::paging::ListWindow;
use crate::scan_evidence::EvidenceTool;
use crate::target::{ScanTarget, TargetKind};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::wire_enum;

/// The scanners whose coverage is reported: the five built-in ones, as the evidence names them (decision 0049).
pub type Scanner = EvidenceTool;

/// `staleAfterDays` when the request names none: a month, the certified scope's freshness default.
pub const DEFAULT_STALE_AFTER_DAYS: i64 = 30;
/// The longest window accepted: ten years. Past it the question is no longer whether a scan is recent.
pub const MAX_STALE_AFTER_DAYS: i64 = 3_650;

/// The scanners a target of this kind is examined by: every one for a repository; for an image, the cataloguer
/// and the matcher — a container scan runs no secret, code or infrastructure step.
#[must_use]
pub const fn scanners_of(kind: TargetKind) -> &'static [Scanner] {
    match kind {
        TargetKind::Repository => &[
            Scanner::Syft,
            Scanner::Grype,
            Scanner::Gitleaks,
            Scanner::Semgrep,
            Scanner::Checkov,
        ],
        TargetKind::Container => &[Scanner::Syft, Scanner::Grype],
    }
}

/// What one scanner leaves on a finished scan's row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Footprint {
    /// Any of these examined types says the scanner's result was recorded.
    pub examined: &'static [FindingType],
    /// A stored SBOM says it too — the cataloguer's own output, until retention drops it.
    pub sbom: bool,
    /// The step its failure is recorded under (`ScanArtifacts.failures`, the runner's step names). The
    /// cataloguer and the matcher share one: a failed `dependencies` step with an SBOM kept is the matcher's.
    pub step: &'static str,
}

/// Each scanner's footprint. **The matcher's success implies the cataloguer's**: it matches the SBOM the
/// cataloguer wrote, so an examined `vulnerability` or `license` proves both even once retention has dropped
/// the SBOM itself.
#[must_use]
pub const fn footprint(scanner: Scanner) -> Footprint {
    match scanner {
        Scanner::Syft => Footprint {
            examined: &[FindingType::Vulnerability, FindingType::License],
            sbom: true,
            step: "dependencies",
        },
        Scanner::Grype => Footprint {
            examined: &[FindingType::Vulnerability],
            sbom: false,
            step: "dependencies",
        },
        Scanner::Gitleaks => Footprint {
            examined: &[FindingType::Secret],
            sbom: false,
            step: "secrets",
        },
        Scanner::Semgrep => Footprint {
            examined: &[FindingType::Sast],
            sbom: false,
            step: "SAST",
        },
        Scanner::Checkov => Footprint {
            examined: &[FindingType::Iac],
            sbom: false,
            step: "IaC",
        },
    }
}

/// When one scanner last succeeded and last failed on one target, over its finished scans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScannerSightings {
    /// The newest finished scan whose row shows the scanner's result — present, possibly empty.
    pub last_success: Option<Instant>,
    /// The newest finished scan in which it did not produce and its step failed, or the scan failed whole.
    pub last_failure: Option<Instant>,
}

/// What the stored scans say of one target.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TargetSightings {
    /// Its newest finished scan, completed or failed; `None` when it never finished one.
    pub last_scan: Option<Instant>,
    pub scanners: HashMap<Scanner, ScannerSightings>,
}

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

/// A target as the report names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedTarget {
    pub target: ScanTarget,
    pub name: String,
    pub location: String,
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

/// `staleAfterDays` read: absent is [`DEFAULT_STALE_AFTER_DAYS`], anything outside one to
/// [`MAX_STALE_AFTER_DAYS`] refused with the sentence.
///
/// # Errors
/// The 400's sentence.
pub fn stale_after_days(requested: Option<i64>) -> Result<i64, String> {
    match requested {
        None => Ok(DEFAULT_STALE_AFTER_DAYS),
        Some(days) if (1..=MAX_STALE_AFTER_DAYS).contains(&days) => Ok(days),
        Some(days) => Err(format!(
            "staleAfterDays must be between 1 and {MAX_STALE_AFTER_DAYS}, not {days}."
        )),
    }
}

/// One scanner's standing, from its sightings, `now` and the window's start.
#[must_use]
pub fn scanner_coverage(
    scanner: Scanner,
    seen: ScannerSightings,
    window_start: Instant,
) -> ScannerCoverage {
    let last_outcome = match (seen.last_success, seen.last_failure) {
        (None, None) => None,
        (Some(_), None) => Some(Outcome::Succeeded),
        (None, Some(_)) => Some(Outcome::Failed),
        // At one instant, the failure wins: two scans at once that disagree are no proof of success.
        (Some(success), Some(failure)) => Some(if success > failure {
            Outcome::Succeeded
        } else {
            Outcome::Failed
        }),
    };
    let state = match seen.last_success {
        Some(success) if success >= window_start => ScannerState::Current,
        _ if last_outcome == Some(Outcome::Failed) => ScannerState::Failing,
        Some(_) => ScannerState::Stale,
        None => ScannerState::NeverRun,
    };
    ScannerCoverage {
        scanner,
        state,
        last_outcome,
        last_success_at: seen.last_success,
        last_failure_at: seen.last_failure,
    }
}

/// One target's coverage.
#[must_use]
pub fn target_coverage(
    named: &NamedTarget,
    seen: Option<&TargetSightings>,
    window_start: Instant,
) -> TargetCoverage {
    let kind = named.target.kind();
    let empty = TargetSightings::default();
    let seen = seen.unwrap_or(&empty);
    let scanners: Vec<ScannerCoverage> = scanners_of(kind)
        .iter()
        .map(|scanner| {
            scanner_coverage(
                *scanner,
                seen.scanners.get(scanner).copied().unwrap_or_default(),
                window_start,
            )
        })
        .collect();
    let mut flags = Vec::new();
    if seen.last_scan.is_none() {
        flags.push(Flag::NeverScanned);
    } else {
        let any = |state| scanners.iter().any(|s| s.state == state);
        if any(ScannerState::NeverRun) {
            flags.push(Flag::ScannerNeverRun);
        }
        if any(ScannerState::Failing) {
            flags.push(Flag::Failing);
        }
        if any(ScannerState::Stale) {
            flags.push(Flag::Stale);
        }
    }
    TargetCoverage {
        kind,
        id: named.target.id(),
        name: named.name.clone(),
        location: named.location.clone(),
        last_scan_at: seen.last_scan,
        flags,
        scanners,
    }
}

/// Every target's coverage, in the order given.
#[must_use]
pub fn coverage(
    targets: &[NamedTarget],
    sightings: &HashMap<ScanTarget, TargetSightings>,
    now: Instant,
    stale_after_days: i64,
) -> Vec<TargetCoverage> {
    let window_start = now - Duration::days(stale_after_days);
    targets
        .iter()
        .map(|named| target_coverage(named, sightings.get(&named.target), window_start))
        .collect()
}

/// The counts over every target read.
#[must_use]
pub fn counts(covered: &[TargetCoverage]) -> CoverageCounts {
    let flagged = |flag| covered.iter().filter(|t| t.flags.contains(&flag)).count();
    CoverageCounts {
        targets: covered.len(),
        covered: covered.iter().filter(|t| t.flags.is_empty()).count(),
        never_scanned: flagged(Flag::NeverScanned),
        scanner_never_run: flagged(Flag::ScannerNeverRun),
        failing: flagged(Flag::Failing),
        stale: flagged(Flag::Stale),
    }
}

/// The report: counts over everything, the filter, then the window.
#[must_use]
pub fn report(
    covered: Vec<TargetCoverage>,
    filter: Option<StateFilter>,
    window: ListWindow,
    now: Instant,
    stale_after_days: i64,
) -> CoverageReport {
    let counts = counts(&covered);
    let admitted: Vec<TargetCoverage> = covered
        .into_iter()
        .filter(|t| filter.is_none_or(|f| f.admits(&t.flags)))
        .collect();
    let total = admitted.len();
    let items = admitted
        .into_iter()
        .skip(usize::try_from(window.offset()).unwrap_or(usize::MAX))
        .take(usize::try_from(window.limit()).unwrap_or(usize::MAX))
        .collect();
    CoverageReport {
        generated_at: now,
        stale_after_days,
        counts,
        total,
        limit: window.limit(),
        offset: window.offset(),
        items,
    }
}

// --------------------------------------------------------------------------------------------- CSV

const ROW_TERMINATOR: &str = "\r\n";

fn row(cells: &[&str]) -> String {
    let mut line = cells
        .iter()
        .map(|cell| crate::exports::csv::cell(cell))
        .collect::<Vec<_>>()
        .join(",");
    line.push_str(ROW_TERMINATOR);
    line
}

fn instant(value: Option<Instant>) -> String {
    value.map(Instant::java_string).unwrap_or_default()
}

/// The targets as a CSV, **one row per target and scanner**, so that a spreadsheet filters on either: a target
/// never scanned has a row per scanner of its kind, each `never_run`. Formulas neutralised, CRLF.
#[must_use]
pub fn targets_csv(covered: &[TargetCoverage]) -> String {
    let mut csv = row(&[
        "kind",
        "id",
        "name",
        "location",
        "flags",
        "last_scan_at",
        "scanner",
        "scanner_state",
        "last_outcome",
        "last_success_at",
        "last_failure_at",
    ]);
    for target in covered {
        let flags = target
            .flags
            .iter()
            .map(|f| f.wire_name())
            .collect::<Vec<_>>()
            .join(" ");
        for scanner in &target.scanners {
            csv.push_str(&row(&[
                target.kind.wire_name(),
                &target.id.to_string(),
                &target.name,
                &target.location,
                &flags,
                &instant(target.last_scan_at),
                scanner.scanner.wire_name(),
                scanner.state.wire_name(),
                scanner.last_outcome.map_or("", Outcome::wire_name),
                &instant(scanner.last_success_at),
                &instant(scanner.last_failure_at),
            ]));
        }
    }
    csv
}

// ----------------------------------------------------------------------------------- forge inventory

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

/// What the inventory reads of one connection.
#[derive(Debug, Clone)]
pub struct ConnectionListing {
    pub connection: StoredConnection,
    /// Its latest run that ended (completed, partial or failed), newest by request.
    pub finished: Option<ForgeDiscoveryView>,
    /// Whether a run waits or runs now.
    pub in_progress: bool,
    /// The finished run's repositories with, for each, whether a target files it; empty for a failed run.
    pub repositories: Vec<(ForgeRepositoryView, bool)>,
}

/// One connection's inventory.
#[must_use]
pub fn inventory(listing: ConnectionListing, window_start: Instant) -> ForgeInventory {
    let connection = listing.connection;
    let mut inventory = ForgeInventory {
        connection_id: connection.id,
        name: connection.name,
        kind: connection.kind,
        base_url: connection.base_url,
        status: InventoryStatus::Unknown,
        reason: None,
        discovery_id: None,
        listed_at: None,
        listing_stale: false,
        listing_in_progress: listing.in_progress,
        listed: None,
        missing: None,
    };
    let Some(run) = listing.finished else {
        inventory.reason = Some("No listing of this forge has finished.".to_owned());
        return inventory;
    };
    inventory.discovery_id = Some(run.id);
    inventory.listed_at = run.finished_at;
    inventory.listing_stale = run.finished_at.is_none_or(|at| at < window_start);
    let said = |run: &ForgeDiscoveryView| {
        let words = [
            run.reason.map(|r| r.wire_name().to_owned()),
            run.detail.clone(),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(": ");
        (!words.is_empty()).then_some(words)
    };
    match run.state {
        DiscoveryState::Completed | DiscoveryState::Partial => {
            let unreadable = run.unreadable_namespaces.len();
            if run.state == DiscoveryState::Completed && unreadable == 0 {
                inventory.status = InventoryStatus::Complete;
            } else {
                inventory.status = InventoryStatus::Incomplete;
                inventory.reason = said(&run).or_else(|| {
                    Some(format!(
                        "{unreadable} namespace(s) could not be read; their repositories are not listed."
                    ))
                });
            }
            inventory.listed = Some(listing.repositories.len());
            let mut missing: Vec<MissingRepository> = listing
                .repositories
                .into_iter()
                .filter(|(_, filed)| !filed)
                .map(|(repository, _)| MissingRepository {
                    full_path: repository.full_path,
                    web_url: repository.web_url,
                    default_branch: repository.default_branch,
                    archived: repository.archived,
                    fork: repository.fork,
                    last_activity_at: repository.last_activity_at,
                })
                .collect();
            missing.sort_by_key(|a| a.full_path.to_lowercase());
            inventory.missing = Some(missing);
        }
        DiscoveryState::Failed | DiscoveryState::Pending | DiscoveryState::Running => {
            inventory.reason =
                said(&run).or_else(|| Some("The latest listing of this forge failed.".to_owned()));
        }
    }
    inventory
}

/// The inventory as a CSV: a row per missing repository; a forge with none, or whose inventory is unknown, has one
/// row whose path is empty and whose status says which — never no row.
#[must_use]
pub fn forges_csv(report: &ForgeInventoryReport) -> String {
    let mut csv = row(&[
        "forge",
        "forge_kind",
        "base_url",
        "status",
        "reason",
        "listed_at",
        "full_path",
        "web_url",
        "archived",
        "fork",
        "last_activity_at",
    ]);
    let flag = |value: Option<bool>| value.map(|v| v.to_string()).unwrap_or_default();
    for forge in &report.forges {
        let head = |csv: &mut String, repository: Option<&MissingRepository>| {
            csv.push_str(&row(&[
                &forge.name,
                forge.kind.wire_name(),
                &forge.base_url,
                forge.status.wire_name(),
                forge.reason.as_deref().unwrap_or(""),
                &instant(forge.listed_at),
                repository.map_or("", |r| r.full_path.as_str()),
                repository.and_then(|r| r.web_url.as_deref()).unwrap_or(""),
                &flag(repository.and_then(|r| r.archived)),
                &flag(repository.and_then(|r| r.fork)),
                &instant(repository.and_then(|r| r.last_activity_at)),
            ]));
        };
        // A forge with nothing missing keeps a row too: its absence from the file would not say it was read.
        match forge.missing.as_deref() {
            None | Some([]) => head(&mut csv, None),
            Some(missing) => {
                for repository in missing {
                    head(&mut csv, Some(repository));
                }
            }
        }
    }
    csv
}

#[cfg(test)]
mod tests;
