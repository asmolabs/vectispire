//! The wire side of the domain's `threat_intel`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::threat_intel`.

use crate::target::TargetKind;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// Where a feed stands.
    pub enum FeedState {
        NeverSynced => "NEVER_SYNCED",
        Synced => "SYNCED",
        Failed => "FAILED",
    }
}

impl FeedState {
    /// `State.of`: no row is never synchronised, a value this version does not know is a failure.
    #[must_use]
    pub fn of_stored(stored: Option<&str>) -> Self {
        stored.map_or(Self::NeverSynced, |s| {
            Self::from_wire(s).unwrap_or(Self::Failed)
        })
    }
}

/// The EPSS file's state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct EpssFeedStatus {
    pub status: FeedState,
    pub last_synced_at: Option<Instant>,
    pub model_version: Option<String>,
    pub score_date: Option<Instant>,
    pub total_scored: i64,
    pub last_attempt_at: Option<Instant>,
    pub last_error: Option<String>,
    pub backlog_updated_count: i64,
    pub in_progress: bool,
}

impl EpssFeedStatus {
    #[must_use]
    pub const fn never() -> Self {
        Self {
            status: FeedState::NeverSynced,
            last_synced_at: None,
            model_version: None,
            score_date: None,
            total_scored: 0,
            last_attempt_at: None,
            last_error: None,
            backlog_updated_count: 0,
            in_progress: false,
        }
    }
}

/// The catalogue's state, with the file's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ThreatIntelStatus {
    pub last_synced_at: Option<Instant>,
    pub total_cves: i64,
    pub total_kev: i64,
    pub status: FeedState,
    pub backlog_updated_count: i64,
    pub kev_catalog_version: Option<String>,
    pub kev_released_at: Option<Instant>,
    pub last_attempt_at: Option<Instant>,
    pub last_error: Option<String>,
    pub epss: EpssFeedStatus,
}

impl ThreatIntelStatus {
    #[must_use]
    pub const fn never() -> Self {
        Self {
            last_synced_at: None,
            total_cves: 0,
            total_kev: 0,
            status: FeedState::NeverSynced,
            backlog_updated_count: 0,
            kev_catalog_version: None,
            kev_released_at: None,
            last_attempt_at: None,
            last_error: None,
            epss: EpssFeedStatus::never(),
        }
    }
}

/// What the two feeds recorded about one CVE.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ThreatIntelRecord {
    pub cve_id: String,
    pub kev: bool,
    pub epss_score: Option<f64>,
    pub epss_percentile: Option<f64>,
    pub date_added: Option<Instant>,
    pub notes: String,
}

wire_enum! {
    pub enum PriorityTier {
        CriticalArmed => "CRITICAL_ARMED",
        HighProbable => "HIGH_PROBABLE",
        MediumTheoretical => "MEDIUM_THEORETICAL",
        LowProbability => "LOW_PROBABILITY",
    }
}

wire_enum! {
    pub enum RecommendedAction {
        P0Kev24h => "P0_KEV_24H",
        P048h => "P0_48H",
        P17d => "P1_7D",
        P230d => "P2_30D",
        P3Routine => "P3_ROUTINE",
    }
}

/// An open, unsettled issue as the ranking reads it.
#[derive(Debug, Clone, PartialEq)]
pub struct RankedRow {
    pub id: i64,
    pub kind: Lenient<crate::issue::FindingType>,
    pub identifier: Option<String>,
    pub description: Option<String>,
    pub package_name: Option<String>,
    pub severity: Option<Lenient<crate::issue::Severity>>,
    pub cvss: Option<f64>,
    pub epss: Option<f64>,
    pub kev: bool,
    pub repository_id: Option<i64>,
    pub container_id: Option<i64>,
    pub target_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct FleetSummary {
    pub total_vulnerabilities: usize,
    pub active_kev_count: usize,
    pub high_epss_count: usize,
    /// Over the scores measured, to three decimals; zero when none is.
    pub average_fleet_epss: f64,
    pub top_priorities: Vec<PrioritizedIssue>,
    pub breakdown_by_tier: BTreeMap<PriorityTier, usize>,
}

wire_enum! {
    /// What the stored catalogue says of one identifier, unknown included.
    pub enum KevListing {
        Listed => "LISTED",
        NotListed => "NOT_LISTED",
        Unknown => "UNKNOWN",
    }
}

/// What the stored feeds say about one identifier's exploitation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Exploitation {
    pub kev: KevListing,
    pub epss: Option<f64>,
}

impl Exploitation {
    pub const UNKNOWN: Self = Self {
        kev: KevListing::Unknown,
        epss: None,
    };
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct PrioritizedIssue {
    pub issue_id: i64,
    pub identifier: String,
    pub title: String,
    pub severity: Option<Lenient<crate::issue::Severity>>,
    /// `None` when no advisory gave one.
    pub cvss_score: Option<f64>,
    /// `None` when neither the scan nor the feed scores the CVE.
    pub epss_score: Option<f64>,
    pub epss_percentile: Option<f64>,
    pub kev: bool,
    pub target_name: String,
    pub target_kind: Option<TargetKind>,
    pub priority_score: i32,
    pub priority_tier: PriorityTier,
    pub recommended_action: RecommendedAction,
}
