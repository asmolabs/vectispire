//! The wire side of the domain's `target_view`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::target_view`.

use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

/// A target's latest scan, as both lists carry it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct LastScan {
    pub id: i64,
    pub status: Lenient<crate::scan::ScanStatus>,
    pub created_at: Instant,
    pub error: Option<String>,
}

/// The schedule in force, as the server decides it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScheduleInForce {
    /// `manual`, `cron`, `interval` or `default`.
    pub mode: crate::schedule::ScheduleMode,
    /// How often under `interval` or `default`; `null` otherwise, and for a default that is none.
    pub interval_minutes: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RepositorySummary {
    pub id: i64,
    /// Redacted: a credential written into the URL is never answered.
    pub url: String,
    pub branch: String,
    pub name: Option<String>,
    pub sub_path: Option<String>,
    /// The operator's name, or the URL's short form — never null.
    pub display_name: String,
    pub scan_interval_minutes: Option<i32>,
    pub scan_cron: Option<String>,
    pub scan_manual_only: bool,
    pub schedule: ScheduleInForce,
    pub required_agent_label: Option<String>,
    pub ssh_key_id: Option<String>,
    pub https_token_id: Option<String>,
    pub last_scheduled_scan_at: Option<Instant>,
    pub last_scan: Option<LastScan>,
    pub open_issues: i64,
    pub tier: String,
    pub project_id: Option<i64>,
    /// `Solution / Project`.
    pub project_name: Option<String>,
    /// The languages its newest completed scan found, sorted — **`null` when unknown**, never `[]`,
    /// which is a census that found none (decision 0007).
    pub detected_languages: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ContainerSummary {
    pub id: i64,
    pub registry: Option<String>,
    pub image_name: String,
    pub tag: String,
    /// What a registry expects: `registry/name:tag`, or `@sha256:…` for a digest.
    pub reference: String,
    /// `name:tag`, the registry left out.
    pub display_name: String,
    pub scan_interval_minutes: Option<i32>,
    pub scan_cron: Option<String>,
    pub scan_manual_only: bool,
    pub schedule: ScheduleInForce,
    pub required_agent_label: Option<String>,
    pub last_scheduled_scan_at: Option<Instant>,
    pub last_scan: Option<LastScan>,
    pub open_issues: i64,
    pub tier: String,
    pub project_id: Option<i64>,
    pub project_name: Option<String>,
}
