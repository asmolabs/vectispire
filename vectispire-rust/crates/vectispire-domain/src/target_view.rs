//! The target lists as `GET /api/v1/repositories` and `GET /api/v1/containers` answer them — Java's
//! `RepositorySummary`, `ContainerSummary` and `ScheduleInForce`. **An external contract**: pipelines
//! and the shipped CLI read these lists by key, and a session and an API key get the same shape.

use crate::schedule::InForce;
use serde::{Deserialize, Serialize};
use vectispire_kernel::instant::Instant;

/// A target's latest scan, as both lists carry it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct LastScan {
    pub id: i64,
    pub status: String,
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

impl From<InForce> for ScheduleInForce {
    fn from(in_force: InForce) -> Self {
        Self {
            mode: in_force.mode,
            interval_minutes: in_force.interval.map(|d| d.whole_minutes()),
        }
    }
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

/// `ImageReference.format`: a digest joins with `@`, a tag with `:` — the other way round produces a
/// reference the registry refuses, at pull time, on the agent.
#[must_use]
pub fn image_reference(registry: Option<&str>, image_name: &str, tag: &str) -> String {
    let base = match registry.filter(|r| !r.is_empty()) {
        Some(registry) => format!("{registry}/{image_name}"),
        None => image_name.to_owned(),
    };
    if tag.starts_with("sha256:") {
        format!("{base}@{tag}")
    } else {
        format!("{base}:{tag}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_digest_joins_with_an_at() {
        assert_eq!(image_reference(None, "app", "1.2"), "app:1.2");
        assert_eq!(image_reference(Some(""), "app", "1.2"), "app:1.2");
        assert_eq!(
            image_reference(Some("ghcr.io/org"), "app", "sha256:ab"),
            "ghcr.io/org/app@sha256:ab"
        );
    }
}
