//! Mean time to remediate — vectispire-common's `MttrCalculator`, as the compliance summary sends it.
//!
//! Whole days (`Duration.toHours() / 24`, at least one), averaged per severity and over all, each
//! rounded to a tenth by `Math.round(x * 10.0) / 10.0`. Proven by the JVM (`parity/Compliance.java`).

use crate::issue::Severity;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// A severity as a key of `mttrBySeverityDays`: Jackson writes an enum key by its constant's name.
    pub enum SeverityKey {
        Critical => "CRITICAL",
        High => "HIGH",
        Medium => "MEDIUM",
        Low => "LOW",
        Negligible => "NEGLIGIBLE",
        Unknown => "UNKNOWN",
    }
}

impl From<Severity> for SeverityKey {
    fn from(severity: Severity) -> Self {
        match severity {
            Severity::Critical => Self::Critical,
            Severity::High => Self::High,
            Severity::Medium => Self::Medium,
            Severity::Low => Self::Low,
            Severity::Negligible => Self::Negligible,
            Severity::Unknown => Self::Unknown,
        }
    }
}

/// A resolved issue as the average reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedIssue {
    pub severity: Severity,
    pub first_seen_at: Option<Instant>,
    pub resolved_at: Option<Instant>,
}

/// The averages. Java's map is a `Map.copyOf`, whose order changes at each JVM start; here it is the
/// severities' declaration order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct MttrResult {
    pub mttr_by_severity_days: BTreeMap<SeverityKey, f64>,
    pub overall_mttr_days: Option<f64>,
    pub resolved_count: i32,
}

/// `Math.round(double)`: the nearest integer, a half rounded up.
#[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
fn tenth(value: f64) -> f64 {
    ((value * 10.0 + 0.5).floor() as i64) as f64 / 10.0
}

/// The averages over the issues whose dates are both known and in order.
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn calculate(issues: &[ResolvedIssue]) -> MttrResult {
    let mut by_severity: BTreeMap<SeverityKey, Vec<i64>> = BTreeMap::new();
    let mut total_days: i64 = 0;
    let mut valid: i32 = 0;
    for issue in issues {
        let (Some(first), Some(resolved)) = (issue.first_seen_at, issue.resolved_at) else {
            continue;
        };
        if resolved < first {
            continue;
        }
        // `Duration.toHours()`: whole hours, truncated.
        let hours = (resolved - first).whole_hours();
        let days = (hours / 24).max(1);
        total_days = total_days.wrapping_add(days);
        valid += 1;
        by_severity
            .entry(SeverityKey::from(issue.severity))
            .or_default()
            .push(days);
    }
    if valid == 0 {
        return MttrResult::default();
    }
    let mttr_by_severity_days = by_severity
        .into_iter()
        .map(|(severity, days)| {
            let sum: i64 = days.iter().sum();
            (severity, tenth(sum as f64 / days.len() as f64))
        })
        .collect();
    MttrResult {
        mttr_by_severity_days,
        overall_mttr_days: Some(tenth(total_days as f64 / f64::from(valid))),
        resolved_count: valid,
    }
}
