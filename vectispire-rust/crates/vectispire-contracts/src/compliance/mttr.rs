//! The wire side of the domain's `compliance::mttr`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::compliance::mttr`.

use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;

use crate::issue::Severity;
use vectispire_kernel::wire_enum;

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
