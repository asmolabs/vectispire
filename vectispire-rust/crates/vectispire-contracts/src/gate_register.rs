//! The wire side of the domain's `gate_register`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::gate_register`.

use serde::Serialize;
use vectispire_kernel::instant::Instant;

/// The severity counts, in this order. `Map.of(…)` in Java, whose iteration order is drawn at each JVM
/// start: Java writes these four keys in an order that changes from one run to the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CountsBySeverity {
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
}

/// One verdict as the register lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RegisteredVerdict {
    pub id: String,
    /// `REPOSITORY` or `CONTAINER`, none for a verdict naming no target.
    pub target_kind: Option<&'static str>,
    pub target_id: Option<i64>,
    /// The target's name, for a target the reader may see; none for a verdict naming no target.
    pub target_name: Option<String>,
    pub passed: bool,
    pub evaluated: i32,
    pub violations: i32,
    pub counts_by_severity: CountsBySeverity,
    pub fail_on_severity: Option<String>,
    pub policy_source: String,
    pub policy_version: Option<i64>,
    pub relaxations_ignored: bool,
    pub decided_at: Instant,
    pub decided_by: Option<String>,
}
