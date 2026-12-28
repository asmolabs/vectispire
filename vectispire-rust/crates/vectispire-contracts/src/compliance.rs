//! The wire side of the domain's `compliance`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::compliance`.

pub mod engine;
pub mod framework;
pub mod history;
pub mod mttr;
pub mod scope;
pub mod soa;
pub mod summary;

pub use crate::compliance::engine::ComplianceEvaluation;
pub use crate::compliance::engine::Status;
pub use crate::compliance::framework::{Category, ComplianceControl, Framework};
pub use crate::compliance::summary::ComplianceSummary;
pub use crate::compliance::summary::TargetCompliance;
