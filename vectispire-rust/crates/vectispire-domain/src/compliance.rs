//! Regulatory compliance — vectispire-common's `compliance` domain and vectispire-core's
//! `ComplianceService`: the frameworks and their controls, the assessment, the mean time to
//! remediate, and the summary a pipeline reads.

pub mod bundle;
pub mod engine;
pub mod framework;
pub mod history;
pub mod mttr;
pub mod scope;
pub mod soa;
pub mod summary;

pub use engine::{
    ComplianceEvaluation, ControlAssessment, PasswordAccounts, Platform, PostureInput, Status,
};
pub use framework::{Category, ComplianceControl, Framework, UnknownFramework};
pub use summary::{ComplianceSummary, SummaryScope, TargetCompliance};
