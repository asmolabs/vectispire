//! What a line's rule finds on a project — Java's `MeasurementFacts`, `RuleEvaluation` and `Measurement`
//! (decision 0032 §6, and its amendments). The facts are what the owners recorded (scans, imports, the
//! backlog, the inventory, the schedules, the forges' readings); the evaluation applies the rule to them;
//! the measurement is the outcome, its typed reason when there is no data, the instant it is as of, and the
//! evidence — **stored as written** (`evidence_json`), its digest what an answer rests on.
//!
//! The evaluation, its sentences and the evidence's bytes are the JVM's, proven on facts the JVM evaluated
//! (`parity/Checklists.java`, `tests/java_parity_checklists.rs`). `NO_DATA` is never `PASS`: it says why.

mod collector;
mod facts;
mod inventory;
mod review;
mod rules;
mod stored_json;

pub use collector::is_source;
pub use facts::{
    ChangeReviewEvidence, Component, CoverageReport, EvidenceStatus, Facts, Figure, IssueCount,
    Look, Measurement, MergedChange, NoDataReason, PackageCounts, Packages, PluginRun, PluginState,
    RepositoryEvidence, ReviewFacts, ReviewHistory, ReviewSettings, ScanLanguages, ScopeFacts,
    Source, Suite, TestReport, manifest_languages,
};
pub use rules::evaluate;
