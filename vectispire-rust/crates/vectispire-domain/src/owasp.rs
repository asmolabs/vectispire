//! The OWASP Top 10:2021, answered by rule rather than by a model — Java's `OwaspCoverage`, `OwaspTag`,
//! `OwaspCwe`, `CoverageWeek`, the grid's CSV, its weekly record and the model-written report's input.
//!
//! **Where a finding lands, and — more to the point — where it cannot.** A finding is placed by its type
//! (infrastructure checks in A05, dependency vulnerabilities and components past support in A06, secrets
//! in A07) or, for code analysis, by the category its rule declares; where no rule applies the answer is
//! *not covered*, never a guess. Four states, because two would lie: a category nothing looks at and a
//! category with nothing found must not produce the same green.
//!
//! **Data**: the states are stored in `t_owasp_weekly_coverage` by their Java names (`FINDINGS`…), the
//! report's input digest in `t_ai_review_result.inputs`, its identifiers as a JSON array — each proven
//! against the JVM (`parity/Owasp.java`, `tests/java_parity_owasp.rs`).

pub mod coverage;
pub mod csv;
pub mod markdown;
pub mod review;
pub mod tag;
pub mod weekly;
mod words;

pub use words::reason;

pub use coverage::{
    CATEGORIES, CoverageLine, CoverageReason, Evidence, Gap, GapCount, Grid, Measurement,
    ReasonCode, Split, State,
};
