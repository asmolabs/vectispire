//! What a checklist line is measured by — Java's `ChecklistRule` and its parameters (`ToolScope`,
//! `CoverageScope`, `AllowedComponent`, `SeverityThreshold`, `Ratios`), decision 0032 §6.
//!
//! **Parameters, never a sentence**, and no parameter with a product default that decides an outcome:
//! the maximum age is required of every kind, what is not stated is refused.
//!
//! **The canonical form is a data contract.** [`Rule::canonical`] is stored as the item's bound rule and
//! enters its content digest; [`Rule::digest`] is what a measurement names as the rule it applied, and
//! what a sign-off compares with the submission's. Keys sorted, no whitespace, ratios in their one decimal
//! form, lists in a fixed order — Jackson's bytes, proven against the JVM (`parity/Checklists.java`).

pub use vectispire_contracts::checklists::rule::*;
