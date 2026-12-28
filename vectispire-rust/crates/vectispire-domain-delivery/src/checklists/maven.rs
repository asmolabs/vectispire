//! Maven's version order and its ranges — Java's `MavenVersion` (Maven's `ComparableVersion`) and
//! `MavenVersionRange`, what a `component_versions` rule allows on a `pkg:maven/` package.
//!
//! **ASCII digits only.** Java reads any Unicode decimal digit (`Character.isDigit`, `BigInteger`); no
//! Maven version is written in another script's digits, so one here reads as a qualifier — recorded in
//! `ARCHITECTURE.md`.

pub use vectispire_contracts::checklists::maven::*;
