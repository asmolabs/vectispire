//! The documents Vectispire hands to somebody else — a code-scanning platform (SARIF), a spreadsheet
//! (CSV), a downstream consumer (OpenVEX, CSAF 2.0, CycloneDX VEX). **CI/CD contracts**: every field,
//! its spelling, its order and its absence are Java's, because a pipeline, a code host or a VEX consumer
//! parses them; the bytes are Jackson's ([`vectispire_kernel::jackson_json::to_jackson_vec`]).
//!
//! **Three readings of one triage would be three products**: every VEX format asks
//! [`disposition::VexDisposition`] and only spells its answer (decision 0041).
//!
//! **An aggregate is narrowed to the caller's estate before it is built** — the storage query takes the
//! visibility; nothing here filters a list somebody else assembled.

pub mod complete;
pub mod csaf;
pub mod csv;
pub mod cyclonedx;
pub mod disposition;
pub mod exportable;
pub mod java;
#[cfg(test)]
mod java_documents;
#[cfg(test)]
mod java_parity;
pub mod openvex;
pub mod sarif;

/// The parts of a scan's finding (`t_finding`) the scan documents read.
#[derive(Debug, Clone, PartialEq)]
pub struct FindingRecord {
    pub id: i64,
    pub identifier: Option<String>,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub purl: Option<String>,
    pub severity: Option<String>,
    pub cvss_score: Option<f64>,
    pub description: Option<String>,
    pub fix_versions: Option<String>,
}

/// Exports do not paginate — a partial document handed to an auditor is worse than a heavy one — but a
/// pathological backlog is cut here, as Java's `MAX_EXPORTED`.
pub const MAX_EXPORTED: i64 = 50_000;
