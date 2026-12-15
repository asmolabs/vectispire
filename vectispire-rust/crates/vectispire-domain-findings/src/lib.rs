//! The domain's second layer: what was scanned and what was found.
//!
//! A target's administration and schedule, its scans and their evidence, the issues they raise and their
//! fingerprint, the rule catalogue, the gate, the inventory and its licences, the reports read in (`imports`,
//! `ingest`) and the documents written out (`exports`, `sbom_diff`, the CycloneDX and SARIF writers).
//!
//! It depends on `vectispire-domain-platform` alone, whose modules its root brings into scope.

#![warn(unreachable_pub)]

// The lower areas' modules, in scope at this root so that `crate::m::…` reads alike in every area.
use vectispire_domain_platform::{
    agent, api_key, asvs_excerpts, cron, json_tree, problem, query_param, repository_url, rules,
    target, target_names, visibility,
};

pub mod advisor;
pub mod api;
pub mod api_inventory;
pub mod backlog;
pub mod backlog_query;
pub mod catalogue;
pub mod component_search;
pub mod dependency_graph;
pub mod document_zip;
pub mod duplicates;
pub mod end_of_life;
pub mod exports;
pub mod gate;
pub mod gate_register;
pub mod imports;
pub mod in_toto;
pub mod ingest;
pub mod inventory;
pub mod issue;
pub mod issue_view;
pub mod license_inventory;
pub mod license_policy;
pub mod licenses;
pub mod observation;
pub mod owasp_tag;
pub mod rule_catalogue;
pub mod rule_set;
pub mod sarif_sources;
pub mod sbom_diff;
pub mod scan;
pub mod scan_artifacts;
pub mod scan_evidence;
pub mod scan_result;
pub mod scan_view;
pub mod schedule;
pub mod sla;
pub mod solution_tree;
pub mod solutions;
pub mod target_admin;
pub mod target_view;
pub mod threat_intel;
