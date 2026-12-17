//! The domain's third layer: what the findings mean.
//!
//! The compliance frameworks and their history, the OWASP views, scopes and scorecards, the posture and its
//! trends, triage and its rules, exceptions and VEX, attack paths and blast radius, the SIEM's events, the AI
//! adviser, and the report built from all of them with its output check.
//!
//! It depends on `vectispire-domain-platform` and `vectispire-domain-findings`, whose modules its root brings
//! into scope.

#![warn(unreachable_pub)]

// The lower areas' modules, in scope at this root so that `crate::m::…` reads alike in every area.
#[cfg(test)]
use vectispire_domain_findings::document_zip;
use vectispire_domain_findings::{
    advisor, api, api_inventory, backlog, component_search, exports, gate, imports, issue,
    issue_view, license_policy, owasp_tag, rule_set, scan, scan_artifacts, scan_view, sla,
    solution_tree, threat_intel,
};
#[cfg(test)]
use vectispire_domain_platform::notification_channel;
use vectispire_domain_platform::{
    account_admin, asvs_excerpts, audit, brand, day, json_tree, net, outbound, outbox, pinned_ca,
    plugins, repository_url, role, rules, settings, target, visibility,
};

pub mod ai;
pub mod asvs;
pub mod attack_paths;
pub mod blast_radius;
pub mod compliance;
pub mod exceptions;
pub mod integrations;
pub mod owasp;
pub mod posture;
pub mod report;
pub mod report_output;
pub mod report_plugins;
pub mod scope;
pub mod scope_compliance;
pub mod scorecard;
pub mod siem;
pub mod triage;
pub mod triage_history;
pub mod triage_rules;
pub mod vex_ingest;
