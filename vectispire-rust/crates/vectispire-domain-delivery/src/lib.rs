//! The domain's top layer: what leaves Vectispire, to people and to other systems.
//!
//! The checklists and their documents, the notifications and their centre, the tickets, the forges' discovery
//! and selection, the signed bundles (scan evidence, audit dossier, evidence bundle, report package), the
//! project export and its schema, report runs and scan coverage.
//!
//! It depends on the three areas below, whose modules its root brings into scope.

// The lower areas' modules, in scope at this root so that `crate::m::…` reads alike in every area.
use vectispire_domain_assessment::{ai, compliance, integrations, posture, siem, triage};
use vectispire_domain_findings::{
    backlog, dependency_graph, exports, gate, gate_register, imports, issue, rule_set,
    scan_evidence, scan_view, target_admin,
};
#[cfg(test)]
use vectispire_domain_findings::{document_zip, schedule};
use vectispire_domain_platform::{
    asvs_excerpts, audit, client_address, day, json_tree, net, notification_channel, outbound,
    outbox, paging, pinned_ca, plugins, rate_window, repository_url, role, rules, settings, target,
    ticket_provider, visibility,
};

pub mod audit_dossier;
pub mod checklists;
pub mod evidence_bundle;
pub mod forges;
pub mod login_throttle;
pub mod notification_center;
pub mod notifications;
pub mod project_export;
pub mod report_package;
pub mod report_runs;
pub mod scan_coverage;
pub mod scan_evidence_bundle;
pub mod tickets;
pub mod transparency_dossier;
