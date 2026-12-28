//! Vectispire's calculations that decide — the fingerprint, the gate, the audit chain — under one name.
//!
//! **Pure by construction.** No I/O, no async runtime, no SQL, no HTTP: the control plane, the agent and the
//! scanning library build the domain, so a dependency on any of those would drag a database driver into the
//! agent. The moment is always a parameter — nothing here reads a clock. The browser builds none of it: what it
//! exchanges with the control plane is `vectispire_contracts`', below the domain.
//!
//! The calculations are the Java ones, to the byte. Each module says which class it reproduces;
//! a divergence is not a style difference but two answers to "is this the same issue".
//!
//! **This crate holds no code.** The domain is four crates, one per layer of its module graph —
//! `vectispire-domain-platform`, `-findings`, `-assessment` and `-delivery`, each depending only on those below
//! (`tests/area_graph.rs`) — and this one re-exports every module of the four under the paths they always had,
//! so `vectispire_domain::issue::…` names what it named before the split. A change to one of the upper areas
//! no longer recompiles the lower ones, and the four build in parallel as far as their order allows.
//!
//! **The modules form a DAG** across the four (`tests/module_graph.rs`): a type two modules share lives in a
//! leaf below both, an aggregate in a module above what it gathers. What every crate spells alike — the instant,
//! Java's string rules, `Secret`, Jackson's writer, `wire_enum!` — is `vectispire_kernel`'s, below the domain.

pub use vectispire_domain_assessment::{
    ai, asvs, attack_paths, blast_radius, compliance, exceptions, integrations, owasp, posture,
    report, report_output, report_plugins, scope, scope_compliance, scorecard, siem, triage,
    triage_history, triage_rules, vex_ingest,
};
pub use vectispire_domain_delivery::{
    audit_dossier, checklists, evidence_bundle, forges, login_throttle, notification_center,
    notifications, project_export, report_package, report_runs, scan_coverage,
    scan_evidence_bundle, tickets, transparency_dossier,
};
pub use vectispire_domain_findings::{
    advisor, api, api_inventory, backlog, backlog_query, catalogue, component_search,
    dependency_graph, document_zip, duplicates, end_of_life, exports, gate, gate_register, imports,
    in_toto, ingest, inventory, issue, issue_view, license_inventory, license_policy, licenses,
    observation, owasp_tag, rule_catalogue, rule_set, sarif_sources, sbom_diff, scan,
    scan_artifacts, scan_evidence, scan_history, scan_result, scan_view, schedule, sla,
    solution_tree, solutions, target_admin, target_view, threat_intel,
};
pub use vectispire_domain_platform::{
    account, account_admin, account_requests, adoption, agent, agent_activity, agent_admin,
    api_key, api_key_admin, asvs_excerpts, audit, audit_anchor, audit_mirror, bearer_ceiling,
    brand, client_address, credentials, cron, day, encryption_census, erasure, failure, git_hosts,
    grants, json_tree, mfa, my_work, net, notification_channel, oidc, outbound, outbox, paging,
    password_policy, pinned_ca, plugins, problem, query_param, queue, rate_window, reactions,
    repository_url, retention, return_path, role, rules, scim, session, settings, signing, target,
    target_names, task, team, ticket_provider, view, visibility,
};
