//! What the interface and the control plane exchange, and nothing else: the views the API answers, the requests it
//! reads, the wire vocabularies they carry — and the few pure readers a screen runs exactly as the server does
//! before sending (a checklist rule, a repository address and its host, a return path, a settings value's type).
//!
//! **Why a crate of its own.** `vectispire-ui` builds for `wasm32-unknown-unknown` and depends on this crate alone
//! of the business crates: the browser build compiles some 16,000 lines here instead of the whole domain's
//! 110,000, and nothing the screens cannot need — the parsers of scanner reports, the exports, X.509, regular
//! expressions, compression — can reach it. The server serialises the very structs the interface deserialises,
//! so a renamed field still fails the interface's build.
//!
//! **Its modules mirror the domain's**, and the domain re-exports each item under its old path
//! (`vectispire_domain::scan_view::ScanSummary` is `vectispire_contracts::scan_view::ScanSummary`). What a view is
//! built *from* — a stored row, a backlog, the visibility — stays in the domain, as an extension trait beside the
//! module that owns those types (`vectispire_domain::scan_view::ScanSummaryExt::of`): a type may only carry
//! inherent methods in the crate that defines it.
//!
//! **Pure, as the domain is**: no I/O, no clock, no async; serde, `time`, `uuid` and the kernel only
//! (`tests/footprint.rs`).

pub mod account_admin;
pub mod account_requests;
pub mod adoption;
pub mod advisor;
pub mod agent;
pub mod agent_activity;
pub mod agent_admin;
pub mod ai;
pub mod api;
pub mod api_inventory;
pub mod api_key;
pub mod api_key_admin;
pub mod asvs;
pub mod attack_paths;
pub mod audit;
pub mod audit_dossier;
pub mod backlog_query;
pub mod blast_radius;
pub mod checklists;
pub mod compliance;
pub mod component_search;
pub mod credentials;
pub mod day;
pub mod duplicates;
pub mod exceptions;
pub mod exports;
pub mod forges;
pub mod gate;
pub mod gate_register;
pub mod grants;
pub mod imports;
pub mod integrations;
pub mod issue;
pub mod issue_view;
pub mod license_inventory;
pub mod license_policy;
pub mod mfa;
pub mod my_work;
pub mod net;
pub mod notification_center;
pub mod notification_channel;
pub mod oidc;
pub mod owasp;
pub mod owasp_tag;
pub mod plugins;
pub mod posture;
pub mod problem;
pub mod project_export;
pub mod report_plugins;
pub mod report_runs;
pub mod repository_url;
pub mod return_path;
pub mod role;
pub mod rule_catalogue;
pub mod rule_set;
pub mod rules;
pub mod sarif_sources;
pub mod sbom_diff;
pub mod scan;
pub mod scan_artifacts;
pub mod scan_coverage;
pub mod scan_evidence;
pub mod scan_evidence_bundle;
pub mod scan_view;
pub mod schedule;
pub mod scope;
pub mod scope_compliance;
pub mod scorecard;
pub mod session;
pub mod settings;
pub mod siem;
pub mod signing;
pub mod sla;
pub mod solution_tree;
pub mod solutions;
pub mod target;
pub mod target_admin;
pub mod target_view;
pub mod team;
pub mod threat_intel;
pub mod tickets;
pub mod triage;
pub mod triage_history;
pub mod triage_rules;
pub mod vex_ingest;
pub mod view;
