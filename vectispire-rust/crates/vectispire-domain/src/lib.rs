//! What both halves of Vectispire must agree on, and nothing else.
//!
//! **Pure by construction.** No I/O, no async runtime, no SQL, no HTTP: the control plane, the
//! agent and the browser (through wasm32) all build this crate, so a dependency on any of those
//! would either fail the wasm build or drag a database driver into the agent. The moment is
//! always a parameter — nothing here reads a clock.
//!
//! The calculations are the Java ones, to the byte. Each module says which class it reproduces;
//! a divergence is not a style difference but two answers to "is this the same issue".
//!
//! **Its top-level modules form a DAG** (`tests/module_graph.rs`): a type two modules share lives in a leaf
//! below both, an aggregate in a module above what it gathers. What every crate spells alike — the instant,
//! Java's string rules, `Secret`, Jackson's writer, `wire_enum!` — is `vectispire_kernel`'s, below this crate.

pub mod account;
pub mod account_admin;
pub mod account_requests;
pub mod advisor;
pub mod agent;
pub mod agent_activity;
pub mod agent_admin;
pub mod ai;
pub mod api;
pub mod api_inventory;
pub mod api_key;
pub mod api_key_admin;
pub mod attack_paths;
pub mod audit;
pub mod audit_anchor;
pub mod audit_dossier;
pub mod audit_mirror;
pub mod backlog;
pub mod backlog_query;
pub mod bearer_ceiling;
pub mod blast_radius;
pub mod brand;
pub mod catalogue;
pub mod checklists;
pub mod client_address;
pub mod compliance;
pub mod component_search;
pub mod credentials;
pub mod cron;
pub mod day;
pub mod dependency_graph;
pub mod duplicates;
pub mod encryption_census;
pub mod end_of_life;
pub mod erasure;
pub mod evidence_bundle;
pub mod exceptions;
pub mod exports;
pub mod failure;
pub mod forges;
pub mod gate;
pub mod gate_register;
pub mod git_hosts;
pub mod grants;
pub mod imports;
pub mod in_toto;
pub mod ingest;
pub mod integrations;
pub mod inventory;
pub mod issue;
pub mod issue_view;
pub mod json_tree;
pub mod license_inventory;
pub mod license_policy;
pub mod licenses;
pub mod login_throttle;
pub mod mfa;
pub mod net;
pub mod notification_center;
pub mod notification_channel;
pub mod notifications;
pub mod observation;
pub mod oidc;
pub mod outbound;
pub mod outbox;
pub mod owasp;
pub mod owasp_tag;
pub mod paging;
pub mod password_policy;
pub mod pinned_ca;
pub mod plugins;
pub mod posture;
pub mod problem;
pub mod project_export;
pub mod query_param;
pub mod queue;
pub mod rate_window;
pub mod reactions;
pub mod report;
pub mod report_output;
pub mod report_package;
pub mod report_plugins;
pub mod report_runs;
pub mod repository_url;
pub mod retention;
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
pub mod scan_result;
pub mod scan_view;
pub mod schedule;
pub mod scim;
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
pub mod target_names;
pub mod target_view;
pub mod task;
pub mod team;
pub mod threat_intel;
pub mod ticket_provider;
pub mod tickets;
pub mod triage;
pub mod triage_history;
pub mod triage_rules;
pub mod vex_ingest;
pub mod visibility;
