//! What both halves of Vectispire must agree on, and nothing else.
//!
//! **Pure by construction.** No I/O, no async runtime, no SQL, no HTTP: the control plane, the
//! agent and the browser (through wasm32) all build this crate, so a dependency on any of those
//! would either fail the wasm build or drag a database driver into the agent. The moment is
//! always a parameter — nothing here reads a clock.
//!
//! The calculations are the Java ones, to the byte. Each module says which class it reproduces;
//! a divergence is not a style difference but two answers to "is this the same issue".

#[macro_use]
mod wire;

pub mod account;
pub mod account_admin;
pub mod account_requests;
pub mod agent;
pub mod agent_admin;
pub mod api;
pub mod api_inventory;
pub mod api_key;
pub mod api_key_admin;
pub mod audit;
pub mod backlog;
pub mod backlog_query;
pub mod bearer_ceiling;
pub mod catalogue;
pub mod checklists;
pub mod compliance;
pub mod credentials;
pub mod cron;
pub mod dependency_graph;
pub mod digest;
pub mod duplicates;
pub mod end_of_life;
pub mod exports;
pub mod failure;
pub mod forges;
pub mod gate;
pub mod gate_register;
pub mod git_hosts;
pub mod grants;
pub mod imports;
pub mod ingest;
pub mod instant;
pub mod integrations;
pub mod inventory;
pub mod issue;
pub mod issue_view;
pub mod json_tree;
pub mod license_inventory;
pub mod license_policy;
pub mod licenses;
pub mod mfa;
pub mod net;
pub mod notifications;
pub mod observation;
pub mod outbound;
pub mod outbox;
pub mod paging;
pub mod plugins;
pub mod problem;
pub mod query_param;
pub mod queue;
pub mod reactions;
pub mod report_plugins;
pub mod repository_url;
pub mod role;
pub mod rule_set;
pub mod rules;
pub mod sarif_sources;
pub mod scan;
pub mod scan_artifacts;
pub mod scan_result;
pub mod scan_view;
pub mod schedule;
pub mod scim;
pub mod scorecard;
pub mod session;
pub mod settings;
pub mod siem;
pub mod sla;
pub mod solution_tree;
pub mod solutions;
pub mod target;
pub mod target_admin;
pub mod target_names;
pub mod target_view;
pub mod task;
pub mod team;
pub mod text;
pub mod tickets;
pub mod triage;
pub mod visibility;
