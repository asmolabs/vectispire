//! The domain's first layer: who may act and on what, and what every other area reads.
//!
//! Accounts, roles, sessions, keys, SCIM and OIDC; the audit chain and its anchors; agents and their queue;
//! settings, plugins and rule files; the targets as named things; and the leaf vocabulary the other areas share
//! — the day, the brand, the JSON tree, the cron reader, pinned CAs, the outbound guard's addresses.
//!
//! It depends on no other area. `vectispire_domain` re-exports it under its
//! own name; the areas above (`vectispire-domain-findings`, `-assessment`, `-delivery`) bring its modules into
//! scope at their root so that `crate::account::…` reads alike in every area. Which area may depend on which is
//! held by `vectispire-domain/tests/area_graph.rs`, the modules' DAG by `tests/module_graph.rs` beside it.

pub mod account;
pub mod account_admin;
pub mod account_requests;
pub mod adoption;
pub mod agent;
pub mod agent_activity;
pub mod agent_admin;
pub mod api_key;
pub mod api_key_admin;
pub mod asvs_excerpts;
pub mod audit;
pub mod audit_anchor;
pub mod audit_mirror;
pub mod bearer_ceiling;
pub mod brand;
pub mod client_address;
pub mod credentials;
pub mod cron;
pub mod day;
pub mod encryption_census;
pub mod erasure;
pub mod failure;
pub mod git_hosts;
pub mod grants;
pub mod json_tree;
pub mod mfa;
pub mod my_work;
pub mod net;
pub mod notification_channel;
pub mod oidc;
pub mod outbound;
pub mod outbox;
pub mod paging;
pub mod password_policy;
pub mod pinned_ca;
pub mod plugins;
pub mod problem;
pub mod query_param;
pub mod queue;
pub mod rate_window;
pub mod reactions;
pub mod repository_url;
pub mod retention;
pub mod return_path;
pub mod role;
pub mod rules;
pub mod scim;
pub mod session;
pub mod settings;
pub mod signing;
pub mod target;
pub mod target_names;
pub mod task;
pub mod team;
pub mod ticket_provider;
pub mod view;
pub mod visibility;
