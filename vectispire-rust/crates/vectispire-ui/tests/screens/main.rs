//! The main screens rendered whole — the application's router and shell, its client against a local stand-in
//! for the server (`stand`) — with realistic answers: what each screen must show (every field and every action a
//! reader needs, as the role allows), its empty state, a refusal said as a refusal, and both languages where
//! words matter. Each test asserts content, never a snapshot of the whole HTML.

#![allow(clippy::expect_used, clippy::unwrap_used)]
// The fixtures are `json!` documents of many members.
#![recursion_limit = "512"]

mod stand;

mod accounts;
mod audit_log;
mod dashboard;
mod fixtures;
mod gate_policies;
mod issues;
mod project;
mod scan_coverage;
mod scans;
mod settings;
mod targets;
mod triage_rules;
