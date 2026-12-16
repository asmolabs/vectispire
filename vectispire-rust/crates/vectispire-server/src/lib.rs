//! The control plane: the HTTP API, who may call what, and the interface's files.
//!
//! No SQL here — `vectispire-storage` is the only crate that depends on `sqlx`. Every handler names
//! its requirement as a [`auth::Caller`] type parameter, or is listed in
//! [`routes::ANONYMOUS`]; a test compares the router with that list.

#![warn(unreachable_pub)]

pub(crate) mod accounts_service;
pub mod agent_auth;
pub mod ai;
pub mod antivirus;
pub mod audit_anchoring;
pub mod audit_mirror;
pub mod auth;
pub mod bearer_ceiling;
pub mod bootstrap;
pub mod breached_passwords;
pub mod checklist_document;
pub mod checklists;
pub mod client_address;
pub mod clock;
pub mod compliance_history;
pub mod config;
pub mod controls;
pub mod credentialed_backlog;
pub mod database_url;
pub mod dispatch;
pub mod encryption_census;
pub mod error;
pub mod extract;
pub mod forges;
pub mod headers;
pub mod housekeeping;
pub(crate) mod imports_service;
pub mod inbound;
pub mod key_cache;
pub mod kms;
pub mod mail;
pub mod maintenance;
pub mod metrics;
pub(crate) mod mfa_service;
pub mod migration;
pub mod notify;
pub mod openapi;
pub mod outbound;
pub mod owasp;
pub mod pdf;
pub mod pinned;
pub mod pipeline;
pub mod posture_digest;
pub mod prepare;
pub mod probe;
pub mod project_export;
pub mod relay;
pub mod reminders;
pub mod reports;
pub mod reseal;
pub mod results;
pub mod routes;
pub mod rule_catalogue;
pub mod scheduler;
pub mod scim_auth;
pub(crate) mod scim_service;
pub mod second_factor_reset;
pub mod send;
pub mod siem;
pub mod sign_in_bucket;
pub mod signing;
pub mod single_sign_on;
pub mod state;
pub mod threat_feeds;
pub mod throttle;
pub mod tracker;
pub mod triage;
pub mod worker;

pub use routes::router;
pub use state::AppState;

/// Runs `make` over `items` with at most `limit` tasks in flight, preserving input order.
pub(crate) async fn join_bounded<I, Fut, T>(
    items: I,
    limit: usize,
    mut make: impl FnMut(I::Item) -> Fut,
) -> Result<Vec<T>, tokio::task::JoinError>
where
    I: IntoIterator,
    Fut: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let mut pending = items.into_iter().enumerate();
    let mut set = tokio::task::JoinSet::new();
    let mut total = 0usize;
    let bound = limit.max(1);
    for (idx, item) in pending.by_ref().take(bound) {
        total += 1;
        let fut = make(item);
        set.spawn(async move { (idx, fut.await) });
    }
    let mut slots: Vec<Option<T>> = Vec::new();
    slots.resize_with(total, || None);
    while let Some(joined) = set.join_next().await {
        let (idx, value) = joined?;
        slots[idx] = Some(value);
        if let Some((next_idx, next_item)) = pending.next() {
            total += 1;
            slots.resize_with(total, || None);
            let fut = make(next_item);
            set.spawn(async move { (next_idx, fut.await) });
        }
    }
    Ok(slots.into_iter().flatten().collect())
}
