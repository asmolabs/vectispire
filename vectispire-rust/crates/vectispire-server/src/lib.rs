//! The control plane: the HTTP API, who may call what, and the interface's files.
//!
//! No SQL here — `vectispire-storage` is the only crate that depends on `sqlx`. Every handler names
//! its requirement as a [`auth::Caller`] type parameter, or is listed in
//! [`routes::ANONYMOUS`]; a test compares the router with that list.

pub mod antivirus;
pub mod audit_mirror;
pub mod checklists;
pub(crate) mod cli;
pub mod clock;
pub mod config;
pub(crate) mod database_url;
pub(crate) mod egress;
pub mod forges;
pub(crate) mod http;
pub(crate) mod jobs;
pub mod pdf;
pub mod prepare;
pub mod routes;
pub(crate) mod services;
pub mod siem;
pub mod state;

pub(crate) use services::{
    account_requests_service, accounts_service, adoption_service, advisor_service,
    agent_activity_service, agents_admin_service, api_inventory_service, api_keys_service,
    asvs_service, attestations_service, audit_dossier_service, audit_service, auth_service,
    badges_service, checklist_document, compliance_service, credentials_service,
    evidence_bundle_service, exceptions_service, exploration_service, exports_service,
    gate_register_service, gate_service, health_service, history_service, imports_service,
    integrations_service, issue_reports_service, issue_tickets_service, issues_service,
    licenses_service, mfa_service, my_work_service, notification_center_service, owasp_service,
    plugins_service, posture_service, project_documents_service, project_reports_service,
    project_scope, projects_service, report_plugins_service, rule_sets_service,
    sarif_sources_service, scan_coverage_service, scan_trigger, scans_service, scim_service,
    sessions_service, settings_service, siem_service, solutions_service, target_admin_service,
    targets_service, teams_service, threat_intel_service, tickets_service, transparency_service,
    triage_rules_service, triage_service,
};
pub use services::{
    breached_passwords, controls, encryption_census, project_export, single_sign_on, throttle,
    triage,
};
pub use {cli::*, egress::*, http::*, jobs::*};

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
