pub(in crate::routes) mod advisor;
pub(in crate::routes) mod asvs;
pub(in crate::routes) mod badges;
pub(in crate::routes) mod compliance;
pub(in crate::routes) mod exceptions;
pub(in crate::routes) mod exploration;
pub(in crate::routes) mod gate;
pub(in crate::routes) mod history;
pub(in crate::routes) mod owasp;
pub(in crate::routes) mod posture;
pub(in crate::routes) mod report_plugins;
pub(in crate::routes) mod siem;
pub(in crate::routes) mod threat_intel;
pub(in crate::routes) mod triage;
pub(in crate::routes) mod triage_rules;
pub(in crate::routes) mod verdicts;

use super::*;

/// Every route of the area, one function per module: a change to one module's routes touches that
/// function alone, where the router was once a single function every pull request met in.
pub(in crate::routes) fn routes() -> Routes {
    Routes::new()
        .merge(advisor_routes())
        .merge(asvs_routes())
        .merge(badges_routes())
        .merge(compliance_routes())
        .merge(exceptions_routes())
        .merge(exploration_routes())
        .merge(gate_routes())
        .merge(history_routes())
        .merge(owasp_routes())
        .merge(report_plugins_routes())
        .merge(siem_routes())
        .merge(threat_intel_routes())
        .merge(triage_routes())
        .merge(triage_rules_routes())
        .merge(verdicts_routes())
        .merge(posture::routes())
}

fn advisor_routes() -> Routes {
    Routes::new()
        .route("/api/v1/ai-advisor/status", get(advisor::status))
        .route(
            "/api/v1/ai-advisor/explain/issue/{id}",
            post(advisor::explain_issue),
        )
        .route(
            "/api/v1/ai-advisor/explain/cve/{cve}",
            post(advisor::explain_cve),
        )
}

fn asvs_routes() -> Routes {
    Routes::new()
        .route("/api/v1/asvs", get(asvs::overview))
        .route("/api/v1/projects/{id}/asvs", get(asvs::project_view))
        .route("/api/v1/projects/{id}/asvs/level", put(asvs::set_level))
        .route(
            "/api/v1/projects/{id}/asvs/requirements/{req_id}",
            put(asvs::save_entry),
        )
        .route(
            "/api/v1/projects/{id}/asvs/export.csv",
            get(asvs::export_csv),
        )
        .route(
            "/api/v1/projects/{id}/asvs/export.json",
            get(asvs::export_json),
        )
}

fn badges_routes() -> Routes {
    Routes::new()
        .route("/api/v1/scorecards/badges/{file}", get(badges::published))
        .route(
            "/api/v1/scorecards/repositories/{id}/badge",
            get(badges::state_of)
                .post(badges::publish)
                .delete(badges::revoke),
        )
}

fn compliance_routes() -> Routes {
    Routes::new()
        .route("/api/v1/compliance/summary", get(compliance::summary))
        .route("/api/v1/compliance/export.pdf", get(compliance::export_pdf))
        .route(
            "/api/v1/compliance/frameworks/{framework}",
            get(compliance::framework),
        )
        .route("/api/v1/compliance/scope", get(compliance::certified_scope))
        .route(
            "/api/v1/compliance/scope/repositories/{id}",
            put(compliance::scope_repository),
        )
        .route(
            "/api/v1/compliance/scope/containers/{id}",
            put(compliance::scope_container),
        )
        .route("/api/v1/compliance/soa", get(compliance::statements))
        .route(
            "/api/v1/compliance/soa/reviews/overdue",
            get(compliance::reviews_overdue),
        )
        .route(
            "/api/v1/compliance/soa/{framework}",
            get(compliance::statement),
        )
        .route(
            "/api/v1/compliance/soa/{framework}/{control}",
            put(compliance::declare),
        )
}

fn exceptions_routes() -> Routes {
    Routes::new()
        .route("/api/v1/exceptions", get(exceptions::register))
        .route("/api/v1/exceptions/{id}/reviews", post(exceptions::review))
        .route("/api/v1/exceptions/pending", get(exceptions::pending))
        .route("/api/v1/exceptions/{id}/approve", post(exceptions::approve))
        .route("/api/v1/exceptions/{id}/refuse", post(exceptions::refuse))
        .route(
            "/api/v1/vex/ingest",
            imports::bounded::<{ vectispire_domain::vex_ingest::BODY_LIMIT }>(post(
                exceptions::ingest_vex,
            )),
        )
}

fn exploration_routes() -> Routes {
    Routes::new()
        // The exploration and threat screens (`routes::exploration`, `history`, `exceptions`, `threat_intel`,
        // `advisor`, `notification_center`, `agent_activity`).
        .route("/api/v1/inventory/summary", get(exploration::summary))
        .route("/api/v1/inventory/search", get(exploration::search))
        .route("/api/v1/inventory/versions", get(exploration::versions))
        .route("/api/v1/sbom/diff", get(exploration::diff))
        .route("/api/v1/sbom/diff/latest", get(exploration::diff_latest))
        .route(
            "/api/v1/attack-surface",
            get(exploration::attack_surface).delete(exploration::clear_attack_surface),
        )
        .route(
            "/api/v1/attack-paths/overview",
            get(exploration::attack_paths_overview),
        )
        .route(
            "/api/v1/attack-paths/repositories/{id}",
            get(exploration::attack_path),
        )
        .route("/api/v1/blast-radius/explore", get(exploration::explore))
        .route("/api/v1/blast-radius/top-impact", get(exploration::top))
}

fn gate_routes() -> Routes {
    Routes::new()
        .route("/api/v1/gate", post(gate::evaluate))
        .route("/api/v1/gate/policies", get(gate::policies))
        .route("/api/v1/gate/policies/global", put(gate::store_global))
        .route(
            "/api/v1/gate/policies/{kind}/{id}",
            put(gate::store_for_target).delete(gate::clear),
        )
}

fn history_routes() -> Routes {
    Routes::new()
        .route("/api/v1/history/repositories", get(history::repositories))
        .route("/api/v1/history/repositories/{id}", get(history::dossier))
        .route(
            "/api/v1/history/repositories/{id}/export.csv",
            get(history::csv),
        )
        .route(
            "/api/v1/history/repositories/{id}/export.pdf",
            get(history::pdf),
        )
}

fn owasp_routes() -> Routes {
    Routes::new()
        .route("/api/v1/owasp/coverage", get(owasp::coverage))
        .route(
            "/api/v1/owasp/coverage/export.csv",
            get(owasp::coverage_csv),
        )
        .route("/api/v1/owasp/coverage/weekly", get(owasp::weekly_coverage))
        .route(
            "/api/v1/owasp/coverage/{category}/declaration",
            put(owasp::declare),
        )
        .route(
            "/api/v1/repositories/{id}/owasp-review",
            get(owasp::latest_review).post(owasp::request_review),
        )
        .route(
            "/api/v1/repositories/{id}/owasp-review/export.pdf",
            get(owasp::review_pdf),
        )
}

fn report_plugins_routes() -> Routes {
    Routes::new()
        .route(
            "/api/v1/report-plugins",
            get(report_plugins::list).post(report_plugins::register),
        )
        .route(
            "/api/v1/report-plugins/{id}",
            get(report_plugins::get).put(report_plugins::update),
        )
        .route(
            "/api/v1/report-plugins/{id}/enabled",
            put(report_plugins::set_enabled),
        )
        .route(
            "/api/v1/report-plugins/{id}/manifests/{digest}/approval",
            post(report_plugins::approve),
        )
        .route(
            "/api/v1/report-plugins/{id}/manifests/{digest}/withdrawal",
            post(report_plugins::withdraw),
        )
        .route(
            "/api/v1/projects/{id}/report-plugins",
            get(report_plugins::project_plugins),
        )
        .route(
            "/api/v1/projects/{id}/report-plugins/{plugin_id}",
            put(report_plugins::activate_for_project)
                .delete(report_plugins::deactivate_for_project),
        )
}

fn siem_routes() -> Routes {
    Routes::new()
        .route("/api/v1/siem/config", get(siem::config).put(siem::save))
        .route("/api/v1/siem/test", post(siem::test))
}

fn threat_intel_routes() -> Routes {
    Routes::new()
        .route("/api/v1/epss/cve/{cve}", get(threat_intel::lookup))
        .route("/api/v1/epss/priorities", get(threat_intel::priorities))
        .route("/api/v1/epss/sync", post(threat_intel::sync_from_epss))
        .route("/api/v1/threat-intel/status", get(threat_intel::status))
        .route("/api/v1/threat-intel/sync", post(threat_intel::sync))
}

fn triage_routes() -> Routes {
    Routes::new()
        .route("/api/v1/issues/{id}/triage", post(triage::decide))
        .route("/api/v1/issues/triage", post(triage::decide_many))
}

fn triage_rules_routes() -> Routes {
    Routes::new()
        .route(
            "/api/v1/triage-rules",
            get(triage_rules::list).post(triage_rules::propose),
        )
        .route("/api/v1/triage-rules/{id}", get(triage_rules::get_one))
        .route(
            "/api/v1/triage-rules/{id}/matches",
            get(triage_rules::matches),
        )
        .route(
            "/api/v1/triage-rules/{id}/approve",
            post(triage_rules::approve),
        )
        .route(
            "/api/v1/triage-rules/{id}/refuse",
            post(triage_rules::refuse),
        )
        .route(
            "/api/v1/triage-rules/{id}/retire",
            post(triage_rules::retire),
        )
        .route(
            "/api/v1/triage-rules/{id}/revoke",
            post(triage_rules::revoke),
        )
}

fn verdicts_routes() -> Routes {
    Routes::new().route("/api/v1/gate/verdicts", get(verdicts::register))
}
