//! The router: every route, its requirement carried by its handler's `Caller<R>`.

mod accounts;
mod agent;
mod agent_plugins;
mod agents_admin;
mod api_keys;
mod audit;
mod auth;
mod badges;
mod containers;
mod credentials;
mod exports;
mod gate;
mod health;
mod imports;
mod issues;
mod projects;
mod repositories;
mod sarif_sources;
mod scan_trigger;
mod scans;
mod scim;
mod siem;
mod target_admin;
mod teams;
mod tickets;
mod triage;
mod verdicts;

use crate::error::ApiError;
use crate::headers::security_headers;
use crate::state::AppState;
use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use std::path::Path;
use tower_http::services::{ServeDir, ServeFile};
use vectispire_domain::problem::ProblemCode;

pub use crate::auth::ANONYMOUS;

/// The ceiling on every request body a route does not set its own for (ASVS 13.1): counted as it
/// is read, whatever its declared length.
pub const DEFAULT_BODY_LIMIT: usize = 1024 * 1024;

pub fn router(state: AppState, ui_dir: Option<&Path>) -> Router {
    let ceiling = state.clone();
    let api = Router::new()
        .route("/api/v1/auth/login", post(auth::login))
        .route("/api/v1/auth/methods", get(auth::methods))
        .route("/api/v1/auth/me", get(auth::me))
        .route("/api/v1/auth/session", axum::routing::delete(auth::logout))
        .route("/api/v1/auth/change-password", post(auth::change_password))
        .route("/api/v1/audit-log", get(audit::page))
        .route(
            "/api/v1/audit-log/operation-types",
            get(audit::operation_types),
        )
        .route("/api/v1/audit-log/verify", get(audit::verify))
        .route(
            "/api/v1/repositories",
            get(repositories::list).post(target_admin::create_repository),
        )
        .route(
            "/api/v1/repositories/credentials",
            get(target_admin::credentials),
        )
        .route(
            "/api/v1/repositories/{id}",
            axum::routing::patch(target_admin::change_repository)
                .delete(target_admin::delete_repository),
        )
        .route(
            "/api/v1/repositories/{id}/scan",
            post(repositories::trigger_scan),
        )
        .route(
            "/api/v1/containers",
            get(containers::list).post(target_admin::create_container),
        )
        .route(
            "/api/v1/containers/{id}",
            axum::routing::patch(target_admin::change_container)
                .delete(target_admin::delete_container),
        )
        .route(
            "/api/v1/containers/{id}/scan",
            post(containers::trigger_scan),
        )
        .route("/api/v1/scans", get(scans::history))
        .route("/api/v1/scans/{id}", get(scans::detail))
        .route("/api/v1/scans/{id}/sbom", get(scans::sbom))
        .route("/api/v1/issues", get(issues::list))
        .route("/api/v1/issues/{id}", get(issues::detail))
        .route("/api/v1/issues/{id}/triage", post(triage::decide))
        .route("/api/v1/triage", post(triage::decide_many))
        .route(
            "/api/v1/repositories/{id}/sarif-imports",
            imports::bounded::<{ imports::SARIF_LIMIT }>(post(imports::import_sarif))
                .get(imports::sarif_history),
        )
        .route(
            "/api/v1/repositories/{id}/coverage-imports",
            imports::bounded::<{ imports::COVERAGE_LIMIT }>(post(imports::import_coverage))
                .get(imports::coverage_history),
        )
        .route(
            "/api/v1/repositories/{id}/test-report-imports",
            imports::bounded::<{ imports::TEST_REPORT_LIMIT }>(post(imports::import_test_report))
                .get(imports::test_report_history),
        )
        .route(
            "/api/v1/repositories/{id}/build-sbom-imports",
            imports::bounded::<{ imports::SBOM_LIMIT }>(post(imports::import_build_sbom))
                .get(imports::build_sbom_history),
        )
        .route("/api/v1/agent/hello", post(agent::hello))
        .route("/api/v1/agent/jobs", get(agent::claim_job))
        .route(
            "/api/v1/agent/jobs/{scan_id}/result",
            post(agent::submit_result).layer(DefaultBodyLimit::max(agent::AGENT_RESULT_LIMIT)),
        )
        .route(
            "/api/v1/agent/plugins/{id}/{digest}",
            get(agent_plugins::manifest),
        )
        .route("/api/v1/agent/rules/{hash}", get(agent::rule_set))
        .route(
            "/api/v1/agent/sealing-key",
            post(agent::announce_sealing_key),
        )
        .route(
            "/api/v1/agent/executors",
            axum::routing::put(agent::report_executors),
        )
        .route(
            "/api/v1/agent/jobs/{scan_id}/heartbeat",
            post(agent::heartbeat),
        )
        .route(
            "/api/v1/agent/jobs/{scan_id}/failure",
            post(agent::report_failure),
        )
        .route(
            "/api/v1/admin/agents",
            get(agents_admin::list).post(agents_admin::declare),
        )
        .route(
            "/api/v1/admin/agents/{id}",
            axum::routing::patch(agents_admin::change).delete(agents_admin::remove),
        )
        .route(
            "/api/v1/admin/agents/{id}/signing-key",
            axum::routing::put(agents_admin::pin_signing_key),
        )
        .route(
            "/api/v1/admin/agents/{id}/sealing-key",
            axum::routing::delete(agents_admin::reset_sealing_key),
        )
        .route("/api/v1/gate", post(gate::evaluate))
        .route("/api/v1/gate/policies", get(gate::policies))
        .route(
            "/api/v1/gate/policies/global",
            axum::routing::put(gate::store_global),
        )
        .route(
            "/api/v1/gate/policies/{kind}/{id}",
            axum::routing::put(gate::store_for_target).delete(gate::clear),
        )
        .route("/api/v1/gate/verdicts", get(verdicts::register))
        .route(
            "/api/v1/targets/{kind}/{id}/issues.sarif",
            get(exports::target_sarif),
        )
        .route(
            "/api/v1/targets/{kind}/{id}/issues.csv",
            get(exports::target_csv),
        )
        .route(
            "/api/v1/targets/{kind}/{id}/issues.csaf.json",
            get(exports::target_csaf),
        )
        .route("/api/v1/targets/{kind}/{id}/vex", get(exports::target_vex))
        .route(
            "/api/v1/csaf/scans/{scan_id}/csaf.json",
            get(exports::scan_csaf),
        )
        .route("/api/v1/csaf/aggregate.json", get(exports::aggregate_csaf))
        .route(
            "/api/v1/vex/scans/{scan_id}/openvex.json",
            get(exports::scan_openvex),
        )
        .route(
            "/api/v1/vex/aggregate.json",
            get(exports::aggregate_openvex),
        )
        .route(
            "/api/v1/cyclonedx/scans/{scan_id}/cyclonedx-vex.json",
            get(exports::scan_cyclonedx),
        )
        .route(
            "/api/v1/cyclonedx/projects/{project_id}/cyclonedx-vex.json",
            get(exports::project_cyclonedx),
        )
        .route(
            "/api/v1/cyclonedx/aggregate.json",
            get(exports::aggregate_cyclonedx),
        )
        .route("/api/v1/siem/config", get(siem::config).put(siem::save))
        .route("/api/v1/siem/test", post(siem::test))
        .route("/api/v1/users", get(accounts::list).post(accounts::create))
        .route(
            "/api/v1/users/{id}",
            axum::routing::patch(accounts::update).delete(accounts::remove),
        )
        .route(
            "/api/v1/users/{id}/password-change-requirement",
            axum::routing::delete(accounts::lift_password_requirement),
        )
        .route(
            "/api/v1/users/{id}/second-factor",
            axum::routing::delete(accounts::reset_second_factor),
        )
        .route(
            "/api/v1/users/{id}/targets",
            get(accounts::grants).put(accounts::replace_grants),
        )
        .route("/api/v1/teams", get(teams::list).post(teams::create))
        .route(
            "/api/v1/teams/{id}",
            axum::routing::patch(teams::change).delete(teams::remove),
        )
        .route(
            "/api/v1/teams/{id}/members",
            get(teams::members).put(teams::replace_members),
        )
        .route(
            "/api/v1/teams/{id}/targets",
            get(teams::grants).put(teams::replace_grants),
        )
        .route(
            "/api/v1/api-keys",
            get(api_keys::list).post(api_keys::issue),
        )
        .route(
            "/api/v1/api-keys/targets",
            get(api_keys::restriction_targets),
        )
        .route(
            "/api/v1/api-keys/{id}",
            axum::routing::delete(api_keys::revoke),
        )
        .route(
            "/api/v1/ssh-keys",
            get(credentials::list_ssh_keys).post(credentials::add_ssh_key),
        )
        .route(
            "/api/v1/ssh-keys/{id}",
            axum::routing::delete(credentials::remove_ssh_key),
        )
        .route(
            "/api/v1/git-tokens",
            get(credentials::list_git_tokens).post(credentials::add_git_token),
        )
        .route(
            "/api/v1/git-tokens/{id}",
            axum::routing::delete(credentials::remove_git_token),
        )
        .route("/api/v1/projects", get(projects::list))
        .route(
            "/api/v1/projects/{id}/repositories/{repository_id}",
            axum::routing::put(projects::file_repository).delete(projects::unfile_repository),
        )
        .route(
            "/api/v1/projects/{id}/containers/{container_id}",
            axum::routing::put(projects::file_container).delete(projects::unfile_container),
        )
        .route(
            "/api/v1/sarif-sources",
            get(sarif_sources::list).post(sarif_sources::declare),
        )
        .route(
            "/api/v1/sarif-sources/{id}",
            axum::routing::delete(sarif_sources::remove),
        )
        .route(
            "/api/v1/sarif-sources/{id}/enabled",
            axum::routing::put(sarif_sources::set_enabled),
        )
        .route(
            "/api/v1/tickets/webhook/{provider}",
            imports::bounded::<{ vectispire_domain::tickets::BODY_LIMIT }>(post(tickets::webhook)),
        )
        .route("/api/v1/scorecards/badges/{file}", get(badges::published))
        .route(
            "/api/v1/scorecards/repositories/{id}/badge",
            get(badges::state_of)
                .post(badges::publish)
                .delete(badges::revoke),
        )
        .route(
            "/scim/v2/Users",
            get(scim::list_users).post(scim::create_user),
        )
        .route(
            "/scim/v2/Users/{id}",
            get(scim::get_user)
                .put(scim::replace_user)
                .patch(scim::patch_user)
                .delete(scim::delete_user),
        )
        .route(
            "/scim/v2/Groups",
            get(scim::list_groups).post(scim::create_group),
        )
        .route(
            "/scim/v2/Groups/{id}",
            get(scim::get_group)
                .put(scim::replace_group)
                .patch(scim::patch_group)
                .delete(scim::delete_group),
        )
        .route("/actuator/health", get(health::health))
        // An unmapped API path, in Vectispire's words: deny by default.
        .route("/api/{*rest}", axum::routing::any(no_such_route))
        .with_state(state);

    let app = match ui_dir {
        // The interface's routes are the client's: an unknown path under `/` is the page, which
        // routes it; an unknown path under `/api` is a 404 problem, above.
        Some(dir) => api
            .fallback_service(ServeDir::new(dir).fallback(ServeFile::new(dir.join("index.html")))),
        None => api.fallback(no_such_route),
    };
    app.layer(DefaultBodyLimit::max(DEFAULT_BODY_LIMIT))
        // Every route, the interface's files included, as Java's chain filter sees every request.
        .layer(axum::middleware::from_fn_with_state(
            ceiling,
            crate::bearer_ceiling::bearer_ceiling,
        ))
        .layer(axum::middleware::from_fn(security_headers))
}

async fn no_such_route() -> ApiError {
    ApiError::new(
        axum::http::StatusCode::NOT_FOUND,
        ProblemCode::NoSuchRoute,
        "No such route.",
    )
}
