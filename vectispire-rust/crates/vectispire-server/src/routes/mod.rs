//! The router: every route, its requirement carried by its handler's `Caller<R>`.

mod agent;
mod agent_plugins;
mod agents_admin;
mod audit;
mod auth;
mod containers;
mod gate;
mod health;
mod issues;
mod repositories;
mod scan_trigger;
mod scans;
mod siem;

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
        .route("/api/v1/repositories", get(repositories::list))
        .route(
            "/api/v1/repositories/{id}/scan",
            post(repositories::trigger_scan),
        )
        .route("/api/v1/containers", get(containers::list))
        .route(
            "/api/v1/containers/{id}/scan",
            post(containers::trigger_scan),
        )
        .route("/api/v1/scans", get(scans::history))
        .route("/api/v1/scans/{id}", get(scans::detail))
        .route("/api/v1/scans/{id}/sbom", get(scans::sbom))
        .route("/api/v1/issues", get(issues::list))
        .route("/api/v1/issues/{id}", get(issues::detail))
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
        .route("/api/v1/siem/config", get(siem::config).put(siem::save))
        .route("/api/v1/siem/test", post(siem::test))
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
        .layer(axum::middleware::from_fn(security_headers))
}

async fn no_such_route() -> ApiError {
    ApiError::new(
        axum::http::StatusCode::NOT_FOUND,
        ProblemCode::NoSuchRoute,
        "No such route.",
    )
}
