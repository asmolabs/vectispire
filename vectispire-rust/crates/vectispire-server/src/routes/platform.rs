pub(in crate::routes) mod account_requests;
pub(in crate::routes) mod accounts;
pub(in crate::routes) mod adoption;
pub(in crate::routes) mod agent;
pub(crate) mod agent_activity;
pub(in crate::routes) mod agent_plugins;
pub(in crate::routes) mod agents_admin;
pub(in crate::routes) mod api_keys;
pub(in crate::routes) mod audit;
pub(crate) mod auth;
pub(in crate::routes) mod build;
pub(in crate::routes) mod crypto;
pub(in crate::routes) mod health;
pub(in crate::routes) mod mfa;
pub(in crate::routes) mod my_work;
pub(in crate::routes) mod plugins;
pub(in crate::routes) mod rule_sets;
pub(in crate::routes) mod scim;
pub(in crate::routes) mod sessions;
pub(in crate::routes) mod settings;
pub(in crate::routes) mod single_sign_on;
pub(in crate::routes) mod teams;
pub(in crate::routes) mod transparency;

use super::*;

/// Every route of the area, one function per module: a change to one module's routes touches that
/// function alone, where the router was once a single function every pull request met in.
pub(in crate::routes) fn routes() -> Routes {
    Routes::new()
        .merge(account_requests_routes())
        .merge(accounts_routes())
        .merge(adoption_routes())
        .merge(agent_routes())
        .merge(agent_activity_routes())
        .merge(agent_plugins_routes())
        .merge(agents_admin_routes())
        .merge(api_keys_routes())
        .merge(audit_routes())
        .merge(auth_routes())
        .merge(build_routes())
        .merge(crypto_routes())
        .merge(health_routes())
        .merge(mfa_routes())
        .merge(my_work_routes())
        .merge(plugins_routes())
        .merge(rule_sets_routes())
        .merge(scim_routes())
        .merge(sessions_routes())
        .merge(settings_routes())
        .merge(single_sign_on_routes())
        .merge(teams_routes())
        .merge(transparency_routes())
}

fn account_requests_routes() -> Routes {
    Routes::new()
        .route("/api/v1/account-requests", get(account_requests::list))
        .route(
            "/api/v1/account-requests/{id}/approve",
            post(account_requests::approve),
        )
        .route(
            "/api/v1/account-requests/{id}/reject",
            post(account_requests::reject),
        )
}

fn accounts_routes() -> Routes {
    Routes::new()
        .route("/api/v1/users", get(accounts::list).post(accounts::create))
        .route(
            "/api/v1/users/{id}",
            patch(accounts::update).delete(accounts::remove),
        )
        .route(
            "/api/v1/users/{id}/password-change-requirement",
            delete(accounts::lift_password_requirement),
        )
        .route(
            "/api/v1/users/{id}/second-factor",
            delete(accounts::reset_second_factor),
        )
        .route(
            "/api/v1/users/{id}/targets",
            get(accounts::grants).put(accounts::replace_grants),
        )
}

fn adoption_routes() -> Routes {
    Routes::new().route("/api/v1/adoption", get(adoption::adoption))
}

fn agent_routes() -> Routes {
    Routes::new()
        .route("/api/v1/agent/hello", post(agent::hello))
        .route("/api/v1/agent/jobs", get(agent::claim_job))
        .route(
            "/api/v1/agent/jobs/{scan_id}/result",
            post(agent::submit_result).layer(DefaultBodyLimit::max(agent::AGENT_RESULT_LIMIT)),
        )
        .route("/api/v1/agent/rules/{hash}", get(agent::rule_set))
        .route(
            "/api/v1/agent/sealing-key",
            post(agent::announce_sealing_key),
        )
        .route("/api/v1/agent/executors", put(agent::report_executors))
        .route(
            "/api/v1/agent/jobs/{scan_id}/heartbeat",
            post(agent::heartbeat),
        )
        .route(
            "/api/v1/agent/jobs/{scan_id}/failure",
            post(agent::report_failure),
        )
}

fn agent_activity_routes() -> Routes {
    Routes::new()
        .route(
            "/api/v1/admin/agents/activity",
            get(agent_activity::activity),
        )
        .route(
            "/api/v1/admin/agents/built-in-worker",
            get(agent_activity::built_in_worker),
        )
        .route(
            "/api/v1/admin/agents/credentialed-backlog",
            get(agent_activity::credentialed_backlog),
        )
        .route(
            "/api/v1/admin/agents/non-routables",
            get(agent_activity::non_routables),
        )
}

fn agent_plugins_routes() -> Routes {
    Routes::new().route(
        "/api/v1/agent/plugins/{id}/{digest}",
        get(agent_plugins::manifest),
    )
}

fn agents_admin_routes() -> Routes {
    Routes::new()
        .route(
            "/api/v1/admin/agents",
            get(agents_admin::list).post(agents_admin::declare),
        )
        .route(
            "/api/v1/admin/agents/{id}",
            patch(agents_admin::change).delete(agents_admin::remove),
        )
        .route(
            "/api/v1/admin/agents/{id}/signing-key",
            put(agents_admin::pin_signing_key),
        )
        .route(
            "/api/v1/admin/agents/{id}/sealing-key",
            delete(agents_admin::reset_sealing_key),
        )
}

fn api_keys_routes() -> Routes {
    Routes::new()
        .route(
            "/api/v1/api-keys",
            get(api_keys::list).post(api_keys::issue),
        )
        .route(
            "/api/v1/api-keys/targets",
            get(api_keys::restriction_targets),
        )
        .route("/api/v1/api-keys/{id}", delete(api_keys::revoke))
}

fn audit_routes() -> Routes {
    Routes::new()
        .route("/api/v1/audit-log", get(audit::page))
        .route(
            "/api/v1/audit-log/operation-types",
            get(audit::operation_types),
        )
        .route("/api/v1/audit-log/verify", get(audit::verify))
        .route("/api/v1/audit-log/anchors", get(audit::anchors))
}

fn auth_routes() -> Routes {
    Routes::new()
        .route("/api/v1/auth/login", post(auth::login).bucketed())
        .route("/api/v1/auth/methods", get(auth::methods))
        .route("/api/v1/auth/me", get(auth::me))
        .route("/api/v1/auth/me/view", put(auth::choose_view))
        .route("/api/v1/auth/me/language", put(auth::choose_language))
        .route("/api/v1/auth/session", delete(auth::logout))
        .route(
            "/api/v1/auth/change-password",
            post(auth::change_password).bucketed(),
        )
        .route(
            "/api/v1/auth/session/exchange",
            post(auth::exchange).bucketed(),
        )
}

fn build_routes() -> Routes {
    Routes::new()
        // Which build this is, for the footer of every screen: any signed-in account, never the anonymous.
        .route("/api/v1/build", get(build::identity))
}

fn crypto_routes() -> Routes {
    Routes::new()
        .route("/api/v1/crypto/public-key.pub", get(crypto::public_key))
        .route("/api/v1/crypto/public-keys", get(crypto::public_keys))
        .route(
            "/api/v1/crypto/public-keys/{file}",
            get(crypto::public_key_by_id),
        )
        .route("/api/v1/crypto/verify", post(crypto::verify))
        .route(
            "/api/v1/crypto/cosign-cli-helper",
            get(crypto::cosign_cli_helper),
        )
}

fn health_routes() -> Routes {
    Routes::new()
        .route("/actuator/health", get(health::health))
        .route("/actuator/health/liveness", get(health::liveness))
        .route("/actuator/health/readiness", get(health::readiness))
        .route("/actuator/encryption", get(health::encryption))
}

fn mfa_routes() -> Routes {
    Routes::new()
        .route("/api/v1/auth/mfa/setup", post(mfa::setup))
        .route("/api/v1/auth/mfa/enable", post(mfa::enable).bucketed())
        .route("/api/v1/auth/mfa/disable", post(mfa::disable).bucketed())
        // One's own factor replaced on proof of the current one: a code is checked here, so bucketed.
        .route("/api/v1/auth/mfa/replace", post(mfa::replace).bucketed())
        .route("/api/v1/auth/mfa/verify", post(mfa::verify).bucketed())
}

fn my_work_routes() -> Routes {
    Routes::new()
        // The simplified view's home and its "who to ask": about the caller alone, no account in the path.
        .route("/api/v1/me/checklist-lines", get(my_work::checklist_lines))
        .route("/api/v1/me/who-to-ask", get(my_work::who_to_ask))
}

fn plugins_routes() -> Routes {
    Routes::new()
        .route(
            "/api/v1/plugins",
            get(plugins::list).post(plugins::register),
        )
        .route(
            "/api/v1/plugins/{id}",
            get(plugins::get).put(plugins::update),
        )
        .route("/api/v1/plugins/{id}/enabled", put(plugins::set_enabled))
        .route(
            "/api/v1/plugins/{id}/unsigned-waiver",
            put(plugins::waive_signature).delete(plugins::revoke_signature_waiver),
        )
        .route("/api/v1/plugins/{id}/projects", get(plugins::projects))
        .route(
            "/api/v1/projects/{id}/plugins",
            get(plugins::project_plugins),
        )
        .route(
            "/api/v1/projects/{id}/plugins/{plugin_id}",
            put(plugins::activate_for_project).delete(plugins::deactivate_for_project),
        )
}

fn rule_sets_routes() -> Routes {
    Routes::new()
        .route(
            "/api/v1/rule-sets",
            get(rule_sets::list).merge(imports::bounded::<
                { vectispire_domain::rule_set::BODY_LIMIT },
            >(post(rule_sets::upload))),
        )
        .route("/api/v1/rule-sets/coverage", get(rule_sets::coverage))
        .route(
            "/api/v1/rule-sets/catalogue",
            get(rule_sets::catalogue).post(rule_sets::import_catalogue),
        )
        .route("/api/v1/rule-sets/{id}/impact", get(rule_sets::impact))
        .route("/api/v1/rule-sets/{id}/activate", post(rule_sets::activate))
        .route(
            "/api/v1/rule-sets/deactivate/impact",
            get(rule_sets::deactivation_impact),
        )
        .route("/api/v1/rule-sets/deactivate", post(rule_sets::deactivate))
}

fn scim_routes() -> Routes {
    Routes::new()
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
}

fn sessions_routes() -> Routes {
    Routes::new()
        // A person's own sessions (ASVS V7.5.2): listed, one ended, or every other one.
        .route(
            "/api/v1/me/sessions",
            get(sessions::list).delete(sessions::end_others),
        )
        .route("/api/v1/me/sessions/{id}", delete(sessions::end))
}

fn settings_routes() -> Routes {
    Routes::new()
        .route(
            "/api/v1/settings",
            get(settings::catalogue).put(settings::update),
        )
        .route(
            "/api/v1/settings/ticket-token",
            get(settings::ticket_token).put(settings::set_ticket_token),
        )
        .route(
            "/api/v1/settings/webhook-secret",
            get(settings::webhook_secret).put(settings::set_webhook_secret),
        )
        .route(
            "/api/v1/settings/ai-openai-key",
            get(settings::openai_key).put(settings::set_openai_key),
        )
        .route(
            "/api/v1/settings/ticket-webhook-secret",
            get(settings::ticket_webhook_secret).put(settings::set_ticket_webhook_secret),
        )
        .route("/api/v1/settings/ticket-ca", get(settings::ticket_ca))
        .route(
            "/api/v1/settings/ollama-test",
            post(settings::test_model_endpoint),
        )
}

fn single_sign_on_routes() -> Routes {
    Routes::new()
        // Single sign-on's browser routes, on Spring Security's paths: every realm lists the callback. Bucketed
        // as the other doors: the start is anonymous and holds a request in memory, the callback trades a code.
        .route(
            "/oauth2/authorization/oidc",
            get(single_sign_on::start).bucketed(),
        )
        .route(
            "/login/oauth2/code/oidc",
            get(single_sign_on::callback).bucketed(),
        )
}

fn teams_routes() -> Routes {
    Routes::new()
        .route("/api/v1/teams", get(teams::list).post(teams::create))
        .route("/api/v1/teams/{id}/webhook", put(teams::set_webhook))
        .route(
            "/api/v1/teams/{id}",
            patch(teams::change).delete(teams::remove),
        )
        .route(
            "/api/v1/teams/{id}/members",
            get(teams::members).put(teams::replace_members),
        )
        .route(
            "/api/v1/teams/{id}/targets",
            get(teams::grants).put(teams::replace_grants),
        )
}

fn transparency_routes() -> Routes {
    Routes::new()
        // What it runs, with what, isolated how — for an auditor: any signed-in account, never the anonymous.
        .route("/api/v1/transparency", get(transparency::describe))
        .route("/api/v1/transparency/sbom/{part}", get(transparency::sbom))
        .route(
            "/api/v1/transparency/dossier.zip",
            get(transparency::export),
        )
}
