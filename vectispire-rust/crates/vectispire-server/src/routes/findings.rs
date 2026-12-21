pub(in crate::routes) mod api_inventory;
pub(in crate::routes) mod attestations;
pub(in crate::routes) mod containers;
pub(in crate::routes) mod credentials;
pub(in crate::routes) mod exports;
pub(in crate::routes) mod imports;
pub(in crate::routes) mod issues;
pub(in crate::routes) mod licenses;
pub(in crate::routes) mod projects;
pub(in crate::routes) mod repositories;
pub(in crate::routes) mod sarif_sources;
pub(in crate::routes) mod scan_trigger;
pub(in crate::routes) mod scans;
pub(in crate::routes) mod solutions;
pub(in crate::routes) mod target_admin;

use super::*;

/// Every route of the area, one function per module: a change to one module's routes touches that
/// function alone, where the router was once a single function every pull request met in.
pub(in crate::routes) fn routes() -> Routes {
    Routes::new()
        .merge(api_inventory_routes())
        .merge(attestations_routes())
        .merge(containers_routes())
        .merge(credentials_routes())
        .merge(exports_routes())
        .merge(imports_routes())
        .merge(issues_routes())
        .merge(licenses_routes())
        .merge(projects_routes())
        .merge(repositories_routes())
        .merge(sarif_sources_routes())
        .merge(scans_routes())
        .merge(solutions_routes())
        .merge(target_admin_routes())
}

fn api_inventory_routes() -> Routes {
    Routes::new()
        .route(
            "/api/v1/repositories/{id}/apis",
            get(api_inventory::overview).delete(api_inventory::clear),
        )
        .route(
            "/api/v1/repositories/{id}/apis/export/openapi",
            get(api_inventory::export_openapi),
        )
}

fn attestations_routes() -> Routes {
    Routes::new().route(
        "/api/v1/attestations/scans/{scan_id}",
        get(attestations::scan),
    )
}

fn containers_routes() -> Routes {
    Routes::new()
        .route(
            "/api/v1/containers",
            get(containers::list).post(target_admin::create_container),
        )
        .route(
            "/api/v1/containers/{id}/scan",
            post(containers::trigger_scan),
        )
}

fn credentials_routes() -> Routes {
    Routes::new()
        .route(
            "/api/v1/ssh-keys",
            get(credentials::list_ssh_keys).post(credentials::add_ssh_key),
        )
        .route("/api/v1/ssh-keys/{id}", delete(credentials::remove_ssh_key))
        .route(
            "/api/v1/git-tokens",
            get(credentials::list_git_tokens).post(credentials::add_git_token),
        )
        .route(
            "/api/v1/git-tokens/{id}",
            delete(credentials::remove_git_token),
        )
}

fn exports_routes() -> Routes {
    Routes::new()
        .route(
            "/api/v1/targets/{kind}/{id}/issues.sarif",
            get(exports::target_sarif),
        )
        .route(
            "/api/v1/targets/{kind}/{id}/issues.csv",
            get(exports::target_csv),
        )
        .route(
            "/api/v1/targets/{kind}/{id}/posture.pdf",
            get(exports::target_posture_pdf),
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
}

fn imports_routes() -> Routes {
    Routes::new()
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
}

fn issues_routes() -> Routes {
    Routes::new()
        .route("/api/v1/issues", get(issues::list))
        .route("/api/v1/issues/tools", get(issues::tools))
        .route("/api/v1/issues/{id}", get(issues::detail))
}

fn licenses_routes() -> Routes {
    Routes::new()
        .route("/api/v1/licenses/inventory", get(licenses::inventory))
        .route("/api/v1/licenses/summary", get(licenses::summary))
        .route("/api/v1/licenses/conflicts", get(licenses::conflicts))
        .route("/api/v1/licenses/matrix", get(licenses::matrix))
        .route(
            "/api/v1/licenses/policy",
            get(licenses::policy).put(licenses::update_policy),
        )
}

fn projects_routes() -> Routes {
    Routes::new()
        .route("/api/v1/projects", get(projects::list))
        // Every route under a project names its variable `{id}`: the router refuses two names at one
        // place of the path.
        .route(
            "/api/v1/projects/{id}",
            get(projects::get_one)
                .patch(projects::update)
                .delete(projects::remove),
        )
        .route(
            "/api/v1/projects/{id}/components",
            get(projects::components),
        )
        .route(
            "/api/v1/projects/{id}/repositories/{repository_id}",
            put(projects::file_repository).delete(projects::unfile_repository),
        )
        .route(
            "/api/v1/projects/{id}/containers/{container_id}",
            put(projects::file_container).delete(projects::unfile_container),
        )
}

fn repositories_routes() -> Routes {
    Routes::new()
        .route(
            "/api/v1/repositories",
            get(repositories::list).post(target_admin::create_repository),
        )
        .route(
            "/api/v1/repositories/{id}/scan",
            post(repositories::trigger_scan),
        )
        .route(
            "/api/v1/repositories/duplicates",
            get(repositories::duplicates),
        )
}

fn sarif_sources_routes() -> Routes {
    Routes::new()
        .route(
            "/api/v1/sarif-sources",
            get(sarif_sources::list).post(sarif_sources::declare),
        )
        .route("/api/v1/sarif-sources/{id}", delete(sarif_sources::remove))
        .route(
            "/api/v1/sarif-sources/{id}/enabled",
            put(sarif_sources::set_enabled),
        )
}

fn scans_routes() -> Routes {
    Routes::new()
        .route("/api/v1/scans", get(scans::history))
        .route("/api/v1/scans/{id}", get(scans::detail))
        .route("/api/v1/scans/{id}/sbom", get(scans::sbom))
        .route(
            "/api/v1/repositories/{id}/sbom/latest",
            get(scans::latest_sbom),
        )
        .route(
            "/api/v1/containers/{id}/sbom/latest",
            get(scans::container_latest_sbom),
        )
        .route("/api/v1/scans/{id}/provenance", get(scans::provenance))
        .route("/api/v1/scans/{id}/evidence", get(scans::evidence))
        .route(
            "/api/v1/scans/{id}/evidence/{tool}",
            get(scans::tool_evidence),
        )
}

fn solutions_routes() -> Routes {
    Routes::new()
        .route(
            "/api/v1/solutions",
            get(solutions::tree).post(solutions::create),
        )
        .route(
            "/api/v1/solutions/{id}",
            patch(solutions::update).delete(solutions::remove),
        )
        .route(
            "/api/v1/solutions/{id}/projects",
            post(solutions::create_project),
        )
}

fn target_admin_routes() -> Routes {
    Routes::new()
        .route(
            "/api/v1/repositories/credentials",
            get(target_admin::credentials),
        )
        .route(
            "/api/v1/repositories/{id}",
            patch(target_admin::change_repository).delete(target_admin::delete_repository),
        )
        .route(
            "/api/v1/containers/{id}",
            patch(target_admin::change_container).delete(target_admin::delete_container),
        )
}
