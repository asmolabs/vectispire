pub(in crate::routes) mod audit_dossier;
pub(in crate::routes) mod checklist_templates;
pub(in crate::routes) mod evidence_bundle;
pub(in crate::routes) mod forges;
pub(in crate::routes) mod integrations;
pub(in crate::routes) mod issue_reports;
pub(in crate::routes) mod issue_tickets;
pub(in crate::routes) mod notification_center;
pub(crate) mod project_checklists;
pub(in crate::routes) mod project_documents;
pub(in crate::routes) mod project_reports;
pub(in crate::routes) mod scan_coverage;
pub(in crate::routes) mod tickets;

use super::*;

/// Every route of the area, one function per module: a change to one module's routes touches that
/// function alone, where the router was once a single function every pull request met in.
pub(in crate::routes) fn routes() -> Routes {
    Routes::new()
        .merge(audit_dossier_routes())
        .merge(checklist_templates_routes())
        .merge(forges_routes())
        .merge(integrations_routes())
        .merge(issue_reports_routes())
        .merge(issue_tickets_routes())
        .merge(notification_center_routes())
        .merge(project_checklists_routes())
        .merge(project_documents_routes())
        .merge(project_reports_routes())
        .merge(scan_coverage_routes())
        .merge(tickets_routes())
}

fn audit_dossier_routes() -> Routes {
    Routes::new().route("/api/v1/audit-log/dossier.zip", get(audit_dossier::export))
}

fn checklist_templates_routes() -> Routes {
    Routes::new()
        .route(
            "/api/v1/checklist-templates",
            get(checklist_templates::list),
        )
        .route(
            "/api/v1/checklist-packages",
            imports::bounded::<{ vectispire_domain::checklists::template::PACKAGE_LIMIT }>(post(
                checklist_templates::install_package,
            )),
        )
        .route(
            "/api/v1/checklist-templates/{slug}",
            get(checklist_templates::get_one),
        )
        .route(
            "/api/v1/checklist-templates/{slug}/versions",
            imports::bounded::<{ vectispire_domain::checklists::template::WORKBOOK_LIMIT }>(post(
                checklist_templates::import,
            )),
        )
        .route(
            "/api/v1/checklist-templates/{slug}/versions/{ordinal}",
            get(checklist_templates::version),
        )
        .route(
            "/api/v1/checklist-templates/{slug}/versions/{ordinal}/preview",
            get(checklist_templates::preview),
        )
        .route(
            "/api/v1/checklist-templates/{slug}/versions/{ordinal}/layout",
            put(checklist_templates::confirm_layout),
        )
        .route(
            "/api/v1/checklist-templates/{slug}/versions/{ordinal}/pairs",
            put(checklist_templates::pair_items),
        )
        .route(
            "/api/v1/checklist-templates/{slug}/versions/{ordinal}/evidence",
            put(checklist_templates::set_evidence),
        )
        .route(
            "/api/v1/checklist-templates/{slug}/versions/{ordinal}/rules",
            put(checklist_templates::bind_rules),
        )
        .route(
            "/api/v1/checklist-templates/{slug}/versions/{ordinal}/derive",
            post(checklist_templates::derive),
        )
        .route(
            "/api/v1/checklist-templates/{slug}/versions/{ordinal}/publish",
            post(checklist_templates::publish),
        )
        .route(
            "/api/v1/checklist-templates/{slug}/versions/{ordinal}/retire",
            post(checklist_templates::retire),
        )
}

fn forges_routes() -> Routes {
    Routes::new()
        .route(
            "/api/v1/forge-connections",
            get(forges::list).post(forges::create),
        )
        .route(
            "/api/v1/forge-connections/{id}",
            get(forges::get_one)
                .patch(forges::update)
                .delete(forges::remove),
        )
        .route(
            "/api/v1/forge-connections/{id}/token",
            put(forges::replace_token),
        )
        .route(
            "/api/v1/forge-connections/{id}/discoveries",
            get(forges::discoveries).post(forges::request_discovery),
        )
        .route(
            "/api/v1/forge-connections/{id}/discoveries/{discovery_id}",
            get(forges::discovery),
        )
        .route(
            "/api/v1/forge-connections/{id}/discoveries/{discovery_id}/repositories",
            get(forges::repositories),
        )
        .route(
            "/api/v1/forge-connections/{id}/discoveries/{discovery_id}/selection",
            get(forges::candidates).post(forges::select),
        )
        .route(
            "/api/v1/forge-connections/{id}/imports/preview",
            post(forges::preview),
        )
        .route(
            "/api/v1/forge-connections/{id}/imports",
            post(forges::import),
        )
}

fn integrations_routes() -> Routes {
    Routes::new()
        .route("/api/v1/integrations", get(integrations::list))
        .route(
            "/api/v1/integrations/{key}/enabled",
            put(integrations::set_enabled),
        )
}

fn issue_reports_routes() -> Routes {
    Routes::new()
        .route(
            "/api/v1/targets/{kind}/{id}/issues-complete.csv",
            get(issue_reports::csv),
        )
        .route(
            "/api/v1/targets/{kind}/{id}/issues-report.pdf",
            get(issue_reports::pdf),
        )
}

fn issue_tickets_routes() -> Routes {
    Routes::new()
        .route(
            "/api/v1/issues/{id}/tickets",
            get(issue_tickets::list).post(issue_tickets::link),
        )
        .route("/api/v1/issues/{id}/ticket", put(issue_tickets::attach))
}

fn notification_center_routes() -> Routes {
    Routes::new()
        .route(
            "/api/v1/notifications/channels",
            get(notification_center::channels),
        )
        .route(
            "/api/v1/notifications/test/{channel}",
            post(notification_center::test),
        )
}

fn project_checklists_routes() -> Routes {
    Routes::new()
        .route(
            "/api/v1/projects/{id}/checklists",
            get(project_checklists::list).post(project_checklists::open),
        )
        .route(
            "/api/v1/projects/{id}/checklists/contacts",
            get(project_checklists::contacts),
        )
        .route(
            "/api/v1/projects/{id}/checklists/contacts/candidates",
            get(project_checklists::contact_candidates),
        )
        .route(
            "/api/v1/projects/{id}/checklists/contacts/{profile}",
            put(project_checklists::link_contact).delete(project_checklists::unlink_contact),
        )
        .route(
            "/api/v1/projects/{id}/checklists/context",
            get(project_checklists::context),
        )
        .route(
            "/api/v1/projects/{id}/checklists/offered",
            get(project_checklists::offered),
        )
        .route(
            "/api/v1/projects/{id}/checklists/progress",
            get(project_checklists::progress),
        )
        .route(
            "/api/v1/projects/{id}/checklists/excerpts",
            get(project_checklists::excerpts).put(project_checklists::set_excerpts),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/suggestions",
            get(project_checklists::suggestions_of),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/suggestion-requests",
            post(project_checklists::request_suggestions),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/suggestions/{suggestion_id}/dismissal",
            post(project_checklists::dismiss_suggestion),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/suggestion-requests/{request_id}/exchange",
            get(project_checklists::suggestion_exchange),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/bundle",
            get(project_checklists::bundle),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}",
            get(project_checklists::read),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/items/{item_id}/history",
            get(project_checklists::history),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/measurements",
            get(project_checklists::measurements),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/items/{item_id}/answers",
            post(project_checklists::answer),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/answers/as-measured",
            post(project_checklists::answer_as_measured),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/items/{item_id}/confirmation",
            post(project_checklists::confirm),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/items/{item_id}/evidence/links",
            post(project_checklists::attach_link),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/items/{item_id}/evidence/files",
            imports::bounded::<{ project_checklists::EVIDENCE_LIMIT }>(post(
                project_checklists::attach_file,
            )),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/evidence/{evidence_id}/file",
            get(project_checklists::download),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/evidence/{evidence_id}/withdrawal",
            post(project_checklists::withdraw),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/submission",
            post(project_checklists::submit),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/return",
            post(project_checklists::return_to_authors),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/sign-off",
            post(project_checklists::sign_off),
        )
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/reopen",
            post(project_checklists::reopen),
        )
}

fn project_documents_routes() -> Routes {
    Routes::new()
        .route(
            "/api/v1/projects/{id}/checklists/{revision}/document",
            get(project_documents::checklist_document),
        )
        .route(
            "/api/v1/projects/{id}/export",
            get(project_documents::export),
        )
        .route(
            "/api/v1/schemas/project-export/{major}",
            get(project_documents::schema),
        )
}

fn project_reports_routes() -> Routes {
    Routes::new()
        .route(
            "/api/v1/projects/{id}/reports",
            get(project_reports::list).post(project_reports::request),
        )
        .route(
            "/api/v1/projects/{id}/reports/{run}",
            get(project_reports::read),
        )
        .route(
            "/api/v1/projects/{id}/reports/{run}/document",
            get(project_reports::document),
        )
        .route(
            "/api/v1/report-documents/{sha256}",
            get(project_reports::status),
        )
}

fn scan_coverage_routes() -> Routes {
    Routes::new()
        .route("/api/v1/scan-coverage", get(scan_coverage::report))
        .route("/api/v1/scan-coverage.csv", get(scan_coverage::report_csv))
        .route("/api/v1/scan-coverage/forges", get(scan_coverage::forges))
        .route(
            "/api/v1/scan-coverage/forges.csv",
            get(scan_coverage::forges_csv),
        )
        .route(
            "/api/v1/targets/{kind}/{id}/scan-coverage",
            get(scan_coverage::target),
        )
}

fn tickets_routes() -> Routes {
    Routes::new().route(
        "/api/v1/tickets/webhook/{provider}",
        imports::bounded::<{ vectispire_domain::tickets::BODY_LIMIT }>(post(tickets::webhook)),
    )
}
