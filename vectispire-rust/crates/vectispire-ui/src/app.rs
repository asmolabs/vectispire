//! The application shell: the routes, the session, the language, the menu.

use crate::api::Api;
use crate::i18n::access::AccessWords;
use crate::i18n::checklists::Words as ChecklistWords;
use crate::i18n::configuration::Words;
use crate::i18n::exploration::Words as ExplorationWords;
use crate::i18n::integrations::Words as IntegrationWords;
use crate::i18n::posture::Words as PostureWords;
use crate::i18n::{Lang, Text};
use crate::pages::MyAccount;
use crate::pages::{
    Accounts, Agents, ApiKeys, AuditLog, ChangePassword, Containers, Credentials, Dashboard,
    GatePolicies, IssueDetail, Issues, Login, LoginLanding, NotFound, Repositories, SarifSources,
    ScanDetail, Scans, Teams,
};
use crate::pages::{
    AttackPaths, AttackSurface, BlastRadius, ComponentInventory, Exceptions, HistoryDossier,
    NotificationCenter, ScanQueue, ThreatIntel, TriageHistory,
};
use crate::pages::{ChecklistTemplates, ProjectChecklist};
use crate::pages::{Compliance, StatementOfApplicability};
use crate::pages::{
    ComplianceHistory, PostureAnalytics, ProjectCompliance, Quality, Remediation, Scorecards,
    Security, SolutionCompliance,
};
use crate::pages::{ForgeConnections, Integrations, RepositoryApisPage};
use crate::pages::{Licenses, Plugins, RuleSets, Settings};
use crate::pages::{OwaspCoverage, OwaspReport};
use crate::pages::{ProjectPage, Solutions};
use crate::session::{Session, SessionSignal, use_session};
use dioxus::prelude::*;

#[derive(Clone, Debug, PartialEq, Routable)]
#[rustfmt::skip]
pub enum Route {
    #[layout(Shell)]
        #[route("/")]
        Dashboard {},
        #[route("/repositories")]
        Repositories {},
        #[route("/repositories/:id/apis")]
        RepositoryApisPage { id: i64 },
        #[route("/integrations")]
        Integrations {},
        #[route("/forge-connections")]
        ForgeConnections {},
        #[route("/containers")]
        Containers {},
        #[route("/credentials")]
        Credentials {},
        #[route("/issues")]
        Issues {},
        #[route("/issues/:id")]
        IssueDetail { id: i64 },
        #[route("/solutions")]
        Solutions {},
        #[route("/projects/:id")]
        ProjectPage { id: i64 },
        #[route("/projects/:id/checklist")]
        ProjectChecklist { id: i64 },
        #[route("/projects/:id/compliance")]
        ProjectCompliance { id: i64 },
        #[route("/solutions/:id/compliance")]
        SolutionCompliance { id: i64 },
        #[route("/security")]
        Security {},
        #[route("/quality")]
        Quality {},
        #[route("/remediation")]
        Remediation {},
        #[route("/posture")]
        PostureAnalytics {},
        #[route("/scorecards")]
        Scorecards {},
        #[route("/compliance/history")]
        ComplianceHistory {},
        #[route("/scans")]
        Scans {},
        #[route("/scans/:id")]
        ScanDetail { id: i64 },
        #[route("/audit-log")]
        AuditLog {},
        #[route("/compliance")]
        Compliance {},
        #[route("/compliance/soa")]
        StatementOfApplicability {},
        #[route("/owasp")]
        OwaspCoverage {},
        #[route("/repositories/:id/owasp")]
        OwaspReport { id: i64 },
        #[route("/gate-policies")]
        GatePolicies {},
        #[route("/agents")]
        Agents {},
        #[route("/users")]
        Accounts {},
        #[route("/teams")]
        Teams {},
        #[route("/api-keys")]
        ApiKeys {},
        #[route("/settings")]
        Settings {},
        #[route("/rule-sets")]
        RuleSets {},
        #[route("/checklist-templates")]
        ChecklistTemplates {},
        #[route("/plugins")]
        Plugins {},
        #[route("/licenses")]
        Licenses {},
        #[route("/sarif-sources")]
        SarifSources {},
        #[route("/account")]
        MyAccount {},
        #[route("/inventory")]
        ComponentInventory {},
        #[route("/blast-radius")]
        BlastRadius {},
        #[route("/attack-surface")]
        AttackSurface {},
        #[route("/attack-paths")]
        AttackPaths {},
        #[route("/history")]
        TriageHistory {},
        #[route("/history/:id")]
        HistoryDossier { id: i64 },
        #[route("/exceptions")]
        Exceptions {},
        #[route("/threat-intel")]
        ThreatIntel {},
        #[route("/notifications")]
        NotificationCenter {},
        #[route("/queue")]
        ScanQueue {},
        // Where single sign-on lands, and the page `returnUrl` names: signed out, the sign-in; signed in, on to
        // that page.
        #[route("/login")]
        LoginLanding {},
    #[end_layout]
    #[route("/:..segments")]
    NotFound { segments: Vec<String> },
}

#[component]
pub fn App() -> Element {
    use_context_provider::<SessionSignal>(|| Signal::new(None::<Session>));
    use_context_provider(|| Signal::new(Lang::default()));
    use_context_provider(Api::default);
    rsx! { Router::<Route> {} }
}

#[must_use]
pub fn use_lang() -> Signal<Lang> {
    use_context::<Signal<Lang>>()
}

/// Every screen behind it needs a session; signed out, it is the sign-in. Owing a password
/// change, it is the change and nothing else — the server refuses the rest anyway, and a menu of
/// screens that all answer 403 is no use to anyone.
#[component]
fn Shell() -> Element {
    let session = use_session();
    let mut lang = use_lang();
    let api = use_context::<Api>();
    let current = session.read().clone();
    let Some(signed_in) = current else {
        return rsx! { Login {} };
    };
    if signed_in.user.must_change_password {
        return rsx! { ChangePassword {} };
    }
    let l = lang();
    let token = signed_in.token.clone();
    let sign_out = move |_| {
        let api = api.clone();
        let token = token.clone();
        let mut session = session;
        spawn(async move {
            // Signed out locally whatever the server answers: the token is forgotten either way.
            let _ = api.logout(&token).await;
            session.set(None);
        });
    };
    rsx! {
        div { class: "layout",
            nav { class: "menu", aria_label: "Menu",
                Link { to: Route::Dashboard {}, {Text::MenuDashboard.get(l)} }
                Link { to: Route::Repositories {}, {Text::MenuRepositories.get(l)} }
                Link { to: Route::Containers {}, {Text::MenuContainers.get(l)} }
                Link { to: Route::Issues {}, {Text::MenuIssues.get(l)} }
                Link { to: Route::Scans {}, {Text::HistoryScans.get(l)} }
                Link { to: Route::Solutions {}, {Text::MenuSolutions.get(l)} }
                Link { to: Route::Security {}, {PostureWords::MenuSecurity.get(l)} }
                Link { to: Route::Quality {}, {PostureWords::MenuQuality.get(l)} }
                Link { to: Route::Remediation {}, {PostureWords::MenuRemediation.get(l)} }
                Link { to: Route::PostureAnalytics {}, {PostureWords::MenuPosture.get(l)} }
                Link { to: Route::Scorecards {}, {PostureWords::MenuScorecards.get(l)} }
                Link { to: Route::Compliance {}, {Text::MenuCompliance.get(l)} }
                Link { to: Route::OwaspCoverage {}, {crate::i18n::owasp::Words::Menu.get(l)} }
                Link { to: Route::ComponentInventory {}, {ExplorationWords::MenuInventory.get(l)} }
                Link { to: Route::BlastRadius {}, {ExplorationWords::MenuBlastRadius.get(l)} }
                Link { to: Route::AttackSurface {}, {ExplorationWords::MenuAttackSurface.get(l)} }
                Link { to: Route::AttackPaths {}, {ExplorationWords::MenuAttackPaths.get(l)} }
                Link { to: Route::TriageHistory {}, {ExplorationWords::MenuHistory.get(l)} }
                Link { to: Route::Exceptions {}, {ExplorationWords::MenuExceptions.get(l)} }
                Link { to: Route::ThreatIntel {}, {ExplorationWords::MenuThreatIntel.get(l)} }
                Link { to: Route::NotificationCenter {}, {ExplorationWords::MenuNotifications.get(l)} }
                Link { to: Route::Licenses {}, {Words::MenuLicenses.get(l)} }
                Link { to: Route::Plugins {}, {Words::MenuPlugins.get(l)} }
                Link { to: Route::Settings {}, {Words::MenuSettings.get(l)} }
                Link { to: Route::Integrations {}, {IntegrationWords::MenuIntegrations.get(l)} }
                if signed_in.can_read_governance() {
                    Link { to: Route::GatePolicies {}, {Text::MenuGatePolicies.get(l)} }
                    Link { to: Route::StatementOfApplicability {}, {Text::MenuSoa.get(l)} }
                    Link { to: Route::ComplianceHistory {}, {PostureWords::MenuComplianceHistory.get(l)} }
                    Link { to: Route::AuditLog {}, {Text::MenuAuditLog.get(l)} }
                    Link { to: Route::SarifSources {}, {Text::MenuSarifSources.get(l)} }
                    Link { to: Route::RuleSets {}, {Words::MenuRuleSets.get(l)} }
                    Link { to: Route::ChecklistTemplates {}, {ChecklistWords::MenuChecklistTemplates.get(l)} }
                }
                if signed_in.can_administer() {
                    Link { to: Route::Agents {}, {Text::MenuAgents.get(l)} }
                    Link { to: Route::ScanQueue {}, {ExplorationWords::MenuQueue.get(l)} }
                    Link { to: Route::Accounts {}, {Text::MenuUsers.get(l)} }
                    Link { to: Route::Teams {}, {Text::MenuTeams.get(l)} }
                    Link { to: Route::ApiKeys {}, {Text::MenuApiKeys.get(l)} }
                    Link { to: Route::Credentials {}, {Text::MenuCredentials.get(l)} }
                    Link { to: Route::ForgeConnections {}, {IntegrationWords::MenuForges.get(l)} }
                }
                span { class: "spacer" }
                button {
                    r#type: "button",
                    aria_label: Text::TopbarLanguage.get(l),
                    onclick: move |_| lang.set(if l == Lang::En { Lang::Fr } else { Lang::En }),
                    if l == Lang::En { "FR" } else { "EN" }
                }
                Link { to: Route::MyAccount {}, class: "user", aria_label: AccessWords::MenuAccount.get(l),
                    "{signed_in.user.username}" }
                button { r#type: "button", onclick: sign_out, {Text::TopbarSignOut.get(l)} }
            }
            main { Outlet::<Route> {} }
        }
    }
}
