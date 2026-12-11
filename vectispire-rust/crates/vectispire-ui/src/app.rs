//! The application shell: the routes, the session, the language, the menu.

use crate::api::Api;
use crate::i18n::access::AccessWords;
use crate::i18n::shell::Words as ShellWords;
use crate::i18n::{Lang, Text};
use crate::menu::menu;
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
use crate::pages::{MyAccount, MySessions, RequiredSecondFactor};
use crate::pages::{OwaspCoverage, OwaspReport};
use crate::pages::{ProjectPage, Solutions};
use crate::session::{
    Bearer, NoticeSignal, Session, SessionEnd, SessionSignal, use_notice, use_session,
};
use crate::theme::{self, Theme};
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
        #[route("/account/sessions")]
        MySessions {},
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
    let session = use_context_provider::<SessionSignal>(|| Signal::new(None::<Session>));
    let notice = use_context_provider::<NoticeSignal>(|| Signal::new(None));
    use_context_provider(|| Signal::new(Lang::default()));
    // The one client, which signs out the session the server stopped accepting — every screen's calls.
    use_context_provider(|| Api::ending(SessionEnd::new(session, notice)));
    // The theme this browser remembers, applied once at the start; the button changes it from there.
    use_context_provider(|| {
        let remembered = theme::remembered();
        theme::apply(remembered);
        Signal::new(remembered)
    });
    rsx! { Router::<Route> {} }
}

#[must_use]
pub fn use_lang() -> Signal<Lang> {
    use_context::<Signal<Lang>>()
}

/// The language and the theme, on the top bar and on the sign-in.
#[component]
fn Preferences() -> Element {
    let mut lang = use_lang();
    let mut chosen = use_context::<Signal<Theme>>();
    let l = lang();
    let current = chosen();
    let label = match current {
        Theme::System => ShellWords::ThemeSystem,
        Theme::Light => ShellWords::ThemeLight,
        Theme::Dark => ShellWords::ThemeDark,
    }
    .get(l);
    rsx! {
        div { class: "preferences",
            button { r#type: "button", class: "secondary", aria_label: label, title: label,
                onclick: move |_| {
                    let next = current.next();
                    theme::apply(next);
                    chosen.set(next);
                },
                span { aria_hidden: "true", {current.glyph()} }
            }
            button { r#type: "button", class: "secondary", lang: if l == Lang::En { "fr" } else { "en" },
                aria_label: Text::TopbarLanguage.get(l), title: Text::TopbarLanguage.get(l),
                onclick: move |_| lang.set(if l == Lang::En { Lang::Fr } else { Lang::En }),
                if l == Lang::En { "FR" } else { "EN" }
            }
        }
    }
}

/// Every screen behind it needs a session; signed out, it is the sign-in. Owing a password
/// change, it is the change and nothing else — the server refuses the rest anyway, and a menu of
/// screens that all answer 403 is no use to anyone.
#[component]
fn Shell() -> Element {
    let session = use_session();
    let route = use_route::<Route>();
    let mut notice = use_notice();
    // Signed in again, the notice that explained the sign-in is spent.
    use_effect(move || {
        if session.read().is_some() && notice.peek().is_some() {
            notice.set(None);
        }
    });
    let lang = use_lang();
    let api = use_context::<Api>();
    // The phone's menu: closed until its button opens it, closed again by the choice of a screen.
    let mut open = use_signal(|| false);
    let current = session.read().clone();
    let Some(signed_in) = current else {
        return rsx! {
            div { class: "auth-page", Preferences {} Login {} }
        };
    };
    if signed_in.user.must_change_password {
        return rsx! {
            div { class: "auth-page", Preferences {} ChangePassword {} }
        };
    }
    // An administrator signed in without a second factor: its enrolment, then a sign-in with it (ASVS
    // V6.3.3). The server refuses everything else to this session.
    if signed_in.user.second_factor_required {
        return rsx! {
            div { class: "auth-page", Preferences {} RequiredSecondFactor {} }
        };
    }
    let l = lang();
    let token = Bearer::Session(signed_in.token.clone());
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
    let groups = menu(l, Some(signed_in.role()));
    // The audit reader's screens: the trail and its own account. Any other address — the dashboard it lands
    // on, a link followed — shows the trail instead of a screen whose every call would answer "no such route".
    let confined = signed_in.role().is_confined_to_audit_log()
        && !matches!(
            route,
            Route::AuditLog {} | Route::MyAccount {} | Route::MySessions {}
        );
    let toggle = if open() {
        ShellWords::MenuClose
    } else {
        ShellWords::MenuOpen
    };
    rsx! {
        a { class: "skip-link", href: "#content", {ShellWords::SkipToContent.get(l)} }
        div { class: "layout",
            header { class: "topbar",
                button { r#type: "button", class: "menu-toggle secondary",
                    aria_expanded: if open() { "true" } else { "false" },
                    aria_controls: "menu", aria_label: toggle.get(l),
                    onclick: move |_| open.set(!open()),
                    span { aria_hidden: "true", if open() { "\u{2715}" } else { "\u{2630}" } }
                }
                Link { to: Route::Dashboard {}, class: "brand",
                    span { class: "brand-mark", aria_hidden: "true", "V" }
                    span { class: "brand-name", "Vectispire" }
                }
                span { class: "spacer" }
                Preferences {}
                Link { to: Route::MyAccount {}, class: "user", aria_label: AccessWords::MenuAccount.get(l),
                    "{signed_in.user.username}" }
                button { r#type: "button", class: "secondary", onclick: sign_out, {Text::TopbarSignOut.get(l)} }
            }
            nav { id: "menu", class: if open() { "menu open" } else { "menu" }, aria_label: ShellWords::Menu.get(l),
                onclick: move |_| open.set(false),
                for group in groups {
                    div { key: "{group.heading:?}", class: "menu-group",
                        p { class: "menu-heading", {group.heading.get(l)} }
                        ul {
                            for (route, name) in group.entries {
                                li { key: "{route}", Link { to: route, active_class: "active", "{name}" } }
                            }
                        }
                    }
                }
            }
            main { id: "content", tabindex: "-1",
                if confined { AuditLog {} } else { Outlet::<Route> {} }
            }
        }
    }
}
