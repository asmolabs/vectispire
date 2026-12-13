//! The application shell: the routes, the session, the language, the menu.

use crate::api::Api;
use crate::i18n::access::AccessWords;
use crate::i18n::shell::Words as ShellWords;
use crate::i18n::{Lang, Text};
use crate::menu::menu;
use crate::page::{self, Place};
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
use crate::pages::{TriageRuleDetail, TriageRules};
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
        #[route("/triage-rules")]
        TriageRules {},
        #[route("/triage-rules/:id")]
        TriageRuleDetail { id: i64 },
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
    let lang = use_context_provider(|| Signal::new(Lang::default()));
    // `<html lang>` follows the reader's choice: a screen reader reads French with French phonetics.
    use_effect(move || page::set_lang(lang()));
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
            // The name a screen reader says starts with what is written on the button (WCAG 2.5.3: "FR" said
            // by voice control finds it), the other language's code in that language, the purpose after it in
            // the page's.
            button { r#type: "button", class: "secondary", title: Text::TopbarLanguage.get(l),
                onclick: move |_| lang.set(if l == Lang::En { Lang::Fr } else { Lang::En }),
                span { lang: if l == Lang::En { "fr" } else { "en" }, if l == Lang::En { "FR" } else { "EN" } }
                span { class: "visually-hidden", {format!(" — {}", Text::TopbarLanguage.get(l))} }
            }
        }
    }
}

/// The installation's name in the header, **with the case it was given**: Java's header set it in capitals
/// (`ada2a6d3b`), so `CloudSecElection` read `CLOUDSECELECTION` there and only there — a name of joined words
/// loses its word boundaries in capitals, which is the one thing its case carries. Neither the code nor the
/// stylesheet (`.brand`, `.brand-name`: no `text-transform`, held by `tests/brand.rs`) changes it.
#[component]
pub fn BrandName(name: String) -> Element {
    rsx! { span { class: "brand-name", "{name}" } }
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
    // The page's title, and the screen change said aloud: hooks, so before any early return below.
    let place = match &current {
        None => Place::SignIn,
        Some(s) if s.user.must_change_password => Place::PasswordChange,
        Some(s) if s.user.second_factor_required => Place::SecondFactorEnrolment,
        Some(_) => Place::Screen(&route),
    };
    let title = page::title(lang(), &place);
    // The installation's name for the header, as the server spells it (`VECTISPIRE_BRAND_NAME`). A hint: unread
    // or refused, the product's own name stands, and nothing waits on it.
    let methods = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            async move { api.sign_in_methods().await.ok() }
        }
    });
    let brand = page::brand_name(methods.read().as_ref().and_then(Option::as_ref));
    let mut announced = use_signal(String::new);
    let mut shown = use_signal(|| None::<Route>);
    use_effect(use_reactive!(|title, route| {
        page::set_title(&title);
        // The first screen after the sign-in is not a change the reader asked for; every later one is: the focus
        // goes to the new content and the polite region says which screen it is.
        let previous = shown.peek().clone();
        if previous.as_ref().is_some_and(|p| *p != route) {
            page::focus_content();
            announced.set(title.clone());
        }
        if previous.as_ref() != Some(&route) {
            shown.set(Some(route.clone()));
        }
    }));
    let Some(signed_in) = current else {
        return rsx! {
            div { class: "auth-page", role: "main", Preferences {} Login {} }
        };
    };
    if signed_in.user.must_change_password {
        return rsx! {
            div { class: "auth-page", role: "main", Preferences {} ChangePassword {} }
        };
    }
    // An administrator signed in without a second factor: its enrolment, then a sign-in with it (ASVS
    // V6.3.3). The server refuses everything else to this session.
    if signed_in.user.second_factor_required {
        return rsx! {
            div { class: "auth-page", role: "main", Preferences {} RequiredSecondFactor {} }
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
        // Where a screen change is said: polite, so it waits for what the reader is hearing to end.
        p { id: "route-announcer", class: "visually-hidden", role: "status", aria_live: "polite", "{announced}" }
        div { class: "layout",
            // Escape closes the phone's menu and gives the focus back to its button, as a disclosure does.
            onkeydown: move |event| {
                if open() && event.key() == Key::Escape {
                    open.set(false);
                    page::focus_menu_toggle();
                }
            },
            header { class: "topbar",
                button { r#type: "button", class: "menu-toggle secondary",
                    aria_expanded: if open() { "true" } else { "false" },
                    aria_controls: "menu", aria_label: toggle.get(l),
                    onclick: move |_| open.set(!open()),
                    span { aria_hidden: "true", if open() { "\u{2715}" } else { "\u{2630}" } }
                }
                Link { to: Route::Dashboard {}, class: "brand",
                    span { class: "brand-mark", aria_hidden: "true", "V" }
                    BrandName { name: brand }
                }
                span { class: "spacer" }
                Preferences {}
                // The visible name first, the link's purpose after it (WCAG 2.5.3, label in name).
                Link { to: Route::MyAccount {}, class: "user",
                    aria_label: format!("{} — {}", signed_in.user.username, AccessWords::MenuAccount.get(l)),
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
            // Under the phone's open menu the content is covered: out of the keyboard's and the screen reader's
            // reach until the menu closes, or Tab walks onto controls nobody can see.
            main { id: "content", tabindex: "-1", inert: open().then_some("true"),
                if confined { AuditLog {} } else { Outlet::<Route> {} }
            }
            Footer { token: Bearer::Session(signed_in.token.clone()) }
        }
    }
}

/// Which build this is, on every screen — for an auditor or a defect report: the version alone does not say it,
/// since every build between two releases states the same one (Java's `e6d42fb30`). The short commit is what fits,
/// selected whole by one click; the full one is in the title. Nothing before the server answers, nor when it refuses —
/// the audit reader, confined to the trail, is refused —; the version alone when the build could not tell its commit.
/// **No opacity**: the line carries the muted token alone, already at the contrast floor — dimmed further, it failed
/// WCAG 1.4.3 in Java's light theme (`098d82db9`).
#[component]
fn Footer(token: Bearer) -> Element {
    let api = use_context::<Api>();
    let l = use_lang()();
    let build = use_resource(use_reactive!(|token| {
        let api = api.clone();
        async move { api.build(&token).await.ok() }
    }));
    let identity = build.read().clone().flatten();
    rsx! {
        footer { class: "footer",
            if let Some(identity) = identity {
                p { "data-testid": "footer-build",
                    span { {format!("{} {}", ShellWords::FooterVersion.get(l), identity.version)} }
                    if let Some(commit) = identity.commit {
                        span { aria_hidden: "true", " · " }
                        span { title: format!("{} {commit}", ShellWords::FooterCommitTitle.get(l)),
                            {format!("{} ", ShellWords::FooterCommit.get(l))}
                            code { class: "select-all", {commit.chars().take(12).collect::<String>()} }
                        }
                    }
                }
            }
        }
    }
}
