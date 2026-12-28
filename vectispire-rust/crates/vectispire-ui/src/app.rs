//! The application shell: the routes, the session, the language, the menu.

use crate::api::{Api, BacklogFilter, ScanFilter};
use crate::i18n::access::AccessWords;
use crate::i18n::shell::Words as ShellWords;
use crate::i18n::{Lang, Text};
use crate::icons::{BrandMark, Glyph, Icon};
use crate::menu::{menu, menu_in, search};
use crate::page::{self, Place};
use crate::pages::Siem;
use crate::pages::{
    Accounts, Agents, ApiKeys, AuditLog, ChangePassword, Containers, Credentials, Dashboard,
    GatePolicies, IssueDetail, Issues, Login, LoginLanding, NotFound, Repositories, SarifSources,
    ScanDetail, Scans, Teams,
};
use crate::pages::{
    Approvals, AttackPaths, AttackSurface, BlastRadius, ComponentInventory, Exceptions,
    HistoryDossier, NotificationCenter, ScanQueue, ThreatIntel, TriageHistory,
};
use crate::pages::{AsvsOverviewPage, ProjectAsvs};
use crate::pages::{CanIRelease, Glossary, MyFindings, Transparency, WhoToAsk};
use crate::pages::{CertifiedScope, GateVerdicts, IsThisUsed, ScanCoverage};
use crate::pages::{ChecklistTemplates, ProjectChecklist};
use crate::pages::{Compliance, StatementOfApplicability};
use crate::pages::{
    ComplianceHistory, PostureAnalytics, ProjectCompliance, Quality, Remediation, Scorecards,
    Security, SolutionCompliance,
};
use crate::pages::{
    ForgeConnections, Integrations, RepositoryApisPage, RepositoryCicdPage, RepositoryImportsPage,
};
use crate::pages::{Licenses, Plugins, RuleSets, Settings, SettingsQuery};
use crate::pages::{MyAccount, MySessions, RequiredSecondFactor};
use crate::pages::{OneQuestion, ProjectPage, Solutions};
use crate::pages::{OwaspCoverage, OwaspReport};
use crate::pages::{TriageRuleDetail, TriageRules};
use crate::session::{
    Bearer, NoticeSignal, Session, SessionEnd, SessionSignal, use_notice, use_session,
};
use crate::theme::{self, Accent, Theme};
use dioxus::prelude::*;
use vectispire_contracts::view::ViewMode;

#[derive(Clone, Debug, PartialEq, Routable)]
#[rustfmt::skip]
// The backlog's filter makes its variant the largest: a route is one value per navigation, never a collection, and
// boxing it would make every link spell `Box::new`.
#[cfg_attr(
    not(target_arch = "wasm32"),
    expect(clippy::large_enum_variant, reason = "small enough where a pointer is four bytes")
)]
pub enum Route {
    #[layout(Shell)]
        #[route("/")]
        Dashboard {},
        #[route("/repositories")]
        Repositories {},
        #[route("/repositories/:id/apis")]
        RepositoryApisPage { id: i64 },
        #[route("/repositories/:id/imports")]
        RepositoryImportsPage { id: i64 },
        #[route("/repositories/:id/ci")]
        RepositoryCicdPage { id: i64 },
        #[route("/integrations")]
        Integrations {},
        #[route("/forge-connections")]
        ForgeConnections {},
        #[route("/containers")]
        Containers {},
        #[route("/credentials")]
        Credentials {},
        // The filter is the query string (`pages::backlog_url`): a link narrows the list, a copied one reopens it.
        #[route("/issues?:..query")]
        Issues { query: BacklogFilter },
        #[route("/issues/:id")]
        IssueDetail { id: i64 },
        #[route("/solutions")]
        Solutions {},
        #[route("/projects/:id")]
        ProjectPage { id: i64 },
        #[route("/projects/:id/checklist")]
        ProjectChecklist { id: i64 },
        #[route("/projects/:id/questions")]
        OneQuestion { id: i64 },
        #[route("/projects/:id/asvs")]
        ProjectAsvs { id: i64 },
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
        // The filter is the query string (`pages::scan_url`), as the backlog's is.
        #[route("/scans?:..query")]
        Scans { query: ScanFilter },
        #[route("/scans/:id")]
        ScanDetail { id: i64 },
        #[route("/audit-log")]
        AuditLog {},
        #[route("/compliance")]
        Compliance {},
        #[route("/compliance/soa")]
        StatementOfApplicability {},
        #[route("/certified-scope")]
        CertifiedScope {},
        #[route("/gate-verdicts")]
        GateVerdicts {},
        #[route("/adoption")]
        IsThisUsed {},
        #[route("/scan-coverage")]
        ScanCoverage {},
        #[route("/owasp")]
        OwaspCoverage {},
        #[route("/asvs")]
        AsvsOverviewPage {},
        #[route("/repositories/:id/owasp")]
        OwaspReport { id: i64 },
        #[route("/gate-policies")]
        GatePolicies {},
        #[route("/siem")]
        Siem {},
        #[route("/agents")]
        Agents {},
        #[route("/users")]
        Accounts {},
        #[route("/teams")]
        Teams {},
        #[route("/api-keys")]
        ApiKeys {},
        #[route("/settings?:..query")]
        Settings { query: SettingsQuery },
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
        #[route("/glossary")]
        Glossary {},
        #[route("/who-to-ask")]
        WhoToAsk {},
        #[route("/transparency")]
        Transparency {},
        #[route("/my-findings")]
        MyFindings {},
        #[route("/release/:kind/:id")]
        CanIRelease { kind: String, id: i64 },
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
        #[route("/approvals")]
        Approvals {},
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
        // Inside the shell: outside it, an unknown address lost the menu and kept the last screen's title in
        // the tab.
        #[route("/:..segments")]
        NotFound { segments: Vec<String> },
}

impl Route {
    /// The backlog narrowed by `filter`, its state spelled out — so that a link built here and the route the
    /// router reads back from its address are one value.
    #[must_use]
    pub fn issues(filter: BacklogFilter) -> Self {
        Self::Issues {
            query: filter.normalized(),
        }
    }

    /// The screen a route shows, its filters aside: changing the backlog's filter rewrites the address, and is
    /// neither a new screen to announce and move the focus to nor a reason for the menu to lose its place.
    #[must_use]
    pub fn screen(&self) -> Self {
        match self {
            Self::Issues { .. } => Self::issues(BacklogFilter::default()),
            Self::Scans { .. } => Self::scans(ScanFilter::default()),
            Self::Settings { .. } => Self::Settings {
                query: SettingsQuery::default(),
            },
            other => other.clone(),
        }
    }
}

#[component]
pub fn App() -> Element {
    let session = use_context_provider::<SessionSignal>(|| Signal::new(None::<Session>));
    let notice = use_context_provider::<NoticeSignal>(|| Signal::new(None));
    // The language: this browser's last choice from the first frame, then — the one the account keeps, once
    // signed in, or while neither chose, the installation's default (`default_language`).
    let mut lang =
        use_context_provider(|| Signal::new(theme::remembered_lang().unwrap_or_default()));
    // `<html lang>` follows the reader's choice: a screen reader reads French with French phonetics.
    use_effect(move || page::set_lang(lang()));
    // The one client, which signs out the session the server stopped accepting — every screen's calls.
    let api = use_context_provider(|| Api::ending(SessionEnd::new(session, notice)));
    // A hint, as the sign-in page reads it: unread, the browser's choice or English stands.
    let methods = use_resource(move || {
        let api = api.clone();
        async move { api.sign_in_methods().await.ok() }
    });
    use_effect(move || {
        let account = session.read().as_ref().and_then(|s| s.user.language);
        let default = methods
            .read()
            .as_ref()
            .and_then(|m| m.as_ref().map(|m| m.default_language));
        // The account's choice is kept in this browser as well, so that the sign-in page after it, from this
        // browser, opens in the person's language rather than the default.
        if let Some(chosen) = account {
            theme::keep_lang(Lang::of(chosen));
        }
        if let Some(wanted) = opening_language(account, theme::remembered_lang(), default)
            && *lang.peek() != wanted
        {
            lang.set(wanted);
        }
    });
    // The theme and the accent this browser remembers, applied once at the start; the preferences change them
    // from there.
    use_context_provider(|| {
        let remembered = theme::remembered();
        theme::apply(remembered);
        Signal::new(remembered)
    });
    use_context_provider(|| {
        let remembered = theme::remembered_accent();
        theme::apply_accent(remembered);
        Signal::new(remembered)
    });
    rsx! { Router::<Route> {} }
}

/// The language the interface opens in, **the account's choice first**: it follows the person from one
/// browser to the next, which is what keeping it with the account is for. Then this browser's own choice — the
/// sign-in page's, or an account's that never chose — and last the installation's default. `None`: nothing
/// is known yet, and the language shown stays.
#[must_use]
pub fn opening_language(
    account: Option<vectispire_contracts::view::InterfaceLanguage>,
    browser: Option<Lang>,
    default: Option<vectispire_contracts::view::InterfaceLanguage>,
) -> Option<Lang> {
    account.map(Lang::of).or(browser).or(default.map(Lang::of))
}

#[must_use]
pub fn use_lang() -> Signal<Lang> {
    use_context::<Signal<Lang>>()
}

/// The theme's name, as its segment says it.
const fn theme_word(theme: Theme) -> ShellWords {
    match theme {
        Theme::System => ShellWords::ThemeSystem,
        Theme::Light => ShellWords::ThemeLight,
        Theme::Dark => ShellWords::ThemeDark,
    }
}

const fn theme_glyph(theme: Theme) -> Glyph {
    match theme {
        Theme::System => Glyph::Monitor,
        Theme::Light => Glyph::Sun,
        Theme::Dark => Glyph::Moon,
    }
}

/// The accent's name, in the reader's language.
#[must_use]
pub const fn accent_word(accent: Accent) -> ShellWords {
    match accent {
        Accent::Indigo => ShellWords::AccentIndigo,
        Accent::Azur => ShellWords::AccentAzur,
        Accent::Teal => ShellWords::AccentTeal,
        Accent::Violet => ShellWords::AccentViolet,
        Accent::Graphite => ShellWords::AccentGraphite,
    }
}

/// The class of an accent's swatch in the picker: each one shows its own colour, whichever is chosen.
const fn swatch(accent: Accent) -> &'static str {
    match accent {
        Accent::Indigo => "swatch swatch-indigo",
        Accent::Azur => "swatch swatch-azur",
        Accent::Teal => "swatch swatch-teal",
        Accent::Violet => "swatch swatch-violet",
        Accent::Graphite => "swatch swatch-graphite",
    }
}

/// The language, the theme and the accent, on the top bar and on the sign-in.
///
/// **The theme is three buttons, each pressed or not**, rather than one that went round the three: a reader saw
/// only the current choice and had to press to learn the next. A group of `aria-pressed` buttons says all three
/// and which is on — three Tab stops, the cost accepted for a control every screen reader announces the same way.
/// **The accent is a disclosure** (`aria-expanded`) opening a list of five pressed-or-not buttons: Escape closes
/// it and gives the focus back to its button, as the phone's menu does.
#[component]
fn Preferences() -> Element {
    let mut lang = use_lang();
    let api = use_context::<Api>();
    let mut session = use_session();
    let mut chosen = use_context::<Signal<Theme>>();
    let mut accent = use_context::<Signal<Accent>>();
    let mut picking = use_signal(|| false);
    let l = lang();
    let current = chosen();
    let tint = accent();
    rsx! {
        div { class: "preferences",
            div { class: "segmented", role: "group", aria_label: ShellWords::Theme.get(l),
                for option in Theme::ALL {
                    button { key: "{option:?}", r#type: "button",
                        aria_pressed: if option == current { "true" } else { "false" },
                        aria_label: theme_word(option).get(l), title: theme_word(option).get(l),
                        onclick: move |_| {
                            theme::apply(option);
                            chosen.set(option);
                        },
                        Icon { glyph: theme_glyph(option) }
                    }
                }
            }
            div { class: "accent-picker",
                onkeydown: move |event| {
                    if picking() && event.key() == Key::Escape {
                        picking.set(false);
                        page::focus_selector("button.accent-toggle");
                    }
                },
                // The name said starts with what the button shows (WCAG 2.5.3), the purpose after it.
                button { r#type: "button", class: "accent-toggle secondary",
                    aria_expanded: if picking() { "true" } else { "false" }, aria_controls: "accent-list",
                    title: ShellWords::Accent.get(l),
                    onclick: move |_| picking.set(!picking()),
                    span { class: "swatch swatch-current", aria_hidden: "true" }
                    span { class: "accent-name", {accent_word(tint).get(l)} }
                    span { class: "visually-hidden", {format!(" — {}", ShellWords::Accent.get(l))} }
                }
                if picking() {
                    div { id: "accent-list", class: "accent-list", role: "group", aria_label: ShellWords::Accent.get(l),
                        p { class: "accent-list-heading", aria_hidden: "true", {ShellWords::Accent.get(l)} }
                        for option in Accent::ALL {
                            button { key: "{option:?}", r#type: "button",
                                aria_pressed: if option == tint { "true" } else { "false" },
                                onclick: move |_| {
                                    theme::apply_accent(option);
                                    accent.set(option);
                                    picking.set(false);
                                    page::focus_selector("button.accent-toggle");
                                },
                                span { class: swatch(option), aria_hidden: "true" }
                                span { {accent_word(option).get(l)} }
                                if option == tint { Icon { glyph: Glyph::Check, class: "check" } }
                            }
                        }
                    }
                }
            }
            // The name a screen reader says starts with what is written on the button (WCAG 2.5.3: "FR" said
            // by voice control finds it), the other language's code in that language, the purpose after it in
            // the page's.
            //
            // The choice is kept in this browser and, signed in, with the account — the screen changes at once,
            // as the view's switch does. A server that did not keep it costs only the next browser: this one
            // remembers it anyway.
            button { r#type: "button", class: "secondary", title: Text::TopbarLanguage.get(l),
                onclick: move |_| {
                    let next = if l == Lang::En { Lang::Fr } else { Lang::En };
                    theme::keep_lang(next);
                    lang.set(next);
                    let token = session.write().as_mut().map(|open| {
                        open.user.language = Some(next.interface());
                        Bearer::Session(open.token.clone())
                    });
                    if let Some(token) = token {
                        let api = api.clone();
                        spawn(async move {
                            let _ = api.choose_language(&token, next.interface()).await;
                        });
                    }
                },
                span { lang: if l == Lang::En { "fr" } else { "en" }, if l == Lang::En { "FR" } else { "EN" } }
                span { class: "visually-hidden", {format!(" — {}", Text::TopbarLanguage.get(l))} }
            }
        }
    }
}

/// The word on each side of the view's switch.
#[must_use]
pub const fn view_word(view: ViewMode) -> ShellWords {
    match view {
        ViewMode::Simplified => ShellWords::ViewSimplified,
        ViewMode::Normal => ShellWords::ViewNormal,
    }
}

/// Simplified or everything, on the top bar: two buttons, each pressed or not, as the theme's are.
///
/// **The screen changes at once and the server is told after**: the choice is the reader's own, there is
/// nothing to wait for, and a slow answer would leave a pressed button that did nothing. If the server did not
/// keep it, the view stays as chosen for this session and the reader is told it will not be remembered — said,
/// never silently reverted under their hands.
///
/// **One choice at a time**: while the server is being told, a second click is not taken. Two requests in flight
/// could be applied in the other order — the screen on one view, the account kept on the other, and nothing
/// said. `saving` and `unsaved` are the shell's, since the switch is drawn twice (the top bar, and the menu on a
/// phone, where the bar has no room for two words).
#[component]
pub fn ViewSwitch(
    view: ViewMode,
    lang: Lang,
    token: Bearer,
    saving: Signal<bool>,
    unsaved: Signal<bool>,
) -> Element {
    let api = use_context::<Api>();
    let mut session = use_session();
    let l = lang;
    rsx! {
        div { class: "segmented view-switch", role: "group", aria_label: ShellWords::View.get(l),
            for option in [ViewMode::Simplified, ViewMode::Normal] {
                button { key: "{option:?}", r#type: "button",
                    aria_pressed: if option == view { "true" } else { "false" },
                    title: match option {
                        ViewMode::Simplified => ShellWords::ViewSimplifiedHint.get(l),
                        ViewMode::Normal => ShellWords::ViewNormalHint.get(l),
                    },
                    onclick: {
                        let api = api.clone();
                        let token = token.clone();
                        move |_| {
                            if option == view || saving() {
                                return;
                            }
                            saving.set(true);
                            if let Some(open) = session.write().as_mut() {
                                open.user.view = option;
                            }
                            let api = api.clone();
                            let token = token.clone();
                            spawn(async move {
                                unsaved.set(api.choose_view(&token, option).await.is_err());
                                saving.set(false);
                            });
                        }
                    },
                    {view_word(option).get(l)}
                }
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

/// The audit reader's screens: the trail, the scan coverage, its own account — and an unknown address's page.
/// Any other address — the dashboard it lands on, a link followed — is confinement: the trail is shown instead of
/// a screen whose every call would answer "no such route".
fn confined_elsewhere(role: vectispire_contracts::role::Role, route: &Route) -> bool {
    role.is_confined_to_audit_log()
        && !matches!(
            route,
            Route::AuditLog {}
                | Route::ScanCoverage {}
                | Route::MyAccount {}
                | Route::MySessions {}
                | Route::NotFound { .. }
        )
}

/// Mounted while the audit reader is confined at another address: moves it to the trail's own, once. The tab
/// said "Issues" over the audit log, and a reload or a shared link kept the wrong address.
#[component]
fn ToTrail() -> Element {
    use_effect(|| {
        navigator().replace(Route::AuditLog {});
    });
    rsx! {}
}

/// Every screen behind it needs a session; signed out, it is the sign-in. Owing a password
/// change, it is the change and nothing else — the server refuses the rest anyway, and a menu of
/// screens that all answer 403 is no use to anyone.
#[component]
fn Shell() -> Element {
    use_hook(crate::row_menus::close_on_choice);
    use_hook(crate::shortcuts::install);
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
    // The account's tools on a phone: theme, accent, language, account and sign-out folded behind the name. At
    // 375 px the bar ran 29 px past the screen, cut "Sign out" and made every page slide sideways (E-3).
    let mut account_open = use_signal(|| false);
    // The menu's search, and the groups the reader folded — kept for the session's life, not stored: a folded
    // group is a moment's tidiness, not a preference worth keeping in the browser.
    let mut query = use_signal(String::new);
    let mut collapsed = use_signal(std::collections::BTreeSet::<String>::new);
    // The view's switch, drawn on the top bar and again in the phone's menu: one state for both.
    let saving_view = use_signal(|| false);
    let view_unsaved = use_signal(|| false);
    // The menu folded to its icons, as this browser left it: the attribute set again on arrival, the page having
    // been drawn without it.
    let mut folded = use_signal(|| {
        let folded = theme::menu_folded();
        theme::keep_menu_folded(folded);
        folded
    });
    let mut fold = move || {
        let next = !folded();
        folded.set(next);
        theme::keep_menu_folded(next);
    };
    let current = session.read().clone();
    // The page's title, and the screen change said aloud: hooks, so before any early return below.
    let place = match &current {
        None => Place::SignIn,
        Some(s) if s.user.must_change_password => Place::PasswordChange,
        Some(s) if s.user.second_factor_required => Place::SecondFactorEnrolment,
        Some(s) if confined_elsewhere(s.role(), &route) => Place::Screen(&Route::AuditLog {}),
        Some(_) => Place::Screen(&route),
    };
    let reader = current.as_ref().map(|s| (s.role(), s.user.view));
    let subject = use_context_provider(|| page::Subject(Signal::new(None)));
    let named = match place {
        Place::Screen(shown) => subject.of(shown),
        _ => None,
    };
    let title = page::titled(lang(), &place, reader, named.as_deref());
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
        if previous
            .as_ref()
            .is_some_and(|p| p.screen() != route.screen())
        {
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
    let view = signed_in.user.view;
    let groups = menu_in(l, Some(signed_in.role()), view);
    let switches = !signed_in.role().is_confined_to_audit_log();
    // Where the reader is, said on the top bar: the menu's group, then the screen.
    // Read from the role's whole menu, not the shortened one: a screen the simplified view left out still opens
    // from a link or its address, and the reader there is owed the same "where am I".
    // The shortened menu is asked first: it names the home "My work" in the simplified view, as the page does.
    let crumb = groups
        .iter()
        .chain(menu(l, Some(signed_in.role())).iter())
        .find_map(|group| {
            group
                .entries
                .iter()
                .find(|(entry, _)| *entry == route)
                .map(|(_, name)| (group.heading.get(l), *name))
        });
    let searching = !query().trim().is_empty();
    let shown = search(groups, l, &query());
    let first_match = shown
        .first()
        .and_then(|group| group.entries.first())
        .map(|(route, _)| route.clone());
    let nothing = shown.is_empty();
    // The audit reader's screens: the trail, the scan coverage, and its own account. Any other address — the
    // dashboard it lands on, a link followed — shows the trail instead of a screen whose every call would answer
    // "no such route".
    let confined = confined_elsewhere(signed_in.role(), &route);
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
                // The account's tools close the same way, wherever the focus is: after a tap it stays on their toggle.
                if account_open() && event.key() == Key::Escape {
                    account_open.set(false);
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
                    span { class: "brand-mark", aria_hidden: "true", BrandMark {} }
                    BrandName { name: brand }
                }
                if let Some((heading, name)) = crumb {
                    p { class: "crumb",
                        span { class: "crumb-group", "{heading}" }
                        span { aria_hidden: "true", " \u{203A} " }
                        span { class: "crumb-here", "{name}" }
                    }
                }
                span { class: "spacer" }
                // The audit reader's menu is two screens: there is nothing to shorten, so no switch to explain.
                if switches {
                    ViewSwitch { view, lang: l, token: Bearer::Session(signed_in.token.clone()),
                        saving: saving_view, unsaved: view_unsaved }
                }
                // Shown on a phone only: on a wider screen the tools stand in the bar as they are.
                button { r#type: "button", class: "account-toggle secondary",
                    aria_expanded: if account_open() { "true" } else { "false" },
                    aria_controls: "account-tools",
                    onclick: move |_| account_open.set(!account_open()),
                    span { class: "account-name", "{signed_in.user.username}" }
                    span { aria_hidden: "true", " \u{25BE}" }
                }
                div { id: "account-tools", class: if account_open() { "account-tools open" } else { "account-tools" },
                    Preferences {}
                    // The visible name first, the link's purpose after it (WCAG 2.5.3, label in name).
                    Link { to: Route::MyAccount {}, class: "user",
                        aria_label: format!("{} — {}", signed_in.user.username, AccessWords::MenuAccount.get(l)),
                        onclick: move |_| account_open.set(false),
                        "{signed_in.user.username}" }
                    button { r#type: "button", class: "secondary sign-out", onclick: sign_out, {Text::TopbarSignOut.get(l)} }
                }
            }
            nav { id: "menu", class: if open() { "menu open" } else { "menu" }, aria_label: ShellWords::Menu.get(l),
                // "Search or go to…": a filter on the menu's own entries, Enter opening the first one left.
                div { class: "menu-search",
                    label { r#for: "menu-search", class: "visually-hidden", {ShellWords::MenuFilterLabel.get(l)} }
                    Icon { glyph: Glyph::Search }
                    input { id: "menu-search", r#type: "search", autocomplete: "off", spellcheck: "false",
                        placeholder: ShellWords::MenuFilter.get(l), value: "{query}",
                        aria_controls: "menu-groups",
                        oninput: move |event| query.set(event.value()),
                        onkeydown: move |event| {
                            if event.key() == Key::Enter {
                                if let Some(first) = first_match.clone() {
                                    query.set(String::new());
                                    open.set(false);
                                    navigator().push(first);
                                }
                            } else if event.key() == Key::Escape && !query().is_empty() {
                                // Escape empties the search first; pressed again, it reaches the phone's menu.
                                event.stop_propagation();
                                query.set(String::new());
                            }
                        },
                    }
                }
                div { id: "menu-groups",
                    for group in shown {
                        MenuSection { key: "{group.heading:?}",
                            collapsed: collapsed().contains(&format!("{:?}", group.heading)),
                            group, lang: l, searching,
                            on_toggle: move |heading: String| {
                                let mut set = collapsed();
                                if !set.remove(&heading) {
                                    set.insert(heading);
                                }
                                collapsed.set(set);
                            },
                            on_choose: move |()| open.set(false),
                        }
                    }
                }
                if nothing {
                    p { class: "menu-empty", role: "status", {ShellWords::MenuNoMatch.get(l)} }
                }
                // Said in the menu itself: a reader who looks for a screen the short menu left out learns why it
                // is not there, and the switch on the top bar brings it back.
                if switches {
                    div { class: "menu-view",
                        // The phone's bar has no room for two words beside the account's name: there, the
                        // switch is here, and the bar's is hidden (`.menu-view .view-switch`).
                        ViewSwitch { view, lang: l, token: Bearer::Session(signed_in.token.clone()),
                            saving: saving_view, unsaved: view_unsaved }
                        if view == ViewMode::Simplified {
                            p { class: "menu-shortened muted", {ShellWords::MenuShortened.get(l)} }
                        }
                        if view_unsaved() {
                            p { class: "view-unsaved", role: "status", {ShellWords::ViewNotKept.get(l)} }
                        }
                    }
                }
                button { r#type: "button", class: "menu-fold",
                    aria_pressed: if folded() { "true" } else { "false" },
                    aria_keyshortcuts: "[",
                    title: format!("{} ([)", ShellWords::MenuFold.get(l)),
                    onclick: move |_| fold(),
                    Icon { glyph: Glyph::Sidebar }
                    span { class: "menu-fold-word", {ShellWords::MenuFold.get(l)} }
                }
            }
            // Under the phone's open menu the content is covered: out of the keyboard's and the screen reader's
            // reach until the menu closes, or Tab walks onto controls nobody can see.
            main { id: "content", tabindex: "-1", inert: open().then_some("true"),
                // The dense tables take the screen's whole width; every other screen keeps a measure, or its few
                // columns spread into gaps a row cannot be read across.
                class: if wide(&route) { "wide" } else { "" },
                if confined { ToTrail {} AuditLog {} } else { Outlet::<Route> {} }
            }
            Footer { token: Bearer::Session(signed_in.token.clone()) }
        }
    }
}

/// The screens whose tables have the columns to fill a wide screen.
const fn wide(route: &Route) -> bool {
    matches!(
        route,
        Route::Issues { .. }
            | Route::Scans { .. }
            | Route::ThreatIntel {}
            | Route::AttackSurface {}
            | Route::Compliance {}
            | Route::OwaspCoverage {}
            | Route::Exceptions {}
            | Route::ComponentInventory {}
    )
}

/// One group of the menu: its heading a button that folds it (`aria-expanded`), its entries under it. While the
/// reader searches, every group left is shown open — a match hidden in a folded group would be no match at all.
#[component]
fn MenuSection(
    group: crate::menu::MenuGroup,
    lang: Lang,
    searching: bool,
    collapsed: bool,
    on_toggle: EventHandler<String>,
    on_choose: EventHandler<()>,
) -> Element {
    let heading = format!("{:?}", group.heading);
    let id = format!("menu-{}", heading.to_lowercase());
    let expanded = searching || !collapsed;
    let glyph = group.glyph();
    // The screen shown, its filters aside: the router's own active class compares whole addresses, and the backlog
    // narrowed by a link would leave its entry unmarked.
    let here = use_route::<Route>().screen();
    rsx! {
        div { class: "menu-group",
            button { r#type: "button", class: "menu-heading",
                aria_expanded: if expanded { "true" } else { "false" }, aria_controls: "{id}",
                disabled: searching,
                // Folding a group is not a choice of screen: only an entry's click closes the phone's menu.
                onclick: move |_| on_toggle.call(heading.clone()),
                Icon { glyph }
                span { class: "menu-heading-word", {group.heading.get(lang)} }
                Icon { glyph: Glyph::Chevron, class: "chevron" }
            }
            ul { id: "{id}", hidden: !expanded,
                for (route, name) in group.entries {
                    li { key: "{route}", onclick: move |_| on_choose.call(()),
                        Link { class: if route.screen() == here { "active" } else { "" },
                            to: NavigationTarget::Internal(crate::pages::address(&route)),
                            // The folded menu's tooltip; open, the word beside the icon says the same.
                            title: "{name}",
                            Icon { glyph: crate::menu::entry_glyph(&route) }
                            span { class: "menu-word", "{name}" } }
                    }
                }
            }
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
