//! What the page as a whole says about where the reader is: its title, its language, and the screen change
//! announced (WCAG 2.4.2 Page Titled, 3.1.1 Language of Page, 4.1.3 Status Messages).
//!
//! Before this the tab read "Vectispire" whatever the screen — a reader with ten tabs open, or a screen reader
//! listing windows, could not tell the backlog from the settings —, `<html>` named no language, so French was
//! read with English phonetics, and a screen changed in silence: the router swapped the content and a screen
//! reader stayed where it was, saying nothing.
//!
//! The decision — which words name a screen — is [`screen_name`], pure and tested in `tests/page.rs`; the
//! browser's side writes `document.title` and `<html lang>` and moves the focus through `web_sys`.

use crate::app::Route;
use crate::i18n::access::AccessWords;
use crate::i18n::exploration::Words as ExplorationWords;
use crate::i18n::integrations::Words as IntegrationWords;
use crate::i18n::owasp::Words as OwaspWords;
use crate::i18n::{Lang, Text};
use crate::menu::{menu, menu_in};
use vectispire_contracts::role::Role;
use vectispire_contracts::view::ViewMode;

/// The brand every title ends with.
pub const BRAND: &str = "Vectispire";

/// Where the reader is, as far as the page title is concerned: signed out, held on a step before the
/// application, or on a screen.
#[derive(Debug, Clone, PartialEq)]
pub enum Place<'a> {
    SignIn,
    PasswordChange,
    SecondFactorEnrolment,
    Screen(&'a Route),
}

/// The screen's name in the reader's language: the menu's own word for a screen the menu offers — so the title
/// and the link that led there say the same thing —, the screen's heading for one it does not, the item's id
/// added where the screen shows one item.
#[must_use]
pub fn screen_name(lang: Lang, place: &Place<'_>) -> String {
    let l = lang;
    let route = match place {
        Place::SignIn => return Text::AuthSigninBtn.get(l).to_owned(),
        Place::PasswordChange => return Text::AuthChangePwTitle.get(l).to_owned(),
        Place::SecondFactorEnrolment => return AccessWords::MfaRequiredTitle.get(l).to_owned(),
        Place::Screen(route) => *route,
    };
    // Every screen of the menu, whoever is signed in: the administrator is offered them all. The title names
    // the screen, not whether this reader may use it — the server and the menu decide that.
    if let Some(name) = menu(l, Some(Role::Admin))
        .into_iter()
        .flat_map(|group| group.entries)
        // The screen, its filters aside: the backlog narrowed by a link is still the backlog.
        .find_map(|(entry, name)| (entry.screen() == route.screen()).then_some(name))
    {
        return name.to_owned();
    }
    match route {
        Route::IssueDetail { id } => format!("{} {id}", Text::IssuesColIssue.get(l)),
        Route::ScanDetail { id } => format!("{} {id}", Text::ScansScanTitle.get(l)),
        Route::ProjectPage { id }
        | Route::ProjectChecklist { id }
        | Route::ProjectAsvs { id }
        | Route::ProjectCompliance { id } => format!("{} {id}", Text::ProjectTitle.get(l)),
        Route::SolutionCompliance { .. } => Text::MenuSolutions.get(l).to_owned(),
        Route::RepositoryApisPage { .. } => IntegrationWords::ApisTitle.get(l).to_owned(),
        Route::RepositoryImportsPage { .. } => crate::i18n::projects::ProjectWords::ImportsBtn
            .get(l)
            .to_owned(),
        Route::RepositoryCicdPage { .. } => crate::i18n::projects::ProjectWords::CicdTitle
            .get(l)
            .to_owned(),
        Route::OwaspReport { .. } => OwaspWords::ReportTitle.get(l).to_owned(),
        Route::MyAccount {} => AccessWords::AccountTitle.get(l).to_owned(),
        Route::MySessions {} => AccessWords::SessionsTitle.get(l).to_owned(),
        Route::HistoryDossier { .. } => ExplorationWords::MenuHistory.get(l).to_owned(),
        Route::LoginLanding {} => Text::AuthSigninBtn.get(l).to_owned(),
        Route::NotFound { .. } => Text::AuthNotfoundTitle.get(l).to_owned(),
        // A screen of the menu the lookup above already named; the brand alone rather than a wrong word.
        _ => BRAND.to_owned(),
    }
}

/// The document's title: the screen, then the brand.
#[must_use]
pub fn title(lang: Lang, place: &Place<'_>) -> String {
    title_as(lang, place, None)
}

/// The document's title as the signed-in reader's menu names the screen, then the brand: in the simplified
/// view an approver's queue is "One decision at a time" on its link and its heading, and the tab said
/// "Pending approvals" — the full menu's word — until it asked the reader's own menu first.
#[must_use]
pub fn title_as(lang: Lang, place: &Place<'_>, reader: Option<(Role, ViewMode)>) -> String {
    let own = match (place, reader) {
        (Place::Screen(route), Some((role, view))) => menu_in(lang, Some(role), view)
            .into_iter()
            .flat_map(|group| group.entries)
            .find_map(|(entry, name)| (entry.screen() == route.screen()).then(|| name.to_owned())),
        _ => None,
    };
    let name = own.unwrap_or_else(|| screen_name(lang, place));
    if name == BRAND {
        name
    } else {
        format!("{name} — {BRAND}")
    }
}

/// The installation's name the header shows: the server's, exactly as it is spelt — case, spaces and all —, and
/// the product's own while the server has not said it or said nothing usable.
#[must_use]
pub fn brand_name(methods: Option<&vectispire_contracts::api::SignInMethods>) -> String {
    methods
        .and_then(|m| m.brand_name.as_deref())
        .filter(|name| !name.trim().is_empty())
        .unwrap_or(BRAND)
        .to_owned()
}

/// The `lang` of `<html>`, as BCP 47 spells it.
#[must_use]
pub const fn lang_tag(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "en",
        Lang::Fr => "fr",
    }
}

/// Writes the document's title — best effort, nothing outside a browser.
pub fn set_title(title: &str) {
    #[cfg(target_arch = "wasm32")]
    if let Some(document) = web_sys::window().and_then(|w| w.document())
        && document.title() != title
    {
        document.set_title(title);
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = title;
}

/// Writes `<html lang>` — best effort, nothing outside a browser.
pub fn set_lang(lang: Lang) {
    #[cfg(target_arch = "wasm32")]
    if let Some(root) = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.document_element())
    {
        let _ = root.set_attribute("lang", lang_tag(lang));
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = lang;
}

/// A new screen: the focus goes to its content, where a screen reader starts reading it and the next Tab
/// starts from — not left on a menu link that no longer says where the reader is.
pub fn focus_content() {
    #[cfg(target_arch = "wasm32")]
    {
        use web_sys::wasm_bindgen::JsCast;
        if let Some(main) = web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.get_element_by_id("content"))
            .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok())
        {
            let _ = main.focus();
        }
    }
}

/// The phone's menu closed by Escape: the focus back on the button that opened it.
pub fn focus_menu_toggle() {
    focus_selector("button.menu-toggle");
}

/// The focus on the first element `selector` matches — a disclosure's button when Escape closes what it opened.
/// Best effort: nothing outside a browser, nothing when no element matches.
pub fn focus_selector(selector: &str) {
    #[cfg(target_arch = "wasm32")]
    {
        use web_sys::wasm_bindgen::JsCast;
        if let Some(element) = web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.query_selector(selector).ok().flatten())
            .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok())
        {
            let _ = element.focus();
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = selector;
}

/// Now, by the browser's clock — `Instant::now` does not exist in the browser build, where the system clock panics.
/// Outside a browser (the tests' SSR), the system clock. `None` only for a clock before 1970 or past 9999.
#[must_use]
pub fn now() -> Option<vectispire_kernel::instant::Instant> {
    #[cfg(target_arch = "wasm32")]
    {
        // Milliseconds since 1970 as a float: whole, and far inside an i64, for any date a person reads.
        #[allow(clippy::cast_possible_truncation)]
        let millis = wasm_bindgen_futures::js_sys::Date::now() as i64;
        vectispire_kernel::instant::Instant::from_unix_millis(millis)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        Some(vectispire_kernel::instant::Instant::now())
    }
}
