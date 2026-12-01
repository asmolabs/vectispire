//! The landing screen. The Angular dashboard's figures come with the issues and posture modules.

use crate::app::{Route, use_lang};
use crate::i18n::Text;
use crate::session::use_session;
use dioxus::prelude::*;

#[component]
pub fn Dashboard() -> Element {
    let l = use_lang()();
    let session = use_session();
    let name = session()
        .map(|s| s.user.display_name.unwrap_or(s.user.username))
        .unwrap_or_default();
    rsx! {
        section {
            h1 { {Text::MenuDashboard.get(l)} }
            p { "{name}" }
            Link { to: Route::Repositories {}, {Text::MenuRepositories.get(l)} }
        }
    }
}
