//! The repositories the caller sees — the server narrows the list; this screen shows what it got.

use super::failure_text;
use crate::api::Api;
use crate::app::use_lang;
use crate::i18n::Text;
use crate::session::use_session;
use dioxus::prelude::*;

#[component]
pub fn Repositories() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let list = use_resource(move || {
        let api = api.clone();
        let token = session().map(|s| s.token).unwrap_or_default();
        async move { api.repositories(&token).await }
    });

    rsx! {
        section {
            h1 { {Text::RepositoriesTitle.get(l)} }
            match &*list.read() {
                None => rsx! { p { {Text::CommonLoading.get(l)} } },
                Some(Err(failure)) => rsx! {
                    p { class: "error", role: "alert", {Text::RepositoriesErrorLoad.get(l)} " " "{failure_text(l, failure)}" }
                },
                Some(Ok(rows)) if rows.is_empty() => rsx! { p { {Text::RepositoriesNoRepo.get(l)} } },
                Some(Ok(rows)) => rsx! {
                    table {
                        thead { tr {
                            th { {Text::CommonName.get(l)} }
                            th { {Text::RepositoriesUrlLabel.get(l)} }
                            th { {Text::RepositoriesBranch.get(l)} }
                            th { {Text::CommonStatus.get(l)} }
                            th { "#" }
                        } }
                        tbody {
                            for repository in rows.iter() {
                                tr { key: "{repository.id}",
                                    td { "{repository.name}" }
                                    td { "{repository.url}" }
                                    td { {repository.branch.clone().unwrap_or_default()} }
                                    td { {repository.last_scan.as_ref().map(|s| s.status.clone()).unwrap_or_default()} }
                                    td { "{repository.open_issues}" }
                                }
                            }
                        }
                    }
                },
            }
        }
    }
}
