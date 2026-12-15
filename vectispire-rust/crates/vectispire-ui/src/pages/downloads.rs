//! A row of documents to download, and who is offered which — the one mechanism every screen of this lot takes.
//!
//! **A document is read with the session, then handed to the browser to save** (`save_href`): a link to the
//! route would carry no session, and a token written into a URL ends in a proxy's log and the browser's history.
//! A refusal is said under the row, in the reader's language, with the server's reason: a download that fails
//! without a word is a document the reader believes they have.
//!
//! **A button appears only where the route answers.** The roles are the server's, read from `Role`'s own
//! methods, as the menu reads them: the reading routes take every account but the audit reader (who reaches
//! nothing but the trail), the evidence bundle takes the governance readers, the scope is drawn by a security
//! lead.

use super::failure_text;
use super::project_checklist::{DownloadHref, save_href};
use crate::api::{Api, Document};
use crate::i18n::evidence::Words;
use crate::i18n::{Lang, Text, fill};
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;
use vectispire_contracts::role::Role;

/// Whether the reading documents are offered — a scan's, a target's, the history's, the estate's advisories and
/// report, the signature check: every route of them takes any account but the audit reader's. Signed out, none.
#[must_use]
pub fn reads_documents(role: Option<Role>) -> bool {
    role.is_some_and(|role| !role.is_confined_to_audit_log())
}

/// Whether the estate's evidence bundle is offered: `GovernanceReader` on the server.
#[must_use]
pub fn takes_bundle(role: Option<Role>) -> bool {
    role.is_some_and(Role::can_read_governance)
}

/// Whether the certified scope may be drawn: `SecurityLead` on the server. Everybody else reads it.
#[must_use]
pub fn draws_scope(role: Option<Role>) -> bool {
    role.is_some_and(Role::can_write_governance)
}

/// One document of a row: its button's words, a name for a reader who does not see the row's context, and
/// where it is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    pub label: String,
    /// Read in place of `label` by a screen reader, when the label alone is ambiguous on its page ("OpenVEX"
    /// beside every scan of a history).
    pub aria: Option<String>,
    pub document: Document,
}

impl Offer {
    #[must_use]
    pub fn new(label: impl Into<String>, document: Document) -> Self {
        Self {
            label: label.into(),
            aria: None,
            document,
        }
    }

    #[must_use]
    pub fn named(mut self, aria: impl Into<String>) -> Self {
        self.aria = Some(aria.into());
        self
    }
}

/// Where a row's download stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fetch {
    Idle,
    Preparing,
    Ready { file: String, href: DownloadHref },
    Failed(String),
}

/// A row of documents, each read on its button.
#[component]
pub fn Downloads(lang: Lang, offers: Vec<Offer>, #[props(default)] class: String) -> Element {
    let l = lang;
    let session = use_session();
    let api = use_context::<Api>();
    let mut fetch = use_signal(|| Fetch::Idle);
    let take = move |document: Document| {
        fetch.set(Fetch::Preparing);
        let api = api.clone();
        let token = Bearer::of(&session());
        spawn(async move {
            match api.document(&token, &document).await {
                Ok(bytes) => fetch.set(Fetch::Ready {
                    file: document.file.clone(),
                    href: save_href(&bytes),
                }),
                Err(refused) => fetch.set(Fetch::Failed(failure_text(l, &refused.failure))),
            }
        });
    };
    rsx! { DownloadsView { lang: l, offers, fetch: fetch(), class, on_take: take } }
}

/// The row itself — a pure component: the buttons, then where the download stands. The status is live, so a
/// screen reader hears that the file is ready, or why it is not, without leaving the button.
#[component]
pub fn DownloadsView(
    lang: Lang,
    offers: Vec<Offer>,
    fetch: Fetch,
    #[props(default)] class: String,
    on_take: EventHandler<Document>,
) -> Element {
    let l = lang;
    let busy = fetch == Fetch::Preparing;
    rsx! {
        div { class: "downloads {class}",
            div { class: "actions",
                for offer in offers {
                    button { key: "{offer.document.path}", r#type: "button", disabled: busy,
                        aria_label: offer.aria.clone(),
                        onclick: { let document = offer.document.clone(); move |_| on_take.call(document.clone()) },
                        "{offer.label}"
                    }
                }
            }
            match fetch {
                Fetch::Idle => rsx! {},
                Fetch::Preparing => rsx! { p { class: "muted", role: "status", {Text::ExportsPreparing.get(l)} } },
                Fetch::Ready { file, href } => rsx! {
                    p { class: "download", role: "status",
                        a { href: "{href}", download: "{file}", {fill(Text::ExportsSave.get(l), &[("file", &file)])} } }
                },
                Fetch::Failed(message) => rsx! { p { class: "error", role: "alert", {Words::DownloadFailed.get(l)} " {message}" } },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{draws_scope, reads_documents, takes_bundle};
    use vectispire_contracts::role::Role;

    const EVERY: [Role; 7] = [
        Role::Superuser,
        Role::Admin,
        Role::Ciso,
        Role::SecurityChampion,
        Role::User,
        Role::Auditor,
        Role::AuditReader,
    ];

    /// `Caller<AnyAccount>` on the server: every role, and the audit reader's confinement answers the rest
    /// "no such route" before the role is asked.
    #[test]
    fn the_reading_documents_are_every_account_s_but_the_audit_reader_s() {
        for role in EVERY {
            assert_eq!(
                reads_documents(Some(role)),
                role != Role::AuditReader,
                "{role:?}"
            );
        }
        assert!(!reads_documents(None));
    }

    /// `Caller<GovernanceReader>`: the governance writers and the auditor.
    #[test]
    fn the_bundle_is_the_governance_readers() {
        for role in EVERY {
            let expected = matches!(
                role,
                Role::Superuser | Role::Admin | Role::Ciso | Role::Auditor
            );
            assert_eq!(takes_bundle(Some(role)), expected, "{role:?}");
        }
        assert!(!takes_bundle(None));
    }

    /// `Caller<SecurityLead>`: the auditor reads the scope and does not draw it.
    #[test]
    fn the_scope_is_drawn_by_a_security_lead() {
        for role in EVERY {
            let expected = matches!(role, Role::Superuser | Role::Admin | Role::Ciso);
            assert_eq!(draws_scope(Some(role)), expected, "{role:?}");
        }
        assert!(!draws_scope(None));
    }
}
