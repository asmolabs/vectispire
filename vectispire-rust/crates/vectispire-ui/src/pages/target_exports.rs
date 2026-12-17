//! A target's complete exports, asked from its row — `issues-complete.csv` and `issues-report.pdf`: the tool,
//! the description, the proposed remediation and the whole triage history of each issue, in the reader's
//! language or the other — and beside them the posture as a PDF and the triage decisions as OpenVEX and CSAF.
//! The file is read with the session, then handed to the browser to save: a link to the route would carry no
//! session.

use super::failure_text;
use super::project_checklist::{DownloadHref, save_href};
use crate::api::Api;
use crate::api::{TargetDocument, TargetExport};
use crate::i18n::evidence::Words as EvidenceWords;
use crate::i18n::{Lang, Text, fill};
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;
use vectispire_contracts::target::ScanTarget;

/// What the panel is doing: waiting for a choice, reading, ready to save, or refused.
#[derive(Debug, Clone, PartialEq)]
enum Export {
    Idle,
    Preparing,
    Ready { file: String, href: DownloadHref },
    Failed(String),
}

#[component]
pub fn TargetExports(
    lang: Lang,
    target: ScanTarget,
    name: String,
    on_close: EventHandler<()>,
) -> Element {
    let l = lang;
    let session = use_session();
    let api = use_context::<Api>();
    let mut language = use_signal(|| match l {
        Lang::En => "en".to_owned(),
        Lang::Fr => "fr".to_owned(),
    });
    let mut state = use_signal(|| "all".to_owned());
    let mut export = use_signal(|| Export::Idle);
    let ask = move |export_of: TargetExport| {
        export.set(Export::Preparing);
        let api = api.clone();
        let token = Bearer::of(&session());
        let (language, state) = (language(), state());
        spawn(async move {
            match api
                .target_export(&token, target, export_of, &language, &state)
                .await
            {
                Ok(bytes) => export.set(Export::Ready {
                    file: format!(
                        "vectispire-{}-{}.{}",
                        target.kind().wire_name(),
                        target.id(),
                        export_of.file()
                    ),
                    href: save_href(&bytes),
                }),
                Err(refused) => export.set(Export::Failed(failure_text(l, &refused.failure))),
            }
        });
    };
    let preparing = export() == Export::Preparing;
    let offered = super::reads_documents(session().map(|s| s.role()));
    rsx! {
        // A dialog, as the SBOM's: inserted over the table, the panel pushed the list down and stayed open
        // beside whatever was opened next.
        super::Dialog { label: fill(Text::ExportsTitle.get(l), &[("name", &name)]), class: "form-dialog", on_cancel: on_close,
            h2 { {fill(Text::ExportsTitle.get(l), &[("name", &name)])} }
            p { class: "muted", {Text::ExportsHint.get(l)} }
            div { class: "filters",
                label { {Text::ExportsLanguage.get(l)} " "
                    select { onchange: move |e| { language.set(e.value()); export.set(Export::Idle); },
                        option { value: "en", selected: language() == "en", "English" }
                        option { value: "fr", selected: language() == "fr", "Français" }
                    }
                }
                label { {Text::ExportsWhich.get(l)} " "
                    select { onchange: move |e| { state.set(e.value()); export.set(Export::Idle); },
                        for (value, text) in [("all", Text::IssuesStatesAll), ("open", Text::IssuesStatesOpen), ("resolved", Text::IssuesStatesResolved)] {
                            option { value, selected: state() == value, {text.get(l)} }
                        }
                    }
                }
            }
            div { class: "actions",
                button { r#type: "button", disabled: preparing, onclick: { let mut ask = ask.clone(); move |_| ask(TargetExport::CompleteCsv) }, {Text::ExportsCsv.get(l)} }
                button { r#type: "button", disabled: preparing, onclick: { let mut ask = ask.clone(); move |_| ask(TargetExport::Report) }, {Text::ExportsPdf.get(l)} }
                button { r#type: "button", class: "link", onclick: move |_| on_close.call(()), {Text::ExportsClose.get(l)} }
            }
            match export() {
                Export::Idle => rsx! {},
                Export::Preparing => rsx! { p { class: "muted", role: "status", {Text::ExportsPreparing.get(l)} } },
                Export::Ready { file, href } => rsx! {
                    p { class: "download", a { href: "{href}", download: "{file}", {fill(Text::ExportsSave.get(l), &[("file", &file)])} } }
                },
                Export::Failed(message) => rsx! { p { class: "error", role: "alert", {Text::ExportsFailed.get(l)} " {message}" } },
            }
            if offered {
                h3 { {EvidenceWords::TargetDocsTitle.get(l)} }
                p { class: "muted", {EvidenceWords::TargetDocsHint.get(l)} }
                // Keyed by the state chosen: a posture prepared for "open" is never offered once "all" is chosen.
                {rsx! { super::Downloads { key: "{state}", lang: l, offers: TargetDocument::ALL.into_iter().map(|which| {
                    let label = match which {
                        TargetDocument::PosturePdf => EvidenceWords::TargetPosture,
                        TargetDocument::Vex => EvidenceWords::TargetVex,
                        TargetDocument::Csaf => EvidenceWords::TargetCsaf,
                    };
                    super::Offer::new(label.get(l), which.document(target, &state()))
                }).collect::<Vec<_>>() } }}
            }
        }
    }
}
