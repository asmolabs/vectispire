//! A repository's or an image's latest SBOM, asked from its row. The dialog names first the scan the documents come from —
//! the newest completed scan carrying one, the CLI's rule, answered in one request by
//! `GET /api/v1/repositories/{id}/sbom/latest` or `GET /api/v1/containers/{id}/sbom/latest` — and only then offers that scan's Syft SBOM or its CycloneDX document with VEX. A document
//! is read with the session and handed to the browser to save: a link to the route would carry no session.

use super::Dialog;
use super::failure_text;
use super::project_checklist::{DownloadHref, save_href};
use super::words::minute;
use super::{Loaded, LoadedValue, use_api};
use crate::api::{Api, ScanDocument};
use crate::app::Route;
use crate::i18n::evidence::Words as EvidenceWords;
use crate::i18n::{Lang, Text, fill};
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;
use vectispire_contracts::scan_view::LatestSbom;
use vectispire_contracts::target::ScanTarget;
use vectispire_kernel::ids::{ContainerId, RepositoryId};

/// What the dialog is doing with a document: nothing yet, reading one, ready to save, or refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SbomSave {
    Idle,
    Preparing(ScanDocument),
    Ready { file: String, href: DownloadHref },
    Failed(String),
}

/// A repository's dialog: the source scan read in one request.
#[component]
pub fn LatestSbomPanel(
    lang: Lang,
    repository: i64,
    name: String,
    on_close: EventHandler<()>,
) -> Element {
    rsx! {
        SbomPanel { lang, target: ScanTarget::Repository(RepositoryId(repository)), name, on_close }
    }
}

/// An image's dialog: the same documents and the same rule, the source named by the image's own route
/// (`Api::image_latest_sbom`), which answers an image without an SBOM with a 404 rather than the reason.
#[component]
pub fn ImageSbomPanel(
    lang: Lang,
    container: i64,
    name: String,
    on_close: EventHandler<()>,
) -> Element {
    rsx! {
        SbomPanel { lang, target: ScanTarget::Container(ContainerId(container)), name, on_close }
    }
}

/// The dialog's reads: the source scan as it opens — its wait and its failure said by `Loaded` —, a document
/// on each button.
#[component]
fn SbomPanel(lang: Lang, target: ScanTarget, name: String, on_close: EventHandler<()>) -> Element {
    let l = lang;
    let session = use_session();
    let api = use_context::<Api>();
    // `None` is an image without an SBOM: its route says only that, where a repository's says why.
    let lookup = use_api(move |api, token| async move {
        match target {
            ScanTarget::Repository(id) => api.latest_sbom(&token, id.0).await.map(Some),
            ScanTarget::Container(id) => api.image_latest_sbom(&token, id.0).await,
        }
    });
    let image = matches!(target, ScanTarget::Container(_));
    let mut save = use_signal(|| SbomSave::Idle);
    let source = lookup
        .loaded()
        .flatten()
        .and_then(|answer| answer.scan.map(|scan| scan.id));
    let fetch = move |(scan, document): (i64, ScanDocument)| {
        save.set(SbomSave::Preparing(document));
        let api = api.clone();
        let token = Bearer::of(&session());
        spawn(async move {
            match api.scan_document(&token, scan, document).await {
                Ok(bytes) => save.set(SbomSave::Ready {
                    file: document.file(scan),
                    href: save_href(&bytes),
                }),
                Err(refused) => save.set(SbomSave::Failed(failure_text(l, &refused.failure))),
            }
        });
    };
    let open = move |id: i64| {
        navigator().push(Route::ScanDetail { id });
    };
    let failed = if image {
        EvidenceWords::ImageLookupFailed.get(l)
    } else {
        Text::SbomLookupFailed.get(l)
    };
    rsx! {
        LatestSbomDialog { lang: l, name, source, save: save(), on_save: fetch, on_close,
            {Loaded::of(l, lookup).lead(failed)
                .pending(rsx! { SbomLooking { lang: l } })
                .show(|answer| match answer {
                    Some(answer) => rsx! { SbomSource { lang: l, answer: answer.clone(), on_open: open } },
                    None => rsx! { ImageWithoutSbom { lang: l } },
                })}
        }
    }
}

/// The dialog itself — a pure component: the source, or why there is none (`children`), then the documents of
/// `source`, the scan the answer named.
#[component]
pub fn LatestSbomDialog(
    lang: Lang,
    name: String,
    source: Option<i64>,
    save: SbomSave,
    on_save: EventHandler<(i64, ScanDocument)>,
    on_close: EventHandler<()>,
    children: Element,
) -> Element {
    let l = lang;
    let header = fill(Text::SbomHeader.get(l), &[("name", &name)]);
    let busy = matches!(save, SbomSave::Preparing(_));
    rsx! {
        Dialog { label: header.clone(), on_cancel: on_close,
            h2 { "{header}" }
            // Live, so a screen reader hears which scan was found, or why none, once the answer arrives.
            div { aria_live: "polite", {children} }
            // Disabled rather than hidden, under the reason: a button that vanishes says nothing.
            div { class: "actions",
                for document in [ScanDocument::Sbom, ScanDocument::CycloneDx] {
                    button { r#type: "button", disabled: source.is_none() || busy,
                        onclick: move |_| if let Some(scan) = source { on_save.call((scan, document)) },
                        {match document {
                            ScanDocument::Sbom => Text::SbomSyft,
                            ScanDocument::CycloneDx => Text::SbomCycloneDx,
                        }.get(l)}
                    }
                }
                button { r#type: "button", class: "link", onclick: move |_| on_close.call(()), {Text::CommonClose.get(l)} }
            }
            match save {
                SbomSave::Idle => rsx! {},
                SbomSave::Preparing(_) => rsx! { p { class: "muted", role: "status", {Text::ExportsPreparing.get(l)} } },
                SbomSave::Ready { file, href } => rsx! {
                    p { class: "download", a { href: "{href}", download: "{file}", {fill(Text::ExportsSave.get(l), &[("file", &file)])} } }
                },
                SbomSave::Failed(message) => rsx! { p { class: "error", role: "alert", {Text::SbomDownloadFailed.get(l)} " {message}" } },
            }
        }
    }
}

/// An image without an SBOM, as its route answers it — a 404 that says no more. A pure component; the sentence
/// says "this image", where the repository's would send its reader looking for one.
#[component]
pub fn ImageWithoutSbom(lang: Lang) -> Element {
    rsx! { p { class: "notice", {EvidenceWords::ImageNoSbom.get(lang)} } }
}

/// The wait, said as what is being looked for.
#[component]
pub fn SbomLooking(lang: Lang) -> Element {
    rsx! { p { class: "muted", role: "status", {Text::SbomLooking.get(lang)} } }
}

/// The scan the documents come from — its number, date and branch, a link to it — with the warning when a
/// newer completed scan carried none; or why there is no SBOM. A pure component.
///
/// The number is a real link — it opens in a new tab, and says where it goes — whose click `on_open` routes
/// in place.
#[component]
pub fn SbomSource(lang: Lang, answer: LatestSbom, on_open: EventHandler<i64>) -> Element {
    let l = lang;
    let (no_completed, none_one, none_other) = (
        Text::SbomNoCompleted.get(l),
        Text::SbomNoneOne.get(l),
        Text::SbomNoneOther.get(l),
    );
    match (&answer.scan, answer.completed_examined) {
        (Some(scan), _) => rsx! {
            p {
                {Text::SbomFrom.get(l)} " "
                a { href: "/scans/{scan.id}",
                    onclick: { let id = scan.id; move |event: MouseEvent| { event.prevent_default(); on_open.call(id); } },
                    "#{scan.id}" }
                " · {minute(scan.created_at)} · {scan.branch}"
            }
            if let Some(newer) = &answer.newer_without_sbom {
                p { class: "notice", role: "status", {fill(Text::SbomOlder.get(l), &[("id", &newer.id.to_string())])} }
            }
        },
        (None, 0) => rsx! { p { class: "notice", {no_completed} } },
        (None, 1) => rsx! { p { class: "notice", {none_one} } },
        (None, count) => rsx! {
            p { class: "notice", {fill(none_other, &[("count", &count.to_string())])} }
        },
    }
}
