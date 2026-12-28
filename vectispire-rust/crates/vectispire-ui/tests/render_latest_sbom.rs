//! A repository's latest SBOM, as its dialog shows it (`pages::LatestSbomDialog`, `pages::SbomSource`): the scan
//! the documents come from — or why there is none — before any document, the warning when a newer completed scan
//! carried none, and the two documents offered only once a scan is named.

#![expect(clippy::expect_used)]

use dioxus::prelude::*;
use serde_json::json;
use vectispire_domain::scan_view::LatestSbom;
use vectispire_ui::api::ScanDocument;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{LatestSbomDialog, SbomLooking, SbomSave, SbomSource};

fn summary(id: i64, branch: &str) -> serde_json::Value {
    json!({"id": id, "status": "completed", "branch": branch, "createdAt": "2026-11-27T09:54:34Z",
           "durationMs": 1000, "findingsCount": 0, "newIssuesCount": 0, "resolvedIssuesCount": 0,
           "error": null, "claimedBy": null, "attempts": 1, "notBefore": null,
           "targetKind": "repository", "targetId": 7, "targetName": "Billing"})
}

fn answer(scan: Option<i64>, newer: Option<i64>, examined: i64) -> LatestSbom {
    serde_json::from_value(json!({
        "scan": scan.map(|id| summary(id, "release/2.0")),
        "newerWithoutSbom": newer.map(|id| summary(id, "main")),
        "completedExamined": examined,
    }))
    .expect("answer")
}

/// What the page puts in the dialog: the answer, or the wait.
#[derive(Clone, PartialEq)]
enum Shown {
    Looking,
    Answered(Box<LatestSbom>),
}

#[derive(Props, Clone, PartialEq)]
struct HostProps {
    lang: Lang,
    shown: Shown,
    save: SbomSave,
}

#[expect(non_snake_case)]
fn Host(props: HostProps) -> Element {
    let l = props.lang;
    // The page's own rule: the documents are those of the scan the answer named.
    let source = match &props.shown {
        Shown::Answered(answer) => answer.scan.as_ref().map(|scan| scan.id),
        Shown::Looking => None,
    };
    rsx! {
        LatestSbomDialog { lang: l, name: "Billing".to_owned(), source, save: props.save,
            on_save: move |_| {}, on_close: move |()| {},
            match props.shown {
                Shown::Looking => rsx! { SbomLooking { lang: l } },
                Shown::Answered(answer) => rsx! { SbomSource { lang: l, answer: *answer, on_open: move |_| {} } },
            }
        }
    }
}

fn render(lang: Lang, shown: Shown, save: SbomSave) -> String {
    let mut dom = VirtualDom::new_with_props(Host, HostProps { lang, shown, save });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

fn answered(lang: Lang, answer: LatestSbom) -> String {
    render(lang, Shown::Answered(Box::new(answer)), SbomSave::Idle)
}

/// How many of the two document buttons are offered (enabled).
fn offered(html: &str) -> usize {
    [
        "Download SBOM (Syft JSON)",
        "CycloneDX with VEX",
        "Télécharger le SBOM (JSON Syft)",
        "CycloneDX avec VEX",
    ]
    .iter()
    .filter(|label| {
        html.split("<button")
            .any(|button| button.contains(*label) && !button.contains("disabled=true"))
    })
    .count()
}

#[test]
fn the_dialog_names_the_scan_before_offering_its_documents() {
    let en = answered(Lang::En, answer(Some(42), None, 1));
    for expected in [
        r#"aria-label="Latest SBOM — Billing""#,
        "role=\"alertdialog\"",
        "From scan",
        "#42",
        "href=\"/scans/42\"",
        "2026-11-27 09:54",
        "release/2.0",
        "aria-live=\"polite\"",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    assert!(
        !en.contains("older scan"),
        "no warning when the source is the newest: {en}"
    );
    assert_eq!(offered(&en), 2, "{en}");
    let fr = answered(Lang::Fr, answer(Some(42), None, 1));
    assert!(
        fr.contains("Issu du scan") && fr.contains("Dernier SBOM — Billing"),
        "{fr}"
    );
    assert_eq!(offered(&fr), 2, "{fr}");
}

#[test]
fn a_newer_completed_scan_without_one_is_said() {
    let en = answered(Lang::En, answer(Some(40), Some(42), 3));
    assert!(
        en.contains(
            "The newest completed scan, #42, carries no SBOM: these documents come from an older scan."
        ),
        "{en}"
    );
    assert!(en.contains("href=\"/scans/40\""), "{en}");
    assert_eq!(offered(&en), 2);
    let fr = answered(Lang::Fr, answer(Some(40), Some(42), 3));
    assert!(
        fr.contains("Le dernier scan terminé, n° 42, ne porte aucun SBOM"),
        "{fr}"
    );
}

#[test]
fn without_a_source_the_reason_is_said_and_nothing_is_offered() {
    let none = answered(Lang::En, answer(None, None, 0));
    assert!(
        none.contains("has no completed scan among its latest 50"),
        "{none}"
    );
    assert_eq!(offered(&none), 0, "{none}");
    let one = answered(Lang::En, answer(None, None, 1));
    assert!(
        one.contains("The newest completed scan of this repository carries no SBOM"),
        "{one}"
    );
    assert_eq!(offered(&one), 0);
    let several = answered(Lang::Fr, answer(None, None, 4));
    assert!(
        several.contains("Aucun des 4 derniers scans terminés"),
        "{several}"
    );
    assert_eq!(offered(&several), 0);
    for html in [&none, &one, &several] {
        assert!(
            !html.contains("href=\"/scans/"),
            "no scan to link to: {html}"
        );
    }
}

#[test]
fn the_wait_offers_nothing() {
    let looking = render(Lang::En, Shown::Looking, SbomSave::Idle);
    assert!(
        looking.contains("Looking for the newest completed scan with an SBOM"),
        "{looking}"
    );
    assert_eq!(offered(&looking), 0);
}

#[test]
fn a_document_is_saved_under_the_clis_name() {
    let found = Shown::Answered(Box::new(answer(Some(42), None, 1)));
    let preparing = render(
        Lang::En,
        found.clone(),
        SbomSave::Preparing(ScanDocument::Sbom),
    );
    assert!(preparing.contains("Preparing…"), "{preparing}");
    assert_eq!(
        offered(&preparing),
        0,
        "one document at a time: {preparing}"
    );
    let ready = render(
        Lang::En,
        found.clone(),
        SbomSave::Ready {
            file: ScanDocument::CycloneDx.file(42),
            href: "data:application/octet-stream;base64,e30=".into(),
        },
    );
    assert!(
        ready.contains(r#"download="vectispire-scan-42.cyclonedx-vex.json""#),
        "{ready}"
    );
    assert_eq!(offered(&ready), 2);
    let failed = render(Lang::Fr, found, SbomSave::Failed("refusé".into()));
    assert!(
        failed.contains("Le téléchargement a échoué : refusé"),
        "{failed}"
    );
    assert_eq!(ScanDocument::Sbom.file(42), "vectispire-scan-42.sbom.json");
    assert_eq!(ScanDocument::Sbom.path(42), "/api/v1/scans/42/sbom");
    assert_eq!(
        ScanDocument::CycloneDx.path(42),
        "/api/v1/cyclonedx/scans/42/cyclonedx-vex.json"
    );
}

/// The way out is a cross in the corner, first in the dialog: a "Close" link beside the document buttons was not
/// seen as one.
#[test]
fn the_dialog_is_left_by_a_cross_in_its_corner() {
    for (lang, name) in [(Lang::En, "Close"), (Lang::Fr, "Fermer")] {
        let html = render(lang, Shown::Looking, SbomSave::Idle);
        let first = html.split("<button").nth(1).expect("a button");
        assert!(first.contains("dialog-close"), "{first}");
        assert!(first.contains(&format!("aria-label=\"{name}\"")), "{first}");
        assert_eq!(
            html.matches(name).count(),
            2,
            "said once, by the cross: {html}"
        );
    }
}
