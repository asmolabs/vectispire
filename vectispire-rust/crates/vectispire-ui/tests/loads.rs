//! A load from the server is shown one way: waiting, the answer, or the failure with a way to ask again —
//! **never a failure shown as an empty list** (decision 0007, on the screen). `Loaded` is the only place that
//! decides; the source scan below keeps the pages from deciding again by hand.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use dioxus::prelude::*;
use std::time::Duration;
use vectispire_ui::api::ApiFailure;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{LoadFailed, Loaded, Pending};

#[derive(Props, Clone, PartialEq)]
struct HostProps {
    lang: Lang,
    fails: bool,
}

/// A list read from the server: three names, or a 503.
#[allow(non_snake_case)]
fn Host(props: HostProps) -> Element {
    let fails = props.fails;
    let names = use_resource(move || async move {
        if fails {
            Err(ApiFailure {
                code: Some("unavailable".to_owned()),
                ..ApiFailure::plain(503, "The service is unavailable.")
            })
        } else {
            Ok(vec!["alpha".to_owned(), "beta".to_owned()])
        }
    });
    Loaded::of(props.lang, names)
        .lead("The names could not be loaded.")
        .show(|names| {
            rsx! {
                if names.is_empty() { p { "No name." } }
                ul { for name in names.iter() { li { key: "{name}", "{name}" } } }
            }
        })
}

/// The page before and after its read has answered.
fn rendered(lang: Lang, fails: bool) -> (String, String) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut dom = VirtualDom::new_with_props(Host, HostProps { lang, fails });
        dom.rebuild_in_place();
        let before = dioxus_ssr::render(&dom);
        for _ in 0..20 {
            let _ = tokio::time::timeout(Duration::from_millis(50), dom.wait_for_work()).await;
            dom.render_immediate(&mut dioxus::dioxus_core::NoOpMutations);
            if !dioxus_ssr::render(&dom).contains("Loading") {
                break;
            }
        }
        (before, dioxus_ssr::render(&dom))
    })
}

#[test]
fn a_load_waits_then_shows_its_answer() {
    let (before, after) = rendered(Lang::En, false);
    assert!(
        before.contains("Loading…") && before.contains(r#"role="status""#),
        "{before}"
    );
    assert!(
        after.contains("<li>alpha</li>") && after.contains("<li>beta</li>"),
        "{after}"
    );
    assert!(!after.contains("No name."), "{after}");
}

#[test]
fn a_failed_load_is_said_with_a_retry_never_shown_empty() {
    let (_, en) = rendered(Lang::En, true);
    assert!(en.contains(r#"role="alert""#), "{en}");
    assert!(
        en.contains("The names could not be loaded. The service is unavailable."),
        "{en}"
    );
    assert!(en.contains("Try again"), "{en}");
    // Neither the answer's markup nor its "nothing" sentence.
    assert!(!en.contains("No name.") && !en.contains("<ul"), "{en}");
    let (_, fr) = rendered(Lang::Fr, true);
    // In French by its code, never the English detail.
    assert!(fr.contains("Service momentanément indisponible"), "{fr}");
    assert!(fr.contains("Réessayer"), "{fr}");
}

#[test]
fn the_failure_and_the_wait_are_pure_components() {
    // The handler is made inside a component: an `EventHandler` needs the runtime.
    #[allow(non_snake_case)]
    fn Failed() -> Element {
        rsx! { LoadFailed { lang: Lang::Fr, message: "Échec.".to_owned(), on_retry: |()| {} } }
    }
    let mut dom = VirtualDom::new(Failed);
    dom.rebuild_in_place();
    let failed = dioxus_ssr::render(&dom);
    assert!(
        failed.contains("Échec.") && failed.contains("<button"),
        "{failed}"
    );
    assert!(failed.contains("Réessayer"), "{failed}");
    let waiting = dioxus_ssr::render_element(rsx! { Pending { lang: Lang::Fr } });
    assert!(waiting.contains("Chargement…"), "{waiting}");
}

// ------------------------------------------------------------------------------------------- the pages

/// Each page's source, but the module that decides.
fn pages() -> Vec<(String, String)> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/pages");
    let mut all: Vec<(String, String)> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "rs"))
        .filter(|path| path.file_name().is_some_and(|n| n != "loaded.rs"))
        .map(|path| {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            (name, std::fs::read_to_string(&path).unwrap())
        })
        .collect();
    all.sort();
    assert!(
        all.len() > 30,
        "the pages were not found in {}",
        dir.display()
    );
    all
}

/// A failure matched by hand is a failure some screen will forget to say: `Loaded` says it.
#[test]
fn no_page_matches_a_loads_states_by_hand() {
    let mut found = Vec::new();
    for (name, source) in pages() {
        for (number, line) in source.lines().enumerate() {
            let arm = line.contains("Some(Ok(") && line.contains("=>");
            let failure = line.contains("Some(Err(") || line.contains("Some(Some(Err(");
            if arm || failure {
                found.push(format!("{name}:{}: {}", number + 1, line.trim()));
            }
        }
    }
    assert!(
        found.is_empty(),
        "a load's states matched by hand — use `Loaded` (pages/loaded.rs):\n{}",
        found.join("\n")
    );
}

/// A read whose failure becomes a default is the empty list this module exists to forbid. Each exception is
/// a decision, with its reason.
#[test]
fn no_page_turns_a_failed_read_into_a_default() {
    const DECIDED: &[(&str, &str)] = &[
        // Which ways in the deployment accepts: unknown, the password form is shown — the way in while a
        // provider is unreachable (`password_offered`).
        ("auth.rs", "api.sign_in_methods().await.ok()"),
        // Whether four-eyes governs a publication: unknown is read as on, the stricter wording.
        ("checklist_templates.rs", "api.settings(&token).await.ok()"),
    ];
    let mut found = Vec::new();
    for (name, source) in pages() {
        let flat: String = source.split_whitespace().collect::<Vec<_>>().join(" ");
        for marker in [".await.ok()", ".await.unwrap_or_default()"] {
            for (at, _) in flat.match_indices(marker) {
                let start = flat[..at].rfind("api.").unwrap_or(at);
                let call = &flat[start..at + marker.len()];
                if !DECIDED
                    .iter()
                    .any(|(file, decided)| *file == name && call == *decided)
                {
                    found.push(format!("{name}: {call}"));
                }
            }
        }
        // A resource is `use_api`'s, which hands the failure to `Loaded`; the sign-in reads its methods before
        // any session exists.
        if name != "auth.rs" && flat.contains("use_resource(") {
            found.push(format!("{name}: use_resource( outside use_api"));
        }
    }
    assert!(
        found.is_empty(),
        "a read whose failure becomes a default, or a resource outside `use_api`:\n{}",
        found.join("\n")
    );
}
