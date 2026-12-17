//! The scan history's filters, as the screen shows them (`pages::ScanFilters`): the state as tabs, the target, the
//! branch and the period, the switch, and each filter in force as a pill that takes it away.

#![allow(clippy::expect_used)]

use dioxus::prelude::*;
use vectispire_ui::api::ScanFilter;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::ScanFilters;

#[derive(Props, Clone, PartialEq)]
struct HostProps {
    lang: Lang,
    filter: ScanFilter,
    targets: Option<Vec<(String, String)>>,
    unread: bool,
}

#[allow(non_snake_case)]
fn Host(props: HostProps) -> Element {
    rsx! {
        ScanFilters { lang: props.lang, filter: props.filter, targets: props.targets, unread: props.unread,
            on_change: move |_| {} }
    }
}

fn html(lang: Lang, filter: ScanFilter, unread: bool) -> String {
    let targets = (!unread).then(|| {
        vec![
            ("r:2".to_owned(), "checkout-api".to_owned()),
            ("c:5".to_owned(), "platform/worker:1.4".to_owned()),
        ]
    });
    let mut dom = VirtualDom::new_with_props(
        Host,
        HostProps {
            lang,
            filter,
            targets,
            unread,
        },
    );
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn nothing_asked_shows_every_status_and_no_pill() {
    let page = html(Lang::En, ScanFilter::default(), false);
    for tab in ["All", "In progress", "Completed", "Failed"] {
        assert!(page.contains(&format!(">{tab}<")), "{tab}: {page}");
    }
    assert!(page.contains("All targets") && page.contains("checkout-api"));
    assert!(!page.contains("scan-chips"), "{page}");
    assert!(!page.contains("Clear filters"), "{page}");
}

#[test]
fn each_filter_in_force_is_a_pill_named_in_the_reader_s_language() {
    let filter = ScanFilter {
        status: Some("failed".to_owned()),
        repository_id: Some(2),
        branch: Some("release".to_owned()),
        from: Some("2026-12-10".to_owned()),
        to: Some("2026-12-17".to_owned()),
        new_issues: true,
        ..ScanFilter::default()
    };
    let page = html(Lang::Fr, filter, false);
    // The chosen tab is pressed, the others not.
    assert!(page.contains(r#"aria-pressed="true">En échec<"#), "{page}");
    for pill in [
        "checkout-api",
        "Branche release",
        "Depuis le 2026-12-10",
        "Jusqu&#39;au 2026-12-17",
        "Nouveaux problèmes",
    ] {
        assert!(page.contains(pill), "{pill}: {page}");
    }
    assert!(page.contains("Retirer : Branche release"), "{page}");
    assert!(page.contains("Effacer les filtres"), "{page}");
}

#[test]
fn unread_targets_are_said_and_the_other_fields_still_work() {
    let page = html(Lang::En, ScanFilter::default(), true);
    assert!(page.contains("The targets could not be read"), "{page}");
    assert!(page.contains(r#"type="date""#), "{page}");
}
