//! "Is this being used?" renders in both languages with no browser (`dioxus-ssr`): counts by role, the roles
//! nobody holds left out, whom the checklists wait on, and no claim about which screens are opened.

#![expect(clippy::expect_used)]

use dioxus::prelude::*;
use serde_json::json;
use vectispire_domain::adoption::Adoption;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::AdoptionView;

fn adoption(waited: usize, absent: usize, unreached: usize) -> Adoption {
    serde_json::from_value(json!({
        "windowDays": 30,
        "roles": [
            {"role": "ADMIN", "accounts": 2, "signedIn": 2, "simplified": 0, "switched": 0},
            {"role": "SECURITY_CHAMPION", "accounts": 0, "signedIn": 0, "simplified": 0, "switched": 0},
            {"role": "USER", "accounts": 40, "signedIn": 9, "simplified": 37, "switched": 3}
        ],
        "checklists": {"waitedOn": waited, "waitedOnAbsent": absent, "lines": 23, "unreachedProfiles": unreached}
    }))
    .expect("adoption")
}

#[derive(Props, Clone, PartialEq)]
struct HostProps {
    lang: Lang,
    adoption: Adoption,
}

#[expect(non_snake_case)]
fn Host(props: HostProps) -> Element {
    rsx! { AdoptionView { lang: props.lang, adoption: props.adoption } }
}

fn render(lang: Lang, adoption: Adoption) -> String {
    let mut dom = VirtualDom::new_with_props(Host, HostProps { lang, adoption });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom).replace("&#39;", "'")
}

#[test]
fn the_page_counts_by_role_and_says_whom_the_checklists_wait_on() {
    let en = render(Lang::En, adoption(6, 4, 2));
    for expected in [
        "11 of 42 active accounts signed in during the last 30 days.",
        ">37<",
        ">3<",
        "6 people have 23 checklist questions waiting for them.",
        "4 of them have not signed in for 30 days",
        "2 profiles with questions waiting reach nobody",
        "Which screens people open is not recorded",
    ] {
        assert!(en.contains(expected), "{expected}: {en}");
    }
    assert_eq!(
        en.matches("<tr").count(),
        3,
        "the header and the two roles held, not the empty one: {en}"
    );
    let quiet = render(Lang::Fr, adoption(0, 0, 0));
    assert!(
        quiet.contains("Aucune question de checklist n'attend personne.")
            && !quiet.contains("n'atteignent personne"),
        "{quiet}"
    );
    assert!(
        quiet.contains("11 comptes actifs sur 42 se sont connectés"),
        "{quiet}"
    );
}
