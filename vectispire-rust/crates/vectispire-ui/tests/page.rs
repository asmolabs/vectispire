//! The page's title (`vectispire_ui::page`, WCAG 2.4.2): every screen named, in the reader's language, by the
//! words the menu uses for it.

use vectispire_domain::role::Role;
use vectispire_ui::app::Route;
use vectispire_ui::i18n::Lang;
use vectispire_ui::menu::menu;
use vectispire_ui::page::{BRAND, Place, lang_tag, screen_name, title};

/// Every screen outside the menu: an item's screen, one's own account, the sign-in's landing, an unknown path.
fn outside_the_menu() -> Vec<Route> {
    vec![
        Route::IssueDetail { id: 42 },
        Route::ScanDetail { id: 7 },
        Route::ProjectPage { id: 3 },
        Route::ProjectChecklist { id: 3 },
        Route::OneQuestion { id: 3 },
        Route::ProjectAsvs { id: 3 },
        Route::CanIRelease {
            kind: "repository".to_owned(),
            id: 5,
        },
        Route::TriageRuleDetail { id: 4 },
        Route::RepositoryImportsPage { id: 5 },
        Route::RepositoryCicdPage { id: 5 },
        Route::ProjectCompliance { id: 3 },
        Route::SolutionCompliance { id: 2 },
        Route::RepositoryApisPage { id: 5 },
        Route::OwaspReport { id: 5 },
        Route::MyAccount {},
        Route::MySessions {},
        Route::HistoryDossier { id: 9 },
        Route::LoginLanding {},
        Route::NotFound {
            segments: vec!["nowhere".to_owned()],
        },
    ]
}

#[test]
fn a_screen_of_the_menu_is_titled_by_its_menu_entry() {
    for lang in [Lang::En, Lang::Fr] {
        for group in menu(lang, Some(Role::Admin)) {
            for (route, name) in group.entries {
                assert_eq!(screen_name(lang, &Place::Screen(&route)), name, "{route}");
                assert_eq!(
                    title(lang, &Place::Screen(&route)),
                    format!("{name} — {BRAND}")
                );
            }
        }
    }
}

#[test]
fn every_screen_outside_the_menu_has_a_name_of_its_own() {
    for lang in [Lang::En, Lang::Fr] {
        for route in outside_the_menu() {
            let name = screen_name(lang, &Place::Screen(&route));
            assert!(
                !name.trim().is_empty() && name != BRAND,
                "{route} is titled {name:?}"
            );
        }
    }
    assert_eq!(
        title(Lang::En, &Place::Screen(&Route::IssueDetail { id: 42 })),
        "Issue 42 — Vectispire"
    );
    assert_eq!(
        title(Lang::Fr, &Place::Screen(&Route::IssueDetail { id: 42 })),
        "Constat 42 — Vectispire"
    );
}

#[test]
fn the_steps_before_the_application_are_named_too() {
    assert_eq!(title(Lang::En, &Place::SignIn), "Sign in — Vectispire");
    assert_eq!(title(Lang::Fr, &Place::SignIn), "Se connecter — Vectispire");
    for place in [Place::PasswordChange, Place::SecondFactorEnrolment] {
        for lang in [Lang::En, Lang::Fr] {
            let name = screen_name(lang, &place);
            assert!(
                !name.is_empty() && name != BRAND,
                "{place:?} is titled {name:?}"
            );
        }
    }
}

#[test]
fn the_page_language_is_the_readers() {
    assert_eq!(lang_tag(Lang::En), "en");
    assert_eq!(lang_tag(Lang::Fr), "fr");
}

/// The tab says what the reader's own menu and the page's heading say: in the simplified view an approver's
/// queue is "One decision at a time", and the tab said "Pending approvals" — the full menu's word — until the
/// title asked the reader's menu first. Signed out, or in the normal view, the full menu's word stands.
#[test]
fn the_tab_names_the_screen_as_the_reader_s_own_menu_does() {
    use vectispire_contracts::view::ViewMode;
    use vectispire_ui::page::title_as;
    let approvals = Route::Approvals {};
    let place = Place::Screen(&approvals);
    for lang in [Lang::En, Lang::Fr] {
        let simplified = title_as(
            lang,
            &place,
            Some((Role::SecurityChampion, ViewMode::Simplified)),
        );
        let normal = title_as(
            lang,
            &place,
            Some((Role::SecurityChampion, ViewMode::Normal)),
        );
        assert_eq!(normal, title(lang, &place));
        assert_ne!(simplified, normal);
        assert!(
            simplified.starts_with(match lang {
                Lang::En => "One decision at a time",
                Lang::Fr => "Une décision à la fois",
            }),
            "{simplified}"
        );
    }
    // A screen the simplified menu leaves out keeps the full menu's word.
    let soa = Route::StatementOfApplicability {};
    assert_eq!(
        title_as(
            Lang::Fr,
            &Place::Screen(&soa),
            Some((Role::SecurityChampion, ViewMode::Simplified))
        ),
        title(Lang::Fr, &Place::Screen(&soa))
    );
}

/// The tab says the name the page's heading shows once the screen has read it: "Project 1" beside a heading
/// reading "Checkout" was the review's E-8. A screen about the subject keeps its own word before the name.
#[test]
fn the_tab_names_what_the_heading_shows() {
    use vectispire_ui::page::titled;
    let project = Route::ProjectPage { id: 1 };
    assert_eq!(
        titled(Lang::Fr, &Place::Screen(&project), None, Some("Checkout")),
        "Checkout — Vectispire"
    );
    assert_eq!(
        titled(Lang::Fr, &Place::Screen(&project), None, None),
        "Projet 1 — Vectispire"
    );
    let checklist = Route::ProjectChecklist { id: 1 };
    assert_eq!(
        titled(Lang::En, &Place::Screen(&checklist), None, Some("Checkout")),
        "Security checklist — Checkout — Vectispire"
    );
    let question = Route::OneQuestion { id: 1 };
    assert_eq!(
        titled(Lang::Fr, &Place::Screen(&question), None, None),
        "Une question à la fois — Vectispire"
    );
    // A blank name is no name: the screen's own word stands.
    assert_eq!(
        titled(Lang::Fr, &Place::Screen(&project), None, Some("  ")),
        "Projet 1 — Vectispire"
    );
}
