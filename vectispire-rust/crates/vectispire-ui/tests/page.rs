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
