//! The language the interface opens in: the account's choice, then this browser's, then the installation's
//! default — and nothing known, the language shown stays.

use vectispire_contracts::view::InterfaceLanguage::{English, French};
use vectispire_ui::app::opening_language;
use vectispire_ui::i18n::Lang;

#[test]
fn the_account_s_choice_comes_first_then_the_browser_s_then_the_default() {
    assert_eq!(
        opening_language(Some(French), Some(Lang::En), Some(English)),
        Some(Lang::Fr),
        "the account's choice follows the person to a browser that chose otherwise"
    );
    assert_eq!(
        opening_language(None, Some(Lang::En), Some(French)),
        Some(Lang::En),
        "an account that never chose keeps what this browser chose"
    );
    assert_eq!(opening_language(None, None, Some(French)), Some(Lang::Fr));
    assert_eq!(opening_language(None, None, None), None);
}

#[test]
fn the_interface_s_languages_and_the_server_s_are_the_same_two() {
    for lang in [Lang::En, Lang::Fr] {
        assert_eq!(Lang::of(lang.interface()), lang);
    }
}
