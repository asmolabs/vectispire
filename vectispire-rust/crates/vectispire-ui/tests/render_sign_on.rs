//! Single sign-on on the sign-in screen, with no browser (`dioxus-ssr`), in both languages: the provider's
//! button and its label, "or" while the password is offered too, nothing without a provider; what the
//! provider's redirect back says, the page to return to held to the server's rule, and a refusal said in the
//! screen's own words for its code. The navigation and the exchange are the browser build's.

#![allow(clippy::expect_used)]

use dioxus::prelude::*;
use vectispire_domain::api::SignInMethods;
use vectispire_domain::oidc::Refusal;
use vectispire_domain::return_path::ReturnPath;
use vectispire_ui::i18n::Lang;
use vectispire_ui::i18n::access::AccessWords;
use vectispire_ui::pages::{
    Arrival, ProviderChoice, SignOnOutcome, password_offered, provider_start, refusal_words,
};

fn methods(configured: bool, password: bool, label: Option<&str>) -> SignInMethods {
    SignInMethods {
        password,
        configured,
        label: label.map(str::to_owned),
        gitlab_url: None,
        brand_name: None,
        default_language: vectispire_domain::view::InterfaceLanguage::English,
    }
}

#[derive(Props, Clone, PartialEq)]
struct Shown {
    lang: Lang,
    methods: Option<SignInMethods>,
}

#[allow(non_snake_case)]
fn Host(props: Shown) -> Element {
    let start = provider_start(ReturnPath::parse("/issues?severity=HIGH").as_ref());
    rsx! { ProviderChoice { lang: props.lang, methods: props.methods, start } }
}

fn render(lang: Lang, methods: Option<SignInMethods>) -> String {
    let mut dom = VirtualDom::new_with_props(Host, Shown { lang, methods });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn the_providers_button_is_offered_with_its_label() {
    let both = render(Lang::En, Some(methods(true, true, Some("Keycloak"))));
    assert!(both.contains(">Keycloak</a>"), "{both}");
    assert!(
        both.contains(r#"href="/oauth2/authorization/oidc?returnUrl=%2Fissues%3Fseverity%3DHIGH""#),
        "{both}"
    );
    assert!(both.contains(">or</p>"), "{both}");
    assert!(
        render(Lang::Fr, Some(methods(true, true, None)))
            .contains(">Authentification unique (SSO)</a>")
    );
    assert!(render(Lang::Fr, Some(methods(true, true, None))).contains(">ou</p>"));
    // The provider alone: no "or" above a door that is not there.
    let alone = render(Lang::En, Some(methods(true, false, Some("Keycloak"))));
    assert!(!alone.contains(">or</p>"), "{alone}");
    // No provider, or the methods not known: no button.
    assert!(!render(Lang::En, Some(methods(false, true, None))).contains("oauth2"));
    assert!(!render(Lang::En, None).contains("oauth2"));
}

#[test]
fn the_password_form_stays_unless_the_deployment_closed_it() {
    assert!(
        password_offered(None),
        "the password is the way in while the methods are unknown"
    );
    assert!(password_offered(Some(&methods(true, true, None))));
    assert!(!password_offered(Some(&methods(true, false, None))));
}

#[test]
fn the_providers_answer_is_read_from_the_address() {
    let complete = Arrival::read(
        "/login",
        "?sso=complete&returnUrl=%2Fissues%3Fseverity%3DHIGH",
    );
    assert_eq!(complete.outcome, Some(SignOnOutcome::Complete));
    assert_eq!(
        complete.return_path.as_ref().map(ReturnPath::as_str),
        Some("/issues?severity=HIGH")
    );
    assert_eq!(
        Arrival::read("/login", "?sso=refused&reason=local_mfa").outcome,
        Some(SignOnOutcome::Refused(Some(Refusal::LocalMfa)))
    );
    // A reason this screen does not know is said in general words, never displayed as sent.
    assert_eq!(
        Arrival::read("/login", "?sso=refused&reason=Call+%2B33+now").outcome,
        Some(SignOnOutcome::Refused(None))
    );
    assert_eq!(
        Arrival::read("/login", "?sso=failed").outcome,
        Some(SignOnOutcome::Failed)
    );
    assert_eq!(Arrival::read("/login", "").outcome, None);
    // A hostile page is not one to return to.
    for hostile in [
        "%2F%2Fevil.example",
        "https%3A%2F%2Fevil.example",
        "%2Flogin",
    ] {
        assert_eq!(
            Arrival::read("/login", &format!("?returnUrl={hostile}")).return_path,
            None,
            "{hostile}"
        );
    }
    // Signed out on a deep link, the screen stands in for that page.
    assert_eq!(
        Arrival::read("/projects/1/checklist", "?tab=open")
            .return_path
            .as_ref()
            .map(ReturnPath::as_str),
        Some("/projects/1/checklist?tab=open")
    );
    assert_eq!(provider_start(None), "/oauth2/authorization/oidc");
}

#[test]
fn every_refusal_is_said_in_both_languages() {
    for reason in Refusal::ALL.iter().copied().map(Some).chain([None]) {
        let words = refusal_words(reason);
        assert!(!words.get(Lang::En).is_empty() && !words.get(Lang::Fr).is_empty());
        assert_ne!(words.get(Lang::En), words.get(Lang::Fr), "{reason:?}");
    }
    assert_eq!(
        refusal_words(Some(Refusal::NoAccount)),
        AccessWords::SsoRefusedNoAccount
    );
}
