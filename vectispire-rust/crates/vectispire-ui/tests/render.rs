//! The screens render, in both languages, with no browser: `dioxus-ssr` runs the components and
//! prints their HTML. What it cannot show — events, requests, routing — is the browser build's.

use dioxus::prelude::*;
use vectispire_domain::api::UserSummary;
use vectispire_ui::api::Api;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{ChangePassword, Login};
use vectispire_ui::session::{Session, SessionSignal};

#[derive(Props, Clone, PartialEq)]
struct HostProps {
    lang: Lang,
    signed_in: bool,
    screen: &'static str,
}

#[allow(non_snake_case)]
fn Host(props: HostProps) -> Element {
    let session = props.signed_in.then(|| Session {
        token: "t".into(),
        user: UserSummary {
            username: "admin".into(),
            display_name: None,
            role: "SUPERUSER".into(),
            must_change_password: true,
            mfa_enabled: false,
        },
    });
    use_context_provider::<SessionSignal>(|| Signal::new(session));
    use_context_provider(|| Signal::new(props.lang));
    use_context_provider(Api::default);
    match props.screen {
        "login" => rsx! { Login {} },
        _ => rsx! { ChangePassword {} },
    }
}

fn render(lang: Lang, signed_in: bool, screen: &'static str) -> String {
    let mut dom = VirtualDom::new_with_props(
        Host,
        HostProps {
            lang,
            signed_in,
            screen,
        },
    );
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn the_sign_in_renders_in_both_languages_with_a_password_field() {
    let en = render(Lang::En, false, "login");
    assert!(en.contains("Sign in") && en.contains("Username"), "{en}");
    assert!(
        en.contains(r#"type="password""#) && en.contains(r#"autocomplete="current-password""#),
        "{en}"
    );
    let fr = render(Lang::Fr, false, "login");
    assert!(fr.contains("Se connecter"), "{fr}");
    assert!(
        fr.contains("Nom d&#39;utilisateur") || fr.contains("Nom d'utilisateur"),
        "{fr}"
    );
}

#[test]
fn the_password_change_asks_for_the_current_one() {
    let fr = render(Lang::Fr, true, "change");
    assert!(
        fr.contains("Mot de passe actuel") && fr.contains("Au moins 12 caractères."),
        "{fr}"
    );
    assert_eq!(fr.matches(r#"type="password""#).count(), 3);
}

#[test]
fn the_policy_table_reads_the_rules_in_both_languages() {
    use vectispire_domain::api::GatePolicyView;
    use vectispire_ui::pages::PolicyTable;

    fn row() -> GatePolicyView {
        GatePolicyView {
            kind: "global".into(),
            target_id: None,
            target_name: None,
            version: 3,
            fail_on_severity: Some("medium".into()),
            fail_on_kev: true,
            fixable_only: false,
            include_triaged: false,
            include_ai_review: false,
            fail_on_uncovered_languages: false,
            include_plugins: true,
            note: None,
            created_by: Some("ciso".into()),
            created_at: vectispire_domain::instant::Instant::utc(2026, 6, 1, 12, 0, 0),
        }
    }
    let render =
        |lang| dioxus_ssr::render_element(rsx! { PolicyTable { lang, rows: vec![row()] } });
    let en = render(Lang::En);
    assert!(
        en.contains("Global policy") && en.contains("version 3") && en.contains("Medium and above"),
        "{en}"
    );
    assert!(en.contains("Set by ciso on 2026-06-01 12:00:00"), "{en}");
    let fr = render(Lang::Fr);
    assert!(
        fr.contains("Politique globale")
            && fr.contains("Moyenne et au-dessus")
            && fr.contains("non compté"),
        "{fr}"
    );
}
