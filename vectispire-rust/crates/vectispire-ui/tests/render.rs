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

#[test]
fn the_agent_table_reads_the_fleet_in_both_languages() {
    use vectispire_domain::agent_admin::AgentSummary;
    use vectispire_ui::pages::AgentTable;

    // As the server sends it: a delegated agent with no verified sealing key, and one never heard from.
    let rows: Vec<AgentSummary> = serde_json::from_value(serde_json::json!([
        {"id": "6f1c1a52-6a0e-4a35-9a43-0d3c2b1a0001", "name": "edge-7", "description": null, "kind": "remote",
         "enabled": true, "credentialsMode": "delegated", "labels": "gpu", "sealsCredentials": false,
         "signsResults": true, "maxConcurrent": 2, "hostname": "runner-7", "platform": null, "version": null,
         "contractVersion": "1", "lastSeenAt": "2026-06-01T12:00:00Z", "online": true, "runningScans": 1,
         "executors": null, "executorsReportedAt": null},
        {"id": "6f1c1a52-6a0e-4a35-9a43-0d3c2b1a0002", "name": "spare", "description": "Secondary runner", "kind": "remote",
         "enabled": false, "credentialsMode": "local", "labels": null, "sealsCredentials": false,
         "signsResults": false, "maxConcurrent": 1, "hostname": null, "platform": null, "version": null,
         "contractVersion": null, "lastSeenAt": null, "online": false, "runningScans": 0,
         "executors": null, "executorsReportedAt": null}
    ]))
    .expect("rows");
    #[derive(Props, Clone, PartialEq)]
    struct FleetProps {
        lang: Lang,
        rows: Vec<AgentSummary>,
    }
    // Inside a component: an event handler is made in a Dioxus runtime.
    #[allow(non_snake_case)]
    fn Fleet(props: FleetProps) -> Element {
        rsx! { AgentTable { lang: props.lang, rows: props.rows, on_action: move |_| {} } }
    }
    let render = |lang| {
        let mut dom = VirtualDom::new_with_props(
            Fleet,
            FleetProps {
                lang,
                rows: rows.clone(),
            },
        );
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    };
    let en = render(Lang::En);
    for expected in [
        "edge-7",
        "runner-7 · Seen 2026-06-01 12:00:00",
        "Scanning — 1 running, 2 allowed at once",
        "Delegated keys",
        "No verified sealing key: credentials withheld",
        "Results attested",
        "Never announced",
        "Disabled",
        "Local keys",
        "Results unsigned",
        "Disable edge-7",
        "Re-enable spare",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    let fr = render(Lang::Fr);
    for expected in [
        "Vu le 2026-06-01 12:00:00",
        "En cours d&#39;analyse — 1 en cours, 2 autorisées en parallèle",
        "Clés déléguées",
        "Jamais annoncé",
        "Désactivé",
    ] {
        assert!(fr.contains(expected), "{expected} missing from {fr}");
    }
}
