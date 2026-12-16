//! The compliance screens' pure components render in both languages with no browser (`dioxus-ssr`):
//! a framework's controls, the per-target matrix, the Statement of Applicability. No data is shown as
//! no data — a dash, never a zero — and the declare action is offered only when a handler is given.

#![allow(clippy::expect_used)]

use dioxus::prelude::*;
use std::collections::BTreeMap;
use vectispire_domain::compliance::engine::{
    self, PasswordAccounts, Platform, PostureInput, Status,
};
use vectispire_domain::compliance::soa::{self, SoaLine};
use vectispire_domain::compliance::{Framework, TargetCompliance};
use vectispire_kernel::instant::Instant;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{ComplianceMatrix, FrameworkControls, StatementTable};

fn platform() -> Platform {
    Platform {
        encryption_configured: true,
        external_kms: false,
        audit_mirror_configured: false,
        four_eyes_required: true,
        single_sign_on_configured: false,
        password_login_open: true,
        password_accounts: PasswordAccounts {
            accounts: 1,
            without_second_factor: 1,
        },
    }
}

#[derive(Props, Clone, PartialEq)]
struct HostProps {
    lang: Lang,
    screen: &'static str,
    measured: bool,
}

#[allow(non_snake_case)]
fn Host(props: HostProps) -> Element {
    let input = if props.measured {
        PostureInput {
            total_targets: 1,
            scanned_targets: 1,
            freshly_scanned_targets: 1,
            freshness_window_days: 30,
            gate_passing_targets: 1,
            critical_issues: 1,
            targets_with_sbom: 1,
            audit_chain_valid: true,
            ..PostureInput::default()
        }
    } else {
        PostureInput {
            total_targets: 1,
            audit_chain_valid: true,
            ..PostureInput::default()
        }
    };
    let evaluation = engine::evaluate(Framework::Iso27001, &input, &platform());
    match props.screen {
        "controls" => rsx! { FrameworkControls { lang: props.lang, evaluation } },
        "matrix" => {
            let row = TargetCompliance {
                target_id: "repo:7".into(),
                name: "payments-api".into(),
                kind: "REPOSITORY".into(),
                gate_status: if props.measured {
                    "PASSED"
                } else {
                    "NEVER_SCANNED"
                }
                .into(),
                open_issues_count: 3,
                overdue_count: 1,
                overall_score: 82,
                overall_status: if props.measured {
                    Status::Partial
                } else {
                    Status::NoData
                },
                framework_scores: if props.measured {
                    BTreeMap::from([(Framework::Dora, 82)])
                } else {
                    BTreeMap::new()
                },
            };
            rsx! { ComplianceMatrix { lang: props.lang, rows: vec![row], on_inspect: |_| {} } }
        }
        _ => {
            let statement = soa::reconcile(
                &evaluation,
                &[],
                Instant::utc(2026, 6, 1, 0, 0, 0).expect("instant"),
            );
            let on_declare = props.measured.then(|| EventHandler::new(|_: SoaLine| {}));
            rsx! { StatementTable { lang: props.lang, statement, on_declare } }
        }
    }
}

fn render(lang: Lang, screen: &'static str, measured: bool) -> String {
    let mut dom = VirtualDom::new_with_props(
        Host,
        HostProps {
            lang,
            screen,
            measured,
        },
    );
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn a_framework_s_controls_show_their_status_and_a_dash_where_nothing_was_measured() {
    let en = render(Lang::En, "controls", true);
    assert!(
        en.contains("ISO/IEC 27001:2022")
            && en.contains("ISO-A.8.8")
            && en.contains("Partial")
            && en.contains("80 %"),
        "{en}"
    );
    assert!(en.contains("1 critical CVE(s) detected"), "{en}");
    let fr = render(Lang::Fr, "controls", false);
    assert!(
        fr.contains("Aucune donnée") && fr.contains("—") && !fr.contains("0 %"),
        "{fr}"
    );
}

#[test]
fn the_matrix_names_each_target_and_dashes_an_unmeasured_framework() {
    let en = render(Lang::En, "matrix", true);
    assert!(
        en.contains("payments-api")
            && en.contains("Passed")
            && en.contains("82 %")
            && en.contains("Partial"),
        "{en}"
    );
    let fr = render(Lang::Fr, "matrix", false);
    assert!(
        fr.contains("jamais observée") && fr.contains("Aucune donnée") && fr.contains("Inspecter"),
        "{fr}"
    );
    assert!(
        !fr.contains("82 %"),
        "a target with no data shows no score: {fr}"
    );
}

#[test]
fn the_statement_lists_every_control_and_offers_the_declaration_only_with_a_handler() {
    let fr = render(Lang::Fr, "soa", true);
    assert!(
        fr.contains("Non traité") && fr.contains("non déclaré") && fr.contains("Déclarer"),
        "{fr}"
    );
    assert!(fr.contains("La clause 6.1.3 d demande"), "{fr}");
    let en = render(Lang::En, "soa", false);
    assert!(
        en.contains("Not addressed") && !en.contains(">Declare<"),
        "{en}"
    );
}

#[test]
fn what_every_control_says_alike_is_said_once_above_the_table() {
    let fr = render(Lang::Fr, "controls", false);
    let notice = fr
        .find("class=\"notice\"")
        .map(|at| &fr[at..])
        .expect("a shared notice");
    let sentence = &notice[notice.find('>').expect("tag") + 1..notice.find("</p>").expect("end")];
    assert!(!sentence.is_empty(), "{fr}");
    assert_eq!(
        fr.matches(sentence).count(),
        1,
        "said once, never down every line: {fr}"
    );
}
