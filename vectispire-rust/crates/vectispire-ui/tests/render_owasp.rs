//! The OWASP screens' pure components render in both languages with no browser (`dioxus-ssr`): the grid's
//! states and reasons in the reader's words, a declaration beside its category, a partial scope said as
//! such, the weekly record with a reconstructed week marked, a model's report placed as text — its markup
//! never interpreted — and a model's advice said to be one's.

#![allow(clippy::expect_used)]

use dioxus::prelude::*;
use std::collections::BTreeMap;
use vectispire_domain::advisor::{Advice, RemediationAdvice, VexSuggestion};
use vectispire_domain::owasp::coverage::{self, DeclaredGrid, Evidence, Measurement, OwaspScope};
use vectispire_domain::owasp::review::{Report, ReviewStatus, StoredReview};
use vectispire_domain::owasp::weekly::{self, Flow};
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::ids::ContainerId;
use vectispire_kernel::instant::Instant;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{AdviceView, OwaspGridTable, ReportBlocks, WeeklyHeatmap};

fn at(text: &str) -> Instant {
    Instant::parse(text).expect("instant")
}

fn grid() -> DeclaredGrid {
    let image = Evidence::never_scanned(ScanTarget::Container(ContainerId(1)));
    let grid = coverage::assess(&Measurement::default(), &[image]);
    DeclaredGrid::of(
        grid,
        &[],
        Some(OwaspScope {
            kind: "project".into(),
            id: 4,
            name: "<b>Payments</b>".into(),
            partial: true,
            target_count: 1,
        }),
        2,
    )
}

fn report() -> Report {
    let stored = StoredReview {
        id: 1,
        scan_id: 9,
        repo_id: Some(3),
        model: "local".into(),
        inputs: Some("=== DATA ===".into()),
        evidence_identifiers: Some("[\"CVE-1\"]".into()),
        response: Some("## A06 — Components\n<script>alert(1)</script> **bold**\n| a | b |\n|---|---|\n| 1 | 2 |".into()),
        status: ReviewStatus::Completed.into(),
        error: None,
        created_at: at("2026-06-01T10:00:00Z"),
        deadline_at: None,
    };
    let findings = BTreeMap::from([("A06".to_owned(), 3)]);
    Report::of(
        &stored,
        at("2026-06-01T11:00:00Z"),
        findings,
        Some(BTreeMap::new()),
    )
}

#[component]
fn Host(lang: Lang, screen: &'static str) -> Element {
    let l = lang;
    match screen {
        "grid" => rsx! { OwaspGridTable { lang: l, grid: grid() } },
        "weekly" => {
            let monday = at("2026-06-01T00:00:00Z");
            let recorded = weekly::StateCount {
                week_start: monday,
                category: "A06".into(),
                state: "FINDINGS".into(),
                open: 2,
                settled: 1,
                captured_at: monday,
            };
            let flows = BTreeMap::from([(
                "A06".to_owned(),
                Flow {
                    open_at_end: 2,
                    opened: 1,
                    resolved: 0,
                    reopened: 0,
                },
            )]);
            let weeks = vec![
                weekly::week(at("2026-05-25T00:00:00Z"), &[], &BTreeMap::new(), false),
                weekly::week(monday, &[&recorded], &flows, true),
            ];
            let coverage = weekly::WeeklyCoverage {
                from: "2026-05-25".into(),
                to: "2026-06-01".into(),
                scope: None,
                reopened_recorded_from: None,
                weeks,
            };
            rsx! { WeeklyHeatmap { lang: l, weekly: coverage } }
        }
        "report" => rsx! { ReportBlocks { lang: l, report: report() } },
        _ => {
            let advice = Advice {
                identifier: "CVE-1".into(),
                title: "Model analysis for CVE-1 (lib)".into(),
                summary_explanation: "<i>s</i>".into(),
                exploit_mechanics: "m".into(),
                exposure_assessment: "e".into(),
                remediation: RemediationAdvice {
                    fix_action: "Upgrade to 2.0.".into(),
                    suggested_version: Some("2.0".into()),
                    code_snippet_or_diff: String::new(),
                    cli_command: String::new(),
                },
                vex_suggestion: VexSuggestion {
                    status: "under_investigation".into(),
                    justification: None,
                    impact_statement: String::new(),
                    action_statement: String::new(),
                },
                references: Vec::new(),
                deterministic: None,
            };
            rsx! { AdviceView { lang: l, advice } }
        }
    }
}

fn render(lang: Lang, screen: &'static str) -> String {
    let mut dom = VirtualDom::new_with_props(Host, HostProps { lang, screen });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn the_grid_says_what_nothing_here_sees_in_both_languages() {
    let en = render(Lang::En, "grid");
    assert!(en.contains("No scanner here"), "{en}");
    assert!(en.contains("No scanner in this deployment produces a finding in this category."));
    assert!(en.contains("Part of this scope is hidden from you"));
    assert!(en.contains("2 open code finding(s) no category holds"));
    assert!(en.contains("Nothing declared"));
    let fr = render(Lang::Fr, "grid");
    assert!(fr.contains("Aucun scanner ici"), "{fr}");
    assert!(
        fr.contains("Aucun scanner de ce déploiement ne produit de constat dans cette catégorie.")
    );
    assert!(fr.contains("Rien de déclaré"));
}

#[test]
fn a_reconstructed_week_is_marked_and_a_recorded_one_carries_its_state() {
    let en = render(Lang::En, "weekly");
    assert!(en.contains("reconstructed"), "{en}");
    assert!(en.contains("owasp findings"));
    assert!(en.contains("2 open"));
    let fr = render(Lang::Fr, "weekly");
    assert!(fr.contains("reconstituée"), "{fr}");
}

#[test]
fn a_report_is_placed_as_text_and_its_markup_never_interpreted() {
    let en = render(Lang::En, "report");
    assert!(!en.contains("<script>"), "{en}");
    assert!(en.contains("&#60;script&#62;"), "{en}");
    assert!(en.contains("3 open finding(s) of this category in the backlog"));
    assert!(en.contains("<th>a</th>"), "a table's cells in cells: {en}");
    assert!(en.contains("bold") && !en.contains("**bold**"));
    let fr = render(Lang::Fr, "report");
    assert!(fr.contains("Ce que le modèle a reçu"), "{fr}");
}

#[test]
fn a_models_advice_is_said_to_be_one_and_never_rendered_as_markup() {
    let en = render(Lang::En, "advice");
    assert!(en.contains("Written by a model"), "{en}");
    assert!(en.contains("&#60;i&#62;s&#60;/i&#62;"), "{en}");
    let fr = render(Lang::Fr, "advice");
    assert!(fr.contains("Rédigée par un modèle"), "{fr}");
}
