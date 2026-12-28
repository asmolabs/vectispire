//! Pure SSR rendering tests for the dedicated OWASP ASVS 5.0 screens (`/asvs` and `/projects/:id/asvs`)
//! in both English and French.

#![expect(clippy::expect_used)]

use dioxus::prelude::*;
use vectispire_contracts::asvs::{
    AsvsChapterSummary, AsvsCodePointer, AsvsDecision, AsvsDecisionStatus, AsvsDivergence,
    AsvsFindingRef, AsvsLevel, AsvsMeasuredStatus, AsvsOverview, AsvsProjectOverview,
    AsvsProjectView, AsvsRequirementView, AsvsSuggestion, AsvsSuggestionKind, AsvsSummaryCounts,
};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{AsvsOverviewTable, AsvsProjectBoard};

fn at() -> Instant {
    Instant::utc(2026, 12, 17, 10, 0, 0).expect("instant")
}

fn sample_overview() -> AsvsOverview {
    AsvsOverview {
        standard_version: "5.0.0".into(),
        ruleset_version: "abc123".into(),
        computed_at: at(),
        projects: vec![AsvsProjectOverview {
            project_id: 7,
            project_name: "Payments".into(),
            solution_name: Some("Core".into()),
            repository_count: 2,
            target_level: AsvsLevel::L2,
            summary: AsvsSummaryCounts {
                total: 253,
                assessed: 12,
                compliant: 10,
                partially_compliant: 1,
                non_compliant: 1,
                not_applicable: 0,
                not_assessed: 241,
                with_findings: 2,
                passed_by_tests: 3,
                contradicted: 1,
                suggested: 18,
            },
        }],
    }
}

fn sample_project_view() -> AsvsProjectView {
    AsvsProjectView {
        project_id: 7,
        project_name: "Payments".into(),
        standard_version: "5.0.0".into(),
        language: "en".into(),
        target_level: AsvsLevel::L1,
        ruleset_version: "abc123".into(),
        repository_count: 1,
        inventoried_repositories: 1,
        computed_at: at(),
        summary: AsvsSummaryCounts {
            total: 2,
            assessed: 1,
            compliant: 1,
            partially_compliant: 0,
            non_compliant: 0,
            not_applicable: 0,
            not_assessed: 1,
            with_findings: 1,
            passed_by_tests: 0,
            contradicted: 1,
            suggested: 2,
        },
        chapters: vec![AsvsChapterSummary {
            chapter_id: "V1".into(),
            chapter_name: "Encoding and Sanitization".into(),
            total: 2,
            compliant: 1,
            partially_compliant: 0,
            non_compliant: 0,
            not_applicable: 0,
            not_assessed: 1,
            with_findings: 1,
            contradicted: 1,
            suggested: 2,
            pointers: vec![AsvsCodePointer {
                repository_id: 11,
                repository: "payments-api".into(),
                path: "src/orders.rs".into(),
                start_line: 40,
                end_line: 44,
                snippet: "let q = format!(\"SELECT * FROM orders\");".into(),
            }],
        }],
        requirements: vec![
            AsvsRequirementView {
                req_id: "V1.2.4".into(),
                chapter_id: "V1".into(),
                chapter_name: "Encoding and Sanitization".into(),
                section_id: "V1.2".into(),
                section_name: "Injection Prevention".into(),
                level: AsvsLevel::L1,
                description: "Verify parameterized queries.".into(),
                measured: AsvsMeasuredStatus::FailByFindings,
                divergence: AsvsDivergence::Contradicted,
                decision: Some(AsvsDecision {
                    status: Lenient::from(AsvsDecisionStatus::Compliant),
                    comment: Some("We use sqlx".into()),
                    evidence_url: None,
                    decided_by: "alice".into(),
                    decided_at: at(),
                }),
                suggestion: Some(AsvsSuggestion {
                    kind: AsvsSuggestionKind::No,
                    supported: true,
                    rationale: "1 open finding matched via CWE-89".into(),
                }),
                findings: vec![AsvsFindingRef {
                    issue_id: 101,
                    repository_id: 11,
                    repository: "payments-api".into(),
                    severity: "HIGH".into(),
                    identifier: Some("sql-format".into()),
                    file_path: Some("src/orders.rs".into()),
                    line: Some(42),
                    tool: "semgrep".into(),
                    matched_by: "CWE-89".into(),
                }],
                tests: Vec::new(),
            },
            AsvsRequirementView {
                req_id: "V17.1.1".into(),
                chapter_id: "V17".into(),
                chapter_name: "WebRTC".into(),
                section_id: "V17.1".into(),
                section_name: "TURN Server".into(),
                level: AsvsLevel::L2,
                description: "Verify TURN restrictions.".into(),
                measured: AsvsMeasuredStatus::NotMeasured,
                divergence: AsvsDivergence::Unassessed,
                decision: None,
                suggestion: Some(AsvsSuggestion {
                    kind: AsvsSuggestionKind::NotApplicable,
                    supported: false,
                    rationale: "No WebRTC dependency detected — confirm before deciding.".into(),
                }),
                findings: Vec::new(),
                tests: Vec::new(),
            },
        ],
    }
}

#[component]
fn OverviewHost(lang: Lang) -> Element {
    rsx! { AsvsOverviewTable { lang, overview: sample_overview() } }
}

#[component]
fn BoardHost(lang: Lang, editable: bool, opened: Option<String>) -> Element {
    rsx! {
        AsvsProjectBoard {
            lang,
            view: sample_project_view(),
            editable,
            busy: false,
            on_level: move |_| {},
            on_save: move |_| {},
            opened,
        }
    }
}

fn board(lang: Lang, editable: bool, opened: Option<&str>) -> String {
    let mut dom = VirtualDom::new_with_props(
        BoardHost,
        BoardHostProps {
            lang,
            editable,
            opened: opened.map(str::to_owned),
        },
    );
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn overview_renders_projects_and_contradiction_counts_in_both_languages() {
    let mut en_dom = VirtualDom::new_with_props(OverviewHost, OverviewHostProps { lang: Lang::En });
    en_dom.rebuild_in_place();
    let en = dioxus_ssr::render(&en_dom);
    assert!(en.contains("Payments"), "{en}");
    assert!(en.contains("L2"), "{en}");
    assert!(en.contains("Open ASVS"), "{en}");

    let mut fr_dom = VirtualDom::new_with_props(OverviewHost, OverviewHostProps { lang: Lang::Fr });
    fr_dom.rebuild_in_place();
    let fr = dioxus_ssr::render(&fr_dom);
    assert!(fr.contains("Ouvrir l&#39;ASVS"), "{fr}");
}

#[test]
fn project_board_tables_the_requirements_and_opens_one_beside_them() {
    // Closed: the table holds both requirements, their measure, decision and gap — no detail yet.
    let en = board(Lang::En, true, None);
    assert!(en.contains("V1.2.4") && en.contains("V17.1.1"), "{en}");
    assert!(en.contains("Contradicted"), "{en}");
    assert!(en.contains("Open findings"), "{en}");
    assert!(!en.contains("Apply suggestion"), "{en}");
    assert!(!en.contains("{{"), "{en}");
    assert!(en.contains("1/2 assessed"), "{en}");
    // The target level is offered to whoever may change it.
    assert!(en.contains("aria-pressed=\"true\""), "{en}");

    // Opened on a supported suggestion: one-click Apply, and Review and decide.
    let en = board(Lang::En, true, Some("V1.2.4"));
    assert!(en.contains("sql-format"), "{en}");
    assert!(en.contains("src/orders.rs"), "{en}");
    assert!(en.contains("We use sqlx"), "{en}");
    assert_eq!(en.matches("Apply suggestion").count(), 1, "{en}");
    assert_eq!(en.matches("Review and decide").count(), 1, "{en}");

    // Opened on an unsupported N/A: no Apply, only Review and decide.
    let en = board(Lang::En, true, Some("V17.1.1"));
    assert!(!en.contains("Apply suggestion"), "{en}");
    assert_eq!(en.matches("Review and decide").count(), 1, "{en}");

    // A reader sees the same panel without a gesture.
    let fr = board(Lang::Fr, false, Some("V1.2.4"));
    assert!(fr.contains("Contredite"), "{fr}");
    assert!(!fr.contains("Appliquer la suggestion"), "{fr}");
    assert!(!fr.contains("Décider"), "{fr}");
}
