use super::*;
use crate::advisor::AdviceLanguage::{English, French};
use crate::exports::complete::fixture::issue;

fn subject(brand: &Brand, language: AdviceLanguage) -> Subject<'_> {
    Subject {
        target_name: "shop",
        target_kind: TargetKind::Repository,
        generated_at: Instant::parse("2026-02-01T08:00:00Z").unwrap(),
        brand,
        language,
    }
}

fn complete(extra: serde_json::Value, language: AdviceLanguage) -> CompleteIssue {
    CompleteIssue::of(issue(extra), Vec::new(), language)
}

#[test]
fn each_issue_is_a_block_grouped_by_severity_with_its_tool_and_remediation() {
    let brand = Brand::new(None);
    let issues = vec![
        complete(
            serde_json::json!({ "id": 1, "severity": "critical" }),
            English,
        ),
        complete(
            serde_json::json!({ "id": 2, "severity": "low", "type": "sast", "identifier": "py.sqli",
                "filePath": "db.py", "line": 4, "source": "semgrep", "fixVersions": null }),
            English,
        ),
    ];
    let document = document(&subject(&brand, English), &issues);
    let texts = document.texts();
    let critical = texts.iter().position(|t| *t == "CRITICAL (1)").unwrap();
    let low = texts.iter().position(|t| *t == "LOW (1)").unwrap();
    assert!(critical < low, "most severe first: {texts:?}");
    assert!(texts.contains(&"CRITICAL · CVE-2026-0001 · #1"));
    assert!(texts.contains(&"grype"));
    assert!(texts.contains(&"semgrep"));
    assert!(texts.contains(&"db.py:4"));
    assert!(
        texts
            .iter()
            .any(|t| t.starts_with("Remediation — Upgrade lodash from version 4.17.20 to 4.17.21.")),
        "{texts:?}"
    );
    // Every block asks for its room before it starts, so it is never cut at a page's foot.
    let rooms = document
        .steps
        .iter()
        .filter(|s| matches!(s, Step::Room(_)))
        .count();
    assert!(rooms >= issues.len(), "{rooms}");
}

#[test]
fn the_document_speaks_the_readers_language() {
    let brand = Brand::new(None);
    let issues = vec![complete(serde_json::json!({}), French)];
    let texts = document(&subject(&brand, French), &issues)
        .texts()
        .join("\n");
    assert!(texts.contains("Vectispire — rapport des issues"), "{texts}");
    assert!(texts.contains("Dépôt: shop"), "{texts}");
    assert!(
        texts.contains("Remédiation — Mettre à jour lodash"),
        "{texts}"
    );
}

#[test]
fn past_the_bound_the_summary_says_what_was_left_out() {
    let brand = Brand::new(None);
    let one = complete(serde_json::json!({}), English);
    let issues = vec![one; DETAILED_MAX + 3];
    let document = document(&subject(&brand, English), &issues);
    let texts = document.texts();
    let wanted = format!(
        "details the {DETAILED_MAX} most severe issues of {}",
        DETAILED_MAX + 3
    );
    assert!(
        texts.iter().any(|t| t.contains(&wanted)),
        "{:?}",
        &texts[..12]
    );
    let blocks = texts.iter().filter(|t| t.ends_with("· #7")).count();
    assert_eq!(blocks, DETAILED_MAX);
}

#[test]
fn only_the_newest_decisions_are_listed_and_the_rest_counted() {
    let brand = Brand::new(None);
    let decision = |n: usize| crate::issue_view::TriageDecision {
        from_status: None,
        to_status: None,
        justification: None,
        comment: Some(format!("decision {n}")),
        actor: None,
        origin: None,
        occurred_at: None,
        expires_at: None,
        scan_id: None,
        version: None,
        previous_resolved_at: None,
        requested_status: None,
        rule_id: None,
    };
    let issues = vec![CompleteIssue::of(
        issue(serde_json::json!({})),
        (1..=7).map(decision).collect(),
        English,
    )];
    let texts = document(&subject(&brand, English), &issues)
        .texts()
        .join("\n");
    assert!(!texts.contains("decision 2"), "{texts}");
    assert!(
        texts.contains("decision 3") && texts.contains("decision 7"),
        "{texts}"
    );
    assert!(
        texts.contains("(2 earlier decisions in the CSV)"),
        "{texts}"
    );
}
