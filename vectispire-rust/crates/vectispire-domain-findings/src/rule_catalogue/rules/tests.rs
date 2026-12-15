//! Java's `CatalogueRulesTest`, case for case: the layouts are the upstream's own.

use super::*;
use crate::rule_set::rule_ids_of;
use crate::rules::StoredFile;

/// Three rules in one file, as the upstream writes them: items at the margin, the sequence under the key.
const THREE: &str = "# A comment the upstream keeps above its rules.
rules:
- id: first.rule
  languages: [python]
  message: |
    A message whose block scalar
    - looks like an item, and is not.
  severity: ERROR
  pattern: eval(...)
  metadata:
    category: security
    subcategory:
    - vuln
    confidence: HIGH
- id: second.rule
  languages: [python]
  message: m
  severity: WARNING
  pattern: exec(...)
  metadata:
    subcategory:
    - audit
    confidence: MEDIUM
    references:
    - https://example.org
- id: third.rule
  languages: [python]
  message: m
  severity: INFO
  pattern: pickle.loads(...)
  metadata:
    confidence: LOW
";

fn ids(content: &str) -> Vec<String> {
    rules_of(content)
        .expect("readable")
        .into_iter()
        .map(|rule| rule.id)
        .collect()
}

#[test]
fn every_rule_with_its_own_id_confidence_and_subcategories() {
    let rules = rules_of(THREE).expect("readable");
    assert_eq!(ids(THREE), ["first.rule", "second.rule", "third.rule"]);
    assert_eq!(
        rules
            .iter()
            .map(|r| r.confidence.as_deref())
            .collect::<Vec<_>>(),
        [Some("HIGH"), Some("MEDIUM"), Some("LOW")]
    );
    assert_eq!(
        rules
            .iter()
            .map(|r| r.subcategories.iter().cloned().collect::<Vec<_>>())
            .collect::<Vec<_>>(),
        [vec!["vuln".to_owned()], vec!["audit".to_owned()], vec![]]
    );
    assert_eq!(
        rules.iter().map(Rule::is_audit).collect::<Vec<_>>(),
        [false, true, false]
    );
    assert_eq!(
        rules
            .iter()
            .map(Rule::is_low_confidence)
            .collect::<Vec<_>>(),
        [false, false, true]
    );
}

#[test]
fn the_indented_layout_inline_lists_quotes_and_lower_case_read_alike() {
    let indented = "rules:
  - id: indented.rule
    metadata:
      subcategory: [vuln, \"audit\"]
      confidence: 'low'
  - id: second
    metadata: {confidence: LOW}
";
    let rules = rules_of(indented).expect("readable");
    assert!(rules[0].subcategories.contains("vuln") && rules[0].is_audit());
    assert!(rules[0].is_low_confidence());
    // A flow mapping is not read: what is not read is unknown, and unknown is not low.
    assert!(!rules[1].is_low_confidence());
}

#[test]
fn a_single_subcategory_and_a_block_sequence_at_a_deeper_column() {
    let file = "rules:
- id: one
  metadata:
    subcategory: audit # the upstream's comment
- id: two
  metadata:
    subcategory:
      - 'vuln'
      - audit
    confidence: \"LOW\"
";
    let rules = rules_of(file).expect("readable");
    assert!(rules[0].is_audit());
    assert!(rules[1].is_audit() && rules[1].is_low_confidence());
}

#[test]
fn a_rule_that_declares_nothing_is_neither_audit_nor_low() {
    let rule = &rules_of("rules:\n- id: bare\n  pattern: x\n").expect("readable")[0];
    assert_eq!(rule.confidence, None);
    assert!(rule.subcategories.is_empty());
    assert!(!rule.is_audit() && !rule.is_low_confidence());
}

#[test]
fn only_the_metadatas_own_keys_count() {
    let nested = "rules:
- id: nested
  metadata:
    source:
      confidence: LOW
      subcategory: [audit]
";
    let rule = &rules_of(nested).expect("readable")[0];
    assert!(!rule.is_low_confidence() && !rule.is_audit());
}

#[test]
fn a_layout_it_cannot_cut_safely_is_not_read() {
    assert_eq!(rules_of("not: a rule file\n"), None);
    assert_eq!(rules_of("rules: []\n"), None);
    // An item without an id is not a rule this can account for.
    assert_eq!(rules_of("rules:\n- pattern: x\n"), None);
    // Less indented than the items and not at the margin.
    assert_eq!(rules_of("rules:\n  - id: a\n x: y\n"), None);
}

#[test]
fn keeps_only_the_rules_that_pass_every_kept_byte_as_it_was() {
    let kept = keep(THREE, |rule| !rule.is_audit()).expect("some rules pass");
    assert!(kept.starts_with(
        "# A comment the upstream keeps above its rules.\nrules:\n- id: first.rule\n"
    ));
    assert!(
        kept.contains("- looks like an item, and is not.") && kept.contains("- id: third.rule")
    );
    assert!(
        !kept.contains("second.rule")
            && !kept.contains("exec(...)")
            && !kept.contains("example.org")
    );
    assert_eq!(ids(&kept), ["first.rule", "third.rule"]);
}

#[test]
fn never_changes_a_rules_id() {
    let kept = keep(THREE, |rule| !rule.is_low_confidence()).expect("some rules pass");
    assert_eq!(ids(&kept), ["first.rule", "second.rule"]);
    // The same ids the set counts and the activation guard compares.
    let stored = StoredFile {
        path: "rule-0001.yaml".to_owned(),
        original_name: Some("x.yaml".to_owned()),
        content: Some(kept),
    };
    assert_eq!(rule_ids_of(&[stored]), ["first.rule", "second.rule"]);
}

#[test]
fn the_same_text_when_every_rule_passes_and_nothing_when_none_does() {
    assert_eq!(keep(THREE, |_| true).as_deref(), Some(THREE));
    assert_eq!(keep(THREE, |_| false), None);
}

#[test]
fn a_file_it_cannot_cut_is_kept_whole() {
    assert_eq!(
        keep("rules: []\n", |_| false).as_deref(),
        Some("rules: []\n")
    );
}

#[test]
fn what_follows_the_list_and_a_file_without_a_final_newline() {
    let file = "rules:\n- id: a\n  metadata:\n    confidence: LOW\n- id: b\n  pattern: x";
    assert_eq!(
        keep(file, |rule| !rule.is_low_confidence()).as_deref(),
        Some("rules:\n- id: b\n  pattern: x")
    );
    let tail = "rules:\n- id: a\n  metadata:\n    confidence: LOW\n- id: b\nother: kept\n";
    assert_eq!(
        keep(tail, |rule| !rule.is_low_confidence()).as_deref(),
        Some("rules:\n- id: b\nother: kept\n")
    );
}
