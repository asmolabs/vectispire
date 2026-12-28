//! Which weakness a finding claims, and when two claims are the same weakness.
//!
//! **A finding carries no CWE of its own**: semgrep reports a rule id, and the weakness is what that rule's
//! metadata declares. So the CWEs are read from the rule text that was placed — the same text the scan ran —
//! keyed by the id semgrep reports (`--no-rewrite-rule-ids` keeps it as written).
//!
//! **The equivalences are few, written down, and one-way honest**: a rule declaring CWE-23 (relative path
//! traversal) found the path traversal a test case calls CWE-22, but a rule declaring CWE-327 (a broken
//! algorithm) did not find what OWASP Benchmark files under CWE-328 (a weak hash) — the scorecard would not
//! count it either, and a looser table would make every number here better than the scanner is.

use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

/// `CWE-89`, `cwe-89`, `CWE-89: Improper…` — the number only.
static CWE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"(?i)\bcwe-([0-9]+)\b").ok());

/// The rule's `cwe:` key, as a mapping key at any depth.
static CWE_KEY: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^(\s*)-?\s*cwe\s*:(.*)$").ok());

/// The CWEs a rule's text declares under its `cwe:` key — the key's own line and the lines indented below it
/// (a block list) — and **nowhere else**: a rule's message may well quote a CWE it does not claim.
#[must_use]
pub(crate) fn declared(rule_text: &str) -> BTreeSet<u32> {
    let (Some(key), Some(cwe)) = (CWE_KEY.as_ref(), CWE.as_ref()) else {
        return BTreeSet::new();
    };
    let mut found = BTreeSet::new();
    let mut lines = rule_text.lines().peekable();
    while let Some(line) = lines.next() {
        let Some(captures) = key.captures(line) else {
            continue;
        };
        let indent = captures.get(1).map_or(0, |m| m.as_str().len());
        numbers(cwe, captures.get(2).map_or("", |m| m.as_str()), &mut found);
        // A YAML block list may sit at the key's own indentation (`cwe:\n- "CWE-89"`) or below it.
        while let Some(next) = lines.peek() {
            let trimmed = next.trim_start();
            let depth = next.len() - trimmed.len();
            let continues = !trimmed.is_empty()
                && (depth > indent || (depth == indent && trimmed.starts_with('-')));
            if !continues {
                break;
            }
            numbers(cwe, trimmed, &mut found);
            lines.next();
        }
    }
    found
}

fn numbers(cwe: &Regex, text: &str, into: &mut BTreeSet<u32>) {
    for captures in cwe.captures_iter(text) {
        if let Some(number) = captures.get(1).and_then(|m| m.as_str().parse().ok()) {
            into.insert(number);
        }
    }
}

/// The weakness classes, each named by the CWE a benchmark files its cases under, with the CWEs that are
/// the same weakness said more precisely. **Anything absent is its own class.**
pub(crate) const EQUIVALENT: &[(u32, &[u32])] = &[
    // Path traversal: relative (23), absolute (36), external control of a file name (73).
    (22, &[23, 36, 73]),
    // OS command injection: the command itself (77).
    (78, &[77]),
    // Cross-site scripting: the basic form (80).
    (79, &[80]),
    // SQL injection through an ORM's query language (564, Hibernate).
    (89, &[564]),
    // Code injection: eval injection (95).
    (94, &[95]),
    // Weak cryptography: inadequate strength (326).
    (327, &[326]),
    // Weak hash: a password hash with insufficient effort (916).
    (328, &[916]),
    // Weak randomness: a PRNG used for security (338).
    (330, &[338]),
    // Hard-coded credentials: a hard-coded password (259) or key (321).
    (798, &[259, 321]),
];

/// The class a CWE belongs to: the benchmark's number for it.
#[must_use]
pub(crate) fn class_of(cwe: u32) -> u32 {
    EQUIVALENT
        .iter()
        .find(|(_, same)| same.contains(&cwe))
        .map_or(cwe, |(class, _)| *class)
}

/// Whether a finding declaring `declared` reports the weakness `expected`.
#[must_use]
pub(crate) fn reports(declared: &BTreeSet<u32>, expected: u32) -> bool {
    let wanted = class_of(expected);
    declared.iter().any(|cwe| class_of(*cwe) == wanted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cwes_are_read_from_the_cwe_key_and_its_block_list_only() {
        let rule = "- id: tainted-sql\n  message: >-\n    Like CWE-79, but not.\n  metadata:\n    cwe:\n    - \"CWE-89: Improper Neutralization\"\n    - 'CWE-564: Hibernate'\n    owasp:\n    - A03:2021 - Injection CWE-1\n";
        assert_eq!(declared(rule), BTreeSet::from([89, 564]));
    }

    #[test]
    fn an_inline_cwe_and_a_deeper_list_are_both_read() {
        assert_eq!(
            declared("  metadata:\n    cwe: CWE-22\n"),
            BTreeSet::from([22])
        );
        assert_eq!(
            declared("    cwe:\n      - CWE-78\n      - cwe-77\n    confidence: HIGH\n"),
            BTreeSet::from([77, 78])
        );
    }

    #[test]
    fn a_list_at_the_key_s_depth_ends_at_the_next_key() {
        let rule = "    cwe:\n    - CWE-328\n    references:\n    - https://cwe.mitre.org/data/definitions/327.html CWE-327\n";
        assert_eq!(declared(rule), BTreeSet::from([328]));
    }

    #[test]
    fn a_rule_without_the_key_declares_nothing() {
        assert!(declared("- id: x\n  message: see CWE-89\n").is_empty());
        assert!(declared("").is_empty());
    }

    #[test]
    fn equivalent_cwes_report_the_class_and_others_do_not() {
        assert!(reports(&BTreeSet::from([23]), 22));
        assert!(reports(&BTreeSet::from([22]), 22));
        assert!(reports(&BTreeSet::from([916]), 328));
        assert!(reports(&BTreeSet::from([338]), 330));
        assert!(reports(&BTreeSet::from([321]), 798));
        assert!(reports(&BTreeSet::from([1, 564]), 89));
        // The scorecard's rule, kept: a broken algorithm is not a weak hash, nor the other way round.
        assert!(!reports(&BTreeSet::from([327]), 328));
        assert!(!reports(&BTreeSet::from([328]), 327));
        assert!(!reports(&BTreeSet::from([1004]), 614));
        assert!(!reports(&BTreeSet::new(), 89));
    }

    #[test]
    fn a_class_is_its_own_number_and_an_unknown_cwe_is_its_own_class() {
        assert_eq!(class_of(22), 22);
        assert_eq!(class_of(73), 22);
        assert_eq!(class_of(95), 94);
        assert_eq!(class_of(943), 943);
    }
}
