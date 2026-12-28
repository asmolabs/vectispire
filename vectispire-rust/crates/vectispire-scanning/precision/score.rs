//! Scoring a scan's findings against a ground truth.
//!
//! **OWASP Benchmark** is scored the way its own scorecard scores a tool: a test case is *reported* when a
//! finding stands in the case's file and claims the case's weakness ([`crate::cwe::reports`]); a reported
//! real case is a true positive, a reported fake one a false positive, and the score of a category is its
//! true-positive rate minus its false-positive rate — 0 for a tool that guesses, 1 for a perfect one.
//!
//! **A curated truth has no negatives**, so it yields detected and missed — recall — and nothing else. A
//! finding that matches no entry is counted as *outside the truth*, never as a false positive: Juice Shop and
//! WebGoat hold far more flaws than any short list names, and calling the rest false would be the very claim
//! this report exists not to make.

use crate::cwe;
use crate::truth::{BenchmarkCase, Entry, Kind};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// How far from an entry's line a finding may stand and still be on it: a scanner reports the sink, the
/// statement's first line or the expression's, and a multi-line call spreads those over a few lines. Not
/// more: two flaws of Juice Shop sit five lines apart.
pub(crate) const LINE_TOLERANCE: i32 = 3;

/// One source-analysis or secrets finding, its path relative to the scanned tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Finding {
    pub file: String,
    pub line: i32,
    /// What the rule declares; empty for gitleaks, whose rules declare none.
    pub cwes: BTreeSet<u32>,
    pub rule: String,
}

/// A package the matcher found vulnerable, once per vulnerability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Vulnerable {
    pub package: String,
    pub version: String,
    pub identifier: String,
}

/// `./a/b`, `/a/b` and `a/b` are one file.
#[must_use]
pub(crate) fn normalized(path: &str) -> &str {
    let mut path = path;
    loop {
        let stripped = path
            .strip_prefix("./")
            .or_else(|| path.strip_prefix('/'))
            .unwrap_or(path);
        if stripped == path {
            return path;
        }
        path = stripped;
    }
}

// ------------------------------------------------------------------------------------------ OWASP Benchmark

/// The four outcomes over a set of test cases.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Counts {
    pub true_positives: u32,
    pub false_negatives: u32,
    pub false_positives: u32,
    pub true_negatives: u32,
}

impl Counts {
    fn add(&mut self, real: bool, reported: bool) {
        match (real, reported) {
            (true, true) => self.true_positives += 1,
            (true, false) => self.false_negatives += 1,
            (false, true) => self.false_positives += 1,
            (false, false) => self.true_negatives += 1,
        }
    }

    /// Of the real vulnerabilities, the share reported: recall. `None` with no real case.
    #[must_use]
    pub(crate) fn true_positive_rate(&self) -> Option<f64> {
        ratio(
            self.true_positives,
            self.true_positives + self.false_negatives,
        )
    }

    /// Of the fake ones, the share reported anyway.
    #[must_use]
    pub(crate) fn false_positive_rate(&self) -> Option<f64> {
        ratio(
            self.false_positives,
            self.false_positives + self.true_negatives,
        )
    }

    /// Of what was reported, the share that was real. `None` when nothing was reported — undefined, not 0.
    #[must_use]
    pub(crate) fn precision(&self) -> Option<f64> {
        ratio(
            self.true_positives,
            self.true_positives + self.false_positives,
        )
    }

    /// OWASP Benchmark's score: TPR − FPR, in [−1, 1].
    #[must_use]
    pub(crate) fn score(&self) -> Option<f64> {
        Some(self.true_positive_rate()? - self.false_positive_rate()?)
    }
}

fn ratio(part: u32, whole: u32) -> Option<f64> {
    (whole > 0).then(|| f64::from(part) / f64::from(whole))
}

/// One category of the Benchmark.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Category {
    pub category: String,
    pub cwe: u32,
    pub counts: Counts,
}

/// A scan scored against the Benchmark.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BenchmarkScore {
    pub categories: Vec<Category>,
    /// Every case together.
    pub total: Counts,
    /// The scorecard's overall score: the **mean of the categories' scores**, so that the 504 SQL injection
    /// cases do not outweigh the 35 XPath ones.
    pub average_score: Option<f64>,
    pub findings: usize,
    /// Findings standing in a test case's file, whatever they claim.
    pub findings_in_test_cases: usize,
}

/// The test case a finding's file is, if it is one: `…/testcode/BenchmarkTest00001.java`.
fn test_case_of(file: &str) -> Option<&str> {
    let name = normalized(file)
        .strip_prefix("src/main/java/org/owasp/benchmark/testcode/")?
        .strip_suffix(".java")?;
    (name.starts_with("BenchmarkTest") && !name.contains('/')).then_some(name)
}

/// Scores `findings` against the Benchmark's `cases`.
#[must_use]
pub(crate) fn benchmark(cases: &[BenchmarkCase], findings: &[Finding]) -> BenchmarkScore {
    let mut claimed: BTreeMap<&str, BTreeSet<u32>> = BTreeMap::new();
    let mut in_cases = 0;
    for finding in findings {
        if let Some(case) = test_case_of(&finding.file) {
            in_cases += 1;
            claimed
                .entry(case)
                .or_default()
                .extend(finding.cwes.iter().copied());
        }
    }
    let mut categories: BTreeMap<(&str, u32), Counts> = BTreeMap::new();
    let mut total = Counts::default();
    for case in cases {
        let reported = claimed
            .get(case.name.as_str())
            .is_some_and(|cwes| cwe::reports(cwes, case.cwe));
        categories
            .entry((case.category.as_str(), case.cwe))
            .or_default()
            .add(case.real, reported);
        total.add(case.real, reported);
    }
    let categories: Vec<Category> = categories
        .into_iter()
        .map(|((category, cwe), counts)| Category {
            category: category.to_owned(),
            cwe,
            counts,
        })
        .collect();
    let scores: Vec<f64> = categories.iter().filter_map(|c| c.counts.score()).collect();
    let average_score = (!scores.is_empty()).then(|| {
        #[expect(clippy::cast_precision_loss)] // a handful of categories
        let count = scores.len() as f64;
        scores.iter().sum::<f64>() / count
    });
    BenchmarkScore {
        categories,
        total,
        average_score,
        findings: findings.len(),
        findings_in_test_cases: in_cases,
    }
}

// ------------------------------------------------------------------------------------------ curated truth

/// What became of one curated entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EntryOutcome {
    pub id: String,
    pub reference: String,
    pub detected: bool,
    /// The rules — or vulnerability identifiers — that found it.
    pub by: Vec<String>,
}

/// A scan scored against a curated truth, for one kind of entry.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CuratedScore {
    pub entries: Vec<EntryOutcome>,
    pub detected: u32,
    pub missed: u32,
    /// detected / (detected + missed).
    pub recall: Option<f64>,
    pub findings: usize,
    /// Findings matching no entry: **unclassified**, neither confirmed nor false.
    pub outside_truth: usize,
}

/// Whether a finding stands on one of an entry's locations — and, for source analysis, claims its weakness.
fn on(entry: &Entry, finding: &Finding) -> bool {
    let Ok(locations) = entry.locations() else {
        return false;
    };
    let placed = locations.iter().any(|location| {
        normalized(&location.file) == normalized(&finding.file)
            && (location.line - finding.line).abs() <= LINE_TOLERANCE
    });
    placed
        && match (entry.kind, entry.cwe) {
            (Kind::Sast, Some(expected)) => cwe::reports(&finding.cwes, expected),
            (Kind::Sast, None) => false,
            (Kind::Secrets | Kind::Dependencies, _) => true,
        }
}

/// The exact package and version, the name compared without case (npm and Maven names are not
/// case-sensitive in practice, and grype reports what the inventory spelled).
fn is(entry: &Entry, vulnerable: &Vulnerable) -> bool {
    entry
        .package
        .as_deref()
        .is_some_and(|package| package.eq_ignore_ascii_case(&vulnerable.package))
        && entry.version.as_deref() == Some(vulnerable.version.as_str())
}

fn curated_score<T>(
    entries: &[Entry],
    kind: Kind,
    found: &[T],
    matches: impl Fn(&Entry, &T) -> bool,
    name: impl Fn(&T) -> &str,
) -> CuratedScore {
    let mut outcomes = Vec::new();
    let mut matched = vec![false; found.len()];
    for entry in entries.iter().filter(|e| e.kind == kind) {
        let mut by = BTreeSet::new();
        for (index, item) in found.iter().enumerate() {
            if matches(entry, item) {
                matched[index] = true;
                by.insert(name(item).to_owned());
            }
        }
        outcomes.push(EntryOutcome {
            id: entry.id.clone(),
            reference: entry.reference.clone(),
            detected: !by.is_empty(),
            by: by.into_iter().collect(),
        });
    }
    let detected = u32::try_from(outcomes.iter().filter(|o| o.detected).count()).unwrap_or(0);
    let missed = u32::try_from(outcomes.len()).unwrap_or(0) - detected;
    CuratedScore {
        entries: outcomes,
        detected,
        missed,
        recall: ratio(detected, detected + missed),
        findings: found.len(),
        outside_truth: matched.iter().filter(|m| !**m).count(),
    }
}

/// Source analysis or secrets, scored against the entries of that kind.
#[must_use]
pub(crate) fn located(entries: &[Entry], kind: Kind, findings: &[Finding]) -> CuratedScore {
    curated_score(entries, kind, findings, on, |f| f.rule.as_str())
}

/// The matcher, scored against the dependency entries.
#[must_use]
pub(crate) fn dependencies(entries: &[Entry], vulnerable: &[Vulnerable]) -> CuratedScore {
    curated_score(entries, Kind::Dependencies, vulnerable, is, |v| {
        v.identifier.as_str()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn case(name: &str, category: &str, real: bool, cwe: u32) -> BenchmarkCase {
        BenchmarkCase {
            name: name.to_owned(),
            category: category.to_owned(),
            real,
            cwe,
        }
    }

    fn finding(file: &str, line: i32, cwes: &[u32]) -> Finding {
        Finding {
            file: file.to_owned(),
            line,
            cwes: cwes.iter().copied().collect(),
            rule: format!("rule-{line}"),
        }
    }

    const TESTCODE: &str = "src/main/java/org/owasp/benchmark/testcode/";

    #[test]
    fn a_benchmark_case_is_reported_by_its_weakness_in_its_own_file() {
        let cases = [
            case("BenchmarkTest00001", "sqli", true, 89),
            case("BenchmarkTest00002", "sqli", false, 89),
            case("BenchmarkTest00003", "sqli", true, 89),
            case("BenchmarkTest00004", "sqli", false, 89),
            case("BenchmarkTest00005", "hash", true, 328),
        ];
        let findings = [
            // TP, by an equivalent CWE, through a `./` prefix.
            finding(&format!("./{TESTCODE}BenchmarkTest00001.java"), 50, &[564]),
            // FP.
            finding(&format!("{TESTCODE}BenchmarkTest00002.java"), 50, &[89]),
            // Another weakness in a real case's file: not a report of it.
            finding(&format!("{TESTCODE}BenchmarkTest00003.java"), 50, &[79]),
            // 327 is not 328: the scorecard's rule.
            finding(&format!("{TESTCODE}BenchmarkTest00005.java"), 50, &[327]),
            // Outside every test case.
            finding(
                "src/main/java/org/owasp/benchmark/helpers/Utils.java",
                9,
                &[89],
            ),
            // Files that merely look like a case: below another directory, or below one named like a case.
            finding(&format!("{TESTCODE}sub/BenchmarkTest00004.java"), 9, &[89]),
            finding(
                &format!("{TESTCODE}BenchmarkTest00004/Helper.java"),
                9,
                &[89],
            ),
        ];
        let score = benchmark(&cases, &findings);
        let sqli = &score.categories[1];
        assert_eq!(sqli.category, "sqli");
        assert_eq!(
            sqli.counts,
            Counts {
                true_positives: 1,
                false_negatives: 1,
                false_positives: 1,
                true_negatives: 1,
            }
        );
        assert_eq!(score.categories[0].category, "hash");
        assert_eq!(score.categories[0].counts.false_negatives, 1);
        assert_eq!(score.total.true_positives, 1);
        assert_eq!(score.total.false_negatives, 2);
        assert_eq!(score.findings, 7);
        assert_eq!(score.findings_in_test_cases, 4);
    }

    #[test]
    fn the_rates_and_the_score_follow_the_scorecard() {
        let counts = Counts {
            true_positives: 3,
            false_negatives: 1,
            false_positives: 1,
            true_negatives: 4,
        };
        assert_eq!(counts.true_positive_rate(), Some(0.75));
        assert_eq!(counts.false_positive_rate(), Some(0.2));
        assert_eq!(counts.precision(), Some(0.75));
        let score = counts.score().expect("defined");
        assert!((score - 0.55).abs() < 1e-12);
    }

    #[test]
    fn a_rate_over_nothing_is_undefined_not_zero() {
        let nothing = Counts {
            true_positives: 0,
            false_negatives: 2,
            false_positives: 0,
            true_negatives: 0,
        };
        assert_eq!(nothing.precision(), None);
        assert_eq!(nothing.false_positive_rate(), None);
        assert_eq!(nothing.score(), None);
        assert_eq!(nothing.true_positive_rate(), Some(0.0));
    }

    #[test]
    fn the_overall_score_is_the_mean_of_the_categories() {
        let cases = [
            case("BenchmarkTest00001", "sqli", true, 89),
            case("BenchmarkTest00002", "sqli", false, 89),
            case("BenchmarkTest00003", "xss", true, 79),
            case("BenchmarkTest00004", "xss", false, 79),
            case("BenchmarkTest00005", "xss", false, 79),
            case("BenchmarkTest00006", "xss", false, 79),
        ];
        // sqli: 1 − 0 = 1; xss: 0 − 1/3.
        let findings = [
            finding(&format!("{TESTCODE}BenchmarkTest00001.java"), 1, &[89]),
            finding(&format!("{TESTCODE}BenchmarkTest00004.java"), 1, &[79]),
        ];
        let score = benchmark(&cases, &findings);
        let average = score.average_score.expect("defined");
        assert!(
            (average - (1.0 - 1.0 / 3.0) / 2.0).abs() < 1e-12,
            "{average}"
        );
        assert_eq!(benchmark(&[], &findings).average_score, None);
    }

    fn entry(id: &str, kind: Kind, cwe: Option<u32>, locations: &[&str]) -> Entry {
        Entry {
            id: id.to_owned(),
            kind,
            reference: format!("{id}Challenge"),
            cwe,
            locations: locations.iter().map(|l| (*l).to_owned()).collect(),
            package: None,
            version: None,
        }
    }

    #[test]
    fn a_curated_flaw_is_detected_on_its_line_within_the_tolerance_and_by_its_weakness() {
        let entries = [
            entry("sqli", Kind::Sast, Some(89), &["routes/login.ts:34"]),
            entry(
                "redirect",
                Kind::Sast,
                Some(601),
                &["lib/a.ts:136", "routes/redirect.ts:18"],
            ),
            entry("xss", Kind::Sast, Some(79), &["app/x.ts:100"]),
            entry("key", Kind::Secrets, None, &["lib/insecurity.ts:21"]),
        ];
        let findings = [
            finding("routes/login.ts", 34 + LINE_TOLERANCE, &[89]),
            finding("./routes/redirect.ts", 18 - LINE_TOLERANCE, &[601]),
            // Too far, and the wrong weakness on the line.
            finding("app/x.ts", 100 + LINE_TOLERANCE + 1, &[79]),
            finding("app/x.ts", 100, &[1333]),
            // Elsewhere.
            finding("routes/other.ts", 34, &[89]),
        ];
        let score = located(&entries, Kind::Sast, &findings);
        assert_eq!(
            score
                .entries
                .iter()
                .map(|e| (e.id.as_str(), e.detected))
                .collect::<Vec<_>>(),
            vec![("sqli", true), ("redirect", true), ("xss", false)]
        );
        assert_eq!(
            score.entries[0].by,
            vec![format!("rule-{}", 34 + LINE_TOLERANCE)]
        );
        assert_eq!((score.detected, score.missed), (2, 1));
        assert_eq!(score.recall, Some(2.0 / 3.0));
        assert_eq!(score.findings, 5);
        assert_eq!(score.outside_truth, 3);
    }

    #[test]
    fn a_secret_is_matched_by_place_alone() {
        let entries = [entry("key", Kind::Secrets, None, &["lib/insecurity.ts:21"])];
        let found = [Finding {
            file: "lib/insecurity.ts".to_owned(),
            line: 21,
            cwes: BTreeSet::new(),
            rule: "private-key".to_owned(),
        }];
        let score = located(&entries, Kind::Secrets, &found);
        assert_eq!(
            (score.detected, score.missed, score.outside_truth),
            (1, 0, 0)
        );
        // A SAST entry is never matched by place alone.
        let sast = [entry(
            "sqli",
            Kind::Sast,
            Some(89),
            &["lib/insecurity.ts:21"],
        )];
        assert_eq!(located(&sast, Kind::Sast, &found).detected, 0);
    }

    #[test]
    fn a_vulnerable_dependency_is_matched_by_its_exact_version() {
        let mut sanitize = entry("sanitize", Kind::Dependencies, None, &[]);
        sanitize.package = Some("sanitize-html".to_owned());
        sanitize.version = Some("1.4.2".to_owned());
        let mut jwt = entry("jwt", Kind::Dependencies, None, &[]);
        jwt.package = Some("express-jwt".to_owned());
        jwt.version = Some("0.1.3".to_owned());
        let vulnerable = |package: &str, version: &str, id: &str| Vulnerable {
            package: package.to_owned(),
            version: version.to_owned(),
            identifier: id.to_owned(),
        };
        let found = [
            vulnerable("Sanitize-HTML", "1.4.2", "GHSA-1"),
            vulnerable("sanitize-html", "1.4.2", "GHSA-2"),
            vulnerable("express-jwt", "0.1.4", "GHSA-3"),
            vulnerable("lodash", "2.4.2", "GHSA-4"),
        ];
        let score = dependencies(&[sanitize, jwt], &found);
        assert_eq!(score.entries[0].by, vec!["GHSA-1", "GHSA-2"]);
        assert!(!score.entries[1].detected);
        assert_eq!(
            (score.detected, score.missed, score.outside_truth),
            (1, 1, 2)
        );
    }

    #[test]
    fn entries_of_another_kind_are_not_scored() {
        let entries = [
            entry("key", Kind::Secrets, None, &["a:1"]),
            entry("sqli", Kind::Sast, Some(89), &["a:1"]),
        ];
        let score = located(&entries, Kind::Secrets, &[]);
        assert_eq!(score.entries.len(), 1);
        assert_eq!(score.recall, Some(0.0));
        assert_eq!(located(&[], Kind::Sast, &[]).recall, None);
    }

    #[test]
    fn a_path_is_compared_without_its_leading_dots_and_slashes() {
        assert_eq!(normalized("./a/b"), "a/b");
        assert_eq!(normalized("/./a/b"), "a/b");
        assert_eq!(normalized("a/./b"), "a/./b");
        assert_eq!(normalized(""), "");
    }
}
