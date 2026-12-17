//! The OWASP category a Semgrep rule declares about itself, read from its own words — Java's `OwaspTag`
//! and `OwaspCwe`.
//!
//! **Only the 2021 edition places**: `A01:2017` is Injection and `A01:2021` Broken Access Control, so a
//! pattern reading `A\d\d` would file injections under access control. A rule tagged with another edition
//! alone places nothing — and is counted, with its reason, rather than forgotten. A rule declaring no 2021
//! category is placed by the CWEs it declares, through the standard's own "List of Mapped CWEs".
//!
//! **A scan of the `owasp:` and `cwe:` blocks, not a YAML parse**: a category quoted in a rule's message is
//! no declaration, and a parser refusing one malformed file of somebody else's corpus would take the whole
//! set with it. Java's regular expressions are read as the JDK reads them: `\s` and `\b` ASCII, `.` and the
//! line anchors stopping at `\r` as well as `\n`.

use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

// The patterns are constants; a failure to compile is a defect of this file, caught by its tests — read
// as a pattern that matches nothing rather than a panic in a request.
fn pattern(source: &str) -> Option<Regex> {
    Regex::new(source).ok()
}

static CATEGORY_2021: LazyLock<Option<Regex>> =
    LazyLock::new(|| pattern(r"(?-u:\b)(A0[1-9]|A10):2021(?-u:\b)"));
static CATEGORY_2025: LazyLock<Option<Regex>> =
    LazyLock::new(|| pattern(r"(?-u:\b)A(0[1-9]|10):2025(?-u:\b)"));
static CATEGORY_2017: LazyLock<Option<Regex>> =
    LazyLock::new(|| pattern(r"(?-u:\b)A(0?[1-9]|10):2017(?-u:\b)"));
/// `(?m)^(\s*)-?\s*owasp\s*:(.*)$` — `R` makes `^`, `$` and `.` stop at `\r` too, as Java's do.
static OWASP_KEY: LazyLock<Option<Regex>> = LazyLock::new(|| {
    pattern(r"(?mR)^([ \t\n\x0B\x0C\r]*)-?[ \t\n\x0B\x0C\r]*owasp[ \t\n\x0B\x0C\r]*:(.*)$")
});
static CWE_KEY: LazyLock<Option<Regex>> = LazyLock::new(|| {
    pattern(r"(?mR)^([ \t\n\x0B\x0C\r]*)-?[ \t\n\x0B\x0C\r]*cwe[ \t\n\x0B\x0C\r]*:(.*)$")
});
/// `\bCWE-(\d+)\b`, case-insensitive in ASCII only, as Java's `CASE_INSENSITIVE` is.
static CWE: LazyLock<Option<Regex>> =
    LazyLock::new(|| pattern(r"(?-u:\b)(?i-u:cwe)-([0-9]+)(?-u:\b)"));
/// An OWASP ASVS requirement identifier (`V1.2.4`…`V17.9.9`), case-insensitive on the leading `V`.
static ASVS_REQ: LazyLock<Option<Regex>> =
    LazyLock::new(|| pattern(r"(?-u:\b)(?i-u:v)([1-9][0-9]?\.[0-9]+\.[0-9]+)(?-u:\b)"));

fn finds(regex: &LazyLock<Option<Regex>>, text: &str) -> bool {
    regex.as_ref().is_some_and(|r| r.is_match(text))
}

/// The first group of every match, in order.
fn groups<'t>(regex: &LazyLock<Option<Regex>>, text: &'t str) -> Vec<&'t str> {
    regex.as_ref().map_or_else(Vec::new, |r| {
        r.captures_iter(text)
            .filter_map(|c| c.get(1).map(|m| m.as_str()))
            .collect()
    })
}

/// Unique in first-seen order — Java's `LinkedHashSet`.
fn push_unique(into: &mut Vec<String>, value: &str) {
    if !into.iter().any(|v| v == value) {
        into.push(value.to_owned());
    }
}

/// The categories one rule file declares, in the order it names them.
#[must_use]
pub fn declared_in(yaml: &str) -> Vec<String> {
    let mut found = Vec::new();
    for category in groups(&CATEGORY_2021, &declarations(yaml, &OWASP_KEY)) {
        push_unique(&mut found, category);
    }
    found
}

/// The categories one rule file places its findings in: those it declares, or — when it declares no 2021
/// category — those its CWEs map to. The same precedence as a finding's.
#[must_use]
pub fn placed_in(yaml: &str) -> Vec<String> {
    let declared = declared_in(yaml);
    if declared.is_empty() {
        categories_in(&declarations(yaml, &CWE_KEY))
    } else {
        declared
    }
}

pub use vectispire_contracts::owasp_tag::Untagged;

/// Why a rule file places nothing — `None` for one declaring a 2021 category. The 2025 edition is named
/// before the 2017 one: a file carrying both was written against the newer.
#[must_use]
pub fn untagged_reason_of(yaml: &str) -> Option<Untagged> {
    let declared = declarations(yaml, &OWASP_KEY);
    if finds(&CATEGORY_2021, &declared) {
        None
    } else if finds(&CATEGORY_2025, &declared) {
        Some(Untagged::Only2025Edition)
    } else if finds(&CATEGORY_2017, &declared) {
        Some(Untagged::Only2017Edition)
    } else {
        Some(Untagged::NotDeclared)
    }
}

pub use vectispire_contracts::owasp_tag::UntaggedCount;

pub use vectispire_contracts::owasp_tag::OwaspTagging;

/// [`OwaspTagging`] over the contents of the rule files.
#[must_use]
pub fn tally<'a>(rule_files: impl IntoIterator<Item = &'a str>) -> OwaspTagging {
    let mut untagged: BTreeMap<Untagged, i64> = BTreeMap::new();
    let (mut files, mut tagged, mut by_cwe) = (0, 0, 0);
    for content in rule_files {
        files += 1;
        match untagged_reason_of(content) {
            None => tagged += 1,
            Some(_) if !placed_in(content).is_empty() => by_cwe += 1,
            Some(reason) => *untagged.entry(reason).or_default() += 1,
        }
    }
    OwaspTagging {
        rule_files: files,
        tagged,
        by_cwe,
        untagged: untagged
            .into_iter()
            .map(|(reason, rule_files)| UntaggedCount { reason, rule_files })
            .collect(),
    }
}

/// The single category of a scanner's finding, when it declared a usable 2021 value: the first.
#[must_use]
pub fn category_of_declaration(declaration: &str) -> Option<String> {
    groups(&CATEGORY_2021, declaration)
        .first()
        .map(|c| (*c).to_owned())
}

/// `Character.isWhitespace` for the leading run Java's `stripLeading` removes.
fn leading_units(line: &str) -> usize {
    line.chars()
        .take_while(|c| vectispire_kernel::text::is_java_whitespace(*c))
        .map(char::len_utf16)
        .sum()
}

/// Everything the file's keys of this name hold, inline and indented under them.
fn declarations(yaml: &str, key: &LazyLock<Option<Regex>>) -> String {
    let mut declared = String::new();
    if vectispire_kernel::text::java_strip(yaml).is_empty() {
        return declared;
    }
    let Some(key) = key.as_ref() else {
        return declared;
    };
    for found in key.captures_iter(yaml) {
        let (Some(whole), Some(indent), Some(inline)) = (found.get(0), found.get(1), found.get(2))
        else {
            continue;
        };
        declared.push_str(inline.as_str());
        declared.push('\n');
        let indent: usize = indent.as_str().chars().map(char::len_utf16).sum();
        declared.push_str(&block(&yaml[whole.end()..], indent));
    }
    declared
}

/// What is indented under the key, up to the next line that is not; a blank line does not end it.
fn block(rest: &str, indent: usize) -> String {
    let mut inside = String::new();
    for line in rest.split('\n') {
        if line
            .chars()
            .all(vectispire_kernel::text::is_java_whitespace)
        {
            continue;
        }
        if leading_units(line) <= indent {
            break;
        }
        inside.push_str(line);
        inside.push('\n');
    }
    inside
}

/// What the installed code-analysis rules declare — the bundled rule and the active set's files — read
/// from the rules, not from the findings: a category must not drop out of the grid the day its last
/// finding is fixed. Java's `RuleCoverageService.declaredOwaspCategories`, `…ByLanguage` and `owaspTagging`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Installed {
    /// Every category a rule places findings in.
    pub declared: std::collections::BTreeSet<String>,
    /// The same, by the language each rule file is written for; a file whose directory names no language
    /// reaches none.
    pub by_language: BTreeMap<crate::rules::Language, std::collections::BTreeSet<String>>,
    pub tagging: OwaspTagging,
}

/// [`Installed`] over the bundled rule and the active set's files.
#[must_use]
pub fn installed(active: &[crate::rules::StoredFile]) -> Installed {
    let bundled = crate::rules::BUNDLED
        .iter()
        .filter(|path| path.starts_with("semgrep/"))
        .map(|path| ((*path).to_owned(), crate::rules::BUNDLED_SEMGREP));
    let uploaded = active
        .iter()
        .map(|file| (file.rule_tree_path(), file.content.as_deref().unwrap_or("")));
    let files: Vec<(String, &str)> = bundled.chain(uploaded).collect();
    let mut installed = Installed {
        tagging: tally(files.iter().map(|(_, content)| *content)),
        ..Installed::default()
    };
    for (path, content) in &files {
        let placed = placed_in(content);
        installed.declared.extend(placed.iter().cloned());
        if let Some(language) = crate::rules::language_of(path) {
            installed
                .by_language
                .entry(language)
                .or_default()
                .extend(placed);
        }
    }
    installed
}

// ------------------------------------------------------------------------------------------- CWE

/// The ten "List of Mapped CWEs" of the OWASP Top 10 2021 (`github.com/OWASP/Top10` at `3a31f353`).
/// CWE-259 is listed under A02 and A07 by the standard; it is A07's, as Java decides — a finding counted
/// in two categories would inflate the only number the grid carries.
const MAPPED: [(&str, &[u32]); 10] = [
    (
        "A01",
        &[
            22, 23, 35, 59, 200, 201, 219, 264, 275, 276, 284, 285, 352, 359, 377, 402, 425, 441,
            497, 538, 540, 548, 552, 566, 601, 639, 651, 668, 706, 862, 863, 913, 922, 1275,
        ],
    ),
    (
        "A02",
        &[
            261, 296, 310, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 335, 336,
            337, 338, 340, 347, 523, 720, 757, 759, 760, 780, 818, 916,
        ],
    ),
    (
        "A03",
        &[
            20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 100,
            113, 116, 138, 184, 470, 471, 564, 610, 643, 644, 652, 917,
        ],
    ),
    (
        "A04",
        &[
            73, 183, 209, 213, 235, 256, 257, 266, 269, 280, 311, 312, 313, 316, 419, 430, 434,
            444, 451, 472, 501, 522, 525, 539, 579, 598, 602, 642, 646, 650, 653, 656, 657, 799,
            807, 840, 841, 927, 1021, 1173,
        ],
    ),
    (
        "A05",
        &[
            2, 11, 13, 15, 16, 260, 315, 520, 526, 537, 541, 547, 611, 614, 756, 776, 942, 1004,
            1032, 1174,
        ],
    ),
    ("A06", &[937, 1035, 1104]),
    (
        "A07",
        &[
            255, 259, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307, 346, 384, 521, 613,
            620, 640, 798, 940, 1216,
        ],
    ),
    ("A08", &[345, 353, 426, 494, 502, 565, 784, 829, 830, 915]),
    ("A09", &[117, 223, 532, 778]),
    ("A10", &[918]),
];

/// The 2021 category of one CWE number.
#[must_use]
pub fn category_of_cwe(cwe: u32) -> Option<&'static str> {
    MAPPED
        .iter()
        .find(|(_, cwes)| cwes.contains(&cwe))
        .map(|(category, _)| *category)
}

/// `Integer.parseInt` of the digits: a number past `int` maps to nothing.
fn number(digits: &str) -> Option<u32> {
    digits
        .parse::<i32>()
        .ok()
        .and_then(|n| u32::try_from(n).ok())
}

/// The category of the first CWE of a declaration that maps to one — one finding, one category.
#[must_use]
pub fn category_of_cwe_declaration(declaration: &str) -> Option<&'static str> {
    groups(&CWE, declaration)
        .into_iter()
        .find_map(|digits| number(digits).and_then(category_of_cwe))
}

/// Every category the CWEs of a text map to, in the order they appear.
fn categories_in(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for digits in groups(&CWE, text) {
        if let Some(category) = number(digits).and_then(category_of_cwe) {
            push_unique(&mut found, category);
        }
    }
    found
}

/// All distinct CWE numbers mentioned in `text` (`CWE-89`, `cwe-79`, …), sorted ascending.
#[must_use]
pub fn extract_cwes(text: &str) -> BTreeSet<u32> {
    groups(&CWE, text)
        .into_iter()
        .filter_map(number)
        .filter(|&n| n > 0)
        .collect()
}

/// All distinct OWASP ASVS requirement identifiers mentioned in `text` (`V1.2.4`, `asvs-v8.2.1`, …),
/// normalised to uppercase `V<chapter>.<section>.<req>`.
#[must_use]
pub fn extract_asvs_refs(text: &str) -> BTreeSet<String> {
    groups(&ASVS_REQ, text)
        .into_iter()
        .map(|rest| format!("V{rest}"))
        .collect()
}

/// Formats sorted CWE numbers as a canonical comma-separated string (`CWE-22,CWE-89`) fitting in `max_len`
/// bytes without cutting inside a token. Returns `None` when empty.
#[must_use]
pub fn format_cwes(cwes: &BTreeSet<u32>, max_len: usize) -> Option<String> {
    join_bounded(cwes.iter().map(|n| format!("CWE-{n}")), max_len)
}

/// Formats sorted ASVS requirement identifiers (`V1.2.4,V5.3.2`) fitting in `max_len` bytes without
/// cutting inside a token. Returns `None` when empty.
#[must_use]
pub fn format_asvs_refs(refs: &BTreeSet<String>, max_len: usize) -> Option<String> {
    join_bounded(refs.iter().cloned(), max_len)
}

/// Parses a stored `cwes` column (`CWE-22,CWE-89`) back into sorted CWE numbers.
#[must_use]
pub fn parse_cwes(stored: Option<&str>) -> BTreeSet<u32> {
    stored.map_or_else(BTreeSet::new, extract_cwes)
}

/// Parses a stored `asvs_refs` column (`V1.2.4,V5.3.2`) back into sorted ASVS identifiers.
#[must_use]
pub fn parse_asvs_refs(stored: Option<&str>) -> BTreeSet<String> {
    stored.map_or_else(BTreeSet::new, extract_asvs_refs)
}

fn join_bounded(tokens: impl IntoIterator<Item = String>, max_len: usize) -> Option<String> {
    let mut out = String::new();
    for token in tokens {
        let extra = if out.is_empty() {
            token.len()
        } else {
            1 + token.len()
        };
        if out.len() + extra > max_len {
            break;
        }
        if !out.is_empty() {
            out.push(',');
        }
        out.push_str(&token);
    }
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The contracts write the empty tally out by hand, since they cannot call this crate: it must stay what
    /// `tally` answers over no rule file.
    #[test]
    fn the_default_tagging_is_the_tally_of_no_rule_file() {
        assert_eq!(OwaspTagging::default(), tally(std::iter::empty()));
    }

    #[test]
    fn every_pattern_compiles() {
        for regex in [
            &CATEGORY_2021,
            &CATEGORY_2025,
            &CATEGORY_2017,
            &OWASP_KEY,
            &CWE_KEY,
            &CWE,
        ] {
            assert!(regex.is_some());
        }
    }

    #[test]
    fn each_list_has_the_count_its_page_states_and_no_cwe_is_in_two() {
        let counts: Vec<usize> = MAPPED.iter().map(|(_, cwes)| cwes.len()).collect();
        // A02's page counts 29 (CWE-259 is A07's), A07's 22.
        assert_eq!(counts, [34, 29, 33, 40, 20, 3, 22, 10, 4, 1]);
        let mut all: Vec<u32> = MAPPED.iter().flat_map(|(_, c)| c.iter().copied()).collect();
        let before = all.len();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), before);
    }

    #[test]
    fn the_2017_letters_never_place_and_prose_is_no_declaration() {
        let yaml = "rules:\n  - id: x\n    message: see A03:2021\n    metadata:\n      owasp:\n        - A01:2017 - Injection\n";
        assert!(declared_in(yaml).is_empty());
        assert_eq!(untagged_reason_of(yaml), Some(Untagged::Only2017Edition));
    }

    #[test]
    fn the_curated_owasp_pack_covers_all_ten_categories_across_all_four_stacks() {
        use crate::rule_catalogue::{Filters, rules};
        use crate::rule_set::{Coverage, CoverageExt, CoverageState};
        use crate::rules::{Language, StoredFile};
        use std::collections::BTreeSet;

        let files = [
            (
                "java/owasp-java-2021.yaml",
                include_str!("../../../rules/owasp-pack/java/owasp-java-2021.yaml"),
                Language::Java,
            ),
            (
                "csharp/owasp-csharp-2021.yaml",
                include_str!("../../../rules/owasp-pack/csharp/owasp-csharp-2021.yaml"),
                Language::Csharp,
            ),
            (
                "python/owasp-python-2021.yaml",
                include_str!("../../../rules/owasp-pack/python/owasp-python-2021.yaml"),
                Language::Python,
            ),
            (
                "rust/owasp-rust-2021.yaml",
                include_str!("../../../rules/owasp-pack/rust/owasp-rust-2021.yaml"),
                Language::Rust,
            ),
        ];
        let extra_files = [
            (
                "java/owasp-java-spring-properties-2021.yaml",
                include_str!(
                    "../../../rules/owasp-pack/java/owasp-java-spring-properties-2021.yaml"
                ),
            ),
            (
                "yaml/owasp-spring-config-2021.yaml",
                include_str!("../../../rules/owasp-pack/yaml/owasp-spring-config-2021.yaml"),
            ),
        ];

        let mut ids = BTreeSet::new();
        let mut stored = Vec::with_capacity(files.len() + extra_files.len());
        let default_filters = Filters::default();

        for (index, (origin, content)) in files
            .iter()
            .map(|(o, c, _)| (*o, *c))
            .chain(extra_files.iter().copied())
            .enumerate()
        {
            let parsed = rules::rules_of(content).expect("valid rules list layout");
            assert!(!parsed.is_empty(), "{origin} must declare rules");
            for rule in parsed {
                assert!(ids.insert(rule.id.clone()), "duplicate rule id {}", rule.id);
                assert!(
                    default_filters.keeps(&rule),
                    "pack rule {} must not be dropped by default audit/confidence filters",
                    rule.id
                );
            }
            stored.push(StoredFile {
                path: format!("rule-{:04}.yaml", index + 1),
                original_name: Some(origin.to_owned()),
                content: Some(content.to_owned()),
            });
        }

        let installed = installed(&stored);
        assert!(
            installed.tagging.untagged.is_empty(),
            "{:?}",
            installed.tagging
        );
        assert_eq!(installed.tagging.tagged, 7); // 1 bundled + 6 pack files

        let expected: BTreeSet<String> = (1..=10).map(|n| format!("A{n:02}")).collect();
        for (_, _, language) in files {
            assert_eq!(
                installed.by_language.get(&language),
                Some(&expected),
                "missing OWASP 2021 categories for {language:?}"
            );
        }
        assert_eq!(
            installed.by_language.get(&Language::Yaml),
            Some(&BTreeSet::from([
                "A01".to_owned(),
                "A05".to_owned(),
                "A09".to_owned()
            ]))
        );

        let coverage = Coverage::assess(
            &stored,
            &[
                "pkg:maven/org.springframework/spring-web".to_owned(),
                "pkg:nuget/Microsoft.AspNetCore.App".to_owned(),
                "pkg:pypi/django".to_owned(),
                "pkg:cargo/axum".to_owned(),
            ],
        );
        assert_eq!(coverage.state, CoverageState::Covered);
        assert!(coverage.uncovered.is_empty());
    }
}
