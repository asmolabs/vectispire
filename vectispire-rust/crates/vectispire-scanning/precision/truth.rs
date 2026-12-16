//! What a benchmark says is there — the ground truth a scan is scored against.
//!
//! Two kinds. **OWASP Benchmark ships its own**: `expectedresults-1.2.csv`, one line per test case, its CWE
//! and whether the case is a real vulnerability — negatives included, which is what makes false positives
//! countable there and nowhere else. **Juice Shop and WebGoat do not**: their truth is a file committed beside
//! this tool (`vectispire-rust/precision/truth/`), short, each entry citing where in the project it comes from,
//! and saying what it does not cover.

use serde::{Deserialize, Serialize};

/// One line of OWASP Benchmark's expected results.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BenchmarkCase {
    /// `BenchmarkTest00001`: the test case's class, and its file's stem.
    pub name: String,
    /// `sqli`, `xss`…: the Benchmark's category.
    pub category: String,
    /// Whether the case is a true vulnerability; `false` is a case built to look like one.
    pub real: bool,
    pub cwe: u32,
}

/// Reads `expectedresults-*.csv`: `# comment` lines skipped, every other line exactly
/// `name,category,true|false,cwe`.
///
/// # Errors
/// The first line that is not one, by its number — a truth file read halfway would score against a part of
/// the benchmark and say nothing about which.
pub(crate) fn benchmark_cases(csv: &str) -> Result<Vec<BenchmarkCase>, String> {
    let mut cases = Vec::new();
    for (index, line) in csv.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let refused = || format!("expected results, line {}: \"{line}\"", index + 1);
        let fields: Vec<&str> = line.split(',').map(str::trim).collect();
        let [name, category, real, cwe] = fields.as_slice() else {
            return Err(refused());
        };
        if !name.starts_with("BenchmarkTest") || category.is_empty() {
            return Err(refused());
        }
        let real = match *real {
            "true" => true,
            "false" => false,
            _ => return Err(refused()),
        };
        cases.push(BenchmarkCase {
            name: (*name).to_owned(),
            category: (*category).to_owned(),
            real,
            cwe: cwe.parse().map_err(|_| refused())?,
        });
    }
    if cases.is_empty() {
        return Err("the expected results hold no test case".to_owned());
    }
    Ok(cases)
}

/// Which step of a scan a curated entry is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Kind {
    /// Source analysis: semgrep.
    Sast,
    /// Hard-coded secrets: gitleaks.
    Secrets,
    /// A vulnerable dependency: syft's inventory matched by grype.
    Dependencies,
}

/// A curated ground truth: a project's flaws as the project itself documents them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Curated {
    /// Where the entries come from, in words a reader can follow back.
    pub sources: Vec<String>,
    /// What the file covers — and, as important, what it leaves out.
    pub covers: String,
    pub does_not_cover: String,
    pub entries: Vec<Entry>,
}

/// One known flaw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Entry {
    /// Stable and short: `sqli-login`.
    pub id: String,
    pub kind: Kind,
    /// What the project calls it: a challenge key, a lesson.
    pub reference: String,
    /// For `sast`: the weakness a finding must report, through [`crate::cwe::reports`].
    #[serde(default)]
    pub cwe: Option<u32>,
    /// For `sast` and `secrets`: `path/from/the/root:line`, any one of which a finding may stand on. Several
    /// when the flaw is a source and a sink in two places.
    #[serde(default)]
    pub locations: Vec<String>,
    /// For `dependencies`: the package and the exact version the project pins.
    #[serde(default)]
    pub package: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
}

/// A location of an entry, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Location {
    pub file: String,
    pub line: i32,
}

impl Entry {
    /// The entry's locations, read.
    ///
    /// # Errors
    /// One that is not `path:line`.
    pub(crate) fn locations(&self) -> Result<Vec<Location>, String> {
        self.locations
            .iter()
            .map(|location| {
                location
                    .rsplit_once(':')
                    .and_then(|(file, line)| {
                        let line = line.parse::<i32>().ok().filter(|line| *line > 0)?;
                        (!file.is_empty()).then(|| Location {
                            file: file.to_owned(),
                            line,
                        })
                    })
                    .ok_or_else(|| format!("{}: \"{location}\" is not path:line", self.id))
            })
            .collect()
    }
}

impl Curated {
    /// Reads and checks a curated truth: every entry carries what its kind is matched on, and no id twice.
    ///
    /// # Errors
    /// Why the file cannot be scored against.
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let curated: Self =
            serde_json::from_str(text).map_err(|e| format!("the ground truth: {e}"))?;
        if curated.entries.is_empty() || curated.sources.is_empty() {
            return Err("the ground truth names no entry or no source".to_owned());
        }
        let mut ids = std::collections::BTreeSet::new();
        for entry in &curated.entries {
            if !ids.insert(entry.id.as_str()) {
                return Err(format!("{}: listed twice", entry.id));
            }
            let located = !entry.locations()?.is_empty();
            let complete = match entry.kind {
                Kind::Sast => located && entry.cwe.is_some(),
                Kind::Secrets => located,
                Kind::Dependencies => entry.package.is_some() && entry.version.is_some(),
            };
            if !complete {
                return Err(format!(
                    "{}: a {:?} entry needs {}",
                    entry.id,
                    entry.kind,
                    match entry.kind {
                        Kind::Sast => "locations and a cwe",
                        Kind::Secrets => "locations",
                        Kind::Dependencies => "a package and a version",
                    }
                ));
            }
        }
        Ok(curated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_expected_results_are_read_case_by_case() {
        let cases = benchmark_cases(
            "# test name, category, real vulnerability, cwe, Benchmark version: 1.2\nBenchmarkTest00001,pathtraver,true,22\n\nBenchmarkTest00002, hash ,false, 328\n",
        )
        .expect("read");
        assert_eq!(
            cases,
            vec![
                BenchmarkCase {
                    name: "BenchmarkTest00001".to_owned(),
                    category: "pathtraver".to_owned(),
                    real: true,
                    cwe: 22,
                },
                BenchmarkCase {
                    name: "BenchmarkTest00002".to_owned(),
                    category: "hash".to_owned(),
                    real: false,
                    cwe: 328,
                },
            ]
        );
    }

    #[test]
    fn a_line_that_is_not_a_case_refuses_the_whole_file() {
        for bad in [
            "BenchmarkTest00001,pathtraver,true\n",
            "BenchmarkTest00001,pathtraver,yes,22\n",
            "BenchmarkTest00001,pathtraver,true,CWE-22\n",
            "Other00001,pathtraver,true,22\n",
            "BenchmarkTest00001,,true,22\n",
            "BenchmarkTest00001,pathtraver,true,22,extra\n",
        ] {
            assert!(benchmark_cases(bad).is_err(), "{bad}");
        }
        assert!(benchmark_cases("# only a comment\n").is_err());
    }

    fn curated(entries: &str) -> Result<Curated, String> {
        Curated::parse(&format!(
            r#"{{"sources":["x"],"covers":"c","doesNotCover":"d","entries":[{entries}]}}"#
        ))
    }

    #[test]
    fn a_curated_entry_carries_what_its_kind_is_matched_on() {
        assert!(
            curated(r#"{"id":"a","kind":"sast","reference":"r","cwe":89,"locations":["a.ts:3"]}"#)
                .is_ok()
        );
        assert!(
            curated(r#"{"id":"a","kind":"sast","reference":"r","locations":["a.ts:3"]}"#).is_err()
        );
        assert!(curated(r#"{"id":"a","kind":"sast","reference":"r","cwe":89}"#).is_err());
        assert!(
            curated(r#"{"id":"a","kind":"secrets","reference":"r","locations":["a.ts:3"]}"#)
                .is_ok()
        );
        assert!(curated(r#"{"id":"a","kind":"secrets","reference":"r"}"#).is_err());
        assert!(
            curated(
                r#"{"id":"a","kind":"dependencies","reference":"r","package":"p","version":"1"}"#
            )
            .is_ok()
        );
        assert!(
            curated(r#"{"id":"a","kind":"dependencies","reference":"r","package":"p"}"#).is_err()
        );
    }

    #[test]
    fn a_curated_file_refuses_duplicates_bad_locations_unknown_fields_and_emptiness() {
        let entry = r#"{"id":"a","kind":"secrets","reference":"r","locations":["a.ts:3"]}"#;
        assert!(curated(&format!("{entry},{entry}")).is_err());
        assert!(
            curated(r#"{"id":"a","kind":"secrets","reference":"r","locations":["a.ts"]}"#).is_err()
        );
        assert!(
            curated(r#"{"id":"a","kind":"secrets","reference":"r","locations":["a.ts:0"]}"#)
                .is_err()
        );
        assert!(
            curated(r#"{"id":"a","kind":"secrets","reference":"r","locations":[":3"]}"#).is_err()
        );
        assert!(
            curated(
                r#"{"id":"a","kind":"secrets","reference":"r","locations":["a.ts:3"],"cve":"x"}"#
            )
            .is_err()
        );
        assert!(curated("").is_err());
        assert!(
            Curated::parse(&format!(
                r#"{{"sources":[],"covers":"c","doesNotCover":"d","entries":[{entry}]}}"#
            ))
            .is_err()
        );
    }

    #[test]
    fn a_location_keeps_a_colon_in_its_path() {
        let entry = Entry {
            id: "a".to_owned(),
            kind: Kind::Secrets,
            reference: "r".to_owned(),
            cwe: None,
            locations: vec!["c:/x.ts:12".to_owned()],
            package: None,
            version: None,
        };
        assert_eq!(
            entry.locations().expect("read"),
            vec![Location {
                file: "c:/x.ts".to_owned(),
                line: 12
            }]
        );
    }
}
