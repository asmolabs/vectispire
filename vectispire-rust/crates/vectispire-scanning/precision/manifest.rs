//! What is measured, pinned: `vectispire-rust/precision/benchmarks.json`.
//!
//! **Every source is a URL and a full commit**, fetched and then checked to be that commit: a branch or a tag
//! moves, and a report that cannot say which tree it scored is a number about nothing in particular.

use crate::truth::Kind;
use serde::Deserialize;

/// The whole manifest.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Manifest {
    /// The rule catalogue an operator imports (lot I §1's filters applied): the configuration source analysis
    /// is measured in besides the bundled rules.
    pub catalogue: Pinned,
    pub benchmarks: Vec<Benchmark>,
}

/// A repository at a commit.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Pinned {
    pub url: String,
    pub commit: String,
}

/// One project with known flaws.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Benchmark {
    /// `owasp-benchmark`: names the work directory and the report's section.
    pub id: String,
    pub name: String,
    /// The release the commit is, said for a reader: `v20.5.0`.
    pub release: String,
    pub url: String,
    pub commit: String,
    pub truth: Truth,
    /// The catalogue's languages an operator scanning this project would import.
    pub languages: Vec<String>,
    /// The steps scored, each against the truth's entries of that kind.
    pub measured: Vec<Kind>,
}

/// Where a benchmark's truth comes from.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub(crate) enum Truth {
    /// OWASP Benchmark's own expected results, a file of the fetched tree, its SHA-256 pinned besides.
    #[serde(rename_all = "camelCase")]
    ExpectedResults { file: String, sha256: String },
    /// A file committed with this tool, relative to the manifest.
    #[serde(rename_all = "camelCase")]
    Curated { file: String },
}

impl Manifest {
    /// Reads and checks a manifest.
    ///
    /// # Errors
    /// Why it cannot be run: an abbreviated commit, a URL that is not HTTPS, an id twice, a benchmark scored
    /// on nothing, or expected results measured on anything but source analysis.
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let manifest: Self =
            serde_json::from_str(text).map_err(|e| format!("the manifest: {e}"))?;
        manifest.catalogue.check("the catalogue")?;
        if manifest.benchmarks.is_empty() {
            return Err("the manifest names no benchmark".to_owned());
        }
        let mut ids = std::collections::BTreeSet::new();
        for benchmark in &manifest.benchmarks {
            let id = benchmark.id.as_str();
            if id.is_empty()
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(format!(
                    "\"{id}\": an id is lowercase letters, digits and -"
                ));
            }
            if !ids.insert(id) {
                return Err(format!("{id}: listed twice"));
            }
            benchmark.source().check(id)?;
            if benchmark.measured.is_empty() {
                return Err(format!("{id}: measures nothing"));
            }
            if benchmark.measured.contains(&Kind::Sast) && benchmark.languages.is_empty() {
                return Err(format!("{id}: source analysis with no catalogue language"));
            }
            if let Truth::ExpectedResults { sha256, .. } = &benchmark.truth {
                if benchmark.measured != [Kind::Sast] {
                    return Err(format!(
                        "{id}: expected results score source analysis, and only that"
                    ));
                }
                if !(sha256.len() == 64 && sha256.bytes().all(|b| b.is_ascii_hexdigit())) {
                    return Err(format!("{id}: the expected results' SHA-256 is not one"));
                }
            }
        }
        Ok(manifest)
    }
}

impl Benchmark {
    /// Where it is fetched from.
    #[must_use]
    pub(crate) fn source(&self) -> Pinned {
        Pinned {
            url: self.url.clone(),
            commit: self.commit.clone(),
        }
    }
}

impl Pinned {
    fn check(&self, what: &str) -> Result<(), String> {
        if !self.url.starts_with("https://") {
            return Err(format!("{what}: {} is not an HTTPS URL", self.url));
        }
        if !vectispire_domain::rule_catalogue::is_commit(&self.commit) {
            return Err(format!(
                "{what}: \"{}\" is not a full 40-character commit",
                self.commit
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMMIT: &str = "1357c9b0250a5d39558e1ded1dac609d63b18318";

    fn manifest(benchmark: &str) -> Result<Manifest, String> {
        Manifest::parse(&format!(
            r#"{{"catalogue":{{"url":"https://example.org/rules","commit":"{COMMIT}"}},"benchmarks":[{benchmark}]}}"#
        ))
    }

    fn benchmark(fields: &str) -> String {
        format!(
            r#"{{"id":"juice-shop","name":"Juice Shop","release":"v1","url":"https://example.org/j","commit":"{COMMIT}","languages":["javascript"],{fields}}}"#
        )
    }

    #[test]
    fn a_manifest_names_its_benchmarks_pinned() {
        let read = manifest(&benchmark(
            r#""truth":{"kind":"curated","file":"truth/j.json"},"measured":["sast","secrets"]"#,
        ))
        .expect("read");
        assert_eq!(read.benchmarks[0].commit, COMMIT);
        assert_eq!(read.benchmarks[0].measured, vec![Kind::Sast, Kind::Secrets]);
        assert_eq!(
            read.benchmarks[0].truth,
            Truth::Curated {
                file: "truth/j.json".to_owned()
            }
        );
    }

    #[test]
    fn a_moving_or_unverifiable_source_is_refused() {
        let curated = r#""truth":{"kind":"curated","file":"t.json"},"measured":["sast"]"#;
        assert!(manifest(&benchmark(curated).replace(COMMIT, "1357c9b")).is_err());
        assert!(manifest(&benchmark(curated).replace(COMMIT, "main")).is_err());
        assert!(
            manifest(&benchmark(curated).replace("https://example.org/j", "http://example.org/j"))
                .is_err()
        );
        assert!(
            Manifest::parse(&format!(
                r#"{{"catalogue":{{"url":"https://example.org/rules","commit":"HEAD"}},"benchmarks":[{}]}}"#,
                benchmark(curated)
            ))
            .is_err()
        );
    }

    #[test]
    fn a_benchmark_must_measure_something_it_can_score() {
        assert!(
            manifest(&benchmark(
                r#""truth":{"kind":"curated","file":"t.json"},"measured":[]"#
            ))
            .is_err()
        );
        let sha = "a".repeat(64);
        assert!(manifest(&benchmark(&format!(
            r#""truth":{{"kind":"expectedResults","file":"e.csv","sha256":"{sha}"}},"measured":["sast"]"#
        )))
        .is_ok());
        assert!(manifest(&benchmark(&format!(
            r#""truth":{{"kind":"expectedResults","file":"e.csv","sha256":"{sha}"}},"measured":["sast","secrets"]"#
        )))
        .is_err());
        assert!(manifest(&benchmark(
            r#""truth":{"kind":"expectedResults","file":"e.csv","sha256":"abc"},"measured":["sast"]"#
        ))
        .is_err());
        assert!(
            manifest(
                &benchmark(r#""truth":{"kind":"curated","file":"t.json"},"measured":["sast"]"#)
                    .replace(r#"["javascript"]"#, "[]")
            )
            .is_err()
        );
    }

    #[test]
    fn ids_are_unique_and_plain() {
        let one = benchmark(r#""truth":{"kind":"curated","file":"t.json"},"measured":["secrets"]"#);
        assert!(manifest(&format!("{one},{one}")).is_err());
        assert!(manifest(&one.replace("juice-shop", "../juice")).is_err());
        assert!(manifest(&one.replace("juice-shop", "")).is_err());
        assert!(manifest("").is_err());
    }
}
