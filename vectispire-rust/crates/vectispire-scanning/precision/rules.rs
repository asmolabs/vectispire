//! The rules source analysis is measured with — **the configurations an operator actually runs**, made by the
//! same code that makes them in the control plane:
//!
//! - `bundled`: what a fresh installation runs, Vectispire's own rules alone ([`vectispire_scanning::rules::BUNDLED`]);
//! - `catalogue`: the upstream catalogue imported for the project's languages **with the default filters**
//!   (`rule_catalogue::select`, audit and low-confidence rules left out — lot I §1's first box);
//! - `catalogue-all`: the same import with both kept, which is what the filters are measured against.
//!
//! The selected files reach the scan as an uploaded set does, through [`vectispire_scanning::executor::Supplies`]
//! and `rules::place_rule_set`, beside the bundled tree.

use crate::cwe;
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;
use vectispire_domain::rule_catalogue::{self, Contents, Entry, Filters};
use vectispire_domain::rules::{StoredFile, languages_read};

/// A rule configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Choice {
    Bundled,
    Catalogue,
    CatalogueAll,
}

impl Choice {
    pub(crate) const ALL: [Self; 3] = [Self::Bundled, Self::Catalogue, Self::CatalogueAll];

    #[must_use]
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Bundled => "bundled",
            Self::Catalogue => "catalogue",
            Self::CatalogueAll => "catalogue-all",
        }
    }

    /// The import's filters, or `None` for no import.
    const fn filters(self) -> Option<Filters> {
        match self {
            Self::Bundled => None,
            Self::Catalogue => Some(Filters {
                include_gitleaks_duplicates: false,
                include_audit_rules: false,
                include_low_confidence_rules: false,
            }),
            // The gitleaks ports stay out: they duplicate the secrets step, which is measured on its own.
            Self::CatalogueAll => Some(Filters {
                include_gitleaks_duplicates: false,
                include_audit_rules: true,
                include_low_confidence_rules: true,
            }),
        }
    }
}

/// A configuration, ready to hand to a scan.
#[derive(Debug, Clone)]
pub(crate) struct Placed {
    /// The uploaded set; empty for `bundled`.
    pub files: Vec<StoredFile>,
    /// The set's hash, which the task names; `None` for `bundled`.
    pub hash: Option<String>,
    /// How many rules the scan runs, bundled ones included.
    pub rules: usize,
    /// What each rule id declares.
    pub cwes: BTreeMap<String, BTreeSet<u32>>,
}

/// `- id: name`, for a file the catalogue's reader cannot cut.
static RULE_ID: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?m)^\s*-?\s*id:\s*['\x22]?([^\s'\x22]+)").ok());

/// Each rule of a file and what it declares. A file cut into its rules gives each rule its own CWEs; one that
/// cannot be cut gives every id it holds the file's — coarser, never invented.
fn read_into(content: &str, into: &mut BTreeMap<String, BTreeSet<u32>>) -> usize {
    if let Some(rules) = rule_catalogue::rules::rules_of(content) {
        for rule in &rules {
            into.insert(rule.id.clone(), cwe::declared(&rule.text));
        }
        return rules.len();
    }
    let declared = cwe::declared(content);
    let Some(id) = RULE_ID.as_ref() else {
        return 0;
    };
    let mut count = 0;
    for captures in id.captures_iter(content) {
        if let Some(name) = captures.get(1) {
            into.insert(name.as_str().to_owned(), declared.clone());
            count += 1;
        }
    }
    count
}

/// The catalogue's files as the control plane reads them from its archive: the YAML files and the root's
/// licence, paths relative to the checkout's root.
///
/// # Errors
/// A directory or file that cannot be read.
pub(crate) fn entries_of(root: &Path) -> std::io::Result<Vec<Entry>> {
    let mut entries = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for item in std::fs::read_dir(&directory)? {
            let item = item?;
            let path = item.path();
            let kind = item.file_type()?;
            if kind.is_dir() {
                if item.file_name() != ".git" {
                    pending.push(path);
                }
                continue;
            }
            if !kind.is_file() {
                continue;
            }
            let Ok(relative) = path.strip_prefix(root) else {
                continue;
            };
            let relative = relative.to_string_lossy().replace('\\', "/");
            let lower = relative.to_lowercase();
            let wanted = lower.ends_with(".yaml")
                || lower.ends_with(".yml")
                || (!lower.contains('/') && lower.starts_with("license"));
            if wanted {
                entries.push(Entry {
                    path: relative,
                    content: std::fs::read_to_string(&path)?,
                });
            }
        }
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

/// The bundled rules' ids and CWEs.
fn bundled(into: &mut BTreeMap<String, BTreeSet<u32>>) -> usize {
    vectispire_scanning::rules::BUNDLED
        .iter()
        .filter(|(path, _)| path.starts_with("semgrep/"))
        .map(|(_, content)| read_into(content, into))
        .sum()
}

/// Why source analysis with the bundled rules alone examines nothing in a project of these `languages` — `None`
/// when a bundled rule reads one of them. **Only the first is an expected absence**: on a project the rules do
/// read, a step that came back absent is a scanner that failed, and it fails the run like any other.
pub(crate) fn bundled_reads_none_of(languages: &BTreeSet<String>) -> Option<String> {
    let read = languages_read(&[]);
    if languages
        .iter()
        .any(|language| read.iter().any(|r| r.wire_name() == language))
    {
        return None;
    }
    let names = |all: Vec<&str>| all.join(", ");
    Some(format!(
        "expected: the rules Vectispire ships read only {}, and this project was measured for {}. A scan with an \
         imported catalogue, below, is what an operator runs on it",
        names(read.iter().map(|r| r.wire_name()).collect()),
        names(languages.iter().map(String::as_str).collect()),
    ))
}

/// One configuration for a project's `languages`.
///
/// # Errors
/// The catalogue refuses the selection — a language it does not hold, or nothing left.
pub(crate) fn place(
    choice: Choice,
    catalogue: &Contents,
    languages: &BTreeSet<String>,
) -> Result<Placed, String> {
    let mut cwes = BTreeMap::new();
    let mut rules = bundled(&mut cwes);
    let Some(filters) = choice.filters() else {
        return Ok(Placed {
            files: Vec::new(),
            hash: None,
            rules,
            cwes,
        });
    };
    let selected = rule_catalogue::select(catalogue, languages, filters)
        .map_err(|refused| format!("{}: {refused}", choice.name()))?;
    let mut files = Vec::new();
    let mut digest = String::new();
    for (index, file) in selected.into_iter().enumerate() {
        let content = file.content.unwrap_or_default();
        rules += read_into(&content, &mut cwes);
        let path = format!("rule-{:04}.yaml", index + 1);
        digest.push_str(&path);
        digest.push('\n');
        digest.push_str(&content);
        files.push(StoredFile {
            path,
            original_name: file.name,
            content: Some(content),
        });
    }
    Ok(Placed {
        files,
        hash: Some(vectispire_kernel::digest::sha256_hex(digest.as_bytes())),
        rules,
        cwes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalogue() -> Contents {
        let rule = |id: &str, subcategory: &str, confidence: &str, cwe: u32| {
            format!(
                "- id: {id}\n  message: m\n  severity: ERROR\n  metadata:\n    cwe:\n    - 'CWE-{cwe}: x'\n    subcategory:\n    - {subcategory}\n    confidence: {confidence}\n  languages: [java]\n  pattern: x\n"
            )
        };
        let entries = vec![
            Entry {
                path: "LICENSE".to_owned(),
                content: "licence".to_owned(),
            },
            Entry {
                path: "java/sqli.yaml".to_owned(),
                content: format!(
                    "rules:\n{}{}",
                    rule("sqli", "vuln", "HIGH", 89),
                    rule("sqli-audit", "audit", "LOW", 564)
                ),
            },
            Entry {
                path: "python/eval.yaml".to_owned(),
                content: format!("rules:\n{}", rule("py", "vuln", "HIGH", 95)),
            },
        ];
        rule_catalogue::describe(entries, "licence".to_owned())
    }

    #[test]
    fn the_bundled_configuration_runs_the_bundled_rules_alone() {
        let placed = place(
            Choice::Bundled,
            &catalogue(),
            &BTreeSet::from(["java".to_owned()]),
        )
        .expect("placed");
        assert!(placed.files.is_empty());
        assert_eq!(placed.hash, None);
        assert!(placed.rules >= 1);
        assert!(!placed.cwes.contains_key("sqli"));
    }

    #[test]
    fn only_a_project_no_bundled_rule_reads_may_come_back_unexamined() {
        let of = |names: &[&str]| {
            bundled_reads_none_of(&names.iter().map(|n| (*n).to_owned()).collect())
        };
        let reason = of(&["javascript", "typescript"]).expect("no bundled rule reads them");
        assert!(
            reason.contains("read only python") && reason.contains("javascript, typescript"),
            "{reason}"
        );
        // A scanner that failed on a project the rules do read is not "nothing to examine".
        assert_eq!(of(&["java", "python"]), None);
    }

    #[test]
    fn the_default_import_leaves_the_audit_rules_out_and_the_full_one_keeps_them() {
        let java = BTreeSet::from(["java".to_owned()]);
        let default = place(Choice::Catalogue, &catalogue(), &java).expect("placed");
        let all = place(Choice::CatalogueAll, &catalogue(), &java).expect("placed");
        assert_eq!(default.files.len(), 1);
        assert_eq!(default.files[0].path, "rule-0001.yaml");
        assert_eq!(
            default.files[0].original_name.as_deref(),
            Some("java/sqli.yaml")
        );
        assert_eq!(default.cwes.get("sqli"), Some(&BTreeSet::from([89])));
        assert!(!default.cwes.contains_key("sqli-audit"));
        assert!(!default.cwes.contains_key("py"), "another language");
        assert_eq!(all.cwes.get("sqli-audit"), Some(&BTreeSet::from([564])));
        assert_eq!(all.rules, default.rules + 1);
        assert_ne!(default.hash, all.hash);
        assert_eq!(default.hash.as_deref().map(str::len), Some(64));
    }

    #[test]
    fn a_language_the_catalogue_lacks_is_refused() {
        assert!(
            place(
                Choice::Catalogue,
                &catalogue(),
                &BTreeSet::from(["cobol".to_owned()])
            )
            .is_err()
        );
    }

    #[test]
    fn a_file_that_cannot_be_cut_gives_its_ids_the_file_s_cwes() {
        let mut cwes = BTreeMap::new();
        let count = read_into(
            "# a comment first\nrules: [\n]\n  - id: 'a'\n    cwe: CWE-79\n  - id: b\n",
            &mut cwes,
        );
        assert_eq!(count, 2);
        assert_eq!(cwes.get("a"), Some(&BTreeSet::from([79])));
        assert_eq!(cwes.get("b"), Some(&BTreeSet::from([79])));
    }

    #[test]
    fn the_checkout_is_read_as_the_archive_is() {
        let root =
            std::env::temp_dir().join(format!("vectispire-precision-rules-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("java/x")).expect("dir");
        std::fs::create_dir_all(root.join(".git")).expect("dir");
        std::fs::write(root.join("LICENSE"), "l").expect("w");
        std::fs::write(root.join("README.md"), "r").expect("w");
        std::fs::write(root.join("java/x/a.yaml"), "rules:").expect("w");
        std::fs::write(root.join("java/x/a.java"), "class A {}").expect("w");
        std::fs::write(root.join("java/LICENSE"), "nested").expect("w");
        std::fs::write(root.join(".git/config.yml"), "no").expect("w");
        let paths: Vec<String> = entries_of(&root)
            .expect("read")
            .into_iter()
            .map(|e| e.path)
            .collect();
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(paths, vec!["LICENSE", "java/x/a.yaml"]);
    }
}
