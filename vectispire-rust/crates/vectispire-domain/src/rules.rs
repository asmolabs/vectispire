//! Which languages the static analysis reads — Java's `RuleCoverage.languagesRead`, `BundledRules` and
//! `DetectedLanguages.write`. **A stored value**: `t_scan.sast_languages` is written from it at every
//! claim, and a checklist line compares it with the languages of the tree (decision 0032 §6).

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// The languages a rule can be written for, by their Semgrep spelling.
    pub enum Language {
        Apex => "apex",
        Bash => "bash",
        C => "c",
        Clojure => "clojure",
        Csharp => "csharp",
        Dockerfile => "dockerfile",
        Elixir => "elixir",
        Go => "go",
        Html => "html",
        Java => "java",
        Javascript => "javascript",
        Json => "json",
        Kotlin => "kotlin",
        Ocaml => "ocaml",
        Php => "php",
        Python => "python",
        Ruby => "ruby",
        Rust => "rust",
        Scala => "scala",
        Solidity => "solidity",
        Swift => "swift",
        Terraform => "terraform",
        Typescript => "typescript",
        Yaml => "yaml",
    }
}

impl Language {
    /// The languages a file's name says it is written in — Java's `plugins.Language.ofFileName`: the
    /// name lower-cased, looked up whole (`pom.xml`, `Dockerfile`), then its last extension, then the one
    /// prefix rule (`Dockerfile.prod`). Names only, linear, nothing that backtracks: the census runs over a
    /// tree somebody else wrote. A name may answer several (`build.gradle.kts` is Java and Kotlin).
    #[must_use]
    pub fn of_file_name(file_name: &str) -> BTreeSet<Self> {
        let lower = file_name.to_lowercase();
        let mut found: BTreeSet<Self> = Self::ALL
            .iter()
            .copied()
            .filter(|language| language.file_names().contains(&lower.as_str()))
            .collect();
        if let Some(dot) = lower.rfind('.')
            && dot + 1 < lower.len()
        {
            let extension = &lower[dot + 1..];
            found.extend(
                Self::ALL
                    .iter()
                    .copied()
                    .filter(|language| language.extensions().contains(&extension)),
            );
        }
        if lower.starts_with("dockerfile.") {
            found.insert(Self::Dockerfile);
        }
        found
    }

    /// The extensions that name the language — Java's declaration, list for list.
    const fn extensions(self) -> &'static [&'static str] {
        match self {
            Self::Apex => &["cls", "trigger"],
            Self::Bash => &["sh", "bash"],
            Self::C => &["c", "h"],
            Self::Clojure => &["clj", "cljs", "cljc"],
            Self::Csharp => &["cs", "csx", "csproj", "sln"],
            Self::Dockerfile => &["dockerfile"],
            Self::Elixir => &["ex", "exs"],
            Self::Go => &["go"],
            Self::Html => &["html", "htm"],
            Self::Java => &["java"],
            Self::Javascript => &["js", "jsx", "mjs", "cjs"],
            Self::Json => &["json"],
            Self::Kotlin => &["kt", "kts"],
            Self::Ocaml => &["ml", "mli"],
            Self::Php => &["php"],
            Self::Python => &["py", "pyi"],
            Self::Ruby => &["rb"],
            Self::Rust => &["rs"],
            Self::Scala => &["scala", "sc"],
            Self::Solidity => &["sol"],
            Self::Swift => &["swift"],
            Self::Terraform => &["tf", "tfvars", "hcl"],
            Self::Typescript => &["ts", "tsx", "mts", "cts"],
            Self::Yaml => &["yaml", "yml"],
        }
    }

    /// The whole file names that name the language, lower case — a manifest is a sign too.
    const fn file_names(self) -> &'static [&'static str] {
        match self {
            Self::Clojure => &["project.clj", "deps.edn"],
            Self::Dockerfile => &["dockerfile", "containerfile"],
            Self::Elixir => &["mix.exs"],
            Self::Go => &["go.mod"],
            Self::Java => &["pom.xml", "build.gradle", "build.gradle.kts"],
            Self::Javascript => &["package.json"],
            Self::Ocaml => &["dune-project"],
            Self::Php => &["composer.json"],
            Self::Python => &[
                "pyproject.toml",
                "requirements.txt",
                "setup.py",
                "setup.cfg",
                "pipfile",
            ],
            Self::Ruby => &["gemfile"],
            Self::Rust => &["cargo.toml"],
            Self::Scala => &["build.sbt"],
            Self::Swift => &["package.swift"],
            Self::Typescript => &["tsconfig.json"],
            Self::Apex
            | Self::Bash
            | Self::C
            | Self::Csharp
            | Self::Html
            | Self::Json
            | Self::Kotlin
            | Self::Solidity
            | Self::Terraform
            | Self::Yaml => &[],
        }
    }
}

/// The rules every scan carries, whether or not a set is active.
pub const BUNDLED: [&str; 2] = [
    "gitleaks/gitleaks.toml",
    "semgrep/python/dangerous-eval.yaml",
];

/// The one Semgrep rule Vectispire ships (the gitleaks configuration is not a Semgrep rule), from the
/// workspace's `rules/` — the file the agent hands to the scanner.
pub const BUNDLED_SEMGREP: &str = include_str!("../../../rules/semgrep/python/dangerous-eval.yaml");

/// One file of a stored rule set, as `t_semgrep_rule_set.files` holds it (a JSON array) and as the
/// agent fetches it — Java's `RuleSet.StoredFile`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct StoredFile {
    /// `rule-0001.yaml`: generated, never the upload's.
    pub path: String,
    /// The name the operator uploaded.
    #[serde(default)]
    pub original_name: Option<String>,
    #[serde(default)]
    pub content: Option<String>,
}

/// `GET /api/v1/agent/rules/{hash}`: a set by the hash a task carried. **An external contract.**
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RuleSetResponse {
    pub content_hash: String,
    pub files: Vec<StoredFile>,
}

impl StoredFile {
    /// Where the file sits in the rule tree: under its uploaded folders when it had some, so
    /// `java/sqli.yaml` reads as a Java rule.
    #[must_use]
    pub fn rule_tree_path(&self) -> String {
        let origin = self
            .original_name
            .as_deref()
            .unwrap_or("")
            .replace('\\', "/");
        if origin.contains('/') {
            format!("semgrep/{origin}")
        } else {
            self.path.clone()
        }
    }
}

/// `t_semgrep_rule_set.files` read back; `None` when it does not parse.
#[must_use]
pub fn read_files(stored: &str) -> Option<Vec<StoredFile>> {
    serde_json::from_str(stored).ok()
}

/// The language a rule path reads: `semgrep/<language>/…`, at least three segments.
#[must_use]
pub fn language_of(path: &str) -> Option<Language> {
    let segments: Vec<&str> = path
        .split(['/', '\\'])
        .filter(|s| !s.trim().is_empty())
        .collect();
    if segments.len() < 3 || !segments[0].eq_ignore_ascii_case("semgrep") {
        return None;
    }
    Language::from_wire(&vectispire_kernel::text::java_trim(segments[1]).to_lowercase())
}

/// What the rules read: the bundled ones always, the active set's on top. An active set whose files
/// are empty reads as the bundled rules alone.
#[must_use]
pub fn languages_read(active: &[StoredFile]) -> BTreeSet<Language> {
    BUNDLED
        .iter()
        .map(|path| (*path).to_owned())
        .chain(active.iter().map(StoredFile::rule_tree_path))
        .filter_map(|path| language_of(&path))
        .collect()
}

/// The column's spelling: wire names, sorted, comma-separated.
#[must_use]
pub fn write(languages: &BTreeSet<Language>) -> String {
    let mut names: Vec<&str> = languages.iter().map(|l| l.wire_name()).collect();
    names.sort_unstable();
    names.join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str, original: Option<&str>) -> StoredFile {
        StoredFile {
            path: path.into(),
            original_name: original.map(Into::into),
            content: None,
        }
    }

    #[test]
    fn the_bundled_rules_read_python_alone() {
        assert_eq!(write(&languages_read(&[])), "python");
    }

    #[test]
    fn an_uploaded_tree_reads_its_folders_languages() {
        let files = [
            file("rule-0001.yaml", Some("java/sqli.yaml")),
            file("rule-0002.yaml", Some("TypeScript\\xss.yaml")),
            file("rule-0003.yaml", Some("flat.yaml")),
            file("rule-0004.yaml", Some("cobol/x.yaml")),
            file("rule-0005.yaml", Some("go/")),
        ];
        assert_eq!(write(&languages_read(&files)), "java,python,typescript");
        assert_eq!(files[2].rule_tree_path(), "rule-0003.yaml");
        assert_eq!(files[0].rule_tree_path(), "semgrep/java/sqli.yaml");
    }
}
