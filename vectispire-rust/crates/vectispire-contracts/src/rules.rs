//! The wire side of the domain's `rules`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::rules`.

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
