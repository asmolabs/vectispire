//! Who may deposit a document, for which repository — Java's `SourceKind`, `SarifSourceView.tools`, the
//! admission steps of `SarifImportService` and `ReportImportService` (decision 0017 §7, amended by 0032
//! §7), and the pipeline's word on what it measured (`ReportImportService.Stated`).
//!
//! **One pipeline, one key, one declaration**: a source declared by the platform governor names the
//! integration key that speaks for it, the kinds of document it delivers, the tools it may report SARIF
//! from, and the one project or repository it reports on. Its declaration — not the key's scopes — says
//! what it may deposit: a key holding `sarif_import` whose source was declared for coverage alone
//! deposits no finding.
//!
//! The refusals, in 0017's order: a session is not a source (403); a key no enabled source is declared
//! for (403, audited); a kind the source is not declared for (403, audited); a repository the key does
//! not see answers 404 like an absent one, and one outside the source's scope too (404, audited); a tool
//! the source is not declared for (403, audited). An audited refusal raises its SIEM event through the
//! entry (`SARIF_IMPORT_REFUSED`, `REPORT_IMPORT_REFUSED`).

use super::InvalidReport;
use vectispire_kernel::ids::RepositoryId;
use vectispire_kernel::text::java_strip;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// What a declared source may deliver (`t_sarif_source.kinds`, comma-separated).
    pub enum SourceKind {
        Sarif => "sarif",
        Coverage => "coverage",
        TestReport => "test_report",
        /// A build's CycloneDX SBOM (decision 0039): it completes the inventory and opens no issue.
        Sbom => "sbom",
    }
}

impl SourceKind {
    /// The kinds as stored. A name this version does not know is left out rather than refused: it
    /// grants nothing here, and a row a later version wrote must not stop this one reading the others.
    #[must_use]
    pub fn from_stored(stored: &str) -> Vec<Self> {
        stored
            .split(',')
            .filter_map(|name| Self::from_wire(java_strip(name)))
            .collect()
    }
}

/// A declared source, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredSource {
    pub id: i64,
    /// Lowercase, no comma — it enters every imported issue's tool key.
    pub slug: String,
    pub enabled: bool,
    pub kinds: Vec<SourceKind>,
    /// The tools it may report SARIF from, stripped and lowercased when declared, as stored.
    pub tools: Vec<String>,
    pub scope: SourceScope,
}

/// The one place a source reports on — never the estate. A row naming neither is in scope nowhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceScope {
    Repository(RepositoryId),
    Project(i64),
    Nowhere,
}

impl SourceScope {
    /// The stored pair: the repository wins when both are named, as Java reads them.
    #[must_use]
    pub const fn of_columns(repository: Option<i64>, project: Option<i64>) -> Self {
        match (repository, project) {
            (Some(repository), _) => Self::Repository(RepositoryId(repository)),
            (None, Some(project)) => Self::Project(project),
            (None, None) => Self::Nowhere,
        }
    }

    /// Whether a repository filed in `project` is inside.
    #[must_use]
    pub fn covers(self, repository: RepositoryId, project: Option<i64>) -> bool {
        match self {
            Self::Repository(declared) => declared == repository,
            Self::Project(declared) => project == Some(declared),
            Self::Nowhere => false,
        }
    }
}

impl DeclaredSource {
    /// `SarifSourceView.tools`: the stored text split on commas, as stored.
    #[must_use]
    pub fn tools_of(stored: &str) -> Vec<String> {
        if java_strip(stored).is_empty() {
            return Vec::new();
        }
        stored.split(',').map(str::to_owned).collect()
    }

    #[must_use]
    pub fn delivers(&self, kind: SourceKind) -> bool {
        self.kinds.contains(&kind)
    }

    /// Whether a run's tool is among the declared ones: `tool.driver.name`, stripped and lowercased.
    #[must_use]
    pub fn declares_tool(&self, tool_name: &str) -> bool {
        let normalized = java_strip(tool_name).to_lowercase();
        self.tools.contains(&normalized)
    }

    /// The declared tools as Java prints a `LinkedHashSet`: `[a, b]`.
    #[must_use]
    pub fn tools_listed(&self) -> String {
        let mut seen: Vec<&str> = Vec::new();
        for tool in &self.tools {
            if !seen.contains(&tool.as_str()) {
                seen.push(tool);
            }
        }
        format!("[{}]", seen.join(", "))
    }
}

/// The two import families: their sentences differ, their order does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// `sarif_import`: SARIF, which opens and resolves issues.
    Sarif,
    /// `report_import`: coverage, test reports, build SBOMs — a figure or a component, no issue.
    Report,
}

/// An import refused for what the caller is or claims: 403 `import-refused`, its sentence the answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{answer}")]
pub struct Refused {
    pub answer: String,
}

/// What the audit entry of a refusal says, and what the caller is answered — `None` for a refusal
/// answered as an absent repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// After `"SARIF import refused: "` or `"Report import refused: "`, before the final period.
    pub why: String,
    pub answer: Option<Refused>,
}

impl Refusal {
    /// The audit entry's description.
    #[must_use]
    pub fn described(&self, family: Family) -> String {
        let lead = match family {
            Family::Sarif => "SARIF import refused",
            Family::Report => "Report import refused",
        };
        format!("{lead}: {}.", self.why)
    }

    fn answered(why: String, answer: String) -> Self {
        Self {
            why,
            answer: Some(Refused { answer }),
        }
    }
}

/// A session's refusal, which is not audited: a person with a browser is not a source.
#[must_use]
pub fn session_refused(family: Family) -> Refused {
    Refused {
        answer: match family {
            Family::Sarif => "SARIF is imported with a declared source's integration key; a session is not a source.",
            Family::Report => "Coverage and test reports and build SBOMs are imported with a declared source's integration key; a session is not a source.",
        }
        .to_owned(),
    }
}

/// No enabled source is declared for the key.
#[must_use]
pub fn undeclared_key(family: Family, key_name: &str) -> Refusal {
    match family {
        Family::Sarif => Refusal::answered(
            format!("the key \"{key_name}\" is not declared as an enabled SARIF source"),
            "This key is not declared as an enabled SARIF source.".to_owned(),
        ),
        Family::Report => Refusal::answered(
            format!("the key \"{key_name}\" is not declared as an enabled source"),
            "This key is not declared as an enabled source.".to_owned(),
        ),
    }
}

/// The source is not declared to deliver this kind.
#[must_use]
pub fn undeclared_kind(source: &DeclaredSource, kind: SourceKind) -> Refusal {
    let slug = &source.slug;
    match kind {
        SourceKind::Sarif => Refusal::answered(
            format!("source \"{slug}\" is not declared to deliver SARIF"),
            format!("Source \"{slug}\" is not declared to deliver SARIF."),
        ),
        other => {
            let kind = other.wire_name();
            Refusal::answered(
                format!("source \"{slug}\" is not declared to deliver {kind}"),
                format!(
                    "Source \"{slug}\" is not declared to deliver {kind}; the platform governor declares what a source may deliver."
                ),
            )
        }
    }
}

/// The repository is outside the source's scope: audited, and answered as absent.
#[must_use]
pub fn out_of_scope(source: &DeclaredSource, repository: RepositoryId) -> Refusal {
    Refusal {
        why: format!(
            "source \"{}\" is not declared for repository {}",
            source.slug, repository.0
        ),
        answer: None,
    }
}

/// A run's tool the source is not declared for.
#[must_use]
pub fn undeclared_tool(source: &DeclaredSource, tool_name: &str) -> Refusal {
    Refusal::answered(
        format!(
            "source \"{}\" delivered a report from undeclared tool \"{tool_name}\"",
            source.slug
        ),
        format!(
            "Source \"{}\" is declared for {}; this report was produced by \"{tool_name}\".",
            source.slug,
            source.tools_listed()
        ),
    )
}

/// The answer to a repository hidden, absent or outside the source's scope — one sentence for all.
#[must_use]
pub fn no_repository(repository: RepositoryId) -> String {
    format!("No repository {}.", repository.0)
}

/// What the pipeline says the report measured — its word, bounded to its columns, never checked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stated {
    /// Lowercase hexadecimal, 7 to 64 digits.
    pub commit: Option<String>,
    pub branch: Option<String>,
}

pub const MAX_BRANCH: usize = 255;

impl Stated {
    /// Bounded, refused in words rather than cut: blank is absent.
    pub fn parse(commit: Option<&str>, branch: Option<&str>) -> Result<Self, InvalidReport> {
        let commit = commit
            .map(java_strip)
            .filter(|c| !c.is_empty())
            .map(str::to_lowercase);
        let hexadecimal = |c: &str| {
            (7..=64).contains(&c.len())
                && c.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        if !commit.as_deref().is_none_or(hexadecimal) {
            return Err(InvalidReport::new(
                "A commit is named by 7 to 64 hexadecimal digits.",
            ));
        }
        let branch = branch
            .map(java_strip)
            .filter(|b| !b.is_empty())
            .map(str::to_owned);
        if branch
            .as_deref()
            .is_some_and(|b| super::utf16_len(b) > MAX_BRANCH || super::has_iso_control(b))
        {
            return Err(InvalidReport(format!(
                "A branch name is at most {MAX_BRANCH} characters, with no control character."
            )));
        }
        Ok(Self { commit, branch })
    }

    /// What the audit entry adds: `, commit …`, `, branch …`.
    #[must_use]
    pub fn described(&self) -> String {
        let commit = self
            .commit
            .as_deref()
            .map_or_else(String::new, |c| format!(", commit {c}"));
        let branch = self
            .branch
            .as_deref()
            .map_or_else(String::new, |b| format!(", branch {b}"));
        format!("{commit}{branch}")
    }
}

/// Who an import is recorded under: the account the key acts for, or the key itself when it has none.
#[must_use]
pub fn imported_by(username: Option<&str>, key_name: &str) -> String {
    username.map_or_else(|| format!("key:{key_name}"), str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(kinds: &str, tools: &str) -> DeclaredSource {
        DeclaredSource {
            id: 1,
            slug: "team-ci".to_owned(),
            enabled: true,
            kinds: SourceKind::from_stored(kinds),
            tools: DeclaredSource::tools_of(tools),
            scope: SourceScope::Project(4),
        }
    }

    #[test]
    fn kinds_as_stored_and_a_later_versions_ignored() {
        assert_eq!(
            SourceKind::from_stored("sarif,coverage, test_report,clover"),
            [
                SourceKind::Sarif,
                SourceKind::Coverage,
                SourceKind::TestReport
            ]
        );
        assert!(SourceKind::from_stored("").is_empty());
    }

    #[test]
    fn a_tool_is_declared_by_its_stripped_lowercased_name() {
        let declared = source("sarif", "semgrep oss,sonarqube");
        assert!(declared.declares_tool(" Semgrep OSS "));
        assert!(!declared.declares_tool("SonarCloud"));
        assert_eq!(declared.tools_listed(), "[semgrep oss, sonarqube]");
        assert!(DeclaredSource::tools_of(" ").is_empty());
    }

    #[test]
    fn the_scope_is_one_repository_or_one_project_never_the_estate() {
        assert!(SourceScope::Project(4).covers(RepositoryId(9), Some(4)));
        assert!(!SourceScope::Project(4).covers(RepositoryId(9), None));
        assert!(SourceScope::of_columns(Some(9), Some(4)).covers(RepositoryId(9), None));
        assert!(!SourceScope::of_columns(None, None).covers(RepositoryId(9), Some(4)));
    }

    #[test]
    fn the_refusals_in_javas_words() {
        let declared = source("coverage", "");
        let kind = undeclared_kind(&declared, SourceKind::TestReport);
        assert_eq!(
            kind.answer.map(|a| a.answer),
            Some("Source \"team-ci\" is not declared to deliver test_report; the platform governor declares what a source may deliver.".to_owned())
        );
        assert_eq!(
            undeclared_key(Family::Sarif, "ci").described(Family::Sarif),
            "SARIF import refused: the key \"ci\" is not declared as an enabled SARIF source."
        );
        assert_eq!(out_of_scope(&declared, RepositoryId(7)).answer, None);
        assert_eq!(
            undeclared_tool(&source("sarif", "semgrep oss"), "SonarCloud").answer.map(|a| a.answer),
            Some("Source \"team-ci\" is declared for [semgrep oss]; this report was produced by \"SonarCloud\".".to_owned())
        );
    }

    #[test]
    fn the_pipelines_word_is_bounded_never_cut() {
        assert_eq!(
            Stated::parse(Some(" 4F2A9C1 "), Some(" release/2.4 ")),
            Ok(Stated {
                commit: Some("4f2a9c1".to_owned()),
                branch: Some("release/2.4".to_owned())
            })
        );
        assert_eq!(Stated::parse(Some(" "), None), Ok(Stated::default()));
        for commit in ["main", "abc12", &"a".repeat(65), "4f2a9c1g"] {
            assert_eq!(
                Stated::parse(Some(commit), None).unwrap_err().0,
                "A commit is named by 7 to 64 hexadecimal digits."
            );
        }
        assert!(Stated::parse(None, Some(&"b".repeat(256))).is_err());
        assert!(Stated::parse(None, Some("a\u{7}b")).is_err());
        assert!(Stated::parse(None, Some(&"b".repeat(255))).is_ok());
        assert_eq!(
            Stated::parse(Some("4f2a9c1"), Some("main"))
                .expect("stated")
                .described(),
            ", commit 4f2a9c1, branch main"
        );
    }
}
