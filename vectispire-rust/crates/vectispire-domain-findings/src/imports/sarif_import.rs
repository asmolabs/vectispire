//! A read SARIF report, admitted for a declared source and turned into what the backlog folds — the
//! second half of Java's `SarifImportService.importReport`, without the database.
//!
//! **Every run a success with results, from a declared tool.** A run that failed or computed nothing
//! is refused rather than read as clean: the import would resolve the tool's whole backlog on the
//! repository (decision 0007). A tool the source is not declared for is refused, and the refusal
//! audited. **Each run's tool is its own scope**: `import:<source>/<tool>` is the fingerprint's tool
//! key, and the import resolves that tool's open issues only — never another tool's, a plugin's or a
//! scan's.

use super::sarif::{SarifFinding, SarifReport};
use super::source::{self, DeclaredSource, Refusal};
use super::{InvalidSarif, utf16_len};
use crate::issue::{FindingType, ToolKey};
use crate::observation::ObservedFinding;
use std::collections::BTreeSet;
use vectispire_kernel::text::truncate_utf16;

/// The stored list of tools: `t_sarif_import.tools` is a `varchar(1000)`.
pub const MAX_TOOLS_TEXT: usize = 1_000;

/// Why a report is not imported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotImported {
    /// The document's fault: 400.
    Invalid(InvalidSarif),
    /// A tool the source is not declared for: 403, audited.
    Refused(Refusal),
}

impl From<InvalidSarif> for NotImported {
    fn from(invalid: InvalidSarif) -> Self {
        Self::Invalid(invalid)
    }
}

/// What an admitted report deposits.
#[derive(Debug, Clone, PartialEq)]
pub struct SarifImport {
    /// Each accepted tool's key, in the order its first run appears, with that tool's findings.
    pub by_tool: Vec<(ToolKey, Vec<ObservedFinding>)>,
    /// `name version` per run, once each, joined by `, ` and clipped — display.
    pub tools: String,
    /// The accepted keys, sorted, joined by `,` — what a checklist reads to know the tool produced.
    pub tool_keys: String,
    pub results: i32,
}

impl SarifImport {
    /// Every finding, tool after tool.
    #[must_use]
    pub fn findings(&self) -> Vec<ObservedFinding> {
        self.by_tool
            .iter()
            .flat_map(|(_, findings)| findings.iter().cloned())
            .collect()
    }

    /// The tools the import resolves.
    #[must_use]
    pub fn scope(&self) -> BTreeSet<String> {
        self.by_tool
            .iter()
            .map(|(key, _)| key.as_str().to_owned())
            .collect()
    }

    /// Admits `report` for `source`, run by run, in the report's order.
    pub fn plan(report: &SarifReport, source: &DeclaredSource) -> Result<Self, NotImported> {
        if report.runs.is_empty() {
            return Err(InvalidSarif(
                "The report carries no run: it analysed nothing, and importing it would read as a clean repository."
                    .to_owned(),
            )
            .into());
        }
        let mut by_tool: Vec<(ToolKey, Vec<ObservedFinding>)> = Vec::new();
        let mut described: Vec<String> = Vec::new();
        let mut results = 0_usize;
        for run in &report.runs {
            if !run.successful {
                return Err(InvalidSarif(format!(
                    "The run of \"{}\" says it did not execute successfully; importing it would resolve what it failed to look at.",
                    run.tool_name
                ))
                .into());
            }
            let Some(findings) = &run.results else {
                return Err(InvalidSarif(format!(
                    "The run of \"{}\" carries no results: it computed none, which is not the same as finding none.",
                    run.tool_name
                ))
                .into());
            };
            if !source.declares_tool(&run.tool_name) {
                return Err(NotImported::Refused(source::undeclared_tool(
                    source,
                    &run.tool_name,
                )));
            }
            // The reader refused a blank tool name, and the source's slug is never blank.
            let key = ToolKey::imported(&source.slug, &run.tool_name)
                .map_err(|blank| InvalidSarif(blank.to_string()))?;
            let observed: Vec<ObservedFinding> = findings
                .iter()
                .map(|finding| observed(finding, &run.tool_name, run.tool_version.as_deref(), &key))
                .collect();
            match by_tool.iter_mut().find(|(known, _)| *known == key) {
                Some((_, list)) => list.extend(observed),
                None => by_tool.push((key, observed)),
            }
            results += findings.len();
            // A comma separates the entries the view splits back: a declared tool name holds none, a
            // version may, and is written with semicolons.
            let entry = match &run.tool_version {
                Some(version) => format!("{} {}", run.tool_name, version.replace(',', ";")),
                None => run.tool_name.clone(),
            };
            if !described.contains(&entry) {
                described.push(entry);
            }
        }
        let tools = truncate_utf16(&described.join(", "), MAX_TOOLS_TEXT).to_owned();
        let tool_keys = by_tool
            .iter()
            .map(|(key, _)| key.as_str())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(",");
        Ok(Self {
            by_tool,
            tools,
            tool_keys,
            results: i32::try_from(results).unwrap_or(i32::MAX),
        })
    }
}

/// An imported finding as the backlog folds it: the rule, the relative path, the tool key; the SARIF
/// tool's name as its source (clipped to that column) and its version as provenance.
fn observed(
    finding: &SarifFinding,
    tool_name: &str,
    tool_version: Option<&str>,
    key: &ToolKey,
) -> ObservedFinding {
    debug_assert!(utf16_len(tool_name) <= super::sarif::MAX_TOOL_NAME);
    ObservedFinding {
        kind: FindingType::Imported,
        source: truncate_utf16(tool_name, 50).to_owned(),
        identifier: Some(finding.rule_id.clone()),
        severity: finding.severity,
        package_name: None,
        package_version: None,
        purl: None,
        file_path: finding.file.clone(),
        line: finding.line,
        direct_dependency: None,
        owasp_category: finding.owasp_category.clone(),
        cwes: finding.cwes.clone(),
        asvs_refs: finding.asvs_refs.clone(),
        epss_score: None,
        cvss_score: None,
        cvss_vector: None,
        fix_state: None,
        fix_versions: None,
        link: None,
        kev: false,
        description: finding.message.clone(),
        tool: Some(key.as_str().to_owned()),
        tool_name: Some(tool_name.to_owned()),
        tool_version: tool_version.map(str::to_owned),
        // A suppressed result is not imported (`sarif::read_finding`): the declared source's report is its own.
        suppressed_in_source: None,
    }
}

/// The audit entry of an accepted import.
#[must_use]
pub fn described(
    slug: &str,
    tools: &str,
    repository: i64,
    results: i32,
    created: i32,
    resolved: i32,
    sha256: &str,
) -> String {
    format!(
        "SARIF from source \"{slug}\" ({tools}) imported into repository {repository}: {results} result(s), {created} new, {resolved} resolved, sha256 {}.",
        &sha256[..sha256.len().min(12)]
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::imports::source::{SourceKind, SourceScope};
    use crate::issue::Severity;

    fn source() -> DeclaredSource {
        DeclaredSource {
            id: 1,
            slug: "team-ci".to_owned(),
            enabled: true,
            kinds: vec![SourceKind::Sarif],
            tools: DeclaredSource::tools_of("semgrep oss,sonarqube"),
            scope: SourceScope::Project(1),
        }
    }

    fn report(json: &str) -> SarifReport {
        SarifReport::read(json.as_bytes(), 1_000_000, &[]).expect("read")
    }

    fn run(tool: &str, version: &str, rule: &str) -> String {
        format!(
            r#"{{"tool":{{"driver":{{"name":"{tool}","semanticVersion":"{version}"}}}},"results":[{{"ruleId":"{rule}","level":"error","message":{{"text":"found"}},"locations":[{{"physicalLocation":{{"artifactLocation":{{"uri":"src/app.py"}},"region":{{"startLine":7}}}}}}]}}]}}"#
        )
    }

    #[test]
    fn each_run_is_its_tools_scope_and_a_comma_in_a_version_does_not_split_one() {
        let plan = SarifImport::plan(
            &report(&format!(
                r#"{{"version":"2.1.0","runs":[{},{}]}}"#,
                run("Semgrep OSS", "1.90.0, build 7", "python.eval"),
                run("SonarQube", "10.4", "java:S2076")
            )),
            &source(),
        )
        .expect("planned");
        assert_eq!(plan.tools, "Semgrep OSS 1.90.0; build 7, SonarQube 10.4");
        assert_eq!(
            plan.tool_keys,
            "import:team-ci/semgrep oss,import:team-ci/sonarqube"
        );
        assert_eq!(plan.results, 2);
        let findings = plan.findings();
        assert_eq!(findings[0].kind, FindingType::Imported);
        assert_eq!(
            findings[0].tool.as_deref(),
            Some("import:team-ci/semgrep oss")
        );
        assert_eq!(findings[0].tool_name.as_deref(), Some("Semgrep OSS"));
        assert_eq!(findings[0].tool_version.as_deref(), Some("1.90.0, build 7"));
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].file_path.as_deref(), Some("src/app.py"));
        assert_eq!(findings[0].line, Some(7));
        assert_eq!(findings[0].description.as_deref(), Some("found"));
        assert_eq!(findings[0].owasp_category, None);
    }

    #[test]
    fn imported_sarif_preserves_declared_owasp_or_mapped_cwe() {
        let plan = SarifImport::plan(
            &report(
                r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"SonarQube","semanticVersion":"10.4","rules":[
                    {"id":"java:S3649","properties":{"tags":["cwe"],"cwe":["CWE-89"]}}
                ]}},"results":[
                    {"ruleId":"java:S3649","level":"error","message":{"text":"SQLi"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/Repo.java"},"region":{"startLine":19}}}]}
                ]}]}"#,
            ),
            &source(),
        )
        .expect("planned");
        let findings = plan.findings();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind, FindingType::Imported);
        assert_eq!(findings[0].owasp_category.as_deref(), Some("A03"));
    }

    #[test]
    fn a_failed_run_an_empty_one_no_run_or_an_undeclared_tool_imports_nothing() {
        let failed = SarifImport::plan(
            &report(
                r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Semgrep OSS"}},"invocations":[{"executionSuccessful":false}],"results":[]}]}"#,
            ),
            &source(),
        );
        assert!(
            matches!(failed, Err(NotImported::Invalid(ref i)) if i.0.contains("did not execute"))
        );
        let absent = SarifImport::plan(
            &report(r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Semgrep OSS"}}}]}"#),
            &source(),
        );
        assert!(matches!(absent, Err(NotImported::Invalid(ref i)) if i.0.contains("no results")));
        let none = SarifImport::plan(&report(r#"{"version":"2.1.0","runs":[]}"#), &source());
        assert!(matches!(none, Err(NotImported::Invalid(_))));
        let undeclared = SarifImport::plan(
            &report(&format!(
                r#"{{"version":"2.1.0","runs":[{}]}}"#,
                run("SonarCloud", "1", "S1")
            )),
            &source(),
        );
        assert!(
            matches!(undeclared, Err(NotImported::Refused(ref r)) if r.answer.as_ref().is_some_and(|a| a.answer.contains("SonarCloud")))
        );
    }

    #[test]
    fn the_audit_entry() {
        assert_eq!(
            described(
                "team-ci",
                "Semgrep OSS 1.90.0",
                4,
                2,
                2,
                0,
                &"ab".repeat(32)
            ),
            "SARIF from source \"team-ci\" (Semgrep OSS 1.90.0) imported into repository 4: 2 result(s), 2 new, 0 resolved, sha256 abababababab."
        );
    }
}
