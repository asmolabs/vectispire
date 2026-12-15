//! A target's backlog as SARIF 2.1.0 — Java's `SarifExport` and `SarifLog`, field for field, in Jackson's
//! order: GitHub code scanning, GitLab and Azure DevOps read it, and match an issue across uploads by
//! what is written here.
//!
//! - **A triaged issue is a suppression, not an omission**: removed, the platform reports it as new on
//!   the next upload. `not_affected`, `will_not_fix` and `fixed` are suppressed; `affected` is not.
//! - **A resolved issue is left out**: SARIF describes the branch as it is.
//! - **Every result has a location**, the repository root when the issue has no file: GitHub discards a
//!   result without one, which would make the dependency findings — most of them — vanish.
//! - **`partialFingerprints` carries Vectispire's fingerprint**, which lets the platform follow an
//!   issue whose file moved.

use super::exportable::{Directness, ExportableIssue, FixState};
use super::java::present;
use crate::issue::{FindingType, Severity};
use serde::Serialize;
use std::collections::BTreeMap;
use vectispire_kernel::text::truncate_utf16;

pub const SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const VERSION: &str = "2.1.0";

/// What the document says of its producer and its target.
#[derive(Debug, Clone, Copy)]
pub struct SarifOptions<'a> {
    pub target_name: &'a str,
    /// The build's version; absent is left out rather than filled with a constant nobody verified.
    pub tool_version: Option<&'a str>,
    /// Where the installation is reached (`VECTISPIRE_PUBLIC_URL`).
    pub information_uri: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SarifLog {
    #[serde(rename = "$schema")]
    pub schema: &'static str,
    pub version: &'static str,
    pub runs: Vec<Run>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Run {
    pub tool: Tool,
    pub results: Vec<SarifResult>,
    pub properties: BTreeMap<&'static str, String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Tool {
    pub driver: Driver,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Driver {
    pub name: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub information_uri: Option<String>,
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub short_description: Text,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub full_description: Option<Text>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub help_uri: Option<String>,
    pub properties: RuleProperties,
}

/// A `TreeMap` in Java: its keys in alphabetical order, `security-severity` before `tags`.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RuleProperties {
    #[serde(rename = "security-severity", skip_serializing_if = "Option::is_none")]
    pub security_severity: Option<&'static str>,
    pub tags: Vec<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Text {
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SarifResult {
    pub rule_id: String,
    pub rule_index: usize,
    pub level: &'static str,
    pub message: Text,
    pub locations: Vec<Location>,
    pub partial_fingerprints: BTreeMap<&'static str, String>,
    pub properties: ResultProperties,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suppressions: Option<Vec<Suppression>>,
}

/// A `LinkedHashMap` in Java, written whole: `type` is `null` for an issue of no known type.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ResultProperties {
    pub vectispire_issue_id: i64,
    #[serde(rename = "type")]
    pub kind: Option<&'static str>,
    pub first_seen: String,
    pub times_seen: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dependency: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Location {
    pub physical_location: PhysicalLocation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logical_locations: Option<Vec<LogicalLocation>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct PhysicalLocation {
    pub artifact_location: ArtifactLocation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<Region>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ArtifactLocation {
    pub uri: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Region {
    pub start_line: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LogicalLocation {
    pub name: String,
    pub kind: &'static str,
}

/// `kind` is `external`: the decision was taken in Vectispire, not in a source annotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Suppression {
    pub kind: &'static str,
    pub justification: String,
}

/// SARIF has four levels and no "critical": what a security tool calls critical or high must be an
/// `error`, since a `warning` is what a reviewer scrolls past.
const fn level_of(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium | Severity::Unknown => "warning",
        Severity::Low | Severity::Negligible => "note",
    }
}

/// What GitHub sorts on, keeping a critical apart from a high once both are `error`. None for an unknown
/// severity: a score nobody computed is not invented.
const fn security_severity_of(severity: Severity) -> Option<&'static str> {
    match severity {
        Severity::Critical => Some("9.5"),
        Severity::High => Some("8.0"),
        Severity::Medium => Some("5.5"),
        Severity::Low => Some("3.0"),
        Severity::Negligible => Some("1.0"),
        Severity::Unknown => None,
    }
}

const fn label_of(kind: Option<FindingType>) -> &'static str {
    match kind {
        None => "Issue",
        Some(FindingType::Vulnerability) => "Vulnerability",
        Some(FindingType::Secret) => "Exposed secret",
        Some(FindingType::Iac) => "Infrastructure configuration",
        Some(FindingType::License) => "License",
        Some(FindingType::Eol) => "End of life",
        Some(FindingType::AiReview) => "AI review",
        Some(FindingType::Plugin) => "Plugin finding",
        Some(FindingType::Imported) => "Imported finding",
        Some(FindingType::Sast) => "Vulnerable code",
        Some(FindingType::Quality) => "Code quality",
    }
}

/// Stable, and partitioned by type: a gitleaks rule and a checkov check sharing an identifier must not
/// merge under one title on a platform indexed by rule.
fn rule_id_of(issue: &ExportableIssue) -> String {
    format!(
        "vectispire/{}/{}",
        issue.kind.map_or("unspecified", FindingType::wire_name),
        present(issue.identifier.as_deref()).unwrap_or("unspecified")
    )
}

/// `security` only for what is one: a quality finding tagged so is raised as a security alert.
fn tags_of(kind: Option<FindingType>) -> Vec<&'static str> {
    match kind {
        None => vec!["security"],
        Some(FindingType::Quality) => vec!["quality", FindingType::Quality.wire_name()],
        Some(kind) => vec!["security", kind.wire_name()],
    }
}

fn rule(issue: &ExportableIssue, id: String) -> Rule {
    let identifier = present(issue.identifier.as_deref());
    Rule {
        id,
        name: identifier
            .unwrap_or_else(|| issue.kind.map_or("", FindingType::wire_name))
            .replace(' ', ""),
        short_description: Text {
            text: format!(
                "{}: {}",
                label_of(issue.kind),
                identifier.unwrap_or("unidentified")
            ),
        },
        full_description: present(issue.description.as_deref()).map(|description| Text {
            // `substring(0, 1000)`, in UTF-16 units — never half a surrogate pair here.
            text: truncate_utf16(description, 1000).to_owned(),
        }),
        help_uri: present(issue.link.as_deref()).map(str::to_owned),
        properties: RuleProperties {
            security_severity: security_severity_of(issue.severity),
            tags: tags_of(issue.kind),
        },
    }
}

/// What the developer reads on the merge request: the fixed version turns "there is a CVE" into
/// "change this line".
fn message(issue: &ExportableIssue) -> String {
    let mut parts = Vec::with_capacity(2);
    if let Some(name) = present(issue.package_name.as_deref()) {
        parts.push(match present(issue.package_version.as_deref()) {
            Some(version) => format!("{name} {version}"),
            None => name.to_owned(),
        });
    }
    parts.push(
        present(issue.identifier.as_deref())
            .unwrap_or_else(|| label_of(issue.kind))
            .to_owned(),
    );
    let mut message = parts.join(" — ");
    if let Some(fixed) = present(issue.fix_versions.as_deref()) {
        message.push_str(" — fixed in ");
        message.push_str(fixed);
    } else if issue.fix_state == FixState::NotFixed {
        message.push_str(" — no published fix");
    }
    if issue.kev {
        message.push_str(" — known active exploitation (CISA KEV)");
    }
    if issue.directness == Directness::Transitive {
        message.push_str(" — transitive dependency");
    }
    message
}

fn location(issue: &ExportableIssue) -> Location {
    Location {
        physical_location: PhysicalLocation {
            // A relative URI, resolved against the checkout; the root when there is no file.
            artifact_location: ArtifactLocation {
                uri: present(issue.file_path.as_deref())
                    .unwrap_or(".")
                    .to_owned(),
            },
            region: issue
                .line
                .filter(|line| *line > 0)
                .map(|start_line| Region { start_line }),
        },
        logical_locations: present(issue.purl.as_deref()).map(|purl| {
            vec![LogicalLocation {
                name: purl.to_owned(),
                kind: "package",
            }]
        }),
    }
}

fn suppression_justification(issue: &ExportableIssue) -> String {
    let mut parts = vec![issue.triage_status.wire_name().to_owned()];
    parts.extend(present(issue.triage_justification.as_deref()).map(str::to_owned));
    parts.extend(present(issue.triage_comment.as_deref()).map(str::to_owned));
    if let Some(rule) = &issue.settled_by_rule {
        // Nobody decided this issue: a rule approved once did, the day the scan created it (decision 0050 §4).
        // The approver is who granted the rule — never written as this issue's decider.
        let approval = present(rule.approved_by.as_deref()).map_or_else(String::new, |by| {
            let on = rule.approved_at.map_or_else(String::new, |at| {
                let date = at.offset_date_time().date();
                format!(
                    " on {:04}-{:02}-{:02}",
                    date.year(),
                    u8::from(date.month()),
                    date.day()
                )
            });
            format!(", approved by {by}{on}")
        });
        parts.push(format!(
            "settled by standing rule {}{approval}",
            rule.rule_id
        ));
    } else if let Some(by) = present(issue.triaged_by.as_deref()) {
        parts.push(format!("decided by {by}"));
    }
    if let Some(review) = issue.triage_expires_at {
        let date = review.offset_date_time().date();
        parts.push(format!(
            "to review on {:04}-{:02}-{:02}",
            date.year(),
            u8::from(date.month()),
            date.day()
        ));
    }
    parts.join(" — ")
}

fn result(issue: &ExportableIssue, rule_id: String, rule_index: usize) -> SarifResult {
    SarifResult {
        rule_id,
        rule_index,
        level: level_of(issue.severity),
        message: Text {
            text: message(issue),
        },
        locations: vec![location(issue)],
        partial_fingerprints: issue
            .fingerprint
            .iter()
            .map(|fingerprint| ("vectispireIssueFingerprint", fingerprint.clone()))
            .collect(),
        properties: ResultProperties {
            vectispire_issue_id: issue.id,
            kind: issue.kind.map(FindingType::wire_name),
            first_seen: issue
                .first_seen_at
                .map(|at| at.canonical_millis())
                .unwrap_or_default(),
            times_seen: issue.times_seen_or_once(),
            dependency: (issue.directness != Directness::Unknown).then(|| issue.directness.label()),
        },
        // A decision that took the issue out of the way is what a suppression documents.
        suppressions: issue.triage_status.is_settled().then(|| {
            vec![Suppression {
                kind: "external",
                justification: suppression_justification(issue),
            }]
        }),
    }
}

impl SarifLog {
    /// The open issues as results, each rule written once and indexed in order of first appearance:
    /// a result pointing at the wrong index describes itself with another rule's title.
    #[must_use]
    pub fn build(issues: &[ExportableIssue], options: SarifOptions<'_>) -> Self {
        let mut rules: Vec<Rule> = Vec::new();
        let mut index_of: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        let mut results = Vec::new();
        for issue in issues.iter().filter(|issue| !issue.resolved) {
            let id = rule_id_of(issue);
            let index = match index_of.get(&id) {
                Some(index) => *index,
                None => {
                    let index = rules.len();
                    index_of.insert(id.clone(), index);
                    rules.push(rule(issue, id.clone()));
                    index
                }
            };
            results.push(result(issue, id, index));
        }
        Self {
            schema: SCHEMA,
            version: VERSION,
            runs: vec![Run {
                tool: Tool {
                    driver: Driver {
                        name: "Vectispire",
                        version: present(options.tool_version).map(str::to_owned),
                        information_uri: present(options.information_uri).map(str::to_owned),
                        rules,
                    },
                },
                results,
                properties: BTreeMap::from([("target", options.target_name.to_owned())]),
            }],
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::issue::TriageStatus;

    fn options() -> SarifOptions<'static> {
        SarifOptions {
            target_name: "api-service",
            tool_version: None,
            information_uri: None,
        }
    }

    fn vulnerability(identifier: &str) -> ExportableIssue {
        ExportableIssue {
            kind: Some(FindingType::Vulnerability),
            identifier: Some(identifier.to_owned()),
            ..ExportableIssue::default()
        }
    }

    fn run(issues: &[ExportableIssue]) -> Run {
        SarifLog::build(issues, options()).runs.remove(0)
    }

    #[test]
    fn every_result_has_a_location_even_without_a_file() {
        let run = run(&[vulnerability("CVE-1")]);
        assert_eq!(
            run.results[0].locations[0]
                .physical_location
                .artifact_location
                .uri,
            "."
        );
    }

    #[test]
    fn a_version_nobody_supplied_is_left_out() {
        let log = SarifLog::build(&[ExportableIssue::default()], options());
        assert_eq!(log.runs[0].tool.driver.version, None);
        let stated = SarifLog::build(
            &[ExportableIssue::default()],
            SarifOptions {
                tool_version: Some("2.3.4"),
                ..options()
            },
        );
        assert_eq!(stated.runs[0].tool.driver.version.as_deref(), Some("2.3.4"));
        let json =
            String::from_utf8(vectispire_kernel::jackson_json::to_jackson_vec(&log).unwrap())
                .unwrap();
        assert!(!json.contains("informationUri") && !json.contains("\"version\":null"));
    }

    #[test]
    fn a_triaged_issue_is_suppressed_not_removed_and_affected_stays_visible() {
        let suppressed = run(&[ExportableIssue {
            triage_status: TriageStatus::NotAffected,
            triage_justification: Some("component_not_present".to_owned()),
            triaged_by: Some("alice".to_owned()),
            ..vulnerability("CVE-1")
        }]);
        let suppression = &suppressed.results[0].suppressions.as_ref().unwrap()[0];
        assert_eq!(suppression.kind, "external");
        assert_eq!(
            suppression.justification,
            "not_affected — component_not_present — decided by alice"
        );
        let affected = run(&[ExportableIssue {
            triage_status: TriageStatus::Affected,
            ..vulnerability("CVE-1")
        }]);
        assert_eq!(affected.results[0].suppressions, None);
    }

    #[test]
    fn an_issue_a_standing_rule_settled_names_the_rule_and_its_approver_never_a_decider() {
        let ruled = run(&[ExportableIssue {
            kind: Some(FindingType::Secret),
            identifier: Some("generic-api-key".to_owned()),
            triage_status: TriageStatus::NotAffected,
            triage_justification: Some("component_not_present".to_owned()),
            // A decider left on the row by an older version: the rule is still what is named.
            triaged_by: Some("alice".to_owned()),
            settled_by_rule: Some(crate::exports::exportable::SettledByRule {
                rule_id: 42,
                approved_by: Some("bob".to_owned()),
                approved_at: vectispire_kernel::instant::Instant::parse("2026-12-01T09:00:00Z")
                    .ok(),
            }),
            ..ExportableIssue::default()
        }]);
        let suppression = &ruled.results[0].suppressions.as_ref().unwrap()[0];
        assert_eq!(
            suppression.justification,
            "not_affected — component_not_present — settled by standing rule 42, approved by bob on 2026-12-01"
        );
        let unapproved = run(&[ExportableIssue {
            triage_status: TriageStatus::WillNotFix,
            settled_by_rule: Some(crate::exports::exportable::SettledByRule {
                rule_id: 7,
                approved_by: None,
                approved_at: None,
            }),
            ..vulnerability("CVE-1")
        }]);
        assert_eq!(
            unapproved.results[0].suppressions.as_ref().unwrap()[0].justification,
            "will_not_fix — settled by standing rule 7"
        );
    }

    #[test]
    fn resolved_issues_are_left_out() {
        assert!(
            run(&[ExportableIssue {
                resolved: true,
                ..vulnerability("CVE-1")
            }])
            .results
            .is_empty()
        );
    }

    #[test]
    fn rules_are_written_once_and_indexed_in_order() {
        let run = run(&[
            vulnerability("CVE-1"),
            ExportableIssue {
                kind: Some(FindingType::Secret),
                identifier: Some("aws-key".to_owned()),
                ..ExportableIssue::default()
            },
            vulnerability("CVE-1"),
        ]);
        assert_eq!(run.tool.driver.rules.len(), 2);
        let indices: Vec<usize> = run.results.iter().map(|r| r.rule_index).collect();
        assert_eq!(indices, [0, 1, 0]);
    }

    #[test]
    fn a_rule_id_is_partitioned_by_type() {
        let issue = |kind| ExportableIssue {
            kind: Some(kind),
            identifier: Some("generic-api-key".to_owned()),
            ..ExportableIssue::default()
        };
        let run = run(&[issue(FindingType::Secret), issue(FindingType::Iac)]);
        let ids: Vec<&str> = run
            .tool
            .driver
            .rules
            .iter()
            .map(|r| r.id.as_str())
            .collect();
        assert_eq!(
            ids,
            [
                "vectispire/secret/generic-api-key",
                "vectispire/iac/generic-api-key"
            ]
        );
    }

    #[test]
    fn levels_and_security_severity() {
        for severity in [Severity::Critical, Severity::High] {
            let run = run(&[ExportableIssue {
                severity,
                ..vulnerability("CVE-1")
            }]);
            assert_eq!(run.results[0].level, "error");
        }
        let critical = run(&[ExportableIssue {
            severity: Severity::Critical,
            ..vulnerability("CVE-1")
        }]);
        assert_eq!(
            critical.tool.driver.rules[0].properties.security_severity,
            Some("9.5")
        );
        let unknown = run(&[vulnerability("CVE-1")]);
        assert_eq!(
            unknown.tool.driver.rules[0].properties.security_severity,
            None
        );
    }

    #[test]
    fn a_quality_finding_is_tagged_quality() {
        let run = run(&[ExportableIssue {
            kind: Some(FindingType::Quality),
            identifier: Some("long-method".to_owned()),
            ..ExportableIssue::default()
        }]);
        assert_eq!(
            run.tool.driver.rules[0].properties.tags,
            ["quality", "quality"]
        );
    }

    #[test]
    fn the_message_turns_a_cve_into_an_instruction() {
        let run = run(&[ExportableIssue {
            package_name: Some("requests".to_owned()),
            package_version: Some("2.31.0".to_owned()),
            fix_versions: Some("2.32.0".to_owned()),
            kev: true,
            directness: Directness::Transitive,
            ..vulnerability("CVE-2024-1")
        }]);
        assert_eq!(
            run.results[0].message.text,
            "requests 2.31.0 — CVE-2024-1 — fixed in 2.32.0 — known active exploitation (CISA KEV) — transitive dependency"
        );
    }
}
