//! Turning a scan's artifacts into findings — the pure half of Java's `ScanIngestor.ingest`.
//!
//! **The set of scanned types is the pivot.** A type belongs to it if and only if its step *ran*:
//! `Some(vec![])` declares it (and resolves its backlog), `None` does not (decision 0007). Getting it
//! wrong resolves a type's whole history in silence. A plugin declares its **tool**, never the type,
//! and only when it produced a report.
//!
//! **Two copies of each finding leave here.** The [`Observation`] carries the whole values — the
//! fingerprint's inputs, which the backlog folds; the [`FindingRow`]s are the same findings clipped
//! to `t_finding`'s columns. Clipping first would give two findings sharing their first 255
//! characters one identity.
//!
//! **End of life and licences come from outside the artifacts** ([`Extra`]): the end-of-life findings are
//! looked up on a remote catalogue before the writing transaction opens, the licence list is a setting.
//! [`observe`] examines neither — their types are not declared, their backlogs left as they are, as when
//! their sources are switched off; [`observe_with`] declares each exactly when Java's `ScanIngestor` does.

use crate::catalogue::Catalogue;
use crate::dependency_graph::DependencyGraph;
use crate::end_of_life::EndOfLifeFinding;
use crate::issue::{FindingType, Severity};
use crate::licenses::Blocklist;
use crate::observation::{Observation, ObservedFinding};
use crate::scan_artifacts::ScanArtifacts;
use crate::target::ScanTarget;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use vectispire_kernel::text::{java_strip, truncate_utf16};

/// What enrichment found for the scan's vulnerability identifiers: a score where one is known, and
/// the ones exploited in the wild.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Enrichment {
    pub epss_scores: BTreeMap<String, f64>,
    pub exploited: BTreeSet<String>,
}

/// One `t_finding` row, clipped to its columns. `issue_id` and `created_at` are the writer's: the
/// first is the backlog's answer for this finding, the second the moment of the write.
#[derive(Debug, Clone, PartialEq)]
pub struct FindingRow {
    pub scan_id: i64,
    pub kind: FindingType,
    /// `varchar(50)`.
    pub source: String,
    /// `varchar(255)`.
    pub identifier: Option<String>,
    pub severity: Severity,
    /// `varchar(255)`.
    pub package_name: Option<String>,
    /// `varchar(255)`.
    pub package_version: Option<String>,
    /// `varchar(255)`.
    pub purl: Option<String>,
    /// `varchar(500)`.
    pub file_path: Option<String>,
    pub line: Option<i32>,
    pub is_direct_dependency: Option<bool>,
    /// `varchar(3)`, **not clipped**, as in Java: the scanners write `A01`…`A10`, and a longer value
    /// fails the write on both control planes.
    pub owasp_category: Option<String>,
    /// `varchar(255)`: canonical comma-separated CWE list (`CWE-22,CWE-89`).
    pub cwes: Option<String>,
    /// `varchar(255)`: canonical comma-separated OWASP ASVS requirement IDs (`V1.2.4,V5.3.2`).
    pub asvs_refs: Option<String>,
    pub epss_score: Option<f64>,
    pub cvss_score: Option<f64>,
    /// `varchar(255)`.
    pub cvss_vector: Option<String>,
    /// `varchar(50)`.
    pub fix_state: Option<String>,
    /// `varchar(255)`.
    pub fix_versions: Option<String>,
    /// `varchar(500)`.
    pub link: Option<String>,
    pub is_kev: bool,
    /// `text`, clipped to `BoundedText.TEXT_MAX`.
    pub description: Option<String>,
    /// `varchar(200)`.
    pub tool: Option<String>,
    /// `varchar(100)`.
    pub tool_name: Option<String>,
    /// `varchar(100)`.
    pub tool_version: Option<String>,
    /// `varchar(500)`: Rust's column (its V3).
    pub suppressed_in_source: Option<String>,
}

/// A scan's findings, twice: `rows[i]` is `observation.findings[i]` clipped, and the backlog's
/// `Reconciliation::issue_ids[i]` is the issue both are an occurrence of.
#[derive(Debug, Clone, PartialEq)]
pub struct Observed {
    pub rows: Vec<FindingRow>,
    pub observation: Observation,
}

impl Observed {
    /// `ExaminedTypes.write`: the very set the backlog resolves against, kept on the scan.
    #[must_use]
    pub fn examined_types(&self) -> String {
        crate::scan_result::examined_types(&self.observation.scanned_types)
    }
}

/// `BoundedText.TEXT_MAX`: what a `text` column holds on MySQL with room to spare.
pub const TEXT_MAX: usize = 16_000;

/// The vulnerability identifiers enrichment is asked about — sorted, distinct, never blank. Only
/// vulnerabilities: a secret's rule id means nothing to either catalogue, and sending it would leak a
/// rule name for no answer. Asked **before** the writing transaction opens.
#[must_use]
pub fn vulnerability_identifiers(artifacts: &ScanArtifacts) -> Vec<String> {
    artifacts
        .dependencies
        .iter()
        .flatten()
        .filter_map(|dependency| dependency.identifier.clone())
        .filter(|identifier| !java_strip(identifier).is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// `ScanIngestor.downgradeLowConfidence`: a low-confidence rule drops one rank and is never removed —
/// removing it would make the finding disappear and come back as new, triage lost, the day the
/// metadata changes. Exactly `LOW`, upper case, as the rule's metadata spells it.
#[must_use]
pub fn downgrade_low_confidence(severity: Severity, confidence: Option<&str>) -> Severity {
    if confidence != Some("LOW") {
        return severity;
    }
    match severity {
        Severity::Critical => Severity::High,
        Severity::High => Severity::Medium,
        Severity::Medium | Severity::Low => Severity::Low,
        Severity::Negligible | Severity::Unknown => severity,
    }
}

/// What a scan examined beyond its artifacts. `Default` is neither: both types left undeclared.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Extra<'a> {
    /// The licence list, `None` with no licence source (Java's `Optional<LicenseSource>` empty — a
    /// fixture). With one, the type is declared **as soon as the SBOM is a catalogue**: no remote service
    /// is involved, so "no finding" is true — an empty list included, whose old findings resolve.
    pub licenses: Option<&'a Blocklist>,
    /// The end-of-life findings, `None` when the step did not run — no catalogue, detection off, or a
    /// lookup that failed, even partly. `Some(&[])` declares the type: ran, found nothing.
    pub end_of_life: Option<&'a [EndOfLifeFinding]>,
}

/// The findings of one scan, and what it examined — neither licences nor end of life ([`observe_with`]).
///
/// `enrichment` is what `vulnerability_identifiers` were looked up as, or `None` when enrichment is
/// off or there was nothing to ask: the findings then keep no score and no exploited flag.
#[must_use]
pub fn observe(
    scan_id: i64,
    target: ScanTarget,
    artifacts: &ScanArtifacts,
    enrichment: Option<&Enrichment>,
) -> Observed {
    observe_with(scan_id, target, artifacts, enrichment, Extra::default())
}

/// [`observe`], with what the scan examined beyond its artifacts: the licence and end-of-life findings
/// join the others after the plugins' — Java's order — and their types are declared as [`Extra`] says.
#[must_use]
pub fn observe_with(
    scan_id: i64,
    target: ScanTarget,
    artifacts: &ScanArtifacts,
    enrichment: Option<&Enrichment>,
    extra: Extra<'_>,
) -> Observed {
    let mut findings = Vec::new();
    let mut scanned_types = BTreeSet::new();
    let mut scanned_tools = BTreeSet::new();
    let mut descriptions = BTreeMap::new();
    // Built once and asked per finding: the graph belongs to the whole SBOM.
    let graph = DependencyGraph::of_sbom(artifacts.sbom.as_ref());
    let base = |kind, source: &str, identifier: Option<&String>| Whole {
        kind,
        source: source.to_owned(),
        identifier: identifier.cloned(),
        ..Whole::default()
    };

    if let Some(dependencies) = &artifacts.dependencies {
        scanned_types.insert(FindingType::Vulnerability);
        for dependency in dependencies {
            if let Some(description) = &dependency.description {
                descriptions.insert(
                    dependency.identifier.clone().unwrap_or_default(),
                    description.clone(),
                );
            }
            findings.push(Whole {
                severity: dependency.severity,
                package_name: dependency.package_name.clone(),
                package_version: dependency.installed_version.clone(),
                fix_versions: dependency.fix_versions.clone(),
                link: dependency.reference_url.clone(),
                purl: dependency.purl.clone(),
                direct_dependency: graph
                    .of(
                        dependency.purl.as_deref(),
                        dependency.package_name.as_deref(),
                        dependency.installed_version.as_deref(),
                    )
                    .column(),
                ..base(
                    FindingType::Vulnerability,
                    "grype",
                    dependency.identifier.as_ref(),
                )
            });
        }
    }

    if let Some(secrets) = &artifacts.secrets {
        scanned_types.insert(FindingType::Secret);
        // One finding per place: the same secret seen by two rules is still one key to revoke. A
        // missing file and an empty one share their place, as `"" + ":" + line` does in Java.
        let mut places = HashSet::new();
        for secret in secrets {
            if places.insert((secret.file.clone().unwrap_or_default(), secret.line)) {
                findings.push(Whole {
                    // There is no severity to grade, only a key to revoke.
                    severity: Severity::High,
                    file_path: secret.file.clone(),
                    line: Some(secret.line),
                    description: secret.description.clone(),
                    suppressed_in_source: secret.suppressed_in_source.clone(),
                    ..base(FindingType::Secret, "gitleaks", secret.rule.as_ref())
                });
            }
        }
    }

    if let Some(checks) = &artifacts.iac {
        scanned_types.insert(FindingType::Iac);
        for check in checks {
            findings.push(Whole {
                severity: Severity::Medium,
                file_path: check.file.clone(),
                line: Some(check.line),
                description: check.check_name.clone(),
                link: check.guideline.clone(),
                suppressed_in_source: check.suppressed_in_source.clone(),
                ..base(FindingType::Iac, "checkov", check.check_id.as_ref())
            });
        }
    }

    if let Some(results) = &artifacts.sast {
        // One pass looks for security and for quality: declaring only one would resolve the other's
        // whole history.
        scanned_types.insert(FindingType::Sast);
        scanned_types.insert(FindingType::Quality);
        for result in results {
            let kind = if result.category.as_deref() == Some("security") {
                FindingType::Sast
            } else {
                FindingType::Quality
            };
            findings.push(Whole {
                severity: downgrade_low_confidence(result.severity, result.confidence.as_deref()),
                file_path: result.file.clone(),
                line: Some(result.line),
                description: result.message.clone(),
                // Declared by the rule, never guessed: `None` keeps it out of a category nobody claimed.
                owasp_category: result.owasp_category.clone(),
                cwes: result.cwes.clone(),
                asvs_refs: result.asvs_refs.clone(),
                suppressed_in_source: result.suppressed_in_source.clone(),
                ..base(kind, "semgrep", result.rule_id.as_ref())
            });
        }
    }

    // Each plugin in its own scope, and only the ones that produced: a clean report resolves that
    // plugin's issues on this target, never the type's.
    for produced in artifacts.plugins.iter().filter_map(|step| match step {
        crate::scan_artifacts::PluginStep::Produced(produced) => Some(produced),
        _ => None,
    }) {
        scanned_tools.insert(produced.tool.as_str().to_owned());
        for result in &produced.findings {
            findings.push(Whole {
                // Medium when the body carries none: unknown ranks below every threshold and would
                // exempt the finding from any gate asking for plugins.
                severity: result.severity.unwrap_or(Severity::Medium),
                file_path: result.file.clone(),
                line: result.line,
                description: result.message.clone(),
                owasp_category: result.owasp_category.clone(),
                cwes: result.cwes.clone(),
                asvs_refs: result.asvs_refs.clone(),
                tool: Some(produced.tool.as_str().to_owned()),
                tool_name: produced.tool_name.clone(),
                tool_version: produced.tool_version.clone(),
                ..base(
                    FindingType::Plugin,
                    &produced.plugin_id,
                    result.rule_id.as_ref(),
                )
            });
        }
    }

    // Present only when detection was on, the SBOM a catalogue and every lookup answered: without any
    // of the three nothing was observed, and declaring the type would resolve its whole history. The
    // rows carry no directness, as in Java; the sentence goes to the issue through the descriptions.
    if let Some(found) = extra.end_of_life {
        scanned_types.insert(FindingType::Eol);
        for finding in found {
            descriptions.insert(finding.identifier(), finding.description());
            findings.push(Whole {
                severity: finding.severity,
                package_name: Some(finding.label.clone()),
                package_version: Some(finding.version.clone()),
                purl: finding.purl.clone(),
                fix_state: Some(finding.fix_state().to_owned()),
                fix_versions: finding.recommended.clone(),
                link: Some(finding.link()),
                ..base(
                    FindingType::Eol,
                    crate::end_of_life::SOURCE,
                    Some(&finding.identifier()),
                )
            });
        }
    }

    // Licences are read from the same SBOM, with no network call: declared as soon as it is a
    // catalogue. A document of another shape declares nothing — read as a catalogue of nothing, it
    // would resolve every licence issue of the target.
    if let (Some(blocklist), Some(catalogue)) = (
        extra.licenses,
        artifacts.sbom.as_ref().and_then(Catalogue::of),
    ) {
        scanned_types.insert(FindingType::License);
        for violation in blocklist.violations(&catalogue) {
            findings.push(Whole {
                // Medium, not high: a forbidden licence is a legal decision somebody has to take, not an
                // exploitable flaw; graded higher, it would fail builds over a decision that is not
                // technical.
                severity: Severity::Medium,
                // Declared or dragged in: the answer changes what can be done about it.
                direct_dependency: graph
                    .of(
                        violation.purl.as_deref(),
                        violation.package_name.as_deref(),
                        violation.package_version.as_deref(),
                    )
                    .column(),
                package_name: violation.package_name,
                package_version: violation.package_version,
                purl: violation.purl,
                ..base(
                    FindingType::License,
                    crate::licenses::SOURCE,
                    Some(&violation.license),
                )
            });
        }
    }

    // Before the backlog sees them: a window in which the gate sees a vulnerability without its
    // exploited flag is a green verdict on an actively exploited one.
    if let Some(found) = enrichment {
        enrich(found, &mut findings);
    }

    Observed {
        rows: findings.iter().map(|whole| whole.row(scan_id)).collect(),
        observation: Observation {
            scan_id,
            target,
            findings: findings.into_iter().map(Whole::observed).collect(),
            scanned_types,
            scanned_tools,
            descriptions,
        },
    }
}

/// Only a known score is written — `None` would erase the one the previous scan obtained, through the
/// issue it refreshes — and the flag is the catalogue's word, `false` for an identifier it lacks.
fn enrich(found: &Enrichment, findings: &mut [Whole]) {
    for finding in findings
        .iter_mut()
        .filter(|finding| finding.kind == FindingType::Vulnerability)
    {
        let Some(identifier) = finding
            .identifier
            .as_deref()
            .filter(|identifier| !java_strip(identifier).is_empty())
        else {
            continue;
        };
        if let Some(score) = found.epss_scores.get(identifier) {
            finding.epss_score = Some(*score);
        }
        finding.kev = found.exploited.contains(identifier);
    }
}

/// A finding before any column has clipped it — `FindingEntity` as `ScanIngestor` fills it.
#[derive(Debug, Clone, PartialEq)]
struct Whole {
    kind: FindingType,
    source: String,
    identifier: Option<String>,
    severity: Severity,
    package_name: Option<String>,
    package_version: Option<String>,
    purl: Option<String>,
    file_path: Option<String>,
    line: Option<i32>,
    direct_dependency: Option<bool>,
    owasp_category: Option<String>,
    cwes: Option<String>,
    asvs_refs: Option<String>,
    epss_score: Option<f64>,
    fix_state: Option<String>,
    fix_versions: Option<String>,
    link: Option<String>,
    kev: bool,
    description: Option<String>,
    tool: Option<String>,
    tool_name: Option<String>,
    tool_version: Option<String>,
    suppressed_in_source: Option<String>,
}

impl Default for Whole {
    fn default() -> Self {
        Self {
            kind: FindingType::Vulnerability,
            source: String::new(),
            identifier: None,
            severity: Severity::Unknown,
            package_name: None,
            package_version: None,
            purl: None,
            file_path: None,
            line: None,
            direct_dependency: None,
            owasp_category: None,
            cwes: None,
            asvs_refs: None,
            epss_score: None,
            fix_state: None,
            fix_versions: None,
            link: None,
            kev: false,
            description: None,
            tool: None,
            tool_name: None,
            tool_version: None,
            suppressed_in_source: None,
        }
    }
}

impl Whole {
    /// `ObservedFinding.of`. The contract's identifier is a `String`: a finding without one — a body
    /// written by hand — crosses as `""`, which the fingerprint already reads as no identifier.
    fn observed(self) -> ObservedFinding {
        ObservedFinding {
            kind: self.kind,
            source: self.source,
            identifier: self.identifier,
            severity: self.severity,
            package_name: self.package_name,
            package_version: self.package_version,
            purl: self.purl,
            file_path: self.file_path,
            line: self.line,
            direct_dependency: self.direct_dependency,
            owasp_category: self.owasp_category,
            cwes: self.cwes,
            asvs_refs: self.asvs_refs,
            epss_score: self.epss_score,
            cvss_score: None,
            cvss_vector: None,
            fix_state: self.fix_state,
            fix_versions: self.fix_versions,
            link: self.link,
            kev: self.kev,
            description: self.description,
            tool: self.tool,
            tool_name: self.tool_name,
            tool_version: self.tool_version,
            suppressed_in_source: self.suppressed_in_source,
        }
    }

    /// `ScanIngestor.fitToColumns`: cut to each column's width in UTF-16 units, never half a pair.
    fn row(&self, scan_id: i64) -> FindingRow {
        let clip = |value: &Option<String>, width: usize| {
            value
                .as_deref()
                .map(|value| truncate_utf16(value, width).to_owned())
        };
        FindingRow {
            scan_id,
            kind: self.kind,
            source: truncate_utf16(&self.source, 50).to_owned(),
            identifier: clip(&self.identifier, 255),
            severity: self.severity,
            package_name: clip(&self.package_name, 255),
            package_version: clip(&self.package_version, 255),
            purl: clip(&self.purl, 255),
            file_path: clip(&self.file_path, 500),
            line: self.line,
            is_direct_dependency: self.direct_dependency,
            owasp_category: self.owasp_category.clone(),
            cwes: clip(&self.cwes, 255),
            asvs_refs: clip(&self.asvs_refs, 255),
            epss_score: self.epss_score,
            cvss_score: None,
            cvss_vector: None,
            fix_state: clip(&self.fix_state, 50),
            fix_versions: clip(&self.fix_versions, 255),
            link: clip(&self.link, 500),
            is_kev: self.kev,
            description: clip(&self.description, TEXT_MAX),
            tool: clip(&self.tool, 200),
            tool_name: clip(&self.tool_name, 100),
            tool_version: clip(&self.tool_version, 100),
            suppressed_in_source: clip(&self.suppressed_in_source, 500),
        }
    }
}

#[cfg(test)]
mod tests;
