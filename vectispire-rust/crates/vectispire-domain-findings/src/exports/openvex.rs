//! OpenVEX v0.2.0 — Java's `OpenVexDocument`, `OpenVexStatement` and the three documents built on them:
//! a target's triage (`OpenVexExport`), a scan's findings and the estate's CVEs (`VexGeneratorService`).
//!
//! **Products are objects** (`{"@id": …}`), as v0.2.0 says; **the statement's timestamp is when the
//! decision was made**, not when the file was assembled; **reachability is not read**: nothing computes
//! it, and a claim about a call graph nobody followed is not made here.

use super::FindingRecord;
use super::disposition::{VexDisposition, VexJustification, will_not_fix_statement};
use super::exportable::{ExportableIssue, IssueRecord};
use super::java::{is_cve, present};
use crate::issue::FindingType;
use crate::scan_view::ScanRecord;
use serde::Serialize;
use std::collections::BTreeMap;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::wire_enum;

pub const CONTEXT: &str = "https://openvex.dev/ns/v0.2.0";

/// Written whole, `role` included when absent: Java's record carries no `NON_NULL`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OpenVexDocument {
    #[serde(rename = "@context")]
    pub context: &'static str,
    #[serde(rename = "@id")]
    pub id: String,
    pub author: String,
    pub role: Option<&'static str>,
    pub timestamp: Instant,
    pub version: i32,
    pub tooling: &'static str,
    pub statements: Vec<Statement>,
}

wire_enum! {
    pub enum VexStatus {
        NotAffected => "not_affected",
        Affected => "affected",
        Fixed => "fixed",
        UnderInvestigation => "under_investigation",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Statement {
    pub vulnerability: BTreeMap<&'static str, String>,
    pub products: Vec<Product>,
    pub status: VexStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub justification: Option<VexJustification>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub impact_statement: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_statement: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_notes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<Instant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Product {
    #[serde(rename = "@id")]
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identifiers: Option<BTreeMap<&'static str, String>>,
}

impl Statement {
    fn about(identifier: &str, product: Product, status: VexStatus) -> Self {
        Self {
            vulnerability: BTreeMap::from([("name", identifier.to_owned())]),
            products: vec![product],
            status,
            justification: None,
            impact_statement: None,
            action_statement: None,
            status_notes: None,
            timestamp: None,
        }
    }
}

fn product(id: &str) -> Product {
    Product {
        id: id.to_owned(),
        identifiers: None,
    }
}

/// What the per-target document says of its publisher.
#[derive(Debug, Clone, Copy)]
pub struct OpenVexOptions<'a> {
    pub author: &'a str,
    /// The product every statement is about: the target's name.
    pub product_id: &'a str,
    pub document_id: &'a str,
    pub timestamp: Instant,
}

/// A fleet document's header: the control plane as author.
fn fleet(id: String, timestamp: Instant, statements: Vec<Statement>) -> OpenVexDocument {
    OpenVexDocument {
        context: CONTEXT,
        id,
        author: "Vectispire ASPM Control Plane".to_owned(),
        role: Some("Document Creator"),
        timestamp,
        version: 1,
        tooling: "Vectispire ASPM",
        statements,
    }
}

/// A finding's or an issue's package URL, else `pkg:generic/name@version`.
fn purl_of(purl: Option<&str>, package: Option<&str>, version: Option<&str>) -> String {
    present(purl).map_or_else(
        || {
            format!(
                "pkg:generic/{}@{}",
                package.unwrap_or("unknown"),
                version.unwrap_or("latest")
            )
        },
        str::to_owned,
    )
}

impl OpenVexDocument {
    /// A target's vulnerabilities that carry an identifier: VEX is defined over vulnerability
    /// identifiers, and an anonymous statement is not one.
    #[must_use]
    pub fn for_target(issues: &[ExportableIssue], options: OpenVexOptions<'_>) -> Self {
        let statements = issues
            .iter()
            .filter(|issue| issue.kind == Some(FindingType::Vulnerability))
            .filter_map(|issue| present(issue.identifier.as_deref()).map(|id| (issue, id)))
            .map(|(issue, identifier)| {
                let disposition = VexDisposition::of(
                    Some(issue.triage_status),
                    issue.triage_justification.as_deref(),
                    issue.resolved,
                );
                let comment = present(issue.triage_comment.as_deref());
                let status = match disposition {
                    VexDisposition::NotAffected(_) => VexStatus::NotAffected,
                    VexDisposition::Affected | VexDisposition::WillNotFix => VexStatus::Affected,
                    VexDisposition::Fixed => VexStatus::Fixed,
                    VexDisposition::UnderInvestigation => VexStatus::UnderInvestigation,
                };
                Statement {
                    justification: disposition.justification(),
                    impact_statement: (status == VexStatus::NotAffected)
                        .then(|| comment.map(str::to_owned))
                        .flatten(),
                    // For `affected` the free text is the action; for an accepted risk the action is
                    // saying so, which OpenVEX has no status of its own for.
                    action_statement: match disposition {
                        VexDisposition::WillNotFix => Some(will_not_fix_statement(comment)),
                        VexDisposition::Affected => comment.map(str::to_owned),
                        _ => None,
                    },
                    timestamp: issue.triaged_at.or(issue.last_seen_at),
                    ..Statement::about(
                        // The identifier as stored: `isBlank` decides, the value is not trimmed.
                        identifier,
                        Product {
                            id: options.product_id.to_owned(),
                            identifiers: present(issue.purl.as_deref())
                                .map(|purl| BTreeMap::from([("purl", purl.to_owned())])),
                        },
                        status,
                    )
                }
            })
            .collect();
        Self {
            context: CONTEXT,
            id: options.document_id.to_owned(),
            author: options.author.to_owned(),
            role: None,
            timestamp: options.timestamp,
            version: 1,
            tooling: "Vectispire",
            statements,
        }
    }

    /// A scan's CVE findings, each under investigation: clearing a component is a person's triage, which
    /// a finding does not carry.
    #[must_use]
    pub fn for_scan(scan: &ScanRecord, findings: &[FindingRecord]) -> Self {
        let statements = findings
            .iter()
            .filter(|f| is_cve(f.identifier.as_deref()))
            .map(|finding| Statement {
                action_statement: Some("Awaiting contextual triage.".to_owned()),
                ..Statement::about(
                    finding.identifier.as_deref().unwrap_or_default(),
                    product(&purl_of(
                        finding.purl.as_deref(),
                        finding.package_name.as_deref(),
                        finding.package_version.as_deref(),
                    )),
                    VexStatus::UnderInvestigation,
                )
            })
            .collect();
        fleet(
            format!(
                "https://vectispire.internal/api/v1/vex/scans/{}/openvex.json",
                scan.id
            ),
            scan.created_at,
            statements,
        )
    }

    /// The estate's CVE issues — narrowed to the caller's before this is called.
    #[must_use]
    pub fn aggregate(issues: &[IssueRecord], at: Instant) -> Self {
        let statements = issues
            .iter()
            .filter(|i| is_cve(i.identifier.as_deref()))
            .map(|issue| {
                let cve = issue.identifier.as_deref().unwrap_or_default();
                let purl = purl_of(
                    issue.purl.as_deref(),
                    issue.package_name.as_deref(),
                    issue.package_version.as_deref(),
                );
                let comment = present(issue.triage_comment.as_deref());
                let about = |status| Statement::about(cve, product(&purl), status);
                match VexDisposition::of_stored(
                    &issue.triage_status,
                    issue.triage_justification.as_deref(),
                    issue.resolved_ignoring_case(),
                ) {
                    VexDisposition::Fixed => Statement {
                        status_notes: Some("Remediated and verified resolved.".to_owned()),
                        ..about(VexStatus::Fixed)
                    },
                    VexDisposition::NotAffected(justification) => Statement {
                        justification: Some(justification),
                        impact_statement: comment.map(str::to_owned),
                        ..about(VexStatus::NotAffected)
                    },
                    VexDisposition::WillNotFix => Statement {
                        action_statement: Some(will_not_fix_statement(comment)),
                        ..about(VexStatus::Affected)
                    },
                    VexDisposition::Affected => Statement {
                        action_statement: Some("Open issue awaiting remediation.".to_owned()),
                        ..about(VexStatus::Affected)
                    },
                    VexDisposition::UnderInvestigation => Statement {
                        status_notes: Some("Awaiting triage.".to_owned()),
                        ..about(VexStatus::UnderInvestigation)
                    },
                }
            })
            .collect();
        fleet(
            "https://vectispire.internal/api/v1/vex/aggregate/openvex.json".to_owned(),
            at,
            statements,
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::issue::TriageStatus;
    use vectispire_kernel::jackson_json::to_jackson_vec;

    fn options() -> OpenVexOptions<'static> {
        OpenVexOptions {
            author: "Vectispire",
            product_id: "pkg:generic/product",
            document_id: "urn:vectispire:doc:1",
            timestamp: Instant::parse("2026-08-10T08:00:00.000Z").unwrap(),
        }
    }

    fn vulnerability() -> ExportableIssue {
        ExportableIssue {
            kind: Some(FindingType::Vulnerability),
            identifier: Some("CVE-2024-1".to_owned()),
            ..ExportableIssue::default()
        }
    }

    fn only(issue: ExportableIssue) -> Statement {
        OpenVexDocument::for_target(&[issue], options())
            .statements
            .remove(0)
    }

    #[test]
    fn only_identified_vulnerabilities_make_a_statement() {
        let doc = OpenVexDocument::for_target(
            &[
                vulnerability(),
                ExportableIssue {
                    kind: Some(FindingType::Secret),
                    identifier: Some("aws-key".to_owned()),
                    ..ExportableIssue::default()
                },
                ExportableIssue {
                    identifier: None,
                    ..vulnerability()
                },
            ],
            options(),
        );
        assert_eq!(doc.statements.len(), 1);
        assert_eq!(doc.statements[0].vulnerability["name"], "CVE-2024-1");
    }

    #[test]
    fn the_triage_is_spelled_in_openvex() {
        assert_eq!(only(vulnerability()).status, VexStatus::UnderInvestigation);
        assert_eq!(
            only(ExportableIssue {
                resolved: true,
                ..vulnerability()
            })
            .status,
            VexStatus::Fixed
        );
        let accepted = only(ExportableIssue {
            triage_status: TriageStatus::WillNotFix,
            triage_comment: Some("Isolated behind the gateway.".to_owned()),
            ..vulnerability()
        });
        assert_eq!(accepted.status, VexStatus::Affected);
        assert_eq!(accepted.justification, None);
        assert_eq!(
            accepted.action_statement.as_deref(),
            Some("Will not fix: the risk was accepted — Isolated behind the gateway.")
        );
        assert_eq!(
            only(ExportableIssue {
                triage_status: TriageStatus::NotAffected,
                ..vulnerability()
            })
            .status,
            VexStatus::UnderInvestigation
        );
    }

    #[test]
    fn free_text_goes_to_the_right_field() {
        let not_affected = only(ExportableIssue {
            triage_status: TriageStatus::NotAffected,
            triage_justification: Some("vulnerable_code_not_in_execute_path".to_owned()),
            triage_comment: Some("The parser is never reached.".to_owned()),
            ..vulnerability()
        });
        assert_eq!(
            not_affected.justification,
            Some(VexJustification::VulnerableCodeNotInExecutePath)
        );
        assert_eq!(
            not_affected.impact_statement.as_deref(),
            Some("The parser is never reached.")
        );
        assert_eq!(not_affected.action_statement, None);
        let affected = only(ExportableIssue {
            triage_status: TriageStatus::Affected,
            triage_comment: Some("Scheduled for the next release.".to_owned()),
            ..vulnerability()
        });
        assert_eq!(
            affected.action_statement.as_deref(),
            Some("Scheduled for the next release.")
        );
        assert_eq!(affected.justification, None);
    }

    #[test]
    fn serializes_with_the_specification_s_names_and_omits_what_is_absent() {
        let json = String::from_utf8(
            to_jackson_vec(&OpenVexDocument::for_target(&[vulnerability()], options())).unwrap(),
        )
        .unwrap();
        assert_eq!(
            json,
            "{\"@context\":\"https://openvex.dev/ns/v0.2.0\",\"@id\":\"urn:vectispire:doc:1\",\"author\":\"Vectispire\",\
             \"role\":null,\"timestamp\":\"2026-08-10T08:00:00Z\",\"version\":1,\"tooling\":\"Vectispire\",\"statements\":[\
             {\"vulnerability\":{\"name\":\"CVE-2024-1\"},\"products\":[{\"@id\":\"pkg:generic/product\"}],\
             \"status\":\"under_investigation\"}]}"
        );
    }
}
