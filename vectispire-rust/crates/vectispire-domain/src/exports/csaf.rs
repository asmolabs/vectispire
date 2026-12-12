//! OASIS CSAF 2.0, VEX profile — Java's `CsafDocument` and the three advisories built on it: a target's
//! triage (`CsafExport`), a scan's findings and the estate's CVEs (`CsafGeneratorService`).
//!
//! **The six tracking properties the schema requires are written by one function per advisory kind**,
//! `revision_history` among them — both of Java's models once omitted it and were refused by any
//! consumer validating against the schema.
//!
//! **A product is cleared only by a person's triage** ([`VexDisposition`]): never from the reachability
//! column, which a substring search once filled and which nothing computes any more.

use super::FindingRecord;
use super::disposition::{VexDisposition, will_not_fix_statement};
use super::exportable::{ExportableIssue, IssueRecord};
use super::java::{abs_hash, hash_map_order, is_cve, present};
use crate::scan_view::ScanRecord;
use serde::Serialize;
use vectispire_kernel::instant::Instant;

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CsafDocument {
    pub document: Document,
    pub product_tree: ProductTree,
    pub vulnerabilities: Vec<CsafVulnerability>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Document {
    pub category: &'static str,
    pub csaf_version: &'static str,
    pub title: String,
    pub publisher: Publisher,
    pub tracking: Tracking,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<Vec<Note>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Publisher {
    pub category: &'static str,
    pub name: String,
    pub namespace: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Tracking {
    pub current_release_date: String,
    pub initial_release_date: String,
    pub id: String,
    pub status: &'static str,
    pub version: &'static str,
    pub revision_history: Vec<Revision>,
    pub generator: Generator,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Revision {
    pub number: &'static str,
    pub date: String,
    pub summary: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Generator {
    pub engine: Engine,
    pub date: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Engine {
    pub name: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Note {
    pub category: &'static str,
    pub title: &'static str,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProductTree {
    pub full_product_names: Vec<FullProductName>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FullProductName {
    pub name: String,
    pub product_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_identification_helper: Option<ProductIdentificationHelper>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProductIdentificationHelper {
    pub purl: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CsafVulnerability {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cve: Option<String>,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<Vec<Note>>,
    pub product_status: ProductStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threats: Option<Vec<Threat>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flags: Option<Vec<Flag>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediations: Option<Vec<Remediation>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scores: Option<Vec<Score>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Threat {
    pub category: &'static str,
    pub details: String,
    pub product_ids: Vec<String>,
}

/// **Affected first**, as Java's record has it: a port moving the four lists across by position
/// publishes every vulnerable product as cleared, over the one field a consumer trusts unread.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProductStatus {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub known_affected: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub known_not_affected: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub under_investigation: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Flag {
    pub label: &'static str,
    pub product_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Remediation {
    pub category: &'static str,
    pub details: String,
    pub product_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Score {
    pub cvss_v3: CvssV3,
}

/// `Map.of("version", "3.1", "baseScore", score)` in Java, whose iteration order is drawn at each JVM
/// start: Java writes the two keys in either order from one run to the next. Here always this one.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct CvssV3 {
    pub version: &'static str,
    pub base_score: f64,
}

const GENERATED: &str = "Generated from the current triage state.";

fn tracking(id: String, at: Instant, version: Option<&str>) -> Tracking {
    let stamp = at.java_string();
    Tracking {
        current_release_date: stamp.clone(),
        initial_release_date: stamp.clone(),
        id,
        status: "final",
        version: "1.0.0",
        revision_history: vec![Revision {
            number: "1.0.0",
            date: stamp.clone(),
            summary: GENERATED,
        }],
        generator: Generator {
            engine: Engine {
                name: "Vectispire",
                version: version.map(str::to_owned),
            },
            date: stamp,
        },
    }
}

/// What the per-target advisory says of its producer and when.
#[derive(Debug, Clone, Copy)]
pub struct CsafOptions<'a> {
    pub target_name: &'a str,
    /// The publisher's name: the caller's `author`, else the configured one.
    pub author: &'a str,
    pub tool_version: Option<&'a str>,
    /// `VECTISPIRE_PUBLIC_URL`, or `https://vectispire.internal`.
    pub namespace: Option<&'a str>,
    pub generated_at: Instant,
}

/// A product's key in the per-target advisory: its package URL, else `name@version`.
fn package_key(issue: &ExportableIssue) -> String {
    match present(issue.purl.as_deref()) {
        Some(purl) => purl.to_owned(),
        None => format!(
            "{}@{}",
            issue.package_name.as_deref().unwrap_or("pkg"),
            issue.package_version.as_deref().unwrap_or("unknown")
        ),
    }
}

impl CsafDocument {
    /// A target's triage decisions: every issue of the target, each product once.
    #[must_use]
    pub fn for_target(issues: &[ExportableIssue], options: CsafOptions<'_>) -> Self {
        let target = present(Some(options.target_name)).unwrap_or("target");
        let author = present(Some(options.author)).unwrap_or("Vectispire");
        let namespace = present(options.namespace).unwrap_or("https://vectispire.internal");
        let now = options.generated_at;
        let stamp = now.java_string();
        let document = Document {
            category: "csaf_vex",
            csaf_version: "2.0",
            title: format!("VEX Security Advisory for {target}"),
            publisher: Publisher {
                category: "vendor",
                name: author.to_owned(),
                namespace: namespace.to_owned(),
            },
            tracking: tracking(
                format!(
                    "CSAF-{}-{}",
                    now.offset_date_time().unix_timestamp(),
                    abs_hash(target)
                ),
                now,
                present(options.tool_version),
            ),
            notes: Some(vec![Note {
                category: "summary",
                title: "Summary",
                text: format!("Security and triage assessment for {target}"),
            }]),
        };

        // The target itself is product 0; each package after it in order of first appearance.
        const TARGET_PRODUCT: &str = "CSAFPID-0000";
        let mut products = vec![FullProductName {
            name: target.to_owned(),
            product_id: TARGET_PRODUCT.to_owned(),
            product_identification_helper: None,
        }];
        let mut ids: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        for issue in issues {
            let key = package_key(issue);
            if ids.contains_key(&key) {
                continue;
            }
            let id = format!("CSAFPID-{:04}", ids.len() + 1);
            ids.insert(key, id.clone());
            products.push(FullProductName {
                name: format!(
                    "{}{}",
                    issue.package_name.as_deref().unwrap_or("package"),
                    issue
                        .package_version
                        .as_deref()
                        .map(|v| format!(" {v}"))
                        .unwrap_or_default()
                ),
                product_id: id,
                product_identification_helper: present(issue.purl.as_deref()).map(|purl| {
                    ProductIdentificationHelper {
                        purl: purl.to_owned(),
                    }
                }),
            });
        }

        let vulnerabilities = issues
            .iter()
            .map(|issue| {
                let product = ids
                    .get(&package_key(issue))
                    .cloned()
                    .unwrap_or_else(|| TARGET_PRODUCT.to_owned());
                let disposition = VexDisposition::of(
                    Some(issue.triage_status),
                    issue.triage_justification.as_deref(),
                    issue.resolved,
                );
                let mut status = ProductStatus::default();
                let mut flags = Vec::new();
                let mut remediations = Vec::new();
                match disposition {
                    VexDisposition::Affected => status.known_affected = Some(vec![product.clone()]),
                    VexDisposition::WillNotFix => {
                        status.known_affected = Some(vec![product.clone()]);
                        remediations.push(Remediation {
                            category: "no_fix_planned",
                            details: will_not_fix_statement(issue.triage_comment.as_deref()),
                            product_ids: vec![product.clone()],
                        });
                    }
                    VexDisposition::NotAffected(justification) => {
                        status.known_not_affected = Some(vec![product.clone()]);
                        // The recorded justification, word for word — CSAF's labels are OpenVEX's.
                        flags.push(Flag {
                            label: justification.wire_name(),
                            product_ids: vec![product.clone()],
                            date: Some(stamp.clone()),
                        });
                    }
                    VexDisposition::Fixed => status.fixed = Some(vec![product.clone()]),
                    VexDisposition::UnderInvestigation => {
                        status.under_investigation = Some(vec![product.clone()]);
                    }
                }
                let mut notes = Vec::new();
                if let Some(description) = present(issue.description.as_deref()) {
                    notes.push(Note {
                        category: "description",
                        title: "Vulnerability Details",
                        text: description.to_owned(),
                    });
                }
                if let Some(comment) = present(issue.triage_comment.as_deref()) {
                    notes.push(Note {
                        category: "details",
                        title: "Triage Justification Comment",
                        text: comment.to_owned(),
                    });
                }
                if let Some(fix) = present(issue.fix_versions.as_deref()) {
                    remediations.push(Remediation {
                        category: "vendor_fix",
                        details: format!("Upgrade to: {fix}"),
                        product_ids: vec![product.clone()],
                    });
                }
                CsafVulnerability {
                    cve: issue.identifier.clone(),
                    // Java's concatenation: an absent identifier reads "null".
                    title: format!(
                        "{} in {}",
                        issue.identifier.as_deref().unwrap_or("null"),
                        issue.package_name.as_deref().unwrap_or(target)
                    ),
                    notes: non_empty(notes),
                    product_status: status,
                    threats: None,
                    flags: non_empty(flags),
                    remediations: non_empty(remediations),
                    scores: issue.cvss_score.map(|base_score| {
                        vec![Score {
                            cvss_v3: CvssV3 {
                                version: "3.1",
                                base_score,
                            },
                        }]
                    }),
                }
            })
            .collect();

        Self {
            document,
            product_tree: ProductTree {
                full_product_names: products,
            },
            vulnerabilities,
        }
    }

    /// The header the scan's and the estate's advisories share — the control plane as publisher.
    fn fleet_document(title: String, id: String, at: Instant, version: Option<&str>) -> Document {
        Document {
            category: "csaf_vex",
            csaf_version: "2.0",
            title,
            publisher: Publisher {
                category: "vendor",
                name: "Vectispire Control Plane".to_owned(),
                namespace: "https://vectispire.internal".to_owned(),
            },
            tracking: tracking(id, at, version),
            notes: None,
        }
    }

    /// A scan's CVE findings, each product known affected: a finding carries no person's triage, so it
    /// clears nothing.
    #[must_use]
    pub fn for_scan(scan: &ScanRecord, findings: &[FindingRecord], version: Option<&str>) -> Self {
        let mut products = Vec::new();
        let mut vulnerabilities = Vec::new();
        for finding in findings.iter().filter(|f| is_cve(f.identifier.as_deref())) {
            let cve = finding.identifier.clone().unwrap_or_default();
            let (package, version) = package_and_version(
                finding.package_name.as_deref(),
                finding.package_version.as_deref(),
            );
            let product = fleet_product(package, version, finding.purl.as_deref());
            vulnerabilities.push(CsafVulnerability {
                title: format!("{cve} in {package}"),
                cve: Some(cve),
                notes: None,
                product_status: ProductStatus {
                    known_affected: Some(vec![product.product_id.clone()]),
                    ..ProductStatus::default()
                },
                threats: None,
                flags: None,
                remediations: None,
                scores: None,
            });
            products.push(product);
        }
        Self {
            document: Self::fleet_document(
                format!("Vectispire Scan #{} Security Advisory", scan.id),
                format!("VECTISPIRE-SCAN-{}", scan.id),
                scan.created_at,
                version,
            ),
            product_tree: ProductTree {
                full_product_names: in_hash_map_order(products),
            },
            vulnerabilities,
        }
    }

    /// The estate's CVE issues — the caller's estate, narrowed before this is called — each read as
    /// [`VexDisposition`] reads its triage.
    #[must_use]
    pub fn aggregate(issues: &[IssueRecord], at: Instant, version: Option<&str>) -> Self {
        let mut products = Vec::new();
        let mut vulnerabilities = Vec::new();
        for issue in issues.iter().filter(|i| is_cve(i.identifier.as_deref())) {
            let cve = issue.identifier.clone().unwrap_or_default();
            let (package, version) = package_and_version(
                issue.package_name.as_deref(),
                issue.package_version.as_deref(),
            );
            let product = fleet_product(package, version, issue.purl.as_deref());
            let id = product.product_id.clone();
            products.push(product);
            let disposition = VexDisposition::of_stored(
                &issue.triage_status,
                issue.triage_justification.as_deref(),
                issue.resolved_ignoring_case(),
            );
            let mut status = ProductStatus::default();
            let affected = match disposition {
                VexDisposition::NotAffected(_) => {
                    status.known_not_affected = Some(vec![id.clone()]);
                    false
                }
                VexDisposition::Fixed => {
                    status.fixed = Some(vec![id.clone()]);
                    false
                }
                VexDisposition::UnderInvestigation => {
                    status.under_investigation = Some(vec![id.clone()]);
                    false
                }
                VexDisposition::Affected | VexDisposition::WillNotFix => {
                    status.known_affected = Some(vec![id.clone()]);
                    true
                }
            };
            let justification = disposition.justification();
            vulnerabilities.push(CsafVulnerability {
                title: format!("{cve} in {package}"),
                cve: Some(cve),
                notes: justification.map(|justification| {
                    vec![Note {
                        category: "description",
                        title: "VEX Justification",
                        text: justification.wire_name().to_owned(),
                    }]
                }),
                product_status: status,
                threats: affected.then(|| {
                    vec![Threat {
                        category: "impact",
                        details: issue
                            .description
                            .clone()
                            .unwrap_or_else(|| "Identified vulnerable component.".to_owned()),
                        product_ids: vec![id.clone()],
                    }]
                }),
                flags: justification.map(|justification| {
                    vec![Flag {
                        label: justification.wire_name(),
                        product_ids: vec![id.clone()],
                        date: None,
                    }]
                }),
                // Known affected, no fix planned: CSAF's own words for an accepted risk.
                remediations: (disposition == VexDisposition::WillNotFix).then(|| {
                    vec![Remediation {
                        category: "no_fix_planned",
                        details: will_not_fix_statement(issue.triage_comment.as_deref()),
                        product_ids: vec![id.clone()],
                    }]
                }),
                scores: None,
            });
        }
        Self {
            document: Self::fleet_document(
                "Vectispire Aggregate Security Advisory".to_owned(),
                "VECTISPIRE-AGGREGATE-CSAF".to_owned(),
                at,
                version,
            ),
            product_tree: ProductTree {
                full_product_names: in_hash_map_order(products),
            },
            vulnerabilities,
        }
    }
}

fn non_empty<T>(items: Vec<T>) -> Option<Vec<T>> {
    (!items.is_empty()).then_some(items)
}

/// A package and its version as the fleet documents name them: `unknown` and `latest` when absent.
pub(crate) fn package_and_version<'a>(
    package: Option<&'a str>,
    version: Option<&'a str>,
) -> (&'a str, &'a str) {
    (package.unwrap_or("unknown"), version.unwrap_or("latest"))
}

/// A product of the fleet documents, named by the hash of `package@version` — Java's
/// `"CSAFPID-" + Math.abs((pkg + "@" + version).hashCode())`.
fn fleet_product(package: &str, version: &str, purl: Option<&str>) -> FullProductName {
    let product_id = format!("CSAFPID-{}", abs_hash(&format!("{package}@{version}")));
    FullProductName {
        name: format!("{package} {version}"),
        product_id,
        product_identification_helper: Some(ProductIdentificationHelper {
            purl: purl.map_or_else(|| format!("pkg:generic/{package}@{version}"), str::to_owned),
        }),
    }
}

/// The products as Java's `HashMap<productId, _>` filled with `putIfAbsent` hands them back: the first
/// of each id, in the map's iteration order.
fn in_hash_map_order(products: Vec<FullProductName>) -> Vec<FullProductName> {
    let keys: Vec<&str> = products.iter().map(|p| p.product_id.as_str()).collect();
    let order = hash_map_order(&keys);
    let mut slots: Vec<Option<FullProductName>> = products.into_iter().map(Some).collect();
    order
        .into_iter()
        .filter_map(|index| slots.get_mut(index).and_then(Option::take))
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::issue::{FindingType, Severity, TriageStatus};
    use vectispire_kernel::jackson_json::to_jackson_vec;

    fn at(text: &str) -> Instant {
        Instant::parse(text).unwrap()
    }

    fn options(now: Instant) -> CsafOptions<'static> {
        CsafOptions {
            target_name: "my-target",
            author: "Security Team",
            tool_version: Some("1.0.0"),
            namespace: Some("https://example.com"),
            generated_at: now,
        }
    }

    #[test]
    fn builds_a_csaf_2_0_vex_document() {
        let cve1 = ExportableIssue {
            id: 1,
            identifier: Some("CVE-2021-44228".to_owned()),
            kind: Some(FindingType::Vulnerability),
            severity: Severity::Critical,
            cvss_score: Some(10.0),
            package_name: Some("log4j-core".to_owned()),
            package_version: Some("2.14.1".to_owned()),
            purl: Some("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1".to_owned()),
            triage_status: TriageStatus::NotAffected,
            triage_justification: Some("component_not_present".to_owned()),
            triage_comment: Some("Subsystem removed in deployment.".to_owned()),
            fix_versions: Some("2.17.1".to_owned()),
            ..ExportableIssue::default()
        };
        let cve2 = ExportableIssue {
            id: 2,
            identifier: Some("CVE-2022-22965".to_owned()),
            kind: Some(FindingType::Vulnerability),
            severity: Severity::High,
            cvss_score: Some(8.8),
            package_name: Some("spring-beans".to_owned()),
            package_version: Some("5.3.17".to_owned()),
            triage_status: TriageStatus::Affected,
            ..ExportableIssue::default()
        };
        let doc = CsafDocument::for_target(&[cve1, cve2], options(at("2026-08-22T10:00:00Z")));
        assert_eq!(doc.document.category, "csaf_vex");
        assert_eq!(doc.document.csaf_version, "2.0");
        assert_eq!(doc.product_tree.full_product_names.len(), 3);
        assert_eq!(doc.vulnerabilities.len(), 2);
        let v1 = &doc.vulnerabilities[0];
        assert_eq!(v1.cve.as_deref(), Some("CVE-2021-44228"));
        assert!(v1.product_status.known_not_affected.is_some());
        assert_eq!(v1.flags.as_ref().unwrap()[0].label, "component_not_present");
        assert!(
            doc.vulnerabilities[1]
                .product_status
                .known_affected
                .is_some()
        );
    }

    #[test]
    fn an_accepted_risk_has_no_fix_planned_and_a_pending_request_is_under_investigation() {
        let accepted = ExportableIssue {
            id: 1,
            fingerprint: Some("a".to_owned()),
            kind: Some(FindingType::Vulnerability),
            identifier: Some("CVE-2026-0001".to_owned()),
            severity: Severity::High,
            purl: Some("pkg:maven/org.example/a@1.0".to_owned()),
            triage_status: TriageStatus::WillNotFix,
            triage_comment: Some("Isolated behind the gateway.".to_owned()),
            ..ExportableIssue::default()
        };
        let pending = ExportableIssue {
            id: 2,
            fingerprint: Some("b".to_owned()),
            kind: Some(FindingType::Vulnerability),
            identifier: Some("CVE-2026-0002".to_owned()),
            severity: Severity::High,
            purl: Some("pkg:maven/org.example/b@1.0".to_owned()),
            triage_status: TriageStatus::PendingApproval,
            triage_justification: Some("component_not_present".to_owned()),
            ..ExportableIssue::default()
        };
        let doc =
            CsafDocument::for_target(&[accepted, pending], options(at("2026-10-10T12:00:00Z")));
        let first = &doc.vulnerabilities[0];
        assert!(first.product_status.known_affected.is_some());
        assert_eq!(first.product_status.known_not_affected, None);
        assert_eq!(
            first.remediations.as_ref().unwrap()[0].category,
            "no_fix_planned"
        );
        assert!(
            doc.vulnerabilities[1]
                .product_status
                .under_investigation
                .is_some()
        );
        assert_eq!(
            doc.vulnerabilities[1].product_status.known_not_affected,
            None
        );
    }

    #[test]
    fn carries_every_property_its_schema_makes_mandatory() {
        let doc = CsafDocument::for_target(
            &[ExportableIssue {
                fingerprint: Some("fp".to_owned()),
                kind: Some(FindingType::Vulnerability),
                identifier: Some("CVE-2026-0001".to_owned()),
                ..ExportableIssue::default()
            }],
            CsafOptions {
                target_name: "paiement-api",
                author: "Example Corp",
                tool_version: Some("4.2.0"),
                namespace: Some("https://example.invalid"),
                generated_at: at("2026-09-14T08:00:00Z"),
            },
        );
        let json: serde_json::Value =
            serde_json::from_slice(&to_jackson_vec(&doc).unwrap()).unwrap();
        for required in ["category", "csaf_version", "publisher", "title", "tracking"] {
            assert!(
                json["document"].get(required).is_some(),
                "/document/{required}"
            );
        }
        for required in [
            "current_release_date",
            "id",
            "initial_release_date",
            "revision_history",
            "status",
            "version",
        ] {
            assert!(
                json["document"]["tracking"].get(required).is_some(),
                "{required}"
            );
        }
        let history = &json["document"]["tracking"]["revision_history"][0];
        assert!(
            history.get("date").is_some()
                && history.get("number").is_some()
                && history.get("summary").is_some()
        );
    }
}
