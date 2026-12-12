//! Two scans' inventories and vulnerabilities compared — Java's `SbomDiffService`.
//!
//! **The licence is read, and unknown when nothing declares it**: the build's declaration on a component
//! row, else the scanner's SBOM (`license_policy::declared_or_unknown`). A licence change is never one a
//! guess invented.
//!
//! **An unreadable SBOM refuses the comparison** ([`UnreadableSbom`], 409): compared as empty it read as
//! every component removed, or as "no change" against another unreadable one (decision 0007).
//!
//! **A screen's route**: camelCase, and the vulnerability deltas in one order — introduced and persistent
//! by identifier and package, then the resolved — where Java answered them in a hash map's.

use crate::exports::java::compare_utf16;
use crate::json_tree::JsonNode;
use crate::license_policy::{UNDECLARED, declared_or_unknown};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use vectispire_kernel::text::java_strip;
use vectispire_kernel::wire_enum;

/// A scan's SBOM did not parse: the two scans are not compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "The SBOM of scan {0} cannot be read, so the two scans are not compared: a comparison without it would \
     read as components removed or as no change, neither of which anybody saw."
)]
pub struct UnreadableSbom(pub i64);

/// A `t_component` row of a scan, as the diff reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentRow {
    pub name: String,
    pub version: Option<String>,
    pub purl: Option<String>,
    pub kind: Option<String>,
    pub direct: Option<bool>,
    /// The version the scanner listed it under, where a build SBOM changed it (decision 0039).
    pub scanned_version: Option<String>,
    pub declared_license: Option<String>,
}

/// A finding of a scan, as the diff reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingRow {
    pub kind: String,
    pub identifier: Option<String>,
    pub severity: Option<String>,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub file_path: Option<String>,
}

/// One side of the comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanSide {
    pub id: i64,
    /// The project version the scan read; `scan-<id>` stands for it when it read none.
    pub version: Option<String>,
    pub sbom: Option<String>,
    /// In id order: a name listed twice keeps the later row, as Java's map did.
    pub components: Vec<ComponentRow>,
    /// In id order: a vulnerability listed twice keeps the first.
    pub findings: Vec<FindingRow>,
}

wire_enum! {
    pub enum ChangeType {
        Added => "ADDED",
        Removed => "REMOVED",
        VersionChanged => "VERSION_CHANGED",
        LicenseChanged => "LICENSE_CHANGED",
    }
}

wire_enum! {
    pub enum CveStatus {
        Introduced => "INTRODUCED",
        Resolved => "RESOLVED",
        Persistent => "PERSISTENT",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ComponentDelta {
    pub name: String,
    pub purl: Option<String>,
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub direct: Option<bool>,
    pub old_version: Option<String>,
    pub new_version: Option<String>,
    pub old_license: Option<String>,
    pub new_license: Option<String>,
    pub change_type: ChangeType,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct CveDelta {
    pub cve_id: String,
    pub severity: Option<String>,
    /// The package, or the file for a finding that names none.
    pub package_name: Option<String>,
    pub version: Option<String>,
    pub status: CveStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SbomDiff {
    pub from_scan_id: i64,
    pub to_scan_id: i64,
    pub from_version: String,
    pub to_version: String,
    pub added_count: usize,
    pub removed_count: usize,
    pub version_changed_count: usize,
    pub license_changed_count: usize,
    pub introduced_cve_count: usize,
    pub resolved_cve_count: usize,
    pub component_deltas: Vec<ComponentDelta>,
    pub cve_deltas: Vec<CveDelta>,
}

#[derive(Debug, Clone)]
struct Component {
    name: String,
    version: Option<String>,
    purl: Option<String>,
    kind: Option<String>,
    direct: Option<bool>,
    license: String,
}

/// The scan's SBOM artifacts; none when it has no SBOM.
fn artifacts(side: &ScanSide) -> Result<Vec<JsonNode>, UnreadableSbom> {
    let Some(sbom) = side.sbom.as_deref().filter(|s| !java_strip(s).is_empty()) else {
        return Ok(Vec::new());
    };
    let root = JsonNode::read(sbom).map_err(|_| UnreadableSbom(side.id))?;
    Ok(match root.path("artifacts") {
        JsonNode::Array(items) => items.clone(),
        _ => Vec::new(),
    })
}

/// The scan's components by name, each with the licence it declares — `loadComponents`: the component rows
/// when the scan has any, the SBOM's artifacts otherwise.
fn components(side: &ScanSide) -> Result<HashMap<String, Component>, UnreadableSbom> {
    let artifacts = artifacts(side)?;
    let mut map = HashMap::new();
    if !side.components.is_empty() {
        let mut licences: HashMap<String, String> = HashMap::new();
        for artifact in &artifacts {
            if let Some(name) = artifact
                .path("name")
                .text_or_none()
                .filter(|n| !java_strip(n).is_empty())
            {
                licences
                    .entry(format!(
                        "{name}@{}",
                        artifact.path("version").text_or_empty()
                    ))
                    .or_insert_with(|| declared_or_unknown(artifact));
            }
        }
        for row in &side.components {
            let listed_as = row.scanned_version.as_ref().or(row.version.as_ref());
            let license = match row
                .declared_license
                .as_deref()
                .filter(|l| !java_strip(l).is_empty())
            {
                Some(declared) => declared.to_owned(),
                None => licences
                    .get(&format!(
                        "{}@{}",
                        row.name,
                        listed_as.map_or("", String::as_str)
                    ))
                    .cloned()
                    .unwrap_or_else(|| UNDECLARED.to_owned()),
            };
            map.insert(
                row.name.clone(),
                Component {
                    name: row.name.clone(),
                    version: row.version.clone(),
                    purl: row.purl.clone(),
                    kind: row.kind.clone(),
                    direct: row.direct,
                    license,
                },
            );
        }
        return Ok(map);
    }
    for artifact in &artifacts {
        let Some(name) = artifact
            .path("name")
            .text_or_none()
            .filter(|n| !java_strip(n).is_empty())
        else {
            continue;
        };
        map.insert(
            name.clone(),
            Component {
                name,
                version: artifact.path("version").text_or_none(),
                purl: artifact.path("purl").text_or_none(),
                kind: artifact.path("type").text_or_none(),
                direct: None,
                license: declared_or_unknown(artifact),
            },
        );
    }
    Ok(map)
}

/// A vulnerability: its type says so, or its identifier is a CVE or a GHSA.
fn is_vulnerability(finding: &FindingRow) -> bool {
    finding.kind.eq_ignore_ascii_case("vulnerability")
        || finding.identifier.as_deref().is_some_and(|id| {
            let upper = id.to_uppercase();
            upper.starts_with("CVE-") || upper.starts_with("GHSA-")
        })
}

/// `identifier:package`, each empty when absent — the first finding of each key kept.
fn vulnerabilities(findings: &[FindingRow]) -> Vec<(String, &FindingRow)> {
    let mut seen = BTreeSet::new();
    findings
        .iter()
        .filter(|f| is_vulnerability(f))
        .filter_map(|f| {
            let key = format!(
                "{}:{}",
                f.identifier.as_deref().unwrap_or_default(),
                f.package_name.as_deref().unwrap_or_default()
            );
            seen.insert(key.clone()).then_some((key, f))
        })
        .collect()
}

fn cve_delta(finding: &FindingRow, status: CveStatus) -> CveDelta {
    CveDelta {
        cve_id: finding
            .identifier
            .clone()
            .unwrap_or_else(|| "UNKNOWN".to_owned()),
        severity: finding.severity.clone(),
        package_name: finding
            .package_name
            .clone()
            .or_else(|| finding.file_path.clone()),
        version: finding.package_version.clone(),
        status,
    }
}

/// `from` and `to` compared.
///
/// # Errors
/// [`UnreadableSbom`] when either scan's SBOM does not parse.
pub fn compare(from: &ScanSide, to: &ScanSide) -> Result<SbomDiff, UnreadableSbom> {
    let old = components(from)?;
    let new = components(to)?;
    let mut names: Vec<&String> = old
        .keys()
        .chain(new.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    names.sort_by(|a, b| compare_utf16(a, b));

    let mut deltas = Vec::new();
    for name in names {
        let delta = |c: &Component, old: Option<&Component>, new: Option<&Component>, change| {
            ComponentDelta {
                name: c.name.clone(),
                purl: c.purl.clone(),
                kind: c.kind.clone(),
                direct: c.direct,
                old_version: old.and_then(|o| o.version.clone()),
                new_version: new.and_then(|n| n.version.clone()),
                old_license: old.map(|o| o.license.clone()),
                new_license: new.map(|n| n.license.clone()),
                change_type: change,
            }
        };
        match (old.get(name), new.get(name)) {
            (None, Some(n)) => deltas.push(delta(n, None, Some(n), ChangeType::Added)),
            (Some(o), None) => deltas.push(delta(o, Some(o), None, ChangeType::Removed)),
            (Some(o), Some(n)) if o.version != n.version => {
                deltas.push(delta(n, Some(o), Some(n), ChangeType::VersionChanged));
            }
            (Some(o), Some(n)) if o.license != n.license => {
                deltas.push(delta(n, Some(o), Some(n), ChangeType::LicenseChanged));
            }
            _ => {}
        }
    }
    let count = |change| deltas.iter().filter(|d| d.change_type == change).count();

    let before = vulnerabilities(&from.findings);
    let after = vulnerabilities(&to.findings);
    let before_keys: BTreeSet<&String> = before.iter().map(|(k, _)| k).collect();
    let after_keys: BTreeSet<&String> = after.iter().map(|(k, _)| k).collect();
    let mut cves: Vec<(String, CveDelta)> = after
        .iter()
        .map(|(key, finding)| {
            let status = if before_keys.contains(key) {
                CveStatus::Persistent
            } else {
                CveStatus::Introduced
            };
            (key.clone(), cve_delta(finding, status))
        })
        .collect();
    cves.sort_by(|a, b| compare_utf16(&a.0, &b.0));
    let mut resolved: Vec<(String, CveDelta)> = before
        .iter()
        .filter(|(key, _)| !after_keys.contains(key))
        .map(|(key, finding)| (key.clone(), cve_delta(finding, CveStatus::Resolved)))
        .collect();
    resolved.sort_by(|a, b| compare_utf16(&a.0, &b.0));
    cves.extend(resolved);
    let cve_deltas: Vec<CveDelta> = cves.into_iter().map(|(_, d)| d).collect();

    Ok(SbomDiff {
        from_scan_id: from.id,
        to_scan_id: to.id,
        from_version: from
            .version
            .clone()
            .unwrap_or_else(|| format!("scan-{}", from.id)),
        to_version: to
            .version
            .clone()
            .unwrap_or_else(|| format!("scan-{}", to.id)),
        added_count: count(ChangeType::Added),
        removed_count: count(ChangeType::Removed),
        version_changed_count: count(ChangeType::VersionChanged),
        license_changed_count: count(ChangeType::LicenseChanged),
        introduced_cve_count: cve_deltas
            .iter()
            .filter(|c| c.status == CveStatus::Introduced)
            .count(),
        resolved_cve_count: cve_deltas
            .iter()
            .filter(|c| c.status == CveStatus::Resolved)
            .count(),
        component_deltas: deltas,
        cve_deltas,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn side(
        id: i64,
        sbom: Option<&str>,
        components: Vec<ComponentRow>,
        findings: Vec<FindingRow>,
    ) -> ScanSide {
        ScanSide {
            id,
            version: None,
            sbom: sbom.map(str::to_owned),
            components,
            findings,
        }
    }

    fn row(name: &str, version: &str, license: Option<&str>) -> ComponentRow {
        ComponentRow {
            name: name.into(),
            version: Some(version.into()),
            purl: None,
            kind: None,
            direct: Some(true),
            scanned_version: None,
            declared_license: license.map(str::to_owned),
        }
    }

    fn vulnerability(id: &str, package: &str) -> FindingRow {
        FindingRow {
            kind: "dependency".into(),
            identifier: Some(id.into()),
            severity: Some("high".into()),
            package_name: Some(package.into()),
            package_version: Some("1".into()),
            file_path: None,
        }
    }

    #[test]
    fn components_are_compared_by_name_and_licences_read_never_guessed() {
        let sbom = r#"{"artifacts":[{"name":"commit","version":"1","licenses":[]},{"name":"b","version":"2","licenses":["MIT"]}]}"#;
        let from = side(
            1,
            Some(sbom),
            vec![
                row("commit", "1", None),
                row("b", "1", None),
                row("gone", "1", None),
            ],
            vec![],
        );
        let to = side(
            2,
            Some(sbom),
            vec![
                row("commit", "1", Some("Apache-2.0")),
                row("b", "2", None),
                row("new", "1", None),
            ],
            vec![],
        );
        let diff = compare(&from, &to).expect("diff");
        let names: Vec<(&str, ChangeType)> = diff
            .component_deltas
            .iter()
            .map(|d| (d.name.as_str(), d.change_type))
            .collect();
        assert_eq!(
            names,
            vec![
                ("b", ChangeType::VersionChanged),
                ("commit", ChangeType::LicenseChanged),
                ("gone", ChangeType::Removed),
                ("new", ChangeType::Added),
            ]
        );
        // "commit" declares nothing in the SBOM: unknown, not MIT guessed from its name.
        assert_eq!(
            diff.component_deltas[1].old_license.as_deref(),
            Some("UNKNOWN")
        );
        assert_eq!(diff.component_deltas[0].new_license.as_deref(), Some("MIT"));
        assert_eq!(diff.from_version, "scan-1");
        assert_eq!(
            (
                diff.added_count,
                diff.removed_count,
                diff.version_changed_count,
                diff.license_changed_count
            ),
            (1, 1, 1, 1)
        );
    }

    #[test]
    fn vulnerabilities_are_introduced_persistent_or_resolved() {
        let from = side(
            1,
            None,
            vec![],
            vec![vulnerability("CVE-1", "a"), vulnerability("CVE-2", "a")],
        );
        let to = side(
            2,
            None,
            vec![],
            vec![
                vulnerability("CVE-2", "a"),
                vulnerability("ghsa-x", "b"),
                vulnerability("CVE-2", "a"),
            ],
        );
        let diff = compare(&from, &to).expect("diff");
        let statuses: Vec<(&str, CveStatus)> = diff
            .cve_deltas
            .iter()
            .map(|d| (d.cve_id.as_str(), d.status))
            .collect();
        assert_eq!(
            statuses,
            vec![
                ("CVE-2", CveStatus::Persistent),
                ("ghsa-x", CveStatus::Introduced),
                ("CVE-1", CveStatus::Resolved)
            ]
        );
        assert_eq!((diff.introduced_cve_count, diff.resolved_cve_count), (1, 1));
    }

    #[test]
    fn an_unreadable_sbom_refuses_the_comparison_and_rows_win_over_artifacts() {
        let from = side(7, Some("{not json"), vec![], vec![]);
        assert_eq!(
            compare(&from, &side(8, None, vec![], vec![])),
            Err(UnreadableSbom(7))
        );
        let artifacts_only = side(
            9,
            Some(r#"{"artifacts":[{"name":"x","version":"1"}]}"#),
            vec![],
            vec![],
        );
        let diff = compare(&side(8, None, vec![], vec![]), &artifacts_only).expect("diff");
        assert_eq!(diff.component_deltas[0].direct, None);
        assert_eq!(diff.component_deltas[0].change_type, ChangeType::Added);
    }
}
