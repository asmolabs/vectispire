//! CycloneDX 1.5 with BOM-linked VEX — Java's `CycloneDxDocument` and the three documents
//! `CycloneDxGeneratorService` builds: a scan's, the estate's and a project's consolidated SBOM.
//!
//! **`NON_NULL` on every record**, as Java has it now: an absent field is valid CycloneDX, a `null` one
//! is not. **The serial number is random**, as Java's `UUID.randomUUID()` — the caller draws it.

use super::FindingRecord;
use super::csaf::package_and_version;
use super::disposition::VexDisposition;
use super::exportable::IssueRecord;
use super::java::{
    abs_hash, compare_case_insensitive, compare_utf16, hash_map_order, is_cve, present,
};
use crate::inventory::completion::Origin;
use crate::scan_view::ScanRecord;
use crate::target::ScanTarget;
use serde::Serialize;
use std::collections::{BTreeSet, HashMap, HashSet};
use vectispire_kernel::instant::Instant;

pub const BOM_FORMAT: &str = "CycloneDX";
pub const SPEC_VERSION: &str = "1.5";

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct CycloneDxDocument {
    pub bom_format: &'static str,
    pub spec_version: &'static str,
    pub serial_number: String,
    pub version: i32,
    pub metadata: Metadata,
    pub components: Vec<Component>,
    pub vulnerabilities: Vec<Vulnerability>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compositions: Option<Vec<Composition>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Metadata {
    pub timestamp: Instant,
    pub tools: Vec<Tool>,
    pub component: Component,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub properties: Option<Vec<Property>>,
}

/// A name-value pair in Vectispire's namespace (`vectispire:…`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Property {
    pub name: &'static str,
    pub value: String,
}

/// What the document claims of its own completeness: `complete` or `incomplete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Composition {
    pub aggregate: &'static str,
    pub assemblies: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Tool {
    pub vendor: &'static str,
    pub name: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Component {
    #[serde(rename = "bom-ref")]
    pub bom_ref: String,
    #[serde(rename = "type")]
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub properties: Option<Vec<Property>>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Vulnerability {
    #[serde(rename = "bom-ref")]
    pub bom_ref: String,
    pub id: String,
    pub source: Source,
    pub ratings: Vec<Rating>,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommendation: Option<String>,
    pub analysis: Analysis,
    pub affects: Vec<Affects>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Source {
    pub name: &'static str,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Rating {
    pub source: Source,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    pub severity: String,
    pub method: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Analysis {
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub justification: Option<&'static str>,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub responses: Option<Vec<&'static str>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Affects {
    #[serde(rename = "ref")]
    pub reference: String,
}

/// The parts of an issue an analysis is read from.
#[derive(Debug, Clone, Copy)]
pub struct Triage<'a> {
    pub status: &'a str,
    pub justification: Option<&'a str>,
    pub comment: Option<&'a str>,
    pub state: &'a str,
}

impl<'a> From<&'a IssueRecord> for Triage<'a> {
    fn from(issue: &'a IssueRecord) -> Self {
        Self {
            status: &issue.triage_status,
            justification: issue.triage_justification.as_deref(),
            comment: issue.triage_comment.as_deref(),
            state: &issue.state,
        }
    }
}

/// The triage in CycloneDX's words — [`VexDisposition`]'s reading, CycloneDX's vocabulary.
fn analysis(triage: Triage<'_>) -> Analysis {
    let disposition = VexDisposition::of_stored(
        triage.status,
        triage.justification,
        triage.state.eq_ignore_ascii_case("resolved"),
    );
    let (state, justification, responses) = match disposition {
        VexDisposition::NotAffected(justification) => {
            ("not_affected", Some(justification.cyclonedx()), None)
        }
        VexDisposition::Fixed => ("resolved", None, Some(vec!["update"])),
        VexDisposition::WillNotFix => ("exploitable", None, Some(vec!["will_not_fix"])),
        VexDisposition::Affected => ("exploitable", None, None),
        VexDisposition::UnderInvestigation => ("in_triage", None, None),
    };
    Analysis {
        state,
        justification,
        detail: present(triage.comment)
            .unwrap_or("Evaluated by Vectispire VEX Engine")
            .to_owned(),
        responses,
    }
}

/// The group of a package name: before the last `/`, else before the first `:`.
fn group_of(package: &str) -> Option<String> {
    package
        .rfind('/')
        .or_else(|| package.find(':'))
        .map(|end| package[..end].to_owned())
}

fn name_of(package: &str) -> String {
    match package.rfind('/') {
        Some(end) => package[end + 1..].to_owned(),
        None => package
            .find(':')
            .map_or_else(|| package.to_owned(), |end| package[end + 1..].to_owned()),
    }
}

/// A component a CVE named, as every document adds one.
fn library(bom_ref: String, package: &str, version: &str, purl: &str) -> Component {
    Component {
        bom_ref,
        kind: "library",
        group: group_of(package),
        name: name_of(package),
        version: Some(version.to_owned()),
        purl: Some(purl.to_owned()),
        scope: Some("required"),
        properties: None,
    }
}

fn nvd(cve: &str) -> Source {
    Source {
        name: "NVD",
        url: format!("https://nvd.nist.gov/vuln/detail/{cve}"),
    }
}

/// What a vulnerability entry is made of, from an issue or a finding.
struct Vulnerable<'a> {
    cve: &'a str,
    package_name: Option<&'a str>,
    severity: Option<&'a str>,
    cvss_score: Option<f64>,
    description: Option<&'a str>,
    fix_versions: Option<&'a str>,
}

fn vulnerability(entry: &Vulnerable<'_>, purl: &str, analysis: Analysis) -> Vulnerability {
    Vulnerability {
        bom_ref: format!("vuln-{}-{}", entry.cve, abs_hash(purl)),
        id: entry.cve.to_owned(),
        source: nvd(entry.cve),
        ratings: vec![Rating {
            source: nvd(entry.cve),
            score: entry.cvss_score,
            // `toLowerCase(Locale.ROOT)` of the stored text, `medium` when there is none.
            severity: entry
                .severity
                .map_or_else(|| "medium".to_owned(), str::to_lowercase),
            method: "CVSSv31",
        }],
        // Java's concatenation: an absent package reads "null".
        description: format!("{} in {}", entry.cve, entry.package_name.unwrap_or("null")),
        detail: entry.description.map(str::to_owned),
        recommendation: entry
            .fix_versions
            .map(|fix| format!("Upgrade component to version {fix}")),
        analysis,
        affects: vec![Affects {
            reference: purl.to_owned(),
        }],
    }
}

fn of_issue(issue: &IssueRecord) -> Vulnerable<'_> {
    Vulnerable {
        cve: issue.identifier.as_deref().unwrap_or_default(),
        package_name: issue.package_name.as_deref(),
        severity: issue.severity.as_deref(),
        cvss_score: issue.cvss_score,
        description: issue.description.as_deref(),
        fix_versions: issue.fix_versions.as_deref(),
    }
}

/// A package URL, else `pkg:generic/name@version`.
fn purl_or_generic(purl: Option<&str>, package: &str, version: &str) -> String {
    present(purl).map_or_else(|| format!("pkg:generic/{package}@{version}"), str::to_owned)
}

fn tools(version: Option<&str>) -> Vec<Tool> {
    vec![Tool {
        vendor: "AsmoLabs",
        name: "Vectispire",
        version: version.map(str::to_owned),
    }]
}

/// Components keyed by `bom-ref`, in the order Java's `HashMap` iterates them.
fn in_hash_map_order(components: Vec<Component>) -> Vec<Component> {
    let keys: Vec<&str> = components.iter().map(|c| c.bom_ref.as_str()).collect();
    let order = hash_map_order(&keys);
    let mut slots: Vec<Option<Component>> = components.into_iter().map(Some).collect();
    order
        .into_iter()
        .filter_map(|index| slots.get_mut(index).and_then(Option::take))
        .collect()
}

/// What each document says of its producer and when.
#[derive(Debug, Clone, Copy)]
pub struct Produced<'a> {
    pub serial: uuid::Uuid,
    pub at: Instant,
    pub tool_version: Option<&'a str>,
}

impl CycloneDxDocument {
    /// The estate's CVE issues — narrowed to the caller's before this is called — and the packages they
    /// name. No version on the root: the monitored fleet is not a release.
    #[must_use]
    pub fn aggregate(issues: &[IssueRecord], produced: Produced<'_>) -> Self {
        let mut components = Vec::new();
        let mut vulnerabilities = Vec::new();
        for issue in issues.iter().filter(|i| is_cve(i.identifier.as_deref())) {
            let (package, version) = package_and_version(
                issue.package_name.as_deref(),
                issue.package_version.as_deref(),
            );
            let purl = purl_or_generic(issue.purl.as_deref(), package, version);
            components.push(library(purl.clone(), package, version, &purl));
            vulnerabilities.push(vulnerability(
                &of_issue(issue),
                &purl,
                analysis(issue.into()),
            ));
        }
        Self {
            bom_format: BOM_FORMAT,
            spec_version: SPEC_VERSION,
            serial_number: format!("urn:uuid:{}", produced.serial),
            version: 1,
            metadata: Metadata {
                timestamp: produced.at,
                tools: tools(produced.tool_version),
                component: Component {
                    bom_ref: "urn:vectispire:inventory:aggregate".to_owned(),
                    kind: "application",
                    group: Some("com.asmolabs.vectispire".to_owned()),
                    name: "vectispire-monitored-fleet".to_owned(),
                    version: None,
                    purl: None,
                    scope: None,
                    properties: None,
                },
                properties: None,
            },
            components: in_hash_map_order(components),
            vulnerabilities,
            compositions: None,
        }
    }

    /// A scan's CVE findings, each analysed from the issue of the scan's target carrying its identifier
    /// when there is one (`triage` answers it), as found by the scan otherwise.
    pub fn for_scan<'a>(
        scan: &ScanRecord,
        findings: &'a [FindingRecord],
        mut triage: impl FnMut(&'a str) -> Option<Analysis>,
        produced: Produced<'_>,
    ) -> Self {
        let mut components = Vec::new();
        let mut vulnerabilities = Vec::new();
        for finding in findings.iter().filter(|f| is_cve(f.identifier.as_deref())) {
            let cve = finding.identifier.as_deref().unwrap_or_default();
            let (package, version) = package_and_version(
                finding.package_name.as_deref(),
                finding.package_version.as_deref(),
            );
            let purl = purl_or_generic(finding.purl.as_deref(), package, version);
            components.push(library(purl.clone(), package, version, &purl));
            let analysis = triage(cve).unwrap_or_else(|| Analysis {
                state: "in_triage",
                justification: None,
                detail: "Discovered during automated scan".to_owned(),
                // `List.of()`: written, empty.
                responses: Some(Vec::new()),
            });
            vulnerabilities.push(vulnerability(
                &Vulnerable {
                    cve,
                    package_name: finding.package_name.as_deref(),
                    severity: finding.severity.as_deref(),
                    cvss_score: finding.cvss_score,
                    description: finding.description.as_deref(),
                    fix_versions: finding.fix_versions.as_deref(),
                },
                &purl,
                analysis,
            ));
        }
        let target = match (scan.repo_id, scan.container_id) {
            (Some(id), _) => format!("repo-{id}"),
            (None, Some(id)) => format!("container-{id}"),
            (None, None) => "container-null".to_owned(),
        };
        Self {
            bom_format: BOM_FORMAT,
            spec_version: SPEC_VERSION,
            serial_number: format!("urn:uuid:{}", produced.serial),
            version: 1,
            metadata: Metadata {
                timestamp: scan.created_at,
                tools: tools(produced.tool_version),
                component: Component {
                    bom_ref: format!("urn:vectispire:target:{target}"),
                    kind: "application",
                    group: Some("vectispire".to_owned()),
                    name: target,
                    version: Some(scan.version.clone().unwrap_or_else(|| "latest".to_owned())),
                    purl: None,
                    scope: None,
                    properties: None,
                },
                properties: None,
            },
            components: in_hash_map_order(components),
            vulnerabilities,
            compositions: None,
        }
    }

    /// A project's consolidated SBOM and its CVE issues. **It states what was read and no more**: each
    /// component names its carriers (`vectispire:target`), the metadata names every visible target whose
    /// inventory is unknown and whether the caller sees only part of the project, and `compositions`
    /// says `complete` only when every target was seen and read.
    #[must_use]
    pub fn for_project(
        scope: &VisibleScope,
        inventory: &ConsolidatedInventory,
        issues: &[IssueRecord],
        produced: Produced<'_>,
    ) -> Self {
        let mut components: Vec<Component> = Vec::new();
        let mut ref_by_purl: HashMap<String, String> = HashMap::new();
        let mut used: HashSet<String> = HashSet::new();
        for merged in &inventory.components {
            let wanted = merged.purl.clone().unwrap_or_else(|| {
                format!(
                    "urn:vectispire:component:{}@{}",
                    merged.name,
                    merged.version.as_deref().unwrap_or_default()
                )
            });
            let bom_ref = unique_ref(&wanted, &mut used);
            components.push(Component {
                bom_ref: bom_ref.clone(),
                kind: "library",
                group: group_of(&merged.name),
                name: name_of(&merged.name),
                version: merged.version.clone(),
                purl: merged.purl.clone(),
                scope: Some("required"),
                properties: Some(
                    merged
                        .targets
                        .iter()
                        .map(|target| Property {
                            name: "vectispire:target",
                            value: format!("{}:{}", target.kind().wire_name(), target.id()),
                        })
                        .collect(),
                ),
            });
            if let Some(purl) = &merged.purl {
                ref_by_purl.entry(purl.clone()).or_insert(bom_ref);
            }
        }

        let mut vulnerabilities = Vec::new();
        for issue in issues.iter().filter(|i| is_cve(i.identifier.as_deref())) {
            let (package, version) = package_and_version(
                issue.package_name.as_deref(),
                issue.package_version.as_deref(),
            );
            let purl = purl_or_generic(issue.purl.as_deref(), package, version);
            // A package the inventory did not list is added, so `affects` points at a component.
            let reference = match ref_by_purl.get(&purl) {
                Some(reference) => reference.clone(),
                None => {
                    let added = unique_ref(&purl, &mut used);
                    components.push(library(added.clone(), package, version, &purl));
                    ref_by_purl.insert(purl.clone(), added.clone());
                    added
                }
            };
            vulnerabilities.push(vulnerability(
                &of_issue(issue),
                &reference,
                analysis(issue.into()),
            ));
        }

        let mut facts = vec![Property {
            name: "vectispire:project",
            value: scope.id.to_string(),
        }];
        if scope.partial {
            facts.push(Property {
                name: "vectispire:partial",
                value: "true".to_owned(),
            });
        }
        facts.extend(
            inventory
                .targets
                .iter()
                .filter(|target| !target.state.known())
                .map(|target| Property {
                    name: "vectispire:inventory-unknown",
                    value: format!(
                        "{}:{}",
                        target.target.kind().wire_name(),
                        target.target.id()
                    ),
                }),
        );
        let root = format!("urn:vectispire:project:{}", scope.id);
        let whole = inventory.complete() && !scope.partial;
        Self {
            bom_format: BOM_FORMAT,
            spec_version: SPEC_VERSION,
            serial_number: format!("urn:uuid:{}", produced.serial),
            version: 1,
            metadata: Metadata {
                timestamp: produced.at,
                tools: tools(produced.tool_version),
                // No version: a project is not a release.
                component: Component {
                    bom_ref: root.clone(),
                    kind: "application",
                    group: None,
                    name: scope.name.clone(),
                    version: None,
                    purl: None,
                    scope: None,
                    properties: None,
                },
                properties: Some(facts),
            },
            components,
            vulnerabilities,
            compositions: Some(vec![Composition {
                aggregate: if whole { "complete" } else { "incomplete" },
                assemblies: vec![root],
            }]),
        }
    }

    /// The analysis an issue of the scan's target gives a finding.
    #[must_use]
    pub fn analysis_of(issue: &IssueRecord) -> Analysis {
        analysis(issue.into())
    }
}

/// A `bom-ref` unique in the document, as CycloneDX requires: the second of a kind gets `#2`.
fn unique_ref(wanted: &str, used: &mut HashSet<String>) -> String {
    let mut candidate = wanted.to_owned();
    let mut n = 2;
    while !used.insert(candidate.clone()) {
        candidate = format!("{wanted}#{n}");
        n += 1;
    }
    candidate
}

// ---- a project as far as the caller sees it, and its consolidated inventory --------------------

/// A project as far as the caller sees it — Java's `VisibleScope`, minted only by [`VisibleScope::require`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisibleScope {
    pub id: i64,
    pub name: String,
    /// The targets filed in it that the caller may see, repositories then images, each ascending.
    pub targets: BTreeSet<ScanTarget>,
    /// It holds targets the caller does not see.
    pub partial: bool,
}

/// "Project not found." — a project that does not exist and one the caller sees nothing of, alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("Project not found.")]
pub struct ProjectNotFound;

impl VisibleScope {
    /// The solutions tree's rule (`RowVisibility.requireVisibleProject`): seen when the caller sees
    /// everything, holds the project granted as such, or sees one target filed in it.
    pub fn require(
        id: i64,
        name: Option<String>,
        filed: &BTreeSet<ScanTarget>,
        visibility: &crate::visibility::Visibility,
        project_granted: bool,
    ) -> Result<Self, ProjectNotFound> {
        let visible: BTreeSet<ScanTarget> = filed
            .iter()
            .copied()
            .filter(|target| visibility.permits(*target))
            .collect();
        let name = name.ok_or(ProjectNotFound)?;
        let seen = matches!(visibility, crate::visibility::Visibility::Everything)
            || project_granted
            || !visible.is_empty();
        if !seen {
            return Err(ProjectNotFound);
        }
        let partial = visible.len() < filed.len();
        Ok(Self {
            id,
            name,
            targets: visible,
            partial,
        })
    }

    /// What every read over the scope is narrowed by: its visible targets and nothing else.
    #[must_use]
    pub fn visibility(&self) -> crate::visibility::Visibility {
        crate::visibility::Visibility::Only(self.targets.clone())
    }
}

/// A target's newest completed scan, as the consolidation reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewestScan {
    pub scan_id: i64,
    pub has_sbom: bool,
    /// When that scan was queued — what a project's inventory shows as "scanned at".
    pub created_at: Instant,
}

/// A component an inventory listed for a scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedComponent {
    pub scan_id: i64,
    pub name: String,
    pub version: Option<String>,
    pub purl: Option<String>,
    /// `t_component.type`, as the SBOM gave it.
    pub kind: Option<String>,
    /// Who listed it: the scanner, the build's SBOM, or both (decision 0039).
    pub origin: Origin,
}

/// What is known of a target's inventory, off its newest completed scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InventoryState {
    /// Its components are listed, and merged.
    Listed,
    /// Its SBOM listed nothing.
    Empty,
    /// No SBOM and nothing indexed: unknown, never "nothing".
    Absent,
    /// Nobody has looked.
    NeverScanned,
}

impl InventoryState {
    #[must_use]
    pub const fn known(self) -> bool {
        matches!(self, Self::Listed | Self::Empty)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetInventory {
    pub target: ScanTarget,
    pub state: InventoryState,
    /// Its newest completed scan, `None` when it has none.
    pub scan: Option<NewestScan>,
    /// The components that scan listed, before the merge.
    pub component_count: usize,
}

/// One line of the merge: a package URL (or a name) and a version, and the targets carrying it in the
/// scope's order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedComponent {
    pub name: String,
    pub version: Option<String>,
    pub purl: Option<String>,
    /// The first listing's type.
    pub kind: Option<String>,
    pub targets: Vec<ScanTarget>,
    /// A listing came from the build's SBOM (`ComponentOrigin.fromBuild`).
    pub from_build: bool,
    /// A listing came from the scanner — any origin but the build's alone.
    pub from_scanner: bool,
}

impl MergedComponent {
    /// Who listed it across its carriers, `build` then `scanner` — Java's `sources`.
    #[must_use]
    pub fn sources(&self) -> Vec<&'static str> {
        [(self.from_build, "build"), (self.from_scanner, "scanner")]
            .into_iter()
            .filter_map(|(listed, source)| listed.then_some(source))
            .collect()
    }
}

/// A project's components merged across its visible targets — Java's `ConsolidatedInventoryService.of`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsolidatedInventory {
    pub targets: Vec<TargetInventory>,
    /// Sorted by name (case aside), then version, then package URL, the absent first.
    pub components: Vec<MergedComponent>,
}

impl ConsolidatedInventory {
    /// **The newest completed scan of each target, and nothing older**: an older inventory standing in
    /// for a newest one without an SBOM would present last month's tree as today's.
    #[must_use]
    pub fn of(
        scope: &VisibleScope,
        newest: &HashMap<ScanTarget, NewestScan>,
        listed: &[ListedComponent],
    ) -> Self {
        let mut by_scan: HashMap<i64, Vec<&ListedComponent>> = HashMap::new();
        for component in listed {
            by_scan
                .entry(component.scan_id)
                .or_default()
                .push(component);
        }
        let mut targets = Vec::new();
        // Keyed by identity (`purl:` or `name:`) and version, in order of first listing.
        let mut keys: Vec<(String, Option<String>)> = Vec::new();
        let mut merged: HashMap<(String, Option<String>), MergedComponent> = HashMap::new();
        for target in &scope.targets {
            let Some(scan) = newest.get(target) else {
                targets.push(TargetInventory {
                    target: *target,
                    state: InventoryState::NeverScanned,
                    scan: None,
                    component_count: 0,
                });
                continue;
            };
            let components = by_scan
                .get(&scan.scan_id)
                .map(Vec::as_slice)
                .unwrap_or_default();
            let state = if !components.is_empty() {
                InventoryState::Listed
            } else if scan.has_sbom {
                InventoryState::Empty
            } else {
                InventoryState::Absent
            };
            targets.push(TargetInventory {
                target: *target,
                state,
                scan: Some(*scan),
                component_count: components.len(),
            });
            for component in components {
                let purl = present(component.purl.as_deref());
                let key = (
                    purl.map_or_else(
                        || format!("name:{}", component.name),
                        |p| format!("purl:{p}"),
                    ),
                    component.version.clone(),
                );
                let line = merged.entry(key.clone()).or_insert_with(|| {
                    keys.push(key.clone());
                    MergedComponent {
                        name: component.name.clone(),
                        version: component.version.clone(),
                        purl: purl.map(str::to_owned),
                        kind: component.kind.clone(),
                        targets: Vec::new(),
                        from_build: false,
                        from_scanner: false,
                    }
                });
                if !line.targets.contains(target) {
                    line.targets.push(*target);
                }
                line.from_build |= component.origin.from_build();
                line.from_scanner |= component.origin != Origin::Build;
            }
        }
        let mut components: Vec<MergedComponent> =
            keys.iter().filter_map(|key| merged.remove(key)).collect();
        let nulls_first = |a: &Option<String>, b: &Option<String>| match (a, b) {
            (None, None) => std::cmp::Ordering::Equal,
            (None, Some(_)) => std::cmp::Ordering::Less,
            (Some(_), None) => std::cmp::Ordering::Greater,
            (Some(a), Some(b)) => compare_utf16(a, b),
        };
        // A stable sort, as `Stream.sorted` is.
        components.sort_by(|a, b| {
            compare_case_insensitive(&a.name, &b.name)
                .then_with(|| nulls_first(&a.version, &b.version))
                .then_with(|| nulls_first(&a.purl, &b.purl))
        });
        Self {
            targets,
            components,
        }
    }

    /// Every visible target's inventory is known — true of a project with no visible target at all.
    #[must_use]
    pub fn complete(&self) -> bool {
        self.targets.iter().all(|target| target.state.known())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::visibility::Visibility;
    use vectispire_kernel::ids::{ContainerId, RepositoryId};

    #[test]
    fn a_group_and_a_name_are_read_as_java_reads_them() {
        assert_eq!(
            group_of("io.netty/netty-codec-http2").as_deref(),
            Some("io.netty")
        );
        assert_eq!(name_of("io.netty/netty-codec-http2"), "netty-codec-http2");
        assert_eq!(
            group_of("org.apache.logging.log4j:log4j-core").as_deref(),
            Some("org.apache.logging.log4j")
        );
        assert_eq!(name_of("a:b:c"), "b:c");
        assert_eq!(group_of("requests"), None);
        assert_eq!(name_of("requests"), "requests");
    }

    #[test]
    fn a_bom_ref_is_unique_in_the_document() {
        let mut used = HashSet::new();
        assert_eq!(unique_ref("x", &mut used), "x");
        assert_eq!(unique_ref("x", &mut used), "x#2");
        assert_eq!(unique_ref("x", &mut used), "x#3");
    }

    #[test]
    fn a_project_is_refused_alike_when_absent_and_when_wholly_hidden() {
        let mine = ScanTarget::Repository(RepositoryId(1));
        let theirs = ScanTarget::Container(ContainerId(2));
        let filed = BTreeSet::from([mine, theirs]);
        assert_eq!(
            VisibleScope::require(7, None, &filed, &Visibility::Everything, false),
            Err(ProjectNotFound)
        );
        assert_eq!(
            VisibleScope::require(7, Some("p".into()), &filed, &Visibility::nothing(), false),
            Err(ProjectNotFound)
        );
        let partial = VisibleScope::require(
            7,
            Some("p".into()),
            &filed,
            &Visibility::only([mine]),
            false,
        )
        .unwrap();
        assert!(partial.partial);
        assert_eq!(partial.targets, BTreeSet::from([mine]));
        // Granted as such, a project is seen even when it shows nothing.
        let granted =
            VisibleScope::require(7, Some("p".into()), &filed, &Visibility::nothing(), true)
                .unwrap();
        assert!(granted.targets.is_empty() && granted.partial);
    }

    #[test]
    fn the_merge_names_its_carriers_and_says_what_it_did_not_read() {
        let api = ScanTarget::Repository(RepositoryId(1));
        let web = ScanTarget::Repository(RepositoryId(2));
        let image = ScanTarget::Container(ContainerId(3));
        let scope = VisibleScope {
            id: 9,
            name: "Documented".into(),
            targets: BTreeSet::from([api, web, image]),
            partial: false,
        };
        let newest = HashMap::from([
            (
                api,
                NewestScan {
                    scan_id: 10,
                    has_sbom: true,
                    created_at: Instant::EPOCH,
                },
            ),
            (
                web,
                NewestScan {
                    scan_id: 11,
                    has_sbom: false,
                    created_at: Instant::EPOCH,
                },
            ),
        ]);
        let purl = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1";
        let listed = |scan_id, name: &str| ListedComponent {
            scan_id,
            name: name.into(),
            version: Some("2.14.1".into()),
            purl: Some(purl.into()),
            kind: Some("library".into()),
            origin: if scan_id == 10 {
                Origin::Build
            } else {
                Origin::Scanner
            },
        };
        let inventory = ConsolidatedInventory::of(
            &scope,
            &newest,
            &[
                listed(10, "org.apache.logging.log4j:log4j-core"),
                listed(11, "log4j-core"),
            ],
        );
        assert_eq!(inventory.components.len(), 1);
        assert_eq!(inventory.components[0].targets, [api, web]);
        assert_eq!(
            inventory.components[0].name,
            "org.apache.logging.log4j:log4j-core"
        );
        assert_eq!(inventory.components[0].sources(), ["build", "scanner"]);
        assert_eq!(inventory.targets[0].component_count, 1);
        assert!(!inventory.complete(), "the image was never scanned");
        assert_eq!(inventory.targets[2].state, InventoryState::NeverScanned);
    }
}
