//! Values computed by the JVM, not by a re-reading of the formula: a test that rebuilds the formula on both
//! sides agrees with itself even when both are wrong.
//!
//! The fingerprint, the audit hash, `Instant.toString`, the short names, `FailureReason.scrub`, the repository
//! URLs, the git host allowlist and the outbound guard come from `golden/*.jsonl`, written by
//! `java vectispire-rust/parity/Golden.java` (JDK 25.0.4, JDK only); the plugin manifests, a scan's result and
//! the SBOM rules by `parity/Plugins.java`, `parity/Artifacts.java` and `parity/SbomRules.java`. Every case runs,
//! and a divergence names its case and its field (`golden/mod.rs`).
//!
//! Those drivers left with the Java tree. `golden/drivers/` keeps the ones written since, each runnable against
//! Java's own sources as git holds them (d0d24f642) — `FingerprintRules.java` for `fingerprint_rules.jsonl`,
//! `IngestRules.java` for `ingest_rules.jsonl` and `sarif_reports.jsonl`.

#![expect(clippy::panic)]

use vectispire_domain::plugins::PluginManifestExt;
mod golden;

use serde::Deserialize;
use std::net::IpAddr;
use std::sync::Arc;
use vectispire_domain::audit::{Entry, compute_entry_hash};
use vectispire_domain::git_hosts::GitHostAllowlist;
use vectispire_domain::issue::{FindingIdentity, FindingType};
use vectispire_domain::net::{self, HostAddress};
use vectispire_domain::outbound::{
    CloneDestinations, Guard, Policy, ReservedEndpoint, ReservedHost, ResolveWith, Unreadable,
    of_datasource, of_docker_host, of_kubernetes_service,
};
use vectispire_domain::repository_url::{self, HostName};
use vectispire_domain::target::{ScanTarget, short_name};
use vectispire_kernel::digest::canonical_instant;
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_kernel::instant::Instant;

/// A JVM answer that is a value or a refusal's message, as two optional members of a line.
fn outcome<T: Clone>(value: Option<&T>, error: Option<&String>) -> Result<T, String> {
    match (value, error) {
        (Some(value), None) => Ok(value.clone()),
        (None, Some(error)) => Err(error.clone()),
        _ => panic!("a value or an error, not both"),
    }
}

/// `IssueFingerprint`: SHA-256 of target NUL type NUL identifier NUL package NUL path.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Fingerprint {
    target: String,
    #[serde(rename = "type")]
    kind: String,
    identifier: Option<String>,
    package: Option<String>,
    file_path: Option<String>,
    fingerprint: String,
}

#[test]
fn fingerprints_match_the_jvm() {
    let ran = golden::run(
        "fingerprints.jsonl",
        include_str!("golden/fingerprints.jsonl"),
        |case: &Fingerprint, _, diffs| {
            let target = match case.target.split_once(':') {
                Some(("repo", id)) => {
                    ScanTarget::Repository(RepositoryId(id.parse().expect("an id")))
                }
                Some(("container", id)) => {
                    ScanTarget::Container(ContainerId(id.parse().expect("an id")))
                }
                _ => panic!("a target key: {}", case.target),
            };
            let identity = FindingIdentity {
                target,
                kind: FindingType::from_wire(&case.kind).expect("a finding type"),
                identifier: case.identifier.as_deref(),
                purl: case.package.as_deref(),
                package_name: None,
                file_path: case.file_path.as_deref(),
            };
            diffs.eq(
                "fingerprint",
                identity.fingerprint().as_str(),
                case.fingerprint.as_str(),
            );
        },
    );
    assert_eq!(ran, 2);
}

/// One rule of an issue's identity, as Java 1.0's own classes computed it (`golden/drivers/FingerprintRules.java`,
/// run against the Java sources at d0d24f642): the inputs as a scanner, a plugin or a SARIF report gives them, the
/// tool key and the path Java derived, and the fingerprint.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct FingerprintRule {
    target: String,
    #[serde(rename = "type")]
    kind: String,
    identifier: Option<String>,
    purl: Option<String>,
    package_name: Option<String>,
    plugin_id: Option<String>,
    import_source: Option<String>,
    import_tool: Option<String>,
    sarif_uri: Option<String>,
    /// `null` when the path is given as it is, a list — empty for an import — when it is a SARIF location.
    sarif_roots: Option<Vec<String>>,
    /// Java refused the location: Rust must refuse it too, and no fingerprint exists.
    refused: bool,
    tool_key: Option<String>,
    path: Option<String>,
    fingerprint: Option<String>,
}

/// **Every rule the fingerprint turns on, held to a value Java computed.** The two cases of
/// `fingerprints.jsonl` hold the formula; nothing held the fallback to the name, the eight other types, the tool
/// key's trimming and lower-casing, or a SARIF path's normalisation — each equal to Java's only by tests whose
/// expected value Rust wrote. A refactoring that moved one of them passed everything and detached the triage of
/// every issue of that kind.
#[test]
fn fingerprint_rules_match_the_jvm() {
    use vectispire_domain::imports::sarif_paths;
    use vectispire_domain::issue::{ToolKey, tool_fingerprint};

    let ran = golden::run(
        "fingerprint_rules.jsonl",
        include_str!("golden/fingerprint_rules.jsonl"),
        |case: &FingerprintRule, _, diffs| {
            let target = match case.target.split_once(':') {
                Some(("repo", id)) => {
                    ScanTarget::Repository(RepositoryId(id.parse().expect("an id")))
                }
                Some(("container", id)) => {
                    ScanTarget::Container(ContainerId(id.parse().expect("an id")))
                }
                _ => panic!("a target key: {}", case.target),
            };
            let kind = FindingType::from_wire(&case.kind).expect("a finding type");
            let key = match (&case.plugin_id, &case.import_source, &case.import_tool) {
                (Some(plugin), None, None) => Some(ToolKey::plugin(plugin).expect("a plugin key")),
                (None, Some(source), Some(tool)) => {
                    Some(ToolKey::imported(source, tool).expect("an import key"))
                }
                (None, None, None) => None,
                _ => panic!("a plugin id, or a source and a tool"),
            };
            diffs.eq(
                "toolKey",
                key.as_ref().map(ToolKey::as_str),
                case.tool_key.as_deref(),
            );
            let path = match &case.sarif_roots {
                None => case.path.clone(),
                Some(roots) => {
                    let roots: Vec<&str> = roots.iter().map(String::as_str).collect();
                    match sarif_paths::normalize(case.sarif_uri.as_deref(), &roots) {
                        Ok(path) if case.refused => {
                            diffs
                                .note(format!("the JVM refused the location, rust reads {path:?}"));
                            return;
                        }
                        Ok(path) => path,
                        Err(_) if case.refused => return,
                        Err(refusal) => {
                            diffs.note(format!(
                                "rust refuses the location ({refusal:?}), the JVM reads {:?}",
                                case.path
                            ));
                            return;
                        }
                    }
                }
            };
            diffs.eq("path", path.as_deref(), case.path.as_deref());
            let fingerprint = match &key {
                Some(key) => tool_fingerprint(
                    target,
                    kind,
                    key,
                    case.identifier.as_deref(),
                    path.as_deref(),
                )
                .expect("a tool-scoped type"),
                None => FindingIdentity {
                    target,
                    kind,
                    identifier: case.identifier.as_deref(),
                    purl: case.purl.as_deref(),
                    package_name: case.package_name.as_deref(),
                    file_path: path.as_deref(),
                }
                .fingerprint(),
            };
            diffs.eq(
                "fingerprint",
                Some(fingerprint.as_str()),
                case.fingerprint.as_deref(),
            );
        },
    );
    assert_eq!(ran, 55);
}

/// One finding as Java's backlog was handed it, and the identity `IssueSyncService.fingerprintOf` gave it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct IngestedFinding {
    #[serde(rename = "type")]
    kind: String,
    source: String,
    identifier: Option<String>,
    severity: String,
    package_name: Option<String>,
    package_version: Option<String>,
    purl: Option<String>,
    file_path: Option<String>,
    line: Option<i32>,
    tool: Option<String>,
    fingerprint: String,
}

/// `endoflife.date`'s answers for one case: the purl index, and each product it knows by name.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct GivenCatalogue {
    now: String,
    warn_days: Option<String>,
    index: String,
    products: std::collections::BTreeMap<String, String>,
}

/// A scan's result body, and what `ScanIngestor.ingest` made of it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct IngestRule {
    /// The case of `scanners.golden.txt` the body is, when it is what a real scanner's output was read as.
    fixture: Option<String>,
    target: String,
    body: String,
    /// The stored licence list; `null` for an ingestion with no licence source.
    blocklist: Option<String>,
    end_of_life: Option<GivenCatalogue>,
    findings: Vec<IngestedFinding>,
    scanned_types: Vec<String>,
    scanned_tools: Vec<String>,
    examined_types: String,
}

/// `EndOfLifeService.findings`, the catalogue's answers given instead of fetched: the distribution when its id
/// is a product, then the packages the index names. The server's lookup (`prepare::end_of_life`) orders the same
/// three calls around its requests; the rules — which candidate, which cycle, which identifier — are the domain's.
fn end_of_life_of(
    catalogue: &vectispire_domain::catalogue::Catalogue,
    given: &GivenCatalogue,
) -> Vec<vectispire_domain::end_of_life::EndOfLifeFinding> {
    use vectispire_domain::end_of_life::{
        Candidate, PurlIndex, WarningWindow, assess, parse_product,
    };
    let products: std::collections::BTreeMap<_, _> = given
        .products
        .iter()
        .filter_map(|(name, answer)| {
            let answer =
                serde_json::from_str(answer).unwrap_or_else(|e| panic!("{name}'s answer: {e}"));
            parse_product(&answer).map(|product| (name.clone(), product))
        })
        .collect();
    let mut candidates = Vec::new();
    if let Some(distro) = &catalogue.distro
        && products.contains_key(&distro.id)
    {
        candidates.push(Candidate::of_distro(distro));
    }
    let index = PurlIndex::parse(
        &serde_json::from_str(&given.index).unwrap_or_else(|e| panic!("the index: {e}")),
    );
    candidates.extend(Candidate::of_packages(catalogue, &index));
    assess(
        &candidates,
        |name| products.get(name),
        Instant::parse(&given.now).unwrap_or_else(|e| panic!("an instant: {e:?}")),
        WarningWindow::from_setting(given.warn_days.as_deref()),
    )
    .unwrap_or_else(|e| panic!("a version: {e:?}"))
}

/// **From what an agent posts to each issue's identity, held to what Java 1.0 computed** — by `ScanIngestor`,
/// its licence and end-of-life sources and `IssueSyncService.fingerprintOf` themselves, built from the history
/// (`golden/drivers/IngestRules.java`).
///
/// `fingerprint_rules.jsonl` holds the formula. This holds what feeds it: which finding a result becomes — a
/// secret per place, the first rule there; a source-analysis result by its rule's category; a licence under the
/// SBOM's spelling; `EOL-<product>-<cycle>`, one per cycle — and under which type, identifier, purl, package and
/// path. Each was equal to Java's only by tests whose expected value Rust wrote: one of them moved, and every
/// issue of that kind is resolved and opened again, its triage left behind.
///
/// The `scanner:` cases take their body from `scanners.golden.txt`, which `scanners_regression` holds the agent
/// to: from a scanner's own JSON to the fingerprint, both steps are Java's.
#[test]
fn ingest_rules_match_the_jvm() {
    use vectispire_domain::backlog::fingerprint_of;
    use vectispire_domain::catalogue::Catalogue;
    use vectispire_domain::ingest::{Extra, observe_with};
    use vectispire_domain::licenses::Blocklist;
    use vectispire_domain::scan_artifacts::ScanArtifacts;

    let scanners = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../vectispire-scanning/tests/fixtures/scanners.golden.txt"),
    )
    .expect("the scanners' reference");
    let scanners: Vec<&str> = scanners.lines().collect();

    let ran = golden::run(
        "ingest_rules.jsonl",
        include_str!("golden/ingest_rules.jsonl"),
        |case: &IngestRule, _, diffs| {
            if let Some(fixture) = &case.fixture {
                let header = format!("== {fixture}");
                let body = scanners
                    .iter()
                    .position(|line| *line == header)
                    .and_then(|at| scanners.get(at + 1));
                diffs.eq(
                    "the scanner's body",
                    body.copied(),
                    Some(case.body.as_str()),
                );
            }
            let target = match case.target.split_once(':') {
                Some(("repo", id)) => {
                    ScanTarget::Repository(RepositoryId(id.parse().expect("an id")))
                }
                Some(("container", id)) => {
                    ScanTarget::Container(ContainerId(id.parse().expect("an id")))
                }
                _ => panic!("a target key: {}", case.target),
            };
            let artifacts = match ScanArtifacts::read(case.body.as_bytes()) {
                Ok(artifacts) => artifacts,
                Err(unreadable) => {
                    diffs.note(format!("rust refuses the body: {}", unreadable.reason()));
                    return;
                }
            };
            let blocklist = case.blocklist.as_deref().map(Blocklist::parse);
            // Java asks its end-of-life source only for a catalogue; without one the step did not run.
            let end_of_life = case.end_of_life.as_ref().and_then(|given| {
                let catalogue = artifacts.sbom.as_ref().and_then(Catalogue::of)?;
                Some(end_of_life_of(&catalogue, given))
            });
            let observed = observe_with(
                7,
                target,
                &artifacts,
                None,
                Extra {
                    licenses: blocklist.as_ref(),
                    end_of_life: end_of_life.as_deref(),
                },
            );
            let findings = &observed.observation.findings;
            diffs.eq("findings", findings.len(), case.findings.len());
            for (at, (rust, jvm)) in findings.iter().zip(&case.findings).enumerate() {
                let field = |name: &str| format!("findings[{at}].{name}");
                diffs.eq(&field("type"), rust.kind.wire_name(), jvm.kind.as_str());
                diffs.eq(&field("source"), rust.source.as_str(), jvm.source.as_str());
                diffs.eq(
                    &field("identifier"),
                    rust.identifier.as_deref(),
                    jvm.identifier.as_deref(),
                );
                diffs.eq(
                    &field("severity"),
                    rust.severity.wire_name(),
                    jvm.severity.as_str(),
                );
                diffs.eq(
                    &field("packageName"),
                    rust.package_name.as_deref(),
                    jvm.package_name.as_deref(),
                );
                diffs.eq(
                    &field("packageVersion"),
                    rust.package_version.as_deref(),
                    jvm.package_version.as_deref(),
                );
                diffs.eq(&field("purl"), rust.purl.as_deref(), jvm.purl.as_deref());
                diffs.eq(
                    &field("filePath"),
                    rust.file_path.as_deref(),
                    jvm.file_path.as_deref(),
                );
                diffs.eq(&field("line"), rust.line, jvm.line);
                diffs.eq(&field("tool"), rust.tool.as_deref(), jvm.tool.as_deref());
                match fingerprint_of(target, rust) {
                    Ok(fingerprint) => diffs.eq(
                        &field("fingerprint"),
                        fingerprint.as_str(),
                        jvm.fingerprint.as_str(),
                    ),
                    Err(missing) => diffs.note(format!("findings[{at}]: {missing}")),
                }
            }
            let types: Vec<&str> = observed
                .observation
                .scanned_types
                .iter()
                .map(|kind| kind.wire_name())
                .collect();
            let mut sorted = types.clone();
            sorted.sort_unstable();
            diffs.eq("scannedTypes", sorted, case.scanned_types.clone());
            diffs.eq(
                "scannedTools",
                observed
                    .observation
                    .scanned_tools
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>(),
                case.scanned_tools.clone(),
            );
            diffs.eq(
                "examinedTypes",
                observed.examined_types(),
                case.examined_types.clone(),
            );
        },
    );
    assert_eq!(ran, 28);
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SarifResult {
    rule_id: String,
    severity: String,
    file: Option<String>,
    line: Option<i32>,
    message: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SarifRun {
    tool_name: String,
    tool_version: Option<String>,
    successful: bool,
    /// `null` for a run that computed no results — which is not an empty list (decision 0007).
    results: Option<Vec<SarifResult>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SarifCase {
    document: String,
    roots: Vec<String>,
    runs: Option<Vec<SarifRun>>,
    /// Java's sentence when it refused the document.
    refused: Option<String>,
}

/// **A SARIF log read as Java's `SarifReport.read` read it**: which identifier a result is filed under — its own,
/// its rule reference's, then the rule its index names — what is not a finding, the place, the severity, and
/// whether a run computed results at all. The identifier and the path enter the fingerprint of every plugin and
/// imported finding; the refusals are compared by their sentence, which an operator reads.
#[test]
fn sarif_reports_match_the_jvm() {
    use vectispire_domain::imports::sarif::SarifReport;

    let ran = golden::run(
        "sarif_reports.jsonl",
        include_str!("golden/sarif_reports.jsonl"),
        |case: &SarifCase, _, diffs| {
            let roots: Vec<&str> = case.roots.iter().map(String::as_str).collect();
            let read = SarifReport::read(case.document.as_bytes(), 1_000_000, &roots);
            let (report, runs) = match (read, &case.runs) {
                (Ok(report), Some(runs)) => (report, runs),
                (Err(refusal), None) => {
                    diffs.eq("refused", Some(refusal.0), case.refused.clone());
                    return;
                }
                (Ok(_), None) => {
                    diffs.note(format!(
                        "the JVM refused the document ({:?}), rust reads it",
                        case.refused
                    ));
                    return;
                }
                (Err(refusal), Some(_)) => {
                    diffs.note(format!(
                        "rust refuses the document ({}), the JVM reads it",
                        refusal.0
                    ));
                    return;
                }
            };
            diffs.eq("runs", report.runs.len(), runs.len());
            for (at, (rust, jvm)) in report.runs.iter().zip(runs).enumerate() {
                let field = |name: &str| format!("runs[{at}].{name}");
                diffs.eq(
                    &field("toolName"),
                    rust.tool_name.as_str(),
                    jvm.tool_name.as_str(),
                );
                diffs.eq(
                    &field("toolVersion"),
                    rust.tool_version.as_deref(),
                    jvm.tool_version.as_deref(),
                );
                diffs.eq(&field("successful"), rust.successful, jvm.successful);
                let (Some(rust), Some(jvm)) = (&rust.results, &jvm.results) else {
                    diffs.eq(
                        &field("results computed"),
                        rust.results.is_some(),
                        jvm.results.is_some(),
                    );
                    continue;
                };
                diffs.eq(&field("results"), rust.len(), jvm.len());
                for (result, (rust, jvm)) in rust.iter().zip(jvm).enumerate() {
                    let field = |name: &str| format!("runs[{at}].results[{result}].{name}");
                    diffs.eq(
                        &field("ruleId"),
                        rust.rule_id.as_str(),
                        jvm.rule_id.as_str(),
                    );
                    diffs.eq(
                        &field("severity"),
                        rust.severity.wire_name(),
                        jvm.severity.as_str(),
                    );
                    diffs.eq(&field("file"), rust.file.as_deref(), jvm.file.as_deref());
                    diffs.eq(&field("line"), rust.line, jvm.line);
                    diffs.eq(
                        &field("message"),
                        rust.message.as_deref(),
                        jvm.message.as_deref(),
                    );
                }
            }
        },
    );
    assert_eq!(ran, 22);
}

/// `AuditChain`: the timestamp at milliseconds, then SHA-256 of the entry's fields.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct AuditHash {
    previous_hash: Option<String>,
    timestamp: String,
    canonical_timestamp: String,
    operation_type: String,
    resource_id: Option<String>,
    user_id: Option<String>,
    ip_address: Option<String>,
    user_agent: Option<String>,
    description: Option<String>,
    hash: String,
}

#[test]
fn audit_hashes_match_the_jvm() {
    let ran = golden::run(
        "audit_hashes.jsonl",
        include_str!("golden/audit_hashes.jsonl"),
        |case: &AuditHash, _, diffs| {
            let at = Instant::parse(&case.timestamp).expect("instant");
            diffs.eq(
                "canonicalTimestamp",
                canonical_instant(at),
                case.canonical_timestamp.as_str(),
            );
            let entry = Entry {
                previous_hash: case.previous_hash.clone(),
                timestamp: Some(at),
                operation_type: case.operation_type.clone(),
                resource_id: case.resource_id.clone(),
                user_id: case.user_id.clone(),
                ip_address: case.ip_address.clone(),
                user_agent: case.user_agent.clone(),
                description: case.description.clone(),
            };
            diffs.eq("hash", compute_entry_hash(&entry), case.hash.as_str());
        },
    );
    assert_eq!(ran, 1);
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct InstantString {
    instant: String,
    java_string: String,
}

#[test]
fn instants_print_as_java_prints_them() {
    let ran = golden::run(
        "instant_strings.jsonl",
        include_str!("golden/instant_strings.jsonl"),
        |case: &InstantString, _, diffs| {
            let at = Instant::parse(&case.instant).expect("instant");
            diffs.eq("javaString", at.java_string(), case.java_string.as_str());
        },
    );
    assert_eq!(ran, 5);
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ShortName {
    url: String,
    short_name: String,
}

#[test]
fn repository_short_names_match_the_jvm() {
    let ran = golden::run(
        "short_names.jsonl",
        include_str!("golden/short_names.jsonl"),
        |case: &ShortName, _, diffs| {
            diffs.eq("shortName", short_name(&case.url), case.short_name.as_str());
        },
    );
    assert_eq!(ran, 6);
}

/// `FailureReason.scrub`, with Java's own patterns: the stored reason of a failed scan reads the same whichever
/// control plane recorded it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scrubbed {
    reason: String,
    secrets: Vec<String>,
    scrubbed: String,
}

#[test]
fn failure_reasons_are_scrubbed_as_the_jvm_scrubs_them() {
    use vectispire_domain::failure::scrub;
    let ran = golden::run(
        "scrubbed_reasons.jsonl",
        include_str!("golden/scrubbed_reasons.jsonl"),
        |case: &Scrubbed, _, diffs| {
            let secrets: Vec<&str> = case.secrets.iter().map(String::as_str).collect();
            diffs.text("scrubbed", &scrub(&case.reason, &secrets), &case.scrubbed);
        },
    );
    assert_eq!(ran, 7);
}

// ---- Repository URLs: `RepositoryUrl`, `LinkLocalHosts`, `IpAddresses` and `GitHostAllowlist`, run by the JVM
// with `java.net.URI` and `InetAddress.ofLiteral`. Whether a scan's task is handed to an agent depends on these
// answers, and `identity` is stored in `t_repository.url_identity`.

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RepositoryUrl {
    url: String,
    /// `RepositoryUrl.validate`: the refusal, or null.
    refusal: Option<String>,
    host: Option<String>,
    port: Option<u32>,
    identity: Option<String>,
    https: bool,
    carries_credential: bool,
}

#[test]
fn repository_urls_are_read_as_the_jvm_reads_them() {
    let ran = golden::run(
        "repository_urls.jsonl",
        include_str!("golden/repository_urls.jsonl"),
        |case: &RepositoryUrl, _, diffs| {
            let url = case.url.as_str();
            let refusal = repository_url::validate(url).err().map(|r| r.to_string());
            // The one deliberate departure: a `git://` URL the JVM accepted is refused here past
            // loopback (`UrlRefusal::CleartextGit`, ARCHITECTURE.md's differences). Its host, port and
            // identity stay the JVM's — a stored row still names the same repository.
            let expected = match &case.refusal {
                None if url.starts_with("git://") => {
                    Some(repository_url::UrlRefusal::CleartextGit.to_string())
                }
                java => java.clone(),
            };
            diffs.eq("refusal", refusal, expected);
            diffs.eq("host", repository_url::host(url), case.host.clone());
            diffs.eq("port", repository_url::port(url), case.port);
            diffs.eq(
                "identity",
                repository_url::identity(url),
                case.identity.clone(),
            );
            diffs.eq("https", repository_url::is_https(url), case.https);
            diffs.eq(
                "carriesCredential",
                repository_url::carries_credential(url),
                case.carries_credential,
            );
        },
    );
    assert_eq!(ran, 90);
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NormalizedHost {
    host: String,
    normalized: Option<String>,
    error: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct HasHost {
    url: String,
    host: String,
    has_host: bool,
}

#[test]
fn hosts_are_normalized_as_the_jvm_normalizes_them() {
    let ran = golden::run(
        "normalized_hosts.jsonl",
        include_str!("golden/normalized_hosts.jsonl"),
        |case: &NormalizedHost, _, diffs| {
            let normalized = HostName::parse(&case.host)
                .map(|h| h.to_string())
                .map_err(|e| e.to_string());
            diffs.eq(
                "normalized",
                normalized,
                outcome(case.normalized.as_ref(), case.error.as_ref()),
            );
        },
    );
    assert_eq!(ran, 21);
    let ran = golden::run(
        "has_host.jsonl",
        include_str!("golden/has_host.jsonl"),
        |case: &HasHost, _, diffs| {
            diffs.eq(
                "hasHost",
                repository_url::has_host(&case.url, &case.host),
                case.has_host,
            );
        },
    );
    assert_eq!(ran, 5);
}

/// A setting, and the entries the JVM kept with `restricts()`, or its refusal.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Allowlist {
    setting: String,
    entries: Option<Vec<String>>,
    restricts: Option<bool>,
    error: Option<String>,
}

/// A URL under a setting: `permits`, and `refusal` — under `allowlist_decisions.jsonl` and `allowlist_guard.jsonl`
/// only when it does not permit.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    setting: String,
    url: String,
    permits: bool,
    refusal: Option<String>,
}

fn allowlist(configured: &str) -> GitHostAllowlist {
    GitHostAllowlist::parse(configured).unwrap_or_else(|e| panic!("{configured:?}: {e}"))
}

#[test]
fn allowlists_decide_as_the_jvm_decides() {
    let ran = golden::run(
        "allowlists.jsonl",
        include_str!("golden/allowlists.jsonl"),
        |case: &Allowlist, _, diffs| {
            let parsed = GitHostAllowlist::parse(&case.setting)
                .map(|list| {
                    let entries = list.entries().iter().map(ToString::to_string).collect();
                    (entries, list.restricts())
                })
                .map_err(|e| e.to_string());
            let expected = match (&case.entries, case.restricts, &case.error) {
                (Some(entries), Some(restricts), None) => Ok((entries.clone(), restricts)),
                (None, None, Some(error)) => Err(error.clone()),
                _ => panic!("entries and restricts, or an error"),
            };
            diffs.eq("entries, restricts", parsed, expected);
        },
    );
    assert_eq!(ran, 15);
    let ran = golden::run(
        "allowlist_decisions.jsonl",
        include_str!("golden/allowlist_decisions.jsonl"),
        |case: &Decision, _, diffs| {
            let list = allowlist(&case.setting);
            let permits = list.permits(&case.url);
            diffs.eq("permits", permits, case.permits);
            diffs.eq(
                "refusal",
                (!permits).then(|| list.refusal(&case.url)),
                case.refusal.clone(),
            );
        },
    );
    assert_eq!(ran, 128);
    // Golden.java's reservation: `db.internal` on 3306 is the database.
    let database = |host: &str, port: u32| {
        (host == "db.internal" && port == 3306)
            .then(|| "db.internal:3306 is the database".to_owned())
    };
    let ran = golden::run(
        "allowlist_reserved.jsonl",
        include_str!("golden/allowlist_reserved.jsonl"),
        |case: &Decision, _, diffs| {
            let list = allowlist(&case.setting).refusing(database);
            diffs.eq("permits", list.permits(&case.url), case.permits);
            diffs.eq(
                "refusal",
                Some(list.refusal(&case.url)),
                case.refusal.clone(),
            );
        },
    );
    assert_eq!(ran, 6);
}

// ---- The outbound guard: `ReservedEndpoints`, `OutboundUrlGuard` and `IpAddresses`' predicates, run by the JVM
// on a fixed resolver, `OUTBOUND_NAMES` below. The reservations decide whether the control plane starts; the
// refusals are the text a scan's error and a settings screen carry.

/// Golden.java's `OUTBOUND_NAMES`: any other name resolves to nothing.
fn outbound_resolve(host: &str) -> Vec<IpAddr> {
    let answers: &[&str] = match host {
        "docker-proxy" => &["172.18.0.3"],
        "db" => &["172.18.0.4"],
        "localhost" => &["127.0.0.1", "::1"],
        "public.example" => &["93.184.216.34"],
        "mixed.example" => &["93.184.216.34", "10.0.0.1"],
        "meta.example" => &["169.254.169.254"],
        "v6meta.example" => &["fd00:ec2::254"],
        "rebind.example" => &["127.0.0.1"],
        "zero.example" => &["0.0.0.0"],
        "teredo.example" => &["2001:0:1:2::5601:5601"],
        "internal.example" => &["10.1.2.3"],
        "wire.example" => &["168.63.129.16"],
        _ => &[],
    };
    answers
        .iter()
        .filter_map(|answer| net::parse_literal(answer))
        .collect()
}

/// **Refused here, let through by the JVM.** A zone (`%25eth0`, an escaped `%eth0`) names a network
/// interface, and `InetAddress.ofLiteral` refuses the literal unless this machine has one by that name;
/// Java then resolves the text as a name, finds nothing, and lets the URL through every policy but the
/// one requiring an internal address. `net::parse_literal` reads the address whatever the zone, so the
/// link-local refusal does not depend on the machine's interfaces (see `net::parse_literal`).
const STRICTER_THAN_THE_JVM: &[&str] = &["http://[fe80::1%25eth0]/"];

/// Golden.java's guard: the daemon, a database on two hosts, a cluster's API service.
type GoldenGuard = Guard<ResolveWith<fn(&str) -> Vec<IpAddr>>>;

fn golden_guard() -> GoldenGuard {
    let read = |endpoints: Result<Vec<ReservedEndpoint>, Unreadable>| {
        endpoints.unwrap_or_else(|unreadable| panic!("{unreadable}"))
    };
    let mut reserved = read(of_docker_host("tcp://docker-proxy:2375"));
    reserved.extend(read(of_datasource(
        "jdbc:mysql://db,localhost:3307/vectispire",
    )));
    reserved.extend(read(of_kubernetes_service(Some("10.96.0.1"), Some("443"))));
    Guard::new(
        ResolveWith(outbound_resolve as fn(&str) -> Vec<IpAddr>),
        reserved,
    )
}

/// The guard names what asks in its refusal, a label written in the code: the three the driver asks with.
fn label(name: &str) -> &'static str {
    match name {
        "Webhook" => "Webhook",
        "SIEM" => "SIEM",
        "Repository URL" => "Repository URL",
        other => panic!("a label: {other}"),
    }
}

fn policy(name: &str) -> Policy {
    match name {
        "PUBLIC_ONLY" => Policy::PublicOnly,
        "INTERNAL_ALLOWED" => Policy::InternalAllowed,
        "INTERNAL_REQUIRED" => Policy::InternalRequired,
        other => panic!("a policy: {other}"),
    }
}

/// One endpoint `ReservedEndpoints` read; `*` is every host.
#[derive(Debug, PartialEq, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Endpoint {
    host: String,
    port: u16,
    what: String,
}

/// What `ReservedEndpoints.ofDockerHost`, `ofDatasource` or `ofKubernetesService` read from a setting.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Reserved {
    source: String,
    docker_host: Option<String>,
    datasource_url: Option<String>,
    service_host: Option<String>,
    service_port: Option<String>,
    endpoints: Option<Vec<Endpoint>>,
    error: Option<String>,
}

#[test]
fn reserved_endpoints_are_read_as_the_jvm_reads_them() {
    let ran = golden::run(
        "reserved_endpoints.jsonl",
        include_str!("golden/reserved_endpoints.jsonl"),
        |case: &Reserved, _, diffs| {
            let read = match case.source.as_str() {
                "docker" => of_docker_host(case.docker_host.as_deref().expect("a docker host")),
                "datasource" => {
                    of_datasource(case.datasource_url.as_deref().expect("a datasource"))
                }
                "kubernetes" => of_kubernetes_service(
                    case.service_host.as_deref(),
                    case.service_port.as_deref(),
                ),
                other => panic!("a source: {other}"),
            };
            let read = read
                .map(|endpoints| {
                    endpoints
                        .iter()
                        .map(|endpoint| Endpoint {
                            host: match &endpoint.host {
                                ReservedHost::Named(host) => host.clone(),
                                ReservedHost::Every => "*".to_owned(),
                            },
                            port: endpoint.port,
                            what: endpoint.what.to_string(),
                        })
                        .collect::<Vec<_>>()
                })
                .map_err(|unreadable| unreadable.to_string());
            diffs.eq(
                "endpoints",
                read,
                outcome(case.endpoints.as_ref(), case.error.as_ref()),
            );
        },
    );
    assert_eq!(ran, 83);
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct IpClass {
    literal: String,
    link_local: bool,
    metadata: bool,
    unspecified: bool,
    loopback: bool,
    global: bool,
    /// `InetAddress.getHostAddress()`.
    text: String,
}

#[test]
fn addresses_are_classified_as_the_jvm_classifies_them() {
    let ran = golden::run(
        "ip_classes.jsonl",
        include_str!("golden/ip_classes.jsonl"),
        |case: &IpClass, _, diffs| {
            let address = net::parse_literal(&case.literal).expect("literal");
            diffs.eq("linkLocal", net::is_link_local(address), case.link_local);
            diffs.eq("metadata", net::is_metadata(address), case.metadata);
            diffs.eq(
                "unspecified",
                net::is_unspecified(address),
                case.unspecified,
            );
            diffs.eq("loopback", net::is_loopback(address), case.loopback);
            diffs.eq("global", net::is_global(address), case.global);
            diffs.eq("text", HostAddress(address).to_string(), case.text.as_str());
        },
    );
    assert_eq!(ran, 41);
}

/// `OutboundUrlGuard.validate(url, policy, label)`: the URL kept, or the refusal.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuardUrl {
    url: String,
    policy: String,
    label: String,
    destination: Option<String>,
    refusal: Option<String>,
}

/// `OutboundUrlGuard.validateAndResolveEndpoint(host, port, policy, label)`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuardEndpoint {
    host: String,
    port: u32,
    policy: String,
    label: String,
    destination: Option<Destination>,
    refusal: Option<String>,
}

#[derive(Debug, PartialEq, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Destination {
    url: String,
    host: String,
    /// `InetAddress.getHostAddress()` of each.
    addresses: Vec<String>,
}

/// `OutboundUrlGuard.reservedReason(host, port, label)`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuardReserved {
    host: String,
    port: u32,
    label: String,
    reason: Option<String>,
}

#[test]
fn destinations_are_refused_as_the_jvm_refuses_them() {
    let guard = golden_guard();
    let ran = golden::run(
        "guard_urls.jsonl",
        include_str!("golden/guard_urls.jsonl"),
        |case: &GuardUrl, _, diffs| {
            let outcome_here = guard
                .validate(&case.url, policy(&case.policy), label(&case.label))
                .map(|destination| destination.url)
                .map_err(|refused| refused.to_string());
            if STRICTER_THAN_THE_JVM.contains(&case.url.as_str()) {
                if !outcome_here
                    .as_ref()
                    .is_err_and(|refusal| refusal.contains("link-local"))
                {
                    diffs.note(format!(
                        "refused as link-local here, found {outcome_here:?}"
                    ));
                }
                return;
            }
            diffs.eq(
                "destination",
                outcome_here,
                outcome(case.destination.as_ref(), case.refusal.as_ref()),
            );
        },
    );
    assert_eq!(ran, 159);
    let ran = golden::run(
        "guard_endpoints.jsonl",
        include_str!("golden/guard_endpoints.jsonl"),
        |case: &GuardEndpoint, _, diffs| {
            let found = guard
                .validate_endpoint(
                    &case.host,
                    case.port,
                    policy(&case.policy),
                    label(&case.label),
                )
                .map(|destination| Destination {
                    url: destination.url,
                    host: destination.host,
                    addresses: destination
                        .addresses
                        .iter()
                        .map(|&address| HostAddress(address).to_string())
                        .collect(),
                })
                .map_err(|refused| refused.to_string());
            diffs.eq(
                "destination",
                found,
                outcome(case.destination.as_ref(), case.refusal.as_ref()),
            );
        },
    );
    assert_eq!(ran, 39);
    let ran = golden::run(
        "guard_reserved.jsonl",
        include_str!("golden/guard_reserved.jsonl"),
        |case: &GuardReserved, _, diffs| {
            let reason = guard
                .reserved_reason(&case.host, case.port, label(&case.label))
                .map(|refused| refused.to_string());
            diffs.eq("reason", reason, case.reason.clone());
        },
    );
    assert_eq!(ran, 20);
}

#[test]
fn clones_are_refused_the_infrastructure_as_the_jvm_refuses_them() {
    let guard = Arc::new(golden_guard());
    let ran = golden::run(
        "allowlist_guard.jsonl",
        include_str!("golden/allowlist_guard.jsonl"),
        |case: &Decision, _, diffs| {
            let list =
                allowlist(&case.setting).refusing(CloneDestinations::new(Arc::clone(&guard)));
            let permits = list.permits(&case.url);
            diffs.eq("permits", permits, case.permits);
            diffs.eq(
                "refusal",
                (!permits).then(|| list.refusal(&case.url)),
                case.refusal.clone(),
            );
        },
    );
    assert_eq!(ran, 20);
}

/// Plugin manifests read, normalized and hashed by the JVM: `parity/Plugins.java`, which copies
/// `PluginManifest`'s and `PluginSignature`'s compact constructors and `digest()`, `Language.fromJson`
/// and `Digests.sha256Fields` (JDK only), and writes for each case the manifest as Jackson would read
/// it, its digest, and the normalized manifest in the form Jackson writes it. The first digest is also
/// the one `PluginManifestTest` pins as the 0.11 agent's.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    /// Read through `golden::Line::raw`: the text the manifest is read from.
    #[serde(rename = "manifest")]
    _manifest: serde::de::IgnoredAny,
    digest: String,
    written: serde_json::Value,
}

#[test]
fn plugin_manifests_hash_as_the_jvm_hashes_them() {
    use vectispire_domain::plugins::PluginManifest;
    let ran = golden::run(
        "plugin_manifests.jsonl",
        include_str!("golden/plugin_manifests.jsonl"),
        |case: &Manifest, line, diffs| {
            let input = line.raw("manifest");
            let manifest = match PluginManifest::read(input) {
                Ok(manifest) => manifest,
                Err(refused) => return diffs.note(format!("refused here: {refused}")),
            };
            diffs.eq("digest", manifest.digest().as_str(), case.digest.as_str());
            diffs.eq(
                "written",
                serde_json::to_value(&manifest).expect("written"),
                case.written.clone(),
            );
            // What the agent reads back from the wire hashes to the digest its task names.
            let served = serde_json::to_string(&manifest).expect("written");
            let read_back = PluginManifest::read(&served).expect("served");
            diffs.eq(
                "digest read back",
                read_back.digest().as_str(),
                case.digest.as_str(),
            );
        },
    );
    assert_eq!(ran, 28);
}

/// What a scan's result writes on its row — `parity/Artifacts.java`: `Duration.parse` and `toMillis`,
/// `Double.toString`, `Language.fromWireName`, `ExaminedTypes.write`, `ScanDispatcher.failureSummary` and
/// `ScanIngestor.downgradeLowConfidence`, run by the JVM. How Jackson reads the rest of the document is in
/// `scan_artifacts`' own tests, measured on Jackson 2.22.4.
mod scan_result_parity {
    use super::golden;
    use serde::Deserialize;
    use std::collections::BTreeSet;
    use vectispire_domain::ingest::downgrade_low_confidence;
    use vectispire_domain::issue::{FindingType, Severity};
    use vectispire_domain::scan_artifacts::{ScanArtifacts, ScanDuration};
    use vectispire_domain::scan_result::{detected_languages, examined_types, failure_summary};

    /// `Duration.parse(text).toMillis()`; null where it throws.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Duration {
        text: String,
        millis: Option<i64>,
    }

    #[test]
    fn durations_are_parsed_as_duration_parse_parses_them() {
        let ran = golden::run(
            "scan_durations.jsonl",
            include_str!("golden/scan_durations.jsonl"),
            |case: &Duration, _, diffs| {
                let millis = ScanDuration::from_iso8601(&case.text).map(ScanDuration::millis);
                diffs.eq("millis", millis, case.millis);
            },
        );
        assert_eq!(ran, 77);
    }

    /// `Double.toString(Double.parseDouble(literal))`: how a `JsonNode` holding a double prints it.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct Number {
        literal: String,
        java_string: String,
    }

    #[test]
    fn an_sboms_numbers_are_written_as_double_to_string_writes_them() {
        let ran = golden::run(
            "sbom_numbers.jsonl",
            include_str!("golden/sbom_numbers.jsonl"),
            |case: &Number, _, diffs| {
                let body = format!(r#"{{"sbom":{}}}"#, case.literal);
                let read = ScanArtifacts::read(body.as_bytes()).expect("a document");
                diffs.eq(
                    "javaString",
                    read.sbom.expect("an sbom").column(),
                    case.java_string.clone(),
                );
            },
        );
        assert_eq!(ran, 31);
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Languages {
        names: Vec<String>,
        written: String,
    }

    #[test]
    fn detected_languages_are_written_as_the_jvm_writes_them() {
        let ran = golden::run(
            "detected_languages.jsonl",
            include_str!("golden/detected_languages.jsonl"),
            |case: &Languages, _, diffs| {
                let names: BTreeSet<String> = case.names.iter().cloned().collect();
                diffs.eq(
                    "written",
                    detected_languages(Some(&names)),
                    Some(case.written.clone()),
                );
            },
        );
        assert_eq!(ran, 10);
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Examined {
        types: Vec<String>,
        written: String,
    }

    #[test]
    fn examined_types_are_written_as_the_jvm_writes_them() {
        let ran = golden::run(
            "examined_types.jsonl",
            include_str!("golden/examined_types.jsonl"),
            |case: &Examined, _, diffs| {
                let types: BTreeSet<FindingType> = case
                    .types
                    .iter()
                    .map(|name| FindingType::from_wire(name).expect("a finding type"))
                    .collect();
                diffs.eq("written", examined_types(&types), case.written.clone());
            },
        );
        assert_eq!(ran, 6);
    }

    /// Each failure as its step, a piece of its reason and how many times the piece is repeated; the column as
    /// its length in UTF-16 units, its last twelve characters, and whether `substring` cut a surrogate pair.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Failures {
        failures: Vec<Failure>,
        column: Option<Column>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Failure {
        step: Option<String>,
        piece: Option<String>,
        repeat: usize,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct Column {
        utf16_length: usize,
        end: String,
        half_pair: bool,
    }

    /// Where `substring` cut a surrogate pair, the JVM's column ends on half a character no engine stores;
    /// this one stops a unit short, the pair kept whole (`ARCHITECTURE.md`, "Differences with Java").
    #[test]
    fn failures_are_summarised_as_the_jvm_summarises_them() {
        let ran = golden::run(
            "failure_summaries.jsonl",
            include_str!("golden/failure_summaries.jsonl"),
            |case: &Failures, _, diffs| {
                let failures: Vec<serde_json::Value> = case
                    .failures
                    .iter()
                    .map(|f| {
                        let reason = f.piece.as_ref().map(|p| p.repeat(f.repeat));
                        serde_json::json!({"step": f.step, "reason": reason})
                    })
                    .collect();
                let body = serde_json::json!({ "failures": failures }).to_string();
                let read = ScanArtifacts::read(body.as_bytes()).expect("a document");
                match (failure_summary(&read), &case.column) {
                    (None, None) => {}
                    (Some(summary), Some(column)) => {
                        let expected = column.utf16_length - usize::from(column.half_pair);
                        diffs.eq("utf16Length", summary.encode_utf16().count(), expected);
                        if !summary.ends_with(&column.end) {
                            diffs.note(format!(
                                "end: {summary:?} does not end with {:?}",
                                column.end
                            ));
                        }
                    }
                    (summary, _) => diffs.note(format!(
                        "column: rust {summary:?}, jvm {}",
                        column_text(&case.column)
                    )),
                }
            },
        );
        assert_eq!(ran, 9);
    }

    fn column_text(column: &Option<Column>) -> String {
        column.as_ref().map_or_else(
            || "null".to_owned(),
            |c| format!("{} units ending {:?}", c.utf16_length, c.end),
        )
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Downgrade {
        severity: String,
        confidence: Option<String>,
        downgraded: String,
    }

    #[test]
    fn low_confidence_is_downgraded_as_the_jvm_downgrades_it() {
        let ran = golden::run(
            "downgrades.jsonl",
            include_str!("golden/downgrades.jsonl"),
            |case: &Downgrade, _, diffs| {
                let severity = Severity::from_wire(&case.severity).expect("a severity");
                let downgraded = downgrade_low_confidence(severity, case.confidence.as_deref());
                diffs.eq(
                    "downgraded",
                    downgraded.wire_name(),
                    case.downgraded.as_str(),
                );
            },
        );
        assert_eq!(ran, 36);
    }
}

/// The string rules licence and end-of-life findings are built with — `parity/SbomRules.java`, which copies
/// `LicenseBlocklist.parse`, `Sbom.distro`'s lower-casing, `Purls.normalize`, `Version.parse`,
/// `LifeCycle.parseDate` and the product URL's `URLEncoder.encode` and runs them on the JVM's own `String`,
/// `Integer.parseInt`, `LocalDate.parse` and `URLEncoder`. A licence as the SBOM spelled it and a distribution's
/// lower-cased id enter the fingerprint (`EOL-<id>-<cycle>`); the rest decides which finding exists.
mod sbom_rules_parity {
    use super::golden;
    use serde::Deserialize;
    use vectispire_domain::catalogue::Catalogue;
    use vectispire_domain::end_of_life::{normalize_purl, parity};
    use vectispire_domain::licenses::Blocklist;
    use vectispire_domain::scan_artifacts::ScanArtifacts;

    /// `LicenseBlocklist.parse(setting).forbidden()`, sorted.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Blocklisted {
        setting: String,
        forbidden: Vec<String>,
    }

    #[test]
    fn a_blocklist_is_parsed_as_the_jvm_parses_it() {
        let ran = golden::run(
            "licence_blocklists.jsonl",
            include_str!("golden/licence_blocklists.jsonl"),
            |case: &Blocklisted, _, diffs| {
                let forbidden: Vec<String> = Blocklist::parse(&case.setting)
                    .forbidden()
                    .map(str::to_owned)
                    .collect();
                diffs.eq("forbidden", forbidden, case.forbidden.clone());
            },
        );
        assert_eq!(ran, 24);
    }

    /// `forbidden.contains(licence.toUpperCase(Locale.ROOT))`.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Match {
        setting: String,
        licence: String,
        forbidden: bool,
    }

    #[test]
    fn a_licence_is_matched_as_the_jvm_matches_it() {
        let ran = golden::run(
            "licence_matches.jsonl",
            include_str!("golden/licence_matches.jsonl"),
            |case: &Match, _, diffs| {
                diffs.eq(
                    "forbidden",
                    Blocklist::parse(&case.setting).forbids(&case.licence),
                    case.forbidden,
                );
            },
        );
        assert_eq!(ran, 20);
    }

    /// A distribution's id, `toLowerCase(Locale.ROOT)`.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct Distribution {
        distribution: String,
        lower_cased: String,
    }

    #[test]
    fn a_distribution_id_is_lower_cased_as_the_jvm_lower_cases_it() {
        let ran = golden::run(
            "distribution_ids.jsonl",
            include_str!("golden/distribution_ids.jsonl"),
            |case: &Distribution, _, diffs| {
                let body = serde_json::json!({"sbom": {"artifacts": [], "distro": {"id": case.distribution, "versionID": "1"}}})
                    .to_string();
                let artifacts = ScanArtifacts::read(body.as_bytes()).expect("a document");
                let catalogue =
                    Catalogue::of(artifacts.sbom.as_ref().expect("an sbom")).expect("a catalogue");
                diffs.eq(
                    "lowerCased",
                    catalogue.distro.expect("a distribution").id,
                    case.lower_cased.clone(),
                );
            },
        );
        assert_eq!(ran, 20);
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Purl {
        purl: String,
        normalized: String,
    }

    #[test]
    fn a_purl_is_normalized_as_the_jvm_normalizes_it() {
        let ran = golden::run(
            "purls.jsonl",
            include_str!("golden/purls.jsonl"),
            |case: &Purl, _, diffs| {
                diffs.eq(
                    "normalized",
                    normalize_purl(&case.purl),
                    case.normalized.clone(),
                );
            },
        );
        assert_eq!(ran, 26);
    }

    /// `Version.parse`: the parts read, null where `Integer.parseInt` overflowed.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Version {
        version: String,
        parts: Option<Vec<i32>>,
    }

    #[test]
    fn a_version_is_parsed_as_the_jvm_parses_it() {
        let ran = golden::run(
            "versions.jsonl",
            include_str!("golden/versions.jsonl"),
            |case: &Version, _, diffs| {
                diffs.eq("parts", parity::version(&case.version), case.parts.clone());
            },
        );
        assert_eq!(ran, 28);
    }

    /// `LifeCycle.parseDate`: the date, or null.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Date {
        value: String,
        date: Option<String>,
    }

    #[test]
    fn a_date_is_read_as_the_jvm_reads_it() {
        let ran = golden::run(
            "lifecycle_dates.jsonl",
            include_str!("golden/lifecycle_dates.jsonl"),
            |case: &Date, _, diffs| {
                diffs.eq("date", parity::date(&case.value), case.date.clone());
            },
        );
        assert_eq!(ran, 23);
    }

    /// `URLEncoder.encode(name, UTF_8)`, the product's path segment.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Product {
        name: String,
        encoded: String,
    }

    #[test]
    fn a_product_name_is_encoded_as_the_jvm_encodes_it() {
        let ran = golden::run(
            "product_names.jsonl",
            include_str!("golden/product_names.jsonl"),
            |case: &Product, _, diffs| {
                diffs.eq(
                    "encoded",
                    parity::form_urlencode(&case.name),
                    case.encoded.clone(),
                );
            },
        );
        assert_eq!(ran, 11);
    }
}
