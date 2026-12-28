//! **What the agent reports of a scan is what the Java agent reports**, byte for byte in the result body:
//! every scanner's output read into findings, the API inventory, the manifest and the census. The rule ids,
//! the finding types and the paths enter every issue's fingerprint (AGENTS.md trap 2): a difference here
//! resolves the backlog and recreates it, triage lost, silently.
//!
//! The expected values are **the JVM's**: `tests/fixtures/scanners.jvm.txt` is written by
//! `parity/Scanners.java`, which runs Java's own scanner classes, compiled from vectispire-common's sources,
//! on the same fixtures — the real output of the pinned syft, grype, gitleaks, checkov and semgrep on a fixture
//! workspace, and hand-written edge cases. That driver left this branch with the Java tree (`b751b96e3`, its
//! parent still holds it with its command); the bodies it wrote are what Java's ingestion is then run on, for
//! the fingerprints (`vectispire-domain/tests/golden/drivers/IngestRules.java`).

#![expect(clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use vectispire_domain::json_tree::JsonNode;
use vectispire_domain::scan_artifacts::{ScanArtifacts, ScanDuration};
use vectispire_kernel::text::java_strip;
use vectispire_scanning::container::{StepFailure, first_json_value};
use vectispire_scanning::{api_discovery, census, dependencies, iac, manifest, sast, secrets};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// `== name` then one line, as the driver prints them.
fn jvm() -> BTreeMap<String, String> {
    let golden = std::fs::read_to_string(fixtures().join("scanners.golden.txt")).expect("golden");
    let mut cases = BTreeMap::new();
    let mut lines = golden.lines();
    while let Some(header) = lines.next() {
        let name = header.strip_prefix("== ").expect("a case header");
        cases.insert(name.to_owned(), lines.next().expect("a value").to_owned());
    }
    cases
}

fn empty() -> ScanArtifacts {
    ScanArtifacts {
        asvs_excerpts: None,
        sbom: None,
        project: None,
        languages: None,
        dependencies: None,
        secrets: None,
        iac: None,
        sast: None,
        api_endpoints: None,
        api_contracts: None,
        plugins: Vec::new(),
        failures: Vec::new(),
        duration: Some(ScanDuration::from_millis(0)),
        evidence: None,
    }
}

/// The driver's three outcomes: a body, `ABSENT`, `FAILED: …`.
fn outcome(result: Result<Option<ScanArtifacts>, StepFailure>) -> String {
    match result {
        Ok(Some(artifacts)) => artifacts.to_body(),
        Ok(None) => "ABSENT".to_owned(),
        Err(failure) => format!("FAILED: {}", failure.message),
    }
}

/// `ContainerRunner.parseJson` on a scanner's standard output.
fn tree(stdout: &str) -> Option<JsonNode> {
    let payload = java_strip(stdout);
    (!payload.is_empty())
        .then(|| JsonNode::read(payload).ok())
        .flatten()
}

fn rust_outcome(name: &str, content: &str) -> Vec<(String, String)> {
    let tool = &name[..name.find(['-', '.']).expect("a tool prefix")];
    let mut cases = Vec::new();
    match tool {
        "syft" => {
            let read = dependencies::catalogue(
                first_json_value(java_strip(content)),
                "syft (directory SBOM)",
            )
            .map(|sbom| {
                sbom.map(|sbom| ScanArtifacts {
                    asvs_excerpts: None,
                    sbom: Some(sbom),
                    ..empty()
                })
            });
            cases.push((name.to_owned(), outcome(read)));
        }
        "grype" => {
            let read = tree(content)
                .map(|payload| dependencies::findings(&payload))
                .transpose()
                .map(|found| {
                    found.map(|found| ScanArtifacts {
                        asvs_excerpts: None,
                        dependencies: Some(found),
                        ..empty()
                    })
                });
            cases.push((name.to_owned(), outcome(read)));
        }
        "gitleaks" => {
            let read = secrets::read(content).map(|found| ScanArtifacts {
                asvs_excerpts: None,
                secrets: Some(found),
                ..empty()
            });
            cases.push((name.to_owned(), outcome(Ok(read))));
        }
        "checkov" => {
            for (suffix, sub_path) in [("", ""), ("@infra", "infra")] {
                let read = tree(content)
                    .and_then(|payload| iac::findings(&payload, sub_path))
                    .map(|found| ScanArtifacts {
                        asvs_excerpts: None,
                        iac: Some(found),
                        ..empty()
                    });
                cases.push((format!("checkov:{name}{suffix}"), outcome(Ok(read))));
            }
        }
        "semgrep" => {
            for (suffix, sub_path) in [("", ""), ("@infra", "infra")] {
                let read = match tree(content) {
                    Some(payload) if !sast::mostly_failed(&payload) => {
                        sast::findings(&payload, sub_path).map(|mut found| {
                            // Rust 2.0 keeps `cwes` and `asvs_refs` on `SastFinding` to feed deterministic
                            // ASVS 5.0 assessments; Java 1.0's frozen fixtures carry neither field.
                            for finding in &mut found {
                                finding.cwes = None;
                                finding.asvs_refs = None;
                            }
                            Some(ScanArtifacts {
                                asvs_excerpts: None,
                                sast: Some(found),
                                ..empty()
                            })
                        })
                    }
                    _ => Ok(None),
                };
                cases.push((format!("semgrep:{name}{suffix}"), outcome(read)));
            }
            cases.push((
                format!("diagnosis:{name}"),
                sast::diagnosis(content, " boom "),
            ));
        }
        other => panic!("no tool for {other}"),
    }
    cases
}

#[test]
fn every_scanner_output_is_read_as_the_jvm_reads_it() {
    let jvm = jvm();
    let mut compared = 0;
    let directory = fixtures().join("scanners");
    let mut names: Vec<String> = std::fs::read_dir(&directory)
        .expect("fixtures")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    for name in names {
        let content = std::fs::read_to_string(directory.join(&name)).expect("fixture");
        for (case, rust) in rust_outcome(&name, &content) {
            let java = jvm
                .get(&case)
                .unwrap_or_else(|| panic!("the JVM has no case {case}"));
            assert_eq!(&rust, java, "{case}");
            compared += 1;
        }
    }
    assert!(compared >= 50, "{compared} cases compared");
}

#[test]
fn the_api_inventory_is_discovered_as_the_jvm_discovers_it() {
    let mut discovery = api_discovery::scan(&fixtures().join("tree")).expect("discovered");
    // Their order is the directory listing's, which differs between file systems: sorted on both sides.
    discovery.endpoints.sort_by(|a, b| {
        (&a.file_path, a.line_number, &a.method, &a.path).cmp(&(
            &b.file_path,
            b.line_number,
            &b.method,
            &b.path,
        ))
    });
    discovery
        .contracts
        .sort_by(|a, b| a.contract_path.cmp(&b.contract_path));
    let body = ScanArtifacts {
        asvs_excerpts: None,
        api_endpoints: Some(discovery.endpoints),
        api_contracts: Some(discovery.contracts),
        ..empty()
    }
    .to_body();
    assert_eq!(&body, &jvm()["discovery:tree"]);
}

#[test]
fn manifests_and_the_census_read_as_the_jvm_reads_them() {
    let jvm = jvm();
    let manifests = fixtures().join("manifests");
    let mut directories: Vec<PathBuf> = std::fs::read_dir(&manifests)
        .expect("manifests")
        .map(|entry| entry.expect("entry").path())
        .collect();
    directories.sort();
    assert!(directories.len() >= 10);
    for directory in directories {
        let name = format!(
            "manifest:{}",
            directory.file_name().expect("name").to_string_lossy()
        );
        let read = manifest::read(&directory).map(|project| ScanArtifacts {
            asvs_excerpts: None,
            project: Some(project),
            ..empty()
        });
        assert_eq!(&outcome(Ok(read)), &jvm[&name], "{name}");
    }
    let census = census::of(&fixtures().join("tree"), &Default::default());
    let found: Vec<&str> = census.found.iter().map(|l| l.wire_name()).collect();
    assert_eq!(
        format!("{} complete={}", found.join(","), census.complete),
        jvm["census:tree"]
    );
}
