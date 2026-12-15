//! `LicenseGovernanceService.inventoryOf`'s three passes and `SbomLicences`, carried case by case. The
//! classification and the policy's judgement are proven against the JVM in `tests/java_parity_inbound.rs`.

use super::*;

fn scan(id: i64, sbom: Option<&str>) -> ScanSbom {
    ScanSbom {
        id,
        repo_id: Some(7),
        container_id: None,
        sbom: sbom.map(str::to_owned),
    }
}

fn component(
    scan_id: i64,
    name: &str,
    version: Option<&str>,
    origin: Option<&str>,
    scanned_version: Option<&str>,
    declared: Option<&str>,
) -> ComponentRow {
    ComponentRow {
        scan_id: Some(scan_id),
        name: Some(name.to_owned()),
        version: version.map(str::to_owned),
        purl: None,
        origin: origin.map(str::to_owned),
        scanned_version: scanned_version.map(str::to_owned),
        declared_license: declared.map(str::to_owned),
    }
}

fn sorted(mut licences: Vec<String>) -> Vec<String> {
    licences.sort();
    licences
}

#[test]
fn an_sbom_declares_its_licences_in_every_shape_syft_writes() {
    let sbom = r#"{"artifacts":[
        {"name":"a","version":"1","licenses":["MIT","Apache-2.0"]},
        {"name":"b","version":"1","licenses":[{"spdxExpression":"GPL-3.0-only","value":"ignored"}]},
        {"name":"c","version":"1","licenses":[{"value":"BSD-3-Clause"}]},
        {"name":"d","licenses":[{"license":{"id":"ISC"}}]},
        {"name":"e","licenses":[{"license":{"name":"Custom"}}, 5]},
        {"name":"f","licenses":["unknown"]},
        {"name":"g","licenses":[]},
        {"name":"  ","licenses":["MIT"]},
        {"version":"1","licenses":["MIT"]},
        "not an artifact"
    ]}"#;
    let (licences, unreadable) = licences(&[scan(1, Some(sbom))], &[], &[]);
    assert!(unreadable.is_empty());
    assert_eq!(
        sorted(licences),
        vec![
            "BSD-3-Clause",
            "Custom",
            "GPL-3.0-only",
            "ISC",
            "MIT OR Apache-2.0",
            "UNKNOWN",
            "UNKNOWN"
        ]
    );
}

#[test]
fn a_newer_scan_replaces_an_entry_and_an_unreadable_sbom_is_said() {
    let first = r#"{"artifacts":[{"name":"lib","version":"1.0","licenses":["GPL-3.0"]}]}"#;
    let second = r#"{"artifacts":[{"name":"lib","version":"1.0","licenses":["MIT"]}]}"#;
    // In identifier order whatever order they come in.
    let (licences, unreadable) = licences(
        &[
            scan(9, Some(second)),
            scan(3, Some(first)),
            scan(5, Some("{broken")),
        ],
        &[],
        &[],
    );
    assert_eq!(licences, vec!["MIT"]);
    assert_eq!(unreadable, vec![UnreadableSbom { scan_id: 5 }]);
}

#[test]
fn component_rows_fill_what_the_sbom_lacks_and_a_build_sbom_completes_the_scanners() {
    let sbom = r#"{"artifacts":[{"name":"core","version":"UNKNOWN","licenses":["GPL-2.0"]},
                                {"name":"kept","version":"2","licenses":["MIT"]}]}"#;
    let (licences, _) = licences(
        &[scan(1, Some(sbom))],
        &[
            // The scanner's own row: an entry it already has is left alone, a new one is undeclared.
            component(1, "kept", Some("2"), None, None, None),
            component(1, "extra", None, None, None, None),
            // Both listed it: the build's version replaces the scanner's entry, keeping its licence
            // where the build declares none.
            component(1, "core", Some("5.0"), Some("both"), Some("UNKNOWN"), None),
            // Only the build: its declared licence.
            component(1, "jcl", Some("1"), Some("build"), None, Some("Apache-2.0")),
            component(1, "blank", Some("1"), Some("build"), None, Some("  ")),
            // A row of a scan not read is not this target's.
            component(42, "other", Some("1"), None, None, None),
        ],
        &[],
    );
    assert_eq!(
        sorted(licences),
        vec!["Apache-2.0", "GPL-2.0", "MIT", "UNKNOWN", "UNKNOWN"]
    );
}

#[test]
fn a_licence_finding_has_the_last_word_on_its_key() {
    let sbom = r#"{"artifacts":[{"name":"pkg","version":"1","licenses":["MIT"]}]}"#;
    let finding = |id: i64, name: Option<&str>, identifier: Option<&str>| LicenceFinding {
        id,
        scan_id: Some(1),
        identifier: identifier.map(str::to_owned),
        package_name: name.map(str::to_owned),
        package_version: name.map(|_| "1".to_owned()),
        purl: None,
    };
    let (licences, _) = licences(
        &[scan(1, Some(sbom))],
        &[],
        &[
            finding(8, Some("pkg"), Some("AGPL-3.0")),
            finding(2, Some("pkg"), Some("BSD-2-Clause")),
            finding(3, None, None),
        ],
    );
    // Finding 8 comes after finding 2, and a finding with no package is `unknown` of no version.
    assert_eq!(sorted(licences), vec!["AGPL-3.0", "UNKNOWN"]);
}

#[test]
fn violations_are_the_entries_the_policy_refuses() {
    let entries: Vec<String> = ["GPL-3.0", "MIT", "GPL-3.0", "Proprietary", "UNKNOWN"]
        .map(str::to_owned)
        .to_vec();
    assert_eq!(violations(&LicensePolicy::default(), &entries), 3);
    let lenient = LicensePolicy::stored(Some("FORBIDDEN"), Some("gpl-3.0"), Some(""));
    assert_eq!(violations(&lenient, &entries), 1);
    assert_eq!(
        violations(&LicensePolicy::stored(Some(""), None, None), &entries),
        0
    );
}
