//! `LifeCycleTest`, case for case, and the pure half of `EndOfLifeServiceTest` (the fetching half, with
//! its caches and failures, is `vectispire-server/tests/end_of_life.rs`).

use super::*;
use crate::scan_artifacts::ScanArtifacts;

fn date(text: &str) -> Date {
    parse_date(text).unwrap_or_else(|| panic!("{text}"))
}

/// `LifeCycleTest.TODAY`.
fn today() -> Date {
    date("2026-08-13")
}

fn release(
    name: &str,
    eol_from: Option<&str>,
    eol: Option<bool>,
    maintained: Option<bool>,
) -> Release {
    Release {
        name: Some(name.to_owned()),
        eol_from: eol_from.map(date),
        eol,
        maintained,
        latest: None,
    }
}

fn product(releases: Vec<Release>) -> Product {
    Product { releases }
}

fn cycle(product: &Product, version: &str) -> Option<String> {
    product
        .release_of(version)
        .expect("readable")
        .and_then(|r| r.name.clone())
}

// ---- matching a version to a cycle

#[test]
fn compares_component_by_component_not_by_string_prefix() {
    let python = product(vec![
        release("3.1", Some("2012-04-09"), Some(true), Some(false)),
        release("3.14", Some("2030-10-01"), Some(false), Some(true)),
    ]);
    assert_eq!(cycle(&python, "3.14.0").as_deref(), Some("3.14"));
}

#[test]
fn the_longest_matching_cycle_wins() {
    let thing = product(vec![
        release("8", Some("2027-01-01"), Some(false), Some(true)),
        release("8.1", Some("2029-01-01"), Some(false), Some(true)),
    ]);
    assert_eq!(cycle(&thing, "8.1.3").as_deref(), Some("8.1"));
}

#[test]
fn tolerates_decorated_versions() {
    for (version, name) in [
        ("9.7 (Plow)", "9.7"),
        ("3.12.1-rc1", "3.12"),
        ("22.04", "22.04"),
    ] {
        let p = product(vec![release(name, None, Some(false), Some(true))]);
        assert_eq!(cycle(&p, version).as_deref(), Some(name), "{version}");
    }
}

#[test]
fn matches_nothing_rather_than_the_nearest_thing() {
    let p = product(vec![release("9", None, Some(false), Some(true))]);
    assert_eq!(cycle(&p, "10.2"), None);
}

/// A version in another script's digits finds its cycle, as it did on Java: read as no number, it
/// matched none, the finding was missing from a pass that succeeded, and its issue resolved.
#[test]
fn a_version_in_another_scripts_digits_finds_its_cycle() {
    let p = product(vec![
        release("3.9", Some("2025-10-01"), Some(false), Some(false)),
        release("3", None, Some(false), Some(true)),
    ]);
    // Arabic-Indic, fullwidth, Devanagari — and a mix, which `parseInt` reads too.
    for version in ["٣.٩.١", "３.９", "३.९", "3.٩"] {
        assert_eq!(cycle(&p, version).as_deref(), Some("3.9"), "{version}");
    }
    // What Java does not call a digit stops the version there: a superscript, a Roman numeral, and a
    // digit beyond the Basic Multilingual Plane, which `charAt` sees as two surrogates.
    for (version, parts) in [("3.²", vec![3]), ("Ⅲ.9", vec![]), ("3.𝟗", vec![3])] {
        assert_eq!(
            Version::parse(Some(version)).map(|v| v.0),
            Ok(parts),
            "{version}"
        );
    }
    assert!(Version::parse(Some("٢١٤٧٤٨٣٦٤٨")).is_err(), "beyond an int");
    // Every run is ten characters Rust also calls numeric, and no two overlap.
    for pair in JAVA_DIGIT_ZEROS.windows(2) {
        assert!(pair[0] + 10 <= pair[1], "{pair:x?}");
    }
    for zero in JAVA_DIGIT_ZEROS {
        for value in 0..10 {
            let c = char::from_u32(zero + value).expect("a character");
            assert!(c.is_numeric(), "{c}");
            assert_eq!(java_digit(c), Some(value));
        }
    }
}

#[test]
fn a_component_beyond_an_int_makes_the_pass_unreadable() {
    // `Integer.parseInt` throws, in the candidate's version as in a cycle's name, and the Java pass is
    // absent: so is this one.
    let p = product(vec![release("9", None, Some(false), Some(true))]);
    assert!(p.release_of("9.99999999999").is_err());
    let odd = product(vec![release("4294967296", None, None, None)]);
    assert!(odd.release_of("1").is_err());
    assert_eq!(
        Version::parse(Some("2147483647")).map(|v| v.0),
        Ok(vec![i32::MAX])
    );
}

// ---- the verdict

#[test]
fn a_cycle_already_past_its_end_is_high_not_medium() {
    let r = release("8", Some("2024-01-01"), Some(false), Some(false));
    assert_eq!(
        r.assess(today(), WarningWindow::default()),
        Some(Severity::High)
    );
}

#[test]
fn a_deadline_inside_the_window_is_medium() {
    let r = release("9", Some("2026-10-01"), Some(false), Some(true));
    assert_eq!(
        r.assess(today(), WarningWindow::default()),
        Some(Severity::Medium)
    );
}

#[test]
fn a_deadline_beyond_the_window_is_not_reported_at_all() {
    let r = release("10", Some("2030-01-01"), Some(false), Some(true));
    assert_eq!(r.assess(today(), WarningWindow::default()), None);
}

#[test]
fn an_abandoned_product_with_no_date_is_high() {
    let r = release("1", None, None, Some(false));
    assert_eq!(
        r.assess(today(), WarningWindow::default()),
        Some(Severity::High)
    );
}

#[test]
fn the_catalogs_own_eol_flag_is_enough_with_or_without_a_date() {
    let r = release("7", None, Some(true), Some(false));
    assert_eq!(
        r.assess(today(), WarningWindow::default()),
        Some(Severity::High)
    );
}

#[test]
fn a_maintained_cycle_with_no_end_date_says_nothing() {
    let r = release("11", None, Some(false), Some(true));
    assert_eq!(r.assess(today(), WarningWindow::default()), None);
}

#[test]
fn the_window_is_configurable_and_widening_it_reports_more() {
    let r = release("10", Some("2027-06-01"), Some(false), Some(true));
    assert_eq!(r.assess(today(), WarningWindow::days(180)), None);
    assert_eq!(
        r.assess(today(), WarningWindow::days(365)),
        Some(Severity::Medium)
    );
}

#[test]
fn the_ends_edges_today_is_over_and_the_windows_last_day_is_in() {
    assert_eq!(
        release("x", Some("2026-08-13"), None, None).assess(today(), WarningWindow::days(0)),
        Some(Severity::High)
    );
    assert_eq!(
        release("x", Some("2026-08-14"), None, None).assess(today(), WarningWindow::days(1)),
        Some(Severity::Medium)
    );
    assert_eq!(
        release("x", Some("2026-08-15"), None, None).assess(today(), WarningWindow::days(1)),
        None
    );
}

// ---- what to do about it

#[test]
fn recommends_the_most_recent_maintained_release() {
    let p = product(vec![
        Release {
            latest: Some("12.4".into()),
            ..release("12", None, Some(false), Some(true))
        },
        Release {
            latest: Some("11.9".into()),
            ..release("11", None, Some(true), Some(false))
        },
    ]);
    assert_eq!(p.recommended(), Some("12.4"));
}

#[test]
fn says_nothing_when_nothing_is_maintained() {
    let p = product(vec![release("1", None, Some(true), Some(false))]);
    assert_eq!(p.recommended(), None);
}

// ---- purl normalization

#[test]
fn strips_version_and_qualifiers() {
    for (purl, expected) in [
        (
            "pkg:rpm/redhat/openssl@3.5.1?arch=x86_64",
            "pkg:rpm/redhat/openssl",
        ),
        ("pkg:npm/lodash@4.17.21", "pkg:npm/lodash"),
        ("PKG:NPM/Lodash", "pkg:npm/lodash"),
        ("pkg:deb/debian/bash@5.2#subpath", "pkg:deb/debian/bash"),
    ] {
        assert_eq!(normalize_purl(purl), expected, "{purl}");
    }
}

// ---- the catalogue's answers

#[test]
fn a_product_is_read_field_by_field() {
    let payload = serde_json::json!({"result": {"name": "debian", "releases": [
        {"name": "10", "eolFrom": "2024-06-30T00:00:00Z", "isEol": true, "isMaintained": false},
        {"name": "12", "eolFrom": "2030-06-10", "isEol": false, "isMaintained": true, "latest": {"name": "12.5"}},
        {"name": "  ", "eolFrom": "June", "isEol": "yes"},
        "not a release"]}});
    let read = parse_product(&payload).expect("a product");
    assert_eq!(
        read.releases,
        [
            Release {
                name: Some("10".into()),
                eol_from: Some(date("2024-06-30")),
                eol: Some(true),
                maintained: Some(false),
                latest: None
            },
            Release {
                name: Some("12".into()),
                eol_from: Some(date("2030-06-10")),
                eol: Some(false),
                maintained: Some(true),
                latest: Some("12.5".into())
            },
            Release {
                name: None,
                eol_from: None,
                eol: None,
                maintained: None,
                latest: None
            },
            Release {
                name: None,
                eol_from: None,
                eol: None,
                maintained: None,
                latest: None
            },
        ]
    );
    assert_eq!(parse_product(&serde_json::json!({"result": []})), None);
    assert_eq!(parse_product(&serde_json::json!({})), None);
    assert_eq!(
        parse_product(&serde_json::json!({"result": {}})),
        Some(Product::default())
    );
}

#[test]
fn the_index_maps_normalized_purls_to_products() {
    let index = PurlIndex::parse(&serde_json::json!({"result": [
        {"identifier": "pkg:generic/Python@3", "product": {"name": " python "}},
        {"identifier": "", "product": {"name": "nothing"}},
        {"identifier": "pkg:npm/x", "product": {}},
        {"identifier": 7, "product": {"name": "seven"}}]}));
    assert_eq!(index.len(), 2);
    assert_eq!(
        index.0.get("pkg:generic/python").map(String::as_str),
        Some("python")
    );
    assert_eq!(index.0.get("7").map(String::as_str), Some("seven"));
    assert!(PurlIndex::parse(&serde_json::json!({"result": {}})).is_empty());
}

// ---- the pass (`EndOfLifeServiceTest`'s pure cases)

fn catalogue(sbom: &str) -> Catalogue {
    ScanArtifacts::read(format!(r#"{{"sbom":{sbom}}}"#).as_bytes())
        .ok()
        .and_then(|a| a.sbom)
        .as_ref()
        .and_then(Catalogue::of)
        .unwrap_or_else(|| panic!("not a catalogue: {sbom}"))
}

/// `EndOfLifeServiceTest.expired`: the named cycle is over, and 12.5 is the replacement.
fn expired(cycle: &str) -> Product {
    parse_product(&serde_json::json!({"result": {"name": "p", "releases": [
        {"name": cycle, "eolFrom": "2024-06-30", "isEol": true, "isMaintained": false},
        {"name": "12", "eolFrom": "2030-06-10", "isEol": false, "isMaintained": true, "latest": {"name": "12.5"}}]}}))
    .expect("a product")
}

/// `EndOfLifeServiceTest.NOW`.
fn now() -> Instant {
    Instant::utc(2026, 8, 18, 12, 0, 0).expect("instant")
}

fn python_index() -> PurlIndex {
    PurlIndex::parse(&serde_json::json!({"result": [
        {"identifier": "pkg:generic/python", "product": {"name": "python"}}]}))
}

#[test]
fn the_base_images_distribution_is_found() {
    let read = catalogue(
        r#"{"distro": {"id": "debian", "versionID": "10", "name": "Debian GNU/Linux"}, "artifacts": []}"#,
    );
    let debian = expired("10");
    let candidates = vec![Candidate::of_distro(read.distro.as_ref().unwrap())];
    let found = assess(
        &candidates,
        |_| Some(&debian),
        now(),
        WarningWindow::default(),
    )
    .unwrap();
    assert_eq!(
        found,
        [EndOfLifeFinding {
            product: "debian".into(),
            cycle: "10".into(),
            severity: Severity::High,
            label: "Debian GNU/Linux".into(),
            version: "10".into(),
            purl: None,
            recommended: Some("12.5".into()),
        }]
    );
    assert_eq!(found[0].identifier(), "EOL-debian-10");
    assert_eq!(found[0].link(), "https://endoflife.date/debian");
    assert_eq!(found[0].fix_state(), "fixed");
}

#[test]
fn the_identifier_names_the_cycle_not_the_patch() {
    let read = catalogue(
        r#"{"artifacts": [{"name": "python", "version": "3.9.18", "purl": "pkg:generic/python@3.9.18"}]}"#,
    );
    let python = expired("3.9");
    let candidates = Candidate::of_packages(&read, &python_index());
    let found = assess(
        &candidates,
        |_| Some(&python),
        now(),
        WarningWindow::default(),
    )
    .unwrap();
    assert_eq!(
        found
            .iter()
            .map(EndOfLifeFinding::identifier)
            .collect::<Vec<_>>(),
        ["EOL-python-3.9"]
    );
    assert_eq!(found[0].purl.as_deref(), Some("pkg:generic/python@3.9.18"));
}

#[test]
fn the_same_cycle_seen_twice_produces_one_finding() {
    let read = catalogue(
        r#"{"artifacts": [
            {"name": "python", "version": "3.9.18", "purl": "pkg:generic/python@3.9.18"},
            {"name": "python3", "version": "3.9.2", "purl": "pkg:generic/python@3.9.2"}]}"#,
    );
    let python = expired("3.9");
    let candidates = Candidate::of_packages(&read, &python_index());
    assert_eq!(candidates.len(), 2);
    let found = assess(
        &candidates,
        |_| Some(&python),
        now(),
        WarningWindow::default(),
    )
    .unwrap();
    assert_eq!(found.len(), 1);
}

#[test]
fn a_supported_cycle_produces_nothing() {
    let debian = parse_product(&serde_json::json!({"result": {"name": "debian", "releases": [
        {"name": "12", "eolFrom": "2030-06-10", "isEol": false, "isMaintained": true, "latest": {"name": "12.5"}}]}}))
    .unwrap();
    let read = catalogue(
        r#"{"distro": {"id": "debian", "versionID": "12", "name": "Debian"}, "artifacts": []}"#,
    );
    let candidates = vec![Candidate::of_distro(read.distro.as_ref().unwrap())];
    assert_eq!(
        assess(
            &candidates,
            |_| Some(&debian),
            now(),
            WarningWindow::default()
        ),
        Ok(Vec::new())
    );
}

#[test]
fn an_unknown_product_or_cycle_is_skipped() {
    let read = catalogue(
        r#"{"artifacts": [{"name": "python", "version": "2.7", "purl": "pkg:generic/python@2.7"}]}"#,
    );
    let candidates = Candidate::of_packages(&read, &python_index());
    assert_eq!(
        assess(&candidates, |_| None, now(), WarningWindow::default()),
        Ok(Vec::new())
    );
    let python = expired("3.9");
    assert_eq!(
        assess(
            &candidates,
            |_| Some(&python),
            now(),
            WarningWindow::default()
        ),
        Ok(Vec::new())
    );
}

#[test]
fn a_package_needs_a_purl_the_index_knows_and_a_version() {
    let read = catalogue(
        r#"{"artifacts": [
            {"name": "python", "purl": "pkg:generic/python@3.9"},
            {"name": "python", "version": "3.9"},
            {"version": "3.9", "purl": "pkg:generic/python@3.9?arch=x86"},
            {"name": "other", "version": "1", "purl": "pkg:generic/other@1"}]}"#,
    );
    let candidates = Candidate::of_packages(&read, &python_index());
    assert_eq!(
        candidates,
        [Candidate {
            product: "python".into(),
            version: "3.9".into(),
            label: "python".into(),
            purl: Some("pkg:generic/python@3.9?arch=x86".into()),
        }],
        "no name: the product's"
    );
    assert!(Candidate::of_packages(&read, &PurlIndex::default()).is_empty());
}

#[test]
fn describes_the_finding_in_words() {
    let finding = EndOfLifeFinding {
        product: "debian".into(),
        cycle: "10".into(),
        severity: Severity::High,
        label: "debian".into(),
        version: "10".into(),
        purl: None,
        recommended: None,
    };
    assert!(finding.description().contains("debian 10"));
    assert!(finding.description().contains("No fix will be published"));
    assert_eq!(finding.fix_state(), "unknown");
}

#[test]
fn detection_reads_its_two_settings_as_java_does() {
    assert_eq!(
        Detection::from_settings(None, None),
        Detection::On(WarningWindow::days(180))
    );
    assert_eq!(
        Detection::from_settings(Some("false"), None),
        Detection::Off
    );
    assert_eq!(Detection::from_settings(Some("TRUE"), None), Detection::Off);
    assert_eq!(Detection::from_settings(Some(""), None), Detection::Off);
    assert_eq!(
        Detection::from_settings(Some("true"), Some(" 30 ")),
        Detection::On(WarningWindow::days(30))
    );
    for unreadable in ["", "-1", "thirty", "2147483648", "1.5"] {
        assert_eq!(
            WarningWindow::from_setting(Some(unreadable)),
            WarningWindow::default(),
            "{unreadable}"
        );
    }
    assert_eq!(
        WarningWindow::from_setting(Some("+7")),
        WarningWindow::days(7)
    );
}

#[test]
fn a_product_name_is_encoded_into_one_path_segment() {
    assert_eq!(
        product_url(API_ROOT, "debian"),
        "https://endoflife.date/api/v1/products/debian/"
    );
    assert_eq!(
        product_url("http://x", "../../admin?a=b c"),
        "http://x/products/..%2F..%2Fadmin%3Fa%3Db+c/"
    );
    assert_eq!(
        index_url(API_ROOT),
        "https://endoflife.date/api/v1/identifiers/purl/"
    );
}
