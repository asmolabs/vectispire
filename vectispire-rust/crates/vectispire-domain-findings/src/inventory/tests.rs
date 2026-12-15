//! `InventoryCompletionTest` case for case, `ApiInventoryCeilingTest`, and the readings of
//! `ComponentInventory.record` and `ApiInventoryService.record` the storage suite cannot isolate.

use super::apis::{ApiSurface, ContractRow, Half, Kept, MAX_ENDPOINTS};
use super::completion::{
    Build, BuildSbomId, Origin, Rewrite, Row, Stated, Stored, fresh, product_purl, recomplete,
    stated,
};
use super::components::{Listed, listed};
use crate::dependency_graph::{DependencyGraph, Directness};
use crate::scan_artifacts::{ApiContract, ApiEndpoint, ApiVisibility, Sbom, ScanArtifacts};
use vectispire_kernel::ids::RepositoryId;

fn sbom(json: &str) -> Sbom {
    let body = format!(r#"{{"sbom": {json}}}"#);
    ScanArtifacts::read(body.as_bytes())
        .expect("readable")
        .sbom
        .expect("an SBOM")
}

fn listed_of(json: &str) -> Option<Vec<Listed>> {
    let sbom = sbom(json);
    listed(&sbom, &DependencyGraph::of_sbom(Some(&sbom)))
}

#[test]
fn a_document_without_an_artifacts_array_lists_nothing_and_is_not_an_empty_list() {
    assert_eq!(listed_of(r#"{"packages": []}"#), None);
    assert_eq!(listed_of(r#"{"artifacts": {}}"#), None);
    assert_eq!(listed_of("[]"), None);
    assert_eq!(listed_of(r#"{"artifacts": []}"#), Some(Vec::new()));
}

#[test]
fn an_artifact_is_read_as_jackson_reads_it() {
    let listed = listed_of(
        r#"{"artifacts": [
            {"name": "kept", "version": "1.0", "purl": "pkg:npm/kept@1.0", "type": "npm"},
            {"name": "  ", "version": "1.0"},
            {"version": "no name"},
            {"name": null},
            "not an object",
            {"name": 42, "version": 7, "purl": "  ", "type": true},
            {"name": "blank version", "version": " \t"}
        ]}"#,
    )
    .expect("a catalogue");
    let names: Vec<_> = listed.iter().map(|l| l.name.as_str()).collect();
    // A number is a name (`asText`), never a version or a purl (`isTextual`).
    assert_eq!(names, ["kept", "42", "blank version"]);
    assert_eq!(listed[0].version.as_deref(), Some("1.0"));
    assert_eq!(listed[0].purl.as_deref(), Some("pkg:npm/kept@1.0"));
    assert_eq!(listed[0].kind.as_deref(), Some("npm"));
    assert_eq!(
        (&listed[1].version, &listed[1].purl, &listed[1].kind),
        (&None, &None, &None)
    );
    assert_eq!(listed[2].version, None);
    // A no-break space is not blank to Java: kept as it is.
    let nbsp = listed_of("{\"artifacts\": [{\"name\": \"a\", \"version\": \"\u{00A0}\"}]}")
        .expect("a catalogue");
    assert_eq!(nbsp[0].version.as_deref(), Some("\u{00A0}"));
}

#[test]
fn directness_is_the_graphs_and_unknown_without_one() {
    let with_graph = listed_of(
        r#"{"artifacts": [
              {"id": "a1", "name": "lib-a", "version": "1.0", "purl": "pkg:npm/lib-a@1.0"},
              {"id": "b1", "name": "lib-b", "version": "2.0", "purl": "pkg:npm/lib-b@2.0"}],
            "artifactRelationships": [{"type": "dependency-of", "parent": "b1", "child": "a1"}]}"#,
    )
    .expect("a catalogue");
    assert_eq!(with_graph[0].directness, Directness::Direct);
    assert_eq!(with_graph[1].directness, Directness::Transitive);

    let without = listed_of(r#"{"artifacts": [{"id": "a1", "name": "lib-a", "version": "1.0"}]}"#)
        .expect("a catalogue");
    assert_eq!(without[0].directness, Directness::Unknown);
    assert_eq!(Row::from(without[0].clone()).is_direct, None);
}

#[test]
fn columns_are_clipped_in_utf16_units_never_through_a_pair() {
    let name = format!("{}😀", "n".repeat(254));
    let purl = "p".repeat(600);
    let json = format!(
        r#"{{"artifacts": [{{"name": "{name}", "purl": "{purl}", "type": "{}"}}]}}"#,
        "t".repeat(60)
    );
    let listed = listed_of(&json).expect("a catalogue");
    assert_eq!(listed[0].name, "n".repeat(254));
    assert_eq!(listed[0].purl.as_deref().map(str::len), Some(500));
    assert_eq!(listed[0].kind.as_deref().map(str::len), Some(50));
}

// ---------------------------------------------------------------------------------- completion

fn scanned(name: &str, version: Option<&str>, purl: Option<&str>) -> Listed {
    Listed {
        name: name.to_owned(),
        version: version.map(str::to_owned),
        purl: purl.map(str::to_owned),
        kind: Some("java-archive".to_owned()),
        directness: Directness::Direct,
    }
}

fn built(name: &str, version: Option<&str>, purl: &str) -> Stated {
    Stated {
        name: name.to_owned(),
        version: version.map(str::to_owned),
        purl: Some(purl.to_owned()),
        kind: Some("library".to_owned()),
        license: Some("Apache-2.0".to_owned()),
    }
}

fn build(components: Vec<Stated>) -> Build {
    Build {
        id: BuildSbomId(3),
        components,
    }
}

#[test]
fn the_builds_version_replaces_unknown_a_transitive_library_is_added_the_scanners_own_stay() {
    let core = built(
        "spring-core",
        Some("6.1.14"),
        "pkg:maven/org.springframework/spring-core@6.1.14",
    );
    let jcl = built(
        "spring-jcl",
        Some("6.1.14"),
        "pkg:maven/org.springframework/spring-jcl@6.1.14",
    );
    let rows = fresh(
        vec![
            scanned(
                "spring-core",
                Some("UNKNOWN"),
                Some("pkg:maven/org.springframework/spring-core"),
            ),
            scanned("left-pad", Some("1.3.0"), Some("pkg:npm/left-pad@1.3.0")),
            scanned("no-purl", Some(""), None),
        ],
        Some(&build(vec![core, jcl])),
    );

    assert_eq!(rows.len(), 4);
    let core = &rows[0];
    assert_eq!(core.origin, Origin::Both);
    assert_eq!(core.version.as_deref(), Some("6.1.14"));
    assert_eq!(
        core.purl.as_deref(),
        Some("pkg:maven/org.springframework/spring-core@6.1.14")
    );
    assert_eq!(core.scanned_version.as_deref(), Some("UNKNOWN"));
    assert_eq!(
        core.scanned_purl.as_deref(),
        Some("pkg:maven/org.springframework/spring-core")
    );
    assert_eq!(core.declared_license.as_deref(), Some("Apache-2.0"));
    assert_eq!(core.build_sbom_id, Some(BuildSbomId(3)));
    assert_eq!(
        core.is_direct,
        Some(true),
        "the scanner's directness is kept"
    );

    assert_eq!(rows[1].origin, Origin::Scanner);
    assert_eq!(rows[1].declared_license, None);
    assert_eq!(rows[2].origin, Origin::Scanner);

    let added = &rows[3];
    assert_eq!(
        (added.name.as_str(), added.origin, added.is_direct),
        ("spring-jcl", Origin::Build, None)
    );
    assert_eq!(added.declared_license.as_deref(), Some("Apache-2.0"));
    assert_eq!(added.kind.as_deref(), Some("library"));
}

#[test]
fn the_builds_stated_version_wins_and_a_build_stating_none_leaves_the_scanners() {
    let rows = fresh(
        vec![
            scanned("a", Some("1.0"), Some("pkg:maven/g/a@1.0")),
            scanned("b", Some("2.0"), Some("pkg:maven/g/b@2.0")),
        ],
        Some(&build(vec![
            built("a", Some("1.1"), "pkg:maven/g/a@1.1"),
            built("b", None, "pkg:maven/g/b"),
        ])),
    );
    let seen: Vec<_> = rows
        .iter()
        .map(|r| (r.version.as_deref(), r.purl.as_deref(), r.origin))
        .collect();
    assert_eq!(
        seen,
        [
            (Some("1.1"), Some("pkg:maven/g/a@1.1"), Origin::Both),
            (Some("2.0"), Some("pkg:maven/g/b@2.0"), Origin::Both),
        ]
    );
}

#[test]
fn of_several_build_versions_a_row_takes_its_own_else_the_first_and_none_is_dropped() {
    let one = built("a", Some("1.0"), "pkg:maven/g/a@1.0");
    let two = built("a", Some("2.0"), "pkg:maven/g/a@2.0");

    let exact = fresh(
        vec![scanned("a", Some("2.0"), Some("pkg:maven/g/a@2.0"))],
        Some(&build(vec![one.clone(), two.clone()])),
    );
    assert_eq!(exact[0].version.as_deref(), Some("2.0"));
    assert_eq!(exact[1].version.as_deref(), Some("1.0"));
    assert_eq!(exact.len(), 2);

    let unknown = fresh(
        vec![scanned("a", Some("UNKNOWN"), Some("pkg:maven/g/a"))],
        Some(&build(vec![one, two])),
    );
    assert_eq!(unknown[0].version.as_deref(), Some("1.0"));
    assert_eq!(unknown[1].version.as_deref(), Some("2.0"));
    assert_eq!(unknown.len(), 2);
}

#[test]
fn a_name_alone_matches_nothing() {
    let rows = fresh(
        vec![scanned("a", Some("UNKNOWN"), None)],
        Some(&build(vec![built("a", Some("1.0"), "pkg:maven/g/a@1.0")])),
    );
    assert_eq!(rows[0].origin, Origin::Scanner);
    assert_eq!(rows[1].origin, Origin::Build);
}

#[test]
fn two_identical_build_entries_are_one_when_asked_whether_used() {
    // Java's `Set<BuildSbom.Component>` compares records by value.
    let twin = built("a", Some("1.0"), "pkg:maven/g/a@1.0");
    let rows = fresh(
        vec![scanned("a", Some("1.0"), Some("pkg:maven/g/a@1.0"))],
        Some(&build(vec![twin.clone(), twin])),
    );
    assert_eq!(rows.len(), 1);
}

#[test]
fn without_a_build_the_scanners_rows_are_written_as_listed() {
    let rows = fresh(
        vec![scanned("a", Some("1.0"), Some("pkg:maven/g/a@1.0"))],
        None,
    );
    assert_eq!(
        rows,
        [Row::from(scanned(
            "a",
            Some("1.0"),
            Some("pkg:maven/g/a@1.0")
        ))]
    );
}

fn stored(rows: Vec<Row>) -> Vec<Stored> {
    rows.into_iter()
        .zip(1..)
        .map(|(row, id)| Stored { id, row })
        .collect()
}

#[test]
fn completing_stored_scanner_rows_writes_what_a_fresh_write_does() {
    let listed = vec![
        scanned("a", Some("UNKNOWN"), Some("pkg:maven/g/a")),
        scanned("b", Some("2.0"), Some("pkg:npm/b@2.0")),
    ];
    let build = build(vec![
        built("a", Some("1.0"), "pkg:maven/g/a@1.0"),
        built("c", Some("3.0"), "pkg:maven/g/c@3.0"),
    ]);
    let rewrite = recomplete(
        stored(listed.iter().cloned().map(Row::from).collect()),
        Some(&build),
    )
    .expect("a change");
    let fresh = fresh(listed, Some(&build));
    assert!(rewrite.remove.is_empty());
    assert_eq!(rewrite.update, [(1, fresh[0].clone())]);
    assert_eq!(rewrite.add, fresh[2..]);
}

#[test]
fn rows_completed_by_this_very_build_or_no_build_and_none_given_change_nothing() {
    let build = build(vec![built("a", Some("1.0"), "pkg:maven/g/a@1.0")]);
    let completed = fresh(
        vec![scanned("a", Some("UNKNOWN"), Some("pkg:maven/g/a"))],
        Some(&build),
    );
    assert_eq!(recomplete(stored(completed), Some(&build)), None);
    assert_eq!(
        recomplete(stored(vec![Row::from(scanned("a", None, None))]), None),
        None
    );
    assert_eq!(recomplete(Vec::new(), None), None);
}

#[test]
fn a_newer_build_no_longer_listing_a_package_gives_the_scanners_row_back() {
    let first = build(vec![
        built(
            "jackson-databind",
            Some("2.17.2"),
            "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.17.2",
        ),
        built(
            "jackson-core",
            Some("2.17.2"),
            "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.2",
        ),
        built(
            "spring-core",
            Some("6.1.14"),
            "pkg:maven/org.springframework/spring-core@6.1.14",
        ),
    ]);
    let rows = fresh(
        vec![
            scanned(
                "jackson-databind",
                Some("UNKNOWN"),
                Some("pkg:maven/com.fasterxml.jackson.core/jackson-databind"),
            ),
            scanned(
                "spring-core",
                Some("UNKNOWN"),
                Some("pkg:maven/org.springframework/spring-core"),
            ),
        ],
        Some(&first),
    );
    let second = Build {
        id: BuildSbomId(4),
        components: vec![built(
            "spring-core",
            Some("6.1.14"),
            "pkg:maven/org.springframework/spring-core@6.1.14",
        )],
    };
    let Rewrite {
        remove,
        update,
        add,
    } = recomplete(stored(rows), Some(&second)).expect("a change");
    assert_eq!(remove, [3], "the transitive row the first build added goes");
    assert!(add.is_empty());
    let (id, databind) = &update[0];
    assert_eq!(*id, 1);
    assert_eq!(databind.origin, Origin::Scanner);
    assert_eq!(databind.version.as_deref(), Some("UNKNOWN"));
    assert_eq!(
        databind.purl.as_deref(),
        Some("pkg:maven/com.fasterxml.jackson.core/jackson-databind")
    );
    assert_eq!(
        (
            databind.build_sbom_id,
            &databind.scanned_version,
            &databind.declared_license
        ),
        (None, &None, &None)
    );
    let (id, core) = &update[1];
    assert_eq!(
        (*id, core.origin, core.build_sbom_id),
        (2, Origin::Both, Some(BuildSbomId(4)))
    );
    assert_eq!(core.scanned_version.as_deref(), Some("UNKNOWN"));
}

#[test]
fn a_scan_with_no_rows_is_given_the_builds_components() {
    // `BuildSbomInventory.complete` after a document that was no catalogue: nothing deleted, nothing of
    // the scanner's, and every component the build lists added.
    let build = build(vec![built("a", Some("1.0"), "pkg:maven/g/a@1.0")]);
    let rewrite = recomplete(Vec::new(), Some(&build)).expect("a change");
    assert_eq!(rewrite.add.len(), 1);
    assert_eq!(rewrite.add[0].origin, Origin::Build);
}

/// Computed by the JVM — `java vectispire-rust/parity/Inventory.java`, `Purls.normalize` and
/// `InventoryCompletion.stated` copied there as they are: (purl or version, its product, whether stated).
const JVM: &[(&str, &str, bool)] = &[
    (
        "pkg:rpm/redhat/openssl@3.5.1?arch=x86_64",
        "pkg:rpm/redhat/openssl",
        true,
    ),
    ("pkg:Maven/G/A@1.0#sub/path", "pkg:maven/g/a", true),
    (
        "  pkg:npm/%40scope/name@1.0  ",
        "pkg:npm/%40scope/name",
        true,
    ),
    ("pkg:npm/name//", "pkg:npm/name", true),
    ("@1.0", "@1.0", true),
    ("pkg:npm/a@1@2", "pkg:npm/a@1", true),
    ("pkg:npm/a/\u{2028}", "pkg:npm/a\u{2028}", true),
    ("pkg:npm/a/\u{00A0}", "pkg:npm/a/\u{00A0}", true),
    ("pkg:npm/a//\u{000A}?x", "pkg:npm/a\u{000A}", true),
    (
        "pkg:npm/a/\u{000D}\u{000A}#x",
        "pkg:npm/a\u{000D}\u{000A}",
        true,
    ),
    ("pkg:npm/a/\u{0085}", "pkg:npm/a\u{0085}", true),
    ("pkg:npm/a/\u{001F}", "pkg:npm/a", true),
    (
        "PKG:NPM/\u{03A3}\u{0391}\u{03A3}@1",
        "pkg:npm/\u{03C3}\u{03B1}\u{03C2}",
        true,
    ),
    ("pkg:npm/\u{0130}@1", "pkg:npm/i\u{0307}", true),
    ("pkg:npm/a?b@c", "pkg:npm/a", true),
    ("pkg:npm/a/@1", "pkg:npm/a", true),
    ("", "", false),
    (" ", "", false),
    ("UNKNOWN", "unknown", false),
    (" unknown ", "unknown", false),
    ("Unknown\u{2003}", "unknown\u{2003}", false),
    ("\u{00A0}", "\u{00A0}", true),
    ("1.0", "1.0", true),
    ("\u{001F}unknown", "unknown", false),
];

#[test]
fn a_purl_names_its_product_and_a_version_is_stated_as_the_jvm_answers() {
    for (input, product, is_stated) in JVM {
        assert_eq!(product_purl(input), *product, "{input:?}");
        assert_eq!(stated(Some(input)), *is_stated, "{input:?}");
    }
    assert!(!stated(None));
}

// ---------------------------------------------------------------------------------------- APIs

fn endpoint(method: Option<&str>, path: &str, summary: &str) -> ApiEndpoint {
    ApiEndpoint {
        method: method.map(str::to_owned),
        path: path.to_owned(),
        auth_required: true,
        auth_type: Some("Bearer".to_owned()),
        visibility: ApiVisibility::Public,
        file_path: Some("src/Controller.java".to_owned()),
        line_number: Some(20),
        framework: Some("Spring Web".to_owned()),
        operation_id: Some("checkout".to_owned()),
        summary: Some(summary.to_owned()),
        tags: Some("checkout".to_owned()),
    }
}

fn contract(path: Option<&str>) -> ApiContract {
    ApiContract {
        contract_path: path.map(str::to_owned),
        format: Some("openapi".to_owned()),
        title: Some("Checkout API".to_owned()),
        version: Some("1.0.0".to_owned()),
        endpoints_count: 1,
        declared_paths: vec![Some("/api/v1/checkout".to_owned())],
    }
}

const REPOSITORY: Option<RepositoryId> = Some(RepositoryId(7));

#[test]
fn absent_is_kept_and_empty_is_replaced_by_nothing() {
    let surface = ApiSurface::of(REPOSITORY, None, Some(&[]));
    assert_eq!(surface.endpoints, Half::Kept(Kept::NotReported));
    assert_eq!(surface.contracts, Half::Replaced(Vec::new()));

    let surface = ApiSurface::of(REPOSITORY, Some(&[]), None);
    assert_eq!(surface.endpoints, Half::Replaced(Vec::new()));
    assert_eq!(surface.contracts, Half::Kept(Kept::NotReported));
}

#[test]
fn endpoints_are_one_per_method_and_path_in_first_order_with_the_last_values() {
    let surface = ApiSurface::of(
        REPOSITORY,
        Some(&[
            endpoint(Some("GET"), "/a", "first"),
            endpoint(Some("POST"), "/a", "post"),
            endpoint(Some("GET"), "/a", "last"),
        ]),
        None,
    );
    let rows = surface.endpoints.replaced().expect("replaced");
    let seen: Vec<_> = rows
        .iter()
        .map(|r| (r.http_method.as_str(), r.summary.as_deref()))
        .collect();
    assert_eq!(seen, [("GET", Some("last")), ("POST", Some("post"))]);
    assert_eq!(rows[0].visibility.wire_name(), "PUBLIC");
}

#[test]
fn a_list_past_the_ceiling_is_read_as_absent_and_one_at_it_is_recorded() {
    let many: Vec<_> = (0..=MAX_ENDPOINTS)
        .map(|i| endpoint(Some("GET"), &format!("/p{i}"), "s"))
        .collect();
    assert_eq!(
        ApiSurface::of(REPOSITORY, Some(&many), None).endpoints,
        Half::Kept(Kept::PastCeiling {
            reported: MAX_ENDPOINTS + 1
        })
    );
    let at = ApiSurface::of(REPOSITORY, Some(&many[..MAX_ENDPOINTS]), None);
    assert_eq!(at.endpoints.replaced().map(Vec::len), Some(MAX_ENDPOINTS));
}

#[test]
fn a_half_java_could_not_write_is_not_believed_and_the_other_half_stands() {
    let surface = ApiSurface::of(
        REPOSITORY,
        Some(&[endpoint(Some("GET"), "/a", "s"), endpoint(None, "/b", "s")]),
        Some(&[contract(Some("openapi.yaml"))]),
    );
    assert_eq!(surface.endpoints, Half::Kept(Kept::EndpointWithoutMethod));
    assert_eq!(
        surface.contracts,
        Half::Replaced(vec![ContractRow {
            contract_path: "openapi.yaml".to_owned(),
            format: Some("openapi".to_owned()),
            title: Some("Checkout API".to_owned()),
            version: Some("1.0.0".to_owned()),
            endpoints_count: 1,
        }])
    );

    let surface = ApiSurface::of(
        REPOSITORY,
        None,
        Some(&[contract(Some("a")), contract(None)]),
    );
    assert_eq!(surface.contracts, Half::Kept(Kept::ContractWithoutPath));
}

#[test]
fn an_images_scan_keeps_no_contract_but_its_endpoints() {
    let surface = ApiSurface::of(
        None,
        Some(&[endpoint(Some("GET"), "/a", "s")]),
        Some(&[contract(Some("openapi.yaml"))]),
    );
    assert_eq!(surface.contracts, Half::Kept(Kept::NoRepository));
    assert_eq!(surface.endpoints.replaced().map(Vec::len), Some(1));
    // Present and empty still clears what this scan wrote, as Java's delete by scan does.
    assert_eq!(
        ApiSurface::of(None, None, Some(&[])).contracts,
        Half::Replaced(Vec::new())
    );
}
