//! What a scan's result writes to the inventory, against a real server — `VECTISPIRE_TEST_DB_URL`, as
//! `tests/database.rs` describes. Carries Java's `ApiInventoryDatabaseTest`, the scan side of
//! `BuildSbomImportRoutesTest` (a scan completed by the newest build SBOM of its branch) and
//! `ScanIngestorTest`'s inventory cases, on both engines.
//!
//! **No skip**: without the URL every test fails.

#![expect(clippy::expect_used)]

use vectispire_domain::dependency_graph::DependencyGraph;
use vectispire_domain::inventory::completion::Stated;
use vectispire_domain::scan_artifacts::{
    ApiContract, ApiEndpoint, ApiVisibility, Sbom, ScanArtifacts,
};
use vectispire_kernel::ids::RepositoryId;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_storage::fixtures::{self, ComponentRow, PendingScan};
use vectispire_storage::{Database, Pool, inventory};

fn server_url() -> String {
    std::env::var("VECTISPIRE_TEST_DB_URL")
        .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one")
}

async fn migrated(name: &str) -> Database {
    fixtures::migrated_database(&server_url(), &format!("vectispire_rust_inventory_{name}"))
        .await
        .expect("a fresh database")
}

fn at(minutes: i64) -> Instant {
    Instant::utc(2026, 12, 4, 9, 0, 0).expect("a date") + Duration::minutes(minutes)
}

async fn repository(db: &Database, name: &str) -> i64 {
    fixtures::repository(db, &format!("https://example.invalid/{name}.git"), name)
        .await
        .expect("repository")
}

/// A scan of a repository on `branch`, created at `created_at`.
async fn scan(db: &Database, repository: i64, branch: &str, created_at: Instant) -> i64 {
    let id = fixtures::pending_scan(
        db,
        &PendingScan {
            repository: Some(repository),
            container: None,
            required_label: None,
            created_at,
            not_before: None,
        },
    )
    .await
    .expect("scan");
    fixtures::execute(
        db,
        &format!("update t_scan set branch = '{branch}' where id = {id}"),
    )
    .await
    .expect("branch");
    id
}

async fn image_scan(db: &Database) -> (i64, i64) {
    let image = fixtures::container(db, "registry.example.invalid/app", "1.0")
        .await
        .expect("image");
    let id = fixtures::pending_scan(
        db,
        &PendingScan {
            repository: None,
            container: Some(image),
            required_label: None,
            created_at: at(0),
            not_before: None,
        },
    )
    .await
    .expect("scan");
    (image, id)
}

fn sbom(json: &str) -> Sbom {
    ScanArtifacts::read(format!(r#"{{"sbom": {json}}}"#).as_bytes())
        .expect("readable")
        .sbom
        .expect("an SBOM")
}

/// `body` inside a transaction of the test's own, on either engine: `$t` is the `sqlx::Transaction`.
macro_rules! in_transaction {
    ($db:expr, |$t:ident| $body:expr) => {
        match $db.pool() {
            Pool::MySql(pool) => {
                #[allow(
                    unused_mut,
                    clippy::allow_attributes,
                    reason = "not every body writes through it, and an `expect` would fail there"
                )]
                let mut $t = pool.begin().await.expect("a transaction");
                $body
            }
            Pool::Postgres(pool) => {
                #[allow(
                    unused_mut,
                    clippy::allow_attributes,
                    reason = "not every body writes through it, and an `expect` would fail there"
                )]
                let mut $t = pool.begin().await.expect("a transaction");
                $body
            }
        }
    };
}

/// The scan's components written from `document` (or none), committed.
async fn write_components(db: &Database, scan_id: i64, document: Option<&Sbom>) -> Option<usize> {
    let graph = DependencyGraph::of_sbom(document);
    in_transaction!(db, |t| {
        let written = inventory::components_in(&mut t, scan_id, document, &graph)
            .await
            .expect("written");
        t.commit().await.expect("commit");
        written
    })
}

async fn rows(db: &Database, scan_id: i64) -> Vec<ComponentRow> {
    fixtures::components(db, scan_id).await.expect("rows")
}

/// Name, version and origin of each row — what Java's `BuildSbomImportRoutesTest.inventory` reads.
async fn inventory_of(db: &Database, scan_id: i64) -> Vec<(String, String, String)> {
    rows(db, scan_id)
        .await
        .into_iter()
        .map(|r| {
            (
                r.name,
                r.version.unwrap_or_default(),
                r.origin.unwrap_or_else(|| "scanner".to_owned()),
            )
        })
        .collect()
}

/// Syft's shape: `lib-a` declared, `lib-b` pulled in by it, with licences the scanner keeps in its SBOM.
const LEDGER: &str = r#"{"artifacts": [
    {"id": "a1", "name": "lib-a", "version": "1.0", "purl": "pkg:npm/lib-a@1.0", "type": "npm",
     "licenses": [{"value": "MIT"}]},
    {"id": "b1", "name": "lib-b", "version": "2.0", "purl": "pkg:npm/lib-b@2.0", "type": "npm",
     "licenses": ["Apache-2.0"]},
    {"id": "c1", "name": "", "version": "3.0"}],
  "artifactRelationships": [{"type": "dependency-of", "parent": "b1", "child": "a1"}]}"#;

// ------------------------------------------------------------------------------------- components

#[tokio::test]
async fn a_scans_components_are_written_with_their_directness_and_the_scans_facts() {
    let db = migrated("written").await;
    let repo = repository(&db, "ledger").await;
    let scan_id = scan(&db, repo, "main", at(-60)).await;

    assert_eq!(
        write_components(&db, scan_id, Some(&sbom(LEDGER))).await,
        Some(2)
    );

    let rows = rows(&db, scan_id).await;
    assert_eq!(rows.len(), 2, "the artifact with a blank name is skipped");
    let (a, b) = (&rows[0], &rows[1]);
    assert_eq!(
        (a.name.as_str(), a.version.as_deref(), a.purl.as_deref()),
        ("lib-a", Some("1.0"), Some("pkg:npm/lib-a@1.0"))
    );
    assert_eq!(a.kind.as_deref(), Some("npm"));
    assert_eq!(a.is_direct, Some(1));
    assert_eq!(b.is_direct, Some(0));
    // The scan's target and creation instant, copied (V61); the purl's type, generated (V96).
    assert_eq!((a.repo_id, a.container_id), (Some(repo), None));
    assert_eq!(a.scan_created_at, at(-60));
    assert_eq!(a.purl_type.as_deref(), Some("pkg:npm/"));
    // The scanner's licences stay in its SBOM; the column is the build's.
    assert_eq!(
        (&a.origin, &a.declared_license, a.build_sbom_id),
        (&None, &None, None)
    );
}

#[tokio::test]
async fn an_sbom_without_a_graph_writes_directness_unknown_never_transitive() {
    let db = migrated("no_graph").await;
    let repo = repository(&db, "flat").await;
    let scan_id = scan(&db, repo, "main", at(0)).await;
    write_components(
        &db,
        scan_id,
        Some(&sbom(
            r#"{"artifacts": [{"id": "a1", "name": "lib-a", "version": "1.0"}]}"#,
        )),
    )
    .await;
    assert_eq!(rows(&db, scan_id).await[0].is_direct, None);
}

#[tokio::test]
async fn an_image_scans_components_name_the_image() {
    let db = migrated("image").await;
    let (image, scan_id) = image_scan(&db).await;
    write_components(&db, scan_id, Some(&sbom(LEDGER))).await;
    let rows = rows(&db, scan_id).await;
    assert_eq!(rows.len(), 2);
    assert_eq!((rows[0].repo_id, rows[0].container_id), (None, Some(image)));
}

#[tokio::test]
async fn a_scans_inventory_is_replaced_never_merged_and_an_older_scan_keeps_its_own() {
    let db = migrated("replaced").await;
    let repo = repository(&db, "ledger").await;
    let first = scan(&db, repo, "main", at(0)).await;
    write_components(&db, first, Some(&sbom(LEDGER))).await;

    // Written again for the same scan: what it saw the second time, not both answers.
    let only_c =
        r#"{"artifacts": [{"name": "lib-c", "version": "1.0", "purl": "pkg:npm/lib-c@1.0"}]}"#;
    write_components(&db, first, Some(&sbom(only_c))).await;
    assert_eq!(
        inventory_of(&db, first).await,
        [("lib-c".to_owned(), "1.0".to_owned(), "scanner".to_owned())]
    );

    // A later scan writes its own rows; the first scan's are history and stay.
    let second = scan(&db, repo, "main", at(10)).await;
    write_components(&db, second, Some(&sbom(LEDGER))).await;
    assert_eq!(rows(&db, second).await.len(), 2);
    assert_eq!(rows(&db, first).await.len(), 1);

    // A catalogue of nothing is an answer: the scan's rows are cleared.
    write_components(&db, second, Some(&sbom(r#"{"artifacts": []}"#))).await;
    assert!(rows(&db, second).await.is_empty());
}

#[tokio::test]
async fn an_absent_sbom_leaves_the_inventory_alone() {
    let db = migrated("absent").await;
    let repo = repository(&db, "ledger").await;
    let scan_id = scan(&db, repo, "main", at(0)).await;
    write_components(&db, scan_id, Some(&sbom(LEDGER))).await;
    let before = rows(&db, scan_id).await;

    // The cataloguer did not run: nothing replaced by nothing. The rows first — what the rule is about.
    let written = write_components(&db, scan_id, None).await;
    assert_eq!(rows(&db, scan_id).await, before);
    assert_eq!(written, None);

    // A document that is no catalogue lists nothing and deletes nothing either.
    assert_eq!(
        write_components(&db, scan_id, Some(&sbom(r#"{"packages": []}"#))).await,
        Some(0)
    );
    assert_eq!(rows(&db, scan_id).await, before);
}

#[tokio::test]
async fn components_written_in_a_transaction_that_rolls_back_are_not_there() {
    let db = migrated("rollback").await;
    let repo = repository(&db, "ledger").await;
    let scan_id = scan(&db, repo, "main", at(0)).await;
    let document = sbom(LEDGER);
    let graph = DependencyGraph::of_sbom(Some(&document));
    in_transaction!(db, |t| {
        inventory::components_in(&mut t, scan_id, Some(&document), &graph)
            .await
            .expect("written");
        t.rollback().await.expect("rollback");
    });
    assert!(rows(&db, scan_id).await.is_empty());
}

#[tokio::test]
async fn five_thousand_components_are_written_in_their_order() {
    let db = migrated("five_thousand").await;
    let repo = repository(&db, "large").await;
    let scan_id = scan(&db, repo, "main", at(0)).await;
    let artifacts: Vec<String> = (0..5_000)
        .map(|i| {
            format!(
                r#"{{"id": "id{i}", "name": "pkg-{i}", "version": "1.{i}", "purl": "pkg:maven/g/pkg-{i}@1.{i}", "type": "java-archive"}}"#
            )
        })
        .collect();
    // Every package depends on the first: it is the one root.
    let relationships: Vec<String> = (1..5_000)
        .map(|i| format!(r#"{{"type": "dependency-of", "parent": "id{i}", "child": "id0"}}"#))
        .collect();
    let document = sbom(&format!(
        r#"{{"artifacts": [{}], "artifactRelationships": [{}]}}"#,
        artifacts.join(","),
        relationships.join(",")
    ));

    let started = std::time::Instant::now();
    assert_eq!(
        write_components(&db, scan_id, Some(&document)).await,
        Some(5_000)
    );
    let took = started.elapsed();

    let rows = rows(&db, scan_id).await;
    assert_eq!(rows.len(), 5_000);
    assert_eq!(rows[0].name, "pkg-0");
    assert_eq!(rows[0].is_direct, Some(1));
    assert_eq!(rows[4_999].name, "pkg-4999");
    assert_eq!(rows[4_999].is_direct, Some(0));
    assert!(
        rows.windows(2).all(|w| w[0].id < w[1].id),
        "written in the SBOM's order"
    );
    // Ten statements of five hundred rows, not five thousand: seconds would mean one per row.
    assert!(took < std::time::Duration::from_secs(20), "took {took:?}");
}

// ---------------------------------------------------------------------------- build completion

fn stated(name: &str, version: Option<&str>, purl: &str, license: &str) -> Stated {
    Stated {
        name: name.to_owned(),
        version: version.map(str::to_owned),
        purl: Some(purl.to_owned()),
        kind: Some("library".to_owned()),
        license: Some(license.to_owned()),
    }
}

/// The scanner sees `spring-core` without a version, as Syft reads a Maven tree it cannot resolve.
const SCANNED_TREE: &str = r#"{"artifacts": [
    {"name": "spring-core", "version": "UNKNOWN", "purl": "pkg:maven/org.springframework/spring-core", "type": "java-archive"},
    {"name": "left-pad", "version": "1.3.0", "purl": "pkg:npm/left-pad@1.3.0", "type": "npm"}]}"#;

fn the_build() -> Vec<Stated> {
    vec![
        stated(
            "spring-core",
            Some("6.1.14"),
            "pkg:maven/org.springframework/spring-core@6.1.14",
            "Apache-2.0",
        ),
        stated(
            "snakeyaml",
            Some("2.2"),
            "pkg:maven/org.yaml/snakeyaml@2.2",
            "Apache-2.0",
        ),
    ]
}

fn entry(name: &str, version: &str, origin: &str) -> (String, String, String) {
    (name.to_owned(), version.to_owned(), origin.to_owned())
}

#[tokio::test]
async fn a_scan_is_completed_by_the_newest_build_sbom_of_its_branch() {
    let db = migrated("completed").await;
    let repo = repository(&db, "ledger").await;
    fixtures::build_sbom(&db, repo, Some("main"), &the_build()[..1], at(-120))
        .await
        .expect("older import");
    let newest = fixtures::build_sbom(&db, repo, Some("main"), &the_build(), at(-60))
        .await
        .expect("import");
    // Another repository's import speaks for nothing here.
    let other = repository(&db, "other").await;
    fixtures::build_sbom(&db, other, None, &the_build(), at(-30))
        .await
        .expect("import");

    let nightly = scan(&db, repo, "main", at(0)).await;
    assert_eq!(
        write_components(&db, nightly, Some(&sbom(SCANNED_TREE))).await,
        Some(2)
    );

    assert_eq!(
        inventory_of(&db, nightly).await,
        [
            entry("spring-core", "6.1.14", "both"),
            entry("left-pad", "1.3.0", "scanner"),
            entry("snakeyaml", "2.2", "build"),
        ]
    );
    let rows = rows(&db, nightly).await;
    let core = &rows[0];
    assert_eq!(core.scanned_version.as_deref(), Some("UNKNOWN"));
    assert_eq!(
        core.scanned_purl.as_deref(),
        Some("pkg:maven/org.springframework/spring-core")
    );
    assert_eq!(
        core.purl.as_deref(),
        Some("pkg:maven/org.springframework/spring-core@6.1.14")
    );
    assert_eq!(core.declared_license.as_deref(), Some("Apache-2.0"));
    assert_eq!(core.build_sbom_id, Some(newest));
    assert_eq!(
        core.is_direct, None,
        "the scanner's own, unknown without a graph"
    );
    let snakeyaml = &rows[2];
    assert_eq!(snakeyaml.build_sbom_id, Some(newest));
    assert_eq!(snakeyaml.is_direct, None);
    assert_eq!(
        (snakeyaml.repo_id, snakeyaml.scan_created_at),
        (Some(repo), at(0))
    );
    assert_eq!(snakeyaml.purl_type.as_deref(), Some("pkg:maven/"));
}

#[tokio::test]
async fn a_branch_the_build_does_not_state_is_not_completed_and_a_build_stating_none_completes_any()
{
    let db = migrated("branches").await;
    let repo = repository(&db, "ledger").await;
    fixtures::build_sbom(&db, repo, Some("main"), &the_build(), at(-60))
        .await
        .expect("import");

    let feature = scan(&db, repo, "feature/reports", at(0)).await;
    write_components(&db, feature, Some(&sbom(SCANNED_TREE))).await;
    assert_eq!(
        inventory_of(&db, feature).await,
        [
            entry("spring-core", "UNKNOWN", "scanner"),
            entry("left-pad", "1.3.0", "scanner"),
        ]
    );

    let any = fixtures::build_sbom(&db, repo, None, &the_build()[..1], at(-30))
        .await
        .expect("import stating no branch");
    let later = scan(&db, repo, "feature/reports", at(10)).await;
    write_components(&db, later, Some(&sbom(SCANNED_TREE))).await;
    assert_eq!(
        inventory_of(&db, later).await,
        [
            entry("spring-core", "6.1.14", "both"),
            entry("left-pad", "1.3.0", "scanner"),
        ]
    );
    assert_eq!(rows(&db, later).await[0].build_sbom_id, Some(any));
}

#[tokio::test]
async fn a_document_that_is_no_catalogue_is_still_completed_as_java_completes_it() {
    // `ComponentInventory.record` writes nothing for it, and `BuildSbomInventory.complete` runs anyway:
    // a scan holding no row is given the build's components.
    let db = migrated("no_catalogue").await;
    let repo = repository(&db, "ledger").await;
    fixtures::build_sbom(&db, repo, Some("main"), &the_build(), at(-60))
        .await
        .expect("import");
    let scan_id = scan(&db, repo, "main", at(0)).await;
    assert_eq!(
        write_components(&db, scan_id, Some(&sbom(r#"{"packages": []}"#))).await,
        Some(0)
    );
    assert_eq!(
        inventory_of(&db, scan_id).await,
        [
            entry("spring-core", "6.1.14", "build"),
            entry("snakeyaml", "2.2", "build"),
        ]
    );
    // Once completed by that build, the same again changes nothing.
    let before = rows(&db, scan_id).await;
    write_components(&db, scan_id, Some(&sbom(r#"{"packages": []}"#))).await;
    assert_eq!(rows(&db, scan_id).await, before);
}

#[tokio::test]
async fn an_absent_sbom_completes_nothing_even_with_a_build() {
    let db = migrated("absent_build").await;
    let repo = repository(&db, "ledger").await;
    fixtures::build_sbom(&db, repo, Some("main"), &the_build(), at(-60))
        .await
        .expect("import");
    let scan_id = scan(&db, repo, "main", at(0)).await;
    let written = write_components(&db, scan_id, None).await;
    assert!(
        rows(&db, scan_id).await.is_empty(),
        "a scan that did not look is not stood in for"
    );
    assert_eq!(written, None);
}

#[tokio::test]
async fn an_images_scan_is_never_completed_by_a_build() {
    let db = migrated("image_build").await;
    let repo = repository(&db, "ledger").await;
    fixtures::build_sbom(&db, repo, None, &the_build(), at(-60))
        .await
        .expect("import");
    let (_, scan_id) = image_scan(&db).await;
    write_components(&db, scan_id, Some(&sbom(SCANNED_TREE))).await;
    assert!(
        rows(&db, scan_id).await.iter().all(|r| r.origin.is_none()),
        "the scanner's rows only"
    );
    write_components(&db, scan_id, Some(&sbom(r#"{"packages": []}"#))).await;
    assert_eq!(rows(&db, scan_id).await.len(), 2);
}

// ------------------------------------------------------------------------------------------- APIs

fn endpoint(path: &str) -> ApiEndpoint {
    ApiEndpoint {
        method: Some("POST".to_owned()),
        path: path.to_owned(),
        auth_required: true,
        auth_type: Some("Bearer".to_owned()),
        visibility: ApiVisibility::Public,
        file_path: Some("src/Controller.java".to_owned()),
        line_number: Some(20),
        framework: Some("Spring Web".to_owned()),
        operation_id: Some("checkout".to_owned()),
        summary: Some("Process checkout".to_owned()),
        tags: Some("checkout".to_owned()),
    }
}

fn contract() -> ApiContract {
    ApiContract {
        contract_path: Some("openapi.yaml".to_owned()),
        format: Some("openapi".to_owned()),
        title: Some("Checkout API".to_owned()),
        version: Some("1.0.0".to_owned()),
        endpoints_count: 1,
        declared_paths: vec![Some("/api/v1/checkout".to_owned())],
    }
}

async fn record_apis(
    db: &Database,
    scan_id: i64,
    repository: Option<i64>,
    endpoints: Option<&[ApiEndpoint]>,
    contracts: Option<&[ApiContract]>,
) {
    in_transaction!(db, |t| {
        inventory::apis_in(
            &mut t,
            scan_id,
            repository.map(RepositoryId),
            endpoints,
            contracts,
            at(5),
        )
        .await
        .expect("recorded");
        t.commit().await.expect("commit");
    });
}

async fn count(db: &Database, sql: &str) -> i64 {
    fixtures::scalar(db, sql).await.expect("a count")
}

#[tokio::test]
async fn an_absent_cataloguer_leaves_yesterdays_contracts_in_place() {
    let db = migrated("apis_absent").await;
    let repo = repository(&db, "ours").await;
    let first = scan(&db, repo, "main", at(0)).await;
    record_apis(
        &db,
        first,
        Some(repo),
        Some(&[endpoint("/api/v1/checkout")]),
        Some(&[contract()]),
    )
    .await;
    let contracts = format!("select count(*) from t_api_contract where repository_id = {repo}");
    let endpoints = format!("select count(*) from t_api_endpoint where repository_id = {repo}");
    assert_eq!(count(&db, &contracts).await, 1);

    // The extractor ran, the cataloguer did not.
    let second = scan(&db, repo, "main", at(10)).await;
    record_apis(
        &db,
        second,
        Some(repo),
        Some(&[endpoint("/api/v1/checkout")]),
        None,
    )
    .await;
    assert_eq!(
        count(&db, &contracts).await,
        1,
        "a cataloguer that did not run must not erase what the last one found"
    );
    assert_eq!(count(&db, &endpoints).await, 1);
    assert_eq!(
        count(
            &db,
            &format!("select scan_id from t_api_endpoint where repository_id = {repo}")
        )
        .await,
        second,
        "the endpoints are the second scan's"
    );
    assert_eq!(
        count(
            &db,
            &format!("select scan_id from t_api_contract where repository_id = {repo}")
        )
        .await,
        first,
        "the contract is still the first scan's"
    );

    // And the other way round: endpoints absent, contracts present.
    let third = scan(&db, repo, "main", at(20)).await;
    record_apis(
        &db,
        third,
        Some(repo),
        None,
        Some(&[contract(), contract()]),
    )
    .await;
    assert_eq!(count(&db, &endpoints).await, 1);
    assert_eq!(count(&db, &contracts).await, 2);
}

#[tokio::test]
async fn a_cataloguer_that_ran_and_found_nothing_does_clear_them() {
    let db = migrated("apis_empty").await;
    let repo = repository(&db, "ours").await;
    record_apis(
        &db,
        scan(&db, repo, "main", at(0)).await,
        Some(repo),
        Some(&[endpoint("/api/v1/checkout")]),
        Some(&[contract()]),
    )
    .await;

    record_apis(
        &db,
        scan(&db, repo, "main", at(10)).await,
        Some(repo),
        Some(&[endpoint("/api/v1/checkout")]),
        Some(&[]),
    )
    .await;
    assert_eq!(
        count(
            &db,
            &format!("select count(*) from t_api_contract where repository_id = {repo}")
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &db,
            &format!("select count(*) from t_api_endpoint where repository_id = {repo}")
        )
        .await,
        1
    );
}

#[tokio::test]
async fn both_halves_absent_touch_nothing_and_another_repositorys_rows_never_move() {
    let db = migrated("apis_neither").await;
    let repo = repository(&db, "ours").await;
    let neighbour = repository(&db, "theirs").await;
    record_apis(
        &db,
        scan(&db, repo, "main", at(0)).await,
        Some(repo),
        Some(&[endpoint("/a")]),
        Some(&[contract()]),
    )
    .await;
    record_apis(
        &db,
        scan(&db, neighbour, "main", at(0)).await,
        Some(neighbour),
        Some(&[endpoint("/b")]),
        Some(&[contract()]),
    )
    .await;

    record_apis(
        &db,
        scan(&db, repo, "main", at(10)).await,
        Some(repo),
        None,
        None,
    )
    .await;
    assert_eq!(count(&db, "select count(*) from t_api_endpoint").await, 2);
    assert_eq!(count(&db, "select count(*) from t_api_contract").await, 2);

    record_apis(
        &db,
        scan(&db, repo, "main", at(20)).await,
        Some(repo),
        Some(&[]),
        Some(&[]),
    )
    .await;
    assert_eq!(
        fixtures::texts(&db, "select path from t_api_endpoint")
            .await
            .expect("paths"),
        ["/b"]
    );
    assert_eq!(count(&db, "select count(*) from t_api_contract").await, 1);
}

#[tokio::test]
async fn an_endpoint_is_stored_with_every_column_once_per_method_and_path() {
    let db = migrated("apis_columns").await;
    let repo = repository(&db, "ours").await;
    let scan_id = scan(&db, repo, "main", at(0)).await;
    let mut again = endpoint("/api/v1/checkout");
    again.summary = Some("the last one wins".to_owned());
    record_apis(
        &db,
        scan_id,
        Some(repo),
        Some(&[endpoint("/api/v1/checkout"), again]),
        None,
    )
    .await;

    assert_eq!(
        fixtures::pairs(&db, "select http_method, summary from t_api_endpoint")
            .await
            .expect("rows"),
        [("POST".to_owned(), "the last one wins".to_owned())]
    );
    assert_eq!(
        fixtures::pairs(&db, "select visibility, framework from t_api_endpoint")
            .await
            .expect("rows"),
        [("PUBLIC".to_owned(), "Spring Web".to_owned())]
    );
    let flag = match db.pool() {
        Pool::MySql(_) => {
            "select count(*) from t_api_endpoint where auth_required = 1 and line_number = 20"
        }
        Pool::Postgres(_) => {
            "select count(*) from t_api_endpoint where auth_required and line_number = 20"
        }
    };
    assert_eq!(count(&db, flag).await, 1);
}

#[tokio::test]
async fn an_images_scan_keeps_its_endpoints_and_no_contract() {
    let db = migrated("apis_image").await;
    let (_, scan_id) = image_scan(&db).await;
    record_apis(
        &db,
        scan_id,
        None,
        Some(&[endpoint("/a")]),
        Some(&[contract()]),
    )
    .await;
    assert_eq!(
        count(&db, &format!("select count(*) from t_api_endpoint where scan_id = {scan_id} and repository_id is null")).await,
        1
    );
    assert_eq!(count(&db, "select count(*) from t_api_contract").await, 0);

    // Its endpoints are replaced by scan, the image having no repository to clear by.
    record_apis(&db, scan_id, None, Some(&[]), None).await;
    assert_eq!(count(&db, "select count(*) from t_api_endpoint").await, 0);
}

#[tokio::test]
async fn a_half_that_cannot_be_believed_keeps_the_previous_one() {
    let db = migrated("apis_unbelieved").await;
    let repo = repository(&db, "ours").await;
    record_apis(
        &db,
        scan(&db, repo, "main", at(0)).await,
        Some(repo),
        Some(&[endpoint("/a")]),
        Some(&[contract()]),
    )
    .await;

    let mut without_method = endpoint("/b");
    without_method.method = None;
    let mut without_path = contract();
    without_path.contract_path = None;
    record_apis(
        &db,
        scan(&db, repo, "main", at(10)).await,
        Some(repo),
        Some(&[endpoint("/c"), without_method]),
        Some(&[without_path]),
    )
    .await;
    assert_eq!(
        fixtures::texts(&db, "select path from t_api_endpoint")
            .await
            .expect("paths"),
        ["/a"]
    );
    assert_eq!(count(&db, "select count(*) from t_api_contract").await, 1);
}
