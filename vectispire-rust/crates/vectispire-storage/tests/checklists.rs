//! The checklists' storage against a real server (`VECTISPIRE_TEST_DB_URL`): what each conditional write's
//! own condition holds — the revision or edition its writer read, the template's row lock, the project's
//! keys — when another write came first, which no HTTP test reaches. Fails without the URL.

#![expect(clippy::expect_used)]

use vectispire_domain::checklists::answers::{ProofKind, TemplateVersionStatus};
use vectispire_domain::checklists::items::{ChecklistItem, EvidenceRequirement, ItemKey};
use vectispire_kernel::instant::Instant;
use vectispire_storage::Database;
use vectispire_storage::checklists::{
    self as store, DraftEdit, Drafted, Installed, ItemsEdit, LineWrite, NewAnswer, NewImport,
    NewProof, Opened, Opening, Person, Written,
};
use vectispire_storage::fixtures;

fn now() -> Instant {
    Instant::utc(2026, 10, 1, 10, 0, 0).expect("instant")
}

async fn migrated(name: &str) -> Database {
    let url = std::env::var("VECTISPIRE_TEST_DB_URL")
        .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");

    fixtures::migrated_database(&url, &format!("vectispire_rust_checklists_store_{name}"))
        .await
        .expect("a fresh database")
}

fn import<'a>(slug: &'a str, bytes: &'a [u8]) -> NewImport<'a> {
    NewImport {
        slug,
        name: None,
        label: None,
        bytes,
        sha256: "0000000000000000000000000000000000000000000000000000000000000000",
        authors: "[{\"accountId\":1,\"username\":\"lead\"}]",
        by: "lead",
        now: now(),
    }
}

/// Two imports of one template at once — a new one, then an existing one: one draft is made, the other is
/// answered "has a draft", never a storage failure.
#[tokio::test]
async fn two_imports_at_once_make_one_draft() {
    let db = migrated("imports").await;
    for slug in ["fresh", "fresh"] {
        let (one, two) = (import(slug, b"PK"), import(slug, b"PK"));
        let (a, b) = tokio::join!(store::import(&db, &one), store::import(&db, &two));
        let outcomes = [a.expect("first"), b.expect("second")];
        let made = outcomes
            .iter()
            .filter(|o| matches!(o, Drafted::Made { .. }))
            .count();
        assert!(made <= 1, "{outcomes:?}");
        assert!(outcomes.contains(&Drafted::HasDraft), "{outcomes:?}");
    }
    let template = store::template(&db, "fresh")
        .await
        .expect("read")
        .expect("template");
    let versions = store::versions(&db, template.id).await.expect("versions");
    assert_eq!(versions.len(), 1);
    assert_eq!(versions[0].status(), Some(TemplateVersionStatus::Draft));
}

fn line(id: &str, position: u32) -> ChecklistItem {
    ChecklistItem {
        key: ItemKey::from_id(id).expect("key"),
        position,
        domain: "Security".into(),
        objective: "Objective".into(),
        control: format!("Control {id}"),
        contact: "AUTO".into(),
        kpi: String::new(),
        row: position + 5,
        evidence: EvidenceRequirement::NONE,
        bound_rule: Some("{\"kind\":\"dependency_analysis\"}".into()),
    }
}

/// An install writes the template, its draft, the layout and every line in one transaction: when a
/// line cannot be written, or the version it follows is no longer the newest published, none of it is
/// there afterwards — not a draft with no line, which would block the template, nor the template an
/// install on a new slug had just created.
#[tokio::test]
async fn an_install_is_written_whole_or_not_at_all() {
    let db = migrated("install").await;
    let installed = |items, follows| Installed {
        layout: "{\"sheet\":\"Checklist\"}",
        offers_not_applicable: true,
        items,
        follows,
    };

    // Two lines under one key: the second insert meets the table's unique key, after the template, the
    // version and the first line were written.
    let twice = [line("SEC-01", 1), line("SEC-01", 2)];
    store::install(&db, &import("pack", b"PK"), &installed(&twice, None))
        .await
        .expect_err("the second line is refused by the key");
    assert!(store::template(&db, "pack").await.expect("read").is_none());

    // The caller worked its lines out against a published version that is not there.
    let lines = [line("SEC-01", 1), line("SEC-02", 2)];
    let moved = store::install(&db, &import("pack", b"PK"), &installed(&lines, Some(999)))
        .await
        .expect("answered");
    assert_eq!(moved, Drafted::Moved);
    assert!(store::template(&db, "pack").await.expect("read").is_none());

    let Drafted::Made {
        version_id,
        created: true,
    } = store::install(&db, &import("pack", b"PK"), &installed(&lines, None))
        .await
        .expect("install")
    else {
        panic!("a draft on a new template");
    };
    let version = store::version_by_id(&db, version_id)
        .await
        .expect("read")
        .expect("version");
    assert_eq!(
        (
            version.revision,
            version.status.as_str(),
            version.layout.as_deref(),
            version.offers_not_applicable
        ),
        (1, "draft", Some("{\"sheet\":\"Checklist\"}"), true)
    );
    let items = store::items(&db, version_id).await.expect("items");
    assert_eq!(
        items
            .iter()
            .map(|i| i.item_key.as_str())
            .collect::<Vec<_>>(),
        ["id:SEC-01", "id:SEC-02"]
    );
    assert!(items.iter().all(|i| i.bound_rule.is_some()));

    // One draft at a time, as for an import; and published, it is what the next install must follow.
    assert_eq!(
        store::install(&db, &import("pack", b"PK"), &installed(&lines, None))
            .await
            .expect("answered"),
        Drafted::HasDraft
    );
    assert!(
        store::publish(&db, version_id, 1, "x", now())
            .await
            .expect("publish")
    );
    assert_eq!(
        store::install(&db, &import("pack", b"PK"), &installed(&lines, None))
            .await
            .expect("answered"),
        Drafted::Moved
    );
    let Drafted::Made { created: false, .. } = store::install(
        &db,
        &import("pack", b"PK"),
        &installed(&lines, Some(version_id)),
    )
    .await
    .expect("install") else {
        panic!("the next draft");
    };
    let template = store::template(&db, "pack")
        .await
        .expect("read")
        .expect("template");
    assert_eq!(
        store::versions(&db, template.id)
            .await
            .expect("versions")
            .len(),
        2
    );
}

/// An edit or a publication naming a revision the version has left writes nothing.
#[tokio::test]
async fn a_stale_revision_changes_nothing() {
    let db = migrated("revision").await;
    let Drafted::Made { version_id, .. } = store::import(&db, &import("t", b"PK"))
        .await
        .expect("import")
    else {
        panic!("a draft");
    };
    let edit = DraftEdit {
        layout: Some("{}"),
        offers_not_applicable: false,
        pairs: None,
        authors: "[]",
    };
    assert!(
        store::edit_draft(&db, version_id, 1, &edit, ItemsEdit::Update(&[]))
            .await
            .expect("edit")
    );
    assert!(
        !store::edit_draft(&db, version_id, 1, &edit, ItemsEdit::Update(&[]))
            .await
            .expect("stale")
    );
    assert!(
        !store::publish(&db, version_id, 1, "x", now())
            .await
            .expect("stale")
    );
    assert!(
        store::publish(&db, version_id, 2, "x", now())
            .await
            .expect("publish")
    );
    assert!(
        !store::edit_draft(&db, version_id, 3, &edit, ItemsEdit::Update(&[]))
            .await
            .expect("published")
    );
    let version = store::version_by_id(&db, version_id)
        .await
        .expect("read")
        .expect("version");
    assert_eq!(
        (version.revision, version.status.as_str()),
        (3, "published")
    );
    assert!(
        !store::retire(
            &db,
            version_id,
            2,
            TemplateVersionStatus::Published,
            "x",
            now()
        )
        .await
        .expect("stale")
    );
}

/// A line's write behind an edition another write moved is not written; a withdrawal somebody else made
/// meanwhile rolls back the edition with it; two revisions opened at once meet at the project's keys.
#[tokio::test]
async fn a_moved_edition_writes_nothing_and_two_openings_open_one_revision() {
    let db = migrated("edition").await;
    let Drafted::Made { version_id, .. } = store::import(&db, &import("t", b"PK"))
        .await
        .expect("import")
    else {
        panic!("a draft");
    };
    let project = fixtures::project(&db, "Ledger", now())
        .await
        .expect("project");
    let opener = Person {
        id: 1,
        name: "lead",
    };
    let template_id = store::version_by_id(&db, version_id)
        .await
        .expect("read")
        .expect("version")
        .template_id;
    let opening = || Opening {
        project_id: project,
        template_id,
        version_id,
        revision: 1,
        previous: None,
        opener,
        answers: &[],
        proofs: &[],
        now: now(),
    };
    let (one, two) = (opening(), opening());
    let (a, b) = tokio::join!(store::open(&db, &one), store::open(&db, &two));
    let outcomes = [a.expect("first"), b.expect("second")];
    assert_eq!(
        outcomes
            .iter()
            .filter(|o| matches!(o, Opened::Revision(_)))
            .count(),
        1,
        "{outcomes:?}"
    );
    assert!(outcomes.contains(&Opened::Stale));
    let checklist = store::latest(&db, project)
        .await
        .expect("read")
        .expect("checklist");
    assert_eq!(checklist.edition, 1);

    let answer = LineWrite::Answer(NewAnswer {
        item_id: 99,
        value: "yes",
        comment: None,
        by: opener,
        confirmed_from: None,
        measurement: None,
        suggestion: None,
    });
    assert_eq!(
        store::write_line(&db, &checklist, &answer, now())
            .await
            .expect("write"),
        Written::Done
    );
    // The same read again: the edition it names is gone.
    assert_eq!(
        store::write_line(&db, &checklist, &answer, now())
            .await
            .expect("stale"),
        Written::Moved
    );
    let at_two = store::checklist(&db, checklist.id)
        .await
        .expect("read")
        .expect("checklist");
    assert_eq!(at_two.edition, 2);
    assert_eq!(
        store::answers(&db, checklist.id)
            .await
            .expect("answers")
            .len(),
        1
    );

    let proof = LineWrite::Proof(NewProof {
        item_id: 99,
        kind: ProofKind::Link,
        link: Some("https://wiki.example/x".to_owned()),
        file: None,
        performed_on: now(),
        valid_until: None,
        by: opener,
    });
    assert_eq!(
        store::write_line(&db, &at_two, &proof, now())
            .await
            .expect("proof"),
        Written::Done
    );
    let at_three = store::checklist(&db, checklist.id)
        .await
        .expect("read")
        .expect("checklist");
    let evidence = store::evidence(&db, checklist.id).await.expect("evidence");
    let withdrawal = LineWrite::Withdrawal {
        evidence_id: evidence[0].id,
        by: opener,
    };
    assert_eq!(
        store::write_line(&db, &at_three, &withdrawal, now())
            .await
            .expect("withdraw"),
        Written::Done
    );
    let at_four = store::checklist(&db, checklist.id)
        .await
        .expect("read")
        .expect("checklist");
    assert_eq!(
        store::write_line(&db, &at_four, &withdrawal, now())
            .await
            .expect("again"),
        Written::AlreadyWithdrawn
    );
    // Rolled back with the refusal: the edition did not move.
    assert_eq!(
        store::checklist(&db, checklist.id)
            .await
            .expect("read")
            .expect("checklist")
            .edition,
        4
    );
}

/// Every kind's facts read on a real server — each query of `checklist_facts` run — and read right: a
/// coverage import with its packages, a test report with its suites, a SARIF import carrying a tool, a
/// plugin's run, an SBOM's components, a schedule, a forge's reading.
#[tokio::test]
async fn every_kind_s_facts_are_read() {
    use vectispire_domain::checklists::measurement::{Packages, ScopeFacts};
    use vectispire_domain::checklists::rule::Rule;
    use vectispire_storage::checklist_facts::gather;
    let db = migrated("facts").await;
    let repository = fixtures::repository(&db, "https://git.example/ledger.git", "ledger")
        .await
        .expect("repo");
    let at = "2026-09-30 08:00:00";
    for statement in [
        format!("insert into t_coverage_import (source_id, source_slug, repo_id, format, lines_covered, lines_total, branches_covered, branches_total, document_sha256, imported_at, imported_by, api_key_id, packages_state) values (1, 'ci', {repository}, 'jacoco', 8, 10, 1, 2, 'c', '{at}', 'k', '00000000-0000-0000-0000-000000000000', 'kept')"),
        "insert into t_coverage_package (import_id, path, lines_covered, lines_total, branches_covered, branches_total) select max(id), 'org/service', 8, 10, null, null from t_coverage_import".to_owned(),
        format!("insert into t_test_report_import (source_id, source_slug, repo_id, format, documents_count, suites_count, tests_count, failures_count, errors_count, skipped_count, document_sha256, imported_at, imported_by, api_key_id) values (1, 'ci', {repository}, 'junit', 1, 1, 3, 0, 0, 0, 't', '{at}', 'k', '00000000-0000-0000-0000-000000000000')"),
        "insert into t_test_suite_result (import_id, name, tests_count, failures_count, errors_count, skipped_count) select max(id), 'a.LedgerTest', 3, 0, 0, 0 from t_test_report_import".to_owned(),
        format!("insert into t_sarif_import (source_id, source_slug, repo_id, tools, tool_keys, document_sha256, results_count, created_count, resolved_count, reopened_count, imported_at, imported_by, api_key_id) values (1, 'quality', {repository}, 'SonarQube', 'import:quality/sonarqube', 's', 0, 0, 0, 0, '{at}', 'k', '00000000-0000-0000-0000-000000000000')"),
        format!("update t_repository set scan_interval_minutes = 1440 where id = {repository}"),
        // Three issues a star over the source has to tell apart: one of the tool under each of two
        // sources, and one of another tool whose name merely ends the same way.
        format!("insert into t_issue (repo_id, fingerprint, type, severity, identifier, tool, state, first_seen_at, last_seen_at) values
            ({repository}, 'any-1', 'sast', 'high', 'S1', 'import:quality/sonarqube', 'open', '{at}', '{at}'),
            ({repository}, 'any-2', 'sast', 'high', 'S2', 'import:nightly/sonarqube', 'open', '{at}', '{at}'),
            ({repository}, 'any-3', 'sast', 'high', 'S3', 'import:quality/legacy/sonarqube', 'open', '{at}', '{at}')"),
    ] {
        fixtures::execute(&db, &statement).await.expect("fixture");
    }
    let scan = fixtures::history_scan(
        &db,
        &fixtures::HistoryScan {
            repository: Some(repository),
            container: None,
            status: "completed",
            created_at: Instant::utc(2026, 9, 30, 8, 0, 0).expect("instant"),
            sbom: Some("{}"),
            examined_types: Some("sast,vulnerability"),
            plugin_steps: Some(
                "[{\"pluginId\":\"semgrep-pro\",\"state\":\"produced\",\"findings\":0}]",
            ),
            version: None,
            detected_languages: Some("java,yaml"),
        },
    )
    .await
    .expect("scan");
    fixtures::execute(&db, &format!(
        "insert into t_component (scan_id, repo_id, name, version, purl, type) values ({scan}, {repository}, 'ledger', '1.0', 'pkg:maven/com.example/ledger@1.0', 'library')"
    ))
    .await
    .expect("component");
    let rule = |json: &str| Rule::parse(&serde_json::from_str(json).expect("json")).expect("rule");
    let repositories = [repository];

    let coverage = gather(&db, &rule(r#"{"kind":"coverage_threshold","maxAgeDays":7,"metric":"line","minimumRatio":0.5,"aggregation":"per_repository","scope":{"include":["**"]}}"#), &repositories, now()).await.expect("coverage");
    let report = &coverage.coverage[&repository];
    assert_eq!(
        (
            report.lines_covered,
            report.lines_total,
            report.branches_total
        ),
        (8, 10, Some(2))
    );
    assert!(
        matches!(&report.packages, Packages::Kept { packages } if packages[0].path == "org/service")
    );

    let tests = gather(&db, &rule(r#"{"kind":"test_suite_passed","maxAgeDays":7,"suitePattern":"*Test","minimumTests":1}"#), &repositories, now()).await.expect("tests");
    assert_eq!(tests.tests[&repository].suites[0].tests, 3);

    let findings = gather(&db, &rule(r#"{"kind":"findings_threshold","maxAgeDays":7,"scopes":["builtin:sast","plugin:semgrep-pro","import:quality/sonarqube"],"thresholds":{"high":{"maxOpen":0}}}"#), &repositories, now()).await.expect("findings");
    assert!(matches!(
        &findings.scopes["builtin:sast"][&repository],
        ScopeFacts::Scanned {
            newest_producing: Some(_),
            sbom_stored: true,
            ..
        }
    ));
    assert!(
        matches!(&findings.scopes["plugin:semgrep-pro"][&repository], ScopeFacts::PluginRuns { within_age, scans_within_age: 1, .. } if within_age.len() == 1)
    );
    assert!(matches!(
        &findings.scopes["import:quality/sonarqube"][&repository],
        ScopeFacts::Imported {
            newest_producing: Some(_),
            ..
        }
    ));
    // Whichever source deposited it: the same import is found under the star, a tool nobody deposited
    // is not, and the figures are the tool's under every source — never the longer-named tool's.
    let any = gather(&db, &rule(r#"{"kind":"findings_threshold","maxAgeDays":7,"scopes":["import:*/sonarqube","import:*/zap","import:quality/sonarqube"],"thresholds":{"high":{"maxOpen":0}}}"#), &repositories, now()).await.expect("any source");
    assert!(matches!(
        &any.scopes["import:*/sonarqube"][&repository],
        ScopeFacts::Imported {
            newest_producing: Some(_),
            unrecorded_within_age: false,
        }
    ));
    assert!(matches!(
        &any.scopes["import:*/zap"][&repository],
        ScopeFacts::Imported {
            newest_producing: None,
            ..
        }
    ));
    let open = |scope: &str| -> i64 {
        any.counts[scope]
            .get(&repository)
            .map_or(0, |counts| counts.iter().map(|c| c.count).sum())
    };
    assert_eq!(open("import:*/sonarqube"), 2);
    assert_eq!(open("import:quality/sonarqube"), 1);
    assert_eq!(open("import:*/zap"), 0);
    assert!(
        findings.languages[&scan]
            .detected
            .as_ref()
            .is_some_and(|d| d.len() == 2)
    );

    let components = gather(&db, &rule(r#"{"kind":"component_present","maxAgeDays":7,"components":[{"purlPrefix":"pkg:maven/com.example"}]}"#), &repositories, now()).await.expect("components");
    assert_eq!(components.components[&repository].len(), 1);

    let dependencies = gather(
        &db,
        &rule(r#"{"kind":"dependency_analysis","maxAgeDays":7,"requireSchedule":true}"#),
        &repositories,
        now(),
    )
    .await
    .expect("dependencies");
    assert_eq!(dependencies.scheduled.get(&repository), Some(&true));

    let reviews = gather(&db, &rule(r#"{"kind":"change_review","maxAgeDays":7,"minimumApprovals":1,"windowDays":30,"minimumRatio":1}"#), &repositories, now()).await.expect("reviews");
    assert!(reviews.reviews.is_empty());
}
