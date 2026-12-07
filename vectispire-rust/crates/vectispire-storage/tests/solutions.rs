//! The solutions' storage against a real server (`VECTISPIRE_TEST_DB_URL`): what a write's own condition
//! holds when two run at once — which no HTTP test reaches — and what the figures count. Fails without the
//! URL: a suite that skips itself reports green having checked nothing.

#![allow(clippy::expect_used)]

use vectispire_domain::instant::Instant;
use vectispire_domain::solutions::{Level, NewNode, NodeName, TreeRefusal};
use vectispire_domain::target::{ContainerId, RepositoryId, ScanTarget};
use vectispire_domain::visibility::Visibility;
use vectispire_storage::fixtures::{self, BacklogIssue};
use vectispire_storage::{Database, migrate, solutions};

fn now() -> Instant {
    Instant::utc(2026, 9, 1, 10, 0, 0).expect("instant")
}

async fn migrated(name: &str) -> Database {
    let url = std::env::var("VECTISPIRE_TEST_DB_URL")
        .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
    let db = fixtures::fresh_database(&url, &format!("vectispire_rust_solutions_store_{name}"))
        .await
        .expect("a fresh database");
    migrate::migrate(&db).await.expect("migrate");
    db
}

fn node(name: &str, level: Level) -> NewNode {
    NewNode {
        name: NodeName::parse(Some(name), level).expect("name"),
        description: None,
    }
}

/// Two creations of one name at once: one is created, the other refused as the check refuses — never a
/// storage failure, whichever of the check and the key sees it.
#[tokio::test]
async fn a_name_taken_meanwhile_is_refused_as_a_name_taken() {
    let db = migrated("race").await;
    for attempt in 0..5 {
        let name = format!("Race {attempt}");
        let wanted = node(&name, Level::Solution);
        let (left, right) = tokio::join!(
            solutions::create_solution(&db, &wanted, now()),
            solutions::create_solution(&db, &wanted, now()),
        );
        let outcomes = [
            left.expect("no storage failure"),
            right.expect("no storage failure"),
        ];
        assert_eq!(
            outcomes.iter().filter(|o| o.is_ok()).count(),
            1,
            "{outcomes:?}"
        );
        assert!(
            outcomes
                .iter()
                .any(|o| *o == Err(TreeRefusal::SolutionNameTaken(name.clone())))
        );
    }
    let solution = solutions::create_solution(&db, &node("Projects", Level::Solution), now())
        .await
        .expect("storage")
        .expect("created")
        .id;
    let wanted = node("P", Level::Project);
    let (left, right) = tokio::join!(
        solutions::create_project(&db, solution, &wanted, now()),
        solutions::create_project(&db, solution, &wanted, now()),
    );
    let outcomes = [
        left.expect("no storage failure"),
        right.expect("no storage failure"),
    ];
    assert_eq!(outcomes.iter().filter(|o| o.is_ok()).count(), 1);
}

/// A solution deleted while a project is created in it: either the project is refused (the solution is
/// gone) or the deletion is (it holds the project) — never a project left pointing at nothing.
#[tokio::test]
async fn a_solution_is_never_deleted_from_under_a_new_project() {
    let db = migrated("orphan").await;
    for attempt in 0..5 {
        let solution =
            solutions::create_solution(&db, &node(&format!("S{attempt}"), Level::Solution), now())
                .await
                .expect("storage")
                .expect("created")
                .id;
        let wanted = node("P", Level::Project);
        let (deleted, created) = tokio::join!(
            solutions::delete_solution(&db, solution),
            solutions::create_project(&db, solution, &wanted, now()),
        );
        let deleted = deleted.expect("no storage failure");
        let created = created.expect("no storage failure");
        assert!(
            deleted.is_ok() != created.is_ok(),
            "{deleted:?} / {created:?}"
        );
    }
    assert_eq!(
        fixtures::scalar(
            &db,
            "select count(*) from t_project p where not exists (select 1 from t_solution s where s.id = p.solution_id)"
        )
        .await
        .expect("count"),
        0
    );
}

/// Unresolved, not `open`: a dismissed issue still counts; a resolved one and a settled triage do not; a
/// status no version knows still counts; and the statement reads only the targets it is narrowed to.
#[tokio::test]
async fn the_open_figures_count_the_unresolved_unsettled_issues_of_the_targets_asked() {
    let db = migrated("figures").await;
    let repository = fixtures::repository(&db, "https://example.invalid/a.git", "a")
        .await
        .expect("repository");
    let other = fixtures::repository(&db, "https://example.invalid/b.git", "b")
        .await
        .expect("repository");
    let image = fixtures::container(&db, "nginx", "1").await.expect("image");
    let issue = |repo: Option<i64>,
                 container: Option<i64>,
                 severity: &'static str,
                 triage: &'static str,
                 state: &'static str,
                 resolved: bool| {
        let db = db.clone();
        async move {
            let fingerprint = format!("fp-{}", uuid::Uuid::new_v4());
            fixtures::backlog_issue(
                &db,
                &BacklogIssue {
                    repository: repo,
                    container,
                    fingerprint: &fingerprint,
                    kind: "vulnerability",
                    severity: Some(severity),
                    identifier: "CVE-1",
                    package_name: None,
                    file_path: None,
                    owasp_category: None,
                    kev: false,
                    direct: None,
                    epss: None,
                    triage_status: triage,
                    state,
                    first_seen_at: now(),
                    last_seen_at: now(),
                    resolved_at: resolved.then(now),
                },
            )
            .await
            .expect("issue");
        }
    };
    issue(
        Some(repository),
        None,
        "high",
        "under_review",
        "open",
        false,
    )
    .await;
    issue(
        Some(repository),
        None,
        "high",
        "affected",
        "dismissed",
        false,
    )
    .await;
    issue(Some(repository), None, "high", "untriaged", "open", false).await;
    issue(
        Some(repository),
        None,
        "high",
        "not_affected",
        "open",
        false,
    )
    .await;
    issue(
        Some(repository),
        None,
        "critical",
        "under_review",
        "resolved",
        true,
    )
    .await;
    issue(
        Some(repository),
        None,
        "bogus",
        "under_review",
        "open",
        false,
    )
    .await;
    issue(Some(other), None, "low", "under_review", "open", false).await;
    issue(None, Some(image), "medium", "under_review", "open", false).await;

    let repo = ScanTarget::Repository(RepositoryId(repository));
    let all = solutions::open_by_target(&db, &Visibility::Everything)
        .await
        .expect("figures");
    assert_eq!(all[&repo].high, 3);
    assert_eq!(all[&repo].unknown, 1);
    assert_eq!(all[&repo].critical, 0);
    assert_eq!(all[&repo].total, 4);
    assert_eq!(all[&ScanTarget::Container(ContainerId(image))].medium, 1);
    let narrowed = solutions::open_by_target(&db, &Visibility::only([repo]))
        .await
        .expect("figures");
    assert_eq!(narrowed.len(), 1);
    assert!(
        solutions::open_by_target(&db, &Visibility::nothing())
            .await
            .expect("figures")
            .is_empty()
    );
}

/// A move is asked only of a reader of the whole estate — no session reaches the route without being one
/// today, so the rule is held here, where the write decides it: a narrower reader hears what an absent
/// solution gets, and nothing moves. The solution it is already in is no move, for anyone.
#[tokio::test]
async fn a_narrow_reader_cannot_move_a_project_and_hears_the_absent_solutions_words() {
    let db = migrated("narrow_move").await;
    let created = |name: &'static str| {
        let db = db.clone();
        async move {
            solutions::create_solution(&db, &node(name, Level::Solution), now())
                .await
                .expect("storage")
                .expect("created")
                .id
        }
    };
    let (from, to) = (created("From").await, created("To").await);
    let project = solutions::create_project(&db, from, &node("P", Level::Project), now())
        .await
        .expect("storage")
        .expect("created")
        .0
        .id;
    let narrow = Visibility::only([ScanTarget::Repository(RepositoryId(1))]);
    let change = |solution| vectispire_domain::solutions::ProjectChange {
        node: vectispire_domain::solutions::NodeChange {
            name: None,
            description: vectispire_domain::solutions::DescriptionChange::Keep,
        },
        solution: Some(solution),
    };
    assert_eq!(
        solutions::update_project(&db, project, &change(to), &narrow)
            .await
            .expect("storage"),
        Err(TreeRefusal::SolutionNotFound)
    );
    let stayed = solutions::update_project(&db, project, &change(from), &narrow)
        .await
        .expect("storage")
        .expect("no move is no refusal");
    assert_eq!((stayed.view.solution_id, stayed.moved), (from, None));
    let moved = solutions::update_project(&db, project, &change(to), &Visibility::Everything)
        .await
        .expect("storage")
        .expect("moved");
    assert_eq!(moved.moved, Some(("From".to_owned(), "To".to_owned())));
}
