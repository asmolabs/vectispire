#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;
use crate::exports::cyclonedx::{ListedComponent, NewestScan};
use crate::inventory::completion::Origin;
use crate::issue::Severity;
use vectispire_kernel::ids::{ContainerId, RepositoryId};

fn repo(id: i64) -> ScanTarget {
    ScanTarget::Repository(RepositoryId(id))
}

fn image(id: i64) -> ScanTarget {
    ScanTarget::Container(ContainerId(id))
}

fn filed(target: ScanTarget, name: &str, project: Option<i64>) -> FiledTarget {
    FiledTarget {
        target,
        name: name.into(),
        project,
    }
}

fn project(id: i64, solution_id: i64, name: &str) -> ProjectRow {
    ProjectRow {
        id,
        solution_id,
        name: name.into(),
        description: None,
        created_at: Instant::EPOCH,
    }
}

fn solution(id: i64, name: &str) -> SolutionRow {
    SolutionRow {
        id,
        name: name.into(),
        description: None,
        created_at: Instant::EPOCH,
    }
}

/// Two solutions — one empty —, `api` (two repositories and an image) and `web` (empty) in `filled`,
/// and one repository in no project.
fn estate() -> Estate {
    Estate {
        solutions: vec![solution(1, "filled"), solution(2, "Empty")],
        projects: vec![project(10, 1, "web"), project(11, 1, "API")],
        targets: vec![
            filed(repo(1), "zeta", Some(11)),
            filed(repo(2), "Alpha", Some(11)),
            filed(image(3), "nginx:1.27", Some(11)),
            filed(repo(4), "loose", None),
        ],
    }
}

fn open(severity: Severity, count: i64) -> OpenIssues {
    let mut open = OpenIssues::default();
    open.add(severity, count);
    open
}

fn figures() -> Figures {
    Figures {
        open: HashMap::from([
            (repo(1), open(Severity::Critical, 1)),
            (image(3), open(Severity::High, 2)),
            (repo(4), open(Severity::Low, 1)),
        ]),
        languages: HashMap::from([(2, BTreeSet::from([Language::Rust, Language::Java]))]),
    }
}

const NONE: &BTreeSet<i64> = &BTreeSet::new();

#[test]
fn everything_shows_every_solution_and_no_project_as_its_own_group() {
    let reader = Reader {
        visibility: &Visibility::Everything,
        granted_projects: NONE,
        narrowed_by_credential: false,
    };
    let tree = estate().tree(&reader, &figures());
    // By name, case aside: "Empty" before "filled", "API" before "web".
    let names: Vec<&str> = tree.solutions.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["Empty", "filled"]);
    let filled = &tree.solutions[1];
    let projects: Vec<&str> = filled.projects.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(projects, ["API", "web"]);
    let api = &filled.projects[0];
    assert!(!api.partial && api.checklists_visible);
    assert_eq!((api.repository_count, api.container_count), (2, 1));
    let listed: Vec<&str> = api.repositories.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(listed, ["Alpha", "zeta"]);
    assert_eq!(api.open_issues.critical, 1);
    assert_eq!(api.open_issues.high, 2);
    assert_eq!(api.open_issues.total, 3);
    // The union of what is known, and the repository whose languages nobody knows named beside it.
    assert_eq!(api.detected_languages, [Language::Java, Language::Rust]);
    assert_eq!(api.languages_unknown_for, [1]);
    assert_eq!(filled.open_issues.total, 3);
    assert_eq!(filled.repository_count, 2);
    // An empty project is a whole project to everything.
    assert!(filled.projects[1].checklists_visible);
    assert_eq!(tree.unfiled.repository_count, 1);
    assert_eq!(tree.unfiled.open_issues.low, 1);
}

#[test]
fn a_repository_grant_alone_shows_its_project_partially_and_says_so() {
    let only = Visibility::only([repo(2)]);
    let reader = Reader {
        visibility: &only,
        granted_projects: NONE,
        narrowed_by_credential: false,
    };
    let tree = estate().tree(&reader, &figures());
    assert_eq!(tree.solutions.len(), 1, "the empty solution is not shown");
    let solution = &tree.solutions[0];
    assert!(solution.partial);
    assert_eq!(
        solution.projects.len(),
        1,
        "web shows nothing of this reader's"
    );
    let api = &solution.projects[0];
    assert!(api.partial);
    assert!(
        !api.checklists_visible,
        "a hidden repository closes the checklist"
    );
    assert_eq!(api.repository_count, 1);
    assert_eq!(
        api.open_issues.total, 0,
        "the hidden targets' figures are not counted"
    );
    assert!(tree.unfiled.repositories.is_empty());
}

#[test]
fn a_project_grant_shows_the_project_even_empty_and_opens_its_checklist() {
    let granted = BTreeSet::from([10]);
    let nothing = Visibility::nothing();
    let reader = Reader {
        visibility: &nothing,
        granted_projects: &granted,
        narrowed_by_credential: false,
    };
    let tree = estate().tree(&reader, &figures());
    assert_eq!(tree.solutions.len(), 1);
    let web = &tree.solutions[0].projects[0];
    assert_eq!(web.id, 10);
    assert!(web.checklists_visible && !web.partial);
    // The solution holds API's three hidden targets.
    assert!(tree.solutions[0].partial);
}

#[test]
fn a_reader_with_no_grant_sees_no_project_and_no_solution() {
    let nothing = Visibility::nothing();
    let reader = Reader {
        visibility: &nothing,
        granted_projects: NONE,
        narrowed_by_credential: false,
    };
    let tree = estate().tree(&reader, &Figures::default());
    assert!(tree.solutions.is_empty());
    assert_eq!(tree.unfiled.repository_count, 0);
}

#[test]
fn every_repository_seen_opens_the_checklist_but_never_through_a_narrowed_key() {
    let both = Visibility::only([repo(1), repo(2)]);
    let mut reader = Reader {
        visibility: &both,
        granted_projects: NONE,
        narrowed_by_credential: false,
    };
    // The image is hidden: partial, and the checklist still open — images play no part in it.
    let api = &estate().tree(&reader, &Figures::default()).solutions[0].projects[0];
    assert!(api.partial && api.checklists_visible);
    reader.narrowed_by_credential = true;
    let api = &estate().tree(&reader, &Figures::default()).solutions[0].projects[0];
    assert!(!api.checklists_visible);
    // "Every one of none" opens nothing.
    assert!(
        !Reader {
            visibility: &both,
            granted_projects: NONE,
            narrowed_by_credential: false
        }
        .sees_whole_project(10, &[])
    );
}

#[test]
fn the_figures_are_asked_about_the_visible_targets_only() {
    let only = Visibility::only([repo(2), repo(4), image(3)]);
    let reader = Reader {
        visibility: &only,
        granted_projects: NONE,
        narrowed_by_credential: false,
    };
    assert_eq!(
        estate().visible_targets(&reader),
        BTreeSet::from([repo(2), repo(4), image(3)])
    );
    // Filed and visible: the unfiled one belongs to no union.
    assert_eq!(estate().languages_asked(&reader), [2]);
}

#[test]
fn a_project_read_alone_says_what_its_node_says_with_its_solution_named() {
    let estate = estate();
    let filed: Vec<FiledTarget> = estate
        .targets
        .iter()
        .filter(|t| t.project == Some(11))
        .cloned()
        .collect();
    let only = Visibility::only([repo(1)]);
    let reader = Reader {
        visibility: &only,
        granted_projects: NONE,
        narrowed_by_credential: false,
    };
    let set: BTreeSet<ScanTarget> = filed.iter().map(|t| t.target).collect();
    let scope = VisibleScope::require(11, Some("API".into()), &set, &only, false).unwrap();
    let detail = project_detail(
        &estate.projects[1],
        Some("filled".into()),
        &filed,
        &scope,
        &reader,
        &figures(),
    );
    let node = &estate.tree(&reader, &figures()).solutions[0].projects[0];
    assert_eq!(detail.solution.name.as_deref(), Some("filled"));
    assert_eq!(detail.solution.id, 1);
    assert_eq!(detail.repositories, node.repositories);
    assert_eq!(detail.open_issues, node.open_issues);
    assert_eq!(
        (detail.partial, detail.checklists_visible),
        (node.partial, node.checklists_visible)
    );
    let json = serde_json::to_value(&detail).unwrap();
    let keys: Vec<&str> = json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "id",
            "solutionId",
            "solution",
            "name",
            "description",
            "createdAt",
            "partial",
            "checklistsVisible",
            "repositoryCount",
            "openIssues",
            "repositories",
            "detectedLanguages",
            "languagesUnknownFor",
            "containerCount",
            "containers"
        ]
    );
    assert_eq!(json["description"], serde_json::Value::Null);
    assert_eq!(json["createdAt"], "1970-01-01T00:00:00Z");
}

#[test]
fn the_components_carry_their_targets_named_and_what_was_read_of_each() {
    let scope = VisibleScope {
        id: 11,
        name: "API".into(),
        targets: BTreeSet::from([repo(1), image(3)]),
        partial: true,
    };
    let at = Instant::utc(2026, 9, 1, 10, 0, 0).unwrap();
    let newest = HashMap::from([(
        repo(1),
        NewestScan {
            scan_id: 7,
            has_sbom: true,
            created_at: at,
        },
    )]);
    let listed = [ListedComponent {
        scan_id: 7,
        name: "serde".into(),
        version: Some("1.0".into()),
        purl: Some(" ".into()),
        kind: Some("library".into()),
        origin: Origin::Both,
    }];
    let inventory = ConsolidatedInventory::of(&scope, &newest, &listed);
    let names = HashMap::from([(repo(1), "zeta".to_owned())]);
    let view = ProjectComponents::of(&scope, &inventory, &names);
    let json = serde_json::to_value(&view).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "kind": "project", "id": 11, "name": "API", "partial": true, "complete": false,
            "targets": [
                {"kind": "repository", "id": 1, "name": "zeta", "scanId": 7,
                 "scannedAt": "2026-09-01T10:00:00Z", "inventory": "listed", "componentCount": 1},
                {"kind": "container", "id": 3, "name": "deleted target", "scanId": null,
                 "scannedAt": null, "inventory": "never_scanned", "componentCount": 0}
            ],
            "components": [
                {"name": "serde", "version": "1.0", "purl": null, "type": "library",
                 "targets": [{"kind": "repository", "id": 1, "name": "zeta"}],
                 "sources": ["build", "scanner"]}
            ]
        })
    );
}
