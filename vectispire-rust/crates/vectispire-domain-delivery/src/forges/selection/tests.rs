use super::super::ForgeKind;
use super::super::FormRefusal;
use super::super::branches::TrackedBranches;
use super::super::discovery::ForgeRepositoryView;
use super::plan::requested_branches;
use super::rows::thousands;
use super::*;
use crate::paging::ListWindow;
use crate::repository_url;
use crate::target_admin::CredentialChoices;
use std::collections::{BTreeSet, HashMap};
use uuid::Uuid;
use vectispire_contracts::forges::selection::{
    ImportRequest, ImportSchedule, ImportSkip, Judged, MappingRule, SelectionFilters,
};
use vectispire_kernel::instant::{Duration, Instant};

#[test]
fn daily_weekly_and_monthly_are_minutes_and_the_default_is_none() {
    let parsed = |raw: &str| ImportSchedule::parse(Some(raw)).map(ImportSchedule::interval_minutes);
    assert_eq!(parsed("daily"), Ok(Some(1_440)));
    assert_eq!(parsed("weekly"), Ok(Some(10_080)));
    assert_eq!(parsed("monthly"), Ok(Some(43_200)), "thirty days");
    assert_eq!(parsed("default"), Ok(None));
    assert_eq!(ImportSchedule::parse(None), Ok(ImportSchedule::Default));
    assert_eq!(
        ImportSchedule::parse(Some("  ")),
        Ok(ImportSchedule::Default)
    );
    assert_eq!(
        ImportSchedule::parse(Some(" Weekly ")),
        Ok(ImportSchedule::Weekly)
    );
}

#[test]
fn a_schedule_of_no_known_word_is_refused_naming_the_choices() {
    assert_eq!(
        ImportSchedule::parse(Some("hourly")),
        Err(FormRefusal(
            "The schedule of the imported targets is one of default, daily, weekly, monthly; \"hourly\" is none of them.".into()
        ))
    );
    assert!(ImportSchedule::parse(Some("1440")).is_err());
    let long = ImportSchedule::parse(Some(&"x".repeat(500))).expect_err("refused");
    assert!(
        long.0.contains(&format!("\"{}\" is none", "x".repeat(40))),
        "{}",
        long.0
    );
}

#[test]
fn an_imported_targets_schedule_counts_from_its_own_round() {
    use crate::schedule::{Schedulable, Scheduled};
    use crate::target::ScanTarget;
    use vectispire_kernel::ids::RepositoryId;
    let at = Instant::utc(2026, 11, 20, 10, 0, 0).expect("instant");
    let later = at + Duration::seconds(180);
    // The default: the import's instant, the default rule spreading the targets by itself.
    assert_eq!(ImportSchedule::Default.scheduled_from(at, None, 3, 10), at);
    assert_eq!(
        ImportSchedule::Default.scheduled_from(at, Some(later), 3, 10),
        at
    );
    // An interval with a first scan: counted from that scan.
    assert_eq!(
        ImportSchedule::Daily.scheduled_from(at, Some(later), 3, 10),
        later
    );
    // Without one: the first rounds spread over the coming interval, none now, the last at its end.
    let day = Duration::days(1);
    let n = 1_000;
    let mut rounds = BTreeSet::new();
    for k in 0..n {
        let from = ImportSchedule::Daily.scheduled_from(at, None, k, n);
        let scheduled = Scheduled {
            target: ScanTarget::Repository(RepositoryId(1)),
            schedule: Schedulable {
                manual_only: false,
                cron: None,
                interval_minutes: Some(1_440),
            },
            last_scheduled_at: Some(from),
        };
        assert!(
            !scheduled.is_due(Duration::days(7), at),
            "not due at the import: no first scan was asked"
        );
        assert!(
            scheduled.is_due(Duration::days(7), from + day),
            "due at its own round"
        );
        assert!(from + day > at && from + day <= at + day);
        assert_eq!(from, from.truncated_to_micros(), "what the column keeps");
        rounds.insert(from);
    }
    assert_eq!(rounds.len(), n, "each target its own round");
    assert_eq!(
        ImportSchedule::Daily.scheduled_from(at, None, n - 1, n) + day,
        at + day,
        "the last at the interval's end"
    );
    assert_eq!(
        ImportSchedule::Weekly.scheduled_from(at, None, 0, 4) + Duration::days(7),
        at + Duration::hours(42)
    );
    assert_eq!(
        ImportSchedule::Monthly.scheduled_from(at, None, 0, 1),
        at,
        "alone: one interval on"
    );
}

#[test]
fn a_glob_crosses_slashes_and_a_word_is_a_search() {
    assert!(path_matches("acme/payments/*", "Acme/Payments/api/v2"));
    assert!(path_matches("a?c", "abc"));
    assert!(!path_matches("a?c", "abbc"));
    assert!(path_matches("pay", "acme/payments"));
    assert!(path_matches("*", ""));
}

#[test]
fn the_proposal_follows_each_forges_layout() {
    assert_eq!(
        Placement::proposed(ForgeKind::Gitlab, "acme/backend/payments", "api", false),
        Placement {
            solution: Some("acme".into()),
            project: Some("backend/payments".into())
        }
    );
    assert_eq!(
        Placement::proposed(ForgeKind::Gitlab, "acme", "api", false),
        Placement {
            solution: Some("acme".into()),
            project: Some("acme".into())
        }
    );
    assert_eq!(
        Placement::proposed(ForgeKind::Github, "acme", "web", false),
        Placement {
            solution: Some("acme".into()),
            project: Some("web".into())
        }
    );
    assert_eq!(
        Placement::proposed(ForgeKind::Github, "alice", "dotfiles", true),
        Placement::default()
    );
}

#[test]
fn the_most_specific_rule_wins_each_field() {
    let mapping = ImportMapping::of(Some(&[
        MappingRule {
            namespace_path: Some("acme".into()),
            solution: Some("Acme".into()),
            ..MappingRule::default()
        },
        MappingRule {
            forge_id: Some("7".into()),
            no_project: Some(true),
            ..MappingRule::default()
        },
    ]))
    .unwrap_or_default();
    let (placed, refusal) = mapping.place(ForgeKind::Gitlab, "1", "acme/backend", "api", false);
    assert_eq!(
        placed,
        Placement {
            solution: Some("Acme".into()),
            project: Some("backend".into())
        }
    );
    assert_eq!(refusal, None);
    assert_eq!(
        mapping
            .place(ForgeKind::Gitlab, "7", "acme/backend", "api", false)
            .0,
        Placement::default()
    );
    assert!(
        ImportMapping::of(Some(&[MappingRule {
            namespace_path: Some("x".into()),
            ..MappingRule::default()
        }]))
        .is_err()
    );
    assert_eq!(thousands(20_000), "20,000");
}

fn view(
    forge_id: &str,
    path: &str,
    asked: Option<&str>,
    found: Option<&[&str]>,
) -> ForgeRepositoryView {
    let at = Instant::utc(2026, 5, 1, 0, 0, 0).expect("instant");
    ForgeRepositoryView {
        id: 1,
        connection_id: Uuid::nil(),
        forge_id: forge_id.into(),
        full_path: path.into(),
        namespace_path: "acme".into(),
        personal: false,
        name: path.rsplit('/').next().unwrap_or(path).into(),
        default_branch: Some("main".into()),
        archived: Some(false),
        fork: Some(false),
        visibility: Some("public".into()),
        last_activity_at: Some(at),
        language: None,
        tracked_branches: found.map(|names| names.iter().map(|n| (*n).to_owned()).collect()),
        branches_asked: asked.map(str::to_owned),
        branches_read_activity_at: None,
        size_bytes: None,
        http_url: Some(format!("https://git.example.org/{path}.git")),
        ssh_url: None,
        web_url: None,
        first_seen_by: 1,
        first_seen_at: at,
        last_seen_by: 1,
        last_seen_at: at,
        changed_by: None,
        change_summary: None,
        gone_by: None,
        gone_at: None,
    }
}

const ASKED: &str = "develop,main,master";

#[test]
fn the_branch_filter_keeps_any_one_name_present_and_counts_the_unsaid_apart() {
    let tracked = TrackedBranches::default();
    let listed = vec![
        view("1", "acme/both", Some(ASKED), Some(&["develop", "main"])),
        view("2", "acme/main-only", Some(ASKED), Some(&["main"])),
        view("3", "acme/unread", None, None),
    ];
    let rows = rows(ForgeKind::Gitlab, listed, &HashMap::new(), &HashMap::new());
    let now = Instant::utc(2026, 6, 1, 0, 0, 0).expect("instant");
    let filtered = |names: &[&str]| {
        let filter = SelectionFilter::parse(
            &SelectionFilters {
                branches: Some(names.iter().map(|n| (*n).to_owned()).collect()),
                ..SelectionFilters::default()
            },
            &tracked,
        )
        .expect("filter");
        candidates(
            7,
            &rows,
            &filter,
            &tracked,
            ListWindow::with_default(None, None, 100).expect("window"),
            now,
        )
    };
    let develop = filtered(&["develop"]);
    let paths: Vec<&str> = develop
        .items
        .iter()
        .map(|c| c.repository.full_path.as_str())
        .collect();
    assert_eq!(paths, ["acme/both"]);
    assert_eq!(
        develop.unjudged.get(&Judged::Branch),
        Some(&1),
        "the unread one, counted apart"
    );
    let either = filtered(&["develop", "master"]);
    assert_eq!(either.total, 1);
    // The default branch needs no reading: the unread repository has `main`.
    let main = filtered(&["main"]);
    assert_eq!(main.total, 3);
    assert_eq!(main.unjudged.get(&Judged::Branch), None);
    assert_eq!(main.tracked_branches, ["main", "master", "develop"]);
    // A name the installation does not track is refused, not matched against nothing.
    let untracked = SelectionFilter::parse(
        &SelectionFilters {
            branches: Some(vec!["trunk".into()]),
            ..SelectionFilters::default()
        },
        &tracked,
    )
    .expect_err("refused");
    assert!(
        untracked.0.contains("is not a tracked branch"),
        "{}",
        untracked.0
    );
    assert!(
        SelectionFilter::parse(
            &SelectionFilters {
                branches: Some(vec!["a,b".into()]),
                ..SelectionFilters::default()
            },
            &tracked,
        )
        .is_err()
    );
}

/// An installation that tracks no branch (`VECTISPIRE_FORGES_DISCOVERY_TRACKED_BRANCHES` set and blank, as Java's
/// empty property): `default` is the one branch an import names, any other is refused and the sentence says none
/// is tracked, rather than listing nothing.
#[test]
fn with_no_tracked_branch_only_the_default_one_is_named() {
    let none = TrackedBranches::parse(Some("")).expect("none");
    let filter = SelectionFilter::parse(
        &SelectionFilters {
            branches: Some(vec!["main".into()]),
            ..SelectionFilters::default()
        },
        &none,
    )
    .expect_err("main is not tracked");
    assert!(
        filter
            .0
            .ends_with("discoveries read none, the installation tracking no branch."),
        "{}",
        filter.0
    );
    assert_eq!(
        requested_branches(Some(&["Default".into()]), &none).expect("default"),
        ["default"]
    );
    let import = requested_branches(Some(&["main".into()]), &none).expect_err("refused");
    assert!(
        import
            .0
            .ends_with("— none, the installation tracking no branch."),
        "{}",
        import.0
    );
}

fn inputs<'a>(
    rows: &'a [Row],
    estate: &'a PlanEstate,
    credentials: &'a CredentialChoices,
    refusals: &'a HashMap<String, String>,
    tracked: &'a TrackedBranches,
    scanned: &'a HashMap<i64, Option<String>>,
) -> PlanInputs<'a> {
    PlanInputs {
        connection_id: Uuid::nil(),
        discovery_id: 7,
        kind: ForgeKind::Gitlab,
        base_url: "https://git.example.org",
        rows,
        credentials,
        estate,
        host_refusals: refusals,
        tracked,
        scanned,
        now: Instant::utc(2026, 6, 1, 0, 0, 0).expect("instant"),
    }
}

#[test]
fn an_import_naming_branches_makes_one_target_per_branch_seen() {
    let tracked = TrackedBranches::default();
    let (estate, credentials, refusals) = (
        PlanEstate::default(),
        CredentialChoices::default(),
        HashMap::new(),
    );
    let mut imported = HashMap::new();
    // `acme/web` was imported once, on its default branch, as target 40.
    imported.insert("2".to_owned(), vec![40]);
    let rows = rows(
        ForgeKind::Gitlab,
        vec![
            view("1", "acme/api", Some(ASKED), Some(&["develop", "main"])),
            view("2", "acme/web", Some(ASKED), Some(&["develop", "main"])),
            view("3", "acme/unread", None, None),
        ],
        &imported,
        &HashMap::new(),
    );
    let scanned: HashMap<i64, Option<String>> = [(40, None)].into();
    let request = ImportRequest {
        forge_ids: Some(vec!["1".into(), "2".into(), "3".into()]),
        branches: Some(vec![
            "Default".into(),
            "develop".into(),
            "master".into(),
            "main".into(),
        ]),
        ..ImportRequest::default()
    };
    assert_eq!(targets_to_read(&rows, &request), [40]);
    let planned = plan(
        &inputs(&rows, &estate, &credentials, &refusals, &tracked, &scanned),
        &request,
    )
    .expect("planned");
    assert!(planned.per_branch);
    let made: Vec<(&str, &str, Option<&str>)> = planned
        .targets
        .iter()
        .map(|t| {
            (
                t.view.full_path.as_str(),
                t.view.branch.as_str(),
                t.settings.name.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        made,
        [
            ("acme/api", "main", Some("acme/api")),
            ("acme/api", "develop", Some("acme/api (develop)")),
            ("acme/unread", "main", Some("acme/unread")),
            ("acme/web", "develop", Some("acme/web (develop)")),
        ]
    );
    let skips: Vec<(&str, ImportSkip, Option<&str>, &[i64])> = planned
        .preview
        .skipped
        .iter()
        .map(|s| {
            (
                s.full_path.as_str(),
                s.reason,
                s.branch.as_deref(),
                s.repository_ids.as_slice(),
            )
        })
        .collect();
    assert_eq!(
        skips,
        [
            (
                "acme/api",
                ImportSkip::BranchAbsent,
                Some("master"),
                &[][..]
            ),
            (
                "acme/unread",
                ImportSkip::BranchUnknown,
                Some("develop"),
                &[][..]
            ),
            (
                "acme/unread",
                ImportSkip::BranchUnknown,
                Some("master"),
                &[][..]
            ),
            (
                "acme/web",
                ImportSkip::AlreadyImported,
                Some("main"),
                &[40][..]
            ),
            (
                "acme/web",
                ImportSkip::BranchAbsent,
                Some("master"),
                &[][..]
            ),
        ]
    );
    assert_eq!(
        planned.preview.credentials[0].repositories, 4,
        "one per target"
    );
    assert!(planned.creations().contains("repository 1 on develop"));

    // `default` alone still judges each branch apart; without branches, the repository is judged whole.
    let whole = plan(
        &inputs(
            &rows,
            &estate,
            &credentials,
            &refusals,
            &tracked,
            &HashMap::new(),
        ),
        &ImportRequest {
            forge_ids: Some(vec!["2".into()]),
            ..ImportRequest::default()
        },
    )
    .expect("planned");
    assert!(!whole.per_branch);
    assert!(whole.targets.is_empty());
    assert_eq!(whole.preview.skipped[0].reason, ImportSkip::AlreadyImported);
    assert_eq!(whole.preview.skipped[0].branch, None);

    let refused = plan(
        &inputs(&rows, &estate, &credentials, &refusals, &tracked, &scanned),
        &ImportRequest {
            forge_ids: Some(vec!["1".into()]),
            branches: Some(vec!["trunk".into()]),
            ..ImportRequest::default()
        },
    )
    .expect_err("trunk is not tracked");
    assert!(
        refused.0.contains("is not a branch an import can name"),
        "{}",
        refused.0
    );
}

#[test]
fn a_target_present_by_identity_on_another_branch_leaves_this_one_to_import() {
    let tracked = TrackedBranches::default();
    let (estate, credentials, refusals) = (
        PlanEstate::default(),
        CredentialChoices::default(),
        HashMap::new(),
    );
    let identity =
        repository_url::identity("https://git.example.org/acme/api.git").expect("identity");
    let present: HashMap<String, Vec<i64>> = [(identity, vec![50])].into();
    let rows = rows(
        ForgeKind::Gitlab,
        vec![view(
            "1",
            "acme/api",
            Some(ASKED),
            Some(&["develop", "main"]),
        )],
        &HashMap::new(),
        &present,
    );
    // Target 50, filed by hand, scans `develop`.
    let scanned: HashMap<i64, Option<String>> = [(50, Some("develop".to_owned()))].into();
    let plan = plan(
        &inputs(&rows, &estate, &credentials, &refusals, &tracked, &scanned),
        &ImportRequest {
            forge_ids: Some(vec!["1".into()]),
            branches: Some(vec!["default".into(), "develop".into()]),
            ..ImportRequest::default()
        },
    )
    .expect("planned");
    let made: Vec<&str> = plan
        .targets
        .iter()
        .map(|t| t.view.branch.as_str())
        .collect();
    assert_eq!(made, ["main"]);
    assert_eq!(plan.preview.skipped[0].reason, ImportSkip::AlreadyPresent);
    assert_eq!(plan.preview.skipped[0].repository_ids, [50]);
    assert_eq!(plan.preview.skipped[0].branch.as_deref(), Some("develop"));
}
