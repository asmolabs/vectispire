use super::*;
use vectispire_kernel::ids::{ContainerId, RepositoryId};

fn repository(id: i64) -> ScanTarget {
    ScanTarget::Repository(RepositoryId(id))
}

fn examined(target: ScanTarget, types: &[FindingType]) -> Evidence {
    Evidence::of(
        target,
        Observation::Ok,
        Some(types.iter().copied().collect()),
        None,
        None,
        &BTreeMap::new(),
    )
}

fn state(grid: &Grid, id: &str) -> State {
    grid.lines
        .iter()
        .find(|l| l.id == id)
        .map(|l| l.state)
        .expect("a line")
}

#[test]
fn an_image_only_scope_never_reads_secrets_clean() {
    let image = examined(
        ScanTarget::Container(ContainerId(1)),
        &[FindingType::Vulnerability],
    );
    let grid = assess(&Measurement::default(), std::slice::from_ref(&image));
    assert_eq!(state(&grid, "A07"), State::NotMeasured);
    assert_eq!(
        state(&grid, "A06"),
        State::NoFinding,
        "end of life off: the vulnerabilities alone"
    );
    let own = assess_target(&Measurement::default(), &image);
    assert_eq!(state(&own, "A07"), State::NotCovered);
}

#[test]
fn a_failed_step_is_a_gap_and_a_finding_is_a_fact() {
    let repo = examined(repository(1), &[FindingType::Vulnerability]);
    let mut measurement = Measurement {
        end_of_life_enabled: true,
        ..Measurement::default()
    };
    let grid = assess(&measurement, std::slice::from_ref(&repo));
    let a07 = &grid.lines[6];
    assert_eq!(a07.state, State::NotMeasured);
    assert_eq!(
        a07.because,
        "1 of 1 target this category applies to was not examined for it by secret (1 whose latest scan did not complete that step), so a zero here would not be a result."
    );
    measurement.open_by_type.insert(FindingType::Secret, 2);
    let grid = assess(&measurement, std::slice::from_ref(&repo));
    assert_eq!(grid.lines[6].state, State::Findings);
    assert_eq!(grid.lines[6].findings, 2);
    assert_eq!(state(&grid, "A01"), State::NotCovered);
}

#[test]
fn a_fold_leaves_a_target_nothing_can_examine_aside() {
    let split = |state, open| Split {
        id: "A07".into(),
        state,
        open,
        settled: 0,
    };
    assert_eq!(across_targets("A07", &[]), None);
    assert_eq!(
        across_targets(
            "A07",
            &[split(State::NotCovered, 0), split(State::NoFinding, 0)]
        )
        .map(|s| s.state),
        Some(State::NoFinding)
    );
    assert_eq!(
        across_targets("A07", &[split(State::NotCovered, 0)]).map(|s| s.state),
        Some(State::NotMeasured)
    );
    assert_eq!(
        across_targets(
            "A01",
            &[Split {
                id: "A01".into(),
                ..split(State::NotCovered, 0)
            }]
        )
        .map(|s| s.state),
        Some(State::NotCovered)
    );
}

#[test]
fn sarif_plugin_and_import_findings_light_up_their_declared_categories() {
    let repo = examined(repository(1), &[FindingType::Vulnerability]);
    let mut measurement = Measurement::default();
    measurement
        .open_external_by_category
        .insert("A01".to_owned(), 3);
    measurement
        .open_external_by_category
        .insert("A03".to_owned(), 2);
    let grid = assess(&measurement, std::slice::from_ref(&repo));
    assert_eq!(state(&grid, "A01"), State::Findings);
    assert_eq!(grid.lines[0].findings, 3);
    assert_eq!(state(&grid, "A03"), State::Findings);
    assert_eq!(grid.lines[2].findings, 2);
    assert_eq!(state(&grid, "A04"), State::NotCovered);
    assert_eq!(
        placement_with_sarif(FindingType::Plugin, Some("A01")),
        Some("A01")
    );
    assert_eq!(
        placement_with_sarif(FindingType::Imported, Some("A10")),
        Some("A10")
    );
}
