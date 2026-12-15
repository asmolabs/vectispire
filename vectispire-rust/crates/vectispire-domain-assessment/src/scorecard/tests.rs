//! `SecurityScorecardService.Terms` and `ScorecardRoutesTest`'s grades, carried. The JVM-computed scores
//! and badge bytes are in `tests/java_parity_inbound.rs`.

use super::*;

fn row(severity: Option<&str>, kev: bool, state: Option<&str>, count: u64) -> GradingRow {
    GradingRow {
        severity: severity.map(vectispire_kernel::lenient::Lenient::read),
        kev,
        state: state.map(vectispire_kernel::lenient::Lenient::read),
        count,
    }
}

#[test]
fn the_open_backlog_is_weighed_as_terms_weighs_it() {
    let counts = Counts::of(
        &[
            row(Some("critical"), true, Some("open"), 1),
            row(Some("CRITICAL"), false, Some("open"), 2),
            row(Some("High"), false, None, 3),
            row(None, false, Some("open"), 4),
            row(Some("medium"), false, Some("open"), 1),
            row(Some("negligible"), false, Some("open"), 5),
            row(Some("unknown"), false, Some("open"), 1),
            row(Some("critical"), false, Some("RESOLVED"), 9),
            row(Some("critical"), true, Some("closed"), 9),
        ],
        2,
    );
    assert_eq!(
        counts,
        Counts {
            exploited: 1,
            critical: 2,
            high: 3,
            medium: 5,
            low: 6,
            licences: 2,
        }
    );
}

#[test]
fn a_repository_never_scanned_reads_no_data_whatever_is_open() {
    let backlog = Counts {
        critical: 3,
        ..Counts::default()
    };
    assert_eq!(
        repository_grade(false, Counts::default()),
        SecurityGrade::NoData
    );
    assert_eq!(repository_grade(false, backlog), SecurityGrade::NoData);
    assert_eq!(
        repository_grade(true, Counts::default()),
        SecurityGrade::APlus
    );
    // `ScorecardRoutesTest`: one exploited critical is 63 by the formula, held at D's 54.
    let kev = Counts {
        exploited: 1,
        ..Counts::default()
    };
    assert_eq!(kev.score(WEIGHTS), 54);
    assert_eq!(repository_grade(true, kev), SecurityGrade::D);
}

#[test]
fn the_badge_says_the_letter_and_nothing_of_the_figures() {
    let svg = badge(Some(SecurityGrade::D));
    assert!(svg.contains("aria-label=\"security grade: D\""));
    assert!(!svg.contains(">54<") && !svg.contains(">25<"));
    assert!(badge(Some(SecurityGrade::NoData)).contains("no data"));
    assert!(badge(None).contains(">unknown<"));
}

#[test]
fn the_state_names_the_url_to_paste_or_nothing() {
    let published = BadgeState::of(Some("tok".to_owned()));
    assert_eq!(
        serde_json::to_value(&published).expect("json"),
        serde_json::json!({"published": true, "token": "tok", "url": "/api/v1/scorecards/badges/tok.svg"})
    );
    assert_eq!(
        serde_json::to_value(BadgeState::of(None)).expect("json"),
        serde_json::json!({"published": false, "token": null, "url": null})
    );
}
