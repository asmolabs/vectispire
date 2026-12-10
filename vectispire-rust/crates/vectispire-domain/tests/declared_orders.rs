//! `wire_enum!` derives `Ord` from the order the variants are declared in. For the enumerations below that order
//! **decides something** — a gate's threshold, the worse of two verdicts, the reason a measurement's headline
//! names, the order a report lists grades or licences in — so moving a variant, adding one in the wrong place or
//! sorting them alphabetically would change a verdict and fail nowhere else. Each is pinned here, with what it
//! decides; a deliberate change edits this file and says why.

use vectispire_domain::checklists::measurement::NoDataReason;
use vectispire_domain::compliance::engine::Status;
use vectispire_domain::issue::Severity;
use vectispire_domain::license_policy::LicenseRiskCategory;
use vectispire_domain::scorecard::SecurityGrade;

/// The derived order is the declared one, every pair.
fn ascending<T: Ord + Copy + std::fmt::Debug>(declared: &[T]) {
    for (i, a) in declared.iter().enumerate() {
        for b in &declared[i + 1..] {
            assert!(a < b, "{a:?} must sort before {b:?}");
        }
    }
}

/// Worst first: "at least as severe as the threshold" is `<=`, and a stricter threshold is a *later* one.
/// Reversed, a pipeline asking to fail on `high` would fail on `low` only — or, the other way round, raise its own
/// bar to `critical` and turn green (`gate`, `is_at_least`, `is_stricter_threshold_than`, the OWASP sample's
/// "most severe first").
#[test]
fn severity_is_declared_worst_first() {
    let declared = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Negligible,
        Severity::Unknown,
    ];
    assert_eq!(Severity::ALL, declared);
    ascending(&declared);
    assert!(Severity::Critical.is_at_least(Severity::High));
    assert!(!Severity::Medium.is_at_least(Severity::High));
    assert!(Severity::High.is_at_least(Severity::High));
    assert!(Severity::Low.is_stricter_threshold_than(Severity::High));
    assert!(!Severity::Critical.is_stricter_threshold_than(Severity::High));
}

/// Best to worst: the worse of two verdicts is the later one (`Status::worse_of`), so a control partly met by
/// one source and not met by another is not met.
#[test]
fn a_compliance_verdict_is_declared_best_first() {
    let declared = [
        Status::Compliant,
        Status::Partial,
        Status::NonCompliant,
        Status::NoData,
    ];
    assert_eq!(Status::ALL, declared);
    ascending(&declared);
}

/// Java's order, which is the headline's: the least reason met names the measurement's "No data (…)".
#[test]
fn the_reasons_for_no_data_keep_javas_order() {
    let declared = [
        NoDataReason::NoRepository,
        NoDataReason::NeverExamined,
        NoDataReason::ForgeIntegrationDisabled,
        NoDataReason::ForgeUnlinked,
        NoDataReason::ForgeUnreadable,
        NoDataReason::StepAbsent,
        NoDataReason::PluginUnsigned,
        NoDataReason::PluginSignatureUnverified,
        NoDataReason::PluginRegistryAuthenticationRequired,
        NoDataReason::LanguageNotAnalysed,
        NoDataReason::ExaminationUnrecorded,
        NoDataReason::LanguagesUnrecorded,
        NoDataReason::InventoryAbsent,
        NoDataReason::VersionUnrecorded,
        NoDataReason::PackagesUnrecorded,
        NoDataReason::PackagesNotKept,
        NoDataReason::ScopeMatchesNothing,
        NoDataReason::ReviewIncomplete,
        NoDataReason::NoChangeMerged,
        NoDataReason::Stale,
        NoDataReason::NotApplicableAnywhere,
        NoDataReason::SuiteNotFound,
        NoDataReason::NoTestRan,
    ];
    assert_eq!(NoDataReason::ALL, declared);
    ascending(&declared);
}

/// Best first: the distribution of grades and the score simulation's tally are `BTreeMap`s keyed by grade, and
/// list them in this order.
#[test]
fn grades_are_declared_best_first() {
    let declared = [
        SecurityGrade::APlus,
        SecurityGrade::A,
        SecurityGrade::B,
        SecurityGrade::C,
        SecurityGrade::D,
        SecurityGrade::F,
        SecurityGrade::NoData,
    ];
    assert_eq!(SecurityGrade::ALL, declared);
    ascending(&declared);
}

/// Java's ordinal order, which the licence inventory sorts its rows by after the package.
#[test]
fn licence_risks_keep_javas_ordinal_order() {
    let declared = [
        LicenseRiskCategory::Permissive,
        LicenseRiskCategory::WeakCopyleft,
        LicenseRiskCategory::StrongCopyleft,
        LicenseRiskCategory::Forbidden,
        LicenseRiskCategory::Unknown,
    ];
    assert_eq!(LicenseRiskCategory::ALL, declared);
    ascending(&declared);
}
