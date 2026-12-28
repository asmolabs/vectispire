//! Java's `CoverageReportTest` and `CoveragePackagesTest`, carried — on the very sample reports Java's
//! tests read, copied from Java's test resources into `test-fixtures/reports/`.

use super::*;
use crate::imports::coverage_packages::{MAX_PACKAGES, MAX_PATH, Package, State};

const CAP: usize = 16 * 1024 * 1024;

macro_rules! sample {
    ($name:literal) => {
        include_bytes!(concat!("../../../../../test-fixtures/reports/", $name))
    };
}

fn read(format: CoverageFormat, document: &str) -> Result<CoverageReport, InvalidReport> {
    CoverageReport::read(format, document.as_bytes(), CAP)
}

fn ok(format: CoverageFormat, document: &str) -> CoverageReport {
    read(format, document).expect("read")
}

fn refused(format: CoverageFormat, document: &str) -> String {
    read(format, document).expect_err("refused").0
}

fn counts(covered: i64, total: i64) -> Counts {
    Counts::unchecked(covered, total)
}

fn package(path: &str, lines: Counts, branches: Option<Counts>) -> Package {
    Package {
        path: path.to_owned(),
        lines,
        branches,
    }
}

/// The totals are the sum of the parts — the rule every kept report obeys.
fn adds_up(report: &CoverageReport) {
    assert_eq!(report.packages.state(), State::Kept);
    let parts = report.packages.packages();
    let sum = |f: fn(&Package) -> i64| parts.iter().map(f).sum::<i64>();
    assert_eq!(
        counts(sum(|p| p.lines.covered), sum(|p| p.lines.total)),
        report.lines
    );
    match report.branches {
        Some(branches) => {
            let covered = parts
                .iter()
                .map(|p| p.branches.expect("branches").covered)
                .sum();
            let total = parts
                .iter()
                .map(|p| p.branches.expect("branches").total)
                .sum();
            assert_eq!(counts(covered, total), branches);
        }
        None => assert!(parts.iter().all(|p| p.branches.is_none())),
    }
}

// ---------------------------------------------------------------------------------------- JaCoCo

#[test]
fn jacoco_reads_the_reports_own_totals_past_its_doctype() {
    let report =
        CoverageReport::read(CoverageFormat::Jacoco, sample!("jacoco.xml"), CAP).expect("read");
    assert_eq!(report.lines, counts(7, 12));
    assert_eq!(report.branches, Some(counts(3, 4)));
    assert_eq!(report.tool_version, None);
    assert_eq!(
        report.packages.packages(),
        [
            package("com/example/invoicing", counts(7, 9), Some(counts(3, 4))),
            package("com/example/tax", counts(0, 3), Some(counts(0, 0))),
        ]
    );
    adds_up(&report);
}

#[test]
fn jacoco_groups_sum_a_package_named_twice() {
    let report = CoverageReport::read(CoverageFormat::Jacoco, sample!("jacoco-groups.xml"), CAP)
        .expect("read");
    assert_eq!(
        report.packages.packages(),
        [
            package(
                "org/example/orders/generated",
                counts(0, 30),
                Some(counts(0, 0))
            ),
            package(
                "org/example/orders/service",
                counts(9, 12),
                Some(counts(3, 4))
            ),
            package("org/example/orders/web", counts(5, 5), Some(counts(1, 2))),
        ]
    );
    adds_up(&report);
}

#[test]
fn jacoco_without_branches_has_no_branch_figure() {
    let report = ok(
        CoverageFormat::Jacoco,
        r#"<report name="r"><counter type="LINE" missed="1" covered="1"/></report>"#,
    );
    assert_eq!(report.branches, None);
    let zero = ok(
        CoverageFormat::Jacoco,
        r#"<report name="r"><counter type="LINE" missed="1" covered="1"/><counter type="BRANCH" missed="0" covered="0"/></report>"#,
    );
    assert_eq!(zero.branches, None);
    let kept = ok(
        CoverageFormat::Jacoco,
        r#"<report name="r"><package name=""><counter type="LINE" missed="1" covered="3"/></package><counter type="LINE" missed="1" covered="3"/></report>"#,
    );
    assert_eq!(kept.packages.packages(), [package("", counts(3, 4), None)]);
}

#[test]
fn jacoco_refusals() {
    assert!(refused(
        CoverageFormat::Jacoco,
        r#"<!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "report.dtd"><report name="r"/>"#
    )
    .contains("counts no line"));
    assert!(
        refused(
            CoverageFormat::Jacoco,
            r#"<report name="r"><counter type="LINE" missed="0" covered="0"/></report>"#
        )
        .contains("counts no line")
    );
    let cobertura = CoverageReport::read(CoverageFormat::Jacoco, sample!("cobertura.xml"), CAP);
    assert!(cobertura.unwrap_err().0.contains("not <report>"));
    assert!(
        refused(
            CoverageFormat::Jacoco,
            r#"<report><counter type="LINE" missed="-1" covered="3"/></report>"#
        )
        .contains("where a count is expected")
    );
    assert!(refused(
        CoverageFormat::Jacoco,
        r#"<report><counter type="LINE" missed="1" covered="1"/><counter type="LINE" missed="0" covered="9"/></report>"#
    )
    .contains("twice"));
    assert!(refused(CoverageFormat::Jacoco, "<report><counter").contains("not well-formed XML"));
}

#[test]
fn jacoco_packages_that_do_not_add_up_are_not_kept() {
    let report = ok(
        CoverageFormat::Jacoco,
        r#"<report name="r"><package name="a/b"><counter type="LINE" missed="1" covered="1"/></package><counter type="LINE" missed="5" covered="5"/></report>"#,
    );
    assert_eq!(report.lines, counts(5, 10));
    assert_eq!(report.packages.state(), State::Inconsistent);
    assert!(report.packages.packages().is_empty());
    let branches = ok(
        CoverageFormat::Jacoco,
        r#"<report name="r"><package name="a/b"><counter type="LINE" missed="1" covered="1"/><counter type="BRANCH" missed="1" covered="1"/></package><counter type="LINE" missed="1" covered="1"/><counter type="BRANCH" missed="2" covered="2"/></report>"#,
    );
    assert_eq!(branches.packages.state(), State::Inconsistent);
}

// ------------------------------------------------------------------------------------- Cobertura

#[test]
fn cobertura_reads_the_totals_and_the_version() {
    let report = CoverageReport::read(CoverageFormat::Cobertura, sample!("cobertura.xml"), CAP)
        .expect("read");
    assert_eq!(report.lines, counts(30, 40));
    assert_eq!(report.branches, Some(counts(6, 10)));
    assert_eq!(report.tool_version.as_deref(), Some("7.6.1"));
    // Its lines do not add up to its stated totals: totals kept, no package.
    assert_eq!(report.packages.state(), State::Inconsistent);
}

#[test]
fn cobertura_counts_each_class_lines_never_a_methods() {
    let report = CoverageReport::read(
        CoverageFormat::Cobertura,
        sample!("cobertura-packages.xml"),
        CAP,
    )
    .expect("read");
    assert_eq!(
        report.packages.packages(),
        [
            package(
                "org/example/orders/service",
                counts(3, 4),
                Some(counts(1, 4))
            ),
            package("org/example/orders/web", counts(1, 2), Some(counts(2, 2))),
        ]
    );
    adds_up(&report);
}

#[test]
fn cobertura_refusals_and_missing_branches() {
    assert!(
        refused(CoverageFormat::Cobertura, r#"<coverage line-rate="0.8"/>"#)
            .contains("does not state lines-covered and lines-valid")
    );
    assert!(
        refused(
            CoverageFormat::Cobertura,
            r#"<coverage lines-covered="0" lines-valid="0"/>"#
        )
        .contains("counts no line")
    );
    assert!(
        refused(
            CoverageFormat::Cobertura,
            r#"<coverage lines-covered="9" lines-valid="4"/>"#
        )
        .contains("never more than its total")
    );
    let jacoco = CoverageReport::read(CoverageFormat::Cobertura, sample!("jacoco.xml"), CAP);
    assert!(jacoco.unwrap_err().0.contains("not <coverage>"));
    assert_eq!(
        ok(
            CoverageFormat::Cobertura,
            r#"<coverage lines-covered="1" lines-valid="2" branches-covered="0" branches-valid="0"/>"#
        )
        .branches,
        None
    );
}

#[test]
fn cobertura_an_unreadable_condition_keeps_no_package_and_refuses_nothing() {
    let report = ok(
        CoverageFormat::Cobertura,
        r#"<coverage lines-valid="1" lines-covered="1"><packages><package name="a"><classes><class name="a.B" filename="a/B.java"><lines><line number="1" hits="1" branch="true" condition-coverage="half"/></lines></class></classes></package></packages></coverage>"#,
    );
    assert_eq!(report.lines, counts(1, 1));
    assert_eq!(report.packages.state(), State::Inconsistent);
}

#[test]
fn cobertura_top_level_package_is_the_empty_path() {
    let report = ok(
        CoverageFormat::Cobertura,
        r#"<coverage lines-valid="2" lines-covered="1"><packages><package name="."><classes><class name="main.py" filename="main.py"><lines><line number="1" hits="1"/><line number="2" hits="0"/></lines></class></classes></package></packages></coverage>"#,
    );
    assert_eq!(
        report.packages.packages(),
        [package("", counts(1, 2), None)]
    );
}

// ------------------------------------------------------------------------------------------ lcov

#[test]
fn lcov_merges_a_file_listed_by_two_runs() {
    let report =
        CoverageReport::read(CoverageFormat::Lcov, sample!("lcov.info"), CAP).expect("read");
    // cart.ts: 3, 4 hit; 7 hit by the second run; 8 by neither. price.ts: 1 of 2.
    assert_eq!(report.lines, counts(4, 6));
    // (4,0,0) taken; (4,0,1) taken by the first run, not by the second ("-"): taken.
    assert_eq!(report.branches, Some(counts(2, 2)));
    adds_up(&report);
}

#[test]
fn lcov_counts_each_file_in_its_directory() {
    let report = CoverageReport::read(CoverageFormat::Lcov, sample!("lcov-directories.info"), CAP)
        .expect("read");
    assert_eq!(
        report.packages.packages(),
        [
            package("src", counts(1, 1), Some(counts(0, 0))),
            package("src/app/orders/service", counts(3, 4), Some(counts(2, 2))),
            package("src/app/orders/web", counts(2, 2), Some(counts(0, 0))),
        ]
    );
    adds_up(&report);
}

#[test]
fn lcov_refusals() {
    assert!(
        refused(CoverageFormat::Lcov, "TN:\nSF:a.c\nend_of_record\n").contains("counts no line")
    );
    assert!(refused(CoverageFormat::Lcov, "SF:a.c\nDA:1,1\n").contains("cut short"));
    assert!(
        refused(
            CoverageFormat::Lcov,
            "{\"total\": {\"lines\": {\"pct\": 100}}}"
        )
        .contains("not an lcov record")
    );
    assert!(refused(CoverageFormat::Lcov, "DA:1,1\n").contains("outside an SF record"));
    assert!(refused(CoverageFormat::Lcov, "TN:x\n").contains("no SF record"));
    let not_text = CoverageReport::read(CoverageFormat::Lcov, &[0xc3, 0x28], CAP);
    assert!(not_text.unwrap_err().0.contains("not UTF-8"));
    assert!(
        refused(
            CoverageFormat::Lcov,
            "SF:a.c\nDA:2147483647,1\nend_of_record\n"
        )
        .contains("outside 1 to")
    );
    assert_eq!(
        refused(
            CoverageFormat::Lcov,
            "SF:a.c\nDA:1,99999999999999999999\nend_of_record\n"
        ),
        "Line 2 of the lcov tracefile carries \"99999999999999999999\" where a number is expected."
    );
}

#[test]
fn lcov_paths_are_paths_without_their_leading_slash() {
    let report = ok(
        CoverageFormat::Lcov,
        "SF:/builds/team/shop/src/a.ts\nDA:1,1\nend_of_record\nSF:C:\\work\\shop\\src\\b.ts\nDA:1,0\nend_of_record\n",
    );
    let paths: Vec<&str> = report
        .packages
        .packages()
        .iter()
        .map(|p| p.path.as_str())
        .collect();
    assert_eq!(paths, ["C:/work/shop/src", "builds/team/shop/src"]);
}

#[test]
fn lcov_too_many_packages_keeps_the_totals_and_says_so() {
    let tracefile: String = (0..50_000)
        .map(|i| format!("SF:src/module{i}/index.ts\nDA:1,{}\nend_of_record\n", i % 2))
        .collect();
    let report = ok(CoverageFormat::Lcov, &tracefile);
    assert_eq!(report.lines, counts(25_000, 50_000));
    assert_eq!(report.packages.state(), State::TooMany);

    let at_limit: String = (0..MAX_PACKAGES)
        .map(|i| format!("SF:src/m{i}/x.ts\nDA:1,1\nend_of_record\n"))
        .collect();
    let report = ok(CoverageFormat::Lcov, &at_limit);
    assert_eq!(report.packages.packages().len(), MAX_PACKAGES);
    adds_up(&report);
}

#[test]
fn lcov_a_path_past_the_column_or_with_a_control_keeps_no_package() {
    let long = "d".repeat(MAX_PATH + 1);
    let report = ok(
        CoverageFormat::Lcov,
        &format!("SF:{long}/a.ts\nDA:1,1\nend_of_record\nSF:src/b.ts\nDA:1,1\nend_of_record\n"),
    );
    assert_eq!(report.lines, counts(2, 2));
    assert_eq!(report.packages.state(), State::PathRefused);
    let at_bound = "d".repeat(MAX_PATH);
    assert_eq!(
        ok(
            CoverageFormat::Lcov,
            &format!("SF:{at_bound}/a.ts\nDA:1,1\nend_of_record\n")
        )
        .packages
        .state(),
        State::Kept
    );
    assert_eq!(
        ok(
            CoverageFormat::Lcov,
            "SF:src\u{0}x/a.ts\nDA:1,1\nend_of_record\n"
        )
        .packages
        .state(),
        State::PathRefused
    );
}

// ------------------------------------------------------------------------------- the XML guards

#[test]
fn an_external_entity_or_an_expansion_bomb_is_refused_before_anything_is_read() {
    let xxe = refused(
        CoverageFormat::Jacoco,
        r#"<?xml version="1.0"?><!DOCTYPE report [<!ENTITY xxe SYSTEM "file:///tmp/secret.txt">]><report name="&xxe;"><counter type="LINE" missed="0" covered="1"/></report>"#,
    );
    assert!(xxe.contains("internal DTD subset"), "{xxe}");
    let mut entities = String::from("<!ENTITY l0 \"lol\">");
    for i in 1..10 {
        entities.push_str(&format!(
            "<!ENTITY l{i} \"{}\">",
            format!("&l{};", i - 1).repeat(10)
        ));
    }
    assert!(
        refused(
            CoverageFormat::Jacoco,
            &format!(
                "<?xml version=\"1.0\"?><!DOCTYPE report [{entities}]><report name=\"&l9;\"/>"
            )
        )
        .contains("internal DTD subset")
    );
}

#[test]
fn a_dtd_named_over_http_is_tolerated_and_what_it_would_declare_is_not_defined() {
    // Nothing listens on port 1: a reader that fetched the DTD would fail, not read the report.
    let dtd =
        "<?xml version=\"1.0\"?><!DOCTYPE coverage SYSTEM \"http://127.0.0.1:1/coverage-04.dtd\">";
    let report = ok(
        CoverageFormat::Cobertura,
        &format!("{dtd}<coverage lines-covered=\"1\" lines-valid=\"2\"/>"),
    );
    assert_eq!(report.lines, counts(1, 2));
    assert!(
        refused(
            CoverageFormat::Cobertura,
            &format!("{dtd}<coverage lines-covered=\"1\" lines-valid=\"2\">&injected;</coverage>")
        )
        .contains("entities are not expanded")
    );
    assert_eq!(
        ok(
            CoverageFormat::Cobertura,
            &format!(
                "{dtd}<coverage lines-covered=\"1\" lines-valid=\"2\" version=\"&injected;\"/>"
            )
        )
        .tool_version,
        None
    );
    assert!(
        refused(
            CoverageFormat::Cobertura,
            &format!("{dtd}<coverage lines-covered=\"&injected;\" lines-valid=\"2\"/>")
        )
        .contains("where a count is expected")
    );
}

#[test]
fn nesting_and_the_ceiling() {
    let deep = format!(
        "<report>{}{}</report>",
        "<group>".repeat(64),
        "</group>".repeat(64)
    );
    assert!(refused(CoverageFormat::Jacoco, &deep).contains("deeper than"));
    let large = CoverageReport::read(CoverageFormat::Jacoco, &[0; 11], 10);
    assert!(large.unwrap_err().0.contains("larger than the 10 bytes"));
    assert!(
        CoverageReport::read(CoverageFormat::Jacoco, &[], 10)
            .unwrap_err()
            .0
            .contains("empty")
    );
}

#[test]
fn the_format_is_declared_in_words_the_caller_can_correct() {
    assert_eq!(
        CoverageFormat::parse(Some(" JaCoCo ")),
        Ok(CoverageFormat::Jacoco)
    );
    assert_eq!(
        CoverageFormat::parse(Some("clover")).unwrap_err().0,
        "Declare the report's format as one of jacoco, cobertura, lcov; \"clover\" is not one of them."
    );
    assert_eq!(
        CoverageFormat::parse(None).unwrap_err().0,
        "Declare the report's format as one of jacoco, cobertura, lcov."
    );
}
