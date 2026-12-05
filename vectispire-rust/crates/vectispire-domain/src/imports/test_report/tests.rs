//! Java's `TestReportTest`, carried — on Java's own sample reports, read in place — and the zip's
//! guards on archives built here to break them.

use super::*;
use crate::imports::zip::build::{Body, archive, spaces};

const CAP: usize = 32 * 1024 * 1024;

macro_rules! sample {
    ($name:literal) => {
        include_bytes!(concat!(
            "../../../../../../vectispire-java/vectispire-common/src/test/resources/reports/",
            $name
        ))
    };
}

fn xml(document: &str) -> Result<TestReport, InvalidReport> {
    TestReport::read(TestReportFormat::JunitXml, document.as_bytes(), CAP)
}

fn zipped(bytes: &[u8]) -> Result<TestReport, InvalidReport> {
    TestReport::read(TestReportFormat::JunitZip, bytes, CAP)
}

fn suite(name: &str, tests: i32, failures: i32, errors: i32, skipped: i32) -> Suite {
    Suite {
        name: name.to_owned(),
        tests,
        failures,
        errors,
        skipped,
    }
}

fn refused(result: Result<TestReport, InvalidReport>) -> String {
    result.expect_err("refused").0
}

/// An entry of `size` spaces around a valid suite, small once deflated.
fn bomb(size: u64) -> Body {
    let (stream, size, crc) = spaces(
        b"<testsuite name=\"s\">",
        size,
        b"<testcase name=\"t\"/></testsuite>",
    );
    Body::Raw { stream, size, crc }
}

#[test]
fn surefire_counts_each_case_into_its_suite() {
    let report = TestReport::read(
        TestReportFormat::JunitXml,
        sample!("TEST-com.example.invoicing.InvoiceTest.xml"),
        CAP,
    )
    .expect("read");
    assert_eq!(
        report.suites,
        [suite("com.example.invoicing.InvoiceTest", 5, 1, 1, 1)]
    );
    assert_eq!(report.documents, 1);
    assert_eq!(report.format, TestReportFormat::JunitXml);
}

#[test]
fn the_cases_not_the_summary() {
    let report =
        TestReport::read(TestReportFormat::JunitXml, sample!("pytest.xml"), CAP).expect("read");
    assert_eq!(report.suites, [suite("pytest", 3, 1, 0, 0)]);
    assert_eq!(report.tests(), 3);
    assert_eq!(report.failures(), 1);
}

#[test]
fn a_nested_suite_keeps_its_own_cases() {
    let report = xml(concat!(
        "<testsuites><testsuite name=\"outer\"><testcase name=\"a\"/>",
        "<testsuite name=\"inner\"><testcase name=\"b\"><error/></testcase><testcase name=\"c\"/></testsuite>",
        "</testsuite><testsuite name=\"container\"><testsuite name=\"leaf\"><testcase name=\"d\"><skipped/>",
        "</testcase></testsuite></testsuite></testsuites>"
    ))
    .expect("read");
    assert_eq!(
        report.suites,
        [
            suite("inner", 2, 0, 1, 0),
            suite("outer", 1, 0, 0, 0),
            suite("leaf", 1, 0, 0, 1)
        ]
    );
}

#[test]
fn a_case_counts_once_by_its_worst_outcome_from_its_own_children() {
    let report = xml(concat!(
        "<testsuite name=\"s\">",
        "<testcase name=\"a\"><error/><failure/></testcase>",
        "<testcase name=\"b\"><skipped/><failure/></testcase>",
        "<testcase name=\"c\"><system-out><failure/></system-out></testcase>",
        "</testsuite>"
    ))
    .expect("read");
    assert_eq!(report.suites, [suite("s", 3, 1, 1, 0)]);
}

#[test]
fn a_report_with_no_case_is_refused() {
    assert!(refused(xml("<testsuites/>")).contains("holds no test case"));
    assert!(
        refused(xml("<testsuite name=\"s\" tests=\"12\" failures=\"0\"/>"))
            .contains("holds no test case")
    );
}

#[test]
fn refusals() {
    assert!(
        refused(TestReport::read(
            TestReportFormat::JunitXml,
            sample!("jacoco.xml"),
            CAP
        ))
        .contains("is it a JUnit XML report")
    );
    assert!(
        refused(xml("<testsuite><testcase name=\"a\"/></testsuite>")).contains("without a name")
    );
    assert!(
        refused(xml("<testsuites><testcase name=\"a\"/></testsuites>"))
            .contains("outside any testsuite")
    );
    assert!(refused(xml(
        "<?xml version=\"1.0\"?><!DOCTYPE testsuite [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><testsuite name=\"&x;\"><testcase name=\"a\"/></testsuite>"
    ))
    .contains("internal DTD subset"));
    // Java refuses this one as not well-formed (the JDK hands the DOCTYPE back damaged without an XML
    // declaration); here the subset is refused for what it is, with or without one.
    assert!(refused(xml(
        "<!DOCTYPE testsuite [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><testsuite name=\"&x;\"><testcase name=\"a\"/></testsuite>"
    ))
    .contains("internal DTD subset"));
    assert!(
        refused(xml("<testsuite name=\"s\"><testcase name=\"a\">")).contains("not well-formed")
    );
}

#[test]
fn a_suites_name_is_clipped_to_its_column() {
    let report = xml(&format!(
        "<testsuite name=\"{}\"><testcase name=\"t\"/></testsuite>",
        "a".repeat(600)
    ))
    .expect("read");
    assert_eq!(report.suites[0].name.len(), MAX_SUITE_NAME);
}

#[test]
fn a_zip_reads_every_xml_entry_and_passes_over_the_rest() {
    let bytes = archive(&[
        ("surefire-reports/", Body::Stored(Vec::new())),
        (
            "surefire-reports/TEST-com.example.invoicing.InvoiceTest.xml",
            Body::Deflated(sample!("TEST-com.example.invoicing.InvoiceTest.xml").to_vec()),
        ),
        (
            "surefire-reports/com.example.invoicing.InvoiceTest.txt",
            Body::Deflated(b"Tests run: 5, Failures: 1".to_vec()),
        ),
        (
            "surefire-reports/TEST-com.example.tax.RateTest.xml",
            Body::Deflated(sample!("TEST-com.example.tax.RateTest.xml").to_vec()),
        ),
    ]);
    let report = zipped(&bytes).expect("read");
    assert_eq!(report.documents, 2);
    let names: Vec<&str> = report.suites.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "com.example.invoicing.InvoiceTest",
            "com.example.tax.RateTest"
        ]
    );
    assert_eq!(report.tests(), 7);
    assert_eq!(report.format, TestReportFormat::JunitZip);
}

#[test]
fn an_entry_that_is_not_junit_refuses_the_archive_naming_it() {
    let bytes = archive(&[
        (
            "TEST-a.xml",
            Body::Deflated(sample!("TEST-com.example.tax.RateTest.xml").to_vec()),
        ),
        ("pom.xml", Body::Deflated(b"<project/>".to_vec())),
    ]);
    assert!(refused(zipped(&bytes)).contains("Entry pom.xml opens with <project>"));
}

#[test]
fn an_archive_inside_the_archive_by_name_and_by_content() {
    let inner = archive(&[(
        "TEST-a.xml",
        Body::Deflated(sample!("TEST-com.example.tax.RateTest.xml").to_vec()),
    )]);
    assert!(
        refused(zipped(&archive(&[(
            "reports.zip",
            Body::Deflated(inner.clone())
        )])))
        .contains("archive inside the archive")
    );
    assert!(
        refused(zipped(&archive(&[("TEST-b.xml", Body::Deflated(inner))])))
            .contains("archive inside the archive")
    );
}

#[test]
fn an_entry_inflating_past_its_bound_is_refused_whatever_its_name() {
    let bound = ZipBounds::READER.entry_bytes;
    for name in ["TEST-bomb.xml", "notes.txt"] {
        let bytes = archive(&[(name, bomb(bound + 1))]);
        assert!(
            bytes.len() < 300_000,
            "small once deflated: {}",
            bytes.len()
        );
        let refusal = refused(zipped(&bytes));
        assert_eq!(
            refusal,
            format!("Entry {name} inflates past {bound} bytes.")
        );
    }
}

#[test]
fn entries_within_their_bound_together_past_the_archives() {
    let bounds = ZipBounds {
        entries: 5_000,
        entry_bytes: 2_000_000,
        inflated_bytes: 5_000_000,
    };
    let entries: Vec<(String, Body)> = (0..4)
        .map(|i| (format!("TEST-{i}.xml"), bomb(1_500_000)))
        .collect();
    let bytes = archive(&entries);
    let outcome = TestReport::read_within(TestReportFormat::JunitZip, &bytes, CAP, bounds);
    assert_eq!(refused(outcome), "The zip inflates past 5000000 bytes.");
}

#[test]
fn more_entries_than_the_bound_even_empty_ones() {
    let entries: Vec<(String, Body)> = (0..=ZipBounds::READER.entries)
        .map(|i| (format!("e{i}.txt"), Body::Stored(Vec::new())))
        .collect();
    assert_eq!(
        refused(zipped(&archive(&entries))),
        "The zip holds more than 5000 entries."
    );
}

#[test]
fn no_zip_or_a_zip_with_no_xml() {
    assert!(
        refused(zipped(sample!("TEST-com.example.tax.RateTest.xml"))).contains("not a zip archive")
    );
    assert!(
        refused(zipped(&archive(&[(
            "readme.md",
            Body::Deflated(b"hello".to_vec())
        )])))
        .contains("no .xml entry")
    );
}

#[test]
fn the_form_is_declared_by_the_media_type() {
    assert_eq!(
        TestReportFormat::of_media_type(Some("application/xml; charset=UTF-8")),
        Ok(TestReportFormat::JunitXml)
    );
    assert_eq!(
        TestReportFormat::of_media_type(Some("text/xml")),
        Ok(TestReportFormat::JunitXml)
    );
    assert_eq!(
        TestReportFormat::of_media_type(Some("application/zip")),
        Ok(TestReportFormat::JunitZip)
    );
    assert!(
        TestReportFormat::of_media_type(Some("application/json"))
            .unwrap_err()
            .0
            .contains("\"application/json\" is neither")
    );
}
