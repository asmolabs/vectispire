//! The four PDF documents against what Java's own renderers draw on the same inputs.
//!
//! `tests/java_pdf/*.pdf` were written by the JVM — `java … vectispire-rust/parity/Reports.java render`,
//! PDFBox 3.0.8 driving vectispire-core's `PostureReport`, `ComplianceReportPdf`, `TriageHistoryReport` and
//! `OwaspReportPdf` themselves. Each case below renders the same inputs (written again here: a change to
//! one side is a change to the other) and reads both files back with one independent reader
//! (`pdf_reader`): the same pages, and on each, in the same order, every string with its position, size,
//! weight and colour, every rule and every band — and the same metadata (none). The bytes differ (two
//! libraries, and our face is embedded): what a reader sees does not.
//!
//! **Not compared**: what Java cannot draw. Its Standard-14 Helvetica writes `?` for every character
//! outside WinAnsi; ours draws what Liberation Sans holds (see `the_face_draws_beyond_winansi`, and
//! ARCHITECTURE.md's differences). The fixtures keep to WinAnsi — accents, `€`, `—`, `«»`, `·` included.

#![expect(clippy::expect_used, clippy::too_many_lines)]

use vectispire_domain::compliance::framework::FrameworkExt;
mod pdf_reader;

use std::collections::{BTreeMap, BTreeSet};
use vectispire_domain::advisor::AdviceLanguage;
use vectispire_domain::brand::Brand;
use vectispire_domain::compliance::{ComplianceEvaluation, ControlAssessment, Framework, Status};
use vectispire_domain::exports::exportable::ExportableIssue;
use vectispire_domain::gate::Observation;
use vectispire_domain::issue::{FindingType, Severity, TriageStatus};
use vectispire_domain::owasp::coverage::{self, Evidence, Grid, Measurement};
use vectispire_domain::report;
use vectispire_domain::rules::Language;
use vectispire_domain::sla::RemediationSla;
use vectispire_domain::target::{ScanTarget, TargetKind};
use vectispire_domain::triage_history::{Decision, ObservedIssue, RepositoryHistory, ScanHistory};
use vectispire_kernel::ids::RepositoryId;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_server::pdf;

fn at(text: &str) -> Instant {
    Instant::parse(text).expect("an instant")
}

fn generated() -> Instant {
    at("2026-06-01T12:00:00Z")
}

fn java(name: &str) -> pdf_reader::Read {
    let path = format!("{}/tests/golden_pdf/{name}.pdf", env!("CARGO_MANIFEST_DIR"));
    pdf_reader::read(&std::fs::read(&path).expect("the JVM's file"))
}

fn compare(name: &str, document: &report::Document) {
    let bytes = pdf::render(document).expect("rendered");
    assert!(bytes.starts_with(b"%PDF-"));
    pdf_reader::assert_same(name, &java(name), &pdf_reader::read(&bytes));
}

fn sla() -> RemediationSla {
    RemediationSla::of_days([
        (Severity::Critical, 15),
        (Severity::High, 30),
        (Severity::Medium, 90),
        (Severity::Low, 180),
    ])
}

// ------------------------------------------------------------------------------------------- posture

#[test]
fn posture_of_an_observed_target() {
    let issues = vec![
        ExportableIssue {
            id: 1,
            identifier: Some("CVE-2026-1234".into()),
            severity: Severity::High,
            kev: true,
            package_name: Some("openssl".into()),
            package_version: Some("3.0.1".into()),
            fix_versions: Some("3.0.14".into()),
            first_seen_at: Some(at("2026-04-01T00:00:00Z")),
            ..ExportableIssue::default()
        },
        ExportableIssue {
            id: 2,
            identifier: Some("GHSA-abcd-efgh-ijkl-and-a-long-tail".into()),
            severity: Severity::Critical,
            package_name: Some("com.example.some-very-long-artifact-name-that-overflows".into()),
            package_version: Some("1.2.3-SNAPSHOT".into()),
            fix_versions: Some("1.2.4, 1.3.0, 2.0.0-beta.1, 2.0.0".into()),
            first_seen_at: Some(at("2026-05-30T00:00:00Z")),
            ..ExportableIssue::default()
        },
        ExportableIssue {
            id: 3,
            severity: Severity::Medium,
            file_path: Some("src/main/java/App.java".into()),
            triage_status: TriageStatus::NotAffected,
            first_seen_at: Some(at("2025-01-01T00:00:00Z")),
            ..ExportableIssue::default()
        },
        ExportableIssue {
            id: 4,
            identifier: Some("  ".into()),
            severity: Severity::Low,
            package_name: Some("zlib".into()),
            fix_versions: Some(" ".into()),
            resolved: true,
            first_seen_at: Some(at("2025-01-01T00:00:00Z")),
            ..ExportableIssue::default()
        },
        ExportableIssue {
            id: 5,
            identifier: Some("VECTI-EOL-1".into()),
            severity: Severity::Unknown,
            package_name: Some("Café € — «déjà»".into()),
            package_version: Some("1.0".into()),
            ..ExportableIssue::default()
        },
        ExportableIssue {
            id: 6,
            identifier: Some("CVE-2026-9".into()),
            severity: Severity::Critical,
            kev: true,
            package_name: Some("log4j-core".into()),
            package_version: Some("2.14.1".into()),
            triage_status: TriageStatus::Affected,
            first_seen_at: Some(at("2026-05-01T00:00:00Z")),
            ..ExportableIssue::default()
        },
    ];
    let brand = Brand::new(Some("Vectispire"));
    let document = report::posture::document(
        &report::posture::Subject {
            target_name: "org/project",
            target_kind: TargetKind::Repository,
            passing: false,
            observation: Observation::Ok,
            policy: "the global policy v3".into(),
            last_scan_at: Some(at("2026-05-02T10:15:30Z")),
            generated_at: generated(),
            brand: &brand,
        },
        &issues,
        &sla(),
    );
    compare("posture-observed", &document);
}

#[test]
fn posture_of_a_target_nobody_scanned() {
    let brand = Brand::new(Some(" "));
    let document = report::posture::document(
        &report::posture::Subject {
            target_name: "registry.example/app:1.0",
            target_kind: TargetKind::Container,
            passing: true,
            observation: Observation::NeverScanned,
            policy: "the application's default policy".into(),
            last_scan_at: None,
            generated_at: generated(),
            brand: &brand,
        },
        &[],
        &sla(),
    );
    compare("posture-unobserved", &document);
}

#[test]
fn posture_over_three_pages() {
    let issues: Vec<ExportableIssue> = (0..130_i64)
        .map(|i| ExportableIssue {
            id: i + 1,
            identifier: Some(format!("CVE-2026-{}", 1000 + i)),
            severity: Severity::ALL[usize::try_from(i % 6).expect("small")],
            package_name: Some(format!("package-{i}")),
            package_version: Some(format!("1.{i}")),
            fix_versions: (i % 3 != 0).then(|| format!("1.{}", i + 1)),
            first_seen_at: Some(generated() - Duration::days(i)),
            ..ExportableIssue::default()
        })
        .collect();
    let brand = Brand::new(Some("Acme Sécurité"));
    let document = report::posture::document(
        &report::posture::Subject {
            target_name: "Acme Sécurité Platform",
            target_kind: TargetKind::Repository,
            passing: false,
            observation: Observation::LastScanFailed,
            policy: "the target's policy v12".into(),
            last_scan_at: Some(at("2026-05-31T23:59:59Z")),
            generated_at: generated(),
            brand: &brand,
        },
        &issues,
        &sla(),
    );
    compare("posture-long", &document);
}

// ---------------------------------------------------------------------------------------- compliance

const CYCLE: [Status; 4] = [
    Status::Compliant,
    Status::Partial,
    Status::NonCompliant,
    Status::NoData,
];

/// Reports.java's `evaluations(shift)`.
fn evaluations(shift: usize) -> Vec<ComplianceEvaluation> {
    Framework::ALL
        .iter()
        .enumerate()
        .map(|(f, &framework)| {
            let controls = framework
                .controls()
                .iter()
                .enumerate()
                .map(|(c, control)| {
                    let status = CYCLE[(c + shift) % 4];
                    let step = i32::try_from((c + shift) % 4).expect("small");
                    ControlAssessment {
                        control: control.clone(),
                        status,
                        score_percentage: if status == Status::NoData { 0 } else { 100 - 27 * step },
                        details: if c % 2 == 0 {
                            "3 of 7 monitored targets carry open critical findings past their window."
                        } else {
                            "Measured over 12 targets: every one of them was scanned within the freshness window of 30 days, and none carries an open finding of this kind."
                        }
                        .to_owned(),
                        remediation_guidance: if c % 3 == 0 {
                            "None required."
                        } else {
                            "Triage the open findings, fix or accept them with a justification, and rescan."
                        }
                        .to_owned(),
                    }
                })
                .collect();
            let overall = CYCLE[(f + shift) % 4];
            let step = i32::try_from((f + shift) % 4).expect("small");
            ComplianceEvaluation {
                framework,
                score_percentage: if overall == Status::NoData { 0 } else { 91 - 20 * step },
                overall_status: overall,
                controls,
            }
        })
        .collect()
}

#[test]
fn compliance_of_the_estate() {
    let brand = Brand::new(Some("Vectispire"));
    let document = report::compliance::document(
        &report::compliance::Subject {
            generated_at: generated(),
            total_targets: 7,
            passing_targets: 4,
            overall_mttr_days: Some(12.5),
            overdue_count: 3,
            brand: &brand,
        },
        &evaluations(0),
    );
    compare("compliance-estate", &document);
}

#[test]
fn compliance_with_nothing_measured() {
    let brand = Brand::new(Some("Acme Sécurité"));
    let document = report::compliance::document(
        &report::compliance::Subject {
            generated_at: generated(),
            total_targets: 0,
            passing_targets: 0,
            overall_mttr_days: None,
            overdue_count: 0,
            brand: &brand,
        },
        &evaluations(3)[..2],
    );
    compare("compliance-unmeasured", &document);
}

// ------------------------------------------------------------------------------------------- history

fn decision(
    from: &str,
    to: &str,
    origin: &str,
    actor: Option<&str>,
    occurred_at: &str,
) -> Decision {
    Decision {
        from_status: Some(from.into()),
        to_status: to.into(),
        justification: None,
        comment: None,
        actor: actor.map(str::to_owned),
        origin: Some(origin.into()),
        occurred_at: at(occurred_at),
        expires_at: None,
        scan_id: None,
        version: None,
        previous_resolved_at: None,
        requested_status: None,
        rule_id: None,
    }
}

fn issue(id: i64, kind: &str, state: &str, decisions: Vec<Decision>) -> ObservedIssue {
    ObservedIssue {
        id,
        kind: kind.into(),
        identifier: None,
        severity: None,
        package_name: None,
        package_version: None,
        file_path: None,
        state: state.into(),
        triage_status: None,
        first_seen_at: Some(at("2026-03-03T08:00:00Z")),
        resolved_at: None,
        decisions,
    }
}

#[test]
fn history_with_decisions() {
    let decided_at = "2026-03-07T14:30:00Z";
    let repository = RepositoryHistory {
        id: 4,
        name: "Arm Libs Spring".into(),
        url: "ssh://bitbucket.example.com/art/basalt-libs-spring.git".into(),
        branch: Some("master".into()),
        version: Some("2.4.1".into()),
        project_type: Some("maven".into()),
        scan_count: 3,
        last_scan_at: Some(at(decided_at)),
        open_issues: 2,
        decisions: 4,
    };
    let decisions = vec![
        Decision {
            justification: Some("vulnerable_code_not_in_execute_path".into()),
            comment: Some("The affected module is not compiled in.".into()),
            scan_id: Some(12),
            version: Some("2.4.1".into()),
            ..decision("under_review", "not_affected", "manual", Some("alice"), decided_at)
        },
        Decision {
            scan_id: Some(12),
            previous_resolved_at: Some(at("2026-03-05T09:00:00Z")),
            ..decision("fixed", "under_review", "reopen", None, "2026-03-09T00:00:00Z")
        },
        Decision {
            comment: Some("  ".into()),
            ..decision("not_affected", "under_review", "expiry", None, "2026-04-09T00:00:00Z")
        },
        Decision {
            justification: Some("inline_mitigations_already_exist".into()),
            comment: Some("A comment long enough to be cut at a hundred and ten characters, with \"quotes\" and a formula =1+1 inside it.".into()),
            scan_id: Some(12),
            version: Some("2.4.1-SNAPSHOT-with-a-long-suffix".into()),
            requested_status: Some("will_not_fix".into()),
            ..decision(
                "under_review",
                "pending_approval",
                "manual",
                Some("bob-the-reviewer-with-a-long-name"),
                decided_at,
            )
        },
    ];
    let decided = ObservedIssue {
        identifier: Some("CVE-2026-1234".into()),
        severity: Some("high".into()),
        package_name: Some("org.springframework:spring-web".into()),
        package_version: Some("6.1.2".into()),
        triage_status: Some("pending_approval".into()),
        ..issue(7, "vulnerability", "open", decisions)
    };
    let untouched = ObservedIssue {
        file_path: Some("src/main/java/com/example/very/deep/package/Controller.java".into()),
        resolved_at: Some(at(decided_at)),
        ..issue(8, "sast", "resolved", Vec::new())
    };
    let blank = ObservedIssue {
        identifier: Some(" ".into()),
        severity: Some(" ".into()),
        package_name: Some("left-pad".into()),
        triage_status: Some(" ".into()),
        ..issue(9, "secret", " ", Vec::new())
    };
    let scan = |id,
                status: &str,
                branch: &str,
                version: Option<&str>,
                created_at,
                counts: (i32, i32, i32),
                error: Option<&str>,
                issues| ScanHistory {
        id,
        status: status.into(),
        branch: Some(branch.into()),
        version: version.map(str::to_owned),
        project_type: version.map(|_| "maven".to_owned()),
        created_at: at(created_at),
        duration_ms: None,
        findings_count: counts.0,
        new_issues_count: counts.1,
        resolved_issues_count: counts.2,
        error: error.map(str::to_owned),
        issues,
    };
    let scans = vec![
        scan(
            12,
            "completed",
            "master",
            Some("2.4.1"),
            decided_at,
            (1, 1, 0),
            None,
            vec![decided, untouched.clone(), blank],
        ),
        scan(
            11,
            "completed",
            "release/2.4",
            None,
            "2026-03-03T08:00:00Z",
            (2, 0, 1),
            Some(
                "The SBOM step did not run: syft exited with status 1 after reading the lockfile, which was malformed at line 3.",
            ),
            vec![untouched],
        ),
        scan(
            10,
            "failed",
            "master",
            Some("2.4.0"),
            "2026-03-01T00:00:00Z",
            (0, 0, 0),
            Some(" "),
            Vec::new(),
        ),
    ];
    let document = report::history::document(
        &repository,
        &scans,
        generated(),
        &Brand::new(Some("Vectispire")),
    );
    compare("history-decided", &document);
}

#[test]
fn history_with_nothing_decided() {
    let repository = RepositoryHistory {
        id: 5,
        name: "https://git.example.com/team/app.git".into(),
        url: "https://git.example.com/team/app.git".into(),
        branch: None,
        version: None,
        project_type: None,
        scan_count: 0,
        last_scan_at: None,
        open_issues: 0,
        decisions: 0,
    };
    let document = report::history::document(
        &repository,
        &[],
        generated(),
        &Brand::new(Some("Acme Sécurité")),
    );
    compare("history-undecided", &document);
}

// --------------------------------------------------------------------------------------------- owasp

/// OwaspReportPdfTest's grid.
fn grid() -> Grid {
    let measurement = Measurement {
        end_of_life_enabled: true,
        code_analysis_enabled: true,
        open_by_type: BTreeMap::from([
            (FindingType::Secret, 2),
            (FindingType::Vulnerability, 0),
            (FindingType::Eol, 0),
            (FindingType::Iac, 0),
        ]),
        declared_by_rules: BTreeSet::from(["A03".to_owned()]),
        open_by_category: BTreeMap::new(),
        ..Measurement::default()
    };
    let evidence = [
        Evidence {
            target: ScanTarget::Repository(RepositoryId(1)),
            observation: Observation::Ok,
            examined: Some(BTreeSet::from([
                FindingType::Vulnerability,
                FindingType::Eol,
                FindingType::License,
                FindingType::Secret,
                FindingType::Sast,
            ])),
            analysed: Some(BTreeSet::from([Language::Java])),
            code_reaches: Some(BTreeSet::from(["A03".to_owned()])),
        },
        Evidence::never_scanned(ScanTarget::Repository(RepositoryId(2))),
    ];
    coverage::assess(&measurement, &evidence)
}

const MARKDOWN: &str = "# OWASP Top 10 review of Arm Libs Spring

The **openssl** dependency is behind, and the scan read *every* module of the tree.

## A06 — Vulnerable and Outdated Components

- Bump openssl to 3.0.14
- Rebuild the base image, then rescan so that the backlog reflects what actually ships in production rather than what shipped last month
1. Triage the backlog
2. Close what is fixed

> The model cannot see runtime configuration: what it says of A05 is a guess.

### Evidence

| Identifier | Why it matters |
|---|---|
| CVE-2026-1234 | Remote code execution in a parser reachable from every public endpoint of the service. |
| GHSA-1 |

## A03 — Injection
A finding.
Plain text that is neither a heading nor a list, kept as written.
";

fn owasp_subject(brand: &Brand) -> report::owasp::Subject<'_> {
    report::owasp::Subject {
        target_name: "Arm Libs Spring",
        branch: "master",
        project_version: Some("1.17.6"),
        model: "gemma4:26b",
        scan_id: 32,
        scan_at: Some(at("2026-08-21T05:03:00Z")),
        generated_at: at("2026-08-21T07:30:00Z"),
        open_issues: 38,
        brand,
        placed_by_rule: false,
    }
}

#[test]
fn owasp_in_english() {
    let brand = Brand::new(Some("Vectispire"));
    let document = report::owasp::document(
        &owasp_subject(&brand),
        MARKDOWN,
        &grid(),
        AdviceLanguage::English,
    );
    compare("owasp-english", &document);
}

#[test]
fn owasp_in_french_placed_by_rule_and_empty() {
    let brand = Brand::new(Some("Acme Sécurité"));
    let subject = report::owasp::Subject {
        branch: "main",
        project_version: Some(" "),
        model: "gemma4:e4b",
        scan_id: 33,
        scan_at: None,
        generated_at: at("2026-08-22T00:00:00Z"),
        open_issues: 0,
        placed_by_rule: true,
        ..owasp_subject(&brand)
    };
    let document = report::owasp::document(&subject, "", &grid(), AdviceLanguage::French);
    compare("owasp-french", &document);
}

#[test]
fn owasp_over_many_pages_numbers_them() {
    let markdown: String = (0..120)
        .map(|index| {
            format!(
                "## A0{} — Category\nFinding number {index} with a sentence about it.\n\n",
                index % 9 + 1
            )
        })
        .collect();
    let brand = Brand::new(Some("Vectispire"));
    let document = report::owasp::document(
        &owasp_subject(&brand),
        &markdown,
        &grid(),
        AdviceLanguage::English,
    );
    compare("owasp-long", &document);
}

// ------------------------------------------------------------------------------ beyond what Java draws

/// The deliberate difference: Java's Helvetica writes `?` for anything outside WinAnsi; the embedded face
/// draws what it holds, and only what neither can draw is a `?` per UTF-16 unit, as in Java.
#[test]
fn the_face_draws_beyond_winansi() {
    let brand = Brand::default();
    let issues = [ExportableIssue {
        identifier: Some("CVE-2026-1".into()),
        severity: Severity::High,
        package_name: Some("Łódź-ΑΒΓ-Жук".into()),
        package_version: Some("名😀".into()),
        ..ExportableIssue::default()
    }];
    let document = report::posture::document(
        &report::posture::Subject {
            target_name: "Ελληνικά/проект",
            target_kind: TargetKind::Repository,
            passing: true,
            observation: Observation::Ok,
            policy: "the application's default policy".into(),
            last_scan_at: None,
            generated_at: generated(),
            brand: &brand,
        },
        &issues,
        &sla(),
    );
    let text = pdf_reader::read(&pdf::render(&document).expect("rendered")).text();
    assert!(text.contains("repository: Ελληνικά/проект"), "{text}");
    assert!(text.contains("Łódź-ΑΒΓ-Жук ???"), "{text}");
}

#[test]
#[ignore = "prints what the reader sees, for a person checking the comparison"]
fn print_items() {
    for name in [
        "posture-observed",
        "compliance-estate",
        "owasp-english",
        "history-decided",
        "owasp-long",
    ] {
        let read = java(name);
        eprintln!(
            "{name}: {} pages, {} items, info {:?}",
            read.pages.len(),
            read.pages.iter().map(Vec::len).sum::<usize>(),
            read.info
        );
        for item in read.pages[0].iter().take(12) {
            eprintln!("  {item:?}");
        }
    }
}
