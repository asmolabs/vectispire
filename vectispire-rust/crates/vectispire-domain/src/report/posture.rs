//! A target's posture as a document a person reads — Java's `PostureReport`, served by
//! `GET /api/v1/targets/{kind}/{id}/posture.pdf` (a CI/CD contract: its words are Java's).
//!
//! **The observation sits beside the verdict.** A target nobody scanned has an empty backlog, which
//! passes every policy: "PASSING" alone would turn the absence of a scan into a certificate, on the one
//! artefact that outlives the screen.

use super::{BOLD_9, BOLD_10, BOLD_12, BOLD_16, Brand, Document, REGULAR_9, REGULAR_10, stamp};
use crate::exports::exportable::ExportableIssue;
use crate::gate::Observation;
use crate::issue::Severity;
use crate::sla::RemediationSlaExt;
use crate::sla::{RemediationSla, SlaState};
use crate::target::TargetKind;
use vectispire_kernel::instant::Instant;

const COLUMNS: &[f32] = &[0.0, 70.0, 230.0, 400.0];
const WIDTHS: &[usize] = &[12, 24, 32, 22];

/// What the document is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject<'a> {
    pub target_name: &'a str,
    pub target_kind: TargetKind,
    /// The gate's verdict on the newest finished scan's backlog.
    pub passing: bool,
    /// What the newest scan says. **Carried apart from `passing`**: the two are independent, and only one
    /// of them is reassuring on its own.
    pub observation: Observation,
    /// The policy that decided the verdict, named (`describe_source`).
    pub policy: String,
    pub last_scan_at: Option<Instant>,
    pub generated_at: Instant,
    pub brand: &'a Brand,
}

/// Java's `Observation.name()` lower-cased with its underscores as spaces.
const fn observation_words(observation: Observation) -> &'static str {
    match observation {
        Observation::Ok => "ok",
        Observation::NeverScanned => "never scanned",
        Observation::LastScanFailed => "last scan failed",
        Observation::InProgress => "in progress",
    }
}

/// The document: heading, the backlog's figures, then every issue as a row.
#[must_use]
pub fn document(
    subject: &Subject<'_>,
    issues: &[ExportableIssue],
    sla: &RemediationSla,
) -> Document {
    let mut document = Document::default();
    heading(&mut document, subject);
    summary(&mut document, issues, sla, subject.generated_at);
    table(&mut document, issues);
    document
}

fn heading(document: &mut Document, subject: &Subject<'_>) {
    document.text(
        format!("{} — security posture", subject.brand.as_str()),
        BOLD_16,
    );
    document.gap();
    document.text(
        format!(
            "{}: {}",
            subject.target_kind.wire_name(),
            subject.target_name
        ),
        BOLD_12,
    );
    document.text(
        format!("Generated {}", stamp(subject.generated_at)),
        REGULAR_9,
    );
    document.gap();
    document.text(
        format!(
            "Verdict: {}",
            if subject.passing {
                "PASSING"
            } else {
                "FAILING"
            }
        ),
        BOLD_12,
    );
    document.text(format!("Policy: {}", subject.policy), REGULAR_10);
    document.text(
        format!(
            "Last scan: {}",
            subject
                .last_scan_at
                .map_or_else(|| "never".to_owned(), stamp)
        ),
        REGULAR_10,
    );
    if !subject.observation.examined() {
        document.gap();
        // The sentence, not just the word: a reader who does not know an empty backlog passes every
        // policy cannot infer it from "not observed".
        document.text(
            format!("NOT OBSERVED — {}", observation_words(subject.observation)),
            BOLD_10,
        );
        document.text(
            "No scan has succeeded on this target. Its backlog is empty because nothing looked,",
            REGULAR_9,
        );
        document.text(
            "not because nothing is there, and an empty backlog satisfies every policy.",
            REGULAR_9,
        );
    }
    document.gap();
}

fn summary(
    document: &mut Document,
    issues: &[ExportableIssue],
    sla: &RemediationSla,
    generated_at: Instant,
) {
    let count = |severity: Severity| issues.iter().filter(|i| i.severity == severity).count();
    let kev = issues.iter().filter(|i| i.kev).count();
    // Assessed as of the moment the document says it was generated: a report read next week must not
    // describe a different backlog than its own stamp.
    let overdue = issues
        .iter()
        .filter(|issue| {
            issue.first_seen_at.is_some_and(|first_seen| {
                sla.assess(
                    issue.severity,
                    first_seen,
                    !issue.resolved,
                    issue.triage_status.is_settled(),
                    generated_at,
                )
                .is_some_and(|assessment| assessment.state == SlaState::Overdue)
            })
        })
        .count();
    let parts: Vec<String> = Severity::ALL
        .iter()
        .map(|&severity| (severity, count(severity)))
        .filter(|&(_, count)| count > 0)
        .map(|(severity, count)| format!("{count} {}", severity.wire_name()))
        .collect();

    // "Open findings" counts every issue the export read — of every state unless the request named one, as
    // Java counts them: the words are the contract's.
    document.text(format!("Open findings: {}", issues.len()), BOLD_12);
    document.text(
        if parts.is_empty() {
            "none".to_owned()
        } else {
            parts.join(" · ")
        },
        REGULAR_10,
    );
    if kev > 0 {
        document.text(format!("{kev} actively exploited (KEV)"), BOLD_10);
    }
    if overdue > 0 {
        document.text(
            format!("{overdue} past their remediation deadline"),
            BOLD_10,
        );
    }
    document.gap();
}

fn table(document: &mut Document, issues: &[ExportableIssue]) {
    if issues.is_empty() {
        return;
    }
    document.text("Findings", BOLD_12);
    document.row(
        ["SEVERITY", "IDENTIFIER", "COMPONENT", "FIX"]
            .map(str::to_owned)
            .to_vec(),
        COLUMNS,
        WIDTHS,
        BOLD_9,
    );
    for issue in issues {
        document.row(
            vec![
                issue.severity.wire_name().to_owned(),
                dash(issue.identifier.as_deref()).to_owned(),
                component(issue),
                dash(issue.fix_versions.as_deref()).to_owned(),
            ],
            COLUMNS,
            WIDTHS,
            REGULAR_9,
        );
    }
}

/// The package and its version, or the file — Java tests the package for `null` only, not for blank.
fn component(issue: &ExportableIssue) -> String {
    match (&issue.package_name, &issue.package_version) {
        (Some(name), None) => name.clone(),
        (Some(name), Some(version)) => format!("{name} {version}"),
        (None, _) => dash(issue.file_path.as_deref()).to_owned(),
    }
}

fn dash(value: Option<&str>) -> &str {
    super::or_blank(value, "—")
}

#[cfg(test)]
mod tests {
    use super::*;
    use vectispire_kernel::instant::Duration;

    fn subject(brand: &Brand) -> Subject<'_> {
        Subject {
            target_name: "org/project",
            target_kind: TargetKind::Repository,
            passing: true,
            observation: Observation::NeverScanned,
            policy: "the application's default policy".to_owned(),
            last_scan_at: None,
            generated_at: Instant::parse("2026-06-01T12:00:00Z").expect("instant"),
            brand,
        }
    }

    #[test]
    fn an_unobserved_target_says_so_beside_its_verdict() {
        let brand = Brand::default();
        let texts = document(&subject(&brand), &[], &RemediationSla::default())
            .texts()
            .join("\n");
        assert!(texts.contains("Verdict: PASSING"));
        assert!(texts.contains("NOT OBSERVED — never scanned"));
        assert!(texts.contains("not because nothing is there"));
        assert!(texts.contains("Last scan: never"));
        assert!(texts.contains("Open findings: 0\nnone"));
        assert!(!texts.contains("Findings"));
    }

    #[test]
    fn what_is_late_is_counted_as_of_the_stamp() {
        let brand = Brand::default();
        let mut observed = subject(&brand);
        observed.observation = Observation::Ok;
        let now = observed.generated_at;
        let issue = |id, days| ExportableIssue {
            id,
            severity: Severity::High,
            first_seen_at: Some(now - Duration::days(days)),
            ..ExportableIssue::default()
        };
        let sla = RemediationSla::of_days([(Severity::High, 30)]);
        let texts = document(&observed, &[issue(1, 45), issue(2, 0)], &sla)
            .texts()
            .join("\n");
        assert!(texts.contains("1 past their remediation deadline"));
        assert!(texts.contains("2 high"));
        assert!(!texts.contains("NOT OBSERVED"));
    }
}
