//! The executive compliance report — Java's `ComplianceReportPdf`, served by
//! `GET /api/v1/compliance/export.pdf` (a CI/CD contract: its words are Java's). A cover with the estate's
//! figures and each framework's verdict, then every framework's controls with what is required, what was
//! measured and what to do.

use super::{
    BOLD_10, BOLD_12, BOLD_16, Brand, Document, LINE, REGULAR_9, REGULAR_10, Rgb, Step, stamp,
};
use crate::compliance::{ComplianceEvaluation, Status};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::jackson_json::java_double_text;

const INK: Rgb = Rgb(0x1F, 0x2A, 0x37);
const ACCENT: Rgb = Rgb(0x1E, 0x40, 0xAF);
const SUCCESS: Rgb = Rgb(0x16, 0xA3, 0x4A);
const WARNING: Rgb = Rgb(0xEA, 0x58, 0x0C);
const DANGER: Rgb = Rgb(0xDC, 0x26, 0x26);
const MUTED: Rgb = Rgb(0x6B, 0x72, 0x80);
const BAND: Rgb = Rgb(0xF3, 0xF4, 0xF6);

/// The estate's figures, as the summary the caller may read computes them.
#[derive(Debug, Clone, PartialEq)]
pub struct Subject<'a> {
    pub generated_at: Instant,
    pub total_targets: i32,
    pub passing_targets: i32,
    pub overall_mttr_days: Option<f64>,
    pub overdue_count: i64,
    pub brand: &'a Brand,
}

/// The cover, then each framework's controls; the footer names the report on every page.
#[must_use]
pub fn document(subject: &Subject<'_>, evaluations: &[ComplianceEvaluation]) -> Document {
    let mut document = Document::default();
    cover(&mut document, subject, evaluations);
    body(&mut document, evaluations);
    document.footer = Some(format!(
        "{} — Executive Regulatory Compliance Report",
        subject.brand.as_str()
    ));
    document
}

fn cover(document: &mut Document, subject: &Subject<'_>, evaluations: &[ComplianceEvaluation]) {
    document.coloured(
        format!(
            "{} — Regulatory Compliance & Posture Audit",
            subject.brand.as_str()
        ),
        BOLD_16,
        INK,
    );
    document.steps.push(Step::Rule(ACCENT));
    document.gap();

    document.steps.push(Step::Band {
        height: LINE * 4.4,
        color: BAND,
    });
    document.coloured(
        format!("Generated: {}", stamp(subject.generated_at)),
        REGULAR_10,
        INK,
    );
    document.coloured(
        format!(
            "Monitored Targets: {}  ({} passing active Gates)",
            subject.total_targets, subject.passing_targets
        ),
        REGULAR_10,
        INK,
    );
    document.coloured(
        format!(
            "Mean Time to Remediate (MTTR): {}",
            subject.overall_mttr_days.map_or_else(
                || "N/A".to_owned(),
                |days| format!("{} days", java_double_text(days))
            )
        ),
        REGULAR_10,
        INK,
    );
    document.coloured(
        format!("Vulnerabilities in SLA Breach: {}", subject.overdue_count),
        REGULAR_10,
        if subject.overdue_count > 0 {
            DANGER
        } else {
            SUCCESS
        },
    );
    document.gap();

    document.coloured("Executive Summary by Framework", BOLD_12, INK);
    for evaluation in evaluations {
        document.coloured(
            format!(
                "{} — {}",
                evaluation.framework.title(),
                verdict(
                    evaluation.overall_status,
                    evaluation.score_percentage,
                    false
                )
            ),
            BOLD_10,
            colour(evaluation.overall_status),
        );
        document.coloured(
            format!("  {}", evaluation.framework.description()),
            REGULAR_9,
            MUTED,
        );
    }
    document.gap();
    document.steps.push(Step::Rule(MUTED));
    document.gap();
}

/// No data is not red, and its score of zero is not printed as a measured 0 %.
const fn colour(status: Status) -> Rgb {
    match status {
        Status::Compliant => SUCCESS,
        Status::Partial => WARNING,
        Status::NonCompliant => DANGER,
        Status::NoData => MUTED,
    }
}

fn verdict(status: Status, score: i32, status_first: bool) -> String {
    if !status.measured() {
        return "NO DATA".to_owned();
    }
    let name = status.wire_name();
    if status_first {
        format!("{name} — {score}%")
    } else {
        format!("{score}% ({name})")
    }
}

fn body(document: &mut Document, evaluations: &[ComplianceEvaluation]) {
    for evaluation in evaluations {
        document.coloured(evaluation.framework.title(), BOLD_12, ACCENT);
        document.coloured(evaluation.framework.description(), REGULAR_9, MUTED);
        document.gap();
        for assessment in &evaluation.controls {
            document.coloured(
                format!(
                    "[{}] {}: {}",
                    verdict(assessment.status, assessment.score_percentage, true),
                    assessment.control.id,
                    assessment.control.name
                ),
                BOLD_10,
                colour(assessment.status),
            );
            document.paragraph(
                format!("Requirement: {}", assessment.control.requirement),
                REGULAR_9,
                10.0,
            );
            document.paragraph(
                format!("Current State: {}", assessment.details),
                REGULAR_9,
                10.0,
            );
            document.paragraph(
                format!("Remediation: {}", assessment.remediation_guidance),
                REGULAR_9,
                10.0,
            );
            document.gap();
        }
        document.steps.push(Step::Rule(BAND));
        document.gap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unmeasured_estate_says_so_rather_than_printing_zero() {
        let brand = Brand::new(Some("Acme"));
        let document = document(
            &Subject {
                generated_at: Instant::parse("2026-06-01T12:00:00Z").expect("instant"),
                total_targets: 0,
                passing_targets: 0,
                overall_mttr_days: None,
                overdue_count: 0,
                brand: &brand,
            },
            &[],
        );
        let texts = document.texts();
        assert_eq!(texts[0], "Acme — Regulatory Compliance & Posture Audit");
        assert!(texts.contains(&"Mean Time to Remediate (MTTR): N/A"));
        assert_eq!(
            document.footer.as_deref(),
            Some("Acme — Executive Regulatory Compliance Report")
        );
    }

    #[test]
    fn a_verdict_is_a_score_and_a_status_or_no_data() {
        assert_eq!(verdict(Status::Partial, 70, false), "70% (PARTIAL)");
        assert_eq!(
            verdict(Status::NonCompliant, 20, true),
            "NON_COMPLIANT — 20%"
        );
        assert_eq!(verdict(Status::NoData, 0, true), "NO DATA");
    }
}
