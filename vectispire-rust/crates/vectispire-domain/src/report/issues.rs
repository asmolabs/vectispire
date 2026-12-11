//! A target's issues as a document a person reads — Rust's own (2.0.0), served by
//! `GET /api/v1/targets/{kind}/{id}/issues-report.pdf`. `posture.pdf` stays Java's, a pipeline's.
//!
//! **One block per issue**, most severe first: a heading, the facts as label and value, the description, the
//! remediation on a coloured block, then the triage and its history. A block starts on a new page when it
//! would not fit at the foot of this one ([`Step::Room`]).
//!
//! **Bounded**: [`DETAILED_MAX`] blocks at most; past it the summary says how many were left out and that the
//! complete CSV carries them all — 50 000 issues of a quarter page each would pass the renderer's page limit.

use super::{BOLD_9, BOLD_10, BOLD_12, BOLD_16, Brand, Document, REGULAR_9, Rgb, Step, stamp};
use crate::advisor::AdviceLanguage;
use crate::exports::complete::{CompleteIssue, decision_line};
use crate::issue::Severity;
use crate::target::TargetKind;
use vectispire_kernel::instant::Instant;

/// The issues a document details, at most.
pub const DETAILED_MAX: usize = 1_000;
/// The longest description a block prints, in characters: the CSV carries it whole.
const DESCRIPTION_MAX: usize = 1_500;
/// The decisions a block lists, the newest: the CSV carries them all.
const DECISIONS_MAX: usize = 5;
/// Room a block asks before it starts: its heading and its first facts.
const BLOCK_START: f32 = 160.0;

const LABEL_WIDTH: f32 = 110.0;
const GRAY: Rgb = Rgb(96, 96, 96);
const REMEDIATION_BACKGROUND: Rgb = Rgb(238, 244, 251);
const REMEDIATION_ACCENT: Rgb = Rgb(37, 99, 168);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject<'a> {
    pub target_name: &'a str,
    pub target_kind: TargetKind,
    pub generated_at: Instant,
    pub brand: &'a Brand,
    pub language: AdviceLanguage,
}

const fn say<'a>(language: AdviceLanguage, english: &'a str, french: &'a str) -> &'a str {
    match language {
        AdviceLanguage::English => english,
        AdviceLanguage::French => french,
    }
}

/// `issues` are written most severe first, as given within a severity.
#[must_use]
pub fn document(subject: &Subject<'_>, issues: &[CompleteIssue]) -> Document {
    let l = subject.language;
    let mut document = Document {
        footer: Some(format!(
            "{} — {}",
            subject.brand.as_str(),
            subject.target_name
        )),
        ..Document::default()
    };
    document.text(
        format!(
            "{} — {}",
            subject.brand.as_str(),
            say(l, "issue report", "rapport des issues")
        ),
        BOLD_16,
    );
    document.gap();
    let kind = match subject.target_kind {
        TargetKind::Repository => say(l, "Repository", "Dépôt"),
        TargetKind::Container => say(l, "Image", "Image"),
    };
    document.text(format!("{kind}: {}", subject.target_name), BOLD_12);
    document.text(
        format!(
            "{} {}",
            say(l, "Generated", "Généré le"),
            stamp(subject.generated_at)
        ),
        REGULAR_9,
    );
    document.gap();
    summary(&mut document, issues, l);
    let mut current: Option<Severity> = None;
    for issue in issues.iter().take(DETAILED_MAX) {
        let severity = issue.severity();
        if current != Some(severity) {
            current = Some(severity);
            let count = issues.iter().filter(|i| i.severity() == severity).count();
            document.steps.push(Step::Room(BLOCK_START + 40.0));
            document.gap();
            document.text(
                format!("{} ({count})", severity.wire_name().to_uppercase()),
                BOLD_12,
            );
        }
        block(&mut document, issue, l);
    }
    document
}

fn summary(document: &mut Document, issues: &[CompleteIssue], l: AdviceLanguage) {
    document.text(say(l, "Summary", "Synthèse"), BOLD_12);
    let counts: Vec<String> = Severity::ALL
        .iter()
        .map(|severity| {
            format!(
                "{} {}",
                severity.wire_name(),
                issues.iter().filter(|i| i.severity() == *severity).count()
            )
        })
        .collect();
    fact(
        document,
        say(l, "Issues", "Issues"),
        &format!("{} — {}", issues.len(), counts.join(", ")),
    );
    let mut tools: Vec<&str> = issues
        .iter()
        .filter_map(|i| i.issue.detected_by())
        .collect();
    tools.sort_unstable();
    tools.dedup();
    fact(document, say(l, "Tools", "Outils"), &tools.join(", "));
    let triaged = issues
        .iter()
        .filter(|i| i.issue.triage_status.as_str() != "under_review")
        .count();
    fact(
        document,
        say(l, "Triaged", "Triées"),
        &format!("{triaged} / {}", issues.len()),
    );
    if issues.len() > DETAILED_MAX {
        document.gap();
        document.paragraph(
            say(
                l,
                "This document details the {n} most severe issues of {t}; the complete CSV export carries every one.",
                "Ce document détaille les {n} issues les plus graves sur {t} ; l'export CSV complet les contient toutes.",
            )
            .replace("{n}", &DETAILED_MAX.to_string())
            .replace("{t}", &issues.len().to_string()),
            BOLD_10,
            0.0,
        );
    }
    document.gap();
}

/// A label and its value on one line, the value wrapped; nothing for an empty value.
fn fact(document: &mut Document, label: &str, value: &str) {
    if value.trim().is_empty() {
        return;
    }
    document.steps.push(Step::TableRow {
        left: label.to_owned(),
        right: value.to_owned(),
        left_width: LABEL_WIDTH,
        fonts: (BOLD_9, REGULAR_9),
        colors: (GRAY, Rgb::BLACK),
    });
}

fn block(document: &mut Document, complete: &CompleteIssue, l: AdviceLanguage) {
    let issue = &complete.issue;
    document.steps.push(Step::Room(BLOCK_START));
    document.steps.push(Step::Rule(Rgb(200, 200, 200)));
    document.text(
        format!(
            "{} · {} · #{}",
            complete.severity().wire_name().to_uppercase(),
            issue
                .identifier
                .clone()
                .unwrap_or_else(|| issue.kind.as_str().to_owned()),
            issue.id
        ),
        BOLD_10,
    );
    fact(document, say(l, "Type", "Type"), issue.kind.as_str());
    let tool = match (issue.detected_by(), issue.tool_version.as_deref()) {
        (Some(tool), Some(version)) => format!("{tool} {version}"),
        (Some(tool), None) => tool.to_owned(),
        (None, _) => String::new(),
    };
    fact(document, say(l, "Detected by", "Détecté par"), &tool);
    let component = match (&issue.package_name, &issue.package_version) {
        (Some(name), Some(version)) => format!("{name} {version}"),
        (Some(name), None) => name.clone(),
        (None, _) => String::new(),
    };
    fact(document, say(l, "Component", "Composant"), &component);
    let place = issue.file_path.as_ref().map_or_else(String::new, |path| {
        issue
            .line
            .map_or_else(|| path.clone(), |line| format!("{path}:{line}"))
    });
    fact(document, say(l, "Location", "Emplacement"), &place);
    let mut scores = Vec::new();
    if let Some(cvss) = issue.cvss_score {
        scores.push(format!("CVSS {cvss}"));
    }
    if let Some(vector) = &issue.cvss_vector {
        scores.push(vector.clone());
    }
    if let Some(epss) = issue.epss_score {
        scores.push(format!("EPSS {}", crate::advisor::percent(epss)));
    }
    if issue.is_kev {
        scores.push("CISA KEV".to_owned());
    }
    fact(document, say(l, "Scores", "Scores"), &scores.join(" · "));
    fact(
        document,
        "OWASP",
        issue.owasp_category.as_deref().unwrap_or_default(),
    );
    fact(
        document,
        say(l, "State", "État"),
        &format!(
            "{} — {} {}, {} {} ({}×)",
            issue.state.as_str(),
            say(l, "first seen", "vue la première fois le"),
            stamp(issue.first_seen_at),
            say(l, "last seen", "la dernière fois le"),
            stamp(issue.last_seen_at),
            issue.times_seen
        ),
    );
    fact(
        document,
        say(l, "Link", "Lien"),
        issue.link.as_deref().unwrap_or_default(),
    );
    if let Some(description) = issue
        .description
        .as_deref()
        .filter(|d| !d.trim().is_empty())
    {
        document.gap();
        let shown: String = description.chars().take(DESCRIPTION_MAX).collect();
        let cut = if shown.len() < description.len() {
            "…"
        } else {
            ""
        };
        document.paragraph(format!("{shown}{cut}"), REGULAR_9, 0.0);
    }
    document.gap();
    let remediation = &complete.remediation;
    let mut advice = format!(
        "{} — {}",
        say(l, "Remediation", "Remédiation"),
        remediation.action
    );
    if let Some(command) = &remediation.command {
        advice.push_str(&format!(" {} {command}", say(l, "Command:", "Commande :")));
    }
    document.steps.push(Step::Callout {
        text: advice,
        font: REGULAR_9,
        background: REMEDIATION_BACKGROUND,
        accent: REMEDIATION_ACCENT,
    });
    document.gap();
    let mut triage = issue.triage_status.as_str().to_owned();
    if let Some(justification) = &issue.triage_justification {
        triage.push_str(&format!(" ({justification})"));
    }
    if let Some(by) = &issue.triaged_by {
        triage.push_str(&format!(" {} {by}", say(l, "by", "par")));
    }
    if let Some(at) = issue.triaged_at {
        triage.push_str(&format!(", {}", stamp(at)));
    }
    if let Some(until) = issue.triage_expires_at {
        triage.push_str(&format!(
            ", {} {}",
            say(l, "until", "jusqu'au"),
            stamp(until)
        ));
    }
    fact(document, say(l, "Triage", "Triage"), &triage);
    fact(
        document,
        say(l, "Comment", "Commentaire"),
        issue.triage_comment.as_deref().unwrap_or_default(),
    );
    let skipped = complete.decisions.len().saturating_sub(DECISIONS_MAX);
    for (index, decision) in complete.decisions.iter().skip(skipped).enumerate() {
        let label = if index == 0 {
            say(l, "History", "Historique")
        } else {
            ""
        };
        document.steps.push(Step::TableRow {
            left: label.to_owned(),
            right: decision_line(decision, l),
            left_width: LABEL_WIDTH,
            fonts: (BOLD_9, REGULAR_9),
            colors: (GRAY, Rgb::BLACK),
        });
    }
    if skipped > 0 {
        fact(
            document,
            "",
            &say(
                l,
                "({n} earlier decisions in the CSV)",
                "({n} décisions antérieures dans le CSV)",
            )
            .replace("{n}", &skipped.to_string()),
        );
    }
    document.gap();
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests;
