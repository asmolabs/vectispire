//! The detection-and-triage trail as a document — Java's `TriageHistoryReport`, served by
//! `GET /api/v1/history/repositories/{id}/export.pdf`.
//!
//! **It leads with what was decided**, for the reader who asks "what did you do about it". A scan that
//! observed nothing says so on its own line, and an issue nobody triaged is printed "no decision recorded":
//! silence would let either pass for something it is not.

use super::{
    BOLD_9, BOLD_10, BOLD_12, BOLD_16, Brand, Document, REGULAR_9, REGULAR_10, day, or_blank,
    stamp, truncate,
};
use crate::triage_history::{Decision, ObservedIssue, RepositoryHistory, ScanHistory};
use vectispire_kernel::instant::Instant;

const COLUMNS: &[f32] = &[0.0, 60.0, 200.0, 330.0, 430.0];
const WIDTHS: &[usize] = &[10, 24, 22, 17, 18];

/// The trail of `repository` over `scans`, newest first, as `history::scan_rows` reads it.
#[must_use]
pub fn document(
    repository: &RepositoryHistory,
    scans: &[ScanHistory],
    generated_at: Instant,
    brand: &Brand,
) -> Document {
    let mut document = Document::default();
    heading(&mut document, repository, scans.len(), generated_at, brand);
    for scan in scans {
        self::scan(&mut document, scan);
    }
    document
}

fn heading(
    document: &mut Document,
    repository: &RepositoryHistory,
    scans: usize,
    generated_at: Instant,
    brand: &Brand,
) {
    document.text(
        format!("{} — detection and triage history", brand.as_str()),
        BOLD_16,
    );
    document.gap();
    document.text(repository.name.as_str(), BOLD_12);
    document.text(repository.url.as_str(), REGULAR_9);
    document.text(format!("Generated {}", stamp(generated_at)), REGULAR_9);
    document.gap();
    document.text(
        format!(
            "Current version: {}{}",
            repository.version.as_deref().unwrap_or("unknown"),
            repository
                .project_type
                .as_deref()
                .map_or_else(String::new, |kind| format!(" ({kind})"))
        ),
        REGULAR_10,
    );
    document.text(format!("Scans covered: {scans}"), REGULAR_10);
    document.text(
        format!("Open issues today: {}", repository.open_issues),
        REGULAR_10,
    );
    document.text(
        format!("Triage decisions recorded: {}", repository.decisions),
        REGULAR_10,
    );
    if repository.decisions == 0 {
        document.gap();
        // A sentence rather than a zero: "0" alone cannot tell an untriaged backlog from a history that
        // predates the recording of decisions.
        document.text(
            "No triage decision has been recorded for this target.",
            BOLD_10,
        );
        document.text(
            "Either nothing has been triaged, or the decisions predate the recording of this history.",
            REGULAR_9,
        );
    }
    document.gap();
}

fn scan(document: &mut Document, scan: &ScanHistory) {
    document.gap();
    // The branch is a `not null` column; an absent one reads as nothing rather than as "null".
    document.text(
        format!(
            "Scan #{} — {} — {}{}",
            scan.id,
            day(scan.created_at),
            scan.branch.as_deref().unwrap_or_default(),
            scan.version
                .as_deref()
                .map_or_else(String::new, |version| format!(" — version {version}"))
        ),
        BOLD_12,
    );
    // "issues", not "findings": the count is one per fingerprint, as the screens call it.
    document.text(
        format!(
            "{} — {} {}, {} new, {} resolved",
            scan.status,
            scan.findings_count,
            if scan.findings_count == 1 {
                "issue"
            } else {
                "issues"
            },
            scan.new_issues_count,
            scan.resolved_issues_count
        ),
        REGULAR_9,
    );
    if let Some(error) = scan
        .error
        .as_deref()
        .filter(|e| !vectispire_kernel::text::is_java_blank(e))
    {
        // Printed even for a completed scan: this is where a step that looked at nothing is recorded.
        document.text(format!("Reported: {}", truncate(error, 95)), REGULAR_9);
    }
    if scan.issues.is_empty() {
        document.text("No issue observed by this scan.", REGULAR_9);
        return;
    }
    document.row(
        ["SEVERITY", "IDENTIFIER", "COMPONENT", "STATE", "TRIAGE"]
            .map(str::to_owned)
            .to_vec(),
        COLUMNS,
        WIDTHS,
        BOLD_9,
    );
    for issue in &scan.issues {
        document.row(
            vec![
                or_blank(issue.severity.as_deref(), "unknown").to_owned(),
                or_blank(issue.identifier.as_deref(), "—").to_owned(),
                component(issue),
                or_blank(Some(&issue.state), "—").to_owned(),
                or_blank(issue.triage_status.as_deref(), "—").to_owned(),
            ],
            COLUMNS,
            WIDTHS,
            REGULAR_9,
        );
        decisions(document, issue);
    }
}

fn decisions(document: &mut Document, issue: &ObservedIssue) {
    if issue.decisions.is_empty() {
        document.text("      no decision recorded", REGULAR_9);
        return;
    }
    for decision in &issue.decisions {
        document.text(truncate(&line(decision), 110), REGULAR_9);
        if let Some(comment) = decision
            .comment
            .as_deref()
            .filter(|c| !vectispire_kernel::text::is_java_blank(c))
        {
            document.text(truncate(&format!("         \"{comment}\""), 110), REGULAR_9);
        }
    }
}

/// One decision. Neither a lapse nor a scan finding the issue again is a person's decision, and naming
/// one would attribute an action to somebody who did not take it; a reopening says which resolution it
/// ended.
fn line(decision: &Decision) -> String {
    use crate::triage::TriageOrigin;
    let origin = decision.origin.as_deref().and_then(TriageOrigin::from_wire);
    let who = if origin == Some(TriageOrigin::Reopening) {
        format!(
            "reopened, found again{}",
            decision
                .previous_resolved_at
                .map_or_else(String::new, |at| format!(" (resolved since {})", day(at)))
        )
    } else if let (Some(TriageOrigin::Rule), Some(rule)) = (origin, decision.rule_id) {
        // A rule's decision has no actor by design (decision 0050 §4): read as an entry without one, it would
        // say the issue lapsed.
        format!("by standing rule #{rule}")
    } else {
        let by = decision.actor.as_deref().map_or_else(
            || "expired automatically".to_owned(),
            |actor| format!("by {actor}"),
        );
        // A revocation names the rule whose decision it took back, beside the person who revoked it.
        match decision.rule_id {
            Some(rule) if decision.actor.is_some() => {
                format!("{by}, revoking standing rule #{rule}")
            }
            _ => by,
        }
    };
    format!(
        "      {} — {} -> {}{}{} {who}{}",
        day(decision.occurred_at),
        decision.from_status.as_deref().unwrap_or_default(),
        decision.to_status,
        decision
            .requested_status
            .as_deref()
            .map_or_else(String::new, |asked| format!(" asking for {asked}")),
        decision
            .justification
            .as_deref()
            .map_or_else(String::new, |why| format!(" ({why})")),
        decision
            .version
            .as_deref()
            .map_or_else(String::new, |version| format!(" on {version}")),
    )
}

fn component(issue: &ObservedIssue) -> String {
    match (&issue.package_name, &issue.package_version) {
        (Some(name), None) => name.clone(),
        (Some(name), Some(version)) => format!("{name} {version}"),
        (None, _) => or_blank(issue.file_path.as_deref(), "—").to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decision(origin: &str, actor: Option<&str>) -> Decision {
        Decision {
            from_status: Some("fixed".to_owned().into()),
            to_status: "under_review".to_owned().into(),
            justification: None,
            comment: None,
            actor: actor.map(str::to_owned),
            origin: Some(origin.to_owned()),
            occurred_at: Instant::parse("2026-03-09T00:00:00Z").expect("instant"),
            expires_at: None,
            scan_id: None,
            version: None,
            previous_resolved_at: Some(Instant::parse("2026-03-05T09:00:00Z").expect("instant")),
            requested_status: None,
            rule_id: None,
        }
    }

    #[test]
    fn nobody_is_named_for_what_nobody_decided() {
        assert_eq!(
            line(&decision("reopen", None)),
            "      2026-03-09 — fixed -> under_review reopened, found again (resolved since 2026-03-05)"
        );
        assert_eq!(
            line(&decision("expiry", None)),
            "      2026-03-09 — fixed -> under_review expired automatically"
        );
        assert_eq!(
            line(&decision("manual", Some("alice"))),
            "      2026-03-09 — fixed -> under_review by alice"
        );
        let ruled = Decision {
            rule_id: Some(42),
            ..decision("rule", None)
        };
        assert_eq!(
            line(&ruled),
            "      2026-03-09 — fixed -> under_review by standing rule #42"
        );
        let revoked = Decision {
            rule_id: Some(42),
            ..decision("review", Some("carol"))
        };
        assert_eq!(
            line(&revoked),
            "      2026-03-09 — fixed -> under_review by carol, revoking standing rule #42"
        );
    }
}
