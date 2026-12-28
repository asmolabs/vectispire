//! The detection-and-triage trail's CSV and the advisor's percentage against values the JVM wrote:
//! `java vectispire-rust/parity/History.java` (JDK 25, `TriageHistoryCsv.render` and
//! `AiVulnerabilityAdvice.percent` copied as they stand), its output pasted below unedited. The inputs here are
//! the same as there, built through the domain's own types.

#![expect(
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::unreadable_literal
)]

use vectispire_domain::advisor::percent;
use vectispire_domain::triage_history::{
    Decision, ObservedIssue, RepositoryHistory, ScanHistory, csv,
};
use vectispire_kernel::instant::Instant;

mod golden {
    pub(super) const CSV: &str = "repository,repository_url,scan_id,scan_at,scan_status,branch,project_type,version,issue_id,issue_type,identifier,severity,component,location,issue_state,current_triage,first_seen_at,resolved_at,decision_at,decision_from,decision_to,decision_justification,decision_actor,decision_origin,decision_expires_at,decision_comment,decision_previous_resolved_at,decision_requested_status,decision_rule_id\n\"Caf\u{e9}, \"\"core\"\"\",\"https://***@git.example.com/core.git\",\"7\",\"2026-03-07T09:00:00Z\",\"completed\",\"main\",\"maven\",\"2.4.1\",\"41\",\"vulnerability\",\"CVE-2026-1\",\"critical\",\"log4j-core 2.14.1\",\"\",\"open\",\"pending_approval\",\"2026-03-03T08:00:00Z\",\"\",\"2026-03-07T09:15:00Z\",\"under_review\",\"not_affected\",\"component_not_present\",\"alice\",\"manual\",\"2026-09-07T09:15:00.120Z\",\"'=HYPERLINK(\"\"http://x\"\")\nline two, with a comma\",\"\",\"\",\"\"\n\"Caf\u{e9}, \"\"core\"\"\",\"https://***@git.example.com/core.git\",\"7\",\"2026-03-07T09:00:00Z\",\"completed\",\"main\",\"maven\",\"2.4.1\",\"41\",\"vulnerability\",\"CVE-2026-1\",\"critical\",\"log4j-core 2.14.1\",\"\",\"open\",\"pending_approval\",\"2026-03-03T08:00:00Z\",\"\",\"2026-03-08T10:00:00.123456Z\",\"not_affected\",\"pending_approval\",\"\",\"bob\",\"manual\",\"\",\"'\tasked\",\"\",\"will_not_fix\",\"\"\n\"Caf\u{e9}, \"\"core\"\"\",\"https://***@git.example.com/core.git\",\"7\",\"2026-03-07T09:00:00Z\",\"completed\",\"main\",\"maven\",\"2.4.1\",\"41\",\"vulnerability\",\"CVE-2026-1\",\"critical\",\"log4j-core 2.14.1\",\"\",\"open\",\"pending_approval\",\"2026-03-03T08:00:00Z\",\"\",\"2026-04-01T00:00:00Z\",\"not_affected\",\"not_affected\",\"\",\"\",\"reopen\",\"\",\"\",\"2026-03-20T12:00:00Z\",\"\",\"\"\n\"Caf\u{e9}, \"\"core\"\"\",\"https://***@git.example.com/core.git\",\"7\",\"2026-03-07T09:00:00Z\",\"completed\",\"main\",\"maven\",\"2.4.1\",\"42\",\"sast\",\"'-rule.id\",\"low\",\"\",\"src/a,b.py\",\"resolved\",\"\",\"2026-03-03T08:00:00.500Z\",\"2026-03-05T08:00:00Z\",\"\",\"\",\"\",\"\",\"\",\"\",\"\",\"\",\"\",\"\",\"\"\n\"Caf\u{e9}, \"\"core\"\"\",\"https://***@git.example.com/core.git\",\"6\",\"2026-03-03T08:00:00.001Z\",\"failed\",\"\",\"\",\"\",\"43\",\"license\",\"GPL-3.0\",\"\",\"'@scope/pkg\",\"\",\"open\",\"under_review\",\"2026-03-03T08:00:00Z\",\"\",\"\",\"\",\"\",\"\",\"\",\"\",\"\",\"\",\"\",\"\",\"\"\n";
    pub(super) const EMPTY: &str = "repository,repository_url,scan_id,scan_at,scan_status,branch,project_type,version,issue_id,issue_type,identifier,severity,component,location,issue_state,current_triage,first_seen_at,resolved_at,decision_at,decision_from,decision_to,decision_justification,decision_actor,decision_origin,decision_expires_at,decision_comment,decision_previous_resolved_at,decision_requested_status,decision_rule_id\n";
    pub(super) const PERCENTS: [(f64, &str); 10] = [
        (4.3E-4, "0.043"),
        (0.5, "50"),
        (0.123456, "12.346"),
        (0.0, "0"),
        (1.0, "100"),
        (5.0E-6, "0.001"),
        (4.0E-6, "0"),
        (0.97531, "97.531"),
        (1.49E-5, "0.001"),
        (0.99995, "99.995"),
    ];
}

fn at(text: &str) -> Instant {
    Instant::parse(text).expect("instant")
}

fn decision(
    from: &str,
    to: &str,
    justification: Option<&str>,
    comment: Option<&str>,
    actor: Option<&str>,
    origin: &str,
    occurred_at: &str,
) -> Decision {
    Decision {
        from_status: Some(from.to_owned().into()),
        to_status: to.to_owned().into(),
        justification: justification.map(str::to_owned),
        comment: comment.map(str::to_owned),
        actor: actor.map(str::to_owned),
        origin: Some(origin.to_owned()),
        occurred_at: at(occurred_at),
        expires_at: None,
        scan_id: None,
        version: None,
        previous_resolved_at: None,
        requested_status: None,
        rule_id: None,
    }
}

#[test]
fn the_trail_is_written_as_the_jvm_writes_it() {
    let repository = RepositoryHistory {
        id: 1,
        name: "Café, \"core\"".to_owned(),
        url: "https://***@git.example.com/core.git".to_owned(),
        branch: None,
        version: None,
        project_type: None,
        scan_count: 2,
        last_scan_at: None,
        open_issues: 0,
        decisions: 0,
    };
    let manual = Decision {
        expires_at: Some(at("2026-09-07T09:15:00.120Z")),
        ..decision(
            "under_review",
            "not_affected",
            Some("component_not_present"),
            Some("=HYPERLINK(\"http://x\")\nline two, with a comma"),
            Some("alice"),
            "manual",
            "2026-03-07T09:15:00Z",
        )
    };
    let request = Decision {
        requested_status: Some("will_not_fix".to_owned().into()),
        ..decision(
            "not_affected",
            "pending_approval",
            None,
            Some("\tasked"),
            Some("bob"),
            "manual",
            "2026-03-08T10:00:00.123456Z",
        )
    };
    let reopening = Decision {
        previous_resolved_at: Some(at("2026-03-20T12:00:00Z")),
        ..decision(
            "not_affected",
            "not_affected",
            None,
            None,
            None,
            "reopen",
            "2026-04-01T00:00:00Z",
        )
    };
    let issue = |id,
                 kind: &str,
                 identifier: &str,
                 severity: Option<&str>,
                 package: Option<&str>,
                 version: Option<&str>| ObservedIssue {
        id,
        kind: kind.to_owned().into(),
        identifier: Some(identifier.to_owned()),
        severity: severity.map(str::to_owned).map(Into::into),
        package_name: package.map(str::to_owned),
        package_version: version.map(str::to_owned),
        file_path: None,
        state: "open".to_owned().into(),
        triage_status: None,
        first_seen_at: Some(at("2026-03-03T08:00:00Z")),
        resolved_at: None,
        decisions: Vec::new(),
    };
    let triaged = ObservedIssue {
        triage_status: Some("pending_approval".to_owned().into()),
        decisions: vec![manual, request, reopening],
        ..issue(
            41,
            "vulnerability",
            "CVE-2026-1",
            Some("critical"),
            Some("log4j-core"),
            Some("2.14.1"),
        )
    };
    let untouched = ObservedIssue {
        file_path: Some("src/a,b.py".to_owned()),
        state: "resolved".to_owned().into(),
        first_seen_at: Some(at("2026-03-03T08:00:00.5Z")),
        resolved_at: Some(at("2026-03-05T08:00:00Z")),
        ..issue(42, "sast", "-rule.id", Some("low"), None, None)
    };
    let name_only = ObservedIssue {
        triage_status: Some("under_review".to_owned().into()),
        ..issue(43, "license", "GPL-3.0", None, Some("@scope/pkg"), None)
    };
    let scan = |id, status: &str, created: &str, issues| ScanHistory {
        id,
        status: status.to_owned().into(),
        branch: None,
        version: None,
        project_type: None,
        created_at: at(created),
        duration_ms: None,
        findings_count: 0,
        new_issues_count: 0,
        resolved_issues_count: 0,
        error: None,
        issues,
    };
    let newer = ScanHistory {
        branch: Some("main".to_owned()),
        version: Some("2.4.1".to_owned()),
        project_type: Some("maven".to_owned()),
        ..scan(
            7,
            "completed",
            "2026-03-07T09:00:00Z",
            vec![triaged, untouched],
        )
    };
    let older = scan(6, "failed", "2026-03-03T08:00:00.001Z", vec![name_only]);
    assert_eq!(csv(&repository, &[newer, older]), golden::CSV);
    assert_eq!(csv(&repository, &[]), golden::EMPTY);
}

#[test]
fn a_probability_is_a_percentage_as_the_jvm_rounds_it() {
    for (probability, expected) in golden::PERCENTS {
        assert_eq!(percent(probability), expected, "{probability}");
    }
}
