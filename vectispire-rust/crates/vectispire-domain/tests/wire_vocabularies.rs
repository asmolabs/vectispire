//! The views whose vocabularies are typed (`IssueView`, `BacklogEntry`, `UserSummary`, the scorecard's grading)
//! answer **the same bytes** as when they held `String`s: each document below was written by the `String` version
//! of these types (2.0.0 before the change) and must come back unchanged from a read and a write — the known
//! spellings through their enum, the unknown ones (`HIGH`, a hand-edited `reopened`) through `Lenient::Unknown`.
//! The CI/CD API reads them; a byte that moves is a broken client. The issue's five acceptance fields of 2.1
//! (`triageRequestedBy` … `triageApproval`, lot I §4) are additive: appended, the bytes before them unchanged.

#![expect(clippy::expect_used)]

use serde::Serialize;
use serde::de::DeserializeOwned;

fn unchanged<T: DeserializeOwned + Serialize>(document: &str) {
    let read: T = serde_json::from_str(document).expect("the document reads");
    assert_eq!(
        serde_json::to_string(&read).expect("the value writes"),
        document,
        "{} rewrote its document",
        std::any::type_name::<T>()
    );
}

const ISSUE_KNOWN: &str = r#"{"id":7,"repoId":3,"containerId":null,"fingerprint":"f00d","type":"vulnerability","identifier":"CVE-2026-1","packageName":"lodash","packageVersion":"4.17.20","purl":null,"filePath":null,"owaspCategory":null,"source":null,"tool":"grype","toolName":null,"toolVersion":null,"importSource":null,"severity":"high","epssScore":0.5,"isKev":false,"cvssScore":7.5,"cvssVector":null,"fixState":null,"fixVersions":null,"link":null,"description":null,"state":"open","firstSeenAt":"2026-12-01T10:00:00Z","lastSeenAt":"2026-12-02T10:00:00Z","resolvedAt":null,"resolutionSeconds":null,"firstSeenScanId":1,"lastSeenScanId":2,"timesSeen":2,"triageStatus":"under_review","triageJustification":null,"triageComment":null,"triagedBy":null,"triagedAt":null,"triageExpiresAt":null,"triageRequestedStatus":"not_affected","isDirectDependency":true,"line":null,"ticketRef":null,"ticketAttachedBy":null,"ticketUrl":null,"suppressedInSource":null,"triageRuleId":12,"triageRequestedBy":null,"triageRequestedAt":null,"triageApprovedBy":null,"triageApprovedAt":null,"triageApproval":null}"#;

/// What Java or a hand left in the columns: an upper-case severity, a state and a status no variant spells, a
/// type of a later version.
const ISSUE_UNKNOWN: &str = r#"{"id":8,"repoId":null,"containerId":4,"fingerprint":"beef","type":"malware","identifier":null,"packageName":null,"packageVersion":null,"purl":null,"filePath":null,"owaspCategory":null,"source":null,"tool":null,"toolName":null,"toolVersion":null,"importSource":null,"severity":"HIGH","epssScore":null,"isKev":true,"cvssScore":null,"cvssVector":null,"fixState":null,"fixVersions":null,"link":null,"description":null,"state":"reopened","firstSeenAt":"2026-12-01T10:00:00Z","lastSeenAt":"2026-12-01T10:00:00Z","resolvedAt":null,"resolutionSeconds":null,"firstSeenScanId":null,"lastSeenScanId":null,"timesSeen":1,"triageStatus":" Affected","triageJustification":null,"triageComment":null,"triagedBy":null,"triagedAt":null,"triageExpiresAt":null,"triageRequestedStatus":null,"isDirectDependency":null,"line":null,"ticketRef":null,"ticketAttachedBy":null,"ticketUrl":null,"suppressedInSource":null,"triageRuleId":null,"triageRequestedBy":null,"triageRequestedAt":null,"triageApprovedBy":null,"triageApprovedAt":null,"triageApproval":null}"#;

#[test]
fn an_issue_answers_the_bytes_it_answered_as_strings() {
    use vectispire_domain::issue_view::{BacklogEntry, IssueView};
    unchanged::<IssueView>(ISSUE_KNOWN);
    unchanged::<IssueView>(ISSUE_UNKNOWN);
    let entry = format!(
        r#"{},"targetKind":"repository","targetName":"api","slaDueAt":"2026-12-31T10:00:00Z","slaState":"on_time","slaDays":30}}"#,
        ISSUE_KNOWN.trim_end_matches('}')
    );
    unchanged::<BacklogEntry>(&entry);
}

#[test]
fn a_sighting_and_a_decision_answer_the_bytes_they_answered_as_strings() {
    use vectispire_domain::issue_view::{Sighting, TriageDecision};
    unchanged::<Sighting>(
        r#"{"scanId":2,"status":"completed","branch":"main","version":null,"scannedAt":"2026-12-02T10:00:00Z","severity":"high"}"#,
    );
    unchanged::<Sighting>(
        r#"{"scanId":3,"status":"COMPLETED","branch":"main","version":"1.2","scannedAt":"2026-12-02T10:00:00Z","severity":"Critical"}"#,
    );
    unchanged::<TriageDecision>(
        r#"{"fromStatus":"under_review","toStatus":"not_affected","justification":null,"comment":null,"actor":"ada","origin":null,"occurredAt":null,"expiresAt":null,"scanId":null,"version":null,"previousResolvedAt":null,"requestedStatus":null,"ruleId":null}"#,
    );
    unchanged::<TriageDecision>(
        r#"{"fromStatus":"OPEN","toStatus":"wontfix","justification":null,"comment":null,"actor":null,"origin":null,"occurredAt":null,"expiresAt":null,"scanId":null,"version":null,"previousResolvedAt":null,"requestedStatus":"fixed","ruleId":null}"#,
    );
}

/// `view` (the account's simplified or normal view, V17) and `language` (its chosen language, V18) are
/// additive as the issue's acceptance fields are: appended, the bytes before them unchanged.
#[test]
fn the_signed_in_account_answers_the_bytes_it_answered_as_a_string() {
    unchanged::<vectispire_domain::api::UserSummary>(
        r#"{"username":"ada","displayName":null,"role":"SECURITY_CHAMPION","mustChangePassword":false,"mfaEnabled":true,"secondFactorRequired":false,"view":"normal","language":null}"#,
    );
}

/// A scan's status, typed since: the CI/CD API's scan list and detail, the dashboard's latest scans. Java's
/// `cancelled` and a hand's capitals have no variant and come back as written.
#[test]
fn a_scan_answers_the_bytes_it_answered_as_a_string() {
    use vectispire_domain::posture::dashboard::RecentScan;
    use vectispire_domain::scan_view::ScanSummary;
    for status in ["completed", "pending", "cancelled", "COMPLETED"] {
        unchanged::<ScanSummary>(&format!(
            r#"{{"id":4,"status":"{status}","branch":"main","createdAt":"2026-12-02T10:00:00Z","durationMs":null,"findingsCount":3,"newIssuesCount":1,"resolvedIssuesCount":0,"error":null,"claimedBy":"agent-1","attempts":1,"notBefore":null,"targetKind":"repository","targetId":3,"targetName":"api"}}"#
        ));
        unchanged::<RecentScan>(&format!(
            r#"{{"id":4,"repoId":3,"containerId":null,"targetKind":"repository","targetName":"api — main","status":"{status}","findingsCount":3,"error":null,"createdAt":"2026-12-02T10:00:00Z"}}"#
        ));
    }
}

/// A scan's findings, typed since — a scanner's upper-case severity and a type of a later version come back as
/// written — and a trigger's answer, which is computed and always `pending`.
#[test]
fn a_finding_and_a_queued_scan_answer_the_bytes_they_answered_as_strings() {
    use vectispire_domain::scan_view::{FindingView, QueuedScan};
    for (kind, severity) in [
        ("vulnerability", r#""high""#),
        ("secret", "null"),
        ("malware", r#""HIGH""#),
    ] {
        unchanged::<FindingView>(&format!(
            r#"{{"id":9,"type":"{kind}","severity":{severity},"identifier":"CVE-1","packageName":null,"packageVersion":null,"fixVersions":null,"filePath":"a.js","line":3,"description":null,"link":null,"tool":"grype","toolName":null,"toolVersion":null}}"#
        ));
    }
    unchanged::<QueuedScan>(r#"{"id":12,"status":"pending"}"#);
}

/// Typed on 11/12/2026: an integration key's scopes and restriction, an agent's credentials mode, a listed
/// policy's kind — the first two read from columns (an unknown spelling comes back as written), the third
/// computed. The documents are the `String` versions' bytes.
#[test]
fn a_key_an_agent_and_a_policy_answer_the_bytes_they_answered_as_strings() {
    use vectispire_domain::agent_admin::AgentSummary;
    use vectispire_domain::api::GatePolicyView;
    use vectispire_domain::api_key_admin::ApiKeySummary;
    for (scopes, kind) in [
        (r#"["read","scan"]"#, r#""repository""#),
        (r#"["sarif_import","quantum"," read"]"#, r#""project""#),
        ("[]", "null"),
    ] {
        unchanged::<ApiKeySummary>(&format!(
            r#"{{"id":"1b4e28ba-2fa1-11d2-883f-0016d3cca427","name":"ci","prefix":"zsk_ab12","scopes":{scopes},"targetKind":{kind},"targetId":4,"targetLabel":"payments","owner":"alice","createdAt":"2026-01-01T00:00:00Z","lastUsedAt":null,"expiresAt":null,"expired":false}}"#
        ));
    }
    for mode in ["delegated", "local", "LOCAL"] {
        unchanged::<AgentSummary>(&format!(
            r#"{{"id":"6f1c1a52-6a0e-4a35-9a43-0d3c2b1a0001","name":"edge-7","description":null,"kind":"remote","enabled":true,"credentialsMode":"{mode}","labels":"gpu","sealsCredentials":false,"signsResults":true,"maxConcurrent":2,"hostname":"runner-7","platform":null,"scansAnotherVariant":false,"version":null,"contractVersion":"1","lastSeenAt":"2026-06-01T12:00:00Z","online":true,"runningScans":1,"executors":null,"executorsReportedAt":null}}"#
        ));
    }
    for kind in ["built_in", "global", "repository", "container"] {
        unchanged::<GatePolicyView>(&format!(
            r#"{{"kind":"{kind}","targetId":null,"targetName":null,"version":0,"failOnSeverity":"high","failOnKev":true,"fixableOnly":false,"includeTriaged":false,"includeAiReview":false,"failOnUncoveredLanguages":false,"includePlugins":false,"note":null,"createdBy":null,"createdAt":null}}"#
        ));
    }
}
