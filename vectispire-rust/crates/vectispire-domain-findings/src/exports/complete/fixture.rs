//! The issue the remediation tests start from — behind `test-support` for the report's tests, in the crate above.

use crate::issue_view::IssueView;

/// An issue as the API writes it, with `extra` laid over a minimal open vulnerability.
pub fn issue(extra: serde_json::Value) -> IssueView {
    let mut base: serde_json::Value = serde_json::from_str(
        r#"{
        "id": 7, "repoId": 1, "containerId": null, "fingerprint": "f", "type": "vulnerability",
        "identifier": "CVE-2026-0001", "packageName": "lodash", "packageVersion": "4.17.20",
        "purl": "pkg:npm/lodash@4.17.20", "filePath": null, "owaspCategory": null, "source": "grype",
        "tool": null, "toolName": null, "toolVersion": null, "importSource": null, "severity": "high",
        "epssScore": 0.5, "isKev": true, "cvssScore": 7.5, "cvssVector": "CVSS:3.1/AV:N",
        "fixState": "fixed", "fixVersions": "4.17.21", "link": null, "description": "Prototype pollution.",
        "state": "open", "firstSeenAt": "2026-01-01T00:00:00Z", "lastSeenAt": "2026-01-02T00:00:00Z",
        "resolvedAt": null, "resolutionSeconds": null, "firstSeenScanId": 1, "lastSeenScanId": 2,
        "timesSeen": 2, "triageStatus": "under_review", "triageJustification": null, "triageComment": null,
        "triagedBy": null, "triagedAt": null, "triageExpiresAt": null, "triageRequestedStatus": null,
        "isDirectDependency": true, "line": null, "ticketRef": null, "ticketAttachedBy": null,
        "ticketUrl": null, "suppressedInSource": null
    }"#,
    )
    .unwrap();
    if let (Some(base), Some(extra)) = (base.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            base.insert(key.clone(), value.clone());
        }
    }
    serde_json::from_value(base).unwrap()
}
