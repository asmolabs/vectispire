//! Answers several screens read: an issue, the repositories and images, the solutions' tree, the projects.

#![allow(unreachable_pub)]

use serde_json::{Value, json};
use vectispire_domain::rules::Language;
use vectispire_domain::solution_tree::{
    OpenIssues, ProjectNode, SolutionNode, SolutionTree, TargetRef, Unfiled,
};
use vectispire_kernel::instant::Instant;

/// An issue as the backlog and its page carry it, with `overrides` on top.
pub fn issue(overrides: &Value) -> Value {
    let mut issue = json!({
        "id": 41, "repoId": 7, "containerId": null, "fingerprint": "f41", "type": "vulnerability",
        "identifier": "CVE-2021-44228", "packageName": "log4j-core", "packageVersion": "2.14.1",
        "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
        "filePath": "pom.xml", "owaspCategory": "A06:2021", "source": "grype", "tool": null, "toolName": null,
        "toolVersion": null, "importSource": null, "severity": "critical", "epssScore": 0.97, "isKev": true,
        "cvssScore": 10.0, "cvssVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "fixState": "fixed",
        "fixVersions": "2.17.1", "link": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
        "description": "Remote code execution through JNDI lookups.", "state": "open",
        "firstSeenAt": "2026-11-02T08:00:00Z", "lastSeenAt": "2026-12-01T09:30:00Z", "resolvedAt": null,
        "resolutionSeconds": null, "firstSeenScanId": 790, "lastSeenScanId": 812, "timesSeen": 6,
        "triageStatus": "under_review", "triageJustification": null, "triageComment": null, "triagedBy": null,
        "triagedAt": null, "triageExpiresAt": null, "triageRequestedStatus": null, "isDirectDependency": true,
        "line": null, "ticketRef": null, "ticketAttachedBy": null, "ticketUrl": null,
        "targetKind": "repository", "targetName": "payments-api", "slaDueAt": "2026-11-09T08:00:00Z",
        "slaState": "overdue", "slaDays": 7
    });
    if let (Some(base), Some(more)) = (issue.as_object_mut(), overrides.as_object()) {
        for (key, value) in more {
            base.insert(key.clone(), value.clone());
        }
    }
    issue
}

/// Two repositories: one filed in a project and scanned, one never scanned.
pub fn repositories() -> Value {
    json!([
        {"id": 7, "url": "https://github.com/example/payments-api.git", "branch": "main", "name": "payments-api",
         "subPath": null, "displayName": "payments-api", "scanIntervalMinutes": 1440, "scanCron": null,
         "scanManualOnly": false, "schedule": {"mode": "interval", "intervalMinutes": 1440},
         "requiredAgentLabel": null, "sshKeyId": null, "httpsTokenId": "22222222-2222-4222-8222-222222222222",
         "lastScheduledScanAt": "2026-12-01T09:30:00Z",
         "lastScan": {"id": 812, "status": "completed", "createdAt": "2026-12-01T09:30:00Z", "error": null},
         "openIssues": 23, "tier": "TIER_1_MISSION_CRITICAL", "projectId": 11, "projectName": "Checkout",
         "detectedLanguages": ["java"]},
        {"id": 8, "url": "git@example.com:team/ledger.git", "branch": "develop", "name": null, "subPath": null,
         "displayName": "team/ledger", "scanIntervalMinutes": null, "scanCron": null, "scanManualOnly": true,
         "schedule": {"mode": "manual", "intervalMinutes": null}, "requiredAgentLabel": "linux",
         "sshKeyId": "11111111-1111-4111-8111-111111111111", "httpsTokenId": null, "lastScheduledScanAt": null,
         "lastScan": null, "openIssues": 0, "tier": "TIER_3_INTERNAL", "projectId": null, "projectName": null,
         "detectedLanguages": null}
    ])
}

/// One image, its last scan failed.
pub fn containers() -> Value {
    json!([
        {"id": 3, "registry": "registry.example", "imageName": "web", "tag": "1.4",
         "reference": "registry.example/web:1.4", "displayName": "registry.example/web:1.4",
         "scanIntervalMinutes": 60, "scanCron": null, "scanManualOnly": false,
         "schedule": {"mode": "interval", "intervalMinutes": 60}, "requiredAgentLabel": null,
         "lastScheduledScanAt": null,
         "lastScan": {"id": 813, "status": "failed", "createdAt": "2026-12-01T10:00:00Z",
                      "error": "image pull refused"},
         "openIssues": 4, "tier": "TIER_2_BUSINESS_OPERATIONAL", "projectId": null, "projectName": null}
    ])
}

pub fn credential_choices() -> Value {
    json!({
        "sshKeys": [{"id": "11111111-1111-4111-8111-111111111111", "name": "deploy"}],
        "httpsTokens": [{"id": "22222222-2222-4222-8222-222222222222", "name": "forge", "host": "github.com"}]
    })
}

pub fn projects() -> Value {
    json!([{"id": 11, "name": "Checkout"}, {"id": 12, "name": "Ledger"}])
}

fn open() -> OpenIssues {
    OpenIssues {
        critical: 2,
        high: 4,
        medium: 7,
        low: 0,
        negligible: 0,
        unknown: 0,
        total: 13,
    }
}

/// One solution, one project holding the repository 7.
pub fn solution_tree() -> Value {
    serde_json::to_value(SolutionTree {
        solutions: vec![SolutionNode {
            id: 1,
            name: "Shop".into(),
            description: None,
            created_at: Instant::EPOCH,
            partial: false,
            repository_count: 1,
            open_issues: open(),
            projects: vec![ProjectNode {
                id: 11,
                solution_id: 1,
                name: "Checkout".into(),
                description: None,
                created_at: Instant::EPOCH,
                partial: false,
                checklists_visible: true,
                repository_count: 1,
                open_issues: open(),
                repositories: vec![TargetRef {
                    id: 7,
                    name: "payments-api".into(),
                }],
                detected_languages: vec![Language::Java],
                languages_unknown_for: vec![],
                container_count: 0,
                containers: vec![],
            }],
            container_count: 0,
        }],
        unfiled: Unfiled {
            repository_count: 1,
            open_issues: OpenIssues::default(),
            repositories: vec![TargetRef {
                id: 8,
                name: "team/ledger".into(),
            }],
            container_count: 1,
            containers: vec![TargetRef {
                id: 3,
                name: "registry.example/web:1.4".into(),
            }],
        },
    })
    .expect("the tree")
}
