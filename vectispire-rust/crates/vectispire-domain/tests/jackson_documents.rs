//! Every document Java hashed, signed or stored, written through `jackson_json` from its derived structs,
//! pinned byte for byte on an input that carries what Jackson spells unlike `serde_json` — control
//! characters in upper-case `\u00XX`, the short escapes, `/`, DEL, U+2028 and astral characters written as
//! they are, doubles as `Double.toString` — and every `null` Java writes.
//!
//! The bytes are those the hand-written writers produced before the documents moved to derived structs
//! (compared on 3,000 generated inputs per document, identical), and those writers were proven against
//! Jackson 2.22.4 (`parity/AgentWire.java`, `parity/Checklists.java`, `parity/ApiInventory.java`).
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use serde_json::json;
use vectispire_domain::api_inventory::{StoredEndpoint, openapi_document};
use vectispire_domain::checklists::answers::MeasurementOutcome;
use vectispire_domain::checklists::measurement::{
    ChangeReviewEvidence, EvidenceStatus, Figure, Look, Measurement, MergedChange, NoDataReason,
    RepositoryEvidence, ReviewHistory, ReviewSettings, Source,
};
use vectispire_domain::scan_artifacts::ScanArtifacts;
use vectispire_kernel::instant::Instant;

/// What a document's string member may hold.
const TRICKY: &str = "q\"\\/\u{1}\u{1f}\u{b}\u{8}\u{c}\r\t\n\u{7f}é\u{2028}😀";
/// `TRICKY` as Jackson writes it.
const WRITTEN: &str = "\"q\\\"\\\\/\\u0001\\u001F\\u000B\\b\\f\\r\\t\\n\u{7f}é\u{2028}😀\"";

fn at() -> Instant {
    Instant::from_unix_millis(1_790_416_800_120).unwrap()
}

#[test]
fn the_agent_result_body() {
    let body = json!({
        "sbom": {"artifacts": [0.00015, 1e7, -3, TRICKY], "z": null, "a": {}},
        "project": {"type": TRICKY},
        "languages": [TRICKY, "java"],
        "dependencies": [{"identifier": TRICKY, "severity": "HIGH"}],
        "secrets": [
            {"rule": TRICKY, "line": 3},
            {"rule": "r", "line": 4, "suppressedInSource": TRICKY}
        ],
        "sast": [],
        "apiEndpoints": [{"method": "get", "path": "admin/x", "lineNumber": 9}],
        "apiContracts": [{"endpointsCount": 2, "declaredPaths": [TRICKY, null]}],
        "plugins": [
            {"state": "produced", "pluginId": TRICKY, "signature": "waived",
             "findings": [{"ruleId": TRICKY, "severity": "LOW", "line": null}]},
            {"state": "not_applicable", "pluginId": "p", "languages": ["python", "java"]},
            {"state": "absent", "reason": TRICKY},
            {"state": "refused", "pluginId": "p", "refusal": "unsigned"}
        ],
        "failures": [{"step": TRICKY}],
        "duration": "PT1.5S"
    });
    let artifacts = ScanArtifacts::read(body.to_string().as_bytes()).unwrap();
    let w = WRITTEN;
    assert_eq!(
        artifacts.to_body(),
        [
            format!(r#"{{"sbom":{{"artifacts":[1.5E-4,1.0E7,-3,{w}],"z":null,"a":{{}}}},"#),
            format!(r#""project":{{"type":{w},"version":null}},"languages":["java",{w}],"#),
            format!(
                r#""dependencies":[{{"identifier":{w},"severity":"HIGH","packageName":null,"installedVersion":null,"fixVersions":null,"description":null,"referenceUrl":null,"purl":null}}],"#
            ),
            format!(
                r#""secrets":[{{"rule":{w},"description":null,"file":null,"line":3,"fingerprint":null}},{{"rule":"r","description":null,"file":null,"line":4,"fingerprint":null,"suppressedInSource":{w}}}],"#
            ),
            r#""iac":null,"sast":[],"#.to_owned(),
            r#""apiEndpoints":[{"method":"GET","path":"/admin/x","authRequired":false,"authType":null,"visibility":"UNKNOWN","filePath":null,"lineNumber":9,"framework":null,"operationId":null,"summary":null,"tags":null,"sensitivePath":true}],"#.to_owned(),
            format!(
                r#""apiContracts":[{{"contractPath":null,"format":null,"title":null,"version":null,"endpointsCount":2,"declaredPaths":[{w},null]}}],"#
            ),
            format!(
                r#""plugins":[{{"state":"produced","pluginId":{w},"manifestDigest":null,"toolName":null,"toolVersion":null,"findings":[{{"ruleId":{w},"severity":"LOW","file":null,"line":null,"message":null}}],"signature":"waived"}},"#
            ),
            r#"{"state":"not_applicable","pluginId":"p","manifestDigest":null,"languages":["java","python"]},"#.to_owned(),
            format!(r#"{{"state":"absent","pluginId":null,"manifestDigest":null,"reason":{w}}},"#),
            r#"{"state":"refused","pluginId":"p","manifestDigest":null,"refusal":"unsigned","reason":null}],"#.to_owned(),
            format!(r#""failures":[{{"step":{w},"reason":null}}],"duration":"PT1.5S","evidence":null}}"#),
        ]
        .concat()
    );
    assert_eq!(
        artifacts.sbom.as_ref().unwrap().column(),
        format!(r#"{{"artifacts":[1.5E-4,1.0E7,-3,{w}],"z":null,"a":{{}}}}"#)
    );
    assert_eq!(
        vectispire_domain::scan_result::plugin_steps(&artifacts.plugins).unwrap(),
        [
            format!(
                r#"[{{"pluginId":{w},"manifestDigest":null,"state":"produced","findings":1,"languages":[],"reason":null,"refusal":null,"signature":"waived"}},"#
            ),
            r#"{"pluginId":"p","manifestDigest":null,"state":"not_applicable","findings":null,"languages":["java","python"],"reason":null,"refusal":null,"signature":null},"#.to_owned(),
            format!(
                r#"{{"pluginId":null,"manifestDigest":null,"state":"absent","findings":null,"languages":[],"reason":{w},"refusal":null,"signature":null}},"#
            ),
            r#"{"pluginId":"p","manifestDigest":null,"state":"refused","findings":null,"languages":[],"reason":null,"refusal":"unsigned","signature":null}]"#.to_owned(),
        ]
        .concat()
    );
}

#[test]
fn a_measurement_s_evidence() {
    let measurement = Measurement {
        outcome: MeasurementOutcome::NoData,
        reason: Some(NoDataReason::StepAbsent),
        as_of: Some(at()),
        repositories: vec![
            RepositoryEvidence {
                repository_id: 7,
                scope: Some(TRICKY.to_owned()),
                status: EvidenceStatus::Lacking(NoDataReason::StepAbsent),
                look: Some(Look {
                    source: Source::SarifImport,
                    id: -2,
                    at: at(),
                    digest: None,
                }),
                met: Some(false),
                detail: Some(TRICKY.to_owned()),
            },
            RepositoryEvidence {
                repository_id: 8,
                scope: None,
                status: EvidenceStatus::NotApplicable,
                look: None,
                met: None,
                detail: None,
            },
        ],
        figures: vec![Figure {
            scope: TRICKY.to_owned(),
            severity: "all".to_owned(),
            open: 3,
            resolved: 0,
            met: None,
            detail: None,
        }],
        summary: TRICKY.to_owned(),
    };
    let w = WRITTEN;
    assert_eq!(
        measurement.evidence_json(),
        [
            r#"{"outcome":"no_data","reason":"step_absent","asOf":"2026-09-26T10:00:00.120Z","repositories":["#,
            &format!(
                r#"{{"repositoryId":7,"scope":{w},"status":"step_absent","source":"sarif_import","sourceId":-2,"at":"2026-09-26T10:00:00.120Z","digest":null,"met":false,"detail":{w}}},"#
            ),
            r#"{"repositoryId":8,"scope":null,"status":"not_applicable","source":null,"sourceId":null,"at":null,"digest":null,"met":null,"detail":null}],"#,
            &format!(
                r#""figures":[{{"scope":{w},"severity":"all","open":3,"resolved":0,"met":null,"detail":null}}],"summary":{w}}}"#
            ),
        ]
        .concat()
    );
}

#[test]
fn a_forge_reading() {
    let mut reading = ChangeReviewEvidence {
        forge: "gitlab".to_owned(),
        project: TRICKY.to_owned(),
        branch: "main".to_owned(),
        window_days: 90,
        settings: Some(ReviewSettings {
            required_approvals: -1,
            author_approval_prevented: true,
            direct_push_refused: false,
            described: TRICKY.to_owned(),
        }),
        settings_unread: None,
        history: Some(ReviewHistory {
            complete: false,
            changes: vec![MergedChange {
                reference: TRICKY.to_owned(),
                merged_at: at(),
                peer_approvals: 2,
                author_approved: false,
            }],
        }),
        history_unread: Some(TRICKY.to_owned()),
    };
    let w = WRITTEN;
    assert_eq!(
        reading.json(),
        format!(
            r#"{{"forge":"gitlab","project":{w},"branch":"main","windowDays":90,"settings":{{"requiredApprovals":-1,"authorApprovalPrevented":true,"directPushRefused":false,"described":{w}}},"settingsUnread":null,"history":{{"complete":false,"changes":[{{"reference":{w},"mergedAt":"2026-09-26T10:00:00.120Z","peerApprovals":2,"authorApproved":false}}]}},"historyUnread":{w}}}"#
        )
    );
    reading.settings = None;
    reading.history = None;
    reading.settings_unread = Some("403".to_owned());
    assert_eq!(
        reading.json(),
        format!(
            r#"{{"forge":"gitlab","project":{w},"branch":"main","windowDays":90,"settings":null,"settingsUnread":"403","history":null,"historyUnread":{w}}}"#
        )
    );
}

#[test]
fn the_synthesized_openapi_document() {
    let endpoint = StoredEndpoint {
        id: 1,
        scan_id: 1,
        repository_id: Some(1),
        http_method: "GET".to_owned(),
        path: format!("/{TRICKY}"),
        auth_required: false,
        auth_type: None,
        visibility: vectispire_kernel::lenient::Lenient::read("PUBLIC"),
        file_path: None,
        line_number: None,
        framework: None,
        operation_id: Some("op".to_owned()),
        summary: Some(TRICKY.to_owned()),
        tags: None,
        created_at: Instant::EPOCH,
    };
    let w = WRITTEN;
    let path = format!("\"/{}", &WRITTEN[1..]);
    assert_eq!(
        openapi_document(&[endpoint]),
        format!(
            "{{\n  \"openapi\" : \"3.0.3\",\n  \"info\" : {{\n    \"title\" : \"Vectispire Synthesized API Inventory\",\n    \"version\" : \"1.0.0\",\n    \"description\" : \"Automatically generated by Vectispire Attack Surface Discovery\"\n  }},\n  \"paths\" : {{\n    {path} : {{\n      \"get\" : {{\n        \"summary\" : {w},\n        \"operationId\" : \"op\",\n        \"responses\" : {{\n          \"200\" : {{\n            \"description\" : \"OK response\"\n          }}\n        }}\n      }}\n    }}\n  }}\n}}"
        )
    );
}

#[test]
fn the_identifiers_a_review_showed_and_a_webhook_body() {
    assert_eq!(
        vectispire_domain::owasp::review::write_identifiers(&[
            TRICKY.to_owned(),
            "CVE-1".to_owned()
        ]),
        format!(r#"[{WRITTEN},"CVE-1"]"#)
    );
    assert_eq!(
        vectispire_domain::owasp::review::write_identifiers(&[]),
        "[]"
    );
    assert_eq!(
        vectispire_domain::notifications::jackson_json(
            &json!({"text": TRICKY, "score": 9.8, "count": 3, "ratio": 0.0001, "none": null})
        ),
        format!(r#"{{"text":{WRITTEN},"score":9.8,"count":3,"ratio":1.0E-4,"none":null}}"#)
    );
}

/// `t_semgrep_rule_set.files` and a plugin's stored manifest: Java stored both through its `ObjectMapper`.
#[test]
fn a_rule_set_s_stored_files_and_a_plugin_s_stored_manifest() {
    use vectispire_domain::rule_set::AcceptedSet;
    use vectispire_domain::rules::StoredFile;
    let set = AcceptedSet {
        name: "set".to_owned(),
        files: vec![StoredFile {
            path: "rule-0001.yaml".to_owned(),
            original_name: None,
            content: Some(TRICKY.to_owned()),
        }],
        content_hash: String::new(),
        rule_count: 1,
        file_count: 1,
        size_bytes: 1,
    };
    assert_eq!(
        set.files_json().unwrap(),
        format!(r#"[{{"path":"rule-0001.yaml","originalName":null,"content":{WRITTEN}}}]"#)
    );
    let manifest: vectispire_domain::plugins::PluginManifest =
        serde_json::from_value(json!({"id": "p", "name": TRICKY, "image": "i", "output": "sarif"}))
            .unwrap();
    let written = vectispire_kernel::jackson_json::to_jackson_string(&manifest);
    assert!(
        written.contains(&format!(r#""name":{WRITTEN}"#)),
        "{written}"
    );
}
