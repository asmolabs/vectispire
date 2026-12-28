//! The evidence bundle's manifest and audit-trail section against the bytes the JVM wrote — never a
//! re-reading of the format.
//!
//! The constants below are the output of `parity/EvidenceBundle.java`, which writes vectispire-common's
//! `EvidenceBundleManifest` and vectispire-core's `AuditLogEntity`, copied verbatim, with the bundle's own
//! mapper (Jackson 2.22, `JavaTimeModule`, `INDENT_OUTPUT`, dates as text). A client verifying a bundle
//! reads this manifest: every entry's size and SHA-256, the chain's status, the sections withheld.

#![expect(clippy::expect_used)]

use vectispire_domain::evidence_bundle::{
    AuditLine, EvidenceBundleManifest, EvidenceFileEntry, WithheldSection, audit_lines,
};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::jackson_json::to_jackson_pretty_vec as jackson_pretty;

fn at(text: &str) -> Instant {
    Instant::parse(text).expect("an instant")
}

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).expect("utf-8")
}

#[test]
fn the_manifest_is_the_jvm_s_to_the_byte() {
    let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_owned();
    let manifests = [
        EvidenceBundleManifest {
            version: "1.5".into(),
            generated_at: at("2026-06-15T12:00:00Z"),
            generated_by: "alice".into(),
            audit_chain_status: "VERIFIED_INTACT".into(),
            total_audit_log_entries: Some(42),
            files: vec![
                EvidenceFileEntry {
                    path: "00_vectispire_public_key.pub".into(),
                    description: "Vectispire ECDSA P-256 public key, for convenience only".into(),
                    size_bytes: 178,
                    sha256: empty.clone(),
                },
                EvidenceFileEntry {
                    path: "04_attestations/scan_7_not_attested.txt".into(),
                    description: "Why scan 7 carries no attestation".into(),
                    size_bytes: 0,
                    sha256: empty,
                },
            ],
            withheld: Vec::new(),
        },
        EvidenceBundleManifest {
            version: "1.5".into(),
            generated_at: at("2026-06-15T12:00:00.123456Z"),
            generated_by: "bob (API key ci)".into(),
            audit_chain_status: "CHAIN_INTEGRITY_COMPROMISED".into(),
            total_audit_log_entries: None,
            files: Vec::new(),
            withheld: vec![
                WithheldSection {
                    path: "02_immutable_audit_log.jsonl".into(),
                    reason: "The audit trail records every account's actions \u{2014} \"quoted\" \\ \u{1f} \u{e9}".into(),
                },
                WithheldSection {
                    path: "14_compliance_progression.json".into(),
                    reason: "x".into(),
                },
            ],
        },
        EvidenceBundleManifest {
            version: "1.5".into(),
            generated_at: at("2026-01-01T00:00:00.100Z"),
            generated_by: "ciso@vectispire.internal".into(),
            audit_chain_status: "VERIFIED_INTACT".into(),
            total_audit_log_entries: Some(0),
            files: Vec::new(),
            withheld: Vec::new(),
        },
    ];
    for (manifest, expected) in manifests.iter().zip(MANIFESTS) {
        assert_eq!(text(jackson_pretty(manifest).expect("written")), *expected);
    }
}

#[test]
fn the_audit_trail_section_is_the_jvm_s_to_the_byte() {
    let lines = [
        AuditLine {
            id: "0b9c4e5f-1a2b-4c3d-8e9f-0123456789ab"
                .parse()
                .expect("uuid"),
            description: "Certified Audit Evidence Bundle exported".into(),
            operation_type: "REPORT_EXPORTED".into(),
            resource_id: "evidence_vault".into(),
            timestamp: at("2026-06-15T12:00:00.123456Z"),
            user_id: Some("alice (API key ci)".into()),
            ip_address: Some("10.0.0.7".into()),
            user_agent: Some("curl/8 \"x\" \u{1}".into()),
            previous_hash: Some("a".repeat(64)),
            entry_hash: Some("b".repeat(64)),
            erased_by: None,
        },
        AuditLine {
            id: "00000000-0000-0000-0000-000000000001"
                .parse()
                .expect("uuid"),
            description: "R\u{e9}pertoire \u{ab} api \u{bb} \u{2014} ajout\u{e9}".into(),
            operation_type: "SETTING_UPDATED".into(),
            resource_id: "1".into(),
            timestamp: at("2026-01-01T00:00:00Z"),
            user_id: None,
            ip_address: None,
            user_agent: None,
            previous_hash: None,
            entry_hash: None,
            erased_by: None,
        },
    ];
    let expected: String = AUDIT_LINES.iter().map(|line| format!("{line}\n")).collect();
    assert_eq!(text(audit_lines(&lines).expect("written")), expected);
}

pub const MANIFESTS: &[&str] = &[
    "{\n  \"version\" : \"1.5\",\n  \"generatedAt\" : \"2026-06-15T12:00:00Z\",\n  \"generatedBy\" : \"alice\",\n  \"auditChainStatus\" : \"VERIFIED_INTACT\",\n  \"totalAuditLogEntries\" : 42,\n  \"files\" : [ {\n    \"path\" : \"00_vectispire_public_key.pub\",\n    \"description\" : \"Vectispire ECDSA P-256 public key, for convenience only\",\n    \"sizeBytes\" : 178,\n    \"sha256\" : \"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\"\n  }, {\n    \"path\" : \"04_attestations/scan_7_not_attested.txt\",\n    \"description\" : \"Why scan 7 carries no attestation\",\n    \"sizeBytes\" : 0,\n    \"sha256\" : \"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\"\n  } ],\n  \"withheld\" : [ ]\n}",
    "{\n  \"version\" : \"1.5\",\n  \"generatedAt\" : \"2026-06-15T12:00:00.123456Z\",\n  \"generatedBy\" : \"bob (API key ci)\",\n  \"auditChainStatus\" : \"CHAIN_INTEGRITY_COMPROMISED\",\n  \"totalAuditLogEntries\" : null,\n  \"files\" : [ ],\n  \"withheld\" : [ {\n    \"path\" : \"02_immutable_audit_log.jsonl\",\n    \"reason\" : \"The audit trail records every account's actions \u{2014} \\\"quoted\\\" \\\\ \\u001F \u{e9}\"\n  }, {\n    \"path\" : \"14_compliance_progression.json\",\n    \"reason\" : \"x\"\n  } ]\n}",
    "{\n  \"version\" : \"1.5\",\n  \"generatedAt\" : \"2026-01-01T00:00:00.100Z\",\n  \"generatedBy\" : \"ciso@vectispire.internal\",\n  \"auditChainStatus\" : \"VERIFIED_INTACT\",\n  \"totalAuditLogEntries\" : 0,\n  \"files\" : [ ],\n  \"withheld\" : [ ]\n}",
];
pub const AUDIT_LINES: &[&str] = &[
    "{\n  \"id\" : \"0b9c4e5f-1a2b-4c3d-8e9f-0123456789ab\",\n  \"description\" : \"Certified Audit Evidence Bundle exported\",\n  \"operationType\" : \"REPORT_EXPORTED\",\n  \"resourceId\" : \"evidence_vault\",\n  \"timestamp\" : \"2026-06-15T12:00:00.123456Z\",\n  \"userId\" : \"alice (API key ci)\",\n  \"ipAddress\" : \"10.0.0.7\",\n  \"userAgent\" : \"curl/8 \\\"x\\\" \\u0001\",\n  \"previousHash\" : \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\n  \"entryHash\" : \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"\n}",
    "{\n  \"id\" : \"00000000-0000-0000-0000-000000000001\",\n  \"description\" : \"R\u{e9}pertoire \u{ab} api \u{bb} \u{2014} ajout\u{e9}\",\n  \"operationType\" : \"SETTING_UPDATED\",\n  \"resourceId\" : \"1\",\n  \"timestamp\" : \"2026-01-01T00:00:00Z\",\n  \"userId\" : null,\n  \"ipAddress\" : null,\n  \"userAgent\" : null,\n  \"previousHash\" : null,\n  \"entryHash\" : null\n}",
];
