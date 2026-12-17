//! Curated deterministic mapping from CWE numbers and built-in finding types to OWASP ASVS 5.0.0
//! requirement identifiers.
//!
//! **Surgical by design**: only high-confidence, unambiguous CWE → ASVS 5.0 correspondences live here so
//! deterministic `NO` suggestions stay trustworthy. Every target ID is verified against the embedded
//! ASVS 5.0.0 catalogue in tests (`asvs::tests`).

use crate::issue::{FindingType, Severity};
use crate::owasp_tag::{parse_asvs_refs, parse_cwes};
use std::collections::BTreeMap;
use std::sync::LazyLock;
use vectispire_kernel::digest::sha256_hex;

/// Version label for the deterministic ruleset recorded on views and exports.
pub const RULESET_LABEL: &str = "asvs-5.0-deterministic-v1";

/// Unambiguous `(cwe_number, &[asvs_5_0_req_ids])` mappings.
pub const CWE_TO_ASVS: &[(u32, &[&str])] = &[
    // V1 Encoding, Sanitization & Injection
    (79, &["V1.2.1", "V3.2.2"]),
    (89, &["V1.2.4"]),
    (78, &["V1.2.5"]),
    (90, &["V1.2.6"]),
    (643, &["V1.2.7"]),
    (94, &["V1.3.2"]),
    (95, &["V1.3.2"]),
    (917, &["V1.3.2"]),
    (918, &["V1.3.6"]),
    (1336, &["V1.3.7"]),
    (134, &["V1.3.10"]),
    (611, &["V1.5.1"]),
    (502, &["V1.5.2"]),
    // V3 Web Frontend Security
    (614, &["V3.3.1"]),
    (1004, &["V3.3.4"]),
    (942, &["V3.4.2"]),
    (1021, &["V3.4.6"]),
    (352, &["V3.5.1"]),
    (601, &["V3.7.2"]),
    // V5 File Handling
    (22, &["V5.3.2"]),
    (23, &["V5.3.2"]),
    (73, &["V5.3.2"]),
    (434, &["V5.3.1"]),
    // V8 Authorization
    (284, &["V8.3.1"]),
    (285, &["V8.2.2", "V8.3.1"]),
    (639, &["V8.2.2"]),
    (862, &["V8.3.1"]),
    (863, &["V8.2.2"]),
    // V9 Self-contained Tokens
    (347, &["V9.1.1"]),
    // V11 Cryptography
    (327, &["V11.3.1", "V11.3.2"]),
    (328, &["V11.4.1"]),
    (916, &["V11.4.2"]),
    (330, &["V11.5.1"]),
    (338, &["V11.5.1"]),
    // V12 Secure Communication
    (295, &["V12.3.2"]),
    (319, &["V12.2.1", "V12.3.1"]),
    // V13 Configuration & Secrets
    (259, &["V13.3.1"]),
    (321, &["V13.3.1"]),
    (798, &["V13.3.1"]),
    (489, &["V13.4.2"]),
    // V15 Secure Coding & Architecture
    (400, &["V15.2.2"]),
    (770, &["V15.2.2"]),
    (1333, &["V15.2.2"]),
    (915, &["V15.3.3"]),
    (1321, &["V15.3.6"]),
    // V16 Security Logging & Error Handling
    (117, &["V16.4.1"]),
    (209, &["V16.5.1"]),
    (215, &["V16.5.1"]),
    (532, &["V16.2.5"]),
];

static RULESET_DIGEST: LazyLock<String> = LazyLock::new(|| {
    let mut canonical = String::from(RULESET_LABEL);
    canonical.push('\n');
    for (cwe, reqs) in CWE_TO_ASVS {
        canonical.push_str(&format!("CWE-{cwe}:"));
        canonical.push_str(&reqs.join(","));
        canonical.push('\n');
    }
    sha256_hex(&canonical)
});

/// Stable SHA-256 digest of the deterministic CWE → ASVS 5.0 mapping table.
#[must_use]
pub fn ruleset_version() -> &'static str {
    &RULESET_DIGEST
}

/// Returns `(req_id, matched_by)` pairs for one open finding, deduplicated per `req_id` with explicit
/// `asvs_refs` taking precedence over CWE mappings and built-in finding types.
#[must_use]
pub fn match_finding(
    kind: FindingType,
    severity: Severity,
    kev: bool,
    cwes: Option<&str>,
    asvs_refs: Option<&str>,
) -> Vec<(String, String)> {
    let mut by_req: BTreeMap<String, String> = BTreeMap::new();

    // 1. Explicit ASVS 5.0 tags declared on the rule or SARIF result.
    for req in parse_asvs_refs(asvs_refs) {
        if super::catalogue::is_valid_req_id(&req) {
            let reason = format!("ASVS:{req}");
            by_req.entry(req).or_insert(reason);
        }
    }

    // 2. Curated CWE -> ASVS 5.0 mappings.
    for cwe in parse_cwes(cwes) {
        if let Some((_, reqs)) = CWE_TO_ASVS.iter().find(|(num, _)| *num == cwe) {
            for &req in *reqs {
                by_req
                    .entry(req.to_owned())
                    .or_insert_with(|| format!("CWE-{cwe}"));
            }
        }
    }

    // 3. Built-in finding types whose semantics directly contradict one ASVS 5.0 control.
    match kind {
        FindingType::Secret => {
            by_req
                .entry("V13.3.1".to_owned())
                .or_insert_with(|| "SECRET".to_owned());
        }
        FindingType::Vulnerability
            if kev || matches!(severity, Severity::Critical | Severity::High) =>
        {
            by_req
                .entry("V15.2.1".to_owned())
                .or_insert_with(|| "SCA".to_owned());
        }
        _ => {}
    }

    by_req.into_iter().collect()
}
