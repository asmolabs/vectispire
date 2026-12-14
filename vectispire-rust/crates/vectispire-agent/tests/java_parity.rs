//! What the agent sends, against what the JVM writes and signs: the values below were printed by
//! `java -cp "<Jackson 2.22.4, BouncyCastle 1.86>/*" vectispire-rust/parity/AgentWire.java` — the Java
//! agent's own mapper over copies of the records it writes, and `ResultAttestation`'s Ed25519 over those
//! bytes. Never derived from the Rust formulas.
//!
//! Byte-identical bodies and signatures are what "the JVM verifier accepts the Rust agent" means here:
//! Ed25519 is deterministic, so the JVM's own signature over the same bytes is the one it verifies.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use vectispire_crypto::attestation::{self, Report};
use vectispire_domain::api::FailureReportRequest;
use vectispire_domain::scan_artifacts::{ScanArtifacts, ScanDuration};

const SEED: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";

/// `Duration.ofMillis(m).toString()` on the JVM.
const DURATIONS: [(i64, &str); 20] = [
    (0, "PT0S"),
    (1, "PT0.001S"),
    (999, "PT0.999S"),
    (1000, "PT1S"),
    (1001, "PT1.001S"),
    (12345, "PT12.345S"),
    (60000, "PT1M"),
    (61000, "PT1M1S"),
    (3600000, "PT1H"),
    (3723004, "PT1H2M3.004S"),
    (172800005, "PT48H0.005S"),
    (-1, "PT-0.001S"),
    (-500, "PT-0.5S"),
    (-999, "PT-0.999S"),
    (-1000, "PT-1S"),
    (-1500, "PT-1.5S"),
    (-61001, "PT-1M-1.001S"),
    (-3600000, "PT-1H"),
    (i64::MAX, "PT2562047788015H12M55.807S"),
    (i64::MIN, "PT-2562047788015H-12M-55.808S"),
];

/// Written by the Java agent's mapper (Jackson 2.22.3).
const NOTHING: &str = "{\"sbom\":null,\"project\":null,\"languages\":null,\"dependencies\":null,\"secrets\":null,\"iac\":null,\"sast\":null,\"apiEndpoints\":null,\"apiContracts\":null,\"plugins\":[],\"failures\":[],\"duration\":null,\"evidence\":null}";
/// `ResultAttestation.sign(SEED, 42, NOTHING)`, BouncyCastle.
const NOTHING_SIGNED: &str =
    "tVTfFWiAb8K1/wX6h8FHhIckcFqVQsRFVeVRy3pSQv1aaeLlUutCuSHYQan8eywF6Ykoul9rBv+CynZwImALAA==";

/// Written by the Java agent's mapper (Jackson 2.22.3).
const FOUND_NOTHING: &str = "{\"sbom\":null,\"project\":null,\"languages\":null,\"dependencies\":[],\"secrets\":null,\"iac\":null,\"sast\":null,\"apiEndpoints\":null,\"apiContracts\":null,\"plugins\":[],\"failures\":[{\"step\":\"secrets\",\"reason\":\"gitleaks exited 2\"}],\"duration\":\"PT12.345S\",\"evidence\":null}";
/// `ResultAttestation.sign(SEED, 42, FOUND_NOTHING)`, BouncyCastle.
const FOUND_NOTHING_SIGNED: &str =
    "69iMD5DjFMKv4ZV8jVbK88Z274D9W5aa6D68Vglcl85eTcdzGdxiFKcZXmCog+Y+2GRJLZB1gSqhTx8K+tKiAQ==";

/// Written by the Java agent's mapper (Jackson 2.22.3).
const FULL: &str = "{\"sbom\":{\"artifacts\":[{\"name\":\"left-pad\",\"version\":\"1.3.0\",\"score\":2.5,\"big\":1.0E7,\"tiny\":1.0E-4,\"count\":7,\"tags\":[\"a\",null,true]}],\"source\":{\"type\":\"directory\",\"target\":\"/w\"},\"descriptor\":{\"name\":\"syft\"}},\"project\":{\"type\":\"maven\",\"version\":\"1.2.0\"},\"languages\":[\"java\"],\"dependencies\":[{\"identifier\":\"CVE-2026-0001\",\"severity\":\"HIGH\",\"packageName\":\"left-pad\",\"installedVersion\":\"1.3.0\",\"fixVersions\":\"1.3.1\",\"description\":\"\u{e9} \\u0001 \\\"quoted\\\" back\\\\slash / \u{2028} <tag>\\ttab\\nline\",\"referenceUrl\":\"https://nvd.example/CVE-2026-0001\",\"purl\":\"pkg:npm/left-pad@1.3.0\"},{\"identifier\":null,\"severity\":\"UNKNOWN\",\"packageName\":null,\"installedVersion\":null,\"fixVersions\":\"\",\"description\":null,\"referenceUrl\":null,\"purl\":null}],\"secrets\":[{\"rule\":\"aws-key\",\"description\":\"AWS key\",\"file\":\"src/a.env\",\"line\":3,\"fingerprint\":\"fp-1\"}],\"iac\":[{\"checkId\":\"CKV_1\",\"checkName\":\"Open port\",\"file\":\"main.tf\",\"line\":0,\"guideline\":null,\"resource\":\"aws_sg.x\"}],\"sast\":[{\"ruleId\":\"py.eval\",\"category\":\"security\",\"severity\":\"CRITICAL\",\"confidence\":\"LOW\",\"file\":\"a.py\",\"line\":12,\"message\":\"eval of input\",\"owaspCategory\":\"A03:2021\"}],\"apiEndpoints\":[{\"method\":\"GET\",\"path\":\"/users/{id}\",\"authRequired\":true,\"authType\":\"bearer\",\"visibility\":\"PUBLIC\",\"filePath\":\"src/U.java\",\"lineNumber\":40,\"framework\":\"spring\",\"operationId\":\"getUser\",\"summary\":\"One user\",\"tags\":\"users\",\"sensitivePath\":false},{\"method\":null,\"path\":\"/\",\"authRequired\":false,\"authType\":null,\"visibility\":\"UNKNOWN\",\"filePath\":null,\"lineNumber\":null,\"framework\":null,\"operationId\":null,\"summary\":null,\"tags\":null,\"sensitivePath\":false}],\"apiContracts\":[{\"contractPath\":\"openapi.yaml\",\"format\":\"openapi\",\"title\":\"Users\",\"version\":\"1.0\",\"endpointsCount\":2,\"declaredPaths\":[\"/users\",null]}],\"plugins\":[{\"state\":\"produced\",\"pluginId\":\"licences\",\"manifestDigest\":\"d1g3st\",\"toolName\":\"lic\",\"toolVersion\":\"2.1\",\"findings\":[{\"ruleId\":\"L1\",\"severity\":\"HIGH\",\"file\":\"pom.xml\",\"line\":4,\"message\":\"GPL\"},{\"ruleId\":\"L2\",\"severity\":null,\"file\":null,\"line\":null,\"message\":null}],\"signature\":\"waived\"},{\"state\":\"produced\",\"pluginId\":\"empty\",\"manifestDigest\":\"d2\",\"toolName\":null,\"toolVersion\":null,\"findings\":[],\"signature\":null},{\"state\":\"not_applicable\",\"pluginId\":\"go-only\",\"manifestDigest\":\"d3\",\"languages\":[\"go\",\"python\"]},{\"state\":\"absent\",\"pluginId\":\"crashed\",\"manifestDigest\":\"d4\",\"reason\":\"exit 2\"},{\"state\":\"refused\",\"pluginId\":\"unsigned\",\"manifestDigest\":\"d5\",\"refusal\":\"unsigned\",\"reason\":\"no signer declared\"},{\"state\":\"refused\",\"pluginId\":\"future\",\"manifestDigest\":\"d6\",\"refusal\":null,\"reason\":\"a refusal this version does not name\"}],\"failures\":[{\"step\":\"iac\",\"reason\":\"checkov timed out\"}],\"duration\":\"PT1H2M3.004S\",\"evidence\":{\"scannedCommit\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"imageDigest\":null,\"tools\":[{\"tool\":\"grype\",\"imageRef\":\"anchore/grype:v0.87.0\",\"imageDigest\":\"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"toolVersion\":\"0.87.0\",\"startedAt\":\"2026-12-01T10:00:00.123456Z\",\"endedAt\":\"2026-12-01T10:00:09Z\",\"exitCode\":0,\"details\":{\"databaseGeneration\":\"g\",\"redactedFields\":[\"x\"]},\"raw\":\"H4sIAAECAw==\",\"rawSha256\":\"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\",\"rawBytes\":42,\"rawAbsentReason\":null},{\"tool\":\"checkov\",\"imageRef\":\"bridgecrew/checkov:3\",\"imageDigest\":null,\"toolVersion\":null,\"startedAt\":\"2026-12-01T10:00:10Z\",\"endedAt\":\"2026-12-01T10:01:00.500Z\",\"exitCode\":null,\"details\":{},\"raw\":null,\"rawSha256\":null,\"rawBytes\":null,\"rawAbsentReason\":\"The run did not complete; no output was read.\"}]}}";
/// `ResultAttestation.sign(SEED, 42, FULL)`, BouncyCastle.
const FULL_SIGNED: &str =
    "LfXo/4NQQFdZ3Uc9NZuT6U4f/dCxI3bnA0ehhdltgUUdKLcZKyIoyX1ldBvBYWs6S015PWpOwz0V2FE/B1JKDw==";

/// `ResultAttestation.signFailure(SEED, 42, FAILURE_BODY)`, BouncyCastle.
const FAILURE_BODY: &str = "{\"attempt\":2,\"reason\":\"The clone was refused: host key changed.\",\"kind\":\"permanent\"}";
const FAILURE_SIGNED: &str =
    "hWiAsS718h5cmzsDMBJNQdBOvYPh2+WaKEJpx4oCetgFq/HCbtGGLZIiOdqvJ/IxyK3DcWX1cyDuyvCnktejBg==";

#[test]
fn durations_are_written_as_the_jvm_writes_them() {
    for (millis, jvm) in DURATIONS {
        assert_eq!(
            ScanDuration::from_millis(millis).to_iso8601(),
            jvm,
            "{millis} ms"
        );
        assert_eq!(
            ScanDuration::from_iso8601(jvm).map(ScanDuration::millis),
            Some(millis),
            "and read back: {jvm}"
        );
    }
}

#[test]
fn a_result_is_written_byte_for_byte_as_the_java_agent_writes_it() {
    for (name, jvm) in [
        ("NOTHING", NOTHING),
        ("FOUND_NOTHING", FOUND_NOTHING),
        ("FULL", FULL),
    ] {
        let read = ScanArtifacts::read(jvm.as_bytes())
            .unwrap_or_else(|e| panic!("{name}: {}", e.reason()));
        assert_eq!(read.to_body(), jvm, "{name}");
    }
    // Built here, not read: absent and empty apart, as the executor hands them over.
    let found_nothing = ScanArtifacts {
        asvs_excerpts: None,
        sbom: None,
        project: None,
        languages: None,
        dependencies: Some(Vec::new()),
        secrets: None,
        iac: None,
        sast: None,
        api_endpoints: None,
        api_contracts: None,
        plugins: Vec::new(),
        failures: vec![vectispire_domain::scan_artifacts::Failure {
            step: Some("secrets".into()),
            reason: Some("gitleaks exited 2".into()),
        }],
        duration: Some(ScanDuration::from_millis(12_345)),
        evidence: None,
    };
    assert_eq!(found_nothing.to_body(), FOUND_NOTHING);
}

#[test]
fn a_result_and_a_failure_report_are_signed_as_the_jvm_signs_them() {
    for (body, jvm) in [
        (NOTHING, NOTHING_SIGNED),
        (FOUND_NOTHING, FOUND_NOTHING_SIGNED),
        (FULL, FULL_SIGNED),
    ] {
        assert_eq!(
            attestation::sign(Report::Result, SEED, 42, body.as_bytes()).as_deref(),
            Some(jvm)
        );
    }
    // The failure report as this agent writes it, and the JVM's signature over those bytes.
    let written = serde_json::to_string(&FailureReportRequest {
        attempt: Some(2),
        reason: Some("The clone was refused: host key changed.".into()),
        kind: Some("permanent".into()),
    })
    .unwrap();
    assert_eq!(written, FAILURE_BODY);
    assert_eq!(
        attestation::sign(Report::Failure, SEED, 42, written.as_bytes()).as_deref(),
        Some(FAILURE_SIGNED)
    );
    let pinned = attestation::public_key(SEED).unwrap();
    assert!(attestation::verify(
        Report::Failure,
        &pinned,
        42,
        written.as_bytes(),
        Some(FAILURE_SIGNED)
    ));
}
