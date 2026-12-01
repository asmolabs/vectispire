//! Values computed by the JVM (`parity/Golden.java`), not by a re-reading of the formula: a
//! test that rebuilds the formula on both sides agrees with itself even when both are wrong.

use chrono::{DateTime, Utc};
use vectispire_domain::audit::{Entry, compute_entry_hash};
use vectispire_domain::digest::canonical_instant;
use vectispire_domain::issue::{FindingIdentity, FindingType};
use vectispire_domain::target::{ContainerId, RepositoryId, ScanTarget};

#[test]
fn fingerprints_match_the_jvm() {
    let package = FindingIdentity {
        target: ScanTarget::Repository(RepositoryId(42)),
        kind: FindingType::Vulnerability,
        identifier: Some("CVE-2024-1"),
        purl: Some("pkg:npm/a"),
        package_name: Some("a"),
        file_path: Some("package-lock.json"),
    };
    assert_eq!(
        package.fingerprint().as_str(),
        "b26a4f83969008b85656f58269491c660ea9497748ee62637f616755c7101ca3"
    );

    let unicode = FindingIdentity {
        target: ScanTarget::Container(ContainerId(7)),
        kind: FindingType::Secret,
        identifier: Some("generic-api-key"),
        purl: None,
        package_name: None,
        file_path: Some("src/é/中文.env"),
    };
    assert_eq!(
        unicode.fingerprint().as_str(),
        "7bd6a37da2e1185731e8b9f785aa461e1f73133b4bbf0ba33de91a9fd9c0f27f"
    );
}

#[test]
fn audit_hashes_match_the_jvm() {
    let at: DateTime<Utc> = "2026-01-01T00:00:01.123456Z".parse().expect("instant");
    assert_eq!(canonical_instant(at), "2026-01-01T00:00:01.123Z");
    let entry = Entry {
        previous_hash: None,
        timestamp: Some(at),
        operation_type: "LOGIN_SUCCESS".into(),
        resource_id: Some("1".into()),
        user_id: Some("alice".into()),
        ip_address: None,
        user_agent: None,
        description: Some("a".into()),
    };
    assert_eq!(
        compute_entry_hash(&entry),
        "8b0eebb0d87d75e5dce25a060f152243465a7448e8e2563b011ba180272559c4"
    );
}
