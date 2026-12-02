//! Values computed by the JVM (`parity/Golden.java`), not by a re-reading of the formula: a
//! test that rebuilds the formula on both sides agrees with itself even when both are wrong.

use vectispire_domain::audit::{Entry, compute_entry_hash};
use vectispire_domain::digest::canonical_instant;
use vectispire_domain::instant::Instant;
use vectispire_domain::issue::{FindingIdentity, FindingType};
use vectispire_domain::target::{ContainerId, RepositoryId, ScanTarget, short_name};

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
    let at = Instant::parse("2026-01-01T00:00:01.123456Z").expect("instant");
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

#[test]
fn instants_print_as_java_prints_them() {
    for (input, expected) in [
        ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
        ("2026-01-01T00:00:00.100Z", "2026-01-01T00:00:00.100Z"),
        ("2026-01-01T00:00:00.123400Z", "2026-01-01T00:00:00.123400Z"),
        ("2026-01-01T00:00:00.000001Z", "2026-01-01T00:00:00.000001Z"),
        (
            "2026-01-01T00:00:00.123456789Z",
            "2026-01-01T00:00:00.123456789Z",
        ),
    ] {
        let at = Instant::parse(input).expect("instant");
        assert_eq!(at.java_string(), expected, "{input}");
    }
}

#[test]
fn repository_short_names_match_the_jvm() {
    for (url, expected) in [
        ("https://github.com/org/project.git", "org/project"),
        ("https://token@host/project", "***@host/project"),
        ("ssh://git@host:2222/team/sub/repo.git/", "sub/repo.git"),
        ("git@host:team/subgroup/project", "subgroup/project"),
        ("https://user:pw@gitlab.example/a/b/", "a/b"),
        ("plain", "plain"),
    ] {
        assert_eq!(short_name(url), expected, "{url}");
    }
}

/// `FailureReason.scrub` run by the JVM with Java's own patterns (`parity/Golden.java`): the stored
/// reason of a failed scan reads the same whichever control plane recorded it.
#[test]
fn failure_reasons_are_scrubbed_as_the_jvm_scrubs_them() {
    use vectispire_domain::failure::scrub;
    let secrets = ["S3cr3tValue"];
    for (raw, expected) in [
        (
            "clone failed: https://oauth2:ghp_abcdefghij@github.com/org/repo.git returned 401",
            "clone failed: https://***@github.com/org/repo.git returned 401",
        ),
        (
            "auth Bearer eyJhbGciOi.payload.sig rejected; password=hunter2xyz; api-key: K-123456",
            "auth Bearer *** rejected; password=***; api-key: ***",
        ),
        (
            "key -----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY----- leaked",
            "key [private key removed] leaked",
        ),
        (
            "ssh://git@host/repo and ssh://user:pw@host/repo and sealed:v2:QUJD==",
            "ssh://git@host/repo and ssh://***@host/repo and sealed:***",
        ),
        ("line1\n\tline2\u{0001}  end   ", "line1 line2 end"),
        (
            "the secret S3cr3tValue appears here",
            "the secret *** appears here",
        ),
    ] {
        assert_eq!(scrub(raw, &secrets), expected, "{raw}");
    }
    let long = scrub(&"x".repeat(1200), &secrets);
    assert_eq!(
        long,
        format!("{}…", "x".repeat(999)),
        "999 units and an ellipsis"
    );
}
