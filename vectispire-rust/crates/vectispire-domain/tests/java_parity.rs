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

// ---- Repository URLs: `RepositoryUrl`, `LinkLocalHosts`, `IpAddresses` and `GitHostAllowlist`, run by
// the JVM with `java.net.URI` and `InetAddress.ofLiteral` (the `URL_*`, `NORMALIZE_HOST`, `HAS_HOST` and
// `ALLOWLIST_*` lines of `parity/Golden.java`, JDK 25.0.4). Whether a scan's task is handed to an agent
// depends on these answers, and `URL_IDENTITY` is stored in `t_repository.url_identity`.

use vectispire_domain::git_hosts::GitHostAllowlist;
use vectispire_domain::repository_url::{self, HostName};

struct UrlCase {
    url: &'static str,
    validate: Option<&'static str>,
    host: Option<&'static str>,
    port: Option<u32>,
    identity: Option<&'static str>,
    https: bool,
    credential: bool,
}

#[test]
fn repository_urls_are_read_as_the_jvm_reads_them() {
    for case in URLS {
        let url = case.url;
        let refusal = repository_url::validate(url).err().map(|r| r.to_string());
        assert_eq!(refusal.as_deref(), case.validate, "validate {url:?}");
        assert_eq!(
            repository_url::host(url).as_deref(),
            case.host,
            "host {url:?}"
        );
        assert_eq!(repository_url::port(url), case.port, "port {url:?}");
        assert_eq!(
            repository_url::identity(url).as_deref(),
            case.identity,
            "identity {url:?}"
        );
        assert_eq!(repository_url::is_https(url), case.https, "https {url:?}");
        assert_eq!(
            repository_url::carries_credential(url),
            case.credential,
            "credential {url:?}"
        );
    }
}

#[test]
fn hosts_are_normalized_as_the_jvm_normalizes_them() {
    for &(host, expected) in NORMALIZED_HOSTS {
        let normalized = HostName::parse(host)
            .map(|h| h.to_string())
            .map_err(|e| e.to_string());
        assert_eq!(
            normalized
                .as_ref()
                .map(String::as_str)
                .map_err(String::as_str),
            expected,
            "{host:?}"
        );
    }
    for &(url, host, expected) in HAS_HOST {
        assert_eq!(
            repository_url::has_host(url, host),
            expected,
            "{url:?} {host:?}"
        );
    }
}

#[test]
fn allowlists_decide_as_the_jvm_decides() {
    for &(configured, expected) in ALLOWLISTS {
        let parsed = GitHostAllowlist::parse(configured)
            .map(|list| {
                let entries = list
                    .entries()
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>();
                (entries.join(", "), list.restricts())
            })
            .map_err(|e| e.to_string());
        assert_eq!(
            parsed
                .as_ref()
                .map(|(e, r)| (e.as_str(), *r))
                .map_err(String::as_str),
            expected,
            "{configured:?}"
        );
    }
    let list = |configured: &str| {
        GitHostAllowlist::parse(configured).unwrap_or_else(|e| panic!("{configured:?}: {e}"))
    };
    for &(configured, url, expected) in ALLOWLIST_PERMITS {
        assert_eq!(
            list(configured).permits(url),
            expected,
            "{configured:?} {url:?}"
        );
    }
    for &(configured, url, expected) in ALLOWLIST_REFUSALS {
        assert_eq!(
            list(configured).refusal(url),
            expected,
            "{configured:?} {url:?}"
        );
    }
    // Golden.java's reservation: `db.internal` on 3306 is the database.
    let database = |host: &str, port: u32| {
        (host == "db.internal" && port == 3306)
            .then(|| "db.internal:3306 is the database".to_owned())
    };
    for &(configured, url, permits, refusal) in ALLOWLIST_RESERVED {
        let list = list(configured).refusing(database);
        assert_eq!(list.permits(url), permits, "{configured:?} {url:?}");
        assert_eq!(list.refusal(url), refusal, "{configured:?} {url:?}");
    }
}

const URLS: &[UrlCase] = &[
    UrlCase {
        url: "https://github.com/org/project.git",
        validate: None,
        host: Some("github.com"),
        port: Some(443),
        identity: Some("github.com/org/project"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "ssh://git@github.com/org/project.git",
        validate: None,
        host: Some("github.com"),
        port: Some(22),
        identity: Some("github.com/org/project"),
        https: false,
        credential: false,
    },
    UrlCase {
        url: "git://example.com/project",
        validate: None,
        host: Some("example.com"),
        port: Some(9418),
        identity: Some("example.com/project"),
        https: false,
        credential: false,
    },
    UrlCase {
        url: "git@github.com:org/project.git",
        validate: None,
        host: Some("github.com"),
        port: Some(22),
        identity: Some("github.com/org/project"),
        https: false,
        credential: false,
    },
    UrlCase {
        url: "https://10.0.0.5/org/project.git",
        validate: None,
        host: Some("10.0.0.5"),
        port: Some(443),
        identity: Some("10.0.0.5/org/project"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://user:token@github.com/org/project.git",
        validate: None,
        host: Some("github.com"),
        port: Some(443),
        identity: Some("github.com/org/project"),
        https: true,
        credential: true,
    },
    UrlCase {
        url: "ssh://git@gitlab.example.org:2222/team/api.git",
        validate: None,
        host: Some("gitlab.example.org"),
        port: Some(2222),
        identity: Some("gitlab.example.org/team/api"),
        https: false,
        credential: false,
    },
    UrlCase {
        url: "https://gitlab.example.org:8443/Team/API.git/",
        validate: None,
        host: Some("gitlab.example.org"),
        port: Some(8443),
        identity: Some("gitlab.example.org/team/api"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://GitLab.Example.ORG./team//api.git",
        validate: None,
        host: Some("GitLab.Example.ORG."),
        port: Some(443),
        identity: Some("gitlab.example.org/team/api"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "git@GITLAB.example.org:/Team/Api",
        validate: None,
        host: Some("GITLAB.example.org"),
        port: Some(22),
        identity: Some("gitlab.example.org/team/api"),
        https: false,
        credential: false,
    },
    UrlCase {
        url: "git@...:a/b",
        validate: None,
        host: Some("..."),
        port: Some(22),
        identity: None,
        https: false,
        credential: false,
    },
    UrlCase {
        url: "https://[2001:db8::1]/org/p.git",
        validate: None,
        host: Some("[2001:db8::1]"),
        port: Some(443),
        identity: Some("[2001:db8::1]/org/p"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://user@[::1]:8443/x",
        validate: None,
        host: Some("[::1]"),
        port: Some(8443),
        identity: Some("[::1]/x"),
        https: true,
        credential: true,
    },
    UrlCase {
        url: "https://github.com:99999/a",
        validate: None,
        host: Some("github.com"),
        port: Some(99999),
        identity: Some("github.com/a"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://github.com:0/a",
        validate: None,
        host: Some("github.com"),
        port: Some(443),
        identity: Some("github.com/a"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://github.com:/a",
        validate: None,
        host: Some("github.com"),
        port: Some(443),
        identity: Some("github.com/a"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://github.com",
        validate: None,
        host: Some("github.com"),
        port: Some(443),
        identity: Some("github.com/"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "ssh://gitlab.example.org/team/api",
        validate: None,
        host: Some("gitlab.example.org"),
        port: Some(22),
        identity: Some("gitlab.example.org/team/api"),
        https: false,
        credential: false,
    },
    UrlCase {
        url: "https://xn--bcher-kva.example/x",
        validate: None,
        host: Some("xn--bcher-kva.example"),
        port: Some(443),
        identity: Some("xn--bcher-kva.example/x"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://github.com/\u{dc}n\u{ef}code/Stra\u{df}e.GIT",
        validate: None,
        host: Some("github.com"),
        port: Some(443),
        identity: Some("github.com/\u{fc}n\u{ef}code/stra\u{df}e"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://github.com/a%2Fb/c",
        validate: None,
        host: Some("github.com"),
        port: Some(443),
        identity: Some("github.com/a%2fb/c"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://github.com/org/p@1.git",
        validate: None,
        host: Some("github.com"),
        port: Some(443),
        identity: Some("github.com/org/p@1"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://***@github.com/x",
        validate: None,
        host: Some("github.com"),
        port: Some(443),
        identity: Some("github.com/x"),
        https: true,
        credential: true,
    },
    UrlCase {
        url: "ssh://git:hunter2@host/p.git",
        validate: None,
        host: Some("host"),
        port: Some(22),
        identity: Some("host/p"),
        https: false,
        credential: true,
    },
    UrlCase {
        url: "https://github.com/a.git.git",
        validate: None,
        host: Some("github.com"),
        port: Some(443),
        identity: Some("github.com/a.git"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://h/\u{130}/\u{3a3}\u{3a3}/\u{10400}",
        validate: None,
        host: Some("h"),
        port: Some(443),
        identity: Some("h/i\u{307}/\u{3c3}\u{3c2}/\u{10428}"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "",
        validate: Some("The repository URL is required."),
        host: None,
        port: None,
        identity: None,
        https: false,
        credential: false,
    },
    UrlCase {
        url: "   ",
        validate: Some("The repository URL is required."),
        host: None,
        port: None,
        identity: None,
        https: false,
        credential: false,
    },
    UrlCase {
        url: "not a url at all",
        validate: Some(
            "Invalid URL. Expected \"https://\u{2026}\", \"ssh://\u{2026}\" or \"git@host:path\".",
        ),
        host: None,
        port: None,
        identity: None,
        https: false,
        credential: false,
    },
    UrlCase {
        url: "file:///etc/passwd",
        validate: Some("Scheme \"file\" is not allowed. Expected https, ssh or git."),
        host: None,
        port: None,
        identity: None,
        https: false,
        credential: false,
    },
    UrlCase {
        url: "ext::sh -c whoami",
        validate: Some(
            "Invalid URL. Expected \"https://\u{2026}\", \"ssh://\u{2026}\" or \"git@host:path\".",
        ),
        host: None,
        port: None,
        identity: None,
        https: false,
        credential: false,
    },
    UrlCase {
        url: "https:///no-host",
        validate: Some("The URL must name a host."),
        host: None,
        port: None,
        identity: None,
        https: true,
        credential: false,
    },
    UrlCase {
        url: "http://github.com/a",
        validate: Some("Scheme \"http\" is not allowed. Expected https, ssh or git."),
        host: Some("github.com"),
        port: Some(80),
        identity: Some("github.com/a"),
        https: false,
        credential: false,
    },
    UrlCase {
        url: "git+ssh://host/x",
        validate: Some("Scheme \"git+ssh\" is not allowed. Expected https, ssh or git."),
        host: Some("host"),
        port: Some(22),
        identity: Some("host/x"),
        https: false,
        credential: false,
    },
    UrlCase {
        url: "HTTPS://allowed.example/repo.git",
        validate: Some("Write the scheme in lower case: \"https://\"."),
        host: None,
        port: None,
        identity: None,
        https: true,
        credential: false,
    },
    UrlCase {
        url: "Https://allowed.example/repo.git",
        validate: Some("Write the scheme in lower case: \"https://\"."),
        host: None,
        port: None,
        identity: None,
        https: true,
        credential: false,
    },
    UrlCase {
        url: "  https://gitlab.example.org/team/api.git  ",
        validate: Some(
            "Invalid URL. Expected \"https://\u{2026}\", \"ssh://\u{2026}\" or \"git@host:path\".",
        ),
        host: None,
        port: None,
        identity: Some("gitlab.example.org/team/api"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://git_lab.example/x",
        validate: Some("The URL must name a host."),
        host: None,
        port: None,
        identity: None,
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://b\u{fc}cher.example/x",
        validate: Some("The URL must name a host."),
        host: None,
        port: None,
        identity: None,
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://github.com/a%zz",
        validate: Some(
            "Invalid URL. Expected \"https://\u{2026}\", \"ssh://\u{2026}\" or \"git@host:path\".",
        ),
        host: None,
        port: None,
        identity: None,
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://github.com/a b",
        validate: Some(
            "Invalid URL. Expected \"https://\u{2026}\", \"ssh://\u{2026}\" or \"git@host:path\".",
        ),
        host: None,
        port: None,
        identity: None,
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://github.com/a\u{a0}b",
        validate: Some(
            "Invalid URL. Expected \"https://\u{2026}\", \"ssh://\u{2026}\" or \"git@host:path\".",
        ),
        host: None,
        port: None,
        identity: None,
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://github.com/a\u{e9}b",
        validate: None,
        host: Some("github.com"),
        port: Some(443),
        identity: Some("github.com/a\u{e9}b"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://1.2.3.4.5/x",
        validate: Some("The URL must name a host."),
        host: None,
        port: None,
        identity: None,
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://-bad.example/x",
        validate: Some("The URL must name a host."),
        host: None,
        port: None,
        identity: None,
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://exa-.com/x",
        validate: Some("The URL must name a host."),
        host: None,
        port: None,
        identity: None,
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://example.123/x",
        validate: Some("The URL must name a host."),
        host: None,
        port: None,
        identity: None,
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://0x7f.0.0.1/x",
        validate: Some("The URL must name a host."),
        host: None,
        port: None,
        identity: None,
        https: true,
        credential: false,
    },
    UrlCase {
        url: "ssh://git@host.example:22:33/x",
        validate: Some("The URL must name a host."),
        host: None,
        port: None,
        identity: None,
        https: false,
        credential: false,
    },
    UrlCase {
        url: "https://[::1/x",
        validate: Some(
            "Invalid URL. Expected \"https://\u{2026}\", \"ssh://\u{2026}\" or \"git@host:path\".",
        ),
        host: None,
        port: None,
        identity: None,
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://[%25x]/x",
        validate: Some(
            "Invalid URL. Expected \"https://\u{2026}\", \"ssh://\u{2026}\" or \"git@host:path\".",
        ),
        host: None,
        port: None,
        identity: None,
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://host.example\\@evil/x",
        validate: Some(
            "Invalid URL. Expected \"https://\u{2026}\", \"ssh://\u{2026}\" or \"git@host:path\".",
        ),
        host: None,
        port: None,
        identity: None,
        https: true,
        credential: true,
    },
    UrlCase {
        url: "git@host:org/repo name",
        validate: Some(
            "Invalid URL. Expected \"https://\u{2026}\", \"ssh://\u{2026}\" or \"git@host:path\".",
        ),
        host: None,
        port: None,
        identity: None,
        https: false,
        credential: false,
    },
    UrlCase {
        url: "git@host://other/x",
        validate: Some(
            "Invalid URL. Expected \"https://\u{2026}\", \"ssh://\u{2026}\" or \"git@host:path\".",
        ),
        host: None,
        port: None,
        identity: None,
        https: false,
        credential: false,
    },
    UrlCase {
        url: "git@ho_st:a/b",
        validate: Some(
            "Invalid URL. Expected \"https://\u{2026}\", \"ssh://\u{2026}\" or \"git@host:path\".",
        ),
        host: None,
        port: None,
        identity: None,
        https: false,
        credential: false,
    },
    UrlCase {
        url: "https://169.254.169.254/latest/meta-data",
        validate: Some(
            "The URL points at a link-local or cloud metadata address, where the instance metadata lives. Clone from the forge's own address.",
        ),
        host: Some("169.254.169.254"),
        port: Some(443),
        identity: Some("169.254.169.254/latest/meta-data"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://[fe80::1]/org/project.git",
        validate: Some(
            "The URL points at a link-local or cloud metadata address, where the instance metadata lives. Clone from the forge's own address.",
        ),
        host: Some("[fe80::1]"),
        port: Some(443),
        identity: Some("[fe80::1]/org/project"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://[::ffff:169.254.169.254]/org/project.git",
        validate: Some(
            "The URL points at a link-local or cloud metadata address, where the instance metadata lives. Clone from the forge's own address.",
        ),
        host: Some("[::ffff:169.254.169.254]"),
        port: Some(443),
        identity: Some("[::ffff:169.254.169.254]/org/project"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "git@169.254.169.254:org/project.git",
        validate: Some(
            "The URL points at a link-local or cloud metadata address, where the instance metadata lives. Clone from the forge's own address.",
        ),
        host: Some("169.254.169.254"),
        port: Some(22),
        identity: Some("169.254.169.254/org/project"),
        https: false,
        credential: false,
    },
    UrlCase {
        url: "https://100.100.100.200/latest/meta-data",
        validate: Some(
            "The URL points at a link-local or cloud metadata address, where the instance metadata lives. Clone from the forge's own address.",
        ),
        host: Some("100.100.100.200"),
        port: Some(443),
        identity: Some("100.100.100.200/latest/meta-data"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://[fd00:ec2::254]/latest/meta-data",
        validate: Some(
            "The URL points at a link-local or cloud metadata address, where the instance metadata lives. Clone from the forge's own address.",
        ),
        host: Some("[fd00:ec2::254]"),
        port: Some(443),
        identity: Some("[fd00:ec2::254]/latest/meta-data"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://192.0.0.192/x",
        validate: Some(
            "The URL points at a link-local or cloud metadata address, where the instance metadata lives. Clone from the forge's own address.",
        ),
        host: Some("192.0.0.192"),
        port: Some(443),
        identity: Some("192.0.0.192/x"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://168.63.129.16/x",
        validate: Some(
            "The URL points at a link-local or cloud metadata address, where the instance metadata lives. Clone from the forge's own address.",
        ),
        host: Some("168.63.129.16"),
        port: Some(443),
        identity: Some("168.63.129.16/x"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://2852039166/x",
        validate: Some(
            "The URL points at a link-local or cloud metadata address, where the instance metadata lives. Clone from the forge's own address.",
        ),
        host: Some("2852039166"),
        port: Some(443),
        identity: Some("2852039166/x"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "git@2852039166:a/b",
        validate: Some(
            "The URL points at a link-local or cloud metadata address, where the instance metadata lives. Clone from the forge's own address.",
        ),
        host: Some("2852039166"),
        port: Some(22),
        identity: Some("2852039166/a/b"),
        https: false,
        credential: false,
    },
    UrlCase {
        url: "git@169.254.43518:a/b",
        validate: Some(
            "The URL points at a link-local or cloud metadata address, where the instance metadata lives. Clone from the forge's own address.",
        ),
        host: Some("169.254.43518"),
        port: Some(22),
        identity: Some("169.254.43518/a/b"),
        https: false,
        credential: false,
    },
    UrlCase {
        url: "https://169.254.43518/x",
        validate: Some("The URL must name a host."),
        host: None,
        port: None,
        identity: None,
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://[64:ff9b::a9fe:a9fe]/x",
        validate: Some(
            "The URL points at a link-local or cloud metadata address, where the instance metadata lives. Clone from the forge's own address.",
        ),
        host: Some("[64:ff9b::a9fe:a9fe]"),
        port: Some(443),
        identity: Some("[64:ff9b::a9fe:a9fe]/x"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://[2002:a9fe:a9fe::1]/x",
        validate: Some(
            "The URL points at a link-local or cloud metadata address, where the instance metadata lives. Clone from the forge's own address.",
        ),
        host: Some("[2002:a9fe:a9fe::1]"),
        port: Some(443),
        identity: Some("[2002:a9fe:a9fe::1]/x"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://[2001:0:1:2::5601:5601]/x",
        validate: Some(
            "The URL points at a link-local or cloud metadata address, where the instance metadata lives. Clone from the forge's own address.",
        ),
        host: Some("[2001:0:1:2::5601:5601]"),
        port: Some(443),
        identity: Some("[2001:0:1:2::5601:5601]/x"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://[64:ff9b:1::a9fe:a9fe]/x",
        validate: Some(
            "The URL points at a link-local or cloud metadata address, where the instance metadata lives. Clone from the forge's own address.",
        ),
        host: Some("[64:ff9b:1::a9fe:a9fe]"),
        port: Some(443),
        identity: Some("[64:ff9b:1::a9fe:a9fe]/x"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://[::169.254.169.254]/x",
        validate: Some(
            "The URL points at a link-local or cloud metadata address, where the instance metadata lives. Clone from the forge's own address.",
        ),
        host: Some("[::169.254.169.254]"),
        port: Some(443),
        identity: Some("[::169.254.169.254]/x"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "ssh://git@[::ffff:a9fe:a9fe]:22/x",
        validate: Some(
            "The URL points at a link-local or cloud metadata address, where the instance metadata lives. Clone from the forge's own address.",
        ),
        host: Some("[::ffff:a9fe:a9fe]"),
        port: Some(22),
        identity: Some("[::ffff:a9fe:a9fe]/x"),
        https: false,
        credential: false,
    },
    UrlCase {
        url: "https://[febf::1]/x",
        validate: Some(
            "The URL points at a link-local or cloud metadata address, where the instance metadata lives. Clone from the forge's own address.",
        ),
        host: Some("[febf::1]"),
        port: Some(443),
        identity: Some("[febf::1]/x"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://[fec0::1]/x",
        validate: None,
        host: Some("[fec0::1]"),
        port: Some(443),
        identity: Some("[fec0::1]/x"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://0169.254.169.254/x",
        validate: None,
        host: Some("0169.254.169.254"),
        port: Some(443),
        identity: Some("0169.254.169.254/x"),
        https: true,
        credential: false,
    },
    UrlCase {
        url: "git@0169.254.169.254:a/b",
        validate: None,
        host: Some("0169.254.169.254"),
        port: Some(22),
        identity: Some("0169.254.169.254/a/b"),
        https: false,
        credential: false,
    },
    UrlCase {
        url: "git@169.254.169.254.:a/b",
        validate: None,
        host: Some("169.254.169.254."),
        port: Some(22),
        identity: Some("169.254.169.254/a/b"),
        https: false,
        credential: false,
    },
    UrlCase {
        url: "https://[fe80::1%25eth0]/x",
        validate: Some(
            "The URL's host part is ambiguous: at most one '@', and no escaped character.",
        ),
        host: None,
        port: None,
        identity: None,
        https: true,
        credential: false,
    },
    UrlCase {
        url: "https://allowed.example#@other.example/repo.git",
        validate: Some(
            "The URL contains a character a repository address does not need (a space, '#', '?' or '\\'). Use the address the forge gives for cloning.",
        ),
        host: None,
        port: None,
        identity: None,
        https: true,
        credential: true,
    },
    UrlCase {
        url: "https://allowed.example?@other.example/repo.git",
        validate: Some(
            "The URL contains a character a repository address does not need (a space, '#', '?' or '\\'). Use the address the forge gives for cloning.",
        ),
        host: None,
        port: None,
        identity: None,
        https: true,
        credential: true,
    },
    UrlCase {
        url: "ssh://git@allowed.example#@other.example/repo.git",
        validate: Some(
            "The URL contains a character a repository address does not need (a space, '#', '?' or '\\'). Use the address the forge gives for cloning.",
        ),
        host: None,
        port: None,
        identity: None,
        https: false,
        credential: false,
    },
    UrlCase {
        url: "git://allowed.example?@other.example/repo",
        validate: Some(
            "The URL contains a character a repository address does not need (a space, '#', '?' or '\\'). Use the address the forge gives for cloning.",
        ),
        host: None,
        port: None,
        identity: None,
        https: false,
        credential: true,
    },
    UrlCase {
        url: "https://a@allowed.example@other.example/repo.git",
        validate: Some("The URL must name a host."),
        host: None,
        port: None,
        identity: None,
        https: true,
        credential: true,
    },
    UrlCase {
        url: "https://allowed%2eexample/repo.git",
        validate: Some("The URL must name a host."),
        host: None,
        port: None,
        identity: None,
        https: true,
        credential: false,
    },
    UrlCase {
        url: "git@allowed.example://other.example/repo.git",
        validate: Some(
            "Invalid URL. Expected \"https://\u{2026}\", \"ssh://\u{2026}\" or \"git@host:path\".",
        ),
        host: None,
        port: None,
        identity: None,
        https: false,
        credential: false,
    },
    UrlCase {
        url: "https://user:secret#@host.example/repo.git",
        validate: Some("The URL must name a host."),
        host: None,
        port: None,
        identity: None,
        https: true,
        credential: true,
    },
    UrlCase {
        url: "https://token?@host.example/repo.git",
        validate: Some(
            "The URL contains a character a repository address does not need (a space, '#', '?' or '\\'). Use the address the forge gives for cloning.",
        ),
        host: None,
        port: None,
        identity: None,
        https: true,
        credential: true,
    },
    UrlCase {
        url: "//github.com/x",
        validate: Some("Scheme \"\" is not allowed. Expected https, ssh or git."),
        host: None,
        port: None,
        identity: None,
        https: false,
        credential: false,
    },
    UrlCase {
        url: "https://github.com/x\u{7f}",
        validate: Some(
            "Invalid URL. Expected \"https://\u{2026}\", \"ssh://\u{2026}\" or \"git@host:path\".",
        ),
        host: None,
        port: None,
        identity: None,
        https: true,
        credential: false,
    },
];

const NORMALIZED_HOSTS: &[(&str, Result<&str, &str>)] = &[
    ("GitLab.Example.ORG.", Ok("gitlab.example.org")),
    ("  host  ", Ok("host")),
    ("\u{212a}org.example", Ok("korg.example")),
    (
        "a_b",
        Err("Expected a host name such as gitlab.example.com \u{2014} no scheme, port or path."),
    ),
    ("1.2.3.4", Ok("1.2.3.4")),
    (
        "169.254.169.254",
        Err(
            "The URL points at a link-local or cloud metadata address, where the instance metadata lives. Clone from the forge's own address.",
        ),
    ),
    (
        "2852039166",
        Err(
            "The URL points at a link-local or cloud metadata address, where the instance metadata lives. Clone from the forge's own address.",
        ),
    ),
    (
        "",
        Err("Expected a host name such as gitlab.example.com \u{2014} no scheme, port or path."),
    ),
    (
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        Err("Expected a host name such as gitlab.example.com \u{2014} no scheme, port or path."),
    ),
    (
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        Ok(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
    ),
    (
        "host:443",
        Err("Expected a host name such as gitlab.example.com \u{2014} no scheme, port or path."),
    ),
    (
        "-a.com",
        Err("Expected a host name such as gitlab.example.com \u{2014} no scheme, port or path."),
    ),
    (
        "a-.com",
        Err("Expected a host name such as gitlab.example.com \u{2014} no scheme, port or path."),
    ),
    ("xn--x.com", Ok("xn--x.com")),
    (
        "a..b",
        Err("Expected a host name such as gitlab.example.com \u{2014} no scheme, port or path."),
    ),
    (
        "[::1]",
        Err("Expected a host name such as gitlab.example.com \u{2014} no scheme, port or path."),
    ),
    (
        "fe80::1",
        Err("Expected a host name such as gitlab.example.com \u{2014} no scheme, port or path."),
    ),
    (
        "https://h",
        Err("Expected a host name such as gitlab.example.com \u{2014} no scheme, port or path."),
    ),
    (
        "h\u{e9}",
        Err("Expected a host name such as gitlab.example.com \u{2014} no scheme, port or path."),
    ),
    (
        "\u{130}x.com",
        Err("Expected a host name such as gitlab.example.com \u{2014} no scheme, port or path."),
    ),
    ("trailing...", Ok("trailing")),
];

const HAS_HOST: &[(&str, &str, bool)] = &[
    ("https://GitHub.com./x", "github.com", true),
    ("git@github.com:a/b", "GITHUB.COM.", true),
    ("https://github.com/x", "gitlab.com", false),
    ("https://[::1]/x", "[::1]", false),
    ("https://allowed.example#@x/y", "allowed.example", false),
];

/// A setting, and the entries the JVM kept (joined by ", ") with `restricts()`, or its refusal.
type AllowlistCase = (&'static str, Result<(&'static str, bool), &'static str>);

const ALLOWLISTS: &[AllowlistCase] = &[
    ("", Ok(("", false))),
    ("  ", Ok(("", false))),
    (
        "GitLab.Corp.Example, *.forge.example",
        Ok(("gitlab.corp.example, *.forge.example", true)),
    ),
    ("gitlab.corp.example", Ok(("gitlab.corp.example", true))),
    ("10.0.0.5", Ok(("10.0.0.5", true))),
    ("github.com.,GITHUB.com", Ok(("github.com", true))),
    ("*.example.org", Ok(("*.example.org", true))),
    (
        "https://gitlab.corp.example",
        Err("Expected a host name such as gitlab.example.com \u{2014} no scheme, port or path."),
    ),
    (
        "*.",
        Err("Expected a host name such as gitlab.example.com \u{2014} no scheme, port or path."),
    ),
    (
        "*",
        Err("Expected a host name such as gitlab.example.com \u{2014} no scheme, port or path."),
    ),
    (
        "169.254.169.254",
        Err(
            "The URL points at a link-local or cloud metadata address, where the instance metadata lives. Clone from the forge's own address.",
        ),
    ),
    (
        "a..b",
        Err("Expected a host name such as gitlab.example.com \u{2014} no scheme, port or path."),
    ),
    (
        "[::1]",
        Err("Expected a host name such as gitlab.example.com \u{2014} no scheme, port or path."),
    ),
    ("a,,b", Ok(("a, b", true))),
    (
        "x,*.169.254.169.254",
        Err(
            "The URL points at a link-local or cloud metadata address, where the instance metadata lives. Clone from the forge's own address.",
        ),
    ),
];

const ALLOWLIST_PERMITS: &[(&str, &str, bool)] = &[
    ("", "https://gitlab.corp.example/team/a.git", true),
    ("", "git@gitlab.corp.example:team/a.git", true),
    ("", "ssh://git@gitlab.corp.example:2222/team/a.git", true),
    ("", "https://eu.forge.example/a.git", true),
    ("", "https://forge.example/a.git", true),
    ("", "https://gitlab.corp.example.evil.net/a.git", true),
    ("", "https://evilforge.example/a.git", true),
    ("", "https://github.com/a/b.git", true),
    ("", "https://GitHub.com./a/b.git", true),
    ("", "https://10.0.0.5/x", true),
    ("", "https://gitlab.corp.example#@evil.example/a.git", true),
    ("", "https://gitlab.corp.example?@evil.example/a.git", true),
    ("", "https://a.b.example.org/x", true),
    ("", "https://[::1]/x", true),
    ("", "not a url", true),
    ("", "", true),
    ("  ", "https://gitlab.corp.example/team/a.git", true),
    ("  ", "git@gitlab.corp.example:team/a.git", true),
    ("  ", "ssh://git@gitlab.corp.example:2222/team/a.git", true),
    ("  ", "https://eu.forge.example/a.git", true),
    ("  ", "https://forge.example/a.git", true),
    ("  ", "https://gitlab.corp.example.evil.net/a.git", true),
    ("  ", "https://evilforge.example/a.git", true),
    ("  ", "https://github.com/a/b.git", true),
    ("  ", "https://GitHub.com./a/b.git", true),
    ("  ", "https://10.0.0.5/x", true),
    (
        "  ",
        "https://gitlab.corp.example#@evil.example/a.git",
        true,
    ),
    (
        "  ",
        "https://gitlab.corp.example?@evil.example/a.git",
        true,
    ),
    ("  ", "https://a.b.example.org/x", true),
    ("  ", "https://[::1]/x", true),
    ("  ", "not a url", true),
    ("  ", "", true),
    (
        "GitLab.Corp.Example, *.forge.example",
        "https://gitlab.corp.example/team/a.git",
        true,
    ),
    (
        "GitLab.Corp.Example, *.forge.example",
        "git@gitlab.corp.example:team/a.git",
        true,
    ),
    (
        "GitLab.Corp.Example, *.forge.example",
        "ssh://git@gitlab.corp.example:2222/team/a.git",
        true,
    ),
    (
        "GitLab.Corp.Example, *.forge.example",
        "https://eu.forge.example/a.git",
        true,
    ),
    (
        "GitLab.Corp.Example, *.forge.example",
        "https://forge.example/a.git",
        false,
    ),
    (
        "GitLab.Corp.Example, *.forge.example",
        "https://gitlab.corp.example.evil.net/a.git",
        false,
    ),
    (
        "GitLab.Corp.Example, *.forge.example",
        "https://evilforge.example/a.git",
        false,
    ),
    (
        "GitLab.Corp.Example, *.forge.example",
        "https://github.com/a/b.git",
        false,
    ),
    (
        "GitLab.Corp.Example, *.forge.example",
        "https://GitHub.com./a/b.git",
        false,
    ),
    (
        "GitLab.Corp.Example, *.forge.example",
        "https://10.0.0.5/x",
        false,
    ),
    (
        "GitLab.Corp.Example, *.forge.example",
        "https://gitlab.corp.example#@evil.example/a.git",
        false,
    ),
    (
        "GitLab.Corp.Example, *.forge.example",
        "https://gitlab.corp.example?@evil.example/a.git",
        false,
    ),
    (
        "GitLab.Corp.Example, *.forge.example",
        "https://a.b.example.org/x",
        false,
    ),
    (
        "GitLab.Corp.Example, *.forge.example",
        "https://[::1]/x",
        false,
    ),
    ("GitLab.Corp.Example, *.forge.example", "not a url", false),
    ("GitLab.Corp.Example, *.forge.example", "", false),
    (
        "gitlab.corp.example",
        "https://gitlab.corp.example/team/a.git",
        true,
    ),
    (
        "gitlab.corp.example",
        "git@gitlab.corp.example:team/a.git",
        true,
    ),
    (
        "gitlab.corp.example",
        "ssh://git@gitlab.corp.example:2222/team/a.git",
        true,
    ),
    (
        "gitlab.corp.example",
        "https://eu.forge.example/a.git",
        false,
    ),
    ("gitlab.corp.example", "https://forge.example/a.git", false),
    (
        "gitlab.corp.example",
        "https://gitlab.corp.example.evil.net/a.git",
        false,
    ),
    (
        "gitlab.corp.example",
        "https://evilforge.example/a.git",
        false,
    ),
    ("gitlab.corp.example", "https://github.com/a/b.git", false),
    ("gitlab.corp.example", "https://GitHub.com./a/b.git", false),
    ("gitlab.corp.example", "https://10.0.0.5/x", false),
    (
        "gitlab.corp.example",
        "https://gitlab.corp.example#@evil.example/a.git",
        false,
    ),
    (
        "gitlab.corp.example",
        "https://gitlab.corp.example?@evil.example/a.git",
        false,
    ),
    ("gitlab.corp.example", "https://a.b.example.org/x", false),
    ("gitlab.corp.example", "https://[::1]/x", false),
    ("gitlab.corp.example", "not a url", false),
    ("gitlab.corp.example", "", false),
    ("10.0.0.5", "https://gitlab.corp.example/team/a.git", false),
    ("10.0.0.5", "git@gitlab.corp.example:team/a.git", false),
    (
        "10.0.0.5",
        "ssh://git@gitlab.corp.example:2222/team/a.git",
        false,
    ),
    ("10.0.0.5", "https://eu.forge.example/a.git", false),
    ("10.0.0.5", "https://forge.example/a.git", false),
    (
        "10.0.0.5",
        "https://gitlab.corp.example.evil.net/a.git",
        false,
    ),
    ("10.0.0.5", "https://evilforge.example/a.git", false),
    ("10.0.0.5", "https://github.com/a/b.git", false),
    ("10.0.0.5", "https://GitHub.com./a/b.git", false),
    ("10.0.0.5", "https://10.0.0.5/x", true),
    (
        "10.0.0.5",
        "https://gitlab.corp.example#@evil.example/a.git",
        false,
    ),
    (
        "10.0.0.5",
        "https://gitlab.corp.example?@evil.example/a.git",
        false,
    ),
    ("10.0.0.5", "https://a.b.example.org/x", false),
    ("10.0.0.5", "https://[::1]/x", false),
    ("10.0.0.5", "not a url", false),
    ("10.0.0.5", "", false),
    (
        "github.com.,GITHUB.com",
        "https://gitlab.corp.example/team/a.git",
        false,
    ),
    (
        "github.com.,GITHUB.com",
        "git@gitlab.corp.example:team/a.git",
        false,
    ),
    (
        "github.com.,GITHUB.com",
        "ssh://git@gitlab.corp.example:2222/team/a.git",
        false,
    ),
    (
        "github.com.,GITHUB.com",
        "https://eu.forge.example/a.git",
        false,
    ),
    (
        "github.com.,GITHUB.com",
        "https://forge.example/a.git",
        false,
    ),
    (
        "github.com.,GITHUB.com",
        "https://gitlab.corp.example.evil.net/a.git",
        false,
    ),
    (
        "github.com.,GITHUB.com",
        "https://evilforge.example/a.git",
        false,
    ),
    ("github.com.,GITHUB.com", "https://github.com/a/b.git", true),
    (
        "github.com.,GITHUB.com",
        "https://GitHub.com./a/b.git",
        true,
    ),
    ("github.com.,GITHUB.com", "https://10.0.0.5/x", false),
    (
        "github.com.,GITHUB.com",
        "https://gitlab.corp.example#@evil.example/a.git",
        false,
    ),
    (
        "github.com.,GITHUB.com",
        "https://gitlab.corp.example?@evil.example/a.git",
        false,
    ),
    ("github.com.,GITHUB.com", "https://a.b.example.org/x", false),
    ("github.com.,GITHUB.com", "https://[::1]/x", false),
    ("github.com.,GITHUB.com", "not a url", false),
    ("github.com.,GITHUB.com", "", false),
    (
        "*.example.org",
        "https://gitlab.corp.example/team/a.git",
        false,
    ),
    ("*.example.org", "git@gitlab.corp.example:team/a.git", false),
    (
        "*.example.org",
        "ssh://git@gitlab.corp.example:2222/team/a.git",
        false,
    ),
    ("*.example.org", "https://eu.forge.example/a.git", false),
    ("*.example.org", "https://forge.example/a.git", false),
    (
        "*.example.org",
        "https://gitlab.corp.example.evil.net/a.git",
        false,
    ),
    ("*.example.org", "https://evilforge.example/a.git", false),
    ("*.example.org", "https://github.com/a/b.git", false),
    ("*.example.org", "https://GitHub.com./a/b.git", false),
    ("*.example.org", "https://10.0.0.5/x", false),
    (
        "*.example.org",
        "https://gitlab.corp.example#@evil.example/a.git",
        false,
    ),
    (
        "*.example.org",
        "https://gitlab.corp.example?@evil.example/a.git",
        false,
    ),
    ("*.example.org", "https://a.b.example.org/x", true),
    ("*.example.org", "https://[::1]/x", false),
    ("*.example.org", "not a url", false),
    ("*.example.org", "", false),
    ("a,,b", "https://gitlab.corp.example/team/a.git", false),
    ("a,,b", "git@gitlab.corp.example:team/a.git", false),
    (
        "a,,b",
        "ssh://git@gitlab.corp.example:2222/team/a.git",
        false,
    ),
    ("a,,b", "https://eu.forge.example/a.git", false),
    ("a,,b", "https://forge.example/a.git", false),
    ("a,,b", "https://gitlab.corp.example.evil.net/a.git", false),
    ("a,,b", "https://evilforge.example/a.git", false),
    ("a,,b", "https://github.com/a/b.git", false),
    ("a,,b", "https://GitHub.com./a/b.git", false),
    ("a,,b", "https://10.0.0.5/x", false),
    (
        "a,,b",
        "https://gitlab.corp.example#@evil.example/a.git",
        false,
    ),
    (
        "a,,b",
        "https://gitlab.corp.example?@evil.example/a.git",
        false,
    ),
    ("a,,b", "https://a.b.example.org/x", false),
    ("a,,b", "https://[::1]/x", false),
    ("a,,b", "not a url", false),
    ("a,,b", "", false),
];

const ALLOWLIST_REFUSALS: &[(&str, &str, &str)] = &[
    (
        "GitLab.Corp.Example, *.forge.example",
        "https://forge.example/a.git",
        "Cloning from forge.example is not allowed on this instance; allowed hosts: gitlab.corp.example, *.forge.example.",
    ),
    (
        "GitLab.Corp.Example, *.forge.example",
        "https://gitlab.corp.example.evil.net/a.git",
        "Cloning from gitlab.corp.example.evil.net is not allowed on this instance; allowed hosts: gitlab.corp.example, *.forge.example.",
    ),
    (
        "GitLab.Corp.Example, *.forge.example",
        "https://evilforge.example/a.git",
        "Cloning from evilforge.example is not allowed on this instance; allowed hosts: gitlab.corp.example, *.forge.example.",
    ),
    (
        "GitLab.Corp.Example, *.forge.example",
        "https://github.com/a/b.git",
        "Cloning from github.com is not allowed on this instance; allowed hosts: gitlab.corp.example, *.forge.example.",
    ),
    (
        "GitLab.Corp.Example, *.forge.example",
        "https://GitHub.com./a/b.git",
        "Cloning from GitHub.com. is not allowed on this instance; allowed hosts: gitlab.corp.example, *.forge.example.",
    ),
    (
        "GitLab.Corp.Example, *.forge.example",
        "https://10.0.0.5/x",
        "Cloning from 10.0.0.5 is not allowed on this instance; allowed hosts: gitlab.corp.example, *.forge.example.",
    ),
    (
        "GitLab.Corp.Example, *.forge.example",
        "https://gitlab.corp.example#@evil.example/a.git",
        "Cloning from this host is not allowed on this instance; allowed hosts: gitlab.corp.example, *.forge.example.",
    ),
    (
        "GitLab.Corp.Example, *.forge.example",
        "https://gitlab.corp.example?@evil.example/a.git",
        "Cloning from this host is not allowed on this instance; allowed hosts: gitlab.corp.example, *.forge.example.",
    ),
    (
        "GitLab.Corp.Example, *.forge.example",
        "https://a.b.example.org/x",
        "Cloning from a.b.example.org is not allowed on this instance; allowed hosts: gitlab.corp.example, *.forge.example.",
    ),
    (
        "GitLab.Corp.Example, *.forge.example",
        "https://[::1]/x",
        "Cloning from [::1] is not allowed on this instance; allowed hosts: gitlab.corp.example, *.forge.example.",
    ),
    (
        "GitLab.Corp.Example, *.forge.example",
        "not a url",
        "Cloning from this host is not allowed on this instance; allowed hosts: gitlab.corp.example, *.forge.example.",
    ),
    (
        "GitLab.Corp.Example, *.forge.example",
        "",
        "Cloning from this host is not allowed on this instance; allowed hosts: gitlab.corp.example, *.forge.example.",
    ),
    (
        "gitlab.corp.example",
        "https://eu.forge.example/a.git",
        "Cloning from eu.forge.example is not allowed on this instance; allowed hosts: gitlab.corp.example.",
    ),
    (
        "gitlab.corp.example",
        "https://forge.example/a.git",
        "Cloning from forge.example is not allowed on this instance; allowed hosts: gitlab.corp.example.",
    ),
    (
        "gitlab.corp.example",
        "https://gitlab.corp.example.evil.net/a.git",
        "Cloning from gitlab.corp.example.evil.net is not allowed on this instance; allowed hosts: gitlab.corp.example.",
    ),
    (
        "gitlab.corp.example",
        "https://evilforge.example/a.git",
        "Cloning from evilforge.example is not allowed on this instance; allowed hosts: gitlab.corp.example.",
    ),
    (
        "gitlab.corp.example",
        "https://github.com/a/b.git",
        "Cloning from github.com is not allowed on this instance; allowed hosts: gitlab.corp.example.",
    ),
    (
        "gitlab.corp.example",
        "https://GitHub.com./a/b.git",
        "Cloning from GitHub.com. is not allowed on this instance; allowed hosts: gitlab.corp.example.",
    ),
    (
        "gitlab.corp.example",
        "https://10.0.0.5/x",
        "Cloning from 10.0.0.5 is not allowed on this instance; allowed hosts: gitlab.corp.example.",
    ),
    (
        "gitlab.corp.example",
        "https://gitlab.corp.example#@evil.example/a.git",
        "Cloning from this host is not allowed on this instance; allowed hosts: gitlab.corp.example.",
    ),
    (
        "gitlab.corp.example",
        "https://gitlab.corp.example?@evil.example/a.git",
        "Cloning from this host is not allowed on this instance; allowed hosts: gitlab.corp.example.",
    ),
    (
        "gitlab.corp.example",
        "https://a.b.example.org/x",
        "Cloning from a.b.example.org is not allowed on this instance; allowed hosts: gitlab.corp.example.",
    ),
    (
        "gitlab.corp.example",
        "https://[::1]/x",
        "Cloning from [::1] is not allowed on this instance; allowed hosts: gitlab.corp.example.",
    ),
    (
        "gitlab.corp.example",
        "not a url",
        "Cloning from this host is not allowed on this instance; allowed hosts: gitlab.corp.example.",
    ),
    (
        "gitlab.corp.example",
        "",
        "Cloning from this host is not allowed on this instance; allowed hosts: gitlab.corp.example.",
    ),
    (
        "10.0.0.5",
        "https://gitlab.corp.example/team/a.git",
        "Cloning from gitlab.corp.example is not allowed on this instance; allowed hosts: 10.0.0.5.",
    ),
    (
        "10.0.0.5",
        "git@gitlab.corp.example:team/a.git",
        "Cloning from gitlab.corp.example is not allowed on this instance; allowed hosts: 10.0.0.5.",
    ),
    (
        "10.0.0.5",
        "ssh://git@gitlab.corp.example:2222/team/a.git",
        "Cloning from gitlab.corp.example is not allowed on this instance; allowed hosts: 10.0.0.5.",
    ),
    (
        "10.0.0.5",
        "https://eu.forge.example/a.git",
        "Cloning from eu.forge.example is not allowed on this instance; allowed hosts: 10.0.0.5.",
    ),
    (
        "10.0.0.5",
        "https://forge.example/a.git",
        "Cloning from forge.example is not allowed on this instance; allowed hosts: 10.0.0.5.",
    ),
    (
        "10.0.0.5",
        "https://gitlab.corp.example.evil.net/a.git",
        "Cloning from gitlab.corp.example.evil.net is not allowed on this instance; allowed hosts: 10.0.0.5.",
    ),
    (
        "10.0.0.5",
        "https://evilforge.example/a.git",
        "Cloning from evilforge.example is not allowed on this instance; allowed hosts: 10.0.0.5.",
    ),
    (
        "10.0.0.5",
        "https://github.com/a/b.git",
        "Cloning from github.com is not allowed on this instance; allowed hosts: 10.0.0.5.",
    ),
    (
        "10.0.0.5",
        "https://GitHub.com./a/b.git",
        "Cloning from GitHub.com. is not allowed on this instance; allowed hosts: 10.0.0.5.",
    ),
    (
        "10.0.0.5",
        "https://gitlab.corp.example#@evil.example/a.git",
        "Cloning from this host is not allowed on this instance; allowed hosts: 10.0.0.5.",
    ),
    (
        "10.0.0.5",
        "https://gitlab.corp.example?@evil.example/a.git",
        "Cloning from this host is not allowed on this instance; allowed hosts: 10.0.0.5.",
    ),
    (
        "10.0.0.5",
        "https://a.b.example.org/x",
        "Cloning from a.b.example.org is not allowed on this instance; allowed hosts: 10.0.0.5.",
    ),
    (
        "10.0.0.5",
        "https://[::1]/x",
        "Cloning from [::1] is not allowed on this instance; allowed hosts: 10.0.0.5.",
    ),
    (
        "10.0.0.5",
        "not a url",
        "Cloning from this host is not allowed on this instance; allowed hosts: 10.0.0.5.",
    ),
    (
        "10.0.0.5",
        "",
        "Cloning from this host is not allowed on this instance; allowed hosts: 10.0.0.5.",
    ),
    (
        "github.com.,GITHUB.com",
        "https://gitlab.corp.example/team/a.git",
        "Cloning from gitlab.corp.example is not allowed on this instance; allowed hosts: github.com.",
    ),
    (
        "github.com.,GITHUB.com",
        "git@gitlab.corp.example:team/a.git",
        "Cloning from gitlab.corp.example is not allowed on this instance; allowed hosts: github.com.",
    ),
    (
        "github.com.,GITHUB.com",
        "ssh://git@gitlab.corp.example:2222/team/a.git",
        "Cloning from gitlab.corp.example is not allowed on this instance; allowed hosts: github.com.",
    ),
    (
        "github.com.,GITHUB.com",
        "https://eu.forge.example/a.git",
        "Cloning from eu.forge.example is not allowed on this instance; allowed hosts: github.com.",
    ),
    (
        "github.com.,GITHUB.com",
        "https://forge.example/a.git",
        "Cloning from forge.example is not allowed on this instance; allowed hosts: github.com.",
    ),
    (
        "github.com.,GITHUB.com",
        "https://gitlab.corp.example.evil.net/a.git",
        "Cloning from gitlab.corp.example.evil.net is not allowed on this instance; allowed hosts: github.com.",
    ),
    (
        "github.com.,GITHUB.com",
        "https://evilforge.example/a.git",
        "Cloning from evilforge.example is not allowed on this instance; allowed hosts: github.com.",
    ),
    (
        "github.com.,GITHUB.com",
        "https://10.0.0.5/x",
        "Cloning from 10.0.0.5 is not allowed on this instance; allowed hosts: github.com.",
    ),
    (
        "github.com.,GITHUB.com",
        "https://gitlab.corp.example#@evil.example/a.git",
        "Cloning from this host is not allowed on this instance; allowed hosts: github.com.",
    ),
    (
        "github.com.,GITHUB.com",
        "https://gitlab.corp.example?@evil.example/a.git",
        "Cloning from this host is not allowed on this instance; allowed hosts: github.com.",
    ),
    (
        "github.com.,GITHUB.com",
        "https://a.b.example.org/x",
        "Cloning from a.b.example.org is not allowed on this instance; allowed hosts: github.com.",
    ),
    (
        "github.com.,GITHUB.com",
        "https://[::1]/x",
        "Cloning from [::1] is not allowed on this instance; allowed hosts: github.com.",
    ),
    (
        "github.com.,GITHUB.com",
        "not a url",
        "Cloning from this host is not allowed on this instance; allowed hosts: github.com.",
    ),
    (
        "github.com.,GITHUB.com",
        "",
        "Cloning from this host is not allowed on this instance; allowed hosts: github.com.",
    ),
    (
        "*.example.org",
        "https://gitlab.corp.example/team/a.git",
        "Cloning from gitlab.corp.example is not allowed on this instance; allowed hosts: *.example.org.",
    ),
    (
        "*.example.org",
        "git@gitlab.corp.example:team/a.git",
        "Cloning from gitlab.corp.example is not allowed on this instance; allowed hosts: *.example.org.",
    ),
    (
        "*.example.org",
        "ssh://git@gitlab.corp.example:2222/team/a.git",
        "Cloning from gitlab.corp.example is not allowed on this instance; allowed hosts: *.example.org.",
    ),
    (
        "*.example.org",
        "https://eu.forge.example/a.git",
        "Cloning from eu.forge.example is not allowed on this instance; allowed hosts: *.example.org.",
    ),
    (
        "*.example.org",
        "https://forge.example/a.git",
        "Cloning from forge.example is not allowed on this instance; allowed hosts: *.example.org.",
    ),
    (
        "*.example.org",
        "https://gitlab.corp.example.evil.net/a.git",
        "Cloning from gitlab.corp.example.evil.net is not allowed on this instance; allowed hosts: *.example.org.",
    ),
    (
        "*.example.org",
        "https://evilforge.example/a.git",
        "Cloning from evilforge.example is not allowed on this instance; allowed hosts: *.example.org.",
    ),
    (
        "*.example.org",
        "https://github.com/a/b.git",
        "Cloning from github.com is not allowed on this instance; allowed hosts: *.example.org.",
    ),
    (
        "*.example.org",
        "https://GitHub.com./a/b.git",
        "Cloning from GitHub.com. is not allowed on this instance; allowed hosts: *.example.org.",
    ),
    (
        "*.example.org",
        "https://10.0.0.5/x",
        "Cloning from 10.0.0.5 is not allowed on this instance; allowed hosts: *.example.org.",
    ),
    (
        "*.example.org",
        "https://gitlab.corp.example#@evil.example/a.git",
        "Cloning from this host is not allowed on this instance; allowed hosts: *.example.org.",
    ),
    (
        "*.example.org",
        "https://gitlab.corp.example?@evil.example/a.git",
        "Cloning from this host is not allowed on this instance; allowed hosts: *.example.org.",
    ),
    (
        "*.example.org",
        "https://[::1]/x",
        "Cloning from [::1] is not allowed on this instance; allowed hosts: *.example.org.",
    ),
    (
        "*.example.org",
        "not a url",
        "Cloning from this host is not allowed on this instance; allowed hosts: *.example.org.",
    ),
    (
        "*.example.org",
        "",
        "Cloning from this host is not allowed on this instance; allowed hosts: *.example.org.",
    ),
    (
        "a,,b",
        "https://gitlab.corp.example/team/a.git",
        "Cloning from gitlab.corp.example is not allowed on this instance; allowed hosts: a, b.",
    ),
    (
        "a,,b",
        "git@gitlab.corp.example:team/a.git",
        "Cloning from gitlab.corp.example is not allowed on this instance; allowed hosts: a, b.",
    ),
    (
        "a,,b",
        "ssh://git@gitlab.corp.example:2222/team/a.git",
        "Cloning from gitlab.corp.example is not allowed on this instance; allowed hosts: a, b.",
    ),
    (
        "a,,b",
        "https://eu.forge.example/a.git",
        "Cloning from eu.forge.example is not allowed on this instance; allowed hosts: a, b.",
    ),
    (
        "a,,b",
        "https://forge.example/a.git",
        "Cloning from forge.example is not allowed on this instance; allowed hosts: a, b.",
    ),
    (
        "a,,b",
        "https://gitlab.corp.example.evil.net/a.git",
        "Cloning from gitlab.corp.example.evil.net is not allowed on this instance; allowed hosts: a, b.",
    ),
    (
        "a,,b",
        "https://evilforge.example/a.git",
        "Cloning from evilforge.example is not allowed on this instance; allowed hosts: a, b.",
    ),
    (
        "a,,b",
        "https://github.com/a/b.git",
        "Cloning from github.com is not allowed on this instance; allowed hosts: a, b.",
    ),
    (
        "a,,b",
        "https://GitHub.com./a/b.git",
        "Cloning from GitHub.com. is not allowed on this instance; allowed hosts: a, b.",
    ),
    (
        "a,,b",
        "https://10.0.0.5/x",
        "Cloning from 10.0.0.5 is not allowed on this instance; allowed hosts: a, b.",
    ),
    (
        "a,,b",
        "https://gitlab.corp.example#@evil.example/a.git",
        "Cloning from this host is not allowed on this instance; allowed hosts: a, b.",
    ),
    (
        "a,,b",
        "https://gitlab.corp.example?@evil.example/a.git",
        "Cloning from this host is not allowed on this instance; allowed hosts: a, b.",
    ),
    (
        "a,,b",
        "https://a.b.example.org/x",
        "Cloning from a.b.example.org is not allowed on this instance; allowed hosts: a, b.",
    ),
    (
        "a,,b",
        "https://[::1]/x",
        "Cloning from [::1] is not allowed on this instance; allowed hosts: a, b.",
    ),
    (
        "a,,b",
        "not a url",
        "Cloning from this host is not allowed on this instance; allowed hosts: a, b.",
    ),
    (
        "a,,b",
        "",
        "Cloning from this host is not allowed on this instance; allowed hosts: a, b.",
    ),
];

const ALLOWLIST_RESERVED: &[(&str, &str, bool, &str)] = &[
    (
        "",
        "http://db.internal:3306/x.git",
        false,
        "db.internal:3306 is the database",
    ),
    (
        "",
        "https://db.internal/x.git",
        true,
        "Cloning from db.internal is not allowed on this instance; allowed hosts: .",
    ),
    (
        "",
        "git@db.internal:a/b",
        true,
        "Cloning from db.internal is not allowed on this instance; allowed hosts: .",
    ),
    (
        "db.internal",
        "http://db.internal:3306/x.git",
        false,
        "db.internal:3306 is the database",
    ),
    (
        "db.internal",
        "https://db.internal/x.git",
        true,
        "Cloning from db.internal is not allowed on this instance; allowed hosts: db.internal.",
    ),
    (
        "db.internal",
        "git@db.internal:a/b",
        true,
        "Cloning from db.internal is not allowed on this instance; allowed hosts: db.internal.",
    ),
];
