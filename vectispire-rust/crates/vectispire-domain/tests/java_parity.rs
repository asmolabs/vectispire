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

// ---- The outbound guard: `ReservedEndpoints`, `OutboundUrlGuard` and `IpAddresses`' predicates, run by the
// JVM (the `RESERVED_*`, `IP_CLASS`, `GUARD_*` and `ALLOWLIST_GUARD` lines of `parity/Golden.java`, JDK
// 25.0.4) on a fixed resolver, `OUTBOUND_NAMES` below. The reservations decide whether the control plane
// starts; the refusals are the text a scan's error and a settings screen carry.

use std::net::IpAddr;
use std::sync::Arc;
use vectispire_domain::net::{self, HostAddress};
use vectispire_domain::outbound::{
    CloneDestinations, Guard, Policy, ReservedEndpoint, ReservedHost, ResolveWith, Unreadable,
    of_datasource, of_docker_host, of_kubernetes_service,
};

/// Golden.java's `OUTBOUND_NAMES`: any other name resolves to nothing.
fn outbound_resolve(host: &str) -> Vec<IpAddr> {
    let answers: &[&str] = match host {
        "docker-proxy" => &["172.18.0.3"],
        "db" => &["172.18.0.4"],
        "localhost" => &["127.0.0.1", "::1"],
        "public.example" => &["93.184.216.34"],
        "mixed.example" => &["93.184.216.34", "10.0.0.1"],
        "meta.example" => &["169.254.169.254"],
        "v6meta.example" => &["fd00:ec2::254"],
        "rebind.example" => &["127.0.0.1"],
        "zero.example" => &["0.0.0.0"],
        "teredo.example" => &["2001:0:1:2::5601:5601"],
        "internal.example" => &["10.1.2.3"],
        "wire.example" => &["168.63.129.16"],
        _ => &[],
    };
    answers
        .iter()
        .filter_map(|answer| net::parse_literal(answer))
        .collect()
}

/// **Refused here, let through by the JVM.** A zone (`%25eth0`, an escaped `%eth0`) names a network
/// interface, and `InetAddress.ofLiteral` refuses the literal unless this machine has one by that name;
/// Java then resolves the text as a name, finds nothing, and lets the URL through every policy but the
/// one requiring an internal address. `net::parse_literal` reads the address whatever the zone, so the
/// link-local refusal does not depend on the machine's interfaces (see `net::parse_literal`).
const STRICTER_THAN_THE_JVM: &[&str] = &["http://[fe80::1%25eth0]/"];

/// Golden.java's guard: the daemon, a database on two hosts, a cluster's API service.
type GoldenGuard = Guard<ResolveWith<fn(&str) -> Vec<IpAddr>>>;

fn golden_guard() -> GoldenGuard {
    let read = |endpoints: Result<Vec<ReservedEndpoint>, Unreadable>| {
        endpoints.unwrap_or_else(|unreadable| panic!("{unreadable}"))
    };
    let mut reserved = read(of_docker_host("tcp://docker-proxy:2375"));
    reserved.extend(read(of_datasource(
        "jdbc:mysql://db,localhost:3307/vectispire",
    )));
    reserved.extend(read(of_kubernetes_service(Some("10.96.0.1"), Some("443"))));
    Guard::new(
        ResolveWith(outbound_resolve as fn(&str) -> Vec<IpAddr>),
        reserved,
    )
}

/// Golden.java's `endpoints`: `host|port|what`, space-separated, `*` for every host.
fn endpoint_text(read: Result<Vec<ReservedEndpoint>, Unreadable>) -> Result<String, String> {
    read.map(|endpoints| {
        endpoints
            .iter()
            .map(|endpoint| {
                let host = match &endpoint.host {
                    ReservedHost::Named(host) => host.as_str(),
                    ReservedHost::Every => "*",
                };
                format!("{host}|{}|{}", endpoint.port, endpoint.what)
            })
            .collect::<Vec<_>>()
            .join(" ")
    })
    .map_err(|unreadable| unreadable.to_string())
}

fn as_strs(result: &Result<String, String>) -> Result<&str, &str> {
    result.as_ref().map(String::as_str).map_err(String::as_str)
}

#[test]
fn reserved_endpoints_are_read_as_the_jvm_reads_them() {
    for &(docker, expected) in RESERVED_DOCKER {
        assert_eq!(
            as_strs(&endpoint_text(of_docker_host(docker))),
            expected,
            "{docker:?}"
        );
    }
    for &(datasource, expected) in RESERVED_DATASOURCE {
        assert_eq!(
            as_strs(&endpoint_text(of_datasource(datasource))),
            expected,
            "{datasource:?}"
        );
    }
    for &(host, port, expected) in RESERVED_KUBERNETES {
        assert_eq!(
            as_strs(&endpoint_text(of_kubernetes_service(
                Some(host),
                Some(port)
            ))),
            expected,
            "{host:?} {port:?}"
        );
    }
}

#[test]
fn addresses_are_classified_as_the_jvm_classifies_them() {
    for &(literal, [link_local, metadata, unspecified, loopback, global], text) in IP_CLASS {
        let address = net::parse_literal(literal).expect("literal");
        assert_eq!(
            [
                net::is_link_local(address),
                net::is_metadata(address),
                net::is_unspecified(address),
                net::is_loopback(address),
                net::is_global(address),
            ],
            [link_local, metadata, unspecified, loopback, global],
            "{literal}"
        );
        assert_eq!(HostAddress(address).to_string(), text, "{literal}");
    }
}

#[test]
fn destinations_are_refused_as_the_jvm_refuses_them() {
    let guard = golden_guard();
    for &(url, policy, expected) in GUARD_VALIDATE {
        let outcome = guard
            .validate(url, policy, "Webhook")
            .map(|destination| destination.url)
            .map_err(|refused| refused.to_string());
        if STRICTER_THAN_THE_JVM.contains(&url) {
            assert!(
                outcome
                    .as_ref()
                    .is_err_and(|refusal| refusal.contains("link-local")),
                "{url:?} {policy:?}: {outcome:?}"
            );
            continue;
        }
        assert_eq!(as_strs(&outcome), expected, "{url:?} {policy:?}");
    }
    for &(host, port, policy, expected) in GUARD_ENDPOINT {
        let outcome = guard
            .validate_endpoint(host, port, policy, "SIEM")
            .map(|destination| {
                let addresses = destination
                    .addresses
                    .iter()
                    .map(|&address| HostAddress(address).to_string())
                    .collect::<Vec<_>>()
                    .join(" ");
                (destination.url, destination.host, addresses)
            })
            .map_err(|refused| refused.to_string());
        let outcome = outcome
            .as_ref()
            .map(|(url, host, addresses)| (url.as_str(), host.as_str(), addresses.as_str()))
            .map_err(String::as_str);
        assert_eq!(outcome, expected, "{host:?} {port} {policy:?}");
    }
    for &(host, port, expected) in GUARD_RESERVED {
        assert_eq!(
            guard
                .reserved_reason(host, port, "Repository URL")
                .map(|refused| refused.to_string())
                .as_deref(),
            expected,
            "{host:?} {port}"
        );
    }
}

#[test]
fn clones_are_refused_the_infrastructure_as_the_jvm_refuses_them() {
    let guard = Arc::new(golden_guard());
    for &(configured, url, permits, refusal) in ALLOWLIST_GUARD {
        let list = GitHostAllowlist::parse(configured)
            .expect("allowlist")
            .refusing(CloneDestinations::new(Arc::clone(&guard)));
        assert_eq!(list.permits(url), permits, "{configured:?} {url:?}");
        let found = (!list.permits(url)).then(|| list.refusal(url));
        assert_eq!(found.as_deref(), refusal, "{configured:?} {url:?}");
    }
}

const RESERVED_DOCKER: &[(&str, Result<&str, &str>)] = &[
    ("", Ok("")),
    ("  ", Ok("")),
    ("unix:///var/run/docker.sock", Ok("")),
    ("npipe:////./pipe/docker_engine", Ok("")),
    (
        "tcp://docker_proxy:2375",
        Ok("docker_proxy|2375|the Docker daemon"),
    ),
    (
        "tcp://docker-proxy",
        Ok("docker-proxy|2375|the Docker daemon docker-proxy|2376|the Docker daemon"),
    ),
    (
        "https://daemon.internal:2376/",
        Ok("daemon.internal|2376|the Docker daemon"),
    ),
    ("tcp://[fd00::5]:2375", Ok("fd00::5|2375|the Docker daemon")),
    (
        "TCP://Docker-Proxy:2375/v1",
        Ok("Docker-Proxy|2375|the Docker daemon"),
    ),
    (
        "tcp://user:pw@daemon:2376",
        Ok("daemon|2376|the Docker daemon"),
    ),
    (
        "http://fd00::5",
        Err(
            "DOCKER_HOST http://fd00::5 cannot be read for the hosts it connects to \u{2014} \":5\" is not a port. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    (
        "tcp://daemon:0",
        Err(
            "DOCKER_HOST tcp://daemon:0 cannot be read for the hosts it connects to \u{2014} \"0\" is not a port. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    (
        "tcp://daemon:x",
        Err(
            "DOCKER_HOST tcp://daemon:x cannot be read for the hosts it connects to \u{2014} \"x\" is not a port. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    ("tcp://daemon:+2375", Ok("daemon|2375|the Docker daemon")),
    (
        "tcp://[fd00::5",
        Err(
            "DOCKER_HOST tcp://[fd00::5 cannot be read for the hosts it connects to \u{2014} \"[fd00::5\" is not a host. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    (
        "tcp://[fd00::5]x",
        Err(
            "DOCKER_HOST tcp://[fd00::5]x cannot be read for the hosts it connects to \u{2014} \"[fd00::5]x\" is not a host. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    (
        "ssh://admin@docker-host",
        Err(
            "DOCKER_HOST \"ssh://admin@docker-host\" is not a form Vectispire can read the daemon's address from (unix://, npipe://, tcp://, http:// or https://), so it cannot keep settings from sending requests to the daemon. Correct it, or unset it to use the socket.",
        ),
    ),
    (
        "tcp://",
        Err(
            "DOCKER_HOST tcp:// cannot be read for the hosts it connects to \u{2014} \"\" is not a host. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    (
        "tcp://:2375",
        Err(
            "DOCKER_HOST tcp://:2375 cannot be read for the hosts it connects to \u{2014} \":2375\" is not a host. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    (
        "docker-proxy:2375",
        Err(
            "DOCKER_HOST \"docker-proxy:2375\" is not a form Vectispire can read the daemon's address from (unix://, npipe://, tcp://, http:// or https://), so it cannot keep settings from sending requests to the daemon. Correct it, or unset it to use the socket.",
        ),
    ),
    (" tcp://daemon:2375 ", Ok("daemon|2375|the Docker daemon")),
    (
        "tcp://dae mon:2375",
        Err(
            "DOCKER_HOST tcp://dae mon:2375 cannot be read for the hosts it connects to \u{2014} \"dae mon:2375\" is not a host. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    (
        "tcp://daemon:99999",
        Err(
            "DOCKER_HOST tcp://daemon:99999 cannot be read for the hosts it connects to \u{2014} \"99999\" is not a port. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
];

const RESERVED_DATASOURCE: &[(&str, Result<&str, &str>)] = &[
    ("", Ok("")),
    ("jdbc:sqlite:/tmp/v.db", Ok("")),
    ("jdbc:h2:mem:vectispire", Ok("")),
    (
        "jdbc:h2:tcp://h2host:9093/~/v",
        Ok("h2host|9093|the database"),
    ),
    ("jdbc:h2:SSL://h2host/~/v", Ok("h2host|9092|the database")),
    (
        "jdbc:h2:tcp:h2host",
        Err(
            "The datasource URL cannot be read for the hosts it connects to \u{2014} it names no host. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    ("jdbc:postgresql://pg:6543/v", Ok("pg|6543|the database")),
    (
        "jdbc:postgresql://pg_primary,pg_standby:5433/v?targetServerType=primary",
        Ok("pg_primary|5432|the database pg_standby|5433|the database"),
    ),
    (
        "jdbc:postgresql://[fd00::7]/v",
        Ok("fd00::7|5432|the database"),
    ),
    (
        "jdbc:postgresql:vectispire",
        Ok("localhost|5432|the database"),
    ),
    (
        "jdbc:mysql://db/vectispire",
        Ok("db|3306|the database db|33060|the database"),
    ),
    (
        "jdbc:mysql://user:secret@db_1:3307/vectispire",
        Ok("db_1|3307|the database db_1|33060|the database"),
    ),
    (
        "jdbc:mysql://db-a:3306,db-b:3307/vectispire",
        Ok(
            "db-a|3306|the database db-a|33060|the database db-b|3307|the database db-b|33060|the database",
        ),
    ),
    (
        "jdbc:mysql:replication://primary,replica/vectispire",
        Ok(
            "primary|3306|the database primary|33060|the database replica|3306|the database replica|33060|the database",
        ),
    ),
    (
        "jdbc:mysql:loadbalance://lb-a,lb-b/vectispire",
        Ok(
            "lb-a|3306|the database lb-a|33060|the database lb-b|3306|the database lb-b|33060|the database",
        ),
    ),
    (
        "jdbc:mysql://address=(host=db_x)(port=3310)(type=source)/vectispire",
        Ok("db_x|3310|the database db_x|33060|the database"),
    ),
    (
        "jdbc:mysql://(host=db-kv,port=3311,user=v)/vectispire",
        Ok("db-kv|3311|the database db-kv|33060|the database"),
    ),
    (
        "jdbc:mysql:///vectispire",
        Ok("localhost|3306|the database localhost|33060|the database"),
    ),
    (
        "jdbc:mariadb:sequential://maria-a,maria-b:3307/vectispire",
        Ok("maria-a|3306|the database maria-b|3307|the database"),
    ),
    ("jdbc:mysqlx://x/v", Ok("x|33060|the database")),
    (
        "JDBC:MySQL://DB:3306/v",
        Ok("DB|3306|the database DB|33060|the database"),
    ),
    (
        "jdbc:mysql://Address=(HOST=[fd00::9])(Port= 3312 )/v",
        Ok("fd00::9|3312|the database fd00::9|33060|the database"),
    ),
    (
        "jdbc:mysql://(host=,port=3313)/v",
        Ok("localhost|3313|the database localhost|33060|the database"),
    ),
    (
        "jdbc:mysql://(port=3314)/v",
        Ok("localhost|3314|the database localhost|33060|the database"),
    ),
    (
        "jdbc:mysql://(host=a,)/v",
        Ok("a|3306|the database a|33060|the database"),
    ),
    (
        "jdbc:mysql://(,host=a)/v",
        Err(
            "The datasource URL cannot be read for the hosts it connects to \u{2014} \"(,host=a)\" is not a host. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    (
        "jdbc:mysql://address=/v",
        Err(
            "The datasource URL cannot be read for the hosts it connects to \u{2014} \"address=\" is not a host. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    (
        "jdbc:mysql://(host=a,port=)/v",
        Err(
            "The datasource URL cannot be read for the hosts it connects to \u{2014} \"\" is not a port. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    (
        "jdbc:mysql://a , b:3307 ,/v",
        Ok(
            "a|3306|the database a|33060|the database b|3307|the database b|33060|the database localhost|3306|the database localhost|33060|the database",
        ),
    ),
    (
        "jdbc:mysql://db:3306?user=x",
        Ok("db|3306|the database db|33060|the database"),
    ),
    (
        "jdbc:mysql://u:p@(host=a)@b/v",
        Ok("b|3306|the database b|33060|the database"),
    ),
    (
        "jdbc:mysql+srv://_mysql._tcp.example.com/vectispire",
        Err(
            "The datasource URL cannot be read for the hosts it connects to \u{2014} its hosts are looked up in DNS SRV records and are not in the URL; name the hosts instead. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    (
        "jdbc:mysqlx+srv://_x._tcp.example.com/v",
        Err(
            "The datasource URL cannot be read for the hosts it connects to \u{2014} its hosts are looked up in DNS SRV records and are not in the URL; name the hosts instead. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    (
        "jdbc:oracle:thin:@db:1521/v",
        Err(
            "The datasource URL cannot be read for the hosts it connects to \u{2014} it is not a PostgreSQL, MySQL or MariaDB URL. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    (
        "jdbc:mysql:vectispire",
        Err(
            "The datasource URL cannot be read for the hosts it connects to \u{2014} it names no host. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    (
        "jdbc:postgresql://pg:notaport/v",
        Err(
            "The datasource URL cannot be read for the hosts it connects to \u{2014} \"notaport\" is not a port. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    (
        "postgresql://pg/v",
        Err(
            "postgresql://pg/v cannot be read for the hosts it connects to \u{2014} it does not start with jdbc:. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    (
        "jdbc:mysql://user:secret@db:0/v",
        Err(
            "The datasource URL cannot be read for the hosts it connects to \u{2014} \"0\" is not a port. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    (
        "jdbc:mysql://user:secret@[fd00::1/v",
        Err(
            "The datasource URL cannot be read for the hosts it connects to \u{2014} \"[fd00::1\" is not a host. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    ("jdbc:postgresql:/x", Ok("localhost|5432|the database")),
    (
        "jdbc:",
        Err(
            "The datasource URL cannot be read for the hosts it connects to \u{2014} it is not a PostgreSQL, MySQL or MariaDB URL. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    (
        "jdbc:mysql",
        Err(
            "The datasource URL cannot be read for the hosts it connects to \u{2014} it is not a PostgreSQL, MySQL or MariaDB URL. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    (
        "jdbc:postgresql://pg:65536/v",
        Err(
            "The datasource URL cannot be read for the hosts it connects to \u{2014} \"65536\" is not a port. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    (
        "jdbc:postgresql://pg:-5432/v",
        Err(
            "The datasource URL cannot be read for the hosts it connects to \u{2014} \"-5432\" is not a port. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    (
        "jdbc:mysql://(host=a,port=x)/v",
        Err(
            "The datasource URL cannot be read for the hosts it connects to \u{2014} \"x\" is not a port. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    (
        "jdbc:mysql://db/v?x=(a/b)",
        Ok("db|3306|the database db|33060|the database"),
    ),
    (
        "jdbc:mysql://a(b/c)d/v",
        Err(
            "The datasource URL cannot be read for the hosts it connects to \u{2014} \"a(b/c)d\" is not a host. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
];

const RESERVED_KUBERNETES: &[(&str, &str, Result<&str, &str>)] = &[
    ("", "", Ok("")),
    ("  ", "443", Ok("")),
    (
        "10.96.0.1",
        "443",
        Ok("10.96.0.1|443|the Kubernetes API *|6443|the Kubernetes API server *|10250|the kubelet"),
    ),
    (
        "10.96.0.1",
        "",
        Ok("10.96.0.1|443|the Kubernetes API *|6443|the Kubernetes API server *|10250|the kubelet"),
    ),
    (
        "10.96.0.1",
        " 6443 ",
        Ok(
            "10.96.0.1|6443|the Kubernetes API *|6443|the Kubernetes API server *|10250|the kubelet",
        ),
    ),
    (
        "fd00::1",
        "443",
        Ok("fd00::1|443|the Kubernetes API *|6443|the Kubernetes API server *|10250|the kubelet"),
    ),
    (
        "[fd00::1]",
        "",
        Ok("fd00::1|443|the Kubernetes API *|6443|the Kubernetes API server *|10250|the kubelet"),
    ),
    (
        "kubernetes.default.svc",
        "8443",
        Ok(
            "kubernetes.default.svc|8443|the Kubernetes API *|6443|the Kubernetes API server *|10250|the kubelet",
        ),
    ),
    (
        "10.96.0.1:8443",
        "",
        Ok(
            "10.96.0.1:8443|443|the Kubernetes API *|6443|the Kubernetes API server *|10250|the kubelet",
        ),
    ),
    (
        "10.96.0.1",
        "https",
        Err(
            "KUBERNETES_SERVICE_HOST 10.96.0.1 cannot be read for the hosts it connects to \u{2014} \"https\" is not a port. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    (
        "10.96.0.1",
        "0",
        Err(
            "KUBERNETES_SERVICE_HOST 10.96.0.1 cannot be read for the hosts it connects to \u{2014} \"0\" is not a port. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
    (
        " 10.96.0.1 ",
        "443",
        Ok("10.96.0.1|443|the Kubernetes API *|6443|the Kubernetes API server *|10250|the kubelet"),
    ),
    (
        "a/b",
        "443",
        Err(
            "KUBERNETES_SERVICE_HOST a/b cannot be read for the hosts it connects to \u{2014} \"a/b\" is not a host. Vectispire refuses to start rather than let settings send requests to its own infrastructure.",
        ),
    ),
];

const IP_CLASS: &[(&str, [bool; 5], &str)] = &[
    (
        "169.254.169.254",
        [true, false, false, false, false],
        "169.254.169.254",
    ),
    (
        "::ffff:169.254.169.254",
        [true, false, false, false, false],
        "169.254.169.254",
    ),
    (
        "fe80::1",
        [true, false, false, false, false],
        "fe80:0:0:0:0:0:0:1",
    ),
    (
        "2002:a9fe:a9fe::1",
        [true, false, false, false, false],
        "2002:a9fe:a9fe:0:0:0:0:1",
    ),
    (
        "2001:0:1:2::5601:5601",
        [true, false, false, false, false],
        "2001:0:1:2:0:0:5601:5601",
    ),
    (
        "100.100.100.200",
        [false, true, false, false, false],
        "100.100.100.200",
    ),
    (
        "fd00:ec2::254",
        [false, true, false, false, false],
        "fd00:ec2:0:0:0:0:0:254",
    ),
    (
        "192.0.0.192",
        [false, true, false, false, false],
        "192.0.0.192",
    ),
    (
        "168.63.129.16",
        [false, true, false, false, true],
        "168.63.129.16",
    ),
    ("0.0.0.0", [false, false, true, false, false], "0.0.0.0"),
    ("0.1.2.3", [false, false, true, false, false], "0.1.2.3"),
    ("::", [false, false, true, false, false], "0:0:0:0:0:0:0:0"),
    (
        "::0.1.2.3",
        [false, false, true, false, false],
        "0:0:0:0:0:0:1:203",
    ),
    ("127.0.0.1", [false, false, false, true, false], "127.0.0.1"),
    (
        "127.255.0.1",
        [false, false, false, true, false],
        "127.255.0.1",
    ),
    ("::1", [false, false, false, true, false], "0:0:0:0:0:0:0:1"),
    (
        "::ffff:127.0.0.9",
        [false, false, false, true, false],
        "127.0.0.9",
    ),
    (
        "2002:7f00:1::",
        [false, false, false, true, false],
        "2002:7f00:1:0:0:0:0:0",
    ),
    ("10.0.0.1", [false, false, false, false, false], "10.0.0.1"),
    (
        "172.16.0.1",
        [false, false, false, false, false],
        "172.16.0.1",
    ),
    (
        "172.32.0.1",
        [false, false, false, false, true],
        "172.32.0.1",
    ),
    (
        "192.168.1.1",
        [false, false, false, false, false],
        "192.168.1.1",
    ),
    (
        "100.64.0.1",
        [false, false, false, false, false],
        "100.64.0.1",
    ),
    (
        "100.128.0.1",
        [false, false, false, false, true],
        "100.128.0.1",
    ),
    (
        "198.18.0.1",
        [false, false, false, false, false],
        "198.18.0.1",
    ),
    (
        "198.51.100.1",
        [false, false, false, false, false],
        "198.51.100.1",
    ),
    (
        "203.0.113.5",
        [false, false, false, false, false],
        "203.0.113.5",
    ),
    (
        "192.0.2.1",
        [false, false, false, false, false],
        "192.0.2.1",
    ),
    (
        "224.0.0.1",
        [false, false, false, false, false],
        "224.0.0.1",
    ),
    (
        "fc00::1",
        [false, false, false, false, false],
        "fc00:0:0:0:0:0:0:1",
    ),
    (
        "fec0::1",
        [false, false, false, false, false],
        "fec0:0:0:0:0:0:0:1",
    ),
    (
        "2001:db8::1",
        [false, false, false, false, false],
        "2001:db8:0:0:0:0:0:1",
    ),
    (
        "ff02::1",
        [false, false, false, false, false],
        "ff02:0:0:0:0:0:0:1",
    ),
    (
        "93.184.216.34",
        [false, false, false, false, true],
        "93.184.216.34",
    ),
    (
        "2606:4700::1111",
        [false, false, false, false, true],
        "2606:4700:0:0:0:0:0:1111",
    ),
    (
        "2002:0808:0808::1",
        [false, false, false, false, true],
        "2002:808:808:0:0:0:0:1",
    ),
    (
        "64:ff9b::10.0.0.1",
        [false, false, false, false, false],
        "64:ff9b:0:0:0:0:a00:1",
    ),
    (
        "64:ff9b:1::a9fe:a9fe",
        [true, false, false, false, false],
        "64:ff9b:1:0:0:0:a9fe:a9fe",
    ),
    (
        "2001:0:1:2::80ff:fffe",
        [false, false, false, true, false],
        "2001:0:1:2:0:0:80ff:fffe",
    ),
    (
        "1:0:0:0:0:0:0:0",
        [false, false, false, false, true],
        "1:0:0:0:0:0:0:0",
    ),
    ("::2", [false, false, true, false, false], "0:0:0:0:0:0:0:2"),
];

const GUARD_VALIDATE: &[(&str, Policy, Result<&str, &str>)] = &[
    ("", Policy::PublicOnly, Err("Webhook: empty value.")),
    ("", Policy::InternalAllowed, Err("Webhook: empty value.")),
    ("", Policy::InternalRequired, Err("Webhook: empty value.")),
    ("   ", Policy::PublicOnly, Err("Webhook: empty value.")),
    ("   ", Policy::InternalAllowed, Err("Webhook: empty value.")),
    (
        "   ",
        Policy::InternalRequired,
        Err("Webhook: empty value."),
    ),
    (
        "http://public.example/x",
        Policy::PublicOnly,
        Ok("http://public.example/x"),
    ),
    (
        "http://public.example/x",
        Policy::InternalAllowed,
        Ok("http://public.example/x"),
    ),
    (
        "http://public.example/x",
        Policy::InternalRequired,
        Err(
            "Webhook: the host resolves to a public address (93.184.216.34). A local or internal destination is expected here \u{2014} this endpoint receives source code.",
        ),
    ),
    (
        " https://public.example/x ",
        Policy::PublicOnly,
        Ok("https://public.example/x"),
    ),
    (
        " https://public.example/x ",
        Policy::InternalAllowed,
        Ok("https://public.example/x"),
    ),
    (
        " https://public.example/x ",
        Policy::InternalRequired,
        Err(
            "Webhook: the host resolves to a public address (93.184.216.34). A local or internal destination is expected here \u{2014} this endpoint receives source code.",
        ),
    ),
    (
        "https://mixed.example",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a private or local address (10.0.0.1). A public destination is expected here.",
        ),
    ),
    (
        "https://mixed.example",
        Policy::InternalAllowed,
        Ok("https://mixed.example"),
    ),
    (
        "https://mixed.example",
        Policy::InternalRequired,
        Err(
            "Webhook: the host resolves to a public address (93.184.216.34). A local or internal destination is expected here \u{2014} this endpoint receives source code.",
        ),
    ),
    (
        "http://meta.example",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a link-local address (169.254.169.254), used by instance metadata services.",
        ),
    ),
    (
        "http://meta.example",
        Policy::InternalAllowed,
        Err(
            "Webhook: the host resolves to a link-local address (169.254.169.254), used by instance metadata services.",
        ),
    ),
    (
        "http://meta.example",
        Policy::InternalRequired,
        Err(
            "Webhook: the host resolves to a link-local address (169.254.169.254), used by instance metadata services.",
        ),
    ),
    (
        "http://wire.example/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to 168.63.129.16, a cloud provider's instance metadata address.",
        ),
    ),
    (
        "http://wire.example/",
        Policy::InternalAllowed,
        Err(
            "Webhook: the host resolves to 168.63.129.16, a cloud provider's instance metadata address.",
        ),
    ),
    (
        "http://wire.example/",
        Policy::InternalRequired,
        Err(
            "Webhook: the host resolves to 168.63.129.16, a cloud provider's instance metadata address.",
        ),
    ),
    (
        "http://v6meta.example/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to fd00:ec2:0:0:0:0:0:254, a cloud provider's instance metadata address.",
        ),
    ),
    (
        "http://v6meta.example/",
        Policy::InternalAllowed,
        Err(
            "Webhook: the host resolves to fd00:ec2:0:0:0:0:0:254, a cloud provider's instance metadata address.",
        ),
    ),
    (
        "http://v6meta.example/",
        Policy::InternalRequired,
        Err(
            "Webhook: the host resolves to fd00:ec2:0:0:0:0:0:254, a cloud provider's instance metadata address.",
        ),
    ),
    (
        "http://teredo.example/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a link-local address (2001:0:1:2:0:0:5601:5601), used by instance metadata services.",
        ),
    ),
    (
        "http://teredo.example/",
        Policy::InternalAllowed,
        Err(
            "Webhook: the host resolves to a link-local address (2001:0:1:2:0:0:5601:5601), used by instance metadata services.",
        ),
    ),
    (
        "http://teredo.example/",
        Policy::InternalRequired,
        Err(
            "Webhook: the host resolves to a link-local address (2001:0:1:2:0:0:5601:5601), used by instance metadata services.",
        ),
    ),
    (
        "http://zero.example/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to the unspecified address (0.0.0.0), which reaches this machine. Name the destination itself.",
        ),
    ),
    (
        "http://zero.example/",
        Policy::InternalAllowed,
        Err(
            "Webhook: the host resolves to the unspecified address (0.0.0.0), which reaches this machine. Name the destination itself.",
        ),
    ),
    (
        "http://zero.example/",
        Policy::InternalRequired,
        Err(
            "Webhook: the host resolves to the unspecified address (0.0.0.0), which reaches this machine. Name the destination itself.",
        ),
    ),
    (
        "http://169.254.169.254/latest",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a link-local address (169.254.169.254), used by instance metadata services.",
        ),
    ),
    (
        "http://169.254.169.254/latest",
        Policy::InternalAllowed,
        Err(
            "Webhook: the host resolves to a link-local address (169.254.169.254), used by instance metadata services.",
        ),
    ),
    (
        "http://169.254.169.254/latest",
        Policy::InternalRequired,
        Err(
            "Webhook: the host resolves to a link-local address (169.254.169.254), used by instance metadata services.",
        ),
    ),
    (
        "http://[fe80::1]/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a link-local address (fe80:0:0:0:0:0:0:1), used by instance metadata services.",
        ),
    ),
    (
        "http://[fe80::1]/",
        Policy::InternalAllowed,
        Err(
            "Webhook: the host resolves to a link-local address (fe80:0:0:0:0:0:0:1), used by instance metadata services.",
        ),
    ),
    (
        "http://[fe80::1]/",
        Policy::InternalRequired,
        Err(
            "Webhook: the host resolves to a link-local address (fe80:0:0:0:0:0:0:1), used by instance metadata services.",
        ),
    ),
    (
        "http://[::ffff:169.254.169.254]/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a link-local address (169.254.169.254), used by instance metadata services.",
        ),
    ),
    (
        "http://[::ffff:169.254.169.254]/",
        Policy::InternalAllowed,
        Err(
            "Webhook: the host resolves to a link-local address (169.254.169.254), used by instance metadata services.",
        ),
    ),
    (
        "http://[::ffff:169.254.169.254]/",
        Policy::InternalRequired,
        Err(
            "Webhook: the host resolves to a link-local address (169.254.169.254), used by instance metadata services.",
        ),
    ),
    (
        "http://2852039166/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a link-local address (169.254.169.254), used by instance metadata services.",
        ),
    ),
    (
        "http://2852039166/",
        Policy::InternalAllowed,
        Err(
            "Webhook: the host resolves to a link-local address (169.254.169.254), used by instance metadata services.",
        ),
    ),
    (
        "http://2852039166/",
        Policy::InternalRequired,
        Err(
            "Webhook: the host resolves to a link-local address (169.254.169.254), used by instance metadata services.",
        ),
    ),
    (
        "http://0x7f.0.0.1/",
        Policy::PublicOnly,
        Ok("http://0x7f.0.0.1/"),
    ),
    (
        "http://0x7f.0.0.1/",
        Policy::InternalAllowed,
        Ok("http://0x7f.0.0.1/"),
    ),
    (
        "http://0x7f.0.0.1/",
        Policy::InternalRequired,
        Err(
            "Webhook: the host could not be resolved, so it cannot be verified as internal \u{2014} and this endpoint receives source code.",
        ),
    ),
    (
        "http://[::]/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to the unspecified address (0:0:0:0:0:0:0:0), which reaches this machine. Name the destination itself.",
        ),
    ),
    (
        "http://[::]/",
        Policy::InternalAllowed,
        Err(
            "Webhook: the host resolves to the unspecified address (0:0:0:0:0:0:0:0), which reaches this machine. Name the destination itself.",
        ),
    ),
    (
        "http://[::]/",
        Policy::InternalRequired,
        Err(
            "Webhook: the host resolves to the unspecified address (0:0:0:0:0:0:0:0), which reaches this machine. Name the destination itself.",
        ),
    ),
    (
        "http://0.0.0.0:2375/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to the unspecified address (0.0.0.0), which reaches this machine. Name the destination itself.",
        ),
    ),
    (
        "http://0.0.0.0:2375/",
        Policy::InternalAllowed,
        Err(
            "Webhook: the host resolves to the unspecified address (0.0.0.0), which reaches this machine. Name the destination itself.",
        ),
    ),
    (
        "http://0.0.0.0:2375/",
        Policy::InternalRequired,
        Err(
            "Webhook: the host resolves to the unspecified address (0.0.0.0), which reaches this machine. Name the destination itself.",
        ),
    ),
    (
        "http://docker-proxy:2375/containers/create",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a private or local address (172.18.0.3). A public destination is expected here.",
        ),
    ),
    (
        "http://docker-proxy:2375/containers/create",
        Policy::InternalAllowed,
        Err(
            "Webhook: docker-proxy:2375 is the Docker daemon, which no setting may send requests to.",
        ),
    ),
    (
        "http://docker-proxy:2375/containers/create",
        Policy::InternalRequired,
        Err(
            "Webhook: docker-proxy:2375 is the Docker daemon, which no setting may send requests to.",
        ),
    ),
    (
        "http://DOCKER-PROXY:2375/",
        Policy::PublicOnly,
        Err(
            "Webhook: DOCKER-PROXY:2375 is the Docker daemon, which no setting may send requests to.",
        ),
    ),
    (
        "http://DOCKER-PROXY:2375/",
        Policy::InternalAllowed,
        Err(
            "Webhook: DOCKER-PROXY:2375 is the Docker daemon, which no setting may send requests to.",
        ),
    ),
    (
        "http://DOCKER-PROXY:2375/",
        Policy::InternalRequired,
        Err(
            "Webhook: the host could not be resolved, so it cannot be verified as internal \u{2014} and this endpoint receives source code.",
        ),
    ),
    (
        "http://172.18.0.3:2375/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a private or local address (172.18.0.3). A public destination is expected here.",
        ),
    ),
    (
        "http://172.18.0.3:2375/",
        Policy::InternalAllowed,
        Err(
            "Webhook: 172.18.0.3:2375 is the Docker daemon, which no setting may send requests to.",
        ),
    ),
    (
        "http://172.18.0.3:2375/",
        Policy::InternalRequired,
        Err(
            "Webhook: 172.18.0.3:2375 is the Docker daemon, which no setting may send requests to.",
        ),
    ),
    (
        "http://172.18.0.3:2376/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a private or local address (172.18.0.3). A public destination is expected here.",
        ),
    ),
    (
        "http://172.18.0.3:2376/",
        Policy::InternalAllowed,
        Ok("http://172.18.0.3:2376/"),
    ),
    (
        "http://172.18.0.3:2376/",
        Policy::InternalRequired,
        Ok("http://172.18.0.3:2376/"),
    ),
    (
        "http://db:3306/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a private or local address (172.18.0.4). A public destination is expected here.",
        ),
    ),
    (
        "http://db:3306/",
        Policy::InternalAllowed,
        Err("Webhook: db:3306 is the database, which no setting may send requests to."),
    ),
    (
        "http://db:3306/",
        Policy::InternalRequired,
        Err("Webhook: db:3306 is the database, which no setting may send requests to."),
    ),
    (
        "http://db:33060/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a private or local address (172.18.0.4). A public destination is expected here.",
        ),
    ),
    (
        "http://db:33060/",
        Policy::InternalAllowed,
        Err("Webhook: db:33060 is the database, which no setting may send requests to."),
    ),
    (
        "http://db:33060/",
        Policy::InternalRequired,
        Err("Webhook: db:33060 is the database, which no setting may send requests to."),
    ),
    (
        "http://172.18.0.4:3306/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a private or local address (172.18.0.4). A public destination is expected here.",
        ),
    ),
    (
        "http://172.18.0.4:3306/",
        Policy::InternalAllowed,
        Err("Webhook: 172.18.0.4:3306 is the database, which no setting may send requests to."),
    ),
    (
        "http://172.18.0.4:3306/",
        Policy::InternalRequired,
        Err("Webhook: 172.18.0.4:3306 is the database, which no setting may send requests to."),
    ),
    (
        "http://127.0.0.5:3307/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a private or local address (127.0.0.5). A public destination is expected here.",
        ),
    ),
    (
        "http://127.0.0.5:3307/",
        Policy::InternalAllowed,
        Err("Webhook: 127.0.0.5:3307 is the database, which no setting may send requests to."),
    ),
    (
        "http://127.0.0.5:3307/",
        Policy::InternalRequired,
        Err("Webhook: 127.0.0.5:3307 is the database, which no setting may send requests to."),
    ),
    (
        "http://[::1]:3307/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a private or local address (0:0:0:0:0:0:0:1). A public destination is expected here.",
        ),
    ),
    (
        "http://[::1]:3307/",
        Policy::InternalAllowed,
        Err("Webhook: ::1:3307 is the database, which no setting may send requests to."),
    ),
    (
        "http://[::1]:3307/",
        Policy::InternalRequired,
        Err("Webhook: ::1:3307 is the database, which no setting may send requests to."),
    ),
    (
        "http://localhost:3307/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a private or local address (127.0.0.1). A public destination is expected here.",
        ),
    ),
    (
        "http://localhost:3307/",
        Policy::InternalAllowed,
        Err("Webhook: localhost:3307 is the database, which no setting may send requests to."),
    ),
    (
        "http://localhost:3307/",
        Policy::InternalRequired,
        Err("Webhook: localhost:3307 is the database, which no setting may send requests to."),
    ),
    (
        "http://localhost:3306/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a private or local address (127.0.0.1). A public destination is expected here.",
        ),
    ),
    (
        "http://localhost:3306/",
        Policy::InternalAllowed,
        Ok("http://localhost:3306/"),
    ),
    (
        "http://localhost:3306/",
        Policy::InternalRequired,
        Ok("http://localhost:3306/"),
    ),
    (
        "http://[::ffff:127.0.0.9]:3307/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a private or local address (127.0.0.9). A public destination is expected here.",
        ),
    ),
    (
        "http://[::ffff:127.0.0.9]:3307/",
        Policy::InternalAllowed,
        Err(
            "Webhook: ::ffff:127.0.0.9:3307 is the database, which no setting may send requests to.",
        ),
    ),
    (
        "http://[::ffff:127.0.0.9]:3307/",
        Policy::InternalRequired,
        Err(
            "Webhook: ::ffff:127.0.0.9:3307 is the database, which no setting may send requests to.",
        ),
    ),
    (
        "https://10.96.0.1/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a private or local address (10.96.0.1). A public destination is expected here.",
        ),
    ),
    (
        "https://10.96.0.1/",
        Policy::InternalAllowed,
        Err("Webhook: 10.96.0.1:443 is the Kubernetes API, which no setting may send requests to."),
    ),
    (
        "https://10.96.0.1/",
        Policy::InternalRequired,
        Err("Webhook: 10.96.0.1:443 is the Kubernetes API, which no setting may send requests to."),
    ),
    (
        "http://10.96.0.1/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a private or local address (10.96.0.1). A public destination is expected here.",
        ),
    ),
    (
        "http://10.96.0.1/",
        Policy::InternalAllowed,
        Ok("http://10.96.0.1/"),
    ),
    (
        "http://10.96.0.1/",
        Policy::InternalRequired,
        Ok("http://10.96.0.1/"),
    ),
    (
        "https://node.example:6443/",
        Policy::PublicOnly,
        Err(
            "Webhook: node.example:6443 is refused \u{2014} in a Kubernetes cluster, port 6443 is the Kubernetes API server's, which no setting may send requests to.",
        ),
    ),
    (
        "https://node.example:6443/",
        Policy::InternalAllowed,
        Err(
            "Webhook: node.example:6443 is refused \u{2014} in a Kubernetes cluster, port 6443 is the Kubernetes API server's, which no setting may send requests to.",
        ),
    ),
    (
        "https://node.example:6443/",
        Policy::InternalRequired,
        Err(
            "Webhook: the host could not be resolved, so it cannot be verified as internal \u{2014} and this endpoint receives source code.",
        ),
    ),
    (
        "http://10.0.0.7:10250/pods",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a private or local address (10.0.0.7). A public destination is expected here.",
        ),
    ),
    (
        "http://10.0.0.7:10250/pods",
        Policy::InternalAllowed,
        Err(
            "Webhook: 10.0.0.7:10250 is refused \u{2014} in a Kubernetes cluster, port 10250 is the kubelet's, which no setting may send requests to.",
        ),
    ),
    (
        "http://10.0.0.7:10250/pods",
        Policy::InternalRequired,
        Err(
            "Webhook: 10.0.0.7:10250 is refused \u{2014} in a Kubernetes cluster, port 10250 is the kubelet's, which no setting may send requests to.",
        ),
    ),
    (
        "https://internal.example:8443/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a private or local address (10.1.2.3). A public destination is expected here.",
        ),
    ),
    (
        "https://internal.example:8443/",
        Policy::InternalAllowed,
        Ok("https://internal.example:8443/"),
    ),
    (
        "https://internal.example:8443/",
        Policy::InternalRequired,
        Ok("https://internal.example:8443/"),
    ),
    (
        "http://docker_proxy:2375/",
        Policy::PublicOnly,
        Ok("http://docker_proxy:2375/"),
    ),
    (
        "http://docker_proxy:2375/",
        Policy::InternalAllowed,
        Ok("http://docker_proxy:2375/"),
    ),
    (
        "http://docker_proxy:2375/",
        Policy::InternalRequired,
        Err(
            "Webhook: the host could not be resolved, so it cannot be verified as internal \u{2014} and this endpoint receives source code.",
        ),
    ),
    (
        "https://u@public.example:8443/",
        Policy::PublicOnly,
        Ok("https://u@public.example:8443/"),
    ),
    (
        "https://u@public.example:8443/",
        Policy::InternalAllowed,
        Ok("https://u@public.example:8443/"),
    ),
    (
        "https://u@public.example:8443/",
        Policy::InternalRequired,
        Err(
            "Webhook: the host resolves to a public address (93.184.216.34). A local or internal destination is expected here \u{2014} this endpoint receives source code.",
        ),
    ),
    (
        "ftp://x/",
        Policy::PublicOnly,
        Err("Webhook: scheme \"ftp\" is not allowed (expected: https, http)."),
    ),
    (
        "ftp://x/",
        Policy::InternalAllowed,
        Err("Webhook: scheme \"ftp\" is not allowed (expected: https, http)."),
    ),
    (
        "ftp://x/",
        Policy::InternalRequired,
        Err("Webhook: scheme \"ftp\" is not allowed (expected: https, http)."),
    ),
    (
        "localhost:8080",
        Policy::PublicOnly,
        Err("Webhook: scheme \"localhost\" is not allowed (expected: https, http)."),
    ),
    (
        "localhost:8080",
        Policy::InternalAllowed,
        Err("Webhook: scheme \"localhost\" is not allowed (expected: https, http)."),
    ),
    (
        "localhost:8080",
        Policy::InternalRequired,
        Err("Webhook: scheme \"localhost\" is not allowed (expected: https, http)."),
    ),
    (
        "mailto:a@b",
        Policy::PublicOnly,
        Err("Webhook: scheme \"mailto\" is not allowed (expected: https, http)."),
    ),
    (
        "mailto:a@b",
        Policy::InternalAllowed,
        Err("Webhook: scheme \"mailto\" is not allowed (expected: https, http)."),
    ),
    (
        "mailto:a@b",
        Policy::InternalRequired,
        Err("Webhook: scheme \"mailto\" is not allowed (expected: https, http)."),
    ),
    (
        "http:///x",
        Policy::PublicOnly,
        Err("Webhook: missing host."),
    ),
    (
        "http:///x",
        Policy::InternalAllowed,
        Err("Webhook: missing host."),
    ),
    (
        "http:///x",
        Policy::InternalRequired,
        Err("Webhook: missing host."),
    ),
    (
        "http://a b/",
        Policy::PublicOnly,
        Err("Webhook: unreadable URL."),
    ),
    (
        "http://a b/",
        Policy::InternalAllowed,
        Err("Webhook: unreadable URL."),
    ),
    (
        "http://a b/",
        Policy::InternalRequired,
        Err("Webhook: unreadable URL."),
    ),
    ("http://a%2eb/", Policy::PublicOnly, Ok("http://a%2eb/")),
    (
        "http://a%2eb/",
        Policy::InternalAllowed,
        Ok("http://a%2eb/"),
    ),
    (
        "http://a%2eb/",
        Policy::InternalRequired,
        Err(
            "Webhook: the host could not be resolved, so it cannot be verified as internal \u{2014} and this endpoint receives source code.",
        ),
    ),
    (
        "HTTP://public.example/",
        Policy::PublicOnly,
        Ok("HTTP://public.example/"),
    ),
    (
        "HTTP://public.example/",
        Policy::InternalAllowed,
        Ok("HTTP://public.example/"),
    ),
    (
        "HTTP://public.example/",
        Policy::InternalRequired,
        Err(
            "Webhook: the host resolves to a public address (93.184.216.34). A local or internal destination is expected here \u{2014} this endpoint receives source code.",
        ),
    ),
    (
        "https://[2001:db8::1]/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a private or local address (2001:db8:0:0:0:0:0:1). A public destination is expected here.",
        ),
    ),
    (
        "https://[2001:db8::1]/",
        Policy::InternalAllowed,
        Ok("https://[2001:db8::1]/"),
    ),
    (
        "https://[2001:db8::1]/",
        Policy::InternalRequired,
        Ok("https://[2001:db8::1]/"),
    ),
    (
        "http://rebind.example:11434/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a private or local address (127.0.0.1). A public destination is expected here.",
        ),
    ),
    (
        "http://rebind.example:11434/",
        Policy::InternalAllowed,
        Ok("http://rebind.example:11434/"),
    ),
    (
        "http://rebind.example:11434/",
        Policy::InternalRequired,
        Ok("http://rebind.example:11434/"),
    ),
    (
        "https://public.example:99999/",
        Policy::PublicOnly,
        Ok("https://public.example:99999/"),
    ),
    (
        "https://public.example:99999/",
        Policy::InternalAllowed,
        Ok("https://public.example:99999/"),
    ),
    (
        "https://public.example:99999/",
        Policy::InternalRequired,
        Err(
            "Webhook: the host resolves to a public address (93.184.216.34). A local or internal destination is expected here \u{2014} this endpoint receives source code.",
        ),
    ),
    (
        "http://public.example:0/",
        Policy::PublicOnly,
        Ok("http://public.example:0/"),
    ),
    (
        "http://public.example:0/",
        Policy::InternalAllowed,
        Ok("http://public.example:0/"),
    ),
    (
        "http://public.example:0/",
        Policy::InternalRequired,
        Err(
            "Webhook: the host resolves to a public address (93.184.216.34). A local or internal destination is expected here \u{2014} this endpoint receives source code.",
        ),
    ),
    (
        "http://[fe80::1%25eth0]/",
        Policy::PublicOnly,
        Ok("http://[fe80::1%25eth0]/"),
    ),
    (
        "http://[fe80::1%25eth0]/",
        Policy::InternalAllowed,
        Ok("http://[fe80::1%25eth0]/"),
    ),
    (
        "http://[fe80::1%25eth0]/",
        Policy::InternalRequired,
        Err(
            "Webhook: the host could not be resolved, so it cannot be verified as internal \u{2014} and this endpoint receives source code.",
        ),
    ),
    (
        "http://internal.example/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a private or local address (10.1.2.3). A public destination is expected here.",
        ),
    ),
    (
        "http://internal.example/",
        Policy::InternalAllowed,
        Ok("http://internal.example/"),
    ),
    (
        "http://internal.example/",
        Policy::InternalRequired,
        Ok("http://internal.example/"),
    ),
    (
        "http://unknown.example/",
        Policy::PublicOnly,
        Ok("http://unknown.example/"),
    ),
    (
        "http://unknown.example/",
        Policy::InternalAllowed,
        Ok("http://unknown.example/"),
    ),
    (
        "http://unknown.example/",
        Policy::InternalRequired,
        Err(
            "Webhook: the host could not be resolved, so it cannot be verified as internal \u{2014} and this endpoint receives source code.",
        ),
    ),
    (
        "//public.example/x",
        Policy::PublicOnly,
        Err("Webhook: scheme \"(none)\" is not allowed (expected: https, http)."),
    ),
    (
        "//public.example/x",
        Policy::InternalAllowed,
        Err("Webhook: scheme \"(none)\" is not allowed (expected: https, http)."),
    ),
    (
        "//public.example/x",
        Policy::InternalRequired,
        Err("Webhook: scheme \"(none)\" is not allowed (expected: https, http)."),
    ),
    (
        "http://[v1.x]/",
        Policy::PublicOnly,
        Err("Webhook: unreadable URL."),
    ),
    (
        "http://[v1.x]/",
        Policy::InternalAllowed,
        Err("Webhook: unreadable URL."),
    ),
    (
        "http://[v1.x]/",
        Policy::InternalRequired,
        Err("Webhook: unreadable URL."),
    ),
    (
        "https://user:pw@[::1]:3307/",
        Policy::PublicOnly,
        Err(
            "Webhook: the host resolves to a private or local address (0:0:0:0:0:0:0:1). A public destination is expected here.",
        ),
    ),
    (
        "https://user:pw@[::1]:3307/",
        Policy::InternalAllowed,
        Err("Webhook: ::1:3307 is the database, which no setting may send requests to."),
    ),
    (
        "https://user:pw@[::1]:3307/",
        Policy::InternalRequired,
        Err("Webhook: ::1:3307 is the database, which no setting may send requests to."),
    ),
];

/// Host, port, policy, then the destination's URL, host and addresses (space-separated), or the refusal.
type EndpointCase = (
    &'static str,
    u32,
    Policy,
    Result<(&'static str, &'static str, &'static str), &'static str>,
);

const GUARD_ENDPOINT: &[EndpointCase] = &[
    (
        "public.example",
        6514,
        Policy::PublicOnly,
        Ok(("public.example:6514", "public.example", "93.184.216.34")),
    ),
    (
        "public.example",
        6514,
        Policy::InternalAllowed,
        Ok(("public.example:6514", "public.example", "93.184.216.34")),
    ),
    (
        "public.example",
        6514,
        Policy::InternalRequired,
        Err(
            "SIEM: the host resolves to a public address (93.184.216.34). A local or internal destination is expected here \u{2014} this endpoint receives source code.",
        ),
    ),
    (
        "[2606:4700::1111]",
        6514,
        Policy::PublicOnly,
        Ok((
            "[2606:4700::1111]:6514",
            "2606:4700::1111",
            "2606:4700:0:0:0:0:0:1111",
        )),
    ),
    (
        "[2606:4700::1111]",
        6514,
        Policy::InternalAllowed,
        Ok((
            "[2606:4700::1111]:6514",
            "2606:4700::1111",
            "2606:4700:0:0:0:0:0:1111",
        )),
    ),
    (
        "[2606:4700::1111]",
        6514,
        Policy::InternalRequired,
        Err(
            "SIEM: the host resolves to a public address (2606:4700:0:0:0:0:0:1111). A local or internal destination is expected here \u{2014} this endpoint receives source code.",
        ),
    ),
    (
        "2606:4700::1111",
        514,
        Policy::PublicOnly,
        Ok((
            "[2606:4700::1111]:514",
            "2606:4700::1111",
            "2606:4700:0:0:0:0:0:1111",
        )),
    ),
    (
        "2606:4700::1111",
        514,
        Policy::InternalAllowed,
        Ok((
            "[2606:4700::1111]:514",
            "2606:4700::1111",
            "2606:4700:0:0:0:0:0:1111",
        )),
    ),
    (
        "2606:4700::1111",
        514,
        Policy::InternalRequired,
        Err(
            "SIEM: the host resolves to a public address (2606:4700:0:0:0:0:0:1111). A local or internal destination is expected here \u{2014} this endpoint receives source code.",
        ),
    ),
    (" ", 514, Policy::PublicOnly, Err("SIEM: missing host.")),
    (
        " ",
        514,
        Policy::InternalAllowed,
        Err("SIEM: missing host."),
    ),
    (
        " ",
        514,
        Policy::InternalRequired,
        Err("SIEM: missing host."),
    ),
    (
        "public.example",
        0,
        Policy::PublicOnly,
        Err("SIEM: the port must be between 1 and 65535."),
    ),
    (
        "public.example",
        0,
        Policy::InternalAllowed,
        Err("SIEM: the port must be between 1 and 65535."),
    ),
    (
        "public.example",
        0,
        Policy::InternalRequired,
        Err("SIEM: the port must be between 1 and 65535."),
    ),
    (
        "public.example",
        65536,
        Policy::PublicOnly,
        Err("SIEM: the port must be between 1 and 65535."),
    ),
    (
        "public.example",
        65536,
        Policy::InternalAllowed,
        Err("SIEM: the port must be between 1 and 65535."),
    ),
    (
        "public.example",
        65536,
        Policy::InternalRequired,
        Err("SIEM: the port must be between 1 and 65535."),
    ),
    (
        "docker-proxy",
        2375,
        Policy::PublicOnly,
        Err(
            "SIEM: the host resolves to a private or local address (172.18.0.3). A public destination is expected here.",
        ),
    ),
    (
        "docker-proxy",
        2375,
        Policy::InternalAllowed,
        Err("SIEM: docker-proxy:2375 is the Docker daemon, which no setting may send requests to."),
    ),
    (
        "docker-proxy",
        2375,
        Policy::InternalRequired,
        Err("SIEM: docker-proxy:2375 is the Docker daemon, which no setting may send requests to."),
    ),
    (
        "172.18.0.4",
        3306,
        Policy::PublicOnly,
        Err(
            "SIEM: the host resolves to a private or local address (172.18.0.4). A public destination is expected here.",
        ),
    ),
    (
        "172.18.0.4",
        3306,
        Policy::InternalAllowed,
        Err("SIEM: 172.18.0.4:3306 is the database, which no setting may send requests to."),
    ),
    (
        "172.18.0.4",
        3306,
        Policy::InternalRequired,
        Err("SIEM: 172.18.0.4:3306 is the database, which no setting may send requests to."),
    ),
    (
        "rebind.example",
        514,
        Policy::PublicOnly,
        Err(
            "SIEM: the host resolves to a private or local address (127.0.0.1). A public destination is expected here.",
        ),
    ),
    (
        "rebind.example",
        514,
        Policy::InternalAllowed,
        Ok(("rebind.example:514", "rebind.example", "127.0.0.1")),
    ),
    (
        "rebind.example",
        514,
        Policy::InternalRequired,
        Ok(("rebind.example:514", "rebind.example", "127.0.0.1")),
    ),
    (
        "meta.example",
        514,
        Policy::PublicOnly,
        Err(
            "SIEM: the host resolves to a link-local address (169.254.169.254), used by instance metadata services.",
        ),
    ),
    (
        "meta.example",
        514,
        Policy::InternalAllowed,
        Err(
            "SIEM: the host resolves to a link-local address (169.254.169.254), used by instance metadata services.",
        ),
    ),
    (
        "meta.example",
        514,
        Policy::InternalRequired,
        Err(
            "SIEM: the host resolves to a link-local address (169.254.169.254), used by instance metadata services.",
        ),
    ),
    (
        "node.example",
        10250,
        Policy::PublicOnly,
        Err(
            "SIEM: node.example:10250 is refused \u{2014} in a Kubernetes cluster, port 10250 is the kubelet's, which no setting may send requests to.",
        ),
    ),
    (
        "node.example",
        10250,
        Policy::InternalAllowed,
        Err(
            "SIEM: node.example:10250 is refused \u{2014} in a Kubernetes cluster, port 10250 is the kubelet's, which no setting may send requests to.",
        ),
    ),
    (
        "node.example",
        10250,
        Policy::InternalRequired,
        Err(
            "SIEM: the host could not be resolved, so it cannot be verified as internal \u{2014} and this endpoint receives source code.",
        ),
    ),
    (
        "unknown.example",
        514,
        Policy::PublicOnly,
        Ok(("unknown.example:514", "unknown.example", "")),
    ),
    (
        "unknown.example",
        514,
        Policy::InternalAllowed,
        Ok(("unknown.example:514", "unknown.example", "")),
    ),
    (
        "unknown.example",
        514,
        Policy::InternalRequired,
        Err(
            "SIEM: the host could not be resolved, so it cannot be verified as internal \u{2014} and this endpoint receives source code.",
        ),
    ),
    (
        "[::1",
        3307,
        Policy::PublicOnly,
        Err(
            "SIEM: the host resolves to a private or local address (0:0:0:0:0:0:0:1). A public destination is expected here.",
        ),
    ),
    (
        "[::1",
        3307,
        Policy::InternalAllowed,
        Err("SIEM: ::1:3307 is the database, which no setting may send requests to."),
    ),
    (
        "[::1",
        3307,
        Policy::InternalRequired,
        Err("SIEM: ::1:3307 is the database, which no setting may send requests to."),
    ),
];

const GUARD_RESERVED: &[(&str, u32, Option<&str>)] = &[
    (
        "db",
        3306,
        Some("Repository URL: db:3306 is the database, which no setting may send requests to."),
    ),
    (
        "DB",
        33060,
        Some("Repository URL: DB:33060 is the database, which no setting may send requests to."),
    ),
    (
        "[::1]",
        3307,
        Some("Repository URL: ::1:3307 is the database, which no setting may send requests to."),
    ),
    (
        "127.0.0.1",
        3307,
        Some(
            "Repository URL: 127.0.0.1:3307 is the database, which no setting may send requests to.",
        ),
    ),
    (
        "localhost",
        3307,
        Some(
            "Repository URL: localhost:3307 is the database, which no setting may send requests to.",
        ),
    ),
    (
        "10.96.0.1",
        443,
        Some(
            "Repository URL: 10.96.0.1:443 is the Kubernetes API, which no setting may send requests to.",
        ),
    ),
    (
        "anything.example",
        6443,
        Some(
            "Repository URL: anything.example:6443 is refused \u{2014} in a Kubernetes cluster, port 6443 is the Kubernetes API server's, which no setting may send requests to.",
        ),
    ),
    (
        "x",
        10250,
        Some(
            "Repository URL: x:10250 is refused \u{2014} in a Kubernetes cluster, port 10250 is the kubelet's, which no setting may send requests to.",
        ),
    ),
    (" ", 3306, None),
    ("public.example", 3306, None),
    ("docker-proxy", 2376, None),
    (
        "172.18.0.3",
        2375,
        Some(
            "Repository URL: 172.18.0.3:2375 is the Docker daemon, which no setting may send requests to.",
        ),
    ),
    (
        "[172.18.0.4",
        3306,
        Some(
            "Repository URL: 172.18.0.4:3306 is the database, which no setting may send requests to.",
        ),
    ),
    (
        "172.18.0.4]",
        3306,
        Some(
            "Repository URL: 172.18.0.4:3306 is the database, which no setting may send requests to.",
        ),
    ),
    (
        " db ",
        3306,
        Some("Repository URL: db:3306 is the database, which no setting may send requests to."),
    ),
    ("unknown.example", 3307, None),
    ("0.0.0.0", 3307, None),
    (
        "::ffff:127.0.0.1",
        3307,
        Some(
            "Repository URL: ::ffff:127.0.0.1:3307 is the database, which no setting may send requests to.",
        ),
    ),
    (
        "10.96.0.1",
        6443,
        Some(
            "Repository URL: 10.96.0.1:6443 is refused \u{2014} in a Kubernetes cluster, port 6443 is the Kubernetes API server's, which no setting may send requests to.",
        ),
    ),
    ("db", 99999, None),
];

const ALLOWLIST_GUARD: &[(&str, &str, bool, Option<&str>)] = &[
    (
        "",
        "http://db:3306/x.git",
        false,
        Some("Repository URL: db:3306 is the database, which no setting may send requests to."),
    ),
    (
        "",
        "ssh://git@db:33060/x.git",
        false,
        Some("Repository URL: db:33060 is the database, which no setting may send requests to."),
    ),
    ("", "git@localhost:a/b", true, None),
    (
        "",
        "https://localhost:3307/x.git",
        false,
        Some(
            "Repository URL: localhost:3307 is the database, which no setting may send requests to.",
        ),
    ),
    (
        "",
        "https://10.96.0.1/x.git",
        false,
        Some(
            "Repository URL: 10.96.0.1:443 is the Kubernetes API, which no setting may send requests to.",
        ),
    ),
    (
        "",
        "https://forge.example:6443/x.git",
        false,
        Some(
            "Repository URL: forge.example:6443 is refused \u{2014} in a Kubernetes cluster, port 6443 is the Kubernetes API server's, which no setting may send requests to.",
        ),
    ),
    (
        "",
        "ssh://git@[::1]:3307/x.git",
        false,
        Some("Repository URL: ::1:3307 is the database, which no setting may send requests to."),
    ),
    ("", "https://db/x.git", true, None),
    ("", "https://public.example/x.git", true, None),
    (
        "",
        "git://docker-proxy:2375/x",
        false,
        Some(
            "Repository URL: docker-proxy:2375 is the Docker daemon, which no setting may send requests to.",
        ),
    ),
    (
        "db,*.example",
        "http://db:3306/x.git",
        false,
        Some("Repository URL: db:3306 is the database, which no setting may send requests to."),
    ),
    (
        "db,*.example",
        "ssh://git@db:33060/x.git",
        false,
        Some("Repository URL: db:33060 is the database, which no setting may send requests to."),
    ),
    (
        "db,*.example",
        "git@localhost:a/b",
        false,
        Some(
            "Cloning from localhost is not allowed on this instance; allowed hosts: db, *.example.",
        ),
    ),
    (
        "db,*.example",
        "https://localhost:3307/x.git",
        false,
        Some(
            "Repository URL: localhost:3307 is the database, which no setting may send requests to.",
        ),
    ),
    (
        "db,*.example",
        "https://10.96.0.1/x.git",
        false,
        Some(
            "Repository URL: 10.96.0.1:443 is the Kubernetes API, which no setting may send requests to.",
        ),
    ),
    (
        "db,*.example",
        "https://forge.example:6443/x.git",
        false,
        Some(
            "Repository URL: forge.example:6443 is refused \u{2014} in a Kubernetes cluster, port 6443 is the Kubernetes API server's, which no setting may send requests to.",
        ),
    ),
    (
        "db,*.example",
        "ssh://git@[::1]:3307/x.git",
        false,
        Some("Repository URL: ::1:3307 is the database, which no setting may send requests to."),
    ),
    ("db,*.example", "https://db/x.git", true, None),
    ("db,*.example", "https://public.example/x.git", true, None),
    (
        "db,*.example",
        "git://docker-proxy:2375/x",
        false,
        Some(
            "Repository URL: docker-proxy:2375 is the Docker daemon, which no setting may send requests to.",
        ),
    ),
];
