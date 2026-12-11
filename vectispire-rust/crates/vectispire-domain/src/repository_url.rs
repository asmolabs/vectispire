//! A repository URL's rules — Java's `RepositoryUrl` (`validate`, `host`, `port`, `identity`,
//! `normalizeHost`, `hasHost`, `isHttps`, `carriesCredential`); `redact` and `shortName` are in
//! [`crate::target`].
//!
//! **This is not input validation, it is a security control.** The URL lands in a `git clone` run
//! by an agent: an uncontrolled value there is arbitrary code execution on the machine doing the
//! scanning, and a URL naming the metadata endpoint hands the agent's cloud credentials to whoever
//! typed it. It is checked at entry *and* before a scan's task is handed out — rows can predate any
//! validation — so the functions taking a `&str` read stored values too, not only [`RepositoryUrl`].
//!
//! **A contract, to the character.** A Java and a Rust control plane share the database: a URL one
//! accepts and the other refuses is a repository that scans or not depending on which process
//! claims it, and [`identity`] is stored (`t_repository.url_identity`). Java reads URLs with
//! `java.net.URI`, so this reads them with a port of its parser ([`java_uri`]); the answers are
//! proven by values the JVM computed (`tests/java_parity.rs`, from `parity/Golden.java`).
//!
//! Two forms are accepted and nothing else: a URL whose scheme is `https` or `ssh`, or the short SCP
//! form `git@host:path` everyone copies out of GitHub. `git://` only to this machine's loopback — see
//! [`UrlRefusal::CleartextGit`], the one place this departs from Java on purpose.

pub(crate) mod java_uri;

use crate::net::is_link_local_literal;
use std::fmt;
use vectispire_kernel::text::{java_strip, java_trim};

const LINK_LOCAL_REFUSED: &str = "The URL points at a link-local or cloud metadata address, where the instance metadata lives. Clone from the forge's own address.";

/// Why a repository URL is refused — each sentence Java's, word for word: it is the text an
/// operator or a pipeline reads, whichever control plane answered.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UrlRefusal {
    #[error("The repository URL is required.")]
    Required,
    #[error("Invalid URL. Expected \"https://…\", \"ssh://…\" or \"git@host:path\".")]
    Unreadable,
    /// `file://` would clone a local path on the agent; `ext::` makes git itself run a command. An
    /// allowlist is the only safe shape: a denylist has to anticipate every transport git gains.
    #[error("Scheme \"{scheme}\" is not allowed. Expected https, ssh or git.")]
    SchemeNotAllowed { scheme: String },
    /// Beyond Java, which cloned `git://` anywhere (ASVS V12.3.1): the transport carries no
    /// authentication and no encryption, so anyone on the path can hand the scan another tree, and
    /// the findings, the gate's verdict and the signed report then describe code the forge never
    /// held. Loopback stays — nothing crosses a network — for a local `git daemon`.
    #[error(
        "git:// is neither authenticated nor encrypted: anyone on the path could hand the scan another tree. Use the forge's https:// or ssh:// address; git:// is accepted only to localhost, 127.0.0.0/8 or [::1]."
    )]
    CleartextGit,
    #[error("The URL must name a host.")]
    NoHost,
    #[error(
        "The URL contains a character a repository address does not need (a space, '#', '?' or '\\'). Use the address the forge gives for cloning."
    )]
    Character,
    /// An upper-case scheme is a scheme to `java.net.URI` and a local path to JGit.
    #[error("Write the scheme in lower case: \"{lower}://\".")]
    UpperCaseScheme { lower: String },
    #[error("The URL's host part is ambiguous: at most one '@', and no escaped character.")]
    AmbiguousAuthority,
    #[error("The URL's host part is ambiguous. Use the address the forge gives for cloning.")]
    AmbiguousHost,
    /// The clone is the one outbound request the SSRF guard never sees: JGit issues it itself.
    /// Private ranges stay allowed — a self-hosted forge is the ordinary case.
    #[error("{}", LINK_LOCAL_REFUSED)]
    LinkLocal,
}

/// Why a text is not a host as a token or an allowlist binds to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HostError {
    #[error("Expected a host name such as gitlab.example.com — no scheme, port or path.")]
    NotAHostName,
    #[error("{}", LINK_LOCAL_REFUSED)]
    LinkLocal,
}

/// A repository URL that passed [`validate`], with the host and port its clone connects to.
///
/// No `Display`, and a `Debug` that masks: the URL may carry a token (decision 0022 refuses new
/// ones, old rows keep theirs), and only the clone may read it — [`Self::as_str`] says so at the
/// call site.
#[derive(Clone, PartialEq, Eq)]
pub struct RepositoryUrl {
    url: String,
    host: String,
    port: u32,
}

impl RepositoryUrl {
    /// # Errors
    /// The refusal [`validate`] gives, sentence for sentence.
    pub fn parse(url: &str) -> Result<Self, UrlRefusal> {
        validate(url)?;
        // A URL `validate` accepts always has both; were one ever missing, refusing is the safe answer.
        let host = host(url).ok_or(UrlRefusal::NoHost)?;
        let port = port(url).ok_or(UrlRefusal::NoHost)?;
        Ok(Self {
            url: url.to_owned(),
            host,
            port,
        })
    }

    /// The URL as stored, credential included: for the clone and the column, never for display.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.url
    }

    /// The host as written (case and trailing dot kept, brackets around an IPv6 address).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port the clone connects to: the one written, or the transport's.
    #[must_use]
    pub const fn port(&self) -> u32 {
        self.port
    }

    /// See [`identity`].
    #[must_use]
    pub fn identity(&self) -> Option<String> {
        identity(&self.url)
    }

    /// The URL with its credential masked, for every display, message and log line.
    #[must_use]
    pub fn redacted(&self) -> std::borrow::Cow<'_, str> {
        crate::target::redact_url(&self.url)
    }
}

impl TryFrom<&str> for RepositoryUrl {
    type Error = UrlRefusal;

    fn try_from(url: &str) -> Result<Self, Self::Error> {
        Self::parse(url)
    }
}

impl fmt::Debug for RepositoryUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RepositoryUrl")
            .field(&self.redacted())
            .finish()
    }
}

/// `Ok` if the URL may be cloned, otherwise Java's reason.
///
/// # Errors
/// The first rule the URL breaks, in Java's order: blank, unreadable, scheme, no host, ambiguous,
/// link-local.
pub fn validate(url: &str) -> Result<(), UrlRefusal> {
    if java_strip(url).is_empty() {
        return Err(UrlRefusal::Required);
    }
    if let Some(scp) = scp_form(url) {
        if is_link_local_literal(scp.host) {
            return Err(UrlRefusal::LinkLocal);
        }
        return Ok(());
    }
    let parsed = java_uri::parse(url).map_err(|_| UrlRefusal::Unreadable)?;
    let scheme = parsed.scheme.unwrap_or_default().to_ascii_lowercase();
    if !matches!(scheme.as_str(), "https" | "ssh" | "git") {
        return Err(UrlRefusal::SchemeNotAllowed { scheme });
    }
    let host = parsed
        .host
        .filter(|host| !host.is_empty())
        .ok_or(UrlRefusal::NoHost)?;
    if let Some(ambiguous) = ambiguity(url, &host) {
        return Err(ambiguous);
    }
    if is_link_local_literal(&host) {
        return Err(UrlRefusal::LinkLocal);
    }
    if scheme == "git" && !is_loopback_host(&host) {
        return Err(UrlRefusal::CleartextGit);
    }
    Ok(())
}

/// `localhost` (or a name under it) or a loopback literal: a name that only this machine answers.
fn is_loopback_host(host: &str) -> bool {
    let name = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    if name == "localhost" || name.ends_with(".localhost") {
        return true;
    }
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    crate::net::parse_literal(unbracketed).is_some_and(crate::net::is_loopback)
}

/// The host a URL names, in either accepted form, as written; `None` when there is none to read or
/// when the URL could be read as naming two (see [`ambiguity`]). The allowlist, the binding of an
/// HTTPS token to its host and the link-local refusal all decide on this, and each would otherwise
/// decide on a host the clone does not connect to.
#[must_use]
pub fn host(url: &str) -> Option<String> {
    if let Some(scp) = scp_form(url) {
        return Some(scp.host.to_owned());
    }
    java_uri::parse(url)
        .ok()?
        .host
        .filter(|host| !host.is_empty() && ambiguity(url, host).is_none())
}

/// The port a clone of this URL connects to: the one written, or its transport's — 22 for SSH and
/// the `user@host:path` form, 443 for HTTPS, 80 for HTTP, 9418 for `git://`. `None` when no host can
/// be read. A port above 65535 is answered as written, as `java.net.URI` reads it: no clone reaches
/// it, and no reserved endpoint is there.
#[must_use]
pub fn port(url: &str) -> Option<u32> {
    host(url)?;
    if scp_form(url).is_some() {
        return Some(22);
    }
    let parsed = java_uri::parse(url).ok()?;
    if let Some(written) = parsed.port.filter(|&port| port > 0) {
        return Some(written);
    }
    match parsed.scheme?.to_ascii_lowercase().as_str() {
        "https" => Some(443),
        "http" => Some(80),
        "git" => Some(9418),
        "ssh" | "git+ssh" | "ssh+git" => Some(22),
        _ => None,
    }
}

/// What makes two URLs the same repository (decision 0037 §4): the host lower-cased without its
/// trailing dots, `/`, then the path — runs of `/` folded, leading and trailing `/` removed, one
/// trailing `.git` removed, lower-cased. Nothing of the scheme, the user part or the port: SSH and
/// HTTPS reach one repository on two ports. So `git@GitLab.example.org:Team/API.git`,
/// `ssh://git@gitlab.example.org:2222/team/api` and `https://user:token@gitlab.example.org/team/api/`
/// are all `gitlab.example.org/team/api`.
///
/// **A stored value** (`t_repository.url_identity`): a change to this rule leaves every stored
/// identity describing the old one. The path is compared as written, never percent-decoded, and
/// lower-cased by Unicode's full mapping, as Java's `toLowerCase(Locale.ROOT)` does (`İ` becomes
/// `i̇`, a final `Σ` becomes `ς`).
#[must_use]
pub fn identity(url: &str) -> Option<String> {
    let trimmed = java_trim(url);
    let path = match scp_form(trimmed) {
        Some(scp) => scp.path.to_owned(),
        None => {
            host(trimmed)?;
            java_uri::parse(trimmed).ok()?.raw_path.unwrap_or_default()
        }
    };
    let host = host(trimmed)?.to_lowercase();
    let host = host.trim_end_matches('.');
    if host.is_empty() {
        return None;
    }
    Some(format!("{host}/{}", identity_path(&path)))
}

fn identity_path(path: &str) -> String {
    let lowered = path.to_lowercase();
    let mut folded = String::with_capacity(lowered.len());
    for c in lowered.chars() {
        if !(c == '/' && folded.ends_with('/')) {
            folded.push(c);
        }
    }
    let folded = folded.trim_matches('/');
    match folded.strip_suffix(".git") {
        Some(repository) => repository.trim_matches('/').to_owned(),
        None => folded.to_owned(),
    }
}

/// Whether the URL clones over HTTPS — the only transport an HTTPS token is for.
#[must_use]
pub fn is_https(url: &str) -> bool {
    java_trim(url)
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
}

/// Whether the URL carries a secret of its own: any user part over HTTPS, a password over SSH.
/// Refused for new URLs (decision 0022): a token there is stored in the clear and travels to every
/// agent. `ssh://git@host` and `git@host:path` carry a login, not a secret.
///
/// The user part runs to the last `@` before the first `/`, through `#` and `?`: JGit, which sends
/// the credential, reads it that way, and `https://user:secret#@host/…` carried a password a check
/// stopping at `#` could not see.
#[must_use]
pub fn carries_credential(url: &str) -> bool {
    user_info(java_trim(url))
        .is_some_and(|(scheme, user)| !scheme.eq_ignore_ascii_case("ssh://") || user.contains(':'))
}

/// Whether the URL's host is `host`, both compared as [`HostName`] writes them; `false` when either
/// is not a host name.
#[must_use]
pub fn has_host(url: &str, host: &str) -> bool {
    self::host(url).is_some_and(|found| {
        matches!((HostName::parse(&found), HostName::parse(host)), (Ok(a), Ok(b)) if a == b)
    })
}

/// A host as a token or an allowlist entry is bound to it — Java's `normalizeHost`: lower case, no
/// trailing dot, no port, no scheme, never a link-local or metadata literal. An IPv6 literal is not
/// a host name here, as in Java.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HostName(String);

impl HostName {
    /// # Errors
    /// [`HostError::NotAHostName`] for anything but dot-separated labels of letters, digits and
    /// inner hyphens (253 characters at most); [`HostError::LinkLocal`] for a literal in the
    /// link-local range or a metadata address.
    pub fn parse(host: &str) -> Result<Self, HostError> {
        // Unicode lower-casing, as `toLowerCase(Locale.ROOT)`: the Kelvin sign becomes a `k`.
        let lowered = java_trim(host).to_lowercase();
        let value = lowered.trim_end_matches('.');
        if value.is_empty() || value.len() > 253 || !is_host_name(value) {
            return Err(HostError::NotAHostName);
        }
        if is_link_local_literal(value) {
            return Err(HostError::LinkLocal);
        }
        Ok(Self(value.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HostName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// `^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$`
fn is_host_name(value: &str) -> bool {
    value.split('.').all(|label| {
        let bytes = label.as_bytes();
        matches!((bytes.first(), bytes.last()), (Some(first), Some(last))
            if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric())
            && bytes
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// `user@host:path`, Java's `^[A-Za-z0-9._-]+@([A-Za-z0-9.-]+):(?!//)([A-Za-z0-9._/-]+)$`. The path
/// may not open with `//`: JGit reads that string as a local path, not as a remote on `host`.
struct ScpForm<'a> {
    host: &'a str,
    path: &'a str,
}

fn scp_form(url: &str) -> Option<ScpForm<'_>> {
    let (user, rest) = url.split_once('@')?;
    let (host, path) = rest.split_once(':')?;
    let all = |text: &str, extra: &[u8]| {
        !text.is_empty()
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
    };
    (all(user, b"._-") && all(host, b".-") && all(path, b"._/-") && !path.starts_with("//"))
        .then_some(ScpForm { host, path })
}

/// The scheme with its `://`, and the user part, of `^([A-Za-z][A-Za-z0-9+.-]*://)([^/]*)@`.
fn user_info(url: &str) -> Option<(&str, &str)> {
    let scheme_end = url.find("://")?;
    let mut scheme = url[..scheme_end].chars();
    let valid = scheme.next().is_some_and(|c| c.is_ascii_alphabetic())
        && scheme.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'));
    if !valid {
        return None;
    }
    let authority_start = scheme_end + 3;
    let rest = &url[authority_start..];
    let authority = &rest[..rest.find('/').unwrap_or(rest.len())];
    let at = authority.rfind('@')?;
    Some((&url[..authority_start], &authority[..at]))
}

/// Why a URL that `java.net.URI` reads could be read differently by the clone, or `None`.
///
/// **Two parsers read every repository URL, and they disagree.** The checks read `java.net.URI`'s
/// host; the clone connects where JGit's `URIish` says, a set of regular expressions of its own. A
/// `#` or a `?` starts a fragment or a query for the first and is an ordinary character of a user
/// name for the second; an upper-case scheme is a scheme for the first and a local path for the
/// second. Rather than predicting `URIish`, this refuses what no git remote needs: the characters on
/// which the two readings part, a second `@` or an escape in the authority, and any host the
/// authority does not spell literally.
fn ambiguity(url: &str, host: &str) -> Option<UrlRefusal> {
    if url
        .chars()
        .any(|c| c <= ' ' || matches!(c, '\u{7f}' | '#' | '?' | '\\'))
    {
        return Some(UrlRefusal::Character);
    }
    let Some(scheme_end) = url.find("://") else {
        return Some(UrlRefusal::NoHost);
    };
    let scheme = &url[..scheme_end];
    let lower = scheme.to_lowercase();
    if scheme != lower {
        return Some(UrlRefusal::UpperCaseScheme { lower });
    }
    let rest = &url[scheme_end + 3..];
    let authority = &rest[..rest.find('/').unwrap_or(rest.len())];
    if authority.matches('@').count() > 1 || authority.contains('%') {
        return Some(UrlRefusal::AmbiguousAuthority);
    }
    let host_and_port = authority
        .split_once('@')
        .map_or(authority, |(_, after)| after);
    let spelled = match host_and_port.find(']') {
        Some(close) if host_and_port.starts_with('[') => &host_and_port[..=close],
        _ if host_and_port.starts_with('[') => host_and_port,
        _ => &host_and_port[..host_and_port.find(':').unwrap_or(host_and_port.len())],
    };
    (!java_equals_ignore_case(spelled, host)).then_some(UrlRefusal::AmbiguousHost)
}

/// `String.equalsIgnoreCase`: equal, or equal once each character is upper-cased, or once that is
/// lower-cased again — with Java's one-character mappings, where Rust's would expand `ß` to `SS`.
fn java_equals_ignore_case(a: &str, b: &str) -> bool {
    fn single(mut mapped: impl Iterator<Item = char>, original: char) -> char {
        match (mapped.next(), mapped.next()) {
            (Some(one), None) => one,
            _ => original,
        }
    }
    let upper = |c: char| single(c.to_uppercase(), c);
    let lower = |c: char| single(c.to_lowercase(), c);
    a.chars().count() == b.chars().count()
        && a.chars()
            .zip(b.chars())
            .all(|(x, y)| x == y || upper(x) == upper(y) || lower(upper(x)) == lower(upper(y)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `TargetsTest.acceptsTheTwoForms`.
    #[test]
    fn accepts_the_two_forms() {
        for url in [
            "https://github.com/org/project.git",
            "ssh://git@github.com/org/project.git",
            "git@github.com:org/project.git",
            // A self-hosted forge on the internal network is the ordinary case, not an attack.
            "https://10.0.0.5/org/project.git",
            "https://user:token@github.com/org/project.git",
        ] {
            assert_eq!(validate(url), Ok(()), "{url}");
            assert!(RepositoryUrl::parse(url).is_ok(), "{url}");
        }
    }

    /// `git://` to this machine crosses no network: a local `git daemon` stays cloneable.
    #[test]
    fn git_over_loopback_is_accepted() {
        for url in [
            "git://127.0.0.1:9418/repo.git",
            "git://127.1.2.3/repo.git",
            "git://[::1]/repo.git",
            "git://localhost/repo.git",
            "git://LOCALHOST./repo.git",
            "git://forge.localhost/repo.git",
        ] {
            assert_eq!(validate(url), Ok(()), "{url}");
        }
    }

    /// `TargetsTest.refusesEverythingElse`, each with the reason Java gives.
    #[test]
    fn refuses_everything_else() {
        let link_local = Err(UrlRefusal::LinkLocal);
        for (url, refusal) in [
            (
                "file:///etc/passwd",
                Err(UrlRefusal::SchemeNotAllowed {
                    scheme: "file".into(),
                }),
            ),
            ("ext::sh -c whoami", Err(UrlRefusal::Unreadable)),
            ("https:///no-host", Err(UrlRefusal::NoHost)),
            ("not a url at all", Err(UrlRefusal::Unreadable)),
            ("", Err(UrlRefusal::Required)),
            (
                "https://169.254.169.254/latest/meta-data",
                link_local.clone(),
            ),
            ("https://[fe80::1]/org/project.git", link_local.clone()),
            (
                "https://[::ffff:169.254.169.254]/org/project.git",
                link_local.clone(),
            ),
            ("git@169.254.169.254:org/project.git", link_local.clone()),
            (
                "https://100.100.100.200/latest/meta-data",
                link_local.clone(),
            ),
            (
                "https://[fd00:ec2::254]/latest/meta-data",
                link_local.clone(),
            ),
            (
                "https://allowed.example#@other.example/repo.git",
                Err(UrlRefusal::Character),
            ),
            (
                "https://allowed.example?@other.example/repo.git",
                Err(UrlRefusal::Character),
            ),
            (
                "ssh://git@allowed.example#@other.example/repo.git",
                Err(UrlRefusal::Character),
            ),
            (
                "git://allowed.example?@other.example/repo",
                Err(UrlRefusal::Character),
            ),
            ("git://example.com/project", Err(UrlRefusal::CleartextGit)),
            ("git://10.0.0.5/project", Err(UrlRefusal::CleartextGit)),
            ("git://localhost.example/x", Err(UrlRefusal::CleartextGit)),
            ("git://[::2]/x", Err(UrlRefusal::CleartextGit)),
            (
                "https://a@allowed.example@other.example/repo.git",
                Err(UrlRefusal::NoHost),
            ),
            (
                "https://allowed%2eexample/repo.git",
                Err(UrlRefusal::NoHost),
            ),
            (
                "HTTPS://allowed.example/repo.git",
                Err(UrlRefusal::UpperCaseScheme {
                    lower: "https".into(),
                }),
            ),
            (
                "git@allowed.example://other.example/repo.git",
                Err(UrlRefusal::Unreadable),
            ),
        ] {
            assert_eq!(validate(url), refusal, "{url}");
            assert!(RepositoryUrl::parse(url).is_err(), "{url}");
        }
    }

    /// Ambiguity reached past `java.net.URI`: a host it reads, spelled differently in the authority.
    #[test]
    fn an_escape_or_a_second_at_in_the_authority_is_ambiguous() {
        assert_eq!(
            ambiguity("https://a@b@host/x", "host"),
            Some(UrlRefusal::AmbiguousAuthority)
        );
        assert_eq!(
            ambiguity("https://ho%41st/x", "ho"),
            Some(UrlRefusal::AmbiguousAuthority)
        );
        assert_eq!(
            ambiguity("https://user@other/x", "host"),
            Some(UrlRefusal::AmbiguousHost)
        );
        assert_eq!(ambiguity("https://user@HOST:22/x", "host"), None);
        assert_eq!(ambiguity("https://[::1]:22/x", "[::1]"), None);
    }

    #[test]
    fn the_refusals_read_as_java_writes_them() {
        assert_eq!(
            UrlRefusal::SchemeNotAllowed {
                scheme: "file".into()
            }
            .to_string(),
            "Scheme \"file\" is not allowed. Expected https, ssh or git."
        );
        assert_eq!(
            UrlRefusal::Character.to_string(),
            "The URL contains a character a repository address does not need (a space, '#', '?' or '\\'). Use the address the forge gives for cloning."
        );
        assert_eq!(UrlRefusal::LinkLocal.to_string(), LINK_LOCAL_REFUSED);
        assert_eq!(HostError::LinkLocal.to_string(), LINK_LOCAL_REFUSED);
    }

    /// `TargetsTest.readsTheHost` and `anAmbiguousUrlHasNoHost`.
    #[test]
    fn reads_the_host_of_either_form() {
        assert_eq!(
            host("git@github.com:org/p.git").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            host("https://alice:t@gitlab.internal:8443/org/p.git").as_deref(),
            Some("gitlab.internal")
        );
        assert_eq!(host("not a url"), None);
        for url in [
            "https://allowed.example#@other.example/repo.git",
            "https://allowed.example?@other.example/repo.git",
            "https://a@allowed.example@other.example/repo.git",
        ] {
            assert_eq!(host(url), None, "{url}");
        }
    }

    /// `GitHostAllowlistTest.aCloneReachesItsTransportsPort`.
    #[test]
    fn a_clone_reaches_its_transports_port() {
        for (url, expected) in [
            ("https://forge.example/x.git", 443),
            ("http://forge.example/x.git", 80),
            ("ssh://git@forge.example/x.git", 22),
            ("git@forge.example:group/x.git", 22),
            ("git://forge.example/x.git", 9418),
            ("ssh://git@forge.example:2222/x.git", 2222),
        ] {
            assert_eq!(port(url), Some(expected), "{url}");
        }
        assert_eq!(port("ftp://forge.example/x"), None);
        assert_eq!(port("not a url"), None);
    }

    /// `TargetsTest.aCredentialBehindAFragmentIsSeen` and the masking cases.
    #[test]
    fn a_credential_is_seen_wherever_jgit_reads_one() {
        assert!(carries_credential(
            "https://user:secret#@host.example/repo.git"
        ));
        assert!(carries_credential("https://token?@host.example/repo.git"));
        assert!(!carries_credential("https://host.example/org/p@1.git"));
        assert!(!carries_credential("ssh://git@host.example/p.git"));
        assert!(carries_credential("ssh://git:hunter2@host/p.git"));
        assert!(!carries_credential("git@github.com:org/p.git"));
        assert!(carries_credential("  https://t@h/x"));
    }

    #[test]
    fn https_is_read_after_trimming_and_in_any_case() {
        assert!(is_https(" HTTPS://h/x"));
        assert!(!is_https("ssh://h/x"));
        assert!(!is_https("https:/"));
        assert!(!is_https("éhttps://h"));
    }

    /// `RepositoryIdentityTest.oneRepositoryWhateverTheSpelling`.
    #[test]
    fn one_repository_whatever_the_spelling() {
        for url in [
            "https://gitlab.example.org/team/api",
            "https://gitlab.example.org/team/api.git",
            "https://gitlab.example.org/team/api/",
            "https://gitlab.example.org/team/api.git/",
            "https://gitlab.example.org//team//api",
            "https://GitLab.Example.ORG/Team/API.git",
            "https://gitlab.example.org./team/api",
            "https://gitlab.example.org:443/team/api.git",
            "https://gitlab.example.org:8443/team/api.git",
            "https://user:token@gitlab.example.org/team/api.git",
            "https://oauth2@gitlab.example.org/team/api.git",
            "ssh://git@gitlab.example.org/team/api.git",
            "ssh://git@gitlab.example.org:2222/team/api.git",
            "ssh://gitlab.example.org/team/api",
            "git@gitlab.example.org:team/api.git",
            "git@gitlab.example.org:/team/api.git",
            "git@GITLAB.example.org:Team/Api",
            "git://gitlab.example.org/team/api.git",
            "  https://gitlab.example.org/team/api.git  ",
        ] {
            assert_eq!(
                identity(url).as_deref(),
                Some("gitlab.example.org/team/api"),
                "{url}"
            );
        }
    }

    /// `RepositoryIdentityTest.anotherRepositoryIsAnotherIdentity` and `noHostNoIdentity`.
    #[test]
    fn another_repository_is_another_identity() {
        let api = identity("https://gitlab.example.org/team/api");
        assert!(api.is_some());
        for other in [
            "https://gitlab.example.org/team/api-v2",
            "https://gitlab.example.org/other/api",
            "https://gitlab.example.org/team/sub/api",
            "https://github.example.org/team/api",
            "git@git.example.org:team/api.git",
            "https://gitlab.example.org/team/api.git.git",
            "https://gitlab.example.org/team.git/api",
        ] {
            let identity = identity(other);
            assert!(identity.is_some(), "{other}");
            assert_ne!(identity, api, "{other}");
        }
        for none in [
            "",
            "not a url",
            "https:///no-host",
            "https://allowed.example#@other.example/repo.git",
        ] {
            assert_eq!(identity(none), None, "{none}");
        }
    }

    #[test]
    fn a_host_name_is_lower_case_without_its_trailing_dots() {
        assert_eq!(
            HostName::parse(" GitLab.Example.ORG.. ").map(|h| h.to_string()),
            Ok("gitlab.example.org".to_owned())
        );
        for refused in [
            "",
            "https://h",
            "host:443",
            "-a.com",
            "a-.com",
            "a..b",
            "a_b",
            "[::1]",
            "h\u{e9}",
        ] {
            assert_eq!(
                HostName::parse(refused),
                Err(HostError::NotAHostName),
                "{refused}"
            );
        }
        assert_eq!(
            HostName::parse(&"a".repeat(254)),
            Err(HostError::NotAHostName)
        );
        assert!(HostName::parse(&"a".repeat(253)).is_ok());
        assert_eq!(
            HostName::parse("169.254.169.254"),
            Err(HostError::LinkLocal)
        );
        assert_eq!(HostName::parse("2852039166"), Err(HostError::LinkLocal));
    }

    #[test]
    fn has_host_compares_normalized_hosts() {
        assert!(has_host("https://GitHub.com./x", "github.com"));
        assert!(has_host("git@github.com:a/b", "GITHUB.COM."));
        assert!(!has_host("https://github.com/x", "gitlab.com"));
        assert!(!has_host("https://[::1]/x", "[::1]"), "not a host name");
    }

    #[test]
    fn the_debug_form_masks_the_credential() {
        let url = RepositoryUrl::parse("https://alice:ghp_secret@github.com/org/p.git")
            .unwrap_or_else(|refusal| panic!("{refusal}"));
        let debug = format!("{url:?}");
        assert!(!debug.contains("ghp_secret"), "{debug}");
        assert_eq!(
            (url.host(), url.port()),
            ("github.com", 443),
            "{}",
            url.as_str()
        );
    }

    #[test]
    fn equals_ignore_case_is_javas() {
        assert!(java_equals_ignore_case("GitHub.COM", "github.com"));
        assert!(java_equals_ignore_case("\u{212A}", "k"), "Kelvin sign");
        assert!(!java_equals_ignore_case("stra\u{df}e", "STRASSE"));
        assert!(!java_equals_ignore_case("a", "ab"));
    }
}
