//! What a forge's listing answers, read — Java's `GitLabLister`, `GitHubLister`, `ForgePath`, `LinkHeader`,
//! `RateLimit` and the rules of `OutboundPager` that decide before anything is sent.
//!
//! **The next page is followed on the pager's own origin and under its API root, or not at all.** A forge
//! names its next page in a header or a body, and that URL is the forge's to write: a `Link` to another host —
//! or to a neighbour application under the same name (`https://tools.example.org/wiki/…` beside
//! `…/gitlab/api/v4`) — would carry the token there. Every URL is compared with the origin and the root before
//! the credential is attached; an encoded dot is refused rather than guessed at, since the server may decode
//! it into a `..` the comparison never saw.
//!
//! **Rate limits are waited out within a bound, never raced; a 403 is not always a refusal**: GitHub answers a
//! spent limit with 403 and `X-RateLimit-Remaining: 0`, and a 403 carrying none of the limit's headers is the
//! forge refusing the token something.

use super::discovery::DiscoveredRepository;
use crate::repository_url::java_uri;
use serde_json::Value;
use vectispire_kernel::instant::{Duration, Instant};

pub use vectispire_contracts::forges::listing::path_segment;

/// `LinkHeader.target(header, "next")`: the target of the first link whose `rel` names `next`, as written.
/// Read character by character: a GitLab keyset cursor is a query string carrying commas and semicolons.
#[must_use]
pub fn link_next(header: Option<&str>) -> Option<String> {
    let header = header.filter(|h| !h.trim().is_empty())?;
    let mut at = 0;
    while at < header.len() {
        let open = at + header[at..].find('<')?;
        let close = open + 1 + header[open + 1..].find('>')?;
        let target = header[open + 1..close].trim();
        let end = parameters_end(header, close + 1);
        if relations(&header[close + 1..end])
            .iter()
            .any(|r| r == "next")
            && !target.is_empty()
        {
            return Some(target.to_owned());
        }
        at = end;
    }
    None
}

/// The parameters run to the next link: a `<` outside quotes.
fn parameters_end(header: &str, from: usize) -> usize {
    let mut quoted = false;
    for (offset, c) in header[from..].char_indices() {
        match c {
            '"' => quoted = !quoted,
            '<' if !quoted => return from + offset,
            _ => {}
        }
    }
    header.len()
}

/// The `rel` parameter's types, lower-cased.
fn relations(parameters: &str) -> Vec<String> {
    let mut types = Vec::new();
    for parameter in parameters.split(';') {
        let trimmed = parameter.trim();
        let Some((name, value)) = trimmed.split_once('=') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("rel") {
            continue;
        }
        let mut value = value.trim();
        if !value.starts_with('"')
            && let Some(comma) = value.rfind(',')
        {
            value = &value[..comma];
        }
        let value = match value.strip_prefix('"') {
            Some(rest) => rest.split('"').next().unwrap_or(rest),
            None => value,
        };
        types.extend(value.split_whitespace().map(str::to_lowercase));
    }
    types
}

/// GitLab: `Link` when it is there, otherwise `X-Next-Page` — the page number its offset listings state, the
/// `Link` being left out of an answer it would make too long.
#[must_use]
pub fn gitlab_next(link: Option<&str>, next_page: Option<&str>, url: &str) -> Option<String> {
    link_next(link).or_else(|| {
        let page = next_page?.trim();
        ((1..=9).contains(&page.len()) && page.bytes().all(|b| b.is_ascii_digit()))
            .then(|| with_query_parameter(url, "page", page))
    })
}

/// `url` with `name` set to `value`, replacing it where the query has it already.
#[must_use]
pub fn with_query_parameter(url: &str, name: &str, value: &str) -> String {
    let base = url.split('#').next().unwrap_or(url);
    let (path, query) = base.split_once('?').unwrap_or((base, ""));
    let mut pairs: Vec<String> = query
        .split('&')
        .filter(|pair| !pair.is_empty() && *pair != name && !pair.starts_with(&format!("{name}=")))
        .map(str::to_owned)
        .collect();
    pairs.push(format!("{name}={value}"));
    format!("{path}?{}", pairs.join("&"))
}

/// The next URL resolved against the one that produced it, when the forge wrote it relative.
#[must_use]
pub fn resolve(base: &str, target: &str) -> String {
    if java_uri::parse(target).is_ok_and(|uri| uri.scheme.is_some()) {
        return target.to_owned();
    }
    let Some(origin) = Origin::of(base) else {
        return target.to_owned();
    };
    if target.starts_with('/') {
        return format!("{}{target}", origin.prefix());
    }
    let path = java_uri::parse(base)
        .ok()
        .and_then(|uri| uri.raw_path)
        .unwrap_or_default();
    let directory = path.rfind('/').map_or("/", |slash| &path[..=slash]);
    format!("{}{directory}{target}", origin.prefix())
}

/// Scheme, host and port — the default port spelled out, so that `:443` and nothing are one origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    scheme: String,
    host: String,
    port: Option<u32>,
}

impl Origin {
    /// `None` for a URL with no scheme or host, or with a user part.
    #[must_use]
    pub fn of(url: &str) -> Option<Self> {
        let uri = java_uri::parse(url).ok()?;
        let scheme = uri.scheme?.to_lowercase();
        let host = uri.host?.to_lowercase().trim_end_matches('.').to_owned();
        if uri
            .raw_authority
            .as_deref()
            .is_some_and(|authority| authority.contains('@'))
        {
            return None;
        }
        let port = uri.port.filter(|&p| p > 0).or(match scheme.as_str() {
            "https" => Some(443),
            "http" => Some(80),
            _ => None,
        });
        Some(Self { scheme, host, port })
    }

    fn prefix(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match self.port {
            Some(port) => format!("{}://{host}:{port}", self.scheme),
            None => format!("{}://{host}", self.scheme),
        }
    }
}

impl std::fmt::Display for Origin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}://{}:{}",
            self.scheme,
            self.host,
            self.port.map_or_else(|| "-1".to_owned(), |p| p.to_string())
        )
    }
}

/// The raw path with its dot segments removed, or `None` when it cannot be compared: unreadable, or carrying
/// an encoded dot the server may decode into a segment this never removed.
fn comparable_path(url: &str) -> Option<String> {
    let path = java_uri::parse(url).ok()?.raw_path?;
    if path.to_lowercase().contains("%2e") {
        return None;
    }
    let mut kept: Vec<&str> = Vec::new();
    let segments: Vec<&str> = path.split('/').collect();
    for (i, segment) in segments.iter().enumerate() {
        match *segment {
            "." => {
                if i == segments.len() - 1 {
                    kept.push("");
                }
            }
            ".." => match kept.last() {
                Some(last) if !last.is_empty() && *last != ".." => {
                    kept.pop();
                    if i == segments.len() - 1 {
                        kept.push("");
                    }
                }
                _ => kept.push(".."),
            },
            other => kept.push(other),
        }
    }
    let normal = kept.join("/");
    let normal = if path.starts_with('/') && !normal.starts_with('/') {
        format!("/{normal}")
    } else {
        normal
    };
    if normal == ".."
        || normal.starts_with("../")
        || normal.contains("/../")
        || normal.ends_with("/..")
    {
        return None;
    }
    Some(normal)
}

/// Why a paginated forge link left the forge's origin or API root.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CrossOriginPageError {
    #[error("{label}: the pager's origin is unreadable.")]
    UnreadableOrigin { label: String },
    #[error(
        "{label}: the forge pointed the next request at {target}, which is not {origin}; nothing was sent there."
    )]
    DifferentOrigin {
        label: String,
        target: String,
        origin: String,
    },
    #[error(
        "{label}: the forge pointed the next request outside {origin}{root_path}; nothing was sent there."
    )]
    OutsideRoot {
        label: String,
        origin: String,
        root_path: String,
    },
}

/// The pager's rule, asked before anything is sent: the URL is of the pager's origin and under its root.
///
/// # Errors
/// Returns [`CrossOriginPageError`]; nothing was sent.
pub fn same_origin(label: &str, root: &str, url: &str) -> Result<(), CrossOriginPageError> {
    let origin = Origin::of(root);
    let target = Origin::of(url);
    let Some(origin) = origin else {
        return Err(CrossOriginPageError::UnreadableOrigin {
            label: label.to_owned(),
        });
    };
    if target.as_ref() != Some(&origin) {
        return Err(CrossOriginPageError::DifferentOrigin {
            label: label.to_owned(),
            target: target.map_or_else(|| "an unreadable address".to_owned(), |t| t.to_string()),
            origin: origin.to_string(),
        });
    }
    let root_path = comparable_path(root)
        .unwrap_or_default()
        .trim_end_matches('/')
        .to_owned();
    let under = comparable_path(url)
        .is_some_and(|path| path == root_path || path.starts_with(&format!("{root_path}/")));
    if !under {
        return Err(CrossOriginPageError::OutsideRoot {
            label: label.to_owned(),
            origin: origin.to_string(),
            root_path: if root_path.is_empty() {
                "/".to_owned()
            } else {
                root_path
            },
        });
    }
    Ok(())
}

/// `RateLimit.limited`: a 429, or a 403 carrying the limit's headers.
#[must_use]
pub fn rate_limited(status: u16, header: impl Fn(&str) -> Option<String>) -> bool {
    status == 429
        || (status == 403
            && (header("retry-after").is_some()
                || header("x-ratelimit-remaining").is_some_and(|v| v.trim() == "0")
                || header("ratelimit-remaining").is_some_and(|v| v.trim() == "0")))
}

/// A value below this is a delay in seconds, above it an instant in epoch seconds.
const EPOCH_THRESHOLD: i64 = 1_000_000_000;

/// `RateLimit.waitOf`: `Retry-After` (seconds or an HTTP date), then `X-RateLimit-Reset` (epoch seconds), then
/// `RateLimit-Reset` (either, told apart by size) — never negative; `None` when nothing names a wait.
#[must_use]
pub fn rate_wait(header: impl Fn(&str) -> Option<String>, now: Instant) -> Option<Duration> {
    let number = |value: &str| {
        (!value.is_empty() && value.len() <= 18 && value.bytes().all(|b| b.is_ascii_digit()))
            .then(|| value.parse::<i64>().ok())
            .flatten()
    };
    let until = |at: Instant| {
        let wait = at - now;
        if wait.is_negative() {
            Duration::ZERO
        } else {
            wait
        }
    };
    let epoch = |seconds: i64| Instant::from_unix_millis(seconds.saturating_mul(1000)).map(until);
    if let Some(value) = header("retry-after").map(|v| v.trim().to_owned()) {
        if let Some(seconds) = number(&value) {
            return Some(Duration::seconds(seconds));
        }
        if let Some(at) = http_date(&value) {
            return Some(until(at));
        }
    }
    if let Some(wait) = header("x-ratelimit-reset")
        .map(|v| v.trim().to_owned())
        .and_then(|v| number(&v))
        .and_then(epoch)
    {
        return Some(wait);
    }
    let reset = header("ratelimit-reset").map(|v| v.trim().to_owned())?;
    let value = number(&reset)?;
    if value >= EPOCH_THRESHOLD {
        epoch(value)
    } else {
        Some(Duration::seconds(value))
    }
}

/// An RFC 1123 date — `Wed, 21 Oct 2026 07:28:00 GMT`.
fn http_date(value: &str) -> Option<Instant> {
    let (_, rest) = value.split_once(", ")?;
    let mut parts = rest.split(' ');
    let day: u8 = parts.next()?.parse().ok()?;
    let month = match parts.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i32 = parts.next()?.parse().ok()?;
    let mut time = parts.next()?.split(':');
    let (hour, minute, second): (u8, u8, u8) = (
        time.next()?.parse().ok()?,
        time.next()?.parse().ok()?,
        time.next()?.parse().ok()?,
    );
    if !matches!(parts.next()?, "GMT" | "UTC") {
        return None;
    }
    Instant::utc(year, month, day, hour, minute, second)
}

// ----------------------------------------------------------------------------- the forges' answers

/// `text(node, field)`: a string that is not blank, or a number's text; `None` otherwise.
fn text(node: &Value, field: &str) -> Option<String> {
    match node.get(field)? {
        Value::String(value) if !value.trim().is_empty() => Some(value.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

fn instant(value: Option<String>) -> Option<Instant> {
    Instant::parse(&value?).ok()
}

fn flag(node: &Value, field: &str) -> Option<bool> {
    node.get(field).and_then(Value::as_bool)
}

/// The forge's id: an integral number's text, or a text.
fn forge_id(node: &Value) -> String {
    match node.get("id") {
        Some(Value::Number(number)) if number.is_i64() || number.is_u64() => number.to_string(),
        _ => text(node, "id").unwrap_or_default(),
    }
}

/// One GitLab project — `GitLabLister.repositoryOf`. A fork is named only when the token can read its source
/// (`forked_from_project`); without the field it is unknown, not "not a fork".
#[must_use]
pub fn gitlab_repository(project: &Value) -> DiscoveredRepository {
    let full_path = text(project, "path_with_namespace").unwrap_or_default();
    let namespace = project.get("namespace").unwrap_or(&Value::Null);
    let namespace_path = text(namespace, "full_path").unwrap_or_else(|| {
        full_path
            .rfind('/')
            .map_or_else(String::new, |slash| full_path[..slash].to_owned())
    });
    let size = project.pointer("/statistics/repository_size");
    DiscoveredRepository {
        forge_id: forge_id(project),
        namespace_path,
        personal: text(namespace, "kind").as_deref() == Some("user"),
        name: text(project, "name")
            .or_else(|| text(project, "path"))
            .unwrap_or_default(),
        default_branch: text(project, "default_branch"),
        archived: flag(project, "archived"),
        fork: project
            .get("forked_from_project")
            .is_some_and(Value::is_object)
            .then_some(true),
        visibility: text(project, "visibility"),
        last_activity_at: instant(text(project, "last_activity_at")),
        language: None,
        size_bytes: size.and_then(Value::as_i64),
        http_url: text(project, "http_url_to_repo"),
        ssh_url: text(project, "ssh_url_to_repo"),
        web_url: text(project, "web_url"),
        full_path,
    }
}

/// The language with the largest share; `None` when GitLab reports none.
#[must_use]
pub fn main_language(languages: Option<&Value>) -> Option<String> {
    let mut best: Option<(&str, f64)> = None;
    for (name, share) in languages?.as_object()? {
        if let Some(share) = share.as_f64()
            && best.is_none_or(|(_, current)| share > current)
        {
            best = Some((name, share));
        }
    }
    best.map(|(name, _)| name.to_owned())
}

/// One GitHub repository — `GitHubLister.repositoryOf`. The size is in kibibytes; `visibility` read from
/// `private` only where the field is missing, which then cannot say internal.
#[must_use]
pub fn github_repository(
    repository: &Value,
    namespace: &str,
    personal: bool,
) -> DiscoveredRepository {
    let full_path = text(repository, "full_name").unwrap_or_default();
    let owner = repository
        .get("owner")
        .and_then(|owner| text(owner, "login"))
        .unwrap_or_else(|| {
            full_path.find('/').map_or_else(
                || namespace.to_owned(),
                |slash| full_path[..slash].to_owned(),
            )
        });
    let visibility = text(repository, "visibility").or_else(|| {
        repository
            .get("private")
            .and_then(Value::as_bool)
            .map(|hidden| if hidden { "private" } else { "public" }.to_owned())
    });
    DiscoveredRepository {
        forge_id: forge_id(repository),
        namespace_path: owner,
        personal,
        name: text(repository, "name").unwrap_or_default(),
        default_branch: text(repository, "default_branch"),
        archived: flag(repository, "archived"),
        fork: flag(repository, "fork"),
        visibility,
        last_activity_at: instant(text(repository, "pushed_at")),
        language: text(repository, "language"),
        size_bytes: repository
            .get("size")
            .and_then(Value::as_i64)
            .and_then(|kib| kib.checked_mul(1024)),
        http_url: text(repository, "clone_url"),
        ssh_url: text(repository, "ssh_url"),
        web_url: text(repository, "html_url"),
        full_path,
    }
}

/// The ids of the organisations `X-GitHub-SSO: partial-results; organizations=1,2` says were left out —
/// `["unstated"]` when it names none.
#[must_use]
pub fn withheld_organisations(header: &str) -> Option<Vec<String>> {
    let value = header.trim();
    if !value.to_lowercase().starts_with("partial-results") {
        return None;
    }
    let ids: Vec<String> = value
        .split(';')
        .map(str::trim)
        .filter(|pair| pair.to_lowercase().starts_with("organizations="))
        .map(|pair| pair["organizations=".len()..].to_owned())
        .flat_map(|list| {
            list.split(',')
                .map(|id| id.trim().to_owned())
                .collect::<Vec<_>>()
        })
        .filter(|id| (1..=20).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit()))
        .collect();
    Some(if ids.is_empty() {
        vec!["unstated".to_owned()]
    } else {
        ids
    })
}

/// Why GitHub would not list an owner, in words an administrator can act on.
#[must_use]
pub fn github_refusal(status: u16, sso: Option<&str>, personal: bool) -> String {
    if sso.is_some_and(|sso| sso.trim().to_lowercase().starts_with("required")) {
        return "the organisation enforces SAML single sign-on and this token is not authorised for it (HTTP 403): authorise the token for the organisation on GitHub, then discover again.".to_owned();
    }
    match status {
        403 => format!(
            "GitHub refused to list its repositories to this token (HTTP 403): an IP allow list, a policy refusing this kind of token, or a token not granted {}",
            if personal {
                "the user's repositories."
            } else {
                "the organisation."
            }
        ),
        404 => format!(
            "GitHub shows no {} of that name to this token (HTTP 404): renamed, deleted, or a user rather than an organisation.",
            if personal { "user" } else { "organisation" }
        ),
        other => format!("GitHub answered the listing with HTTP {other}."),
    }
}

/// GitLab's listings: `membership=true` and `min_access_level=10` are not optional — without them gitlab.com
/// lists every public group and project of the service.
pub const GITLAB_GROUPS: &str = "/groups?min_access_level=10&order_by=id&sort=asc&per_page=100";
pub const GITLAB_PROJECTS: &str = "/projects?membership=true&min_access_level=10&statistics=true&pagination=keyset&order_by=id&sort=asc&per_page=100";
pub const GITHUB_USER: &str = "/user";
pub const GITHUB_USER_ORGS: &str = "/user/orgs?per_page=100";
pub const GITHUB_USER_REPOS: &str =
    "/user/repos?affiliation=owner&visibility=all&sort=full_name&per_page=100";

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_next_page_is_read_from_its_link_whole() {
        let header = r#"<https://gitlab.example/api/v4/projects?cursor=a,b;c&per_page=100>; rel="next", <https://x/last>; rel="last""#;
        assert_eq!(
            link_next(Some(header)).as_deref(),
            Some("https://gitlab.example/api/v4/projects?cursor=a,b;c&per_page=100")
        );
        assert_eq!(link_next(Some(r#"<https://x/1>; rel="prev first""#)), None);
        assert_eq!(
            gitlab_next(
                None,
                Some("3"),
                "https://g/api/v4/groups?page=2&per_page=100"
            )
            .as_deref(),
            Some("https://g/api/v4/groups?per_page=100&page=3")
        );
    }

    #[test]
    fn a_page_elsewhere_is_refused_before_anything_is_sent() {
        let root = "https://tools.example.org/gitlab/api/v4";
        assert!(
            same_origin(
                "GitLab",
                root,
                "https://tools.example.org/gitlab/api/v4/projects?page=2"
            )
            .is_ok()
        );
        assert!(
            same_origin(
                "GitLab",
                root,
                "https://tools.example.org:443/gitlab/api/v4/x"
            )
            .is_ok()
        );
        assert!(same_origin("GitLab", root, "https://tools.example.org/wiki/x").is_err());
        assert!(
            same_origin(
                "GitLab",
                root,
                "https://tools.example.org/gitlab/api/v4/../../wiki"
            )
            .is_err()
        );
        assert!(
            same_origin(
                "GitLab",
                root,
                "https://tools.example.org/gitlab/api/v4/%2e%2e/x"
            )
            .is_err()
        );
        assert!(same_origin("GitLab", root, "https://evil.example/gitlab/api/v4/x").is_err());
        assert!(same_origin("GitLab", root, "http://tools.example.org/gitlab/api/v4/x").is_err());
        assert!(
            same_origin(
                "GitLab",
                root,
                "https://user@tools.example.org/gitlab/api/v4/x"
            )
            .is_err()
        );
    }

    #[test]
    fn a_403_with_the_limits_headers_is_a_wait_and_without_them_a_refusal() {
        let headers = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        assert!(rate_limited(
            403,
            headers(&[("x-ratelimit-remaining", "0")])
        ));
        assert!(!rate_limited(403, headers(&[])));
        let now = Instant::utc(2026, 1, 1, 0, 0, 0).unwrap_or_else(Instant::now);
        assert_eq!(
            rate_wait(headers(&[("retry-after", "30")]), now),
            Some(Duration::seconds(30))
        );
        assert_eq!(
            rate_wait(
                headers(&[("retry-after", "Thu, 01 Jan 2026 00:00:45 GMT")]),
                now
            ),
            Some(Duration::seconds(45))
        );
        assert_eq!(
            rate_wait(headers(&[("ratelimit-reset", "12")]), now),
            Some(Duration::seconds(12))
        );
    }

    #[test]
    fn a_segment_is_encoded_and_dots_are_refused() {
        assert_eq!(
            path_segment("group/project").as_deref(),
            Some("group%2Fproject")
        );
        assert_eq!(path_segment("a b~").as_deref(), Some("a%20b~"));
        assert_eq!(path_segment(".."), None);
        assert_eq!(path_segment(""), None);
    }

    #[test]
    fn what_a_forge_leaves_out_stays_unknown() {
        let project = gitlab_repository(&json!({
            "id": 42, "path_with_namespace": "acme/backend/api", "name": "api",
            "namespace": {"full_path": "acme/backend", "kind": "group"},
            "default_branch": "main", "archived": false, "visibility": "private",
            "http_url_to_repo": "https://g/acme/backend/api.git"
        }));
        assert_eq!(project.forge_id, "42");
        assert_eq!(project.fork, None);
        assert_eq!(project.size_bytes, None);
        assert_eq!(project.archived, Some(false));
        let repository = github_repository(
            &json!({"id": 7, "full_name": "acme/web", "name": "web", "private": true, "fork": false, "size": 2}),
            "acme",
            false,
        );
        assert_eq!(repository.visibility.as_deref(), Some("private"));
        assert_eq!(repository.size_bytes, Some(2048));
        assert_eq!(repository.namespace_path, "acme");
        assert_eq!(
            withheld_organisations("partial-results; organizations=12, 34"),
            Some(vec!["12".to_owned(), "34".to_owned()])
        );
    }
}
