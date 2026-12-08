//! A page of this application to come back to after signing in, and nothing else — Java's `ReturnPath`.
//!
//! **The value arrives in a URL anybody can write** — a link mailed to a colleague — and ends in a
//! `Location` header, so every form a browser would follow off this origin is an open redirect with
//! Vectispire's name on the sign-in page before it. A browser reads `//host` and `/\host` as
//! protocol-relative, strips tabs and newlines before parsing, and a server or proxy on the way may
//! decode `%2F%2Fhost` into `//host`. Hence an allow-list of shape rather than a deny-list of hosts: one
//! leading slash, printable ASCII, no backslash, no dot segment, bounded — and every percent-decoding of
//! it held to the same rules, so an encoding cannot smuggle through what the plain form would have been
//! refused for. The sign-in page itself and `/` are refused too: returning to the first loops, and the
//! second has nothing to remember.
//!
//! Proven against the JVM (`parity/Oidc.java`, `tests/java_parity_oidc.rs`).

use std::fmt;

/// Far above any route of the interface with its query, far below a header a proxy refuses.
pub const MAX_LENGTH: usize = 1024;

/// Beyond this many layers of percent-encoding nobody legitimate is writing the link.
const MAX_DECODINGS: usize = 3;

/// A page of this application, held to Java's rules.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReturnPath(String);

impl ReturnPath {
    /// The candidate when it is one of this application's pages, `None` for anything else.
    #[must_use]
    pub fn parse(candidate: &str) -> Option<Self> {
        acceptable(candidate).then(|| Self(candidate.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The sign-in screen's address with `query` and this page appended — Java's
    /// `SignOnReturn.loginRedirect`, the page form-encoded as `URLEncoder.encode` encodes it.
    #[must_use]
    pub fn login_redirect(path: Option<&Self>, query: &str) -> String {
        match path {
            Some(path) => format!("/login?{query}&returnUrl={}", form_encoded(&path.0)),
            None => format!("/login?{query}"),
        }
    }
}

impl fmt::Display for ReturnPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// `URLEncoder.encode(value, UTF_8)`: letters, digits and `.-*_` kept, a space as `+`, every other byte
/// `%XX` in upper case. What a value in a query string is written as here, in Java's spelling.
#[must_use]
pub fn form_encoded(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'*' | b'_' => {
                out.push(char::from(byte));
            }
            b' ' => out.push('+'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

fn acceptable(candidate: &str) -> bool {
    // Printable ASCII only: whitespace and control characters are removed by a browser before it
    // parses (`/\t/evil` is `//evil`), and non-ASCII has no place in a route. Hence a byte length is
    // Java's `length()` here.
    if candidate.is_empty()
        || candidate.len() > MAX_LENGTH
        || !candidate.bytes().all(|b| (0x21..0x7f).contains(&b))
    {
        return false;
    }
    let mut form = candidate.to_owned();
    for round in 0.. {
        if !same_origin_path(&form) {
            return false;
        }
        let Some(decoded) = percent_decoded(&form) else {
            return false;
        };
        if decoded == form {
            return true;
        }
        if round == MAX_DECODINGS {
            return false;
        }
        form = decoded;
    }
    false
}

fn same_origin_path(form: &str) -> bool {
    let bytes = form.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'/' || bytes[1] == b'/' {
        return false;
    }
    // A decoded form may hold any character: Java's test is on UTF-16 units below 0x20 and 0x7f.
    if form
        .chars()
        .any(|c| c == '\\' || c < '\u{20}' || c == '\u{7f}')
    {
        return false;
    }
    let end = form.find(['?', '#']).unwrap_or(form.len());
    let path = &form[..end];
    if path == "/" || path == "/login" || path.starts_with("/login/") {
        return false;
    }
    // A dot segment is resolved by the browser before the router sees it — `/a/..//evil` becomes
    // `//evil` — so a path that needs one is not a path anybody bookmarked.
    !path[1..]
        .split('/')
        .any(|segment| segment == "." || segment == "..")
}

/// One round of percent-decoding, `None` when an escape is malformed; `+` stays itself. Java walks the
/// form's UTF-16 units and writes the low byte of each one that is not an escape, then reads the bytes as
/// UTF-8 with an invalid sequence replaced (`ByteArrayOutputStream.toString(UTF_8)`): the same here.
///
/// **One deliberate difference, stricter**: an escape's digits are ASCII hexadecimal only, where Java's
/// `Character.digit` also reads a fullwidth `１` or `Ａ`. Those can only appear after a first decoding, and
/// a page that needs them is refused here — the person lands on the default page, never elsewhere.
fn percent_decoded(form: &str) -> Option<String> {
    if !form.contains('%') {
        return Some(form.to_owned());
    }
    let units: Vec<u16> = form.encode_utf16().collect();
    let digit = |unit: u16| char::from_u32(u32::from(unit)).and_then(|c| c.to_digit(16));
    let mut bytes = Vec::with_capacity(units.len());
    let mut i = 0;
    while i < units.len() {
        let unit = units[i];
        if unit != u16::from(b'%') {
            bytes.push(unit.to_le_bytes()[0]);
            i += 1;
            continue;
        }
        if i + 2 >= units.len() {
            return None;
        }
        let high = digit(units[i + 1])?;
        let low = digit(units[i + 2])?;
        bytes.push(u8::try_from((high << 4) | low).ok()?);
        i += 3;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_is_kept_and_a_hostile_form_is_not() {
        assert_eq!(
            ReturnPath::parse("/projects/1/checklist?tab=open").map(|p| p.0),
            Some("/projects/1/checklist?tab=open".to_owned())
        );
        for hostile in [
            "//evil.example",
            "/\\evil.example",
            "https://evil.example",
            "%2F%2Fevil.example",
            "/%2F%2Fevil.example",
            "/\t/evil.example",
            "/login",
            "/",
        ] {
            assert_eq!(ReturnPath::parse(hostile), None, "{hostile}");
        }
    }
}
