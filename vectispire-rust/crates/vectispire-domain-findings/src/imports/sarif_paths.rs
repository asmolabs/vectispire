//! A SARIF artifact location as the path an issue is fingerprinted on — Java's `SarifPaths`.
//!
//! **A data contract.** The path enters the fingerprint of every plugin and imported issue; changing a
//! rule below resolves every such issue and recreates it, triage lost. In order: `%XX` escapes decoded
//! as UTF-8 (a `+` is a plus); a backslash is a separator; `file:` stripped and any other scheme
//! refused; an absolute path must lie under a root the caller knows — none for an import — which is
//! removed; empty and `.` segments dropped, the rest joined by `/`.
//!
//! **No link leaves the analysed tree**: another scheme, a `file:` path outside the roots, a `..`
//! segment or a control character refuses the whole document — keeping the rest would make "the rest"
//! read as the complete report.

use super::{InvalidSarif, is_iso_control, shorten};
use vectispire_kernel::text::java_strip;

const REFUSED_LINK: &str = "names a location outside the analysed tree";

/// The location as a path inside the analysed tree; `None` for one that names no file.
///
/// `roots` are the absolute directories that stand for the analysed tree, without a trailing slash.
/// A relative `uri` is relative to the tree, whatever its `uriBaseId`: the base's value is where the
/// producer's checkout was, the part that differs between producers, so it is never read.
pub fn normalize(uri: Option<&str>, roots: &[&str]) -> Result<Option<String>, InvalidSarif> {
    let Some(uri) = uri.filter(|u| !java_strip(u).is_empty()) else {
        return Ok(None);
    };
    let decoded = decode(java_strip(uri))?.replace('\\', "/");
    if decoded.chars().any(is_iso_control) {
        return Err(InvalidSarif(
            "A result location carries a control character.".to_owned(),
        ));
    }
    let outside = |detail: &str| {
        InvalidSarif(format!(
            "A result {REFUSED_LINK}{detail}: {}.",
            shorten(uri, 120)
        ))
    };

    let mut path = decoded.as_str();
    if let Some(colon) = scheme_end(path) {
        if !path[..colon].eq_ignore_ascii_case("file") {
            return Err(outside(""));
        }
        path = &path[colon + 1..];
        if let Some(authority) = path.strip_prefix("//") {
            // `file://host/path`: only an empty host (or `localhost`) names this machine's path.
            let (host, rest) = authority
                .find('/')
                .map_or((authority, "/"), |slash| authority.split_at(slash));
            if !host.is_empty() && !host.eq_ignore_ascii_case("localhost") {
                return Err(outside(""));
            }
            path = rest;
        }
    }
    if path.starts_with('/') {
        path = under_a_root(path, roots).ok_or_else(|| {
            InvalidSarif(format!(
                "A result {REFUSED_LINK} (an absolute path): {}. Report paths relative to the analysed directory.",
                shorten(uri, 120)
            ))
        })?;
    }

    let mut kept = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => return Err(outside(" (a \"..\" segment)")),
            other => kept.push(other),
        }
    }
    Ok((!kept.is_empty()).then(|| kept.join("/")))
}

fn under_a_root<'a>(absolute: &'a str, roots: &[&str]) -> Option<&'a str> {
    roots.iter().find_map(|root| {
        if absolute == *root {
            Some("")
        } else {
            absolute
                .strip_prefix(root)
                .and_then(|rest| rest.strip_prefix('/'))
        }
    })
}

/// The index of a URI scheme's colon: a letter first, then letters, digits, `+ - .`.
fn scheme_end(value: &str) -> Option<usize> {
    for (index, c) in value.char_indices() {
        if c == ':' {
            return Some(index);
        }
        let allowed = c.is_ascii_alphabetic()
            || (index > 0 && (c.is_ascii_digit() || matches!(c, '+' | '-' | '.')));
        if !allowed {
            return None;
        }
    }
    None
}

/// `%XX` escapes as UTF-8, strictly: a broken escape or invalid UTF-8 is refused, not guessed.
///
/// The hexadecimal digits are ASCII; Java's `Character.digit` also reads the other scripts' digits,
/// which no producer writes in an escape — here such an escape is broken, and refused.
fn decode(value: &str) -> Result<String, InvalidSarif> {
    if !value.contains('%') {
        return Ok(value.to_owned());
    }
    let broken = || InvalidSarif("A result location carries a broken %-escape.".to_owned());
    let mut out = String::with_capacity(value.len());
    let mut bytes = Vec::new();
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            let high = chars
                .next()
                .and_then(|d| d.to_digit(16))
                .ok_or_else(broken)?;
            let low = chars
                .next()
                .and_then(|d| d.to_digit(16))
                .ok_or_else(broken)?;
            bytes.push(u8::try_from(high * 16 + low).map_err(|_| broken())?);
        } else {
            flush(&mut bytes, &mut out)?;
            out.push(c);
        }
    }
    flush(&mut bytes, &mut out)?;
    Ok(out)
}

fn flush(bytes: &mut Vec<u8>, out: &mut String) -> Result<(), InvalidSarif> {
    if bytes.is_empty() {
        return Ok(());
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| InvalidSarif("A result location's %-escapes are not UTF-8.".to_owned()))?;
    out.push_str(text);
    bytes.clear();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLUGIN: &[&str] = &["/repo/source"];

    fn path(uri: &str, roots: &[&str]) -> Option<String> {
        normalize(Some(uri), roots).expect("a path")
    }

    /// Java's `Character.digit` reads `%４１` as `A`; here the escape is broken and the document
    /// refused. The path enters the fingerprint, but a refused import creates and resolves nothing —
    /// the difference is loud, which is why it may stay one.
    #[test]
    fn an_escape_in_another_scripts_digits_is_refused_not_decoded() {
        for uri in ["src/%４１.java", "src/%4１.java", "src/%٤١.java"] {
            assert_eq!(
                normalize(Some(uri), &[]),
                Err(InvalidSarif(
                    "A result location carries a broken %-escape.".to_owned()
                )),
                "{uri}"
            );
        }
        assert_eq!(path("src/%41.java", &[]).as_deref(), Some("src/A.java"));
    }

    #[test]
    fn relative_locations_keep_their_segments() {
        assert_eq!(
            path("src/main/App.java", &[]).as_deref(),
            Some("src/main/App.java")
        );
        assert_eq!(
            path("./src//main/./App.java", &[]).as_deref(),
            Some("src/main/App.java")
        );
        assert_eq!(
            path("src\\main\\App.java", &[]).as_deref(),
            Some("src/main/App.java")
        );
    }

    #[test]
    fn escapes_are_utf8_and_a_plus_stays_a_plus() {
        assert_eq!(
            path("src/My%20File%C3%A9.java", &[]).as_deref(),
            Some("src/My Fileé.java")
        );
        assert_eq!(path("src/a+b.c", &[]).as_deref(), Some("src/a+b.c"));
    }

    #[test]
    fn a_plugins_absolute_paths_under_its_mount_become_relative() {
        assert_eq!(
            path("/repo/source/src/App.java", PLUGIN).as_deref(),
            Some("src/App.java")
        );
        assert_eq!(
            path("file:///repo/source/src/App.java", PLUGIN).as_deref(),
            Some("src/App.java")
        );
        assert_eq!(
            path("file://localhost/repo/source/src/App.java", PLUGIN).as_deref(),
            Some("src/App.java")
        );
        assert_eq!(path("/repo/source", PLUGIN), None);
    }

    #[test]
    fn a_location_naming_no_file_is_none() {
        assert_eq!(normalize(None, PLUGIN), Ok(None));
        assert_eq!(normalize(Some("  "), PLUGIN), Ok(None));
    }

    #[test]
    fn a_location_outside_the_tree_or_unreadable_is_refused() {
        for uri in [
            "https://example.com/App.java",
            "http://intranet/src/App.java",
            "file://attacker/share/App.java",
            "file://attacker/repo/source/App.java",
            "jar:src/App.java",
            "vscode:src/App.java",
            "file:///etc/passwd",
            "/etc/passwd",
            "/repo/sourcery/App.java",
            "C:/work/App.java",
            "../outside/App.java",
            "src/%2E%2E/%2E%2E/etc/passwd",
            "src/%00App.java",
            "src/%E9.java",
            "src/%4",
        ] {
            assert!(normalize(Some(uri), PLUGIN).is_err(), "{uri}");
        }
    }

    #[test]
    fn an_import_knows_no_root() {
        let refused = normalize(Some("/builds/group/project/src/App.java"), &[]).unwrap_err();
        assert!(refused.0.contains("relative"), "{refused}");
        assert_eq!(
            normalize(Some("https://evil.example/a.py"), &[])
                .unwrap_err()
                .0,
            "A result names a location outside the analysed tree: https://evil.example/a.py."
        );
    }
}
