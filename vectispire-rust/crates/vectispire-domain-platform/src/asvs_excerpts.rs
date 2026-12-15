//! The excerpts a scan reads for a model — decision 0051 §4's `asvs-excerpts` step, its rules: which parts of
//! a tree may say something about each ASVS 5.0 chapter, and how much of them leaves the scan.
//!
//! **Here, not in the executor**, so the built-in worker and an agent select the same lines from the same
//! tree: the walk is the scanning crate's, what it keeps is decided by [`Selection`].
//!
//! **Deterministic and bounded.** Files are offered in path order, each line matched against each chapter's
//! markers in the order they are listed here, a window of lines kept around a match, overlapping windows
//! merged; [`CHAPTER_BYTES`] per chapter and [`SCAN_BYTES`] per scan, a window that would cross either bound
//! left out and the chapter marked truncated. The same tree gives the same excerpts.
//!
//! **No excerpt is evidence.** It is what a model is shown, and what a person reads behind a suggestion
//! (§6): a chapter whose selectors miss the code that matters gets a confident *undetermined*, or worse, and
//! the exchange records exactly what was sent, so that a reviewer can tell.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The most one chapter's excerpts weigh, in bytes of text.
pub const CHAPTER_BYTES: usize = 64 * 1024;
/// The most one scan's excerpts weigh, every chapter together.
pub const SCAN_BYTES: usize = 512 * 1024;
/// A file larger than this is not read: a generated bundle or a data file, not code a person wrote.
pub const FILE_BYTES: usize = 256 * 1024;
/// Lines kept before a matching line, and after it.
const BEFORE: usize = 4;
const AFTER: usize = 12;
/// Lines kept from the top of a file whose path names the chapter.
const HEAD_LINES: usize = 60;
/// A line longer than this is cut: a minified line is no excerpt.
const LINE_CHARS: usize = 400;

/// One chapter's selectors: path fragments (lower case) and content markers (matched case-insensitively).
struct Selector {
    chapter: &'static str,
    paths: &'static [&'static str],
    markers: &'static [&'static str],
}

/// The seventeen chapters of ASVS 5.0.0, in their order.
const SELECTORS: &[Selector] = &[
    Selector {
        chapter: "V1",
        paths: &["sanitiz", "escape", "encod", "template"],
        markers: &[
            "innerhtml",
            "dangerouslysetinnerhtml",
            "html_escape",
            "escape(",
            "sanitize",
            "format!(\"select",
            "query(&format",
            "exec(",
            "eval(",
            "shell=true",
            "command::new",
            "processbuilder",
            "runtime.exec",
        ],
    },
    Selector {
        chapter: "V2",
        paths: &["validat", "rules"],
        markers: &[
            "validate",
            "validator",
            "#[validate",
            "@valid",
            "max_length",
            "maxlength",
            "limit(",
            "rate_limit",
            "ratelimit",
        ],
    },
    Selector {
        chapter: "V3",
        paths: &["csp", "headers", "cors"],
        markers: &[
            "content-security-policy",
            "x-frame-options",
            "strict-transport-security",
            "samesite",
            "access-control-allow-origin",
            "cors",
            "postmessage",
            "target=\"_blank\"",
        ],
    },
    Selector {
        chapter: "V4",
        paths: &["routes", "controller", "openapi", "graphql", "handler"],
        markers: &[
            "#[get(",
            "#[post(",
            ".route(",
            "@getmapping",
            "@postmapping",
            "@requestmapping",
            "app.get(",
            "router.",
            "content-type",
            "graphql",
        ],
    },
    Selector {
        chapter: "V5",
        paths: &["upload", "download", "storage"],
        markers: &[
            "multipart",
            "upload",
            "content-disposition",
            "path::new(",
            "canonicalize",
            "../",
            "zip",
            "file_name",
            "filename",
        ],
    },
    Selector {
        chapter: "V6",
        paths: &["auth", "login", "password", "mfa", "totp"],
        markers: &[
            "password",
            "bcrypt",
            "argon2",
            "scrypt",
            "pbkdf2",
            "totp",
            "webauthn",
            "login",
            "credential",
            "brute",
        ],
    },
    Selector {
        chapter: "V7",
        paths: &["session", "cookie"],
        markers: &[
            "session",
            "set-cookie",
            "httponly",
            "secure;",
            "max-age",
            "logout",
            "idle",
            "expires",
        ],
    },
    Selector {
        chapter: "V8",
        paths: &[
            "authoriz",
            "permission",
            "policy",
            "role",
            "guard",
            "access",
        ],
        markers: &[
            "authorize",
            "authorization",
            "permission",
            "has_role",
            "hasrole",
            "@preauthorize",
            "@secured",
            "requires",
            "visibility",
            "forbidden",
            "403",
            "404",
            "owner",
            "tenant",
        ],
    },
    Selector {
        chapter: "V9",
        paths: &["jwt", "token"],
        markers: &[
            "jwt",
            "jws",
            "jwe",
            "alg",
            "\"none\"",
            "verify_signature",
            "decode(",
            "exp",
            "audience",
            "issuer",
        ],
    },
    Selector {
        chapter: "V10",
        paths: &["oauth", "oidc", "sso", "openid"],
        markers: &[
            "oauth",
            "openid",
            "oidc",
            "redirect_uri",
            "pkce",
            "code_verifier",
            "state=",
            "nonce",
            "id_token",
            "client_secret",
        ],
    },
    Selector {
        chapter: "V11",
        paths: &["crypt", "cipher", "keys", "kms"],
        markers: &[
            "aes", "gcm", "cbc", "ecb", "rsa", "ecdsa", "ed25519", "sha1", "md5", "sha256",
            "random", "nonce", "hmac", "keyring",
        ],
    },
    Selector {
        chapter: "V12",
        paths: &["tls", "https", "certificate", "http_client"],
        markers: &[
            "tls",
            "https://",
            "http://",
            "certificate",
            "danger_accept",
            "insecure",
            "verify=false",
            "rustls",
            "ssl",
            "pinned",
        ],
    },
    Selector {
        chapter: "V13",
        paths: &[
            "config",
            "settings",
            "dockerfile",
            ".env",
            "application.",
            "compose",
        ],
        markers: &[
            "secret",
            "api_key",
            "apikey",
            "debug",
            "env::var",
            "getenv",
            "process.env",
            "actuator",
            "admin",
            "default",
        ],
    },
    Selector {
        chapter: "V14",
        paths: &["privacy", "gdpr", "erasure", "retention", "export"],
        markers: &[
            "personal",
            "pii",
            "email",
            "retention",
            "erase",
            "anonymi",
            "cache-control",
            "no-store",
            "encrypt",
        ],
    },
    Selector {
        chapter: "V15",
        paths: &[
            "cargo.toml",
            "package.json",
            "pom.xml",
            "build.gradle",
            "go.mod",
            "requirements",
        ],
        markers: &[
            "unsafe",
            "deserialize",
            "pickle",
            "yaml.load",
            "objectinputstream",
            "mass assignment",
            "deny_unknown_fields",
            "#[serde",
        ],
    },
    Selector {
        chapter: "V16",
        paths: &["log", "audit", "error", "tracing"],
        markers: &[
            "log::",
            "tracing::",
            "logger",
            "audit",
            "error!",
            "warn!",
            "stack trace",
            "printstacktrace",
            "console.log",
        ],
    },
    Selector {
        chapter: "V17",
        paths: &["webrtc", "turn", "stun", "sdp"],
        markers: &[
            "rtcpeerconnection",
            "webrtc",
            "stun:",
            "turn:",
            "dtls",
            "srtp",
            "sdp",
        ],
    },
];

/// Every chapter the selectors know, in order.
#[must_use]
pub fn chapters() -> Vec<&'static str> {
    SELECTORS.iter().map(|s| s.chapter).collect()
}

/// A directory nobody's own code lives in: vendored, generated, or the VCS's.
#[must_use]
pub fn skipped(path: &str) -> bool {
    path.split('/').any(|part| {
        matches!(
            part,
            ".git"
                | "node_modules"
                | "vendor"
                | "target"
                | "dist"
                | "build"
                | ".venv"
                | "__pycache__"
                | ".gradle"
        )
    })
}

/// One excerpt: the lines `start_line..=end_line` of `path`, as text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Excerpt {
    pub path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub text: String,
}

/// What one chapter's selectors kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChapterExcerpts {
    pub chapter: String,
    pub excerpts: Vec<Excerpt>,
    /// A window was left out at a bound.
    pub truncated: bool,
}

/// What a scan's `asvs-excerpts` step read, every chapter — what travels with its results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AsvsExcerpts {
    pub chapters: Vec<ChapterExcerpts>,
    /// Some chapter was cut at a bound.
    pub truncated: bool,
}

impl AsvsExcerpts {
    /// The text the excerpts carry, in bytes.
    #[must_use]
    pub fn size(&self) -> usize {
        self.chapters
            .iter()
            .flat_map(|c| &c.excerpts)
            .map(|e| e.text.len())
            .sum()
    }

    /// The chapters that kept something.
    #[must_use]
    pub fn chapter_names(&self) -> Vec<String> {
        self.chapters
            .iter()
            .filter(|c| !c.excerpts.is_empty())
            .map(|c| c.chapter.clone())
            .collect()
    }

    /// A chapter's excerpts, when it kept any.
    #[must_use]
    pub fn chapter(&self, name: &str) -> Option<&ChapterExcerpts> {
        self.chapters
            .iter()
            .find(|c| c.chapter == name && !c.excerpts.is_empty())
    }

    /// The wire form, inside the scan's results.
    #[must_use]
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).unwrap_or_else(|_| json!(null))
    }

    /// Read from the results: `None` for absent, `null` or a shape this version does not read — the step's
    /// absence, never "the tree has nothing to show" (decision 0007).
    #[must_use]
    pub fn from_value(value: Option<&Value>) -> Option<Self> {
        let read: Self = serde_json::from_value(value?.clone()).ok()?;
        // What an agent sends is not trusted to be within the bounds it was asked to keep.
        let within = read.size() <= SCAN_BYTES
            && read
                .chapters
                .iter()
                .all(|c| c.excerpts.iter().map(|e| e.text.len()).sum::<usize>() <= CHAPTER_BYTES);
        within.then_some(read)
    }
}

/// The selection under way: files are offered one at a time, in path order.
#[derive(Debug)]
pub struct Selection {
    chapters: Vec<ChapterExcerpts>,
    sizes: Vec<usize>,
    total: usize,
}

impl Default for Selection {
    fn default() -> Self {
        Self::new()
    }
}

impl Selection {
    #[must_use]
    pub fn new() -> Self {
        Self {
            chapters: SELECTORS
                .iter()
                .map(|s| ChapterExcerpts {
                    chapter: s.chapter.to_owned(),
                    excerpts: Vec::new(),
                    truncated: false,
                })
                .collect(),
            sizes: vec![0; SELECTORS.len()],
            total: 0,
        }
    }

    /// One file: `path` relative to the scanned root, `/`-separated; `content` its text.
    pub fn offer(&mut self, path: &str, content: &str) {
        if skipped(path) || content.len() > FILE_BYTES || content.contains('\0') {
            return;
        }
        let lines: Vec<&str> = content.lines().collect();
        if lines.is_empty() {
            return;
        }
        let lowered_path = path.to_lowercase();
        let lowered: Vec<String> = lines.iter().map(|l| l.to_lowercase()).collect();
        for (index, selector) in SELECTORS.iter().enumerate() {
            let mut windows: Vec<(usize, usize)> = Vec::new();
            if selector.paths.iter().any(|p| lowered_path.contains(p)) {
                windows.push((0, HEAD_LINES.min(lines.len()) - 1));
            }
            for (number, line) in lowered.iter().enumerate() {
                if selector.markers.iter().any(|m| line.contains(m)) {
                    windows.push((
                        number.saturating_sub(BEFORE),
                        (number + AFTER).min(lines.len() - 1),
                    ));
                }
            }
            for (start, end) in merged(windows) {
                let text = lines[start..=end]
                    .iter()
                    .map(|l| clipped(l))
                    .collect::<Vec<_>>()
                    .join("\n");
                self.keep(index, path, start, end, text);
            }
        }
    }

    fn keep(&mut self, index: usize, path: &str, start: usize, end: usize, text: String) {
        let size = text.len();
        if self.sizes[index] + size > CHAPTER_BYTES || self.total + size > SCAN_BYTES {
            self.chapters[index].truncated = true;
            return;
        }
        self.sizes[index] += size;
        self.total += size;
        self.chapters[index].excerpts.push(Excerpt {
            path: path.to_owned(),
            start_line: u32::try_from(start + 1).unwrap_or(u32::MAX),
            end_line: u32::try_from(end + 1).unwrap_or(u32::MAX),
            text,
        });
    }

    /// What was kept.
    #[must_use]
    pub fn finish(self) -> AsvsExcerpts {
        let truncated = self.chapters.iter().any(|c| c.truncated);
        AsvsExcerpts {
            chapters: self.chapters,
            truncated,
        }
    }
}

fn clipped(line: &str) -> String {
    if line.chars().count() <= LINE_CHARS {
        line.to_owned()
    } else {
        line.chars().take(LINE_CHARS).collect()
    }
}

/// Overlapping or touching windows as one, in order.
fn merged(mut windows: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    windows.sort_unstable();
    let mut out: Vec<(usize, usize)> = Vec::new();
    for (start, end) in windows {
        match out.last_mut() {
            Some(last) if start <= last.1 + 1 => last.1 = last.1.max(end),
            _ => out.push((start, end)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_marker_keeps_a_window_and_windows_merge() {
        let mut selection = Selection::new();
        let content = (1..=40)
            .map(|n| {
                if n == 10 || n == 14 {
                    format!("let ok = authorize(user); // {n}")
                } else {
                    format!("line {n}")
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        selection.offer("src/service.rs", &content);
        let read = selection.finish();
        let v8 = read.chapter("V8").expect("V8 kept");
        assert_eq!(v8.excerpts.len(), 1, "two windows merged");
        assert_eq!(
            (v8.excerpts[0].start_line, v8.excerpts[0].end_line),
            (6, 26)
        );
        assert!(v8.excerpts[0].text.starts_with("line 6\n"));
        assert!(read.chapter("V17").is_none());
    }

    #[test]
    fn vendored_code_and_binary_files_are_not_read() {
        let mut selection = Selection::new();
        selection.offer("node_modules/x/auth.js", "password = 1");
        selection.offer("src/blob.bin", "password\0");
        assert!(selection.finish().chapter_names().is_empty());
    }

    #[test]
    fn a_chapter_stops_at_its_bound_and_says_so() {
        let mut selection = Selection::new();
        let line = format!("password {}", "x".repeat(300));
        let file = std::iter::repeat_n(line.as_str(), 40)
            .collect::<Vec<_>>()
            .join("\n");
        for n in 0..200 {
            selection.offer(&format!("src/f{n:03}.rs"), &file);
        }
        let read = selection.finish();
        let v6 = read.chapter("V6").expect("V6");
        assert!(v6.truncated && read.truncated);
        assert!(v6.excerpts.iter().map(|e| e.text.len()).sum::<usize>() <= CHAPTER_BYTES);
        assert!(read.size() <= SCAN_BYTES);
    }

    #[test]
    fn the_same_tree_gives_the_same_excerpts_and_an_oversized_report_is_not_believed() {
        let run = || {
            let mut s = Selection::new();
            s.offer("a/session.rs", "set-cookie: x; HttpOnly\nfn main() {}");
            s.finish()
        };
        assert_eq!(run(), run());
        let mut big = run();
        big.chapters[0].excerpts.push(Excerpt {
            path: "x".into(),
            start_line: 1,
            end_line: 1,
            text: "y".repeat(CHAPTER_BYTES + 1),
        });
        assert!(AsvsExcerpts::from_value(Some(&big.to_value())).is_none());
        assert_eq!(
            AsvsExcerpts::from_value(Some(&run().to_value())),
            Some(run())
        );
        assert_eq!(AsvsExcerpts::from_value(Some(&Value::Null)), None);
    }
}
