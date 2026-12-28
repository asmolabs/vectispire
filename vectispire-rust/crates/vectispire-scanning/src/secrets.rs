//! The search for hardcoded secrets — Java's `SecretsScanner`.
//!
//! **The report is written at the workspace root, never inside the scanned tree**: it holds every
//! detected secret in the clear, and is deleted the moment it is read. What Vectispire keeps is where a
//! secret is and which rule found it — never its value.
//!
//! **Never an empty list to mean "did not run"**: for the type that carries leaked credentials, a false
//! resolution is the most expensive answer this product can give (decision 0007). Nothing but `[]` is
//! believed as "no secret".
//!
//! **A `gitleaks:allow` comment does not hide a secret.** gitleaks drops a finding whose lines carry it,
//! so a commit adding the comment beside a key resolved the issue and passed the gate, with no triage and
//! no name on it — and the key still worked. `--ignore-gitleaks-allow` keeps every finding; the ones the
//! comment would have dropped are marked [`ALLOW_SIGNATURE`] from the clone's own lines, so the person who
//! triages sees that the author waived it. The mark never holds text from the line: the line holds the
//! secret.

use super::container::{ContainerRun, Containers, Mount, StepFailure};
use super::images::GITLEAKS_ENTRYPOINT;
use super::paths;
use super::workspace::Workspace;
use std::io::{BufRead, Read};
use std::path::{Component, Path};
use vectispire_domain::json_tree::JsonNode;
use vectispire_domain::scan_artifacts::SecretFinding;

const REPORT_FILENAME: &str = "vectispire-gitleaks-report.json";
const REPORT_MOUNT: &str = "/vectispire-out";

/// What gitleaks looks for on a finding's lines to drop it — and the mark such a finding carries.
pub const ALLOW_SIGNATURE: &str = "gitleaks:allow";

/// How much of one file is read looking for [`ALLOW_SIGNATURE`]: past it the finding is still reported,
/// only unmarked.
const MAX_MARKED_BYTES: u64 = 64 * 1024 * 1024;
const LABEL: &str = "gitleaks (secret detection)";

struct RemovedDir(std::path::PathBuf);

impl Drop for RemovedDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The secrets found; `Ok(None)` when the report could not be read back; a failure for anything the
/// tool did that is not a report.
///
/// # Errors
/// gitleaks exited on an error, wrote no report, or a report that is not one.
pub async fn scan(
    containers: &impl Containers,
    image: &str,
    workspace: &Workspace,
    sub_path: &str,
) -> Result<Option<Vec<SecretFinding>>, StepFailure> {
    let output = super::workspace::private_directory(workspace.root(), "gitleaks-out-").map_err(
        |failed| {
            StepFailure::of(
                LABEL,
                format!("Its output directory could not be created: {failed}"),
            )
        },
    )?;
    let _output = RemovedDir(output.clone());
    let request = ContainerRun::of(
        image,
        vec![
            "detect".to_owned(),
            format!("--source={}", paths::source(Some(sub_path))),
            // **The configuration comes from Vectispire, never from the target**: without `--config`
            // gitleaks uses the tree's own `.gitleaks.toml` instead of its rules, and an empty one with
            // a universal allowlist switched detection off.
            format!("--config={}", paths::rules(&["gitleaks", "gitleaks.toml"])),
            // Cloned at depth 1: replaying history would find almost nothing.
            "--no-git".to_owned(),
            "--report-format=json".to_owned(),
            format!("--report-path={REPORT_MOUNT}/{REPORT_FILENAME}"),
            // It exits 1 when it finds secrets — the expected result; any other code is a failure.
            "--exit-code=0".to_owned(),
            // A `gitleaks:allow` in the target's source is its author's word, not a triage: the finding
            // is reported, and marked below.
            "--ignore-gitleaks-allow".to_owned(),
        ],
        // Workspace read-only so gitleaks cannot alter rules/semgrep/, source/ or sbom.json; only its
        // dedicated output directory is mounted writable.
        vec![
            Mount::read_only(workspace.root(), paths::MOUNT),
            Mount::writable(&output, REPORT_MOUNT),
        ],
        LABEL,
    )
    .running_as_owner_of(workspace.root())
    .with_entrypoint(GITLEAKS_ENTRYPOINT)
    .recorded_as(vectispire_domain::scan_evidence::EvidenceTool::Gitleaks);

    let report = output.join(REPORT_FILENAME);
    // Deleted whatever happens below: a file of plaintext secrets lives exactly as long as it must.
    let _report = Shredded(&report);
    let result = containers.run(request).await?;
    if result.exit_code != 0 {
        return Err(StepFailure::exited(LABEL, result.exit_code, &result.stderr));
    }
    let content = match read_report(&report, containers.output_bytes())? {
        Some(content) => content,
        // **Absent, not empty**: the container ran and may have found secrets; reading them failed.
        None => return Ok(None),
    };
    // The scan's evidence recorder, when there is one, redacts it at once and keeps nothing else of it.
    containers.report_read(
        vectispire_domain::scan_evidence::EvidenceTool::Gitleaks,
        &content,
    );
    let clone = workspace.source();
    // Reading the clone's lines is file I/O, off the runtime's threads.
    let marked = tokio::task::spawn_blocking(move || {
        read_marked(&content, |file, from, to| {
            allowed_in_source(&clone, file, from, to).then(|| ALLOW_SIGNATURE.to_owned())
        })
    })
    .await
    .map_err(|failed| StepFailure::of(LABEL, format!("Its report could not be read: {failed}")))?;
    marked.map(Some).ok_or_else(|| {
        StepFailure::of(
            LABEL,
            "gitleaks exited 0, and its report is not the JSON array of findings it writes — empty, truncated or of another shape; it is not read as a tree without secrets.",
        )
    })
}

struct Shredded<'a>(&'a std::path::Path);

impl Drop for Shredded<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0);
    }
}

/// The report's text, read only if it is a regular file itself — the directory is the container's to
/// write — and no larger than a scanner may hand back, a bound held while reading too.
fn read_report(report: &std::path::Path, ceiling: u64) -> Result<Option<String>, StepFailure> {
    let too_large = || {
        StepFailure::of(
            LABEL,
            format!(
                "gitleaks' report is larger than the {ceiling} bytes a scanner may hand back; it is not read, and the tree is not taken as free of secrets."
            ),
        )
    };
    let not_regular = || {
        StepFailure::of(
            LABEL,
            "gitleaks' report is not a regular file; a link or a device is not read.",
        )
    };
    let examined = match std::fs::symlink_metadata(report) {
        Ok(metadata) => metadata,
        // **No report is not "no secrets"**: a gitleaks that could not write its file exits 0 too.
        Err(absent) if absent.kind() == std::io::ErrorKind::NotFound => {
            return Err(StepFailure::of(
                LABEL,
                "gitleaks exited 0 without writing its report, which says nothing about the tree: a gitleaks that could not write the file exits 0 too.",
            ));
        }
        Err(_) => return Ok(None),
    };
    if !examined.file_type().is_file() {
        return Err(not_regular());
    }
    if examined.len() > ceiling {
        return Err(too_large());
    }
    let Ok(file) = std::fs::File::open(report) else {
        return Ok(None);
    };
    match file.metadata() {
        Ok(opened) if same_file(&examined, &opened) => {}
        Ok(_) => return Err(not_regular()),
        Err(_) => return Ok(None),
    }
    let mut bytes = Vec::new();
    if file.take(ceiling + 1).read_to_end(&mut bytes).is_err() {
        return Ok(None);
    }
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > ceiling {
        return Err(too_large());
    }
    Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
}

#[cfg(unix)]
fn same_file(examined: &std::fs::Metadata, opened: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    opened.file_type().is_file() && examined.dev() == opened.dev() && examined.ino() == opened.ino()
}

#[cfg(not(unix))]
fn same_file(_: &std::fs::Metadata, opened: &std::fs::Metadata) -> bool {
    opened.file_type().is_file()
}

/// The findings of a report as gitleaks writes it, or `None` when the text is not such a report —
/// Java's `SecretsScanner.read`. An array of objects and nothing after it; `[]` when nothing was found.
/// The fields of an object stay leniently read: a version that drops one is a finding with less detail.
#[must_use]
pub fn read(content: &str) -> Option<Vec<SecretFinding>> {
    read_marked(content, |_, _, _| None)
}

/// [`read`], each finding marked by `mark(file, start line, end line)` — the file as gitleaks names it,
/// in the container.
pub fn read_marked(
    content: &str,
    mark: impl Fn(&str, i32, i32) -> Option<String>,
) -> Option<Vec<SecretFinding>> {
    let JsonNode::Array(findings) = JsonNode::read_entire(content).ok()? else {
        return None;
    };
    findings
        .iter()
        .map(|finding| {
            matches!(finding, JsonNode::Object(_)).then(|| SecretFinding {
                suppressed_in_source: mark(
                    &finding.path("File").text_or_empty(),
                    finding.path("StartLine").as_int(0),
                    finding.path("EndLine").as_int(0),
                ),
                rule: Some(finding.path("RuleID").text_or_empty()),
                description: Some(finding.path("Description").text_or_empty()),
                // The container's path, made relative to the clone — the tree's root, not the sub-path.
                file: Some(paths::relative_to_source(
                    Some(&finding.path("File").text_or_empty()),
                    None,
                )),
                line: finding.path("StartLine").as_int(0),
                fingerprint: match finding.path("Fingerprint") {
                    JsonNode::Text(fingerprint) => Some(fingerprint.clone()),
                    _ => None,
                },
            })
        })
        .collect()
}

/// Whether lines `from..=to` of the file gitleaks names carry [`ALLOW_SIGNATURE`] — gitleaks' own test,
/// a substring of the finding's lines.
///
/// **The clone is the author's**: the path must stay inside it, every directory on the way a directory
/// and not a link, the file a regular file opened as examined — the [`super::source_files`] rule — and
/// no more than [`MAX_MARKED_BYTES`] of it read. Whatever cannot be read leaves the finding unmarked,
/// never unreported: the flag reported it, the mark only explains it.
#[must_use]
pub fn allowed_in_source(clone: &Path, container_file: &str, from: i32, to: i32) -> bool {
    let (Ok(from), Ok(to)) = (usize::try_from(from), usize::try_from(to)) else {
        return false;
    };
    if from == 0 || to < from {
        return false;
    }
    let relative = paths::relative_to_source(Some(container_file), None);
    let relative = Path::new(&relative);
    if relative.as_os_str().is_empty()
        || !relative
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
    {
        return false;
    }
    let mut directory = clone.to_path_buf();
    if let Some(parent) = relative.parent() {
        for part in parent.components() {
            directory.push(part);
            if !std::fs::symlink_metadata(&directory).is_ok_and(|m| m.file_type().is_dir()) {
                return false;
            }
        }
    }
    let file = clone.join(relative);
    let Ok(examined) = std::fs::symlink_metadata(&file) else {
        return false;
    };
    let Ok(opened) = std::fs::File::open(&file) else {
        return false;
    };
    if !examined.file_type().is_file()
        || !opened
            .metadata()
            .is_ok_and(|metadata| same_file(&examined, &metadata))
    {
        return false;
    }
    lines_contain(
        std::io::BufReader::new(opened.take(MAX_MARKED_BYTES)),
        from,
        to,
        ALLOW_SIGNATURE.as_bytes(),
    )
}

/// Whether `needle` appears on one of lines `from..=to` (1-based) of `reader`, read as a stream: a line
/// of any length is never held whole. The needle holds no line break, so it never spans two lines.
fn lines_contain(mut reader: impl BufRead, from: usize, to: usize, needle: &[u8]) -> bool {
    let mut line = 1_usize;
    let mut window: Vec<u8> = Vec::with_capacity(needle.len() + 1);
    loop {
        let chunk = match reader.fill_buf() {
            Ok([]) | Err(_) => return false,
            Ok(chunk) => chunk,
        };
        let length = chunk.len();
        for &byte in chunk {
            if byte == b'\n' {
                line += 1;
                window.clear();
                if line > to {
                    return false;
                }
                continue;
            }
            if line >= from {
                window.push(byte);
                if window.len() > needle.len() {
                    window.remove(0);
                }
                if window == needle {
                    return true;
                }
            }
        }
        reader.consume(length);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_but_an_array_of_objects_is_a_report() {
        assert_eq!(read("[]"), Some(vec![]));
        assert_eq!(read("[] []"), None, "a trailing document");
        assert_eq!(read(""), None);
        assert_eq!(read("{}"), None);
        assert_eq!(read("[1]"), None);
        let found = read(
            r#"[{"RuleID":"aws-access-token","Description":"AWS","File":"/repo/source/app/config.py","StartLine":3,"Fingerprint":"app/config.py:aws-access-token:3"}]"#,
        )
        .expect("read");
        assert_eq!(found[0].file.as_deref(), Some("app/config.py"));
        assert_eq!(found[0].line, 3);
    }

    #[cfg(unix)]
    #[test]
    fn a_report_through_a_link_or_past_the_ceiling_is_refused_and_a_missing_one_is_no_pass() {
        let dir = crate::workspace::private_directory(&std::env::temp_dir(), "vectispire-report-")
            .expect("dir");
        let report = dir.join(REPORT_FILENAME);
        let missing = read_report(&report, 1024).expect_err("no report");
        assert!(
            missing.message.contains("without writing its report"),
            "{}",
            missing.message
        );
        std::fs::write(dir.join("elsewhere"), "[]").expect("target");
        std::os::unix::fs::symlink(dir.join("elsewhere"), &report).expect("link");
        let linked = read_report(&report, 1024).expect_err("a link");
        assert!(
            linked.message.contains("not a regular file"),
            "{}",
            linked.message
        );
        std::fs::remove_file(&report).expect("unlink");
        std::fs::write(&report, "[]").expect("report");
        assert_eq!(
            read_report(&report, 1024).expect("read"),
            Some("[]".to_owned())
        );
        let large = read_report(&report, 1).expect_err("too large");
        assert!(
            large.message.contains("larger than the 1 bytes"),
            "{}",
            large.message
        );
        crate::workspace::remove_tree(&dir);
    }
}
