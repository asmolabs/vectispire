//! Analysis of the source code itself — Java's `SastScanner`. Each detail was established against the
//! real image:
//!
//! - **The command opens with the tool's own name**: the image has no entrypoint.
//! - **`--no-rewrite-rule-ids`**: with `--config` naming a directory, every `check_id` is otherwise
//!   prefixed with the rule file's path — and the identifier enters every issue's fingerprint, so
//!   reorganising the rule tree would resolve and recreate the whole SAST backlog, triage lost.
//! - **`--no-git-ignore`**: the tree's `.gitignore` is the audited repository's; a committed `*` excluded
//!   everything and the step returned an empty success.
//! - **No error flag**: a scan exits 0 when it finds something, so any other code is a failure.
//! - **A memory cap under the container's**, so a large tree degrades through the tool's own limiter.
//! - **`--disable-nosem`**: a `# nosemgrep` comment in the target's source dropped the finding, so a
//!   commit adding one resolved the issue and passed the gate, with no triage and no name on it. Every
//!   finding is reported; the ones the comment would have dropped are marked from semgrep's own SARIF
//!   copy (`--sarif-output`), whose `suppressions` say `inSource` — the JSON report says nothing of it —
//!   so that the person who triages sees what the author waived.

use super::container::{ContainerRun, Containers, Mount, StepFailure, parse_tree};
use super::iac::{element, textual};
use super::images::SEMGREP_ENTRYPOINT;
use super::paths;
use super::workspace::{Workspace, private_directory, remove_tree};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use vectispire_domain::issue::Severity;
use vectispire_domain::json_tree::JsonNode;
use vectispire_domain::owasp_tag::{
    category_of_cwe_declaration, category_of_declaration, extract_asvs_refs, extract_cwes,
    format_asvs_refs, format_cwes,
};
use vectispire_domain::scan_artifacts::SastFinding;

const LABEL: &str = "semgrep (source code analysis)";

/// Where semgrep writes its SARIF copy: a directory of its own, the source staying read-only.
const SARIF_MOUNT: &str = "/vectispire-out";
const SARIF_FILE: &str = "semgrep.sarif";

/// The mark of a finding suppressed by a comment the SARIF snippet does not show — one on the line
/// above.
const NOSEMGREP: &str = "nosemgrep";

/// How much of the author's comment the mark keeps.
const MAX_MARK_CHARS: usize = 200;

/// The share of failed files past which the result counts as "did not run": the tool exits 0 when files
/// time out, so a run where most of the tree was skipped looks like a clean one.
const MAX_ERROR_RATIO: f64 = 0.25;

/// The findings, or `None` when the tool ended well and covered too little to be read.
///
/// # Errors
/// semgrep failed — with what it said about it, wherever it said it — or its report is of another shape.
pub async fn scan(
    containers: &impl Containers,
    image: &str,
    workspace: &Workspace,
    sub_path: &str,
) -> Result<Option<Vec<SastFinding>>, StepFailure> {
    let output = private_directory(workspace.root(), "semgrep-sarif-").map_err(|failed| {
        StepFailure::of(
            LABEL,
            format!("Its output directory could not be created: {failed}"),
        )
    })?;
    let _output = Removed(output.clone());
    let sarif = format!("--sarif-output={SARIF_MOUNT}/{SARIF_FILE}");
    let command = [
        "semgrep",
        "scan",
        // `rules/semgrep`, not `rules`: the parent holds the secrets scanner's configuration too.
        &format!("--config={}", paths::rules(&["semgrep"])),
        "--no-rewrite-rule-ids",
        "--no-git-ignore",
        // Reported, and marked from the SARIF copy: see the module's documentation.
        "--disable-nosem",
        &sarif,
        "--json",
        "--metrics=off",
        "--disable-version-check",
        "--quiet",
        "--timeout=30",
        "--timeout-threshold=3",
        "--max-target-bytes=1000000",
        "--max-memory=1500",
        "--jobs=2",
        &paths::source(Some(sub_path)),
    ]
    .iter()
    .map(|&part| part.to_owned())
    .collect();
    let result = containers
        .run(
            ContainerRun::of(
                image,
                command,
                vec![
                    Mount::read_only(workspace.root(), paths::MOUNT),
                    Mount::writable(&output, SARIF_MOUNT),
                ],
                LABEL,
            )
            .running_as_owner_of(workspace.root())
            .with_entrypoint(SEMGREP_ENTRYPOINT)
            .recorded_as(vectispire_domain::scan_evidence::EvidenceTool::Semgrep),
        )
        .await?;
    // The refusal is read before the exit code is judged: semgrep reports a bad configuration on stdout,
    // inside the JSON, and leaves stderr empty.
    if result.exit_code != 0 {
        return Err(StepFailure::exited(
            LABEL,
            result.exit_code,
            &diagnosis(&result.stdout, &result.stderr),
        ));
    }
    let Some(payload) = parse_tree(&result, LABEL, &[0])? else {
        return Ok(None);
    };
    if mostly_failed(&payload) {
        return Ok(None);
    }
    let suppressed = read_sarif(&output.join(SARIF_FILE), containers.output_bytes())?;
    findings_marked(&payload, sub_path, &suppressed).map(Some)
}

/// The SARIF copy's directory, removed whatever happens.
struct Removed(PathBuf);

impl Drop for Removed {
    fn drop(&mut self) {
        remove_tree(&self.0);
    }
}

/// Where a result is: its rule, its path as semgrep wrote it, its first line and column — the same in
/// both of semgrep's reports.
type Location = (String, String, i32, i32);

/// The results semgrep's SARIF copy says the source suppresses, each with its mark.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Suppressed(HashMap<Location, String>);

impl Suppressed {
    /// The results of a SARIF document whose `suppressions` hold an `inSource` one, marked with the
    /// comment as the snippet shows it — `nosemgrep` when it is on another line.
    ///
    /// # Errors
    /// Not a SARIF document semgrep writes: no `runs` array, or a run without its `results` array.
    pub fn of_sarif(document: &JsonNode) -> Result<Self, StepFailure> {
        let shape = || {
            StepFailure::of(
                LABEL,
                "semgrep's SARIF copy is not of the shape it writes; which findings the source suppresses cannot be told, and the report is not read.",
            )
        };
        let JsonNode::Array(runs) = document.path("runs") else {
            return Err(shape());
        };
        let mut marked = HashMap::new();
        for run in runs {
            let JsonNode::Array(results) = run.path("results") else {
                return Err(shape());
            };
            for result in results {
                let in_source = match result.path("suppressions") {
                    JsonNode::Array(suppressions) => suppressions
                        .iter()
                        .any(|s| s.path("kind").text_or_empty() == "inSource"),
                    _ => false,
                };
                if !in_source {
                    continue;
                }
                let physical = element(result.path("locations"), 0).path("physicalLocation");
                let region = physical.path("region");
                let location = (
                    result.path("ruleId").text_or_empty(),
                    physical
                        .path("artifactLocation")
                        .path("uri")
                        .text_or_empty(),
                    region.path("startLine").as_int(0),
                    region.path("startColumn").as_int(0),
                );
                let snippet = region.path("snippet").path("text").text_or_none();
                marked.insert(location, mark(snippet.as_deref()));
            }
        }
        Ok(Self(marked))
    }

    fn of(&self, entry: &JsonNode) -> Option<String> {
        let start = entry.path("start");
        self.0
            .get(&(
                entry.path("check_id").text_or_empty(),
                entry.path("path").text_or_empty(),
                start.path("line").as_int(0),
                start.path("col").as_int(0),
            ))
            .cloned()
    }
}

/// The author's comment from `nosem` on, as the snippet shows it — semgrep matches it in any case — or
/// [`NOSEMGREP`] when the snippet does not hold it.
fn mark(snippet: Option<&str>) -> String {
    snippet
        .and_then(|text| {
            text.lines().find_map(|line| {
                // ASCII lower-casing keeps every byte where it was: the index is the original's.
                let at = line.to_ascii_lowercase().find("nosem")?;
                line.get(at..)
            })
        })
        .map(|comment| {
            comment
                .trim()
                .chars()
                .take(MAX_MARK_CHARS)
                .collect::<String>()
        })
        .filter(|comment| !comment.is_empty())
        .unwrap_or_else(|| NOSEMGREP.to_owned())
}

/// The SARIF copy, which semgrep writes beside its JSON report. **Its absence fails the step**: without
/// it a suppressed finding would be reported unmarked — still reported, but the person triaging would
/// not see the author's waiver, and a run that lost it should say so.
fn read_sarif(file: &Path, ceiling: u64) -> Result<Suppressed, StepFailure> {
    let unreadable = |why: &str| {
        StepFailure::of(
            LABEL,
            format!(
                "semgrep exited 0, and its SARIF copy {why}; which findings the source suppresses cannot be told."
            ),
        )
    };
    match std::fs::symlink_metadata(file) {
        Err(absent) if absent.kind() == std::io::ErrorKind::NotFound => {
            return Err(unreadable("was not written"));
        }
        Err(failed) => return Err(unreadable(&format!("could not be examined: {failed}"))),
        Ok(_) => {}
    }
    let bytes = super::source_files::read_bounded(file, ceiling)
        .map_err(|failed| unreadable(&format!("could not be read: {failed}")))?
        .ok_or_else(|| {
            unreadable(&format!(
                "is not a regular file, or is larger than the {ceiling} bytes a scanner may hand back"
            ))
        })?;
    let document = JsonNode::read(vectispire_kernel::text::java_strip(
        &String::from_utf8_lossy(&bytes),
    ))
    .map_err(|_| unreadable("is not JSON"))?;
    Suppressed::of_sarif(&document)
}

/// What the tool said about its own failure, wherever it put it: `type: message` of each of its errors,
/// or its error stream when it said nothing there.
#[must_use]
pub fn diagnosis(stdout: &str, stderr: &str) -> String {
    let stderr = vectispire_kernel::text::java_strip(stderr).to_owned();
    let payload = vectispire_kernel::text::java_strip(stdout);
    let errors = match JsonNode::read(payload).ok().filter(|_| !payload.is_empty()) {
        Some(report) => match report.path("errors") {
            JsonNode::Array(errors) => errors.clone(),
            _ => return stderr,
        },
        None => return stderr,
    };
    let mut said = String::new();
    for error in &errors {
        let kind = error.path("type").text_or_empty();
        let message = error.path("message").text_or_empty();
        let blank = |text: &str| vectispire_kernel::text::java_strip(text).is_empty();
        if blank(&kind) && blank(&message) {
            continue;
        }
        if !said.is_empty() {
            said.push_str("; ");
        }
        said.push_str(if blank(&kind) { &message } else { &kind });
        if !blank(&kind) && !blank(&message) {
            said.push_str(": ");
            said.push_str(&message);
        }
    }
    if said.is_empty() { stderr } else { said }
}

/// Did the analysis fail on enough files to be worth nothing? **Zero files examined is not a clean tree,
/// it is an analysis that did not happen.**
#[must_use]
pub fn mostly_failed(payload: &JsonNode) -> bool {
    let count = |node: &JsonNode| match node {
        JsonNode::Array(values) => values.len(),
        _ => 0,
    };
    let errors = count(payload.path("errors"));
    let scanned = count(payload.path("paths").path("scanned"));
    if scanned == 0 {
        return true;
    }
    if errors == 0 {
        return false;
    }
    #[expect(clippy::cast_precision_loss)]
    let ratio = errors as f64 / (errors + scanned) as f64;
    ratio > MAX_ERROR_RATIO
}

/// The report's results — Java's `SastScanner.findings`. **A report without its `results` array is not
/// a clean one.**
///
/// # Errors
/// No `results` array, or a result that is not an object.
pub fn findings(payload: &JsonNode, sub_path: &str) -> Result<Vec<SastFinding>, StepFailure> {
    findings_marked(payload, sub_path, &Suppressed::default())
}

/// [`findings`], each one the SARIF copy says the source suppresses marked so.
///
/// # Errors
/// See [`findings`].
pub fn findings_marked(
    payload: &JsonNode,
    sub_path: &str,
    suppressed: &Suppressed,
) -> Result<Vec<SastFinding>, StepFailure> {
    let JsonNode::Array(results) = payload.path("results") else {
        return Err(StepFailure::of(
            LABEL,
            "semgrep exited 0, and its report carries no \"results\" array; a report of another shape is not read as a tree without findings.",
        ));
    };
    results
        .iter()
        .map(|entry| {
            if !matches!(entry, JsonNode::Object(_)) {
                return Err(StepFailure::of(
                    LABEL,
                    "semgrep's report holds a result that is not an object; the report is not read.",
                ));
            }
            let extra = entry.path("extra");
            let metadata = extra.path("metadata");
            Ok(SastFinding {
                rule_id: Some(entry.path("check_id").text_or_none().unwrap_or_else(|| "unknown".to_owned())),
                // Absent means security, the cautious reading: quality never blocks a gate.
                category: Some(textual(metadata.path("category")).unwrap_or_else(|| "security".to_owned())),
                severity: severity_of(extra.path("severity").text_or_none().as_deref()),
                confidence: textual(metadata.path("confidence")),
                file: Some(paths::relative_to_source(
                    Some(&entry.path("path").text_or_empty()),
                    Some(sub_path),
                )),
                line: entry.path("start").path("line").as_int(0),
                message: Some(extra.path("message").text_or_empty()),
                owasp_category: owasp_of(metadata.path("owasp"), metadata.path("cwe")),
                cwes: cwes_of(metadata.path("cwe")),
                asvs_refs: asvs_of(metadata.path("asvs")),
                suppressed_in_source: suppressed.of(entry),
            })
        })
        .collect()
}

/// The OWASP 2021 category the rule declares, or — declaring none — the one its CWE belongs to; the
/// first usable value. Read, never inferred.
#[must_use]
pub fn owasp_of(declared: &JsonNode, cwe: &JsonNode) -> Option<String> {
    first_of(declared, category_of_declaration).or_else(|| {
        first_of(cwe, |text| {
            category_of_cwe_declaration(text).map(str::to_owned)
        })
    })
}

fn first_of(declared: &JsonNode, reading: impl Fn(&str) -> Option<String>) -> Option<String> {
    match declared {
        JsonNode::Text(text) => reading(text),
        JsonNode::Array(values) => values
            .iter()
            .find_map(|value| reading(&value.text_or_empty())),
        _ => None,
    }
}

/// Canonical comma-separated CWE list from Semgrep's `metadata.cwe` (string or array).
#[must_use]
pub fn cwes_of(cwe: &JsonNode) -> Option<String> {
    let mut found = std::collections::BTreeSet::new();
    match cwe {
        JsonNode::Text(text) => found.extend(extract_cwes(text)),
        JsonNode::Array(values) => {
            for value in values {
                found.extend(extract_cwes(&value.text_or_empty()));
            }
        }
        _ => {}
    }
    format_cwes(&found, 255)
}

/// Canonical comma-separated OWASP ASVS requirement IDs from Semgrep's `metadata.asvs` (string or array).
#[must_use]
pub fn asvs_of(asvs: &JsonNode) -> Option<String> {
    let mut found = std::collections::BTreeSet::new();
    match asvs {
        JsonNode::Text(text) => found.extend(extract_asvs_refs(text)),
        JsonNode::Array(values) => {
            for value in values {
                found.extend(extract_asvs_refs(&value.text_or_empty()));
            }
        }
        _ => {}
    }
    format_asvs_refs(&found, 255)
}

/// The tool's vocabulary into Vectispire's, by a table: `ERROR` lower-cased meets no threshold. An
/// unknown level is medium, never unknown — which ranks below low and would escape every gate.
#[must_use]
pub fn severity_of(severity: Option<&str>) -> Severity {
    match severity {
        Some("ERROR") => Severity::High,
        Some("INFO") => Severity::Low,
        _ => Severity::Medium,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_files_examined_is_an_analysis_that_did_not_happen() {
        let tree = |text| JsonNode::read(text).expect("json");
        assert!(mostly_failed(&tree(
            r#"{"results":[],"paths":{"scanned":[]}}"#
        )));
        assert!(!mostly_failed(&tree(
            r#"{"results":[],"paths":{"scanned":["a"]},"errors":[]}"#
        )));
        assert!(mostly_failed(&tree(
            r#"{"paths":{"scanned":["a","b"]},"errors":[1]}"#
        )));
        assert!(!mostly_failed(&tree(
            r#"{"paths":{"scanned":["a","b","c"]},"errors":[1]}"#
        )));
    }

    /// A run that lost its SARIF copy cannot tell a waived finding from another: it fails rather than
    /// report every finding unmarked.
    #[test]
    fn a_missing_linked_or_unreadable_sarif_copy_fails_the_step() {
        let dir = private_directory(&std::env::temp_dir(), "vectispire-sarif-").expect("dir");
        let file = dir.join(SARIF_FILE);
        let said = |result: Result<Suppressed, StepFailure>| result.expect_err("refused").message;
        assert!(said(read_sarif(&file, 1024)).contains("was not written"));
        std::fs::write(&file, "not json").expect("write");
        assert!(said(read_sarif(&file, 1024)).contains("is not JSON"));
        std::fs::write(&file, r#"{"runs":[{"results":[]}]}"#).expect("write");
        assert_eq!(
            read_sarif(&file, 1024).expect("read"),
            Suppressed::default()
        );
        assert!(said(read_sarif(&file, 4)).contains("larger than the 4 bytes"));
        #[cfg(unix)]
        {
            std::fs::rename(&file, dir.join("elsewhere")).expect("move");
            std::os::unix::fs::symlink(dir.join("elsewhere"), &file).expect("link");
            assert!(said(read_sarif(&file, 1024)).contains("not a regular file"));
        }
        remove_tree(&dir);
    }

    #[test]
    fn the_mark_is_the_comment_from_nosem_on_or_the_word_itself() {
        assert_eq!(
            mark(Some(
                "    return eval(x)  # nosemgrep: rule-id because trusted "
            )),
            "nosemgrep: rule-id because trusted"
        );
        assert_eq!(mark(Some("x = eval(y)  // NOSEM")), "NOSEM");
        assert_eq!(mark(Some("    return eval(x)")), NOSEMGREP);
        assert_eq!(mark(None), NOSEMGREP);
        assert_eq!(
            mark(Some(&format!("# nosemgrep {}", "é".repeat(300))))
                .chars()
                .count(),
            MAX_MARK_CHARS
        );
    }

    #[test]
    fn a_refused_configuration_is_named() {
        let said = diagnosis(
            r#"{"errors":[{"type":"InvalidRuleSchemaError"},{"message":"invalid configuration file found (1 configs were invalid)"}]}"#,
            "",
        );
        assert_eq!(
            said,
            "InvalidRuleSchemaError; invalid configuration file found (1 configs were invalid)"
        );
        assert_eq!(diagnosis("not json", " boom "), "boom");
    }
}
