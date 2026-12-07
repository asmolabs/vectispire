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

use super::container::{ContainerRun, Containers, Mount, StepFailure, parse_tree};
use super::iac::textual;
use super::images::SEMGREP_ENTRYPOINT;
use super::paths;
use super::workspace::Workspace;
use vectispire_domain::issue::Severity;
use vectispire_domain::json_tree::JsonNode;
use vectispire_domain::owasp::tag::{category_of_cwe_declaration, category_of_declaration};
use vectispire_domain::scan_artifacts::SastFinding;

const LABEL: &str = "semgrep (source code analysis)";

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
    let command = [
        "semgrep",
        "scan",
        // `rules/semgrep`, not `rules`: the parent holds the secrets scanner's configuration too.
        &format!("--config={}", paths::rules(&["semgrep"])),
        "--no-rewrite-rule-ids",
        "--no-git-ignore",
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
                vec![Mount::read_only(workspace.root(), paths::MOUNT)],
                LABEL,
            )
            .running_as_owner_of(workspace.root())
            .with_entrypoint(SEMGREP_ENTRYPOINT),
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
    findings(&payload, sub_path).map(Some)
}

/// What the tool said about its own failure, wherever it put it: `type: message` of each of its errors,
/// or its error stream when it said nothing there.
#[must_use]
pub fn diagnosis(stdout: &str, stderr: &str) -> String {
    let stderr = vectispire_domain::text::java_strip(stderr).to_owned();
    let payload = vectispire_domain::text::java_strip(stdout);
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
        let blank = |text: &str| vectispire_domain::text::java_strip(text).is_empty();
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
    #[allow(clippy::cast_precision_loss)]
    let ratio = errors as f64 / (errors + scanned) as f64;
    ratio > MAX_ERROR_RATIO
}

/// The report's results — Java's `SastScanner.findings`. **A report without its `results` array is not
/// a clean one.**
///
/// # Errors
/// No `results` array, or a result that is not an object.
pub fn findings(payload: &JsonNode, sub_path: &str) -> Result<Vec<SastFinding>, StepFailure> {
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
