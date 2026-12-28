//! Analysis of infrastructure manifests — Terraform, Kubernetes, Dockerfiles — Java's `IacScanner`.
//!
//! **Absent, never an empty list, when the checker fails** — and every failure is absent, the exit code
//! included: its output varies by version and by the frameworks it detects, and a failure here must not
//! sink the scan nor, read as "clean", resolve every IaC issue of the target (decision 0007).

use super::container::{ContainerRun, Containers, Mount, StepFailure, parse_tree};
use super::images::CHECKOV_ENTRYPOINT;
use super::paths;
use super::workspace::Workspace;
use vectispire_domain::json_tree::JsonNode;
use vectispire_domain::scan_artifacts::IacFinding;

const LABEL: &str = "checkov (IaC analysis)";

/// The failed controls, or why the check did not complete.
///
/// # Errors
/// checkov failed — timed out, exited on an error, or printed output that is not one of the reports it writes.
pub async fn scan(
    containers: &impl Containers,
    image: &str,
    workspace: &Workspace,
    sub_path: &str,
) -> Result<Vec<IacFinding>, StepFailure> {
    let result = containers
        .run(
            ContainerRun::of(
                image,
                vec![
                    "-d".to_owned(),
                    paths::source(Some(sub_path)),
                    "-o".to_owned(),
                    "json".to_owned(),
                    // It exits 1 when a control fails: the expected result, not a container failure.
                    // No `--config-file`: checkov merges the tree's `.checkov.yaml` with it, so the
                    // tree's own leaves the clone first.
                    "--soft-fail".to_owned(),
                    "--compact".to_owned(),
                ],
                vec![Mount::read_only(workspace.root(), paths::MOUNT)],
                LABEL,
            )
            .running_as_owner_of(workspace.root())
            .with_entrypoint(CHECKOV_ENTRYPOINT)
            .recorded_as(vectispire_domain::scan_evidence::EvidenceTool::Checkov),
        )
        .await?;
    parse_tree(&result, LABEL, &[0])?
        .and_then(|payload| findings(&payload, sub_path))
        .ok_or_else(|| {
            StepFailure::of(
                LABEL,
                "checkov exited 0, and its output is not one of the JSON reports it writes; it is not read as a tree without infrastructure findings.",
            )
        })
}

/// The failed controls, and the ones the source told checkov to skip, or `None` when the payload is not
/// a report checkov wrote — Java's `IacScanner.findings`, which read the failed ones only. Three shapes
/// are checkov's: one report (`check_type`, `results`, `summary`), a list of them when several frameworks
/// are detected, and a bare summary with no `results` when there is nothing to check — the last is a
/// clean answer. Anything else is absent.
///
/// **A skipped check is a finding, marked.** checkov has no switch that ignores `#checkov:skip=…` (nor
/// the annotation and metadata forms each framework reads), and a skipped check leaves the failed list:
/// a commit adding the comment resolved the issue and passed the gate, with no triage. The tree's
/// `.checkov.yaml` already leaves the clone for that reason ([`super::config_files`]); the comments
/// cannot, so their checks are read back from `skipped_checks`, with the author's reason as the mark.
/// checkov does not evaluate a skipped check: the finding says the control was waived in the source,
/// and a person confirms the waiver — once, since its fingerprint is the one a failure would have.
#[must_use]
pub fn findings(payload: &JsonNode, sub_path: &str) -> Option<Vec<IacFinding>> {
    let reports: Vec<&JsonNode> = match payload {
        JsonNode::Object(_) if !payload.has("results") => {
            return is_bare_summary(payload).then(Vec::new);
        }
        JsonNode::Array(reports) if !reports.is_empty() => reports.iter().collect(),
        JsonNode::Object(_) => vec![payload],
        _ => return None,
    };
    let mut found = Vec::new();
    for report in reports {
        let results = report.path("results");
        let (JsonNode::Object(_), JsonNode::Array(failed)) =
            (report, results.path("failed_checks"))
        else {
            return None;
        };
        // Absent from a framework that skipped nothing in some versions; present, it is read as
        // strictly as the failed list — a report of another shape is not half-read.
        let skipped = match results.path("skipped_checks") {
            JsonNode::Missing | JsonNode::Null => &[][..],
            JsonNode::Array(skipped) => &skipped[..],
            _ => return None,
        };
        for check in failed {
            found.push(finding(check, sub_path, None)?);
        }
        for check in skipped {
            found.push(finding(check, sub_path, Some(suppression(check)))?);
        }
    }
    Some(found)
}

/// One check of the report, or `None` when it is not an object.
fn finding(check: &JsonNode, sub_path: &str, suppressed: Option<String>) -> Option<IacFinding> {
    if !matches!(check, JsonNode::Object(_)) {
        return None;
    }
    Some(IacFinding {
        check_id: Some(
            check
                .path("check_id")
                .text_or_none()
                .unwrap_or_else(|| "unknown".to_owned()),
        ),
        check_name: Some(check.path("check_name").text_or_empty()),
        // Relative to its target, sometimes with a leading slash: both forms reduced, or one file
        // would carry two identities depending on the version.
        file: Some(paths::relative_to_source(
            Some(&check.path("file_path").text_or_empty()),
            Some(sub_path),
        )),
        line: element(check.path("file_line_range"), 0).as_int(0),
        guideline: textual(check.path("guideline")),
        resource: textual(check.path("resource")),
        suppressed_in_source: suppressed,
    })
}

/// What checkov writes as the reason of a skip that gave none.
const NO_REASON: &str = "No comment provided";

/// `checkov:skip`, with the reason the author gave when there is one.
fn suppression(check: &JsonNode) -> String {
    let reason = textual(check.path("check_result").path("suppress_comment"));
    match reason.as_deref().map(str::trim) {
        Some(reason) if !reason.is_empty() && reason != NO_REASON => {
            format!("checkov:skip: {reason}")
        }
        _ => "checkov:skip".to_owned(),
    }
}

/// What checkov prints when no framework found anything to check.
fn is_bare_summary(payload: &JsonNode) -> bool {
    payload.path("resource_count").is_integral_number()
        && payload.path("checkov_version").is_textual()
}

/// `JsonNode.path(index)`: the element, or missing — on anything but an array too.
pub(crate) fn element(node: &JsonNode, index: usize) -> &JsonNode {
    static MISSING: JsonNode = JsonNode::Missing;
    match node {
        JsonNode::Array(values) => values.get(index).unwrap_or(&MISSING),
        _ => &MISSING,
    }
}

/// `isTextual() ? asText() : null`.
pub(crate) fn textual(node: &JsonNode) -> Option<String> {
    match node {
        JsonNode::Text(text) => Some(text.clone()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(text: &str) -> JsonNode {
        JsonNode::read(text).expect("json")
    }

    #[test]
    fn only_checkov_s_three_shapes_are_read() {
        assert_eq!(
            findings(
                &tree(r#"{"passed":0,"failed":0,"resource_count":0,"checkov_version":"3.3.9"}"#),
                ""
            ),
            Some(vec![])
        );
        assert_eq!(findings(&tree(r#"{"summary":{}}"#), ""), None);
        assert_eq!(findings(&tree("[]"), ""), None);
        assert_eq!(findings(&tree(r#""text""#), ""), None);
        assert_eq!(findings(&tree(r#"{"results":{}}"#), ""), None);
        let found = findings(
            &tree(r#"[{"results":{"failed_checks":[{"check_id":"CKV_AWS_20","file_path":"/infra/main.tf","file_line_range":[3,9],"resource":"aws_s3_bucket.a"}]}}]"#),
            "infra",
        )
        .expect("read");
        assert_eq!(found[0].file.as_deref(), Some("infra/main.tf"));
        assert_eq!(found[0].line, 3);
        assert_eq!(found[0].guideline, None);
    }

    struct StubContainers(Result<crate::container::ContainerResult, StepFailure>);

    impl Containers for StubContainers {
        fn output_bytes(&self) -> u64 {
            1024 * 1024
        }

        fn scanner_timeout(&self) -> std::time::Duration {
            std::time::Duration::from_secs(60)
        }

        async fn why_unavailable(&self) -> Option<String> {
            None
        }

        fn exports_images(&self) -> bool {
            false
        }

        async fn export_image(
            &self,
            _reference: &str,
            _platform: Option<&str>,
            _destination: &std::path::Path,
        ) -> Result<Option<String>, StepFailure> {
            Err(StepFailure::of(LABEL, "unused"))
        }

        async fn run(
            &self,
            _request: ContainerRun,
        ) -> Result<crate::container::ContainerResult, StepFailure> {
            self.0.clone()
        }

        fn registry_access_for(&self, reference: &str) -> crate::container::RegistryAccess {
            crate::container::RegistryAccess {
                registry: reference.to_owned(),
                credentials_held: false,
            }
        }
    }

    #[tokio::test]
    async fn scan_propagates_timeout_exit_code_and_malformed_report_failures() {
        let workspace = Workspace::create().expect("workspace");
        let timed_out = StubContainers(Err(StepFailure::timed_out(
            LABEL,
            std::time::Duration::from_secs(90),
        )));
        let err = scan(&timed_out, "checkov@sha256:x", &workspace, "")
            .await
            .expect_err("timed out");
        assert_eq!(err.kind, crate::container::StepFailureKind::TimedOut);
        assert!(err.message.contains("exceeded 90s"), "{}", err.message);

        let crashed = StubContainers(Ok(crate::container::ContainerResult {
            stdout: String::new(),
            stderr: "Traceback: MemoryError".to_owned(),
            exit_code: 2,
            output: None,
            image: None,
        }));
        let err = scan(&crashed, "checkov@sha256:x", &workspace, "")
            .await
            .expect_err("non-zero exit");
        assert!(
            err.message.contains("exited with 2.")
                && err.message.contains("Traceback: MemoryError"),
            "{}",
            err.message
        );

        let malformed = StubContainers(Ok(crate::container::ContainerResult {
            stdout: r#"{"summary":{}}"#.to_owned(),
            stderr: String::new(),
            exit_code: 0,
            output: None,
            image: None,
        }));
        let err = scan(&malformed, "checkov@sha256:x", &workspace, "")
            .await
            .expect_err("unrecognized report shape");
        assert!(
            err.message
                .contains("not one of the JSON reports it writes"),
            "{}",
            err.message
        );
    }
}
