//! An upstream VEX document read, and its `not_affected` statements turned into triage decisions — Java's
//! `VexIngestorService`.
//!
//! **An import is a triage decision taken by the person who uploads it**: the caller is the actor, the
//! document's author stays in the comment, the caller's visibility bounds the match, four-eyes applies as
//! in the interface — a statement never settles what a person's decision would queue for approval —, the
//! platform governor is refused, and one audit entry records the import.
//!
//! **A document this cannot read says so** (400 with every format's reason), never "nothing ingested".
//!
//! **What is read**: CycloneDX (`bomFormat` `CycloneDX`, any case: each vulnerability's `id`, its
//! `analysis.state`, `justification` and `detail`, the first of `metadata.tools`) and OpenVEX (`statements`
//! or an `@context` naming openvex: each statement's `vulnerability.name`, else `.id`, its `status` as the
//! specification spells it, its `justification`, its `impact_statement`). CSAF is exported, not read.
//! A CycloneDX 1.5 `tools` object is read as naming no tool, where Java's mapper refused the document.

use crate::exports::disposition::VexJustification;
use crate::issue::TriageStatus;
use crate::json_tree::JsonNode;
use crate::triage::{Current, MAX_COMMENT_LENGTH, require_as_requested};
use serde::{Deserialize, Serialize};
use vectispire_kernel::text::java_strip;

/// The import's ceiling: a VEX document is a list of statements, not an archive.
pub const BODY_LIMIT: usize = 8 * 1024 * 1024;

/// Why a document was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UnreadableVex {
    #[error("This is not a JSON document.")]
    NotJson,
    #[error("No VEX statement was found: the document declares neither CycloneDX nor OpenVEX.")]
    NoFormat,
    #[error("No VEX format could read this document — {0}")]
    Refused(String),
}

/// Importing VEX settles triage decisions, and the governor takes none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "Importing VEX settles triage decisions, and the platform governor takes none: it decides the rules the \
     others act under."
)]
pub struct GovernorRefused;

/// One `not_affected` statement: the identifier it clears and the decision it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clearance {
    pub identifier: String,
    pub justification: VexJustification,
    /// The author and the statement, clipped to a triage comment's length.
    pub comment: String,
}

/// A document read: how many statements it holds, and those that clear something.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VexDocument {
    pub statements: usize,
    pub clearances: Vec<Clearance>,
}

/// What an import did.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct IngestionResult {
    pub statements_processed: usize,
    /// The visible issues carrying a cleared identifier.
    pub matched_issues: usize,
    /// Those decided — settled, or queued for approval.
    pub triaged_issues: usize,
    pub applied_cves: Vec<String>,
    /// Whether the decisions wait for a second person.
    pub pending_approval: bool,
}

/// `BoundedText.clip` in UTF-16 units, a surrogate pair never cut.
fn clip(value: String) -> String {
    if value.encode_utf16().count() <= MAX_COMMENT_LENGTH {
        return value;
    }
    let mut units = 0;
    value
        .chars()
        .take_while(|c| {
            units += c.len_utf16();
            units <= MAX_COMMENT_LENGTH
        })
        .collect()
}

/// `mapCycloneDxJustification`: the analysis's word, normalised, mapped onto the five — the weakest when it
/// names none of them, so a missing justification never reads as a stronger claim than was made.
fn cyclonedx_justification(value: Option<&str>) -> VexJustification {
    let Some(value) = value else {
        return VexJustification::InlineMitigationsAlreadyExist;
    };
    let normalized = value.to_lowercase().replace(['-', ' '], "_");
    if normalized.contains("component_not_present") {
        VexJustification::ComponentNotPresent
    } else if normalized.contains("not_in_execute_path")
        || normalized.contains("not_in_execution_path")
    {
        VexJustification::VulnerableCodeNotInExecutePath
    } else if normalized.contains("not_present") {
        VexJustification::VulnerableCodeNotPresent
    } else if normalized.contains("cannot_be_controlled") {
        VexJustification::VulnerableCodeCannotBeControlledByAdversary
    } else {
        VexJustification::InlineMitigationsAlreadyExist
    }
}

fn text(node: &JsonNode) -> Option<String> {
    match node {
        JsonNode::Text(t) | JsonNode::Number(t) => Some(t.clone()),
        JsonNode::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn present(value: Option<String>) -> Option<String> {
    value.filter(|v| !java_strip(v).is_empty())
}

fn array<'a>(node: &'a JsonNode, what: &str) -> Result<&'a [JsonNode], String> {
    match node {
        JsonNode::Array(items) => Ok(items),
        JsonNode::Missing | JsonNode::Null => Ok(&[]),
        _ => Err(format!("\"{what}\" is not a list")),
    }
}

fn cyclonedx(root: &JsonNode) -> Result<VexDocument, String> {
    let vulnerabilities = array(root.path("vulnerabilities"), "vulnerabilities")?;
    let author = match root.path("metadata").path("tools") {
        JsonNode::Array(tools) => tools.first().and_then(|t| text(t.path("name"))),
        _ => None,
    }
    .unwrap_or_else(|| "Upstream CycloneDX Provider".to_owned());
    let mut clearances = Vec::new();
    for vulnerability in vulnerabilities {
        if !matches!(vulnerability, JsonNode::Object(_)) {
            return Err("a vulnerability is not an object".to_owned());
        }
        let Some(id) = present(text(vulnerability.path("id"))) else {
            continue;
        };
        let analysis = vulnerability.path("analysis");
        if text(analysis.path("state")).is_some_and(|s| s.eq_ignore_ascii_case("not_affected")) {
            let detail = text(analysis.path("detail"))
                .unwrap_or_else(|| "Declared not affected in CycloneDX BOM.".to_owned());
            clearances.push(Clearance {
                identifier: id,
                justification: cyclonedx_justification(
                    text(analysis.path("justification")).as_deref(),
                ),
                comment: clip(format!("Upstream CycloneDX VEX by {author}: {detail}")),
            });
        }
    }
    Ok(VexDocument {
        statements: vulnerabilities.len(),
        clearances,
    })
}

fn openvex(root: &JsonNode) -> Result<VexDocument, String> {
    let statements = array(root.path("statements"), "statements")?;
    let author = text(root.path("author")).unwrap_or_else(|| "Upstream Vendor".to_owned());
    let mut clearances = Vec::new();
    for (index, statement) in statements.iter().enumerate() {
        let vulnerability = statement.path("vulnerability");
        let status = match statement.path("status") {
            JsonNode::Missing | JsonNode::Null => None,
            node => {
                let spelled = text(node).unwrap_or_default();
                // As the specification spells them: `NOT_AFFECTED` is not a status.
                Some(match spelled.as_str() {
                    "not_affected" | "affected" | "fixed" | "under_investigation" => spelled,
                    other => {
                        return Err(format!(
                            "statement {index} has the status \"{}\", which is not one of not_affected, affected, \
                             fixed, under_investigation",
                            other.chars().take(64).collect::<String>()
                        ));
                    }
                })
            }
        };
        if matches!(vulnerability, JsonNode::Missing | JsonNode::Null) {
            continue;
        }
        let Some(id) = present(text(vulnerability.path("name")))
            .or_else(|| present(text(vulnerability.path("id"))))
        else {
            continue;
        };
        if status.as_deref() == Some("not_affected") {
            let impact = text(statement.path("impact_statement"))
                .unwrap_or_else(|| "Declared not affected by upstream maintainer.".to_owned());
            clearances.push(Clearance {
                identifier: id,
                // Unknown or absent: the weakest of the five, as Java's `fromJson` then fallback read it.
                justification: VexJustification::lenient(
                    text(statement.path("justification")).as_deref(),
                )
                .unwrap_or(VexJustification::InlineMitigationsAlreadyExist),
                comment: clip(format!("Upstream VEX statement by {author}: {impact}")),
            });
        }
    }
    Ok(VexDocument {
        statements: statements.len(),
        clearances,
    })
}

/// The document read in Java's order: CycloneDX when it says it is, OpenVEX when it has statements or an
/// OpenVEX context, OpenVEX again as the last attempt when it holds a statement — each failure kept for the
/// refusal. `None` for a blank payload, which imports nothing.
///
/// # Errors
/// [`UnreadableVex`].
pub fn read(payload: &str) -> Result<Option<VexDocument>, UnreadableVex> {
    if java_strip(payload).is_empty() {
        return Ok(None);
    }
    let root = JsonNode::read(payload).map_err(|_| UnreadableVex::NotJson)?;
    if matches!(root, JsonNode::Missing | JsonNode::Null) {
        return Ok(None);
    }
    let mut refusals = Vec::new();
    if text(root.path("bomFormat")).is_some_and(|f| f.eq_ignore_ascii_case("CycloneDX")) {
        match cyclonedx(&root) {
            Ok(document) => return Ok(Some(document)),
            Err(reason) => refusals.push(format!("CycloneDX: {reason}")),
        }
    }
    let context_names_openvex = text(root.path("@context")).is_some_and(|c| c.contains("openvex"));
    if root.has("statements") || context_names_openvex {
        match openvex(&root) {
            Ok(document) => return Ok(Some(document)),
            Err(reason) => refusals.push(format!("OpenVEX: {reason}")),
        }
    }
    match openvex(&root) {
        Ok(document) if document.statements > 0 => return Ok(Some(document)),
        Ok(_) => {}
        Err(reason) => refusals.push(format!("OpenVEX: {reason}")),
    }
    Err(if refusals.is_empty() {
        UnreadableVex::NoFormat
    } else {
        UnreadableVex::Refused(refusals.join("; "))
    })
}

/// An issue carrying a cleared identifier, as the import reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub id: i64,
    pub state: String,
    pub triage_status: Option<String>,
    pub requested_status: Option<String>,
}

impl Candidate {
    /// Left as it is: already cleared, resolved, or waiting for approval — a person's open question, which a
    /// vendor's document neither grants, nor answers as something else, nor asks again in its own name.
    #[must_use]
    pub fn is_left(&self) -> bool {
        let current = Current {
            status: vectispire_kernel::lenient::Lenient::read(
                self.triage_status.clone().unwrap_or_default(),
            ),
            requested_status: self
                .requested_status
                .clone()
                .map(vectispire_kernel::lenient::Lenient::read),
            requested_by: None,
            requested_at: None,
        };
        // A request already waiting is left whatever it asks: re-asked by the import it would change author, and
        // its author is who the four-eyes rule keeps from approving it (lot I §4).
        current.status.is(TriageStatus::PendingApproval)
            || self
                .triage_status
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case(TriageStatus::NotAffected.wire_name()))
            || self.state.eq_ignore_ascii_case("resolved")
            || require_as_requested(&current, TriageStatus::NotAffected).is_err()
    }
}

/// The audit entry's sentence: what was triaged, whether it waits, and for which vulnerabilities.
#[must_use]
pub fn audit_description(result: &IngestionResult) -> String {
    let count = result.applied_cves.len();
    format!(
        "VEX import: {} issue(s) triaged not affected{} for {count} vulnerabilit{}{} — per-issue transitions are in \
         each issue's triage history",
        result.triaged_issues,
        if result.pending_approval {
            " (pending approval)"
        } else {
            ""
        },
        if count == 1 { "y" } else { "ies" },
        if count == 0 {
            String::new()
        } else {
            format!(" — {}", result.applied_cves.join(", "))
        }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openvex_statements_clear_by_name_then_id() {
        let document = read(
            r#"{"@context":"https://openvex.dev/ns/v0.2.0","author":"ACME","statements":[
                {"vulnerability":{"name":"CVE-1"},"status":"not_affected","justification":"component_not_present"},
                {"vulnerability":{"@id":"x","id":"CVE-2"},"status":"not_affected","justification":"nonsense","impact_statement":"no"},
                {"vulnerability":{"name":"CVE-3"},"status":"affected"},
                {"status":"not_affected"}]}"#,
        )
        .expect("read")
        .expect("document");
        assert_eq!(document.statements, 4);
        assert_eq!(document.clearances.len(), 2);
        assert_eq!(
            document.clearances[0].justification,
            VexJustification::ComponentNotPresent
        );
        assert_eq!(
            document.clearances[0].comment,
            "Upstream VEX statement by ACME: Declared not affected by upstream maintainer."
        );
        assert_eq!(document.clearances[1].identifier, "CVE-2");
        assert_eq!(
            document.clearances[1].justification,
            VexJustification::InlineMitigationsAlreadyExist
        );
    }

    #[test]
    fn cyclonedx_maps_its_justifications_and_names_its_tool() {
        let document = read(
            r#"{"bomFormat":"cyclonedx","metadata":{"tools":[{"name":"Grype"}]},"vulnerabilities":[
                {"id":"CVE-1","analysis":{"state":"not_affected","justification":"code_not_reachable"}},
                {"id":"CVE-2","analysis":{"state":"NOT_AFFECTED","justification":"requires-dependency component not present"}},
                {"id":"","analysis":{"state":"not_affected"}},
                {"id":"CVE-4","analysis":{"state":"exploitable"}}]}"#,
        )
        .expect("read")
        .expect("document");
        assert_eq!(document.statements, 4);
        assert_eq!(
            document.clearances[0].justification,
            VexJustification::InlineMitigationsAlreadyExist
        );
        assert_eq!(
            document.clearances[1].justification,
            VexJustification::ComponentNotPresent
        );
        assert!(
            document.clearances[0]
                .comment
                .starts_with("Upstream CycloneDX VEX by Grype: Declared")
        );
    }

    #[test]
    fn a_document_nobody_reads_says_why() {
        assert_eq!(read("  "), Ok(None));
        assert_eq!(read("{not json"), Err(UnreadableVex::NotJson));
        assert_eq!(read(r#"{"hello":1}"#), Err(UnreadableVex::NoFormat));
        assert!(matches!(
            read(r#"{"statements":[{"vulnerability":{"name":"CVE-1"},"status":"NOT_AFFECTED"}]}"#),
            Err(UnreadableVex::Refused(reason)) if reason.starts_with("OpenVEX: statement 0")
        ));
        assert!(matches!(
            read(r#"{"bomFormat":"CycloneDX","vulnerabilities":{"id":"x"}}"#),
            Err(UnreadableVex::Refused(reason)) if reason.starts_with("CycloneDX: ")
        ));
    }

    #[test]
    fn a_comment_is_clipped_on_a_character() {
        let long = format!("{}😀", "a".repeat(MAX_COMMENT_LENGTH - 1));
        assert_eq!(clip(long).encode_utf16().count(), MAX_COMMENT_LENGTH - 1);
    }

    #[test]
    fn a_settled_a_resolved_and_a_waiting_issue_are_left() {
        let candidate = |state: &str, status: Option<&str>, requested: Option<&str>| Candidate {
            id: 1,
            state: state.into(),
            triage_status: status.map(str::to_owned),
            requested_status: requested.map(str::to_owned),
        };
        assert!(candidate("open", Some("not_affected"), None).is_left());
        assert!(candidate("resolved", None, None).is_left());
        assert!(candidate("open", Some("pending_approval"), Some("will_not_fix")).is_left());
        // Lot I §4: a request asking the same is left too — asked again, it would change author.
        assert!(candidate("open", Some("pending_approval"), Some("not_affected")).is_left());
        assert!(!candidate("open", Some("under_review"), None).is_left());
    }

    #[test]
    fn the_audit_sentence_is_javas() {
        let result = IngestionResult {
            statements_processed: 2,
            matched_issues: 3,
            triaged_issues: 2,
            applied_cves: vec!["CVE-1".into()],
            pending_approval: true,
        };
        assert_eq!(
            audit_description(&result),
            "VEX import: 2 issue(s) triaged not affected (pending approval) for 1 vulnerability — CVE-1 — per-issue \
             transitions are in each issue's triage history"
        );
    }
}
