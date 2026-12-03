//! What a finished scan's row says about its result — the values `ScanDispatcher.write` sets on
//! `t_scan`, with `ExaminedTypes`, `DetectedLanguages` and `PluginOutcome`. **Stored values**: the
//! checklists, the scan screen and the exports read them back, and Java reads what Rust wrote.

use crate::issue::FindingType;
use crate::observation::Reconciliation;
use crate::rules::Language;
use crate::scan::ScanStatus;
use crate::scan_artifacts::{
    PluginStep, Project, ScanArtifacts, jackson::write_string, language_named,
};
use crate::text::truncate_utf16;
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// `t_scan`'s result columns for one accepted result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultColumns {
    pub status: ScanStatus,
    /// `findings_count`: what the scan saw open — created, reopened and still open.
    pub findings_count: i32,
    pub new_issues_count: i32,
    pub resolved_issues_count: i32,
    /// `duration_ms`; `NULL` when the agent sent no duration.
    pub duration_ms: Option<i64>,
    /// `sbom`: **left as it was when `None`** — the scan had none to write.
    pub sbom: Option<String>,
    /// `project_type` and `version`: **left as they were when `None`** — a scan whose tree carried no
    /// manifest says nothing about the target's ecosystem. `Some` writes both, a `NULL` version
    /// included.
    pub project: Option<Project>,
    /// `error`: the step failures, even on a completed scan.
    pub error: Option<String>,
    /// `plugin_steps`: a JSON array, `NULL` for a scan that ran no plugin.
    pub plugin_steps: Option<String>,
    /// `examined_types`: `""` is "recorded, and no step produced", never `NULL`.
    pub examined_types: String,
    /// `detected_languages`: `NULL` is "unknown" and is written as such, never left as it was.
    pub detected_languages: Option<String>,
}

impl ResultColumns {
    /// Everything but the counts and the examined types comes from the artifacts; those two are the
    /// backlog's answer and the set it was handed.
    #[must_use]
    pub fn of(
        artifacts: &ScanArtifacts,
        examined: &BTreeSet<FindingType>,
        reconciliation: &Reconciliation,
    ) -> Self {
        Self {
            status: status(artifacts),
            findings_count: reconciliation.created
                + reconciliation.reopened
                + reconciliation.still_open,
            new_issues_count: reconciliation.created,
            resolved_issues_count: reconciliation.resolved,
            duration_ms: artifacts.duration.map(|duration| duration.millis()),
            sbom: artifacts
                .sbom
                .as_ref()
                .map(crate::scan_artifacts::Sbom::column),
            project: artifacts.project.clone(),
            error: failure_summary(artifacts),
            plugin_steps: plugin_steps(&artifacts.plugins),
            examined_types: examined_types(examined),
            detected_languages: detected_languages(artifacts.languages.as_ref()),
        }
    }
}

/// **A scan that observed nothing and reports a failure failed** — an image whose repository does not
/// exist takes every step down with its pull, and "completed" would read as "this image is clean".
/// Nothing observed and nothing failed stays completed: a task asked to run no step is a
/// configuration to look at, not an error.
#[must_use]
pub fn status(artifacts: &ScanArtifacts) -> ScanStatus {
    if artifacts.observed_nothing() && !artifacts.failures.is_empty() {
        ScanStatus::Failed
    } else {
        ScanStatus::Completed
    }
}

/// The column's ceiling, in UTF-16 units.
pub const FAILURE_SUMMARY_MAX: usize = 2_000;

/// `failureSummary`: `step: reason`, joined by ` | `, an absent part written `null` as Java's string
/// concatenation writes it, cut at 2 000 units.
///
/// **Cut on a character, not on a unit**: Java's `substring` may end on half a surrogate pair, which
/// no engine stores as such; this keeps the pair whole and stops one unit short.
#[must_use]
pub fn failure_summary(artifacts: &ScanArtifacts) -> Option<String> {
    if artifacts.failures.is_empty() {
        return None;
    }
    let joined = artifacts
        .failures
        .iter()
        .map(|failure| {
            format!(
                "{}: {}",
                failure.step.as_deref().unwrap_or("null"),
                failure.reason.as_deref().unwrap_or("null")
            )
        })
        .collect::<Vec<_>>()
        .join(" | ");
    Some(truncate_utf16(&joined, FAILURE_SUMMARY_MAX).to_owned())
}

/// `ExaminedTypes.write`: wire names, sorted, comma-separated; `""` for the empty set.
#[must_use]
pub fn examined_types(examined: &BTreeSet<FindingType>) -> String {
    let mut names: Vec<&str> = examined.iter().map(|kind| kind.wire_name()).collect();
    names.sort_unstable();
    names.join(",")
}

/// `DetectedLanguages.write`: the names this version knows, normalised as `Language.fromWireName`
/// reads them, distinct, sorted, comma-separated; `""` for a census that found none, `None` for no
/// census. A newer executor's language is dropped: what the column claims, this version reads back.
#[must_use]
pub fn detected_languages(names: Option<&BTreeSet<String>>) -> Option<String> {
    names.map(|names| {
        let known: BTreeSet<Language> = names
            .iter()
            .filter_map(|name| language_named(name))
            .collect();
        crate::rules::write(&known)
    })
}

/// `PluginOutcome.write`: one object per step, in the order the agent reported them, `NULL` for none.
///
/// Written as Jackson writes the record list: members in component order, `null`s written, Jackson's
/// string escapes. A `produced` step keeps its count of findings, a `not_applicable` one the
/// languages it lacked, an `absent` or `refused` one its reason.
#[must_use]
pub fn plugin_steps(steps: &[PluginStep]) -> Option<String> {
    if steps.is_empty() {
        return None;
    }
    let mut out = String::from("[");
    for (index, step) in steps.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        PluginOutcome::of(step).write(&mut out);
    }
    out.push(']');
    Some(out)
}

/// One element of `plugin_steps`.
struct PluginOutcome<'a> {
    plugin_id: Option<&'a str>,
    manifest_digest: Option<&'a str>,
    state: &'static str,
    findings: Option<usize>,
    languages: Vec<&'static str>,
    reason: Option<&'a str>,
    refusal: Option<&'static str>,
    signature: Option<&'static str>,
}

impl<'a> PluginOutcome<'a> {
    fn of(step: &'a PluginStep) -> Self {
        let empty = Self {
            plugin_id: step.plugin_id(),
            manifest_digest: None,
            state: "",
            findings: None,
            languages: Vec::new(),
            reason: None,
            refusal: None,
            signature: None,
        };
        match step {
            PluginStep::Produced(produced) => Self {
                manifest_digest: produced.manifest_digest.as_deref(),
                state: "produced",
                findings: Some(produced.findings.len()),
                signature: produced.signature.map(|s| s.wire_name()),
                ..empty
            },
            PluginStep::NotApplicable {
                manifest_digest,
                languages,
                ..
            } => Self {
                manifest_digest: manifest_digest.as_deref(),
                state: "not_applicable",
                languages: languages.iter().map(|l| l.wire_name()).collect(),
                ..empty
            },
            PluginStep::Absent {
                manifest_digest,
                reason,
                ..
            } => Self {
                manifest_digest: manifest_digest.as_deref(),
                state: "absent",
                reason: reason.as_deref(),
                ..empty
            },
            PluginStep::Refused {
                manifest_digest,
                refusal,
                reason,
                ..
            } => Self {
                manifest_digest: manifest_digest.as_deref(),
                state: "refused",
                reason: reason.as_deref(),
                refusal: refusal.map(|r| r.wire_name()),
                ..empty
            },
        }
    }

    fn write(&self, out: &mut String) {
        let text = |out: &mut String, value: Option<&str>| match value {
            Some(value) => write_string(out, value),
            None => out.push_str("null"),
        };
        out.push_str("{\"pluginId\":");
        text(out, self.plugin_id);
        out.push_str(",\"manifestDigest\":");
        text(out, self.manifest_digest);
        out.push_str(",\"state\":");
        write_string(out, self.state);
        out.push_str(",\"findings\":");
        match self.findings {
            Some(count) => {
                let _ = write!(out, "{count}");
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"languages\":[");
        for (index, language) in self.languages.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            write_string(out, language);
        }
        out.push_str("],\"reason\":");
        text(out, self.reason);
        out.push_str(",\"refusal\":");
        text(out, self.refusal);
        out.push_str(",\"signature\":");
        text(out, self.signature);
        out.push('}');
    }
}

#[cfg(test)]
mod tests;
