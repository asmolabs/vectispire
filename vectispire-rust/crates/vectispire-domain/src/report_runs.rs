//! A project's report runs and the standing of their documents — Java's `ReportRunService` (the reading
//! side), `ReportRunView`, `ReportRunTargets`, `ReportWithdrawals` and `ReportDocumentStatusService`
//! (decisions 0035 §2–§4, 0042).
//!
//! **What a run carried decides who reads its document**: the targets its export was built over are recorded
//! with the run (`export_targets`, fingerprint keys); a reader who no longer sees one of them is told the run
//! does not exist — whoever sees the project *now* may not have seen what it held then.

use crate::instant::Instant;
use crate::target::ScanTarget;
use crate::visibility::Visibility;
use serde::Serialize;

/// The latest runs a list answers without a window.
pub const LISTED: i64 = 200;
/// The productions a document's standing names, at most.
pub const PRODUCTIONS: i64 = 100;

wire_enum! {
    /// Where a run stands.
    pub enum RunState {
        Pending => "pending",
        Running => "running",
        Produced => "produced",
        Failed => "failed",
        Refused => "refused",
    }
}

impl RunState {
    /// A run that will not move again.
    #[must_use]
    pub const fn ended(self) -> bool {
        matches!(self, Self::Produced | Self::Failed | Self::Refused)
    }
}

/// A run as `t_report_run` holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunRow {
    pub id: i64,
    pub project_id: i64,
    pub project_name: Option<String>,
    pub plugin_id: String,
    pub state: String,
    pub reason: Option<String>,
    pub detail: Option<String>,
    pub requested_at: Instant,
    pub requested_by: String,
    pub started_at: Option<Instant>,
    pub exported_at: Option<Instant>,
    pub finished_at: Option<Instant>,
    pub manifest_digest: Option<String>,
    pub image_digest: Option<String>,
    pub signer_identity: Option<String>,
    pub signer_issuer: Option<String>,
    pub signer_key_sha256: Option<String>,
    pub export_schema_version: Option<String>,
    pub export_sha256: Option<String>,
    pub export_size: Option<i64>,
    pub exit_code: Option<i32>,
    pub output_size: Option<i64>,
    pub output_sha256: Option<String>,
    pub product_version: Option<String>,
    pub output_media_type: Option<String>,
    pub signing_key_id: Option<String>,
    pub package_sha256: Option<String>,
    pub export_targets: Option<String>,
}

/// A manifest withdrawn by the platform governor: its documents are still served, and say so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Withdrawal {
    pub withdrawn_at: Option<Instant>,
    pub withdrawn_by: Option<String>,
    pub justification: Option<String>,
}

/// A run, as the screen reads it — Java's `ReportRunView`, its members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunView {
    pub id: i64,
    pub project_id: i64,
    pub project_name: Option<String>,
    pub plugin_id: String,
    pub state: String,
    pub reason: Option<String>,
    pub detail: Option<String>,
    pub requested_at: Instant,
    pub requested_by: String,
    pub started_at: Option<Instant>,
    pub exported_at: Option<Instant>,
    pub finished_at: Option<Instant>,
    pub manifest_digest: Option<String>,
    pub image_digest: Option<String>,
    pub signer_identity: Option<String>,
    pub signer_issuer: Option<String>,
    pub signer_key_sha256: Option<String>,
    pub export_schema_version: Option<String>,
    pub export_sha256: Option<String>,
    pub export_size: Option<i64>,
    pub exit_code: Option<i32>,
    pub output_size: Option<i64>,
    pub output_sha256: Option<String>,
    pub product_version: Option<String>,
    pub output_media_type: Option<String>,
    pub signing_key_id: Option<String>,
    pub package_sha256: Option<String>,
    pub withdrawn_at: Option<Instant>,
    pub withdrawn_by: Option<String>,
    pub withdrawal_justification: Option<String>,
}

impl RunView {
    #[must_use]
    pub fn of(run: &RunRow, withdrawal: Option<&Withdrawal>) -> Self {
        Self {
            id: run.id,
            project_id: run.project_id,
            project_name: run.project_name.clone(),
            plugin_id: run.plugin_id.clone(),
            state: run.state.clone(),
            reason: run.reason.clone(),
            detail: run.detail.clone(),
            requested_at: run.requested_at,
            requested_by: run.requested_by.clone(),
            started_at: run.started_at,
            exported_at: run.exported_at,
            finished_at: run.finished_at,
            manifest_digest: run.manifest_digest.clone(),
            image_digest: run.image_digest.clone(),
            signer_identity: run.signer_identity.clone(),
            signer_issuer: run.signer_issuer.clone(),
            signer_key_sha256: run.signer_key_sha256.clone(),
            export_schema_version: run.export_schema_version.clone(),
            export_sha256: run.export_sha256.clone(),
            export_size: run.export_size,
            exit_code: run.exit_code,
            output_size: run.output_size,
            output_sha256: run.output_sha256.clone(),
            product_version: run.product_version.clone(),
            output_media_type: run.output_media_type.clone(),
            signing_key_id: run.signing_key_id.clone(),
            package_sha256: run.package_sha256.clone(),
            withdrawn_at: withdrawal.and_then(|w| w.withdrawn_at),
            withdrawn_by: withdrawal.and_then(|w| w.withdrawn_by.clone()),
            withdrawal_justification: withdrawal.and_then(|w| w.justification.clone()),
        }
    }
}

/// `ReportRunTargets.parse`: the recorded fingerprint keys, space-separated; `None` for no record or one key
/// that does not read — unknown, never "nothing".
#[must_use]
pub fn recorded_targets(recorded: Option<&str>) -> Option<Vec<ScanTarget>> {
    recorded?
        .split(' ')
        .filter(|k| !k.is_empty())
        .map(ScanTarget::from_fingerprint_key)
        .collect()
}

/// `ReportRunTargets.seenBy`: every recorded target visible — or, unknown, everything seen through a
/// credential that narrows nothing.
#[must_use]
pub fn targets_seen_by(recorded: Option<&str>, visibility: &Visibility, narrowed: bool) -> bool {
    match recorded_targets(recorded) {
        None => *visibility == Visibility::Everything && !narrowed,
        Some(targets) => targets.into_iter().all(|t| visibility.permits(t)),
    }
}

/// `requireSha256`: 64 lower-case hexadecimal characters once stripped and lowered, a `sha256:` prefix
/// accepted.
pub fn document_digest(raw: &str) -> Result<String, InvalidDigest> {
    let lowered = crate::text::java_strip(raw).to_lowercase();
    let digest = lowered.strip_prefix("sha256:").unwrap_or(&lowered);
    if digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(digest.to_owned())
    } else {
        Err(InvalidDigest)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("A document is named by its SHA-256: 64 hexadecimal characters, as sha256sum prints it.")]
pub struct InvalidDigest;

wire_enum! {
    /// Whether the installation still stands by a document.
    pub enum Standing {
        Upheld => "upheld",
        Withdrawn => "withdrawn",
        Unknown => "unknown",
    }
}

/// One run that produced the document a digest names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Production {
    /// `package` or `output`: which of the run's two digests matched.
    pub matched: &'static str,
    pub run_id: i64,
    pub project_id: i64,
    pub project_name: Option<String>,
    pub plugin_id: String,
    pub manifest_digest: Option<String>,
    pub image_digest: Option<String>,
    pub output_media_type: Option<String>,
    pub output_sha256: Option<String>,
    pub package_sha256: Option<String>,
    pub produced_at: Option<Instant>,
    pub signing_key_id: Option<String>,
    pub document_kept: bool,
    pub withdrawn_at: Option<Instant>,
    pub withdrawn_by: Option<String>,
    pub withdrawal_justification: Option<String>,
}

impl Production {
    #[must_use]
    pub fn of(run: &RunRow, digest: &str, kept: bool, withdrawal: Option<&Withdrawal>) -> Self {
        Self {
            matched: if run.package_sha256.as_deref() == Some(digest) {
                "package"
            } else {
                "output"
            },
            run_id: run.id,
            project_id: run.project_id,
            project_name: run.project_name.clone(),
            plugin_id: run.plugin_id.clone(),
            manifest_digest: run.manifest_digest.clone(),
            image_digest: run.image_digest.clone(),
            output_media_type: run.output_media_type.clone(),
            output_sha256: run.output_sha256.clone(),
            package_sha256: run.package_sha256.clone(),
            produced_at: run.finished_at,
            signing_key_id: run.signing_key_id.clone(),
            document_kept: kept,
            withdrawn_at: withdrawal.and_then(|w| w.withdrawn_at),
            withdrawn_by: withdrawal.and_then(|w| w.withdrawn_by.clone()),
            withdrawal_justification: withdrawal.and_then(|w| w.justification.clone()),
        }
    }
}

/// `GET /api/v1/report-documents/{sha256}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DocumentStatus {
    pub sha256: String,
    pub standing: Standing,
    pub productions: Vec<Production>,
}

impl DocumentStatus {
    /// Upheld while one production's manifest stands; withdrawn when all were; unknown with none shown.
    #[must_use]
    pub fn of(sha256: String, productions: Vec<Production>) -> Self {
        let standing = if productions.is_empty() {
            Standing::Unknown
        } else if productions.iter().any(|p| p.withdrawn_at.is_none()) {
            Standing::Upheld
        } else {
            Standing::Withdrawn
        };
        Self {
            sha256,
            standing,
            productions,
        }
    }
}

/// Why no report is queued here: Java's answer on an installation without a container endpoint.
pub const EXECUTOR_UNAVAILABLE: &str = "This installation has no container endpoint on the control plane — its built-in worker is switched off, its scans run on agents — so it cannot run report plugins in this version.";

/// `GET …/reports/{run}/document`'s refusals, in Java's words.
#[must_use]
pub fn no_run(run: i64) -> String {
    format!("Report run {run} not found.")
}

#[must_use]
pub fn no_document(run: i64, state: RunState) -> String {
    format!(
        "Report run {run} has no document: it is {}{}",
        state.wire_name(),
        if state.ended() {
            ", and only a produced run has one."
        } else {
            "; its document comes when it produces."
        }
    )
}

#[must_use]
pub fn purged(run: &RunRow) -> String {
    format!(
        "The document of report run {} is no longer kept: its bytes were purged past the evidence window. The run keeps its digests — output {}, package {}.",
        run.id,
        run.output_sha256.as_deref().unwrap_or("null"),
        run.package_sha256.as_deref().unwrap_or("null")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::RepositoryId;

    #[test]
    fn a_digest_is_sha256_hex_a_prefix_accepted() {
        let hex = "A".repeat(64);
        assert_eq!(
            document_digest(&format!(" sha256:{hex} ")),
            Ok("a".repeat(64))
        );
        assert_eq!(document_digest("abc"), Err(InvalidDigest));
        assert_eq!(document_digest(&"g".repeat(64)), Err(InvalidDigest));
    }

    #[test]
    fn what_a_run_carried_decides_who_reads_it() {
        let only = Visibility::Only([ScanTarget::Repository(RepositoryId(1))].into());
        assert!(targets_seen_by(Some("repo:1"), &only, false));
        assert!(!targets_seen_by(Some("repo:1 repo:2"), &only, false));
        assert!(
            !targets_seen_by(None, &only, false),
            "unknown: only to everything"
        );
        assert!(targets_seen_by(None, &Visibility::Everything, false));
        assert!(!targets_seen_by(None, &Visibility::Everything, true));
        assert!(!targets_seen_by(
            Some("nonsense"),
            &Visibility::Everything,
            true
        ));
    }

    #[test]
    fn the_standing_is_upheld_while_one_production_stands() {
        assert_eq!(
            DocumentStatus::of("d".into(), Vec::new()).standing,
            Standing::Unknown
        );
    }
}
