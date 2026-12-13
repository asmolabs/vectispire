//! A project's report runs and the standing of their documents — Java's `ReportRunService` (the reading
//! side), `ReportRunView`, `ReportRunTargets`, `ReportWithdrawals` and `ReportDocumentStatusService`
//! (decisions 0035 §2–§4, 0042).
//!
//! **What a run carried decides who reads its document**: the targets its export was built over are recorded
//! with the run (`export_targets`, fingerprint keys); a reader who no longer sees one of them is told the run
//! does not exist — whoever sees the project *now* may not have seen what it held then.

use crate::target::ScanTarget;
use crate::visibility::Visibility;
use serde::{Deserialize, Serialize};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::wire_enum;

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

wire_enum! {
    /// Why a run ended without producing — Java's `ReportRunReason`: a closed word a screen and a SIEM rule
    /// read without parsing a sentence, and the state it belongs to ([`RunReason::state`]).
    pub enum RunReason {
        /// The manifest declares no signer. A report plugin always needs one, and there is no waiver.
        Unsigned => "unsigned",
        /// cosign did not verify the image against the declared signer.
        SignatureUnverified => "signature_unverified",
        /// The registry would not be read with the control plane's Docker configuration.
        RegistryAuthenticationRequired => "registry_authentication_required",
        /// The manifest reads an export major this installation no longer produces.
        ExportSchemaUnavailable => "export_schema_unavailable",
        /// The plugin wrote a file that is not what its manifest declares: refused, never signed.
        OutputRefused => "output_refused",
        /// The plugin exited with a code other than `0`.
        ExitCode => "exit_code",
        /// The plugin ran past its manifest's timeout and was stopped.
        Timeout => "timeout",
        /// Its output directory filled, or a file outgrew the ceiling.
        OutputFull => "output_full",
        /// It exited without writing the file its manifest names.
        OutputMissing => "output_missing",
        /// The file it names is a link, a directory or a device: never read.
        OutputNotRegular => "output_not_regular",
        /// The project's export is over its bounds: refused, never cut short.
        ExportTooLarge => "export_too_large",
        /// The requester no longer sees the whole project, no longer holds a role that may ask, or is gone.
        RequesterNotAllowed => "requester_not_allowed",
        /// Between the request and the claim the plugin was switched off, disabled, or lost its approval.
        PluginUnavailable => "plugin_unavailable",
        /// The executor holding the run stopped answering: its lease lapsed.
        ExecutorLost => "executor_lost",
        /// Nothing claimed the run for a whole lease while no executor ran or started anything.
        ExecutorUnavailable => "executor_unavailable",
        /// The executor could not do its part — the daemon, the pull, the verifier, the host.
        ExecutorError => "executor_error",
    }
}

impl RunReason {
    /// [`RunState::Refused`] for what is never started (or whose file is not what was declared),
    /// [`RunState::Failed`] for everything else.
    #[must_use]
    pub const fn state(self) -> RunState {
        match self {
            Self::Unsigned
            | Self::SignatureUnverified
            | Self::RegistryAuthenticationRequired
            | Self::ExportSchemaUnavailable
            | Self::OutputRefused => RunState::Refused,
            _ => RunState::Failed,
        }
    }
}

/// What came of a plugin's run — Java's `ReportPluginRenderer.Outcome`. Never an error for something the
/// plugin or its provenance did: each is recorded as a state with its reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The plugin exited `0` and wrote its file, read back as written — unchecked.
    Produced(Vec<u8>),
    /// Not started: no verified signer (the reason is a refusal's, [`RunReason::state`]).
    Refused { reason: RunReason, detail: String },
    /// Started, or about to be, and went wrong.
    Failed {
        reason: RunReason,
        detail: String,
        /// Whether the container may have read the export — what decides `PROJECT_EXPORTED`.
        export_handed_over: bool,
    },
}

impl Outcome {
    /// Whether the plugin's container may have read the export: false for every refusal, which happens
    /// before the export is written, and for a failure before the container started.
    #[must_use]
    pub const fn export_handed_over(&self) -> bool {
        match self {
            Self::Produced(_) => true,
            Self::Refused { .. } => false,
            Self::Failed {
                export_handed_over, ..
            } => *export_handed_over,
        }
    }

    #[must_use]
    pub fn failed(reason: RunReason, detail: impl Into<String>, export_handed_over: bool) -> Self {
        Self::Failed {
            reason,
            detail: detail.into(),
            export_handed_over,
        }
    }

    #[must_use]
    pub fn refused(reason: RunReason, detail: impl Into<String>) -> Self {
        Self::Refused {
            reason,
            detail: detail.into(),
        }
    }
}

/// `ReportExecution.DETAIL`: the detail column's bound — a sentence and the start of what the plugin said.
pub const DETAIL: usize = 2000;

/// `ReportExecution.bounded`: at most [`DETAIL`] UTF-16 units, an ellipsis marking the cut.
#[must_use]
pub fn bounded_detail(detail: &str) -> String {
    if detail.encode_utf16().count() <= DETAIL {
        return detail.to_owned();
    }
    format!(
        "{}…",
        vectispire_kernel::text::truncate_utf16(detail, DETAIL - 1)
    )
}

/// `ReportRunService.activeKey`: what keeps one run of a plugin per project pending or running at a time.
#[must_use]
pub fn active_key(plugin: &str, project: i64) -> String {
    format!("{plugin}@{project}")
}

/// Why a report request is refused before anything is queued — Java's `ReportPluginConflict` causes and
/// `ReportRunService`'s sentences.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RequestRefused {
    /// The same words for a plugin that does not exist and one not switched on here: 404.
    #[error("Report plugin \"{plugin}\" is not switched on for project {project}.")]
    NotSwitchedOn { plugin: String, project: i64 },
    #[error(
        "Report plugin \"{0}\" is disabled: it renders no report until the platform governor enables it again."
    )]
    Disabled(String),
    #[error(
        "Report plugin \"{0}\" has no approved manifest — awaiting approval, or withdrawn — so it renders nothing."
    )]
    NotApproved(String),
    #[error(
        "A report of \"{plugin}\" for project {project} is already pending or running: it is the one to wait for."
    )]
    InProgress { plugin: String, project: i64 },
    #[error("{EXECUTOR_UNAVAILABLE}")]
    ExecutorUnavailable,
}

impl RequestRefused {
    /// The problem's `code`: Java's `ReportPluginConflict.Cause`, absent for the 404.
    #[must_use]
    pub const fn code(&self) -> Option<&'static str> {
        match self {
            Self::NotSwitchedOn { .. } => None,
            Self::Disabled(_) => Some("report-plugin-disabled"),
            Self::NotApproved(_) => Some("report-plugin-not-approved"),
            Self::InProgress { .. } => Some("report-run-in-progress"),
            Self::ExecutorUnavailable => Some("report-executor-unavailable"),
        }
    }
}

/// `REPORT_REQUESTED`'s sentence.
#[must_use]
pub fn requested_description(plugin: &str, project_name: &str, project: i64, run: i64) -> String {
    format!(
        "Report requested of report plugin \"{plugin}\" for project \"{project_name}\" ({project}), run {run}: queued for the control plane's executor."
    )
}

/// The details and audit sentences of the queue's two sweeps — Java's `ReportQueue`.
pub mod sweep {
    /// `failLapsed`'s detail.
    pub const LOST: &str = "The executor that claimed this run stopped answering before it ended; nothing it produced is kept. Request the report again.";

    /// `failUnclaimed`'s detail, the lease in minutes (at least one).
    #[must_use]
    pub fn unclaimed(minutes: i64) -> String {
        format!(
            "No executor claimed this run in the {minutes} minute(s) after it was asked, and none ran anything meanwhile: no instance of the control plane with a container endpoint — the built-in worker — was there to run it. Nothing was run. Request the report again once one is."
        )
    }

    #[must_use]
    pub fn lost_audit(run: i64, plugin: &str, project: i64) -> String {
        format!(
            "Report run {run} of report plugin \"{plugin}\" for project {project} failed, executor_lost: its executor stopped answering."
        )
    }

    #[must_use]
    pub fn unclaimed_audit(run: i64, plugin: &str, project: i64) -> String {
        format!(
            "Report run {run} of report plugin \"{plugin}\" for project {project} failed, executor_unavailable: no executor claimed it."
        )
    }
}

/// How large a run's export and file may be where the database keeps them — Java's `ReportExportCeiling`:
/// **refused before the plugin runs, not lost after it produced**.
///
/// A produced run keeps its export and its package in a row each, written in one statement, and MySQL
/// refuses a statement larger than its `max_allowed_packet` (64 MiB by default, the export's own bound).
/// Java's driver sent a `byte[]` hex-encoded, twice its size, and halved the bound for it; this build keeps
/// the halving — sqlx sends the bytes raw, so the margin is only wider — so that one database lowers the
/// bounds alike under either control plane. PostgreSQL's `bytea` has no such ceiling below a gigabyte:
/// `None` there.
pub mod ceiling {
    use crate::project_export::Bounds;

    /// Room for the statement around the value.
    pub const STATEMENT_MARGIN: i64 = 64 * 1024;
    /// What a package adds to the file it carries, at most.
    pub const PACKAGE_MARGIN: i64 = 256 * 1024;
    /// What `max_allowed_packet` restores the standard bounds.
    pub const RAISED_PACKET: &str = "160M";

    /// The largest export one statement carries under `largest_statement`, never above the standard bound.
    #[must_use]
    pub fn storable(largest_statement: Option<i64>) -> u64 {
        let standard = Bounds::STANDARD.json_bytes;
        largest_statement.map_or(standard, |packet| {
            u64::try_from(((packet - STATEMENT_MARGIN) / 2).max(1))
                .unwrap_or(1)
                .min(standard)
        })
    }

    /// The bounds a run's export is built under.
    #[must_use]
    pub fn bounds(largest_statement: Option<i64>) -> Bounds {
        Bounds {
            json_bytes: storable(largest_statement),
            ..Bounds::STANDARD
        }
    }

    /// The ceiling of a run's file: the manifest's, lowered to what one statement keeps of its package.
    #[must_use]
    pub fn output_bytes(largest_statement: Option<i64>, manifest_ceiling: i64) -> i64 {
        match largest_statement {
            None => manifest_ceiling,
            Some(packet) => {
                let storable = (packet - STATEMENT_MARGIN) / 2;
                manifest_ceiling.min(storable - PACKAGE_MARGIN).max(1)
            }
        }
    }

    /// What a run refused under `bounds` adds to the refusal's sentence, or nothing at the standard bound.
    #[must_use]
    pub fn why(bounds: Bounds) -> String {
        let standard = Bounds::STANDARD.json_bytes;
        if bounds.json_bytes >= standard {
            return String::new();
        }
        format!(
            " A report's export is kept with its run, and this database stores at most {} bytes of it in one statement (MySQL's max_allowed_packet, the export travelling hex-encoded at twice its size); a max_allowed_packet of {RAISED_PACKET} restores the {standard} bytes every export may reach.",
            bounds.json_bytes
        )
    }

    /// What a run whose file filled `ceiling` adds to its detail, or nothing at the manifest's own.
    #[must_use]
    pub fn why_output(ceiling: i64, manifest_ceiling: i64) -> String {
        if ceiling >= manifest_ceiling {
            return String::new();
        }
        format!(
            " Its file's ceiling was lowered from the manifest's {manifest_ceiling} bytes to {ceiling}: a report's signed package is kept with its run, and this database stores at most so much of it in one statement (MySQL's max_allowed_packet, the package travelling hex-encoded at twice its size); a max_allowed_packet of {RAISED_PACKET} restores the manifest's."
        )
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
// Deserialize: the Rust interface reads it back with this very type (a comment, not doc: the doc is the contract's).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
    let lowered = vectispire_kernel::text::java_strip(raw).to_lowercase();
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
    use vectispire_kernel::ids::RepositoryId;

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
