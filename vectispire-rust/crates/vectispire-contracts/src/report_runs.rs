//! The wire side of the domain's `report_runs`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::report_runs`.

use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;
use vectispire_kernel::wire_enum;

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
    pub state: Lenient<crate::report_runs::RunState>,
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
