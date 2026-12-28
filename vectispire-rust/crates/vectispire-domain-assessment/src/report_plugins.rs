//! The report plugins' registry (decision 0035 §4) — Java's `ReportPluginManifest`, `ReportMediaType`,
//! `ReportPluginManifestStatus`, `ReportPluginConflict` and the rules of `ReportPluginService`.
//!
//! **Narrower than a scanner plugin's manifest, deliberately**: no network, no exit-code list, and a
//! signer **required**, with no waiver — the platform signs what the plugin writes. What it shares with a
//! scanner plugin is code: the image rule, the signer, the id, name, argument and output rules
//! ([`crate::plugins`]).
//!
//! **The digest is a contract**: an approval, a run and a document's provenance name it, and Java reads
//! the same rows until the schema step. Its formula is Java's, proven by the JVM
//! (`parity/ReportPlugins.java`); the stored JSON is the record as Jackson writes it.
//!
//! **One approved digest serves, one pending waits** — a manifest registered under four-eyes is approved
//! by somebody else, whatever four-eyes says at the approval.

use crate::plugins::PluginSignatureRegistryExt;
use crate::plugins::{
    InvalidPlugin, MAX_NAME, require_arguments, require_id, require_image, require_output_name,
    require_text,
};
use serde::{Deserialize, Serialize};
use vectispire_kernel::digest::{sha256_fields, sha256_hex};

/// Where the plugin reads the export, alone and read-only.
pub const INPUT: &str = "/report/input";
/// Where the plugin writes its one file.
pub const OUTPUT: &str = "/report/output";
/// What an argument names the export's path and the output's by.
pub const INPUT_PLACEHOLDER: &str = "{input}";
pub const OUTPUT_PLACEHOLDER: &str = "{output}";
pub use vectispire_contracts::report_plugins::{DEFAULT_OUTPUT_BYTES, DEFAULT_TIMEOUT_SECONDS};
pub const MAX_OUTPUT_BYTES: i64 = 50 * 1024 * 1024;
pub const MIN_TIMEOUT_SECONDS: i32 = 10;
pub const MAX_TIMEOUT_SECONDS: i32 = 300;
/// `ProjectExportSchema`: the export this installation produces.
pub const EXPORT_NAME: &str = "vectispire-project-export";
pub use vectispire_contracts::report_plugins::ManifestStatus;
pub use vectispire_contracts::report_plugins::{
    EXPORT_MAJOR, ReportPluginActivationView, ReportPluginView,
};
const DIGEST_TAG: &str = "vectispire-report-plugin-manifest/1";

pub use vectispire_contracts::report_plugins::ManifestFields;
pub use vectispire_contracts::report_plugins::ReportMediaType;

pub use vectispire_contracts::report_plugins::ReportPluginManifest;

fn refuse<T>(message: impl Into<String>) -> Result<T, InvalidPlugin> {
    Err(InvalidPlugin(message.into()))
}

pub use vectispire_contracts::report_plugins::ReportPluginManifestView;

/// `PUT /api/v1/report-plugins/{id}/enabled`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "ReportPluginEnabledRequest"))]
pub struct EnabledRequest {
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// `POST /api/v1/report-plugins/{id}/manifests/{digest}/withdrawal`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WithdrawalRequest {
    #[serde(default)]
    pub justification: Option<String>,
}

/// A withdrawal's justification: `String.strip`ped, 20 to 500 characters, no control character but
/// newlines.
///
/// # Errors
/// [`InvalidPlugin`] in Java's words.
pub fn withdrawal_justification(raw: Option<&str>) -> Result<String, InvalidPlugin> {
    match crate::plugins::bounded_justification(raw) {
        None => refuse(
            "Withdrawing a report plugin's manifest needs its justification, written: 20 to 500 characters saying what was wrong with it — every document it produced will be served with it.",
        ),
        Some(Err(())) => {
            refuse("A withdrawal's justification is text, with no control character but newlines.")
        }
        Some(Ok(reason)) => Ok(reason),
    }
}

/// A registry write refused for the state it found: 409 with its cause as the problem's code, or 404.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReportPluginRefusal {
    #[error(
        "A report plugin with id \"{0}\" is already registered; an id is never reused, since the documents it produced name it."
    )]
    IdTaken(String),
    #[error(
        "The manifest's id \"{manifest}\" is not the plugin's \"{path}\": an id is never changed, since the documents it produced name it."
    )]
    IdChanged { manifest: String, path: String },
    #[error("No report plugin \"{0}\" is registered.")]
    Unknown(String),
    #[error("Report plugin \"{id}\" has no manifest {digest}.")]
    UnknownManifest { id: String, digest: String },
    #[error(
        "Manifest {digest} of \"{id}\" was withdrawn: it never runs again. A fixed image is a new manifest."
    )]
    WithdrawnDigest { id: String, digest: String },
    #[error("Manifest {digest} of \"{id}\" is not awaiting approval: it is {status}.")]
    NotPending {
        id: String,
        digest: String,
        status: String,
    },
    #[error(
        "Four-eyes approval: manifest {digest} of \"{id}\" was registered by {registrant}, so it has to be approved by somebody else."
    )]
    FourEyes {
        id: String,
        digest: String,
        registrant: String,
    },
    #[error("Manifest {digest} of \"{id}\" is already withdrawn.")]
    AlreadyWithdrawn { id: String, digest: String },
    #[error(
        "Report plugin \"{0}\" has no approved manifest — awaiting approval, or withdrawn — so it cannot be switched on."
    )]
    NotApproved(String),
}

impl ReportPluginRefusal {
    /// The problem's code: the conflict's cause, or the plain 400 and 404's.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::IdTaken(_) => "report-plugin-id-taken",
            Self::IdChanged { .. } => "invalid-request",
            Self::Unknown(_) | Self::UnknownManifest { .. } => "not-found",
            Self::WithdrawnDigest { .. } | Self::AlreadyWithdrawn { .. } => {
                "report-plugin-withdrawn"
            }
            Self::NotPending { .. } => "report-plugin-not-pending",
            Self::FourEyes { .. } => "report-plugin-four-eyes",
            Self::NotApproved(_) => "report-plugin-not-approved",
        }
    }

    /// The status it is answered with.
    #[must_use]
    pub const fn status(&self) -> u16 {
        match self {
            Self::IdChanged { .. } => 400,
            Self::Unknown(_) | Self::UnknownManifest { .. } => 404,
            _ => 409,
        }
    }
}

/// What an update did, for its audit entry: the outcome, and the pending digest it set aside.
#[must_use]
pub fn update_description(
    id: &str,
    digest: &str,
    outcome: &str,
    set_aside: Option<&str>,
    manifest: &ReportPluginManifest,
) -> String {
    format!(
        "Report plugin \"{id}\" given manifest {digest}, {outcome}{}: {}",
        set_aside.map_or_else(String::new, |d| format!("; pending manifest {d} set aside")),
        manifest.audit_summary()
    )
}

/// `ApproverNotIndependentException.ofAuthor` and `ofApproverOfAuthor`: the registrant administered the
/// approver's account — or the approver the registrant's — within the window, and the approver could be
/// the registrant's own second name.
#[must_use]
pub fn not_independent(
    author: &str,
    gesture: crate::account_admin::AccountGesture,
    window_days: i64,
    by_approver: bool,
) -> String {
    use crate::account_admin::AccountGesture;
    let done = |account: &str| match gesture {
        AccountGesture::Created => format!("created {account}"),
        AccountGesture::PasswordReset => format!("reset the password of {account}"),
        AccountGesture::RoleChanged => format!("changed the role of {account}"),
        AccountGesture::SecondFactorReset => format!("reset the second factor of {account}"),
    };
    if by_approver {
        format!(
            "You {} within the last {window_days} days, so you cannot approve what {author} wrote: an account you administered could be your own second name. Somebody else has to approve it.",
            done(&format!("{author}'s account"))
        )
    } else {
        format!(
            "{author} {} within the last {window_days} days, so you cannot approve what {author} wrote: four-eyes needs an approver {author} did not administer. Somebody else has to approve it.",
            done("your account")
        )
    }
}

/// What [`ReportPluginManifest`] is built from or answers with this crate's own types: its methods that read the
/// domain, kept here when the view moved to `vectispire_contracts`.
pub trait ReportPluginManifestExt: Sized {
    /// `command`: the arguments, each placeholder replaced by its path.
    #[must_use]
    fn command(&self, input: &str, output: &str) -> Vec<String>;
    /// `ReportPluginService.requireManifest`: [`Self::validated`], and an export major this installation
    /// produces — a plugin is never handed a document of another.
    ///
    /// # Errors
    /// [`InvalidPlugin`], the first thing wrong.
    fn validated_for_registration(&self) -> Result<(), InvalidPlugin>;
    /// `ReportPluginManifest.validated`, in Java's order.
    ///
    /// # Errors
    /// [`InvalidPlugin`], the first thing wrong.
    fn validated(&self) -> Result<(), InvalidPlugin>;
    /// The manifest's identity — Java's `digest()`, byte for byte, on a validated manifest: every field
    /// in a fixed order under a prefix of its own, so a report plugin's and a scanner plugin's never hash
    /// alike.
    #[must_use]
    fn digest(&self) -> String;
    /// What the audit entry says of a manifest: the image, the major, the type and who must have signed
    /// it — a key by its fingerprint, not its PEM.
    #[must_use]
    fn audit_summary(&self) -> String;
}

impl ReportPluginManifestExt for ReportPluginManifest {
    fn command(&self, input: &str, output: &str) -> Vec<String> {
        self.arguments
            .iter()
            .map(|argument| {
                argument
                    .replace(INPUT_PLACEHOLDER, input)
                    .replace(OUTPUT_PLACEHOLDER, output)
            })
            .collect()
    }
    fn validated_for_registration(&self) -> Result<(), InvalidPlugin> {
        self.validated()?;
        let major = self.export_schema.unwrap_or_default();
        if major != EXPORT_MAJOR {
            return refuse(format!(
                "This installation produces {EXPORT_NAME} major {EXPORT_MAJOR}, not {major}: a plugin is never handed a document of another major."
            ));
        }
        Ok(())
    }
    fn validated(&self) -> Result<(), InvalidPlugin> {
        if let Some(unknown) = &self.unknown_media_type {
            return refuse(format!(
                "A report plugin produces one of {}; \"{unknown}\" is not offered: the platform signs what it produces, and checks each of these types before it does.",
                ReportMediaType::list()
            ));
        }
        require_id(
            self.id.as_deref(),
            "documents in the world name it, so it is never renamed nor reused.",
        )?;
        require_text(self.name.as_deref(), MAX_NAME, "The plugin's name")?;
        require_image(self.image.as_deref())?;
        if self.export_schema.is_none_or(|s| s < 1) {
            return refuse(format!(
                "A report plugin declares the major of {EXPORT_NAME} it reads (export_schema): it is never handed a document of another."
            ));
        }
        require_arguments(&self.arguments)?;
        let Some(media_type) = self.media_type else {
            return refuse(format!(
                "A report plugin declares the type of the file it writes (media_type), one of {}.",
                ReportMediaType::list()
            ));
        };
        let Some(output) = &self.output else {
            return refuse(format!(
                "A report plugin names the one file it writes in {OUTPUT} (output)."
            ));
        };
        require_output_name(output, OUTPUT)?;
        if !output.to_lowercase().ends_with(media_type.extension()) {
            return refuse(format!(
                "The output of a plugin producing {} is a file name ending with {}: the name is what a recipient opens.",
                media_type.wire_name(),
                media_type.extension()
            ));
        }
        if !(1..=MAX_OUTPUT_BYTES).contains(&self.max_output_bytes) {
            return refuse(format!(
                "The output's ceiling (max_output_bytes) is 1 to {MAX_OUTPUT_BYTES} bytes."
            ));
        }
        if !(MIN_TIMEOUT_SECONDS..=MAX_TIMEOUT_SECONDS).contains(&self.timeout_seconds) {
            return refuse(format!(
                "The timeout is between {MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS} seconds."
            ));
        }
        let Some(signature) = &self.signature else {
            return refuse(
                "A report plugin declares who signed its image — keyless (identity and issuer) or a public key — and there is no waiver: the platform signs what it produces.",
            );
        };
        signature.validated()
    }
    fn digest(&self) -> String {
        let export = self
            .export_schema
            .map_or_else(|| "null".to_owned(), |s| s.to_string());
        let arguments = self.arguments.join("\u{1f}");
        let max = self.max_output_bytes.to_string();
        let timeout = self.timeout_seconds.to_string();
        let mut fields: Vec<Option<&str>> = vec![
            Some(DIGEST_TAG),
            self.id.as_deref(),
            self.name.as_deref(),
            self.image.as_deref(),
            Some(&export),
            Some(&arguments),
            self.output.as_deref(),
            self.media_type.map(ReportMediaType::wire_name),
            Some(&max),
            Some(&timeout),
        ];
        if let Some(signature) = &self.signature {
            fields.extend(signature.digest_fields());
        }
        sha256_fields(fields)
    }
    fn audit_summary(&self) -> String {
        let signer = self.signature.as_ref().map_or_else(String::new, |s| {
            if s.public_key().is_some() {
                let fingerprint = sha256_hex(s.public_key().unwrap_or_default());
                format!("signed by key sha256:{}", &fingerprint[..12])
            } else {
                s.audit_words()
            }
        });
        format!(
            "image {}, export major {}, {} as {} up to {} bytes in {} s, {signer}.",
            self.image.as_deref().unwrap_or("null"),
            self.export_schema
                .map_or_else(|| "null".to_owned(), |s| s.to_string()),
            self.media_type.map_or("null", ReportMediaType::wire_name),
            self.output.as_deref().unwrap_or("null"),
            self.max_output_bytes,
            self.timeout_seconds
        )
    }
}

#[cfg(test)]
mod tests;
