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

use crate::plugins::{
    InvalidPlugin, MAX_NAME, PluginSignature, SignatureFields, require_arguments, require_id,
    require_image, require_output_name, require_text,
};
use serde::{Deserialize, Serialize};
use vectispire_kernel::digest::{sha256_fields, sha256_hex};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::text::java_strip;
use vectispire_kernel::wire_enum;

/// Where the plugin reads the export, alone and read-only.
pub const INPUT: &str = "/report/input";
/// Where the plugin writes its one file.
pub const OUTPUT: &str = "/report/output";
/// What an argument names the export's path and the output's by.
pub const INPUT_PLACEHOLDER: &str = "{input}";
pub const OUTPUT_PLACEHOLDER: &str = "{output}";
pub const DEFAULT_OUTPUT_BYTES: i64 = 20 * 1024 * 1024;
pub const MAX_OUTPUT_BYTES: i64 = 50 * 1024 * 1024;
pub const DEFAULT_TIMEOUT_SECONDS: i32 = 120;
pub const MIN_TIMEOUT_SECONDS: i32 = 10;
pub const MAX_TIMEOUT_SECONDS: i32 = 300;
/// `ProjectExportSchema`: the export this installation produces.
pub const EXPORT_NAME: &str = "vectispire-project-export";
pub const EXPORT_MAJOR: i32 = 1;
const DIGEST_TAG: &str = "vectispire-report-plugin-manifest/1";

wire_enum! {
    /// What a report plugin may produce — the closed list of decision 0035 §3, each checked on the
    /// bytes before the platform signs it.
    pub enum ReportMediaType {
        Xlsx => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        Docx => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        Pptx => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        Ods => "application/vnd.oasis.opendocument.spreadsheet",
        Odt => "application/vnd.oasis.opendocument.text",
        Pdf => "application/pdf",
        Csv => "text/csv",
        Text => "text/plain",
    }
}

impl ReportMediaType {
    /// What the output's file name ends with — what a recipient double-clicks.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Xlsx => ".xlsx",
            Self::Docx => ".docx",
            Self::Pptx => ".pptx",
            Self::Ods => ".ods",
            Self::Odt => ".odt",
            Self::Pdf => ".pdf",
            Self::Csv => ".csv",
            Self::Text => ".txt",
        }
    }

    /// `fromWireName`: stripped and lowercased.
    #[must_use]
    pub fn lenient(value: &str) -> Option<Self> {
        Self::from_wire(&java_strip(value).to_lowercase())
    }

    fn list() -> String {
        format!(
            "[{}]",
            Self::ALL
                .iter()
                .map(|t| t.wire_name())
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}

wire_enum! {
    /// Where one manifest digest stands.
    pub enum ManifestStatus {
        PendingApproval => "pending_approval",
        Approved => "approved",
        /// Pending, and replaced before anybody approved it: it never ran.
        Superseded => "superseded",
        /// Withdrawn in writing: it never runs again, nor can it be registered again. Final.
        Withdrawn => "withdrawn",
    }
}

/// A report plugin's manifest, normalized as Java's compact constructor normalizes it, serialized as
/// Jackson writes the record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(from = "ManifestFields")]
pub struct ReportPluginManifest {
    id: Option<String>,
    name: Option<String>,
    image: Option<String>,
    export_schema: Option<i32>,
    arguments: Vec<String>,
    output: Option<String>,
    media_type: Option<ReportMediaType>,
    max_output_bytes: i64,
    timeout_seconds: i32,
    signature: Option<PluginSignature>,
    /// A media type off the list, kept to be refused by [`Self::validated`] in its words.
    #[serde(skip)]
    unknown_media_type: Option<String>,
}

/// The components as written, before normalization; an unknown member ignored, as Jackson does.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ManifestFields {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub export_schema: Option<i32>,
    #[serde(default)]
    pub arguments: Option<Vec<String>>,
    #[serde(default)]
    pub output: Option<String>,
    #[serde(default)]
    pub media_type: Option<String>,
    #[serde(default)]
    pub max_output_bytes: Option<i64>,
    #[serde(default)]
    pub timeout_seconds: Option<i32>,
    #[serde(default)]
    pub signature: Option<SignatureFields>,
}

impl From<ManifestFields> for ReportPluginManifest {
    fn from(fields: ManifestFields) -> Self {
        let strip = |v: Option<String>| v.map(|v| java_strip(&v).to_owned());
        let media = fields
            .media_type
            .as_deref()
            .map(|m| (ReportMediaType::lenient(m), m));
        Self {
            id: strip(fields.id),
            name: strip(fields.name),
            image: strip(fields.image),
            export_schema: fields.export_schema,
            arguments: fields.arguments.unwrap_or_default(),
            output: fields
                .output
                .map(|o| java_strip(&o).to_owned())
                .filter(|o| !o.is_empty()),
            media_type: media.and_then(|(known, _)| known),
            max_output_bytes: fields.max_output_bytes.unwrap_or(DEFAULT_OUTPUT_BYTES),
            timeout_seconds: fields.timeout_seconds.unwrap_or(DEFAULT_TIMEOUT_SECONDS),
            signature: fields.signature.map(PluginSignature::from),
            unknown_media_type: media
                .filter(|(known, _)| known.is_none())
                .map(|(_, raw)| raw.to_owned()),
        }
    }
}

fn refuse<T>(message: impl Into<String>) -> Result<T, InvalidPlugin> {
    Err(InvalidPlugin(message.into()))
}

impl ReportPluginManifest {
    /// A stored manifest read back.
    ///
    /// # Errors
    /// The JSON is not a manifest's.
    pub fn read(stored: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(stored)
    }

    #[must_use]
    pub fn id(&self) -> &str {
        self.id.as_deref().unwrap_or_default()
    }

    #[must_use]
    pub fn name(&self) -> &str {
        self.name.as_deref().unwrap_or_default()
    }

    /// The image, `repository@sha256:…`; empty only on a manifest [`Self::validated`] refuses.
    #[must_use]
    pub fn image(&self) -> &str {
        self.image.as_deref().unwrap_or_default()
    }

    /// `ImageDigest.parse(image).digest()`: what follows the `@`, `sha256:<hex>`.
    #[must_use]
    pub fn image_digest(&self) -> &str {
        self.image()
            .split_once('@')
            .map_or("", |(_, digest)| digest)
    }

    /// The export major it reads.
    #[must_use]
    pub const fn export_schema(&self) -> Option<i32> {
        self.export_schema
    }

    /// The one file it writes in [`OUTPUT`].
    #[must_use]
    pub fn output(&self) -> &str {
        self.output.as_deref().unwrap_or_default()
    }

    #[must_use]
    pub const fn media_type(&self) -> Option<ReportMediaType> {
        self.media_type
    }

    #[must_use]
    pub const fn max_output_bytes(&self) -> i64 {
        self.max_output_bytes
    }

    #[must_use]
    pub const fn timeout_seconds(&self) -> i32 {
        self.timeout_seconds
    }

    #[must_use]
    pub const fn signature(&self) -> Option<&PluginSignature> {
        self.signature.as_ref()
    }

    /// `command`: the arguments, each placeholder replaced by its path.
    #[must_use]
    pub fn command(&self, input: &str, output: &str) -> Vec<String> {
        self.arguments
            .iter()
            .map(|argument| {
                argument
                    .replace(INPUT_PLACEHOLDER, input)
                    .replace(OUTPUT_PLACEHOLDER, output)
            })
            .collect()
    }

    /// `withMaxOutputBytes`: this manifest with a lower ceiling — the run's, where the database could not
    /// keep the manifest's. Never stored: the digest is the registered manifest's.
    #[must_use]
    pub fn with_max_output_bytes(&self, ceiling: i64) -> Self {
        Self {
            max_output_bytes: ceiling,
            ..self.clone()
        }
    }

    /// `ReportPluginService.requireManifest`: [`Self::validated`], and an export major this installation
    /// produces — a plugin is never handed a document of another.
    ///
    /// # Errors
    /// [`InvalidPlugin`], the first thing wrong.
    pub fn validated_for_registration(&self) -> Result<(), InvalidPlugin> {
        self.validated()?;
        let major = self.export_schema.unwrap_or_default();
        if major != EXPORT_MAJOR {
            return refuse(format!(
                "This installation produces {EXPORT_NAME} major {EXPORT_MAJOR}, not {major}: a plugin is never handed a document of another major."
            ));
        }
        Ok(())
    }

    /// `ReportPluginManifest.validated`, in Java's order.
    ///
    /// # Errors
    /// [`InvalidPlugin`], the first thing wrong.
    pub fn validated(&self) -> Result<(), InvalidPlugin> {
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

    /// The manifest's identity — Java's `digest()`, byte for byte, on a validated manifest: every field
    /// in a fixed order under a prefix of its own, so a report plugin's and a scanner plugin's never hash
    /// alike.
    #[must_use]
    pub fn digest(&self) -> String {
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

    /// What the audit entry says of a manifest: the image, the major, the type and who must have signed
    /// it — a key by its fingerprint, not its PEM.
    #[must_use]
    pub fn audit_summary(&self) -> String {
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

/// One manifest of a report plugin, by digest: what it declares, where it stands, who registered,
/// approved and withdrew it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ReportPluginManifestView {
    pub digest: String,
    pub status: ManifestStatus,
    pub manifest: ReportPluginManifest,
    pub registered_at: Instant,
    pub registered_by: String,
    pub approved_at: Option<Instant>,
    pub approved_by: Option<String>,
    /// Whether four-eyes applied to its approval; `None` until approved.
    pub approval_four_eyes: Option<bool>,
    pub withdrawn_at: Option<Instant>,
    pub withdrawn_by: Option<String>,
    pub withdrawal_justification: Option<String>,
}

/// A registered report plugin with every manifest it ever had, newest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ReportPluginView {
    pub id: String,
    pub name: String,
    /// What a run uses; `None` until one is approved, and after it is withdrawn.
    pub approved_digest: Option<String>,
    pub pending_digest: Option<String>,
    pub enabled: bool,
    pub created_at: Instant,
    pub created_by: String,
    pub updated_at: Instant,
    pub updated_by: String,
    pub manifests: Vec<ReportPluginManifestView>,
}

/// A report plugin switched on for a project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ReportPluginActivationView {
    pub id: i64,
    pub plugin_id: String,
    /// `None` only when the plugin row could not be read; plugins are never deleted.
    pub plugin_name: Option<String>,
    pub project_id: i64,
    pub activated_at: Instant,
    pub activated_by: String,
}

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

#[cfg(test)]
mod tests;
