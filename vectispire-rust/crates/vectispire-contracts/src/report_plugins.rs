//! The wire side of the domain's `report_plugins`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::report_plugins`.

use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::wire_enum;

use crate::plugins::PluginSignature;
use vectispire_kernel::text::java_strip;

use crate::plugins::SignatureFields;

pub const EXPORT_MAJOR: i32 = 1;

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

/// A report plugin's manifest, normalized as Java's compact constructor normalizes it, serialized as
/// Jackson writes the record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(from = "ManifestFields")]
#[non_exhaustive]
pub struct ReportPluginManifest {
    pub id: Option<String>,
    pub name: Option<String>,
    pub image: Option<String>,
    pub export_schema: Option<i32>,
    pub arguments: Vec<String>,
    pub output: Option<String>,
    pub media_type: Option<ReportMediaType>,
    pub max_output_bytes: i64,
    pub timeout_seconds: i32,
    pub signature: Option<PluginSignature>,
    /// A media type off the list, kept to be refused by [`Self::validated`] in its words.
    #[serde(skip)]
    pub unknown_media_type: Option<String>,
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

    /// `withMaxOutputBytes`: this manifest with a lower ceiling — the run's, where the database could not
    /// keep the manifest's. Never stored: the digest is the registered manifest's.
    #[must_use]
    pub fn with_max_output_bytes(&self, ceiling: i64) -> Self {
        Self {
            max_output_bytes: ceiling,
            ..self.clone()
        }
    }
}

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

    pub fn list() -> String {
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

pub const DEFAULT_OUTPUT_BYTES: i64 = 20 * 1024 * 1024;

pub const DEFAULT_TIMEOUT_SECONDS: i32 = 120;
