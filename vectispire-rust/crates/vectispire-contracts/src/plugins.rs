//! The wire side of the domain's `plugins`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::plugins`.

pub mod registry;

pub use registry::{PluginActivationView, PluginView, has_control, require_id};

use vectispire_kernel::wire_enum;

use serde::Deserialize;
use serde::Serialize;

use vectispire_kernel::text::java_strip;

use crate::rules::Language;
use std::collections::BTreeSet;

use serde::Deserializer;
use vectispire_kernel::text::java_trim;

wire_enum! {
    /// The form a signature is declared in, which decides what `cosign verify` is asked.
    pub enum SignatureForm {
        Keyless => "keyless",
        Key => "key",
    }
}

/// Who a plugin's image must be signed by — Java's `PluginSignature`: keyless (an identity and its
/// OIDC issuer) or a PEM public key. Part of the manifest, hence of its digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(from = "SignatureFields")]
#[non_exhaustive]
pub struct PluginSignature {
    pub identity: Option<String>,
    pub issuer: Option<String>,
    pub public_key: Option<String>,
}

impl From<SignatureFields> for PluginSignature {
    /// Java's compact constructor: blank fields absent; a key's line endings `\n`, stripped, and
    /// ended by one newline — so a paste hashes as it was typed.
    fn from(fields: SignatureFields) -> Self {
        Self {
            identity: stripped_or_none(fields.identity),
            issuer: stripped_or_none(fields.issuer),
            public_key: stripped_or_none(
                fields
                    .public_key
                    .map(|key| key.replace("\r\n", "\n").replace('\r', "\n")),
            )
            .map(|key| key + "\n"),
        }
    }
}

impl PluginSignature {
    /// A key when one is declared, keyless otherwise — even with nothing declared at all, which
    /// registration refuses and the digest still covers.
    #[must_use]
    pub fn form(&self) -> SignatureForm {
        if self.public_key.is_some() {
            SignatureForm::Key
        } else {
            SignatureForm::Keyless
        }
    }

    #[must_use]
    pub fn identity(&self) -> Option<&str> {
        self.identity.as_deref()
    }

    #[must_use]
    pub fn issuer(&self) -> Option<&str> {
        self.issuer.as_deref()
    }

    #[must_use]
    pub fn public_key(&self) -> Option<&str> {
        self.public_key.as_deref()
    }

    /// What a manifest's digest covers of the signer, in a fixed order.
    pub fn digest_fields(&self) -> [Option<&str>; 4] {
        let form = match self.form() {
            SignatureForm::Key => "signature/key",
            SignatureForm::Keyless => "signature/keyless",
        };
        [
            Some(form),
            self.identity.as_deref(),
            self.issuer.as_deref(),
            self.public_key.as_deref(),
        ]
    }
}

/// A signature's components as written, before normalization.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SignatureFields {
    #[serde(default)]
    pub identity: Option<String>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub public_key: Option<String>,
}

/// `null` for an absent or blank value, `String.strip`ped otherwise — Java's `Texts.strippedOrNull`.
pub fn stripped_or_none(value: Option<String>) -> Option<String> {
    value
        .map(|v| java_strip(&v).to_owned())
        .filter(|v| !v.is_empty())
}

/// A plugin's manifest, normalized as Java's compact constructor normalizes it.
///
/// Serialized as Jackson writes the record: its components in order, snake_case where Java says
/// so, every `null` written, languages in declaration order (an `EnumSet`), exit codes ascending (a
/// `TreeSet`). The digest is not a field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(from = "ManifestFields")]
#[non_exhaustive]
pub struct PluginManifest {
    pub id: Option<String>,
    pub name: Option<String>,
    pub image: Option<String>,
    pub languages: BTreeSet<Language>,
    pub arguments: Vec<String>,
    pub output: String,
    pub exit_codes: BTreeSet<i32>,
    pub network: bool,
    pub network_justification: Option<String>,
    pub timeout_seconds: Option<i32>,
    pub signature: Option<PluginSignature>,
    pub schema_version: String,
}

impl From<ManifestFields> for PluginManifest {
    /// Java's compact constructor.
    fn from(fields: ManifestFields) -> Self {
        let exit_codes: BTreeSet<i32> = fields.exit_codes.unwrap_or_default().into_iter().collect();
        Self {
            id: stripped(fields.id),
            name: stripped(fields.name),
            image: stripped(fields.image),
            languages: fields.languages.unwrap_or_default().into_iter().collect(),
            arguments: fields.arguments.unwrap_or_default(),
            output: stripped_or_none(fields.output).unwrap_or_else(|| DEFAULT_OUTPUT.to_owned()),
            exit_codes: if exit_codes.is_empty() {
                BTreeSet::from([0])
            } else {
                exit_codes
            },
            network: fields.network.unwrap_or(false),
            network_justification: stripped_or_none(fields.network_justification),
            timeout_seconds: fields.timeout_seconds,
            signature: fields.signature.map(PluginSignature::from),
            schema_version: stripped_or_none(fields.schema_version)
                .unwrap_or_else(|| UNVERSIONED.to_owned()),
        }
    }
}

impl PluginManifest {
    /// The plugin's id, in every one of its issues' fingerprints.
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    #[must_use]
    pub fn image(&self) -> Option<&str> {
        self.image.as_deref()
    }

    #[must_use]
    pub fn languages(&self) -> &BTreeSet<Language> {
        &self.languages
    }

    #[must_use]
    pub fn arguments(&self) -> &[String] {
        &self.arguments
    }

    #[must_use]
    pub fn output(&self) -> &str {
        &self.output
    }

    #[must_use]
    pub fn exit_codes(&self) -> &BTreeSet<i32> {
        &self.exit_codes
    }

    #[must_use]
    pub fn network(&self) -> bool {
        self.network
    }

    #[must_use]
    pub fn network_justification(&self) -> Option<&str> {
        self.network_justification.as_deref()
    }

    #[must_use]
    pub fn timeout_seconds(&self) -> Option<i32> {
        self.timeout_seconds
    }

    #[must_use]
    pub fn signature(&self) -> Option<&PluginSignature> {
        self.signature.as_ref()
    }

    #[must_use]
    pub fn schema_version(&self) -> &str {
        &self.schema_version
    }
}

/// The output a manifest naming none writes, in `/repo/output`.
pub const DEFAULT_OUTPUT: &str = "results.sarif";

/// What a manifest stating no version is read as. **Pinned, not the newest format**: a manifest
/// without the field was written for 1.0, whatever a later build reads.
pub const UNVERSIONED: &str = "1.0";

/// The manifest's components as written — by a governor, or in a stored row — before normalization.
///
/// Read as Jackson 2 reads the record: an absent field and a `null` alike, an unknown field ignored,
/// a language by its wire name trimmed and in any case (`Language.fromJson`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ManifestFields {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default, deserialize_with = "languages_as_java_reads_them")]
    pub languages: Option<Vec<Language>>,
    #[serde(default)]
    pub arguments: Option<Vec<String>>,
    #[serde(default)]
    pub output: Option<String>,
    #[serde(default)]
    pub exit_codes: Option<Vec<i32>>,
    /// A primitive `boolean` in Java: `null` and absent are `false`.
    #[serde(default)]
    pub network: Option<bool>,
    #[serde(default)]
    pub network_justification: Option<String>,
    #[serde(default)]
    pub timeout_seconds: Option<i32>,
    #[serde(default)]
    pub signature: Option<SignatureFields>,
    #[serde(default)]
    pub schema_version: Option<String>,
}

/// `null` stays `null`; anything else is `String.strip`ped, blank included.
pub fn stripped(value: Option<String>) -> Option<String> {
    value.map(|v| java_strip(&v).to_owned())
}

/// `Language.fromJson`: the wire name `String.trim`med and lowercased; an unknown one refuses the
/// whole manifest, as Jackson does.
pub fn languages_as_java_reads_them<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<Language>>, D::Error> {
    let Some(names) = Option::<Vec<String>>::deserialize(deserializer)? else {
        return Ok(None);
    };
    names
        .iter()
        .map(|name| {
            Language::from_wire(&java_trim(name).to_lowercase()).ok_or_else(|| {
                serde::de::Error::custom(format!(
                    "unknown language \"{}\"",
                    name.chars().take(64).collect::<String>()
                ))
            })
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}
