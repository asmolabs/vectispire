//! A scanner plugin's manifest — Java's `PluginManifest` and `PluginSignature` (vectispire-common,
//! `domain/plugins`): what a task names by its digest and an executor checks before running it.
//!
//! **Two contracts.** The digest is stored (`t_plugin_manifest.digest`, `t_plugin.manifest_digest`)
//! and recomputed by every agent, the previous release's included (decision 0043 §2): a divergence
//! here leaves every plugin served to nobody — or a tampered row served to everybody. And the JSON is
//! what `t_plugin_manifest.manifest` holds (Jackson 2 wrote it at registration) and what
//! `GET /api/v1/agent/plugins/{id}/{digest}` answers. Both are proven against the JVM
//! (`parity/Plugins.java`, `tests/java_parity.rs`).
//!
//! **Normalized once, at the edge.** A [`PluginManifest`] is only built from [`ManifestFields`] — the
//! record's components as Jackson reads them — through Java's compact constructor: stripped as
//! `String.strip` strips, absent collections empty, absent exit codes `[0]`, a blank output the
//! default, an absent version `1.0`. Code that holds one hashes and writes it without checking again.
//!
//! Registration's rules (`validated()`, `ImageDigest`, `ManifestRules`, the signer's key) are the
//! registry's ([`registry`]); the executor's own check is the digest.

mod registry;
mod signer_key;

pub use registry::*;

use crate::rules::Language;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use vectispire_kernel::digest::sha256_fields;
use vectispire_kernel::text::{java_strip, java_trim};
use vectispire_kernel::wire_enum;

/// The output a manifest naming none writes, in `/repo/output`.
pub const DEFAULT_OUTPUT: &str = "results.sarif";

/// What a manifest stating no version is read as. **Pinned, not the newest format**: a manifest
/// without the field was written for 1.0, whatever a later build reads.
pub const UNVERSIONED: &str = "1.0";

/// The one major this build reads; a manifest of another hashes its version, so an agent that
/// cannot read the field refuses it rather than run it misread.
const SCHEMA_MAJOR: u32 = 1;

/// The first field of every digest — the formula's own version.
const DIGEST_TAG: &str = "vectispire-plugin-manifest/1";

/// The separator of the arguments inside their digest field — a control character no argument may
/// carry at registration.
const ARGUMENT_SEPARATOR: &str = "\u{001f}";

/// A manifest's identity: SHA-256, 64 lowercase hex digits.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ManifestDigest(String);

impl ManifestDigest {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ManifestDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A plugin's manifest, normalized as Java's compact constructor normalizes it.
///
/// Serialized as Jackson writes the record: its components in order, snake_case where Java says
/// so, every `null` written, languages in declaration order (an `EnumSet`), exit codes ascending (a
/// `TreeSet`). The digest is not a field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(from = "ManifestFields")]
pub struct PluginManifest {
    id: Option<String>,
    name: Option<String>,
    image: Option<String>,
    languages: BTreeSet<Language>,
    arguments: Vec<String>,
    output: String,
    exit_codes: BTreeSet<i32>,
    network: bool,
    network_justification: Option<String>,
    timeout_seconds: Option<i32>,
    signature: Option<PluginSignature>,
    schema_version: String,
}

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

/// `null` for an absent or blank value, `String.strip`ped otherwise — Java's `Texts.strippedOrNull`.
fn stripped_or_none(value: Option<String>) -> Option<String> {
    value
        .map(|v| java_strip(&v).to_owned())
        .filter(|v| !v.is_empty())
}

/// `null` stays `null`; anything else is `String.strip`ped, blank included.
fn stripped(value: Option<String>) -> Option<String> {
    value.map(|v| java_strip(&v).to_owned())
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

/// A stored manifest that does not read back as one — a row edited by hand, never one Vectispire
/// wrote.
#[derive(Debug, thiserror::Error)]
#[error("the stored manifest is unreadable: {0}")]
pub struct UnreadableManifest(#[from] serde_json::Error);

impl PluginManifest {
    /// A manifest as `t_plugin_manifest.manifest` holds it.
    ///
    /// # Errors
    /// [`UnreadableManifest`] when the text is not a manifest's JSON.
    pub fn read(stored: &str) -> Result<Self, UnreadableManifest> {
        Ok(serde_json::from_str(stored)?)
    }

    /// The stored manifest a task's reference names, **only if it still hashes to that digest** —
    /// Java's `PluginService.manifest`. A row edited in place keeps its key and changes its content;
    /// it answers nothing, and the executor reports the plugin absent rather than run it.
    ///
    /// # Errors
    /// [`UnreadableManifest`] when the row is not a manifest at all.
    pub fn named_by(stored: &str, digest: &str) -> Result<Option<Self>, UnreadableManifest> {
        let manifest = Self::read(stored)?;
        Ok((manifest.digest().as_str() == digest).then_some(manifest))
    }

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

    /// The manifest's identity — Java's `PluginManifest.digest()`, byte for byte.
    ///
    /// Every field in a fixed order, NUL-separated; languages by wire name sorted as text, exit codes
    /// as numbers. **The signer is appended only when there is one, the version only outside major 1**:
    /// both fields came after manifests were stored and agents shipped, and a formula that hashed them
    /// always would have left every stored row hashing to nothing its task names.
    #[must_use]
    pub fn digest(&self) -> ManifestDigest {
        let mut languages: Vec<&str> = self.languages.iter().map(|l| l.wire_name()).collect();
        languages.sort_unstable();
        let languages = languages.join(",");
        let arguments = self.arguments.join(ARGUMENT_SEPARATOR);
        let exit_codes = self
            .exit_codes
            .iter()
            .map(i32::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let timeout = self.timeout_seconds.map(|t| t.to_string());
        let mut fields: Vec<Option<&str>> = vec![
            Some(DIGEST_TAG),
            self.id.as_deref(),
            self.name.as_deref(),
            self.image.as_deref(),
            Some(&languages),
            Some(&arguments),
            Some(&self.output),
            Some(&exit_codes),
            Some(if self.network {
                "network"
            } else {
                "no-network"
            }),
            self.network_justification.as_deref(),
            timeout.as_deref(),
        ];
        if let Some(signature) = &self.signature {
            fields.extend(signature.digest_fields());
        }
        let version = (major(&self.schema_version) != Some(SCHEMA_MAJOR))
            .then(|| format!("schema_version {}", self.schema_version));
        if let Some(version) = &version {
            fields.push(Some(version));
        }
        ManifestDigest(sha256_fields(fields))
    }
}

/// The major of a `MAJOR.MINOR` version — Java's `(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})`, ASCII
/// digits only — or `None` for anything else.
fn major(version: &str) -> Option<u32> {
    let number = |part: &str| {
        let well_formed = part == "0"
            || (part.len() <= 4
                && part.bytes().all(|b| b.is_ascii_digit())
                && part
                    .bytes()
                    .next()
                    .is_some_and(|b| (b'1'..=b'9').contains(&b)));
        well_formed.then(|| part.parse::<u32>().ok()).flatten()
    };
    let (major, minor) = version.split_once('.')?;
    number(minor)?;
    number(major)
}

/// `Language.fromJson`: the wire name `String.trim`med and lowercased; an unknown one refuses the
/// whole manifest, as Jackson does.
fn languages_as_java_reads_them<'de, D: Deserializer<'de>>(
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

/// Who a plugin's image must be signed by — Java's `PluginSignature`: keyless (an identity and its
/// OIDC issuer) or a PEM public key. Part of the manifest, hence of its digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(from = "SignatureFields")]
pub struct PluginSignature {
    identity: Option<String>,
    issuer: Option<String>,
    public_key: Option<String>,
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

wire_enum! {
    /// The form a signature is declared in, which decides what `cosign verify` is asked.
    pub enum SignatureForm {
        Keyless => "keyless",
        Key => "key",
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
    pub(crate) fn digest_fields(&self) -> [Option<&str>; 4] {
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const IMAGE: &str = "registry.acme.internal/sec/acme-lint@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    /// `PluginManifestTest.manifest()`.
    fn fields() -> ManifestFields {
        ManifestFields {
            id: Some("acme-lint".into()),
            name: Some("ACME house rules".into()),
            image: Some(IMAGE.into()),
            languages: Some(vec![Language::Java, Language::Kotlin]),
            arguments: Some(vec!["--sarif".into(), "{output}".into(), "{source}".into()]),
            output: Some("results.sarif".into()),
            exit_codes: Some(vec![0]),
            network: Some(false),
            network_justification: None,
            timeout_seconds: Some(600),
            signature: None,
            schema_version: None,
        }
    }

    fn manifest() -> PluginManifest {
        PluginManifest::from(fields())
    }

    fn with(change: impl FnOnce(&mut ManifestFields)) -> PluginManifest {
        let mut fields = fields();
        change(&mut fields);
        PluginManifest::from(fields)
    }

    #[test]
    fn the_previous_agents_digest_is_kept() {
        // Pinned by PluginManifestTest.versionOutOfTheDigestForMajorOne: what the 0.11 agent computes.
        let before = "fcead9bd3036bf22242a315233a9b9328e4021d583110dafc55d46b9c1968010";
        assert_eq!(manifest().digest().as_str(), before);
        assert_eq!(
            with(|f| f.schema_version = Some("1.4".into()))
                .digest()
                .as_str(),
            before
        );
        assert_ne!(
            with(|f| f.schema_version = Some("2.0".into()))
                .digest()
                .as_str(),
            before
        );
        assert_ne!(
            with(|f| f.schema_version = Some("1.0.1".into()))
                .digest()
                .as_str(),
            before
        );
    }

    #[test]
    fn the_digest_moves_with_anything_an_executor_would_do_differently() {
        let base = manifest().digest();
        assert_eq!(
            with(|f| f.languages = Some(vec![Language::Kotlin, Language::Java])).digest(),
            base,
            "a set is a set"
        );
        let changed = [
            with(|f| f.image = Some(IMAGE.replace('a', "b"))),
            with(|f| f.arguments = Some(vec!["--sarif".into(), "{output}".into()])),
            with(|f| {
                f.arguments = Some(vec!["--sarif {output}".into(), "{source}".into()]);
            }),
            with(|f| f.network = Some(true)),
            with(|f| {
                f.network = Some(true);
                f.network_justification =
                    Some("reaches the internal Maven mirror to resolve types".into());
            }),
            with(|f| f.timeout_seconds = None),
            with(|f| f.exit_codes = Some(vec![0, 1])),
        ];
        for other in changed {
            assert_ne!(other.digest(), base, "{other:?}");
        }
    }

    #[test]
    fn absent_parts_take_the_closed_defaults() {
        let bare = PluginManifest::from(ManifestFields {
            id: Some("x1".into()),
            name: Some("X".into()),
            image: Some(IMAGE.into()),
            languages: Some(vec![Language::Go]),
            network_justification: Some(" ".into()),
            ..ManifestFields::default()
        });
        assert_eq!(bare.exit_codes(), &BTreeSet::from([0]));
        assert_eq!(bare.output(), DEFAULT_OUTPUT);
        assert!(bare.arguments().is_empty());
        assert_eq!(bare.network_justification(), None);
        assert_eq!(bare.schema_version(), UNVERSIONED);
    }

    #[test]
    fn the_json_form_is_jacksons_and_reads_back_to_the_same_digest() {
        let written = serde_json::to_value(manifest()).unwrap();
        assert_eq!(
            written,
            json!({"id": "acme-lint", "name": "ACME house rules", "image": IMAGE,
                   "languages": ["java", "kotlin"], "arguments": ["--sarif", "{output}", "{source}"],
                   "output": "results.sarif", "exit_codes": [0], "network": false,
                   "network_justification": null, "timeout_seconds": 600, "signature": null,
                   "schema_version": "1.0"})
        );
        let text = written.to_string();
        assert!(!text.contains("\"digest\""));
        assert_eq!(
            PluginManifest::read(&text).unwrap().digest(),
            manifest().digest()
        );
    }

    #[test]
    fn a_manifest_written_before_the_version_existed_reads_as_one_point_zero() {
        let mut old = serde_json::to_value(manifest()).unwrap();
        old.as_object_mut().unwrap().remove("schema_version");
        let read: PluginManifest = serde_json::from_value(old).unwrap();
        assert_eq!(read.schema_version(), "1.0");
        assert_eq!(read, manifest());
    }

    #[test]
    fn absent_and_null_are_alike_and_unknown_fields_are_ignored() {
        let read = PluginManifest::read(
            r#"{"id":"x1","languages":[" GO "],"network":null,"exit_codes":null,"digest":"ignored","later":1}"#,
        )
        .unwrap();
        assert_eq!(read.languages(), &BTreeSet::from([Language::Go]));
        assert!(!read.network());
        assert_eq!(read.exit_codes(), &BTreeSet::from([0]));
    }

    #[test]
    fn an_unknown_language_or_a_mistyped_field_is_unreadable() {
        for stored in [
            r#"{"languages":["cobol"]}"#,
            r#"{"exit_codes":["zero"]}"#,
            r#"{"timeout_seconds":3000000000}"#,
            "not json",
        ] {
            assert!(PluginManifest::read(stored).is_err(), "{stored}");
        }
    }

    #[test]
    fn a_manifest_is_served_only_under_the_digest_it_hashes_to() {
        let stored = serde_json::to_string(&manifest()).unwrap();
        let digest = manifest().digest();
        assert_eq!(
            PluginManifest::named_by(&stored, digest.as_str()).unwrap(),
            Some(manifest())
        );
        let edited = stored.replace("--sarif", "--everything");
        assert_eq!(
            PluginManifest::named_by(&edited, digest.as_str()).unwrap(),
            None
        );
        assert_eq!(
            PluginManifest::named_by(&stored, &digest.as_str().to_uppercase()).unwrap(),
            None,
            "the digest is compared exactly, whatever the database's collation matched"
        );
    }

    #[test]
    fn versions_are_read_as_javas_pattern_reads_them() {
        for (version, read) in [
            ("1.0", Some(1)),
            ("1.9999", Some(1)),
            ("0.0", Some(0)),
            ("10.0", Some(10)),
            ("2.0", Some(2)),
            ("1", None),
            ("v1.0", None),
            ("1.0.0", None),
            ("01.0", None),
            ("1.x", None),
            ("1 .0", None),
            ("1.10000", None),
            ("+1.0", None),
            ("\u{0661}.0", None),
        ] {
            assert_eq!(major(version), read, "{version}");
        }
    }

    #[test]
    fn a_signature_is_normalized_as_java_normalizes_it() {
        let key = PluginSignature::from(SignatureFields {
            public_key: Some("\r\nA\r\nB\r\r".into()),
            ..SignatureFields::default()
        });
        assert_eq!(key.public_key(), Some("A\nB\n"));
        assert_eq!(key.form(), SignatureForm::Key);
        let empty = PluginSignature::from(SignatureFields {
            identity: Some(" ".into()),
            ..SignatureFields::default()
        });
        assert_eq!(empty.form(), SignatureForm::Keyless);
        assert_eq!(
            serde_json::to_value(&empty).unwrap(),
            json!({"identity": null, "issuer": null, "public_key": null})
        );
    }
}
