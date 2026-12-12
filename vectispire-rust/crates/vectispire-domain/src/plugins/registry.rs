//! The plugin registry's rules — Java's `PluginManifest.validated`, `ImageDigest.parse`, `ManifestRules`,
//! `PluginSignature.validated` and `PluginService`'s waiver, views and audit sentences.
//!
//! **What may be registered** is decided here, once, for the scanner plugins and the report plugins
//! alike (`ManifestRules` is shared as code in Java too: a second copy of the argument rule would be the
//! one that drifted, and a separator smuggled into one digest). Lengths are counted as Java counts them,
//! in UTF-16 units; a control character is `Character.isISOControl`'s.

use super::{PluginManifest, PluginSignature, SignatureForm, signer_key};
use crate::rules::Language;
use serde::{Deserialize, Serialize};
use vectispire_kernel::digest::sha256_hex;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::text::{is_java_whitespace, java_strip};

pub const MAX_ID: usize = 40;
pub const MAX_NAME: usize = 100;
pub const MAX_ARGUMENTS: usize = 32;
pub const MAX_ARGUMENT: usize = 4_096;
const MAX_EXIT_CODES: usize = 8;
const MIN_JUSTIFICATION: usize = 20;
const MAX_JUSTIFICATION: usize = 500;
const MIN_TIMEOUT_SECONDS: i32 = 10;
/// The scanner limits' timeout: a plugin may ask for less, never for more.
pub const MAX_TIMEOUT_SECONDS: i32 = 900;
const MAX_IDENTITY: usize = 500;
const MAX_KEY: usize = 8_192;
/// The newest manifest format this build reads and may register.
pub const SCHEMA_VERSION: &str = "1.0";
/// Where a scanner plugin writes its output.
pub const OUTPUT: &str = "/repo/output";

/// A manifest refused, meant to be shown to the governor as it is: 400.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct InvalidPlugin(pub String);

fn refuse<T>(message: impl Into<String>) -> Result<T, InvalidPlugin> {
    Err(InvalidPlugin(message.into()))
}

/// `String.length()`.
fn units(value: &str) -> usize {
    value.encode_utf16().count()
}

/// `Character.isISOControl`.
const fn is_iso_control(c: char) -> bool {
    matches!(c, '\u{0}'..='\u{1F}' | '\u{7F}'..='\u{9F}')
}

#[must_use]
pub fn has_control(value: &str) -> bool {
    value.chars().any(is_iso_control)
}

/// `ManifestRules.requireId`: lowercase letters, digits and inner hyphens, 2 to 40 characters.
///
/// # Errors
/// [`InvalidPlugin`], the sentence ending with `why`.
pub fn require_id(id: Option<&str>, why: &str) -> Result<(), InvalidPlugin> {
    let Some(id) = id.filter(|id| (2..=MAX_ID).contains(&units(id))) else {
        return refuse(format!("A plugin id is 2 to {MAX_ID} characters."));
    };
    let last = id.len() - 1;
    let well_formed = id.bytes().enumerate().all(|(i, b)| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || (b == b'-' && i != 0 && i != last)
    });
    if well_formed {
        Ok(())
    } else {
        refuse(format!(
            "A plugin id is lowercase letters, digits and inner hyphens: {why}"
        ))
    }
}

/// `ManifestRules.requireArguments`: argv entries, no shell; a newline or a tab is ordinary, every other
/// control character refused — the digest's list separator among them.
///
/// # Errors
/// [`InvalidPlugin`] naming the bound broken.
pub fn require_arguments(arguments: &[String]) -> Result<(), InvalidPlugin> {
    if arguments.len() > MAX_ARGUMENTS {
        return refuse(format!("A plugin takes at most {MAX_ARGUMENTS} arguments."));
    }
    if arguments.iter().any(|argument| {
        units(argument) > MAX_ARGUMENT
            || argument
                .chars()
                .any(|c| c != '\n' && c != '\t' && is_iso_control(c))
    }) {
        return refuse(format!(
            "Each argument is a string of at most {MAX_ARGUMENT} characters with no control character but a newline or a tab."
        ));
    }
    Ok(())
}

/// `ManifestRules.requireOutputName`: a bare file name in `directory`.
///
/// # Errors
/// [`InvalidPlugin`] naming the rule.
pub fn require_output_name(output: &str, directory: &str) -> Result<(), InvalidPlugin> {
    if units(output) > MAX_NAME || output.starts_with('.') {
        return refuse(format!(
            "The output is a file name of at most {MAX_NAME} characters, not starting with a dot."
        ));
    }
    if !output
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return refuse(format!(
            "The output is a file name in {directory} — letters, digits, dots, hyphens and underscores, no directory."
        ));
    }
    Ok(())
}

/// `ManifestRules.requireText`: required, bounded, free of control characters.
///
/// # Errors
/// [`InvalidPlugin`] naming `what`.
pub fn require_text(value: Option<&str>, max: usize, what: &str) -> Result<(), InvalidPlugin> {
    let Some(value) = value.filter(|v| !v.is_empty()) else {
        return refuse(format!("{what} is required."));
    };
    if units(value) > max || has_control(value) {
        return refuse(format!(
            "{what} is at most {max} characters, with no control character."
        ));
    }
    Ok(())
}

/// `ImageDigest.parse`: `repository@sha256:<64 lowercase hex>` and nothing else — no tag, not even
/// beside the digest.
///
/// # Errors
/// [`InvalidPlugin`] naming what is wrong with the reference.
pub fn require_image(reference: Option<&str>) -> Result<(), InvalidPlugin> {
    let Some(reference) = reference.filter(|r| !java_strip(r).is_empty()) else {
        return refuse("A plugin's image is required, pinned by digest: repository@sha256:….");
    };
    let at = reference.find('@');
    if at.is_none_or(|at| at == 0 || Some(at) != reference.rfind('@')) {
        return refuse(format!(
            "A plugin's image is pinned by digest — repository@sha256:… — never by a tag, which moves: \"{reference}\"."
        ));
    }
    let (repository, digest) = reference.split_at(at.unwrap_or_default());
    let digest = &digest[1..];
    let hex = digest.strip_prefix("sha256:");
    if !hex
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
    {
        return refuse("The image digest is sha256: and 64 lowercase hexadecimal digits.");
    }
    if units(repository) > 255 {
        return refuse("The image repository is at most 255 characters.");
    }
    let last_segment = repository
        .rfind('/')
        .map_or(repository, |slash| &repository[slash + 1..]);
    if last_segment.contains(':') {
        return refuse("The image names a tag beside its digest; the digest alone says what runs.");
    }
    if !repository.bytes().all(|b| {
        b.is_ascii_lowercase()
            || b.is_ascii_digit()
            || matches!(b, b'.' | b'-' | b'_' | b'/' | b':')
    }) {
        return refuse("The image repository is lowercase letters, digits and . - _ / : only.");
    }
    if repository.starts_with('/') || repository.ends_with('/') || repository.contains("//") {
        return refuse("The image repository has an empty path segment.");
    }
    Ok(())
}

impl PluginSignature {
    /// `PluginSignature.validated`: keyless — an identity and its OIDC issuer — or a public key, not
    /// both and not neither.
    ///
    /// # Errors
    /// [`InvalidPlugin`], the first thing wrong.
    pub fn validated(&self) -> Result<(), InvalidPlugin> {
        let keyless = self.identity.is_some() || self.issuer.is_some();
        if keyless == self.public_key.is_some() {
            return refuse(
                "A plugin's signature is declared either keyless — an identity and its OIDC issuer — or by a public key, not both and not neither.",
            );
        }
        if let Some(key) = &self.public_key {
            return require_key(key);
        }
        let (Some(identity), Some(issuer)) = (&self.identity, &self.issuer) else {
            return refuse(
                "A keyless signature names both the certificate's identity and the OIDC issuer that vouched for it: either alone admits anybody the other one does.",
            );
        };
        require_exact(identity, "The signer's identity")?;
        require_exact(issuer, "The signer's OIDC issuer")?;
        if !issuer.starts_with("https://") {
            return refuse(
                "The signer's OIDC issuer is an https URL, such as https://token.actions.githubusercontent.com.",
            );
        }
        Ok(())
    }

    /// Who the image must be signed by, as the audit reads it — a key by its fingerprint, not its PEM.
    #[must_use]
    pub fn audit_words(&self) -> String {
        match self.form() {
            SignatureForm::Keyless => format!(
                "signed keyless by {} via {}",
                self.identity.as_deref().unwrap_or("null"),
                self.issuer.as_deref().unwrap_or("null")
            ),
            SignatureForm::Key => format!(
                "signed by key sha256:{}",
                short_digest(Some(&sha256_hex(
                    self.public_key.as_deref().unwrap_or_default()
                )))
            ),
        }
    }
}

/// No whitespace, no control character: each value is one `--flag=value` handed to cosign.
fn require_exact(value: &str, what: &str) -> Result<(), InvalidPlugin> {
    if units(value) > MAX_IDENTITY {
        return refuse(format!("{what} is at most {MAX_IDENTITY} characters."));
    }
    if value
        .chars()
        .any(|c| is_java_whitespace(c) || is_iso_control(c))
    {
        return refuse(format!(
            "{what} is matched exactly, and carries no space or control character."
        ));
    }
    Ok(())
}

fn require_key(pem: &str) -> Result<(), InvalidPlugin> {
    if units(pem) > MAX_KEY {
        return refuse(format!(
            "The signer's public key is at most {MAX_KEY} characters of PEM."
        ));
    }
    if pem.chars().any(|c| c != '\n' && is_iso_control(c)) {
        return refuse(
            "The signer's public key is PEM text, with no control character but newlines.",
        );
    }
    signer_key::require_key(pem).map_err(|refusal| InvalidPlugin(refusal.to_string()))
}

/// `MAJOR.MINOR`'s two numbers, or the refusal Java's `parsed` throws.
fn version(version: &str) -> Result<(u32, u32), InvalidPlugin> {
    let number = |part: &str| {
        (part == "0"
            || (part.len() <= 4
                && part.bytes().all(|b| b.is_ascii_digit())
                && !part.starts_with('0')))
        .then(|| part.parse::<u32>().ok())
        .flatten()
    };
    version
        .split_once('.')
        .and_then(|(major, minor)| Some((number(major)?, number(minor)?)))
        .ok_or_else(|| {
            InvalidPlugin(format!(
                "A manifest's schema_version is MAJOR.MINOR, such as {SCHEMA_VERSION}, or absent for {}.",
                super::UNVERSIONED
            ))
        })
}

/// `Language.wireNames()` as `List.toString` writes it.
fn language_list() -> String {
    format!(
        "[{}]",
        Language::ALL
            .iter()
            .map(|l| l.wire_name())
            .collect::<Vec<_>>()
            .join(", ")
    )
}

impl PluginManifest {
    /// `validated()` then the version's minor: what a governor may register. A field of a newer minor
    /// would be dropped unread here, and the manifest stored without it.
    ///
    /// # Errors
    /// [`InvalidPlugin`], the first thing wrong, in Java's order.
    pub fn validated_for_registration(&self) -> Result<(), InvalidPlugin> {
        let (_, minor) = self.validated_version()?;
        let (_, known_minor) = version(SCHEMA_VERSION)?;
        if minor > known_minor {
            return refuse(format!(
                "The manifest is schema_version {}; this Vectispire knows {SCHEMA_VERSION} and would drop what a later version added. Register it on a release that knows it, or state {SCHEMA_VERSION}.",
                self.schema_version
            ));
        }
        Ok(())
    }

    /// Java's `validated()`: every field's rule, in Java's order — what an executor checks of a manifest
    /// it fetched before running it. A field of a newer minor is not refused here: once set, it is in
    /// the digest the executor verified.
    ///
    /// # Errors
    /// [`InvalidPlugin`], the first thing wrong.
    pub fn validated(&self) -> Result<(), InvalidPlugin> {
        self.validated_version().map(|_| ())
    }

    fn validated_version(&self) -> Result<(u32, u32), InvalidPlugin> {
        let (major, minor) = version(&self.schema_version)?;
        if major != super::SCHEMA_MAJOR {
            return refuse(format!(
                "The manifest is schema_version {}; this Vectispire reads major {} only, and a manifest of another major may mean something else by the same field.",
                self.schema_version,
                super::SCHEMA_MAJOR
            ));
        }
        require_id(
            self.id.as_deref(),
            "it enters every issue's fingerprint and is never renamed.",
        )?;
        require_text(self.name.as_deref(), MAX_NAME, "The plugin's name")?;
        require_image(self.image.as_deref())?;
        if self.languages.is_empty() {
            return refuse(format!(
                "A plugin declares the languages it reads, from {}: it runs only on a repository where one of them is present.",
                language_list()
            ));
        }
        require_arguments(&self.arguments)?;
        require_output_name(&self.output, OUTPUT)?;
        if self.exit_codes.len() > MAX_EXIT_CODES {
            return refuse(format!(
                "A plugin declares at most {MAX_EXIT_CODES} exit codes."
            ));
        }
        if self.exit_codes.iter().any(|code| !(0..=255).contains(code)) {
            return refuse("An exit code is between 0 and 255.");
        }
        match (self.network, &self.network_justification) {
            (true, justification)
                if justification.as_deref().is_none_or(|j| {
                    !(MIN_JUSTIFICATION..=MAX_JUSTIFICATION).contains(&units(j)) || has_control(j)
                }) =>
            {
                return refuse(format!(
                    "A plugin that needs the network says why, in {MIN_JUSTIFICATION} to {MAX_JUSTIFICATION} characters: every plugin runs with the network cut, and an exception is a decision somebody has to be able to read."
                ));
            }
            (false, Some(_)) => {
                return refuse(
                    "A justification is given for a network the plugin does not ask for.",
                );
            }
            _ => {}
        }
        if self
            .timeout_seconds
            .is_some_and(|t| !(MIN_TIMEOUT_SECONDS..=MAX_TIMEOUT_SECONDS).contains(&t))
        {
            return refuse(format!(
                "The timeout is between {MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS} seconds: a plugin may ask for less time than a scanner, never more."
            ));
        }
        if let Some(signature) = &self.signature {
            signature.validated()?;
        }
        Ok((major, minor))
    }

    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// What the audit entry says of a manifest — the digest first: the column holds 255 characters, and
    /// whatever a long justification pushes past them, the digest finds the whole manifest again.
    #[must_use]
    pub fn audit_summary(&self) -> String {
        let languages: Vec<&str> = self.languages.iter().map(|l| l.wire_name()).collect();
        let network = if self.network {
            format!(
                ", network justified as: {}",
                self.network_justification.as_deref().unwrap_or("null")
            )
        } else {
            String::new()
        };
        let signer = self.signature.as_ref().map_or_else(
            || "no signer declared (refused where a signer is required, unless waived)".to_owned(),
            PluginSignature::audit_words,
        );
        format!(
            "manifest {}, network {}, image {}, languages {}{network}, {signer}.",
            short_digest(Some(self.digest().as_str())),
            if self.network { "OPEN" } else { "none" },
            self.image.as_deref().unwrap_or("null"),
            languages.join(",")
        )
    }
}

/// The first twelve characters of a digest, or `none`.
#[must_use]
pub fn short_digest(digest: Option<&str>) -> String {
    digest.map_or_else(|| "none".to_owned(), |d| d.chars().take(12).collect())
}

/// The governor's waiver of the signature requirement, in writing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct UnsignedWaiver {
    pub justification: String,
    pub waived_by: Option<String>,
    pub waived_at: Option<Instant>,
}

/// A registered plugin as the screen reads it: the manifest it runs — the very document a governor
/// registers and an agent receives, in that document's own spelling — and the registry's facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct PluginView {
    pub id: String,
    pub name: String,
    /// `None` only for a row whose manifest is gone — never written so.
    pub manifest: Option<PluginManifest>,
    pub manifest_digest: String,
    pub enabled: bool,
    pub created_at: Instant,
    pub created_by: String,
    pub updated_at: Instant,
    pub updated_by: String,
    pub unsigned_waiver: Option<UnsignedWaiver>,
}

/// A plugin switched on for a project, and the project as a screen names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct PluginActivationView {
    pub id: i64,
    pub plugin_id: String,
    pub project_id: i64,
    /// `None` only when the project row could not be read — its deletion racing this read.
    pub project_name: Option<String>,
    pub solution_id: Option<i64>,
    pub solution_name: Option<String>,
    pub activated_at: Instant,
    pub activated_by: String,
}

/// `PUT /api/v1/plugins/{id}/enabled`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "PluginEnabledRequest"))]
pub struct EnabledRequest {
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// `PUT /api/v1/plugins/{id}/unsigned-waiver`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WaiverRequest {
    #[serde(default)]
    pub justification: Option<String>,
}

/// A justification as Java bounds one — `String.strip`ped, 20 to 500 characters, text with no control
/// character but newlines; `None` when it is out of bounds, `Some(Err)` for a control character.
#[must_use]
pub fn bounded_justification(raw: Option<&str>) -> Option<Result<String, ()>> {
    let reason = java_strip(raw.unwrap_or_default());
    if !(MIN_JUSTIFICATION..=MAX_JUSTIFICATION).contains(&units(reason)) {
        return None;
    }
    Some(if reason.chars().any(|c| c != '\n' && is_iso_control(c)) {
        Err(())
    } else {
        Ok(reason.to_owned())
    })
}

/// A waiver's justification (`PluginService.requireJustification`).
///
/// # Errors
/// [`InvalidPlugin`] in Java's words.
pub fn waiver_justification(raw: Option<&str>) -> Result<String, InvalidPlugin> {
    match bounded_justification(raw) {
        None => refuse(format!(
            "Running a plugin unsigned needs its justification, written: {MIN_JUSTIFICATION} to {MAX_JUSTIFICATION} characters saying why its image cannot be signed, and by when it will be."
        )),
        Some(Err(())) => {
            refuse("A waiver's justification is text, with no control character but newlines.")
        }
        Some(Ok(reason)) => Ok(reason),
    }
}

/// Why `PluginService` refuses a gesture on the registry's state.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistryRefusal {
    /// 409: ids are never reused, since an id names every issue the plugin ever opened.
    #[error(
        "A plugin with id \"{0}\" is already registered; an id is never reused, since it names every issue the plugin ever opened."
    )]
    Taken(String),
    /// 400.
    #[error(
        "The manifest's id \"{manifest}\" is not the plugin's \"{path}\": an id is never changed, since it names every issue the plugin ever opened."
    )]
    IdChanged { manifest: String, path: String },
    /// 404.
    #[error("No plugin \"{0}\" is registered.")]
    Unknown(String),
    /// 404.
    #[error("Plugin \"{0}\" has no signature waiver.")]
    NoWaiver(String),
}

#[cfg(test)]
mod tests {
    use super::super::{ManifestFields, SignatureFields};
    use super::*;

    const IMAGE: &str = "registry.acme.internal/sec/acme-lint@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn fields() -> ManifestFields {
        ManifestFields {
            id: Some("acme-lint".into()),
            name: Some("ACME house rules".into()),
            image: Some(IMAGE.into()),
            languages: Some(vec![Language::Java, Language::Kotlin]),
            arguments: Some(vec!["--sarif".into(), "{output}".into()]),
            output: Some("results.sarif".into()),
            exit_codes: Some(vec![0, 1]),
            network: Some(false),
            network_justification: None,
            timeout_seconds: Some(600),
            signature: Some(SignatureFields {
                identity: Some(
                    "https://github.com/acme/lint/.github/workflows/release.yml@refs/tags/v1"
                        .into(),
                ),
                issuer: Some("https://token.actions.githubusercontent.com".into()),
                public_key: None,
            }),
            schema_version: None,
        }
    }

    fn refusal(change: impl FnOnce(&mut ManifestFields)) -> String {
        let mut fields = fields();
        change(&mut fields);
        PluginManifest::from(fields)
            .validated_for_registration()
            .err()
            .map(|e| e.0)
            .unwrap_or_default()
    }

    #[test]
    fn a_sound_manifest_is_registered() {
        assert_eq!(
            PluginManifest::from(fields()).validated_for_registration(),
            Ok(())
        );
    }

    #[test]
    fn every_rule_refuses_in_javas_words_and_order() {
        assert_eq!(
            refusal(|f| f.schema_version = Some("2.0".into())),
            "The manifest is schema_version 2.0; this Vectispire reads major 1 only, and a manifest of another major may mean something else by the same field."
        );
        assert_eq!(
            refusal(|f| f.schema_version = Some("1.01".into())),
            "A manifest's schema_version is MAJOR.MINOR, such as 1.0, or absent for 1.0."
        );
        assert!(
            refusal(|f| f.schema_version = Some("1.1".into()))
                .starts_with("The manifest is schema_version 1.1; this Vectispire knows 1.0")
        );
        assert_eq!(
            refusal(|f| f.id = Some("a".into())),
            "A plugin id is 2 to 40 characters."
        );
        assert_eq!(
            refusal(|f| f.id = Some("-lint".into())),
            "A plugin id is lowercase letters, digits and inner hyphens: it enters every issue's fingerprint and is never renamed."
        );
        assert_eq!(
            refusal(|f| f.name = Some(" ".into())),
            "The plugin's name is required."
        );
        assert_eq!(
            refusal(|f| f.image = Some("acme/lint:4.2".into())),
            "A plugin's image is pinned by digest — repository@sha256:… — never by a tag, which moves: \"acme/lint:4.2\"."
        );
        assert_eq!(
            refusal(|f| f.image =
                Some(IMAGE.replace("internal/sec/acme-lint", "internal/sec/acme-lint:4.2"))),
            "The image names a tag beside its digest; the digest alone says what runs."
        );
        assert_eq!(
            refusal(|f| f.image = Some("Acme/lint@sha256:".to_owned() + &"a".repeat(64))),
            "The image repository is lowercase letters, digits and . - _ / : only."
        );
        assert_eq!(
            refusal(|f| f.image = Some("acme/lint@sha256:ABC".into())),
            "The image digest is sha256: and 64 lowercase hexadecimal digits."
        );
        assert!(
            refusal(|f| f.languages = None)
                .starts_with("A plugin declares the languages it reads, from [apex, bash,")
        );
        assert_eq!(
            refusal(|f| f.arguments = Some(vec!["a\u{1f}b".into()])),
            "Each argument is a string of at most 4096 characters with no control character but a newline or a tab."
        );
        assert_eq!(
            refusal(|f| f.arguments = Some(vec!["sh -c\n\tx".into()])),
            ""
        );
        assert_eq!(
            refusal(|f| f.output = Some("../x".into())),
            "The output is a file name of at most 100 characters, not starting with a dot."
        );
        assert_eq!(
            refusal(|f| f.output = Some("out/x".into())),
            "The output is a file name in /repo/output — letters, digits, dots, hyphens and underscores, no directory."
        );
        assert_eq!(
            refusal(|f| f.exit_codes = Some(vec![256])),
            "An exit code is between 0 and 255."
        );
        assert_eq!(
            refusal(|f| f.exit_codes = Some((0..9).collect())),
            "A plugin declares at most 8 exit codes."
        );
        assert!(
            refusal(|f| f.network = Some(true))
                .starts_with("A plugin that needs the network says why")
        );
        assert_eq!(
            refusal(|f| f.network_justification = Some("we need it for the licence server".into())),
            "A justification is given for a network the plugin does not ask for."
        );
        assert_eq!(
            refusal(|f| {
                f.network = Some(true);
                f.network_justification = Some("fetches the vendor's advisory feed".into());
            }),
            ""
        );
        assert!(
            refusal(|f| f.timeout_seconds = Some(901))
                .starts_with("The timeout is between 10 and 900 seconds")
        );
        assert_eq!(
            refusal(|f| f.signature = Some(SignatureFields {
                identity: None,
                issuer: Some("https://x".into()),
                public_key: None
            })),
            "A keyless signature names both the certificate's identity and the OIDC issuer that vouched for it: either alone admits anybody the other one does."
        );
        assert_eq!(
            refusal(|f| f.signature = Some(SignatureFields {
                identity: Some("me@x".into()),
                issuer: Some("http://x".into()),
                public_key: None
            })),
            "The signer's OIDC issuer is an https URL, such as https://token.actions.githubusercontent.com."
        );
        assert_eq!(
            refusal(|f| f.signature = Some(SignatureFields {
                identity: Some("a b".into()),
                issuer: Some("https://x".into()),
                public_key: None
            })),
            "The signer's identity is matched exactly, and carries no space or control character."
        );
        assert_eq!(
            refusal(|f| f.signature = Some(SignatureFields {
                identity: Some("a".into()),
                issuer: None,
                public_key: Some("k".into())
            })),
            "A plugin's signature is declared either keyless — an identity and its OIDC issuer — or by a public key, not both and not neither."
        );
        assert_eq!(
            refusal(|f| f.signature = Some(SignatureFields {
                identity: None,
                issuer: None,
                public_key: Some("k".into())
            })),
            "The signer's public key is one PEM block, BEGIN PUBLIC KEY — as `cosign generate-key-pair` writes cosign.pub."
        );
    }

    #[test]
    fn the_audit_names_a_key_by_its_fingerprint_and_a_waiver_needs_a_sentence() {
        let summary = PluginManifest::from(fields()).audit_summary();
        assert!(summary.starts_with("manifest "), "{summary}");
        assert!(summary.ends_with(", network none, image registry.acme.internal/sec/acme-lint@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, languages java,kotlin, signed keyless by https://github.com/acme/lint/.github/workflows/release.yml@refs/tags/v1 via https://token.actions.githubusercontent.com."), "{summary}");
        assert!(waiver_justification(Some("too short")).is_err());
        assert_eq!(
            waiver_justification(Some("  the vendor signs next quarter, see SEC-12  ")),
            Ok("the vendor signs next quarter, see SEC-12".to_owned())
        );
        assert_eq!(
            waiver_justification(Some("the vendor signs\u{7}next quarter, SEC-12"))
                .map_err(|e| e.0),
            Err(
                "A waiver's justification is text, with no control character but newlines."
                    .to_owned()
            )
        );
    }
}
