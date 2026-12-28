//! The wire side of the domain's `plugins::registry`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::plugins::registry`.

use super::PluginManifest;
use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;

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

pub const MAX_ID: usize = 40;

/// A manifest refused, meant to be shown to the governor as it is: 400.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct InvalidPlugin(pub String);

pub fn refuse<T>(message: impl Into<String>) -> Result<T, InvalidPlugin> {
    Err(InvalidPlugin(message.into()))
}

/// `String.length()`.
pub fn units(value: &str) -> usize {
    value.encode_utf16().count()
}

/// `Character.isISOControl`.
pub const fn is_iso_control(c: char) -> bool {
    matches!(c, '\u{0}'..='\u{1F}' | '\u{7F}'..='\u{9F}')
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
