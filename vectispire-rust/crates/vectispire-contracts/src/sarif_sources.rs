//! The wire side of the domain's `sarif_sources`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::sarif_sources`.

use crate::imports::source::SourceKind;
use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;

/// `POST /api/v1/sarif-sources`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", schemars(rename = "SarifSourceDeclarationRequest"))]
pub struct DeclarationRequest {
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub api_key_id: Option<uuid::Uuid>,
    #[serde(default)]
    pub project_id: Option<i64>,
    #[serde(default)]
    pub repository_id: Option<i64>,
    #[serde(default)]
    pub tools: Option<Vec<Option<String>>>,
    /// Absent: `sarif` alone, what every source was before kinds existed.
    #[serde(default)]
    pub kinds: Option<Vec<Option<String>>>,
}

/// `PUT /api/v1/sarif-sources/{id}/enabled`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "SarifSourceEnabledRequest"))]
pub struct EnabledRequest {
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// A declared source on the screen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SarifSourceView {
    pub id: i64,
    pub slug: String,
    pub name: String,
    pub api_key_id: uuid::Uuid,
    /// The bound key's name — what lets a governance reader who may not open the key list tell which
    /// pipeline delivers; `None` once the key is revoked, which leaves the source importing nothing.
    pub api_key_name: Option<String>,
    pub project_id: Option<i64>,
    pub repository_id: Option<i64>,
    /// Lowercased; empty for a source that delivers no SARIF.
    pub tools: Vec<String>,
    pub kinds: Vec<SourceKind>,
    pub enabled: bool,
    pub created_at: Instant,
    pub created_by: String,
}
