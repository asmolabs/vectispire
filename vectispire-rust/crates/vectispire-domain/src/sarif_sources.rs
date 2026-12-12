//! Declaring the internal sources of SARIF, coverage, test reports and build SBOMs — Java's
//! `SarifSourceService`, `SourceKind.parseAll` and `SarifSourceView`; the request is the screen's own
//! (camelCase).
//!
//! **The platform governor's**: a declaration is the platform saying "this producer is inside the
//! organisation, and may deposit for this project" — nothing in a SARIF file can prove where it was made.
//! It binds **one integration key** (which names the source: one key, one source), **one scope** (a
//! project or a repository, never the estate) and **the tools** it may deliver.
//!
//! **The slug is a data contract**: it enters every imported issue's tool key, so it is never renamed —
//! a slug declared again continues the same backlog, which is how a source's key is rotated.

use crate::imports::sarif::MAX_TOOL_NAME;
use crate::imports::source::{SourceKind, SourceScope};
use crate::imports::{has_iso_control, utf16_len};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use vectispire_kernel::ids::RepositoryId;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::text::{java_strip, java_trim};

pub const MAX_SLUG: usize = 40;
pub const MAX_NAME: usize = 100;
pub const MAX_TOOLS: usize = 20;

/// A declaration refused for what it says: 400, its sentence the detail.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SourceInputError {
    #[error(
        "A source's slug is 2 to {MAX_SLUG} lowercase letters, digits and inner hyphens: it names every issue the source imports, and is never renamed."
    )]
    Slug,
    #[error("The source's name is required.")]
    NameRequired,
    #[error("The source's name is longer than {MAX_NAME} characters.")]
    NameTooLong,
    #[error("A source delivers at least one kind of report.")]
    NoKind,
    #[error("A source delivers sarif, coverage, test_report, sbom; \"{0}\" is none of them.")]
    UnknownKind(String),
    #[error(
        "Tools are the SARIF tools a source delivers; a source that delivers no SARIF declares none."
    )]
    ToolsWithoutSarif,
    #[error("A source declares the tools it delivers — each run's tool.driver.name.")]
    NoTools,
    #[error("A source declares at most {MAX_TOOLS} tools.")]
    TooManyTools,
    #[error(
        "A tool name is 1 to {MAX_TOOL_NAME} characters, with no comma and no control character."
    )]
    ToolName,
    #[error(
        "A source delivers for exactly one project or one repository — never the whole estate, and not both."
    )]
    Scope,
    #[error("A source names the integration key it uploads with.")]
    NoKey,
    #[error("Say whether the source is enabled.")]
    EnabledMissing,
}

/// The key a declaration names, refused for what it is: 400.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyRefusal {
    #[error("No API key {0}.")]
    Unknown(uuid::Uuid),
    #[error(
        "The key \"{name}\" does not hold the {} scope a {} source uploads with; issue one that does.",
        kind.scope_name(), kind.wire_name()
    )]
    MissingScope { name: String, kind: SourceKind },
    #[error(
        "The key \"{0}\" acts for no active account; a source uploads with an integration key issued by an account."
    )]
    NoAccount(String),
    #[error("The key \"{0}\" has expired.")]
    Expired(String),
}

impl SourceKind {
    /// The scope a key must hold for a source to be declared with this kind: `sarif_import` for SARIF,
    /// which opens and resolves issues, `report_import` for what records a figure or a component.
    #[must_use]
    pub const fn scope(self) -> crate::api_key::ApiKeyScope {
        match self {
            Self::Sarif => crate::api_key::ApiKeyScope::SarifImport,
            Self::Coverage | Self::TestReport | Self::Sbom => {
                crate::api_key::ApiKeyScope::ReportImport
            }
        }
    }

    const fn scope_name(self) -> &'static str {
        self.scope().wire_name()
    }
}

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

/// A declaration, every member read; the key, the project and the repository are still to be found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declaration {
    pub slug: String,
    pub name: String,
    pub kinds: BTreeSet<SourceKind>,
    pub tools: Vec<String>,
    /// A project or a repository — never [`SourceScope::Nowhere`].
    pub scope: SourceScope,
    pub api_key_id: uuid::Uuid,
}

impl Declaration {
    /// `t_sarif_source.kinds`: in declaration order, so equal sets store equal text.
    #[must_use]
    pub fn stored_kinds(&self) -> String {
        self.kinds
            .iter()
            .map(|kind| kind.wire_name())
            .collect::<Vec<_>>()
            .join(",")
    }
}

impl TryFrom<&DeclarationRequest> for Declaration {
    type Error = SourceInputError;

    /// In Java's order: the slug, the name, the kinds, the tools, the scope, the key.
    fn try_from(request: &DeclarationRequest) -> Result<Self, Self::Error> {
        let slug = slug(request.slug.as_deref())?;
        let name = java_trim(request.name.as_deref().unwrap_or(""));
        if name.is_empty() {
            return Err(SourceInputError::NameRequired);
        }
        if utf16_len(name) > MAX_NAME {
            return Err(SourceInputError::NameTooLong);
        }
        let kinds = kinds(request.kinds.as_deref())?;
        let tools = tools(request.tools.as_deref(), kinds.contains(&SourceKind::Sarif))?;
        let scope = match (request.project_id, request.repository_id) {
            (Some(project), None) => SourceScope::Project(project),
            (None, Some(repository)) => SourceScope::Repository(RepositoryId(repository)),
            _ => return Err(SourceInputError::Scope),
        };
        Ok(Self {
            slug,
            name: name.to_owned(),
            kinds,
            tools,
            scope,
            api_key_id: request.api_key_id.ok_or(SourceInputError::NoKey)?,
        })
    }
}

/// Lowercase letters, digits and inner hyphens, 2 to 40 — stripped first.
fn slug(typed: Option<&str>) -> Result<String, SourceInputError> {
    let value = java_strip(typed.unwrap_or(""));
    let bytes = value.as_bytes();
    let valid = (2..=MAX_SLUG).contains(&value.len())
        && bytes.iter().enumerate().all(|(at, &b)| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || (b == b'-' && at > 0 && at + 1 < bytes.len())
        });
    if valid {
        Ok(value.to_owned())
    } else {
        Err(SourceInputError::Slug)
    }
}

/// `SourceKind.parseAll`: absent is SARIF alone; empty is a source that may deliver nothing, refused.
fn kinds(names: Option<&[Option<String>]>) -> Result<BTreeSet<SourceKind>, SourceInputError> {
    let Some(names) = names else {
        return Ok(BTreeSet::from([SourceKind::Sarif]));
    };
    if names.is_empty() {
        return Err(SourceInputError::NoKind);
    }
    names
        .iter()
        .map(|name| {
            let normalized = java_strip(name.as_deref().unwrap_or("")).to_lowercase();
            SourceKind::from_wire(&normalized).ok_or_else(|| {
                SourceInputError::UnknownKind(
                    vectispire_kernel::text::truncate_utf16(&normalized, 40).to_owned(),
                )
            })
        })
        .collect()
}

/// The tool names as the import compares them — stripped and lowercased, no comma (the separator in
/// the column), no control character; required of a SARIF source, refused of one that delivers no SARIF.
fn tools(typed: Option<&[Option<String>]>, sarif: bool) -> Result<Vec<String>, SourceInputError> {
    let typed = typed.unwrap_or_default();
    if !sarif {
        let any = typed.iter().flatten().any(|tool| {
            !tool
                .chars()
                .all(vectispire_kernel::text::is_java_whitespace)
        });
        return if any {
            Err(SourceInputError::ToolsWithoutSarif)
        } else {
            Ok(Vec::new())
        };
    }
    if typed.is_empty() {
        return Err(SourceInputError::NoTools);
    }
    if typed.len() > MAX_TOOLS {
        return Err(SourceInputError::TooManyTools);
    }
    let mut normalized: Vec<String> = Vec::new();
    for tool in typed {
        let value = java_strip(tool.as_deref().unwrap_or("")).to_lowercase();
        if value.is_empty()
            || utf16_len(&value) > MAX_TOOL_NAME
            || value.contains(',')
            || has_iso_control(&value)
        {
            return Err(SourceInputError::ToolName);
        }
        if !normalized.contains(&value) {
            normalized.push(value);
        }
    }
    Ok(normalized)
}

/// What a source's key is, as the declaration checks it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceKey {
    pub name: String,
    /// As stored, split on commas.
    pub scopes: Vec<String>,
    /// The account it acts for is there and active.
    pub owner_active: bool,
    pub expires_at: Option<Instant>,
}

impl SourceKey {
    /// An integration key — an account's, not an agent's — holding the scope of every kind declared,
    /// unexpired. Refused otherwise, before anything is written: a kind declared for a key that cannot
    /// present it would be a declaration that never works.
    pub fn admits(&self, kinds: &BTreeSet<SourceKind>, now: Instant) -> Result<(), KeyRefusal> {
        let holds = |scope: &str| self.scopes.iter().any(|held| held == scope);
        if let Some(kind) = kinds.iter().find(|kind| !holds(kind.scope_name())) {
            return Err(KeyRefusal::MissingScope {
                name: self.name.clone(),
                kind: *kind,
            });
        }
        if holds(crate::api_key::ApiKeyScope::Agent.wire_name()) || !self.owner_active {
            return Err(KeyRefusal::NoAccount(self.name.clone()));
        }
        if self.expires_at.is_some_and(|expiry| expiry <= now) {
            return Err(KeyRefusal::Expired(self.name.clone()));
        }
        Ok(())
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn declare(json: serde_json::Value) -> Result<Declaration, SourceInputError> {
        Declaration::try_from(&serde_json::from_value::<DeclarationRequest>(json).expect("shape"))
    }

    const KEY: &str = "1b4e28ba-2fa1-11d2-883f-0016d3cca427";

    #[test]
    fn a_declaration_is_read_in_javas_order() {
        let read = declare(serde_json::json!({
            "slug": " team-ci ", "name": " Team CI ", "apiKeyId": KEY, "projectId": 4,
            "tools": [" Semgrep OSS ", "semgrep oss", "SonarQube"]
        }))
        .expect("valid");
        assert_eq!(read.slug, "team-ci");
        assert_eq!(read.name, "Team CI");
        assert_eq!(read.tools, ["semgrep oss", "sonarqube"]);
        assert_eq!(read.stored_kinds(), "sarif");
        assert_eq!(read.scope, SourceScope::Project(4));

        for slug in ["a", "-ab", "ab-", "Team", "a_b", &"a".repeat(41)] {
            assert_eq!(
                declare(serde_json::json!({"slug": slug})),
                Err(SourceInputError::Slug),
                "{slug}"
            );
        }
        assert_eq!(
            declare(serde_json::json!({"slug": "ci"})),
            Err(SourceInputError::NameRequired)
        );
        assert_eq!(
            declare(serde_json::json!({"slug": "ci", "name": "n", "kinds": []})),
            Err(SourceInputError::NoKind)
        );
        assert_eq!(
            declare(serde_json::json!({"slug": "ci", "name": "n", "kinds": ["Clover"]}))
                .map_err(|e| e.to_string()),
            Err(
                "A source delivers sarif, coverage, test_report, sbom; \"clover\" is none of them."
                    .to_owned()
            )
        );
        assert_eq!(
            declare(
                serde_json::json!({"slug": "ci", "name": "n", "kinds": ["coverage"], "tools": ["x"]})
            ),
            Err(SourceInputError::ToolsWithoutSarif)
        );
        assert_eq!(
            declare(serde_json::json!({"slug": "ci", "name": "n"})),
            Err(SourceInputError::NoTools)
        );
        assert_eq!(
            declare(serde_json::json!({"slug": "ci", "name": "n", "tools": ["a,b"]})),
            Err(SourceInputError::ToolName)
        );
        assert_eq!(
            declare(serde_json::json!({"slug": "ci", "name": "n", "tools": vec!["t"; 21]})),
            Err(SourceInputError::TooManyTools)
        );
        assert_eq!(
            declare(
                serde_json::json!({"slug": "ci", "name": "n", "tools": ["t"], "projectId": 1, "repositoryId": 2})
            ),
            Err(SourceInputError::Scope)
        );
        assert_eq!(
            declare(
                serde_json::json!({"slug": "ci", "name": "n", "tools": ["t"], "repositoryId": 2})
            ),
            Err(SourceInputError::NoKey)
        );
        let kinds = declare(serde_json::json!({
            "slug": "ci", "name": "n", "kinds": ["test_report", "Coverage", "sbom"], "repositoryId": 2, "apiKeyId": KEY
        }))
        .expect("valid");
        assert_eq!(kinds.stored_kinds(), "coverage,test_report,sbom");
        assert!(kinds.tools.is_empty());
    }

    #[test]
    fn the_key_holds_every_kinds_scope_and_acts_for_an_account() {
        let now = Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant");
        let key = |scopes: &str, owner_active: bool, expires_at: Option<Instant>| SourceKey {
            name: "ci".to_owned(),
            scopes: scopes.split(',').map(str::to_owned).collect(),
            owner_active,
            expires_at,
        };
        let both = BTreeSet::from([SourceKind::Sarif, SourceKind::Coverage]);
        assert_eq!(
            key("read,sarif_import", true, None).admits(&both, now).map_err(|e| e.to_string()),
            Err("The key \"ci\" does not hold the report_import scope a coverage source uploads with; issue one that does.".to_owned())
        );
        assert!(
            key("sarif_import,report_import", true, None)
                .admits(&both, now)
                .is_ok()
        );
        assert_eq!(
            key("sarif_import,report_import", false, None).admits(&both, now),
            Err(KeyRefusal::NoAccount("ci".to_owned()))
        );
        assert_eq!(
            key("sarif_import,report_import", true, Some(now)).admits(&both, now),
            Err(KeyRefusal::Expired("ci".to_owned()))
        );
    }
}
