//! The wire side of the domain's `forges`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::forges`.

pub mod branches;
pub mod discovery;
pub mod listing;
pub mod selection;

use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::secret::Secret;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// The forges a connection may name (decision 0037 §1).
    pub enum ForgeKind {
        Github => "github",
        Gitlab => "gitlab",
    }
}

impl ForgeKind {
    /// The integration a governor switches it by (decision 0040).
    #[must_use]
    pub const fn integration(self) -> crate::integrations::Integration {
        match self {
            Self::Github => crate::integrations::Integration::ForgeGithub,
            Self::Gitlab => crate::integrations::Integration::ForgeGitlab,
        }
    }
}

wire_enum! {
    /// Which deployment of a forge a connection speaks to — derived from the address typed, never chosen
    /// apart from it.
    pub enum ForgeEdition {
        GithubCom => "github_com",
        GithubDataResidency => "github_data_residency",
        GithubEnterpriseServer => "github_enterprise_server",
        GitlabCom => "gitlab_com",
        GitlabSelfManaged => "gitlab_self_managed",
    }
}

impl ForgeEdition {
    #[must_use]
    pub const fn kind(self) -> ForgeKind {
        match self {
            Self::GithubCom | Self::GithubDataResidency | Self::GithubEnterpriseServer => {
                ForgeKind::Github
            }
            Self::GitlabCom | Self::GitlabSelfManaged => ForgeKind::Gitlab,
        }
    }

    /// Run by the vendor: a fixed public host, public CAs, no internal network.
    #[must_use]
    pub const fn cloud(self) -> bool {
        matches!(
            self,
            Self::GithubCom | Self::GithubDataResidency | Self::GitlabCom
        )
    }

    /// How a sentence names it.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::GithubCom => "github.com",
            Self::GithubDataResidency => "GitHub Enterprise Cloud with data residency",
            Self::GithubEnterpriseServer => "GitHub Enterprise Server",
            Self::GitlabCom => "gitlab.com",
            Self::GitlabSelfManaged => "GitLab self-managed or Dedicated",
        }
    }
}

/// `POST /api/v1/forge-connections`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ForgeConnectionRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub internal_network: Option<bool>,
    #[serde(default)]
    pub ca_pem: Option<String>,
    #[serde(default)]
    pub token: Option<Secret>,
}

/// `PATCH /api/v1/forge-connections/{id}`: an absent member keeps what is stored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ForgeConnectionChange {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub internal_network: Option<bool>,
    /// Blank unpins the CA; absent keeps it.
    #[serde(default)]
    pub ca_pem: Option<String>,
}

/// `PUT /api/v1/forge-connections/{id}/token`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ForgeTokenReplacement {
    #[serde(default)]
    pub token: Option<Secret>,
}

wire_enum! {
    /// Whether a connection may be used — derived from the registry at every read, never stored.
    pub enum ConnectionState {
        Active => "active",
        Suspended => "suspended",
    }
}

/// A connection as the screen shows it — **never its token**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeConnectionView {
    pub id: uuid::Uuid,
    pub name: String,
    pub kind: ForgeKind,
    pub edition: ForgeEdition,
    pub base_url: String,
    pub owner: Option<String>,
    pub internal_network: bool,
    /// Whether a CA is pinned for the server.
    pub ca_pinned: bool,
    /// The pinned CA's first subject, as BouncyCastle writes it; `None` when none is pinned, or the stored text
    /// no longer reads as a CA (a row edited by hand) — the calls refuse it, and the screen offers to replace it.
    pub ca_subject: Option<String>,
    /// The pinned bundle's earliest expiry: past it, the server is no longer reachable.
    pub ca_not_after: Option<Instant>,
    pub credential_kind: String,
    pub scopes: Option<Vec<String>>,
    pub can_write: Option<bool>,
    pub token_expires_at: Option<Instant>,
    pub forge_version: Option<String>,
    pub probed_at: Instant,
    /// `current`, `previous_key` or `unreadable`.
    pub encryption_state: vectispire_kernel::encryption::EncryptionState,
    pub state: ConnectionState,
    /// The registry's key of its forge: what a governor switches to resume a suspended connection.
    pub integration: String,
    pub created_at: Instant,
    pub created_by: String,
    pub updated_at: Instant,
    pub updated_by: String,
    pub last_discovery: Option<discovery::ForgeDiscoveryView>,
    /// Targets imported through it that still exist.
    pub imported_targets: i64,
}
