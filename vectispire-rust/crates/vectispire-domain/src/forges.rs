//! Forge connections (decision 0037): a read-only credential to a GitHub or a GitLab, probed against the forge
//! before it is kept, discovering the repositories an organisation holds and importing a selection of them as
//! targets. Java's `forges` module and `vectispire-common`'s `domain.forges`. **Screen routes** throughout
//! (administrators only, sessions only): camelCase, Java's sentences, Java's audit entries.
//!
//! **The token goes one way**: sealed under the connection's own context (`forge_connection:<id>:token` — the
//! JVM's bytes), presented to the forge it was issued by and to nothing else, never read back out. **The address
//! cannot change**: another server is another connection, since presenting a token to a server typed later is
//! the binding decision 0022 exists to keep.
//!
//! Pure: the forge's answers are parameters, the calls the server's.

pub mod branches;
pub mod discovery;
pub mod listing;
pub mod reviews;
pub mod selection;

use crate::outbound::Policy;
use crate::pinned_ca::{PinnedCa, Refused, Subject};
use crate::repository_url::{self, java_uri};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::secret::Secret;
use vectispire_kernel::text::java_trim;
use vectispire_kernel::wire_enum;

/// `t_forge_connection.name`'s width.
pub const NAME_LENGTH: usize = 255;
/// No forge issues a token within an order of magnitude of this; sealed, it fits the column.
pub const MAX_TOKEN_LENGTH: usize = 1_024;
/// `ForgeAddress.MAX_LENGTH`: the column's width.
pub const MAX_ADDRESS_LENGTH: usize = 512;
/// The REST version the GitHub adapters are written against.
pub const GITHUB_API_VERSION: &str = "2022-11-28";

wire_enum! {
    /// The forges a connection may name (decision 0037 §1).
    pub enum ForgeKind {
        Github => "github",
        Gitlab => "gitlab",
    }
}

impl ForgeKind {
    /// `ForgeKind.parse`: trimmed and lower-cased, refused in words.
    ///
    /// # Errors
    /// [`FormRefusal`] naming the kinds accepted.
    pub fn parse(value: Option<&str>) -> Result<Self, FormRefusal> {
        let wanted = java_trim(value.unwrap_or_default()).to_lowercase();
        Self::from_wire(&wanted)
            .ok_or_else(|| FormRefusal("The forge must be one of github, gitlab.".to_owned()))
    }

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

/// Where a connection's requests go: the web address an administrator copied from the browser, and the API
/// root derived from it — Java's `ForgeAddress`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgeAddress {
    pub edition: ForgeEdition,
    /// The web address, trailing slashes trimmed, the host in lower case, a path prefix kept.
    pub base_url: String,
    /// The REST API's root, no trailing slash.
    pub api_root: String,
}

/// A form refused, in words an administrator can act on: a 400.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct FormRefusal(pub String);

fn refused<T>(sentence: &str) -> Result<T, FormRefusal> {
    Err(FormRefusal(sentence.to_owned()))
}

const CREDENTIAL_IN_ADDRESS: &str = "The address carries a user name or a token: type the address alone, the token has a field of its own.";

impl ForgeAddress {
    /// `ForgeAddress.of`: blank for the vendor's cloud; `https` only, no credential, query or fragment, the
    /// web address rather than the API's.
    ///
    /// # Errors
    /// [`FormRefusal`] in Java's words.
    pub fn of(kind: ForgeKind, typed: Option<&str>) -> Result<Self, FormRefusal> {
        let value = java_trim(typed.unwrap_or_default());
        if value.is_empty() {
            return Ok(Self::cloud(kind));
        }
        if value.encode_utf16().count() > MAX_ADDRESS_LENGTH {
            return refused(&format!(
                "The address is longer than {MAX_ADDRESS_LENGTH} characters."
            ));
        }
        if repository_url::carries_credential(value) {
            return refused(CREDENTIAL_IN_ADDRESS);
        }
        let Ok(uri) = java_uri::parse(value) else {
            return refused("The address is not a readable URL.");
        };
        if !uri
            .scheme
            .as_deref()
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https"))
        {
            return refused(
                "The address must start with https:// — the token would otherwise cross the network in the clear.",
            );
        }
        // A server-based authority's user part: only one with a host has one, as `getRawUserInfo` reads it.
        if uri.host.is_some()
            && uri
                .raw_authority
                .as_deref()
                .is_some_and(|authority| authority.contains('@'))
        {
            return refused(CREDENTIAL_IN_ADDRESS);
        }
        // A URI the parser accepted carries `?` only as its query's start, `#` only as its fragment's.
        if value.contains('?') || value.contains('#') {
            return refused(
                "The address carries a query or a fragment: type the forge's web address alone.",
            );
        }
        let host = uri
            .host
            .as_deref()
            .unwrap_or_default()
            .to_lowercase()
            .trim_end_matches('.')
            .to_owned();
        if host.is_empty() {
            return refused("The address has no host.");
        }
        let path = uri
            .raw_path
            .as_deref()
            .unwrap_or_default()
            .trim_end_matches('/')
            .to_owned();
        let lower = path.to_lowercase();
        if lower.ends_with("/api/v3")
            || lower.ends_with("/api/v4")
            || lower.contains("/api/v3/")
            || lower.contains("/api/v4/")
        {
            return refused(
                "Type the forge's web address — what the browser shows — not its API's: the API path is added here.",
            );
        }
        let bracketed = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let origin = match uri.port.filter(|&port| port > 0) {
            Some(port) => format!("https://{bracketed}:{port}"),
            None => format!("https://{bracketed}"),
        };
        Ok(match kind {
            ForgeKind::Github => {
                if matches!(
                    host.as_str(),
                    "github.com" | "www.github.com" | "api.github.com"
                ) {
                    return Ok(Self::cloud(kind));
                }
                if let Some(subdomain) = data_residency(&host) {
                    return Ok(Self {
                        edition: ForgeEdition::GithubDataResidency,
                        base_url: format!("https://{subdomain}.ghe.com"),
                        api_root: format!("https://api.{subdomain}.ghe.com"),
                    });
                }
                Self {
                    edition: ForgeEdition::GithubEnterpriseServer,
                    base_url: format!("{origin}{path}"),
                    api_root: format!("{origin}{path}/api/v3"),
                }
            }
            ForgeKind::Gitlab => {
                if matches!(host.as_str(), "gitlab.com" | "www.gitlab.com") {
                    return Ok(Self::cloud(kind));
                }
                Self {
                    edition: ForgeEdition::GitlabSelfManaged,
                    base_url: format!("{origin}{path}"),
                    api_root: format!("{origin}{path}/api/v4"),
                }
            }
        })
    }

    fn cloud(kind: ForgeKind) -> Self {
        match kind {
            ForgeKind::Github => Self {
                edition: ForgeEdition::GithubCom,
                base_url: "https://github.com".to_owned(),
                api_root: "https://api.github.com".to_owned(),
            },
            ForgeKind::Gitlab => Self {
                edition: ForgeEdition::GitlabCom,
                base_url: "https://gitlab.com".to_owned(),
                api_root: "https://gitlab.com/api/v4".to_owned(),
            },
        }
    }
}

/// `^(?:api\.)?([a-z0-9][a-z0-9-]{0,62})\.ghe\.com$`: the data-residency cloud's subdomain.
fn data_residency(host: &str) -> Option<&str> {
    let name = host.strip_suffix(".ghe.com")?;
    let name = name.strip_prefix("api.").unwrap_or(name);
    let mut chars = name.chars();
    let first = chars.next()?;
    let ok = (first.is_ascii_lowercase() || first.is_ascii_digit())
        && name.len() <= 63
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    ok.then_some(name)
}

/// `INTERNAL_ALLOWED` on the administrator's statement, `PUBLIC_ONLY` otherwise.
#[must_use]
pub const fn policy_of(internal: bool) -> Policy {
    if internal {
        Policy::InternalAllowed
    } else {
        Policy::PublicOnly
    }
}

// ----------------------------------------------------------------------------------------- the form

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

/// A token, kept out of every `Debug` by its [`Secret`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgeToken(Secret);

impl ForgeToken {
    /// Trimmed, required, bounded, and without whitespace — a pasted line break or a `Bearer ` prefix.
    ///
    /// # Errors
    /// [`FormRefusal`].
    pub fn parse(raw: Option<&str>) -> Result<Self, FormRefusal> {
        let token = java_trim(raw.unwrap_or_default());
        if token.is_empty() {
            return refused("The token is required.");
        }
        if token.encode_utf16().count() > MAX_TOKEN_LENGTH {
            return refused(&format!(
                "The token is longer than {MAX_TOKEN_LENGTH} characters."
            ));
        }
        if token
            .chars()
            .any(vectispire_kernel::text::is_java_whitespace)
        {
            return refused("The token contains spaces or line breaks: paste the token alone.");
        }
        Ok(Self(Secret::new(token)))
    }

    /// A token opened from its seal.
    #[must_use]
    pub const fn opened(token: Secret) -> Self {
        Self(token)
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.expose()
    }
}

/// `BoundedText.required` for a name.
///
/// # Errors
/// [`FormRefusal`].
pub fn connection_name(raw: Option<&str>) -> Result<String, FormRefusal> {
    let name = java_trim(raw.unwrap_or_default());
    if name.is_empty() {
        return refused("The name is required.");
    }
    if name.chars().count() > NAME_LENGTH {
        return refused(&format!(
            "The name is longer than {NAME_LENGTH} characters."
        ));
    }
    Ok(name.to_owned())
}

/// GitHub's organisation or user — required, by a login's grammar widened to Enterprise Server's synchronised
/// logins; GitLab names none, its groups being discovered.
///
/// # Errors
/// [`FormRefusal`].
pub fn owner_of(kind: ForgeKind, raw: Option<&str>) -> Result<Option<String>, FormRefusal> {
    let owner = java_trim(raw.unwrap_or_default());
    match kind {
        ForgeKind::Github => {
            if owner.is_empty() {
                return refused(
                    "A GitHub connection names the organisation or user its token was issued for.",
                );
            }
            let mut chars = owner.chars();
            let valid = chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
                && owner.chars().count() <= 99
                && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
            if !valid {
                return Err(FormRefusal(format!(
                    "\"{}\" is not a GitHub organisation or user name.",
                    owner.chars().take(100).collect::<String>()
                )));
            }
            Ok(Some(owner.to_owned()))
        }
        ForgeKind::Gitlab => {
            if owner.is_empty() {
                Ok(None)
            } else {
                refused(
                    "A GitLab connection names no owner: the groups its token can read are discovered.",
                )
            }
        }
    }
}

/// A cloud edition is not on an internal network, and is verified against the public CAs.
///
/// # Errors
/// [`FormRefusal`].
pub fn refuse_for_cloud(
    edition: ForgeEdition,
    internal: bool,
    ca: bool,
) -> Result<(), FormRefusal> {
    if !edition.cloud() {
        return Ok(());
    }
    if internal {
        return Err(FormRefusal(format!(
            "{} is not on your internal network: the statement is for a server you host.",
            edition.label()
        )));
    }
    if ca {
        return Err(FormRefusal(format!(
            "{} is verified against the public CAs: a pinned CA is for a server you host.",
            edition.label()
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------- what the forge said

wire_enum! {
    /// What kind of credential the forge's answers identify.
    pub enum CredentialKind {
        GithubFineGrained => "github_fine_grained",
        GithubClassic => "github_classic",
        GitlabBot => "gitlab_bot",
        GitlabPersonal => "gitlab_personal",
    }
}

/// What a forge said about a token, judged against the scopes a connection may hold — an allow-list: a scope
/// a forge adds next year is refused until somebody has read what it grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgeCredential {
    pub kind: CredentialKind,
    /// As reported, sorted; `None` when the forge reports none (a GitHub fine-grained token).
    pub scopes: Option<Vec<String>>,
    /// `None` when the forge does not say — unknown is not "no".
    pub can_write: Option<bool>,
}

/// Why a connection is refused for what its address or its token is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalReason {
    /// The outbound guard refused the address — signalled `VECTI-SEC-036`.
    DestinationBlocked,
    /// A scope outside the read-only allow-list — signalled `VECTI-SEC-036`.
    ScopeRefused,
    TokenRejected,
    ScopeMissing,
    VersionUnsupported,
    OwnerNotFound,
    Unreachable,
}

impl RefusalReason {
    /// Whether the refusal is how an attack through the form looks: recorded and signalled.
    #[must_use]
    pub const fn signalled(self) -> bool {
        matches!(self, Self::DestinationBlocked | Self::ScopeRefused)
    }

    /// The constant's name, lower-cased, as the audit entry writes it.
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::DestinationBlocked => "destination_blocked",
            Self::ScopeRefused => "scope_refused",
            Self::TokenRejected => "token_rejected",
            Self::ScopeMissing => "scope_missing",
            Self::VersionUnsupported => "version_unsupported",
            Self::OwnerNotFound => "owner_not_found",
            Self::Unreachable => "unreachable",
        }
    }
}

/// `ForgeConnectionRefusal`: a 400 carrying the sentence, the reason kept for the audit and the SIEM.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{sentence}")]
pub struct ConnectionRefusal {
    pub reason: RefusalReason,
    pub sentence: String,
}

impl ConnectionRefusal {
    #[must_use]
    pub fn new(reason: RefusalReason, sentence: impl Into<String>) -> Self {
        Self {
            reason,
            sentence: sentence.into(),
        }
    }
}

const GITLAB_ALLOWED: [&str; 4] = ["read_api", "read_repository", "read_registry", "read_user"];
const GITHUB_CLASSIC_ALLOWED: [&str; 5] =
    ["repo", "public_repo", "read:org", "read:user", "user:email"];

fn normalised<'a>(scopes: impl IntoIterator<Item = &'a str>) -> BTreeSet<String> {
    scopes
        .into_iter()
        .map(|scope| java_trim(scope).to_lowercase())
        .filter(|scope| !scope.is_empty())
        .collect()
}

impl ForgeCredential {
    /// GitLab's token from its self-description: the read scopes only, and `read_api` among them.
    ///
    /// # Errors
    /// [`ConnectionRefusal`] — `scope_refused`, `scope_missing`.
    pub fn gitlab<'a>(
        scopes: impl IntoIterator<Item = &'a str>,
        bot: bool,
    ) -> Result<Self, ConnectionRefusal> {
        let held = normalised(scopes);
        let refused: Vec<&str> = held
            .iter()
            .map(String::as_str)
            .filter(|scope| !GITLAB_ALLOWED.contains(scope))
            .collect();
        if !refused.is_empty() {
            return Err(ConnectionRefusal::new(
                RefusalReason::ScopeRefused,
                format!(
                    "GitLab reports this token with the scope(s) {}, which a connection may not hold: it lists repositories and needs read_api alone. Create a token with read_api only — a group access token, role Reporter, is preferred.",
                    refused.join(", ")
                ),
            ));
        }
        if !held.contains("read_api") {
            return Err(ConnectionRefusal::new(
                RefusalReason::ScopeMissing,
                "This token lacks the read_api scope, without which GitLab lists no group and no project.",
            ));
        }
        Ok(Self {
            kind: if bot {
                CredentialKind::GitlabBot
            } else {
                CredentialKind::GitlabPersonal
            },
            scopes: Some(held.into_iter().collect()),
            can_write: Some(false),
        })
    }

    /// GitHub's token from the `X-OAuth-Scopes` header: absent for a fine-grained token, accepted anywhere;
    /// present for a classic one, accepted on Enterprise Server alone and within the allow-list.
    ///
    /// # Errors
    /// [`ConnectionRefusal`] — `scope_refused`.
    pub fn github(
        edition: ForgeEdition,
        oauth_scopes: Option<&str>,
    ) -> Result<Self, ConnectionRefusal> {
        let Some(header) = oauth_scopes else {
            return Ok(Self {
                kind: CredentialKind::GithubFineGrained,
                scopes: None,
                can_write: None,
            });
        };
        let held = normalised(header.split(','));
        if edition.cloud() {
            return Err(ConnectionRefusal::new(
                RefusalReason::ScopeRefused,
                format!(
                    "This is a classic token, which {} does not accept for a connection: the only classic scope that lists private repositories, repo, can also write to every one of them. Create a fine-grained token for the owner with the permission Metadata: read, and nothing else.",
                    edition.label()
                ),
            ));
        }
        let refused: Vec<&str> = held
            .iter()
            .map(String::as_str)
            .filter(|scope| !GITHUB_CLASSIC_ALLOWED.contains(scope))
            .collect();
        if !refused.is_empty() {
            return Err(ConnectionRefusal::new(
                RefusalReason::ScopeRefused,
                format!(
                    "GitHub reports this classic token with the scope(s) {}, which a connection may not hold. Use a token with repo (or public_repo) and read:org only.",
                    refused.join(", ")
                ),
            ));
        }
        let writes = held
            .iter()
            .any(|scope| scope == "repo" || scope == "public_repo");
        Ok(Self {
            kind: CredentialKind::GithubClassic,
            scopes: Some(held.into_iter().collect()),
            can_write: Some(writes),
        })
    }
}

/// `ForgeVersion.tooOld`: `None` when the version cannot be read — not refused, an unreadable version proves
/// nothing.
#[must_use]
pub fn too_old(edition: ForgeEdition, reported: &str) -> Option<bool> {
    let trimmed = reported.trim_start();
    let trimmed = trimmed.strip_prefix('v').unwrap_or(trimmed);
    let (major, rest) = trimmed.split_once('.')?;
    // `\d{1,4}` after the dot, the pattern found at the start: four digits at most are read.
    let minor: String = rest
        .chars()
        .take_while(char::is_ascii_digit)
        .take(4)
        .collect();
    if major.is_empty() || major.len() > 4 || minor.is_empty() || minor.len() > 4 {
        return None;
    }
    if !major.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (major, minor): (u32, u32) = (major.parse().ok()?, minor.parse().ok()?);
    Some(match edition {
        ForgeEdition::GitlabCom | ForgeEdition::GitlabSelfManaged => major < 16,
        ForgeEdition::GithubEnterpriseServer => major < 3 || (major == 3 && minor < 12),
        ForgeEdition::GithubCom | ForgeEdition::GithubDataResidency => false,
    })
}

/// What a probe learned of a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    pub credential: ForgeCredential,
    pub expires_at: Option<Instant>,
    /// `None` for the clouds, and when it could not be read.
    pub version: Option<String>,
}

// ------------------------------------------------------------------------------------- the connection

/// A stored connection — its token sealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredConnection {
    pub id: uuid::Uuid,
    pub name: String,
    pub kind: ForgeKind,
    pub edition: ForgeEdition,
    pub base_url: String,
    pub owner: Option<String>,
    pub internal_network: bool,
    pub ca_pem: Option<String>,
    /// The ciphertext; never handed out.
    pub sealed_token: String,
    pub credential_kind: String,
    pub scopes: Option<String>,
    pub can_write: Option<bool>,
    pub token_expires_at: Option<Instant>,
    pub forge_version: Option<String>,
    pub probed_at: Instant,
    pub created_at: Instant,
    pub created_by: String,
    pub updated_at: Instant,
    pub updated_by: String,
}

impl StoredConnection {
    /// What an audit entry and a SIEM event say about a connection: the forge, the address, the credential
    /// and whether it can write — never the token.
    #[must_use]
    pub fn describe(&self) -> String {
        format!(
            "{} ({} at {}{}{}{}; {} token{}{})",
            self.name,
            self.edition.label(),
            self.base_url,
            self.owner
                .as_deref()
                .map(|owner| format!(", owner {owner}"))
                .unwrap_or_default(),
            if self.internal_network {
                ", internal network"
            } else {
                ""
            },
            if self.ca_pem.is_some() {
                ", CA pinned"
            } else {
                ""
            },
            self.credential_kind.replace('_', " "),
            self.scopes.as_deref().map_or_else(
                || ", permissions not reported".to_owned(),
                |scopes| format!(", scopes {scopes}")
            ),
            if self.can_write == Some(true) {
                ", CAN WRITE"
            } else {
                ""
            },
        )
    }

    /// The address derived again from the stored web address: the derivation is the rule.
    ///
    /// # Errors
    /// [`FormRefusal`] for a row a hand wrote and the rule refuses.
    pub fn address(&self) -> Result<ForgeAddress, FormRefusal> {
        ForgeAddress::of(self.kind, Some(&self.base_url))
    }

    /// `ForgeTargets.storedCa`: the pinned CA, **checked current at every use** — the TLS stack does not read an
    /// anchor's own dates, and a lapsed CA must not vouch for the forge. `Ok(None)` when none is pinned.
    ///
    /// # Errors
    /// The stored text no longer reads, or is no longer valid.
    pub fn trust(&self, now: Instant) -> Result<Option<PinnedCa>, Refused> {
        self.ca_pem
            .as_deref()
            .map(|pem| PinnedCa::parse(pem, now, Subject::FORGE))
            .transpose()
    }

    /// What the probe said, onto the row.
    pub fn apply(&mut self, probe: &Probe, now: Instant) {
        self.credential_kind = probe.credential.kind.wire_name().to_owned();
        self.scopes = probe
            .credential
            .scopes
            .as_ref()
            .map(|scopes| scopes.join(","));
        self.can_write = probe.credential.can_write;
        self.token_expires_at = probe.expires_at;
        self.forge_version = probe
            .version
            .as_deref()
            .map(|version| vectispire_kernel::text::truncate_utf16(version, 64).to_owned());
        self.probed_at = now;
    }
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

impl ForgeConnectionView {
    #[must_use]
    pub fn of(
        connection: &StoredConnection,
        encryption_state: vectispire_kernel::encryption::EncryptionState,
        enabled: bool,
        last_discovery: Option<discovery::ForgeDiscoveryView>,
        imported_targets: i64,
    ) -> Self {
        let pinned = connection
            .ca_pem
            .as_deref()
            .and_then(|pem| PinnedCa::read(pem, Subject::FORGE).ok());
        Self {
            id: connection.id,
            name: connection.name.clone(),
            kind: connection.kind,
            edition: connection.edition,
            base_url: connection.base_url.clone(),
            owner: connection.owner.clone(),
            internal_network: connection.internal_network,
            ca_pinned: connection.ca_pem.is_some(),
            // Read without its dates: an expired CA is shown, to be replaced.
            ca_subject: pinned.as_ref().map(|ca| ca.subject().to_owned()),
            ca_not_after: pinned.as_ref().map(PinnedCa::not_after),
            credential_kind: connection.credential_kind.clone(),
            scopes: connection
                .scopes
                .as_deref()
                .map(|scopes| scopes.split(',').map(str::to_owned).collect()),
            can_write: connection.can_write,
            token_expires_at: connection.token_expires_at,
            forge_version: connection.forge_version.clone(),
            probed_at: connection.probed_at,
            encryption_state,
            state: if enabled {
                ConnectionState::Active
            } else {
                ConnectionState::Suspended
            },
            integration: connection.kind.integration().key().to_owned(),
            created_at: connection.created_at,
            created_by: connection.created_by.clone(),
            updated_at: connection.updated_at,
            updated_by: connection.updated_by.clone(),
            last_discovery,
            imported_targets,
        }
    }
}

/// The name another connection holds, case aside.
#[must_use]
pub fn name_taken(name: &str) -> FormRefusal {
    FormRefusal(format!(
        "A forge connection named \"{name}\" already exists."
    ))
}

#[cfg(test)]
mod tests;
