//! The probe of a connection: the token presented to the forge once, and what the forge says about it — Java's
//! `ForgeProbes`, `GitLabClient.probe` and `GitHubClient.probe`. Every way it can fail is a
//! [`ConnectionRefusal`], so the route decides on one type what is a security event and what is not: **the
//! guard's refusal is one** (`destination_blocked` — an SSRF through this form looks like that), a network
//! failure is not.

use crate::pinned::{Call, Method, Response};
use crate::send::SendError;
use crate::state::AppState;
use serde_json::Value;
use vectispire_domain::forges::listing::path_segment;
use vectispire_domain::forges::{
    ConnectionRefusal, ForgeAddress, ForgeCredential, ForgeEdition, ForgeKind, GITHUB_API_VERSION,
    Probe, RefusalReason, too_old,
};
use vectispire_domain::outbound::Policy;

/// Where and how to reach the forge.
#[derive(Debug, Clone)]
pub struct Target {
    pub address: ForgeAddress,
    /// GitHub's organisation or user; `None` for GitLab.
    pub owner: Option<String>,
    pub policy: Policy,
    pub ca_pinned: bool,
}

impl Target {
    /// How a sentence names the server.
    #[must_use]
    pub fn where_(&self) -> String {
        format!(
            "{} at {}",
            self.address.edition.label(),
            self.address.base_url
        )
    }
}

/// One GET with the forge's credential headers.
pub(crate) async fn get(
    state: &AppState,
    target: &Target,
    url: &str,
    label: &str,
    headers: &[(String, String)],
) -> Result<Response, SendError> {
    state
        .calls
        .call(Call {
            method: Method::Get,
            url,
            policy: target.policy,
            label,
            headers,
            body: None,
        })
        .await
}

/// A transport failure as a refusal: the guard's is a security event, the network's is not.
fn unsent(target: &Target, failure: SendError) -> ConnectionRefusal {
    match failure {
        SendError::Refused(sentence) => ConnectionRefusal::new(
            RefusalReason::DestinationBlocked,
            if target.policy == Policy::PublicOnly && !target.address.edition.cloud() {
                format!(
                    "{sentence} If this server is on your internal network, say so on the connection."
                )
            } else {
                sentence
            },
        ),
        other => ConnectionRefusal::new(RefusalReason::Unreachable, other.to_string()),
    }
}

/// Presents the token to the forge — the only way a connection's token reaches a forge outside a discovery.
///
/// # Errors
/// [`ConnectionRefusal`] for every reason the connection is not made.
pub async fn probe(
    state: &AppState,
    target: &Target,
    token: &str,
) -> Result<Probe, ConnectionRefusal> {
    if target.ca_pinned {
        return Err(ConnectionRefusal::new(
            RefusalReason::Unreachable,
            "A CA is pinned for this server, and this build does not honour a pinned CA yet: the token is not presented rather than verified against the runtime's trust store instead.",
        ));
    }
    match target.address.edition.kind() {
        ForgeKind::Gitlab => gitlab(state, target, token).await,
        ForgeKind::Github => github(state, target, token).await,
    }
}

async fn gitlab(
    state: &AppState,
    target: &Target,
    token: &str,
) -> Result<Probe, ConnectionRefusal> {
    let api = &target.address.api_root;
    let headers = vec![("PRIVATE-TOKEN".to_owned(), token.to_owned())];
    let label = format!("GitLab at {}", target.address.base_url);
    let ask = |path: &'static str, what: &'static str| {
        let url = format!("{api}{path}");
        let headers = headers.clone();
        let label = label.clone();
        async move {
            let answer = get(state, target, &url, &label, &headers)
                .await
                .map_err(|failure| unsent(target, failure))?;
            gitlab_expect(answer, what, target)
        }
    };
    let own = ask("/personal_access_tokens/self", "the token's description").await?;
    if !own.get("active").and_then(Value::as_bool).unwrap_or(true)
        || own.get("revoked").and_then(Value::as_bool).unwrap_or(false)
    {
        return Err(ConnectionRefusal::new(
            RefusalReason::TokenRejected,
            "GitLab reports this token as revoked or inactive.",
        ));
    }
    let scopes: Vec<String> = own
        .get("scopes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|scope| {
            scope
                .as_str()
                .map_or_else(|| scope.to_string(), str::to_owned)
        })
        .collect();
    // Judged now, before the token is presented again; the bot flag comes with the third answer.
    ForgeCredential::gitlab(scopes.iter().map(String::as_str), false)?;
    let expires_at = own
        .get("expires_at")
        .and_then(Value::as_str)
        .and_then(vectispire_domain::settings::token_expiry);
    let version_answer = ask("/version", "its version").await?;
    let version = version_answer
        .get("version")
        .and_then(Value::as_str)
        .filter(|v| !v.trim().is_empty())
        .map(str::to_owned);
    if let Some(version) = &version
        && too_old(target.address.edition, version) == Some(true)
    {
        return Err(ConnectionRefusal::new(
            RefusalReason::VersionUnsupported,
            format!("This GitLab is version {version}; GitLab 16 or later is required."),
        ));
    }
    let user = ask("/user", "the token's user").await?;
    let bot = user.get("bot").and_then(Value::as_bool).unwrap_or(false);
    Ok(Probe {
        credential: ForgeCredential::gitlab(scopes.iter().map(String::as_str), bot)?,
        expires_at,
        version,
    })
}

fn gitlab_expect(
    answer: Response,
    what: &str,
    target: &Target,
) -> Result<Value, ConnectionRefusal> {
    match answer.status {
        200 => serde_json::from_str(&answer.body).map_err(|_| {
            ConnectionRefusal::new(
                RefusalReason::Unreachable,
                format!("GitLab answered {what} with no document."),
            )
        }),
        401 => Err(ConnectionRefusal::new(
            RefusalReason::TokenRejected,
            "GitLab rejected this token (HTTP 401): it is wrong, expired or revoked.",
        )),
        403 => Err(ConnectionRefusal::new(
            RefusalReason::ScopeMissing,
            format!(
                "GitLab refused to answer {what} with this token (HTTP 403): it needs the read_api scope."
            ),
        )),
        404 => Err(ConnectionRefusal::new(
            RefusalReason::VersionUnsupported,
            format!(
                "GitLab at {} does not answer {what} (HTTP 404): it is not GitLab 16 or later, or the address is not GitLab's web address.",
                target.address.base_url
            ),
        )),
        status => Err(ConnectionRefusal::new(
            RefusalReason::Unreachable,
            format!("GitLab answered {what} with HTTP {status}."),
        )),
    }
}

/// GitHub's probe is one request, `GET /users/{owner}`: GitHub answers 401 to a bad token even there, a 404
/// says the owner does not exist or is hidden, and the headers carry the scopes, the expiry, the version.
async fn github(
    state: &AppState,
    target: &Target,
    token: &str,
) -> Result<Probe, ConnectionRefusal> {
    let edition = target.address.edition;
    let owner = target.owner.clone().unwrap_or_default();
    let segment = path_segment(&owner).ok_or_else(|| {
        ConnectionRefusal::new(
            RefusalReason::OwnerNotFound,
            format!("GitHub names no organisation or user \"{owner}\"."),
        )
    })?;
    let headers = vec![
        ("Authorization".to_owned(), format!("Bearer {token}")),
        (
            "X-GitHub-Api-Version".to_owned(),
            GITHUB_API_VERSION.to_owned(),
        ),
    ];
    let answer = get(
        state,
        target,
        &format!("{}/users/{segment}", target.address.api_root),
        &target.where_(),
        &headers,
    )
    .await
    .map_err(|failure| unsent(target, failure))?;
    match answer.status {
        200 => {}
        401 => {
            return Err(ConnectionRefusal::new(
                RefusalReason::TokenRejected,
                "GitHub rejected this token (HTTP 401): it is wrong, expired or revoked.",
            ));
        }
        404 => {
            return Err(ConnectionRefusal::new(
                RefusalReason::OwnerNotFound,
                format!(
                    "GitHub knows no organisation or user \"{owner}\" visible with this token."
                ),
            ));
        }
        status => {
            return Err(ConnectionRefusal::new(
                RefusalReason::Unreachable,
                format!(
                    "GitHub answered HTTP {status}{}.",
                    if answer.header("x-github-sso").is_some() {
                        " — authorise the token for the organisation's single sign-on first"
                    } else {
                        ""
                    }
                ),
            ));
        }
    }
    // The scopes first: a token broader than a connection may hold is the security event, whatever else is
    // wrong with the server.
    let credential = ForgeCredential::github(edition, answer.header("x-oauth-scopes"))?;
    let version = answer
        .header("x-github-enterprise-version")
        .map(|v| v.trim().to_owned());
    if edition == ForgeEdition::GithubEnterpriseServer
        && let Some(version) = &version
        && too_old(edition, version) == Some(true)
    {
        return Err(ConnectionRefusal::new(
            RefusalReason::VersionUnsupported,
            format!(
                "This GitHub Enterprise Server is version {version}; 3.12 or later is required."
            ),
        ));
    }
    Ok(Probe {
        credential,
        expires_at: answer
            .header("github-authentication-token-expiration")
            .and_then(vectispire_domain::tickets::token::github_expiry),
        version: (edition == ForgeEdition::GithubEnterpriseServer)
            .then_some(version)
            .flatten(),
    })
}
