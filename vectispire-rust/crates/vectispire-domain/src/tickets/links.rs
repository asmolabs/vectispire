//! What a person attaches to an issue by hand — Java's `TicketLinkService` (`t_issue_ticket`, a record of
//! links) and `IssueDecisionService.attachTicket` (the issue's own `ticket_ref`, which the sweep, the webhook
//! and the list all speak about). Screen routes: camelCase, Java's sentences.
//!
//! **The visibility comes first** in both, so a hidden issue answers 404 whatever the body holds — a 400 to a
//! malformed body on an issue the caller may not see would tell the two apart. The routes parse after it.

use crate::integrations::Integration;
use serde::{Deserialize, Serialize};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::text::{java_strip, java_trim};
use vectispire_kernel::wire_enum;

/// The widths of `t_issue_ticket`'s provider, key and URL columns.
const MAX_PROVIDER_LENGTH: usize = 32;
const MAX_KEY_LENGTH: usize = 128;
const MAX_URL_LENGTH: usize = 512;

/// `IssueDecisionService.MAX_TICKET_REFERENCE` and `MAX_TICKET_URL`: `t_issue.ticket_ref` and `ticket_url`.
const MAX_REFERENCE_LENGTH: usize = 64;
const MAX_REFERENCE_URL_LENGTH: usize = 500;

wire_enum! {
    /// `TicketingProvider`: the trackers a link may name, stored by the Java constant's name.
    pub enum LinkProvider {
        Jira => "JIRA",
        Github => "GITHUB",
        Gitlab => "GITLAB",
    }
}

impl LinkProvider {
    /// `TicketingProvider.parse`: any case, after `String.trim`.
    fn parse(value: &str) -> Result<Self, LinkRefusal> {
        let wanted = java_trim(value);
        Self::ALL
            .iter()
            .copied()
            .find(|provider| provider.wire_name().eq_ignore_ascii_case(wanted))
            .ok_or_else(|| LinkRefusal::UnknownProvider(wanted.to_owned()))
    }

    /// How an audit entry names it.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Jira => "Jira Software",
            Self::Github => "GitHub Issues",
            Self::Gitlab => "GitLab Issues",
        }
    }

    /// The tracker whose integration the governor switches — a link of a suspended tracker is not opened.
    #[must_use]
    pub const fn integration(self) -> Integration {
        match self {
            Self::Jira => Integration::TrackerJira,
            Self::Github => Integration::TrackerGithub,
            Self::Gitlab => Integration::TrackerGitlab,
        }
    }
}

/// `POST /api/v1/issues/{id}/tickets`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", schemars(rename = "TicketLinkRequest"))]
pub struct LinkRequest {
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub ticket_key: Option<String>,
    #[serde(default)]
    pub ticket_url: Option<String>,
}

/// A link, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewLink {
    pub provider: LinkProvider,
    pub key: String,
    pub url: String,
}

/// Why a link is refused: a 400 carrying the sentence.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LinkRefusal {
    #[error("Provider, ticket key and URL are required.")]
    Missing,
    #[error("Unknown ticketing provider \"{0}\". Expected one of: jira, github, gitlab.")]
    UnknownProvider(String),
    #[error("{0} is required.")]
    Blank(&'static str),
    #[error("{0} is longer than {1} characters.")]
    TooLong(&'static str, usize),
    /// Java stored any text; the issue's screen renders it as a link, and `javascript:` in an `href` is a
    /// script the reader runs by clicking.
    #[error("The ticket URL must be an http or https address.")]
    NotWeb,
}

/// An `http:` or `https:` address with something after the slashes, and no blank or control character: the
/// only kind a screen may turn into a link. Any case, as a browser reads the scheme.
fn web_address(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .is_some_and(|rest| {
            !rest.is_empty()
                && !rest.starts_with('/')
                && !rest.chars().any(|c| c.is_whitespace() || c.is_control())
        })
}

/// `BoundedText.required`: `String.trim`, not empty, within the column — counted in characters, as the
/// engines size a `varchar`.
fn required(value: &str, max: usize, what: &'static str) -> Result<String, LinkRefusal> {
    let trimmed = java_trim(value);
    if trimmed.is_empty() {
        return Err(LinkRefusal::Blank(what));
    }
    if trimmed.chars().count() > max {
        return Err(LinkRefusal::TooLong(what, max));
    }
    Ok(trimmed.to_owned())
}

impl LinkRequest {
    /// The provider, which is all the integration's switch needs to be asked before the key and the URL
    /// are judged — a forge's refusal comes before a form's other words.
    ///
    /// # Errors
    /// [`LinkRefusal`] for a field missing or an unknown provider.
    pub fn provider(&self) -> Result<LinkProvider, LinkRefusal> {
        match (&self.provider, &self.ticket_key, &self.ticket_url) {
            (Some(provider), Some(_), Some(_)) => {
                LinkProvider::parse(&required(provider, MAX_PROVIDER_LENGTH, "The provider")?)
            }
            _ => Err(LinkRefusal::Missing),
        }
    }

    /// The link, every field checked.
    ///
    /// # Errors
    /// [`LinkRefusal`] for a field missing, blank or longer than its column.
    pub fn checked(&self) -> Result<NewLink, LinkRefusal> {
        let provider = self.provider()?;
        let key = required(
            self.ticket_key.as_deref().unwrap_or_default(),
            MAX_KEY_LENGTH,
            "The ticket key",
        )?;
        let url = required(
            self.ticket_url.as_deref().unwrap_or_default(),
            MAX_URL_LENGTH,
            "The ticket URL",
        )?;
        if !web_address(&url) {
            return Err(LinkRefusal::NotWeb);
        }
        Ok(NewLink { provider, key, url })
    }
}

impl NewLink {
    /// `TICKET_LINKED`'s sentence.
    #[must_use]
    pub fn audit_description(&self) -> String {
        format!(
            "Linked {} ticket: {}",
            self.provider.display_name(),
            self.key
        )
    }
}

/// A link as the issue's screen lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct IssueTicketView {
    pub id: i64,
    pub issue_id: i64,
    pub provider: String,
    pub ticket_key: String,
    pub ticket_url: String,
    pub status: String,
    pub created_at: Instant,
    pub updated_at: Instant,
}

/// `PUT /api/v1/issues/{id}/ticket`: the reference the issue carries, which the sweep leaves alone and the
/// webhook finds the issue by.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AttachTicketRequest {
    #[serde(default)]
    pub reference: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
}

/// A reference and its URL, checked; whether the tracker issues it is [`super::tracker::reference_refusal`]'s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    pub reference: String,
    pub url: Option<String>,
}

/// Why a reference is refused: a 400.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AttachmentRefusal {
    #[error("A ticket reference is required.")]
    Missing,
    #[error("That reference is longer than {MAX_REFERENCE_LENGTH} characters.")]
    ReferenceTooLong,
    #[error("That URL is longer than {MAX_REFERENCE_URL_LENGTH} characters.")]
    UrlTooLong,
    /// As [`LinkRefusal::NotWeb`]: the backlog renders the URL as the reference's link.
    #[error("The ticket URL must be an http or https address.")]
    UrlNotWeb,
    /// The configured tracker issues no such reference.
    #[error("{0}")]
    NotTheTrackers(String),
}

impl AttachTicketRequest {
    /// The reference, `String.trim`med and within its column — judged first.
    ///
    /// # Errors
    /// [`AttachmentRefusal::Missing`], [`AttachmentRefusal::ReferenceTooLong`].
    pub fn reference(&self) -> Result<String, AttachmentRefusal> {
        let reference = java_trim(self.reference.as_deref().unwrap_or_default());
        if reference.is_empty() {
            return Err(AttachmentRefusal::Missing);
        }
        if reference.encode_utf16().count() > MAX_REFERENCE_LENGTH {
            return Err(AttachmentRefusal::ReferenceTooLong);
        }
        Ok(reference.to_owned())
    }

    /// The URL, blank as absent and within its column — judged after the tracker has said whether it issues
    /// the reference.
    ///
    /// # Errors
    /// [`AttachmentRefusal::UrlTooLong`], [`AttachmentRefusal::UrlNotWeb`].
    pub fn url(&self) -> Result<Option<String>, AttachmentRefusal> {
        let url = self
            .url
            .as_deref()
            .filter(|url| !java_strip(url).is_empty())
            .map(|url| java_trim(url).to_owned());
        if url
            .as_deref()
            .is_some_and(|url| url.encode_utf16().count() > MAX_REFERENCE_URL_LENGTH)
        {
            return Err(AttachmentRefusal::UrlTooLong);
        }
        if url.as_deref().is_some_and(|url| !web_address(url)) {
            return Err(AttachmentRefusal::UrlNotWeb);
        }
        Ok(url)
    }
}

impl Attachment {
    /// `ISSUE_TRIAGED`'s sentence: a reference attached is a decision — the tracker's webhook can now close
    /// the finding, and replacing it changes who holds that power.
    #[must_use]
    pub fn audit_description(&self, previous: Option<&str>) -> String {
        match previous {
            None => format!("Ticket {} attached", self.reference),
            Some(previous) => format!(
                "Ticket reference changed from {previous} to {}",
                self.reference
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_names_a_known_provider_and_bounded_fields() {
        let request = |provider: &str, key: &str| LinkRequest {
            provider: Some(provider.to_owned()),
            ticket_key: Some(key.to_owned()),
            ticket_url: Some("https://jira/browse/SEC-1".to_owned()),
        };
        assert_eq!(
            request(" jira ", " SEC-1 ")
                .checked()
                .map(|l| (l.provider, l.key)),
            Ok((LinkProvider::Jira, "SEC-1".to_owned()))
        );
        assert_eq!(
            request("servicenow", "INC1").checked(),
            Err(LinkRefusal::UnknownProvider("servicenow".to_owned()))
        );
        assert_eq!(
            request("gitlab", "   ").checked(),
            Err(LinkRefusal::Blank("The ticket key"))
        );
        assert_eq!(LinkRequest::default().checked(), Err(LinkRefusal::Missing));
    }

    #[test]
    fn a_ticket_url_is_a_web_address_and_nothing_a_click_would_run() {
        let link = |url: &str| {
            LinkRequest {
                provider: Some("jira".to_owned()),
                ticket_key: Some("SEC-1".to_owned()),
                ticket_url: Some(url.to_owned()),
            }
            .checked()
            .map(|link| link.url)
        };
        let attach = |url: &str| {
            AttachTicketRequest {
                reference: Some("SEC-1".to_owned()),
                url: Some(url.to_owned()),
            }
            .url()
        };
        assert_eq!(link(" HTTPS://jira/1 "), Ok("HTTPS://jira/1".to_owned()));
        assert_eq!(
            attach("http://jira/1"),
            Ok(Some("http://jira/1".to_owned()))
        );
        for refused in [
            "javascript:alert(1)",
            "JavaScript://%0aalert(1)",
            "data:text/html,x",
            "//evil.example",
            "https:///nohost",
            "https://a b",
            "jira/browse/SEC-1",
        ] {
            assert_eq!(link(refused), Err(LinkRefusal::NotWeb), "{refused}");
            assert_eq!(
                attach(refused),
                Err(AttachmentRefusal::UrlNotWeb),
                "{refused}"
            );
        }
    }

    #[test]
    fn an_attachment_is_a_trimmed_reference_and_an_optional_url() {
        let request = AttachTicketRequest {
            reference: Some("  SEC-7 ".to_owned()),
            url: Some("  ".to_owned()),
        };
        assert_eq!(request.reference(), Ok("SEC-7".to_owned()));
        assert_eq!(request.url(), Ok(None));
        assert_eq!(
            AttachTicketRequest::default().reference(),
            Err(AttachmentRefusal::Missing)
        );
    }
}
