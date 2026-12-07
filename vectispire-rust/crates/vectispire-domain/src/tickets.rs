//! A tracker calling back — Java's `TicketingWebhookController`, `TicketingWebhookService`,
//! `WebhookAuthenticity`, `TicketProvider` and `WebhookRefusals`. **An external contract**
//! (`POST /api/v1/tickets/webhook/{provider}`): the headers read, the signature, the statuses, the
//! problem sentences and the answer's fields are Java's, quirks included.
//!
//! **The only anonymous route that writes, so it is shut until a secret is set**, and what it may do
//! once inside is limited by a rule rather than by the secret: a tracker is not an approver. Its "false
//! positive" and its "won't fix" are queued for a person to approve (`pending_approval`), never settled;
//! a person's settled decision is never moved by a payload, only contradicted in the audit log.
//!
//! Pure: the moment, the stored secret, the configured tracker and the issues are parameters; the
//! sequence that reads and writes them is the server's (`routes::tickets`).

mod event;
mod limits;
pub mod links;
pub mod sweep;
pub mod token;
pub mod tracker;

pub use event::TicketEvent;
pub use limits::{DeliveryBudget, RefusalTally, client_bucket};

use crate::audit::AuditOperation;
use crate::digest::{constant_time_equals, hmac_sha256_hex};
use crate::exports::disposition::VexJustification;
use crate::issue::TriageStatus;
use crate::text::{java_equals_ignore_case, java_strip, java_trim, truncate_utf16};
use crate::triage::{MAX_COMMENT_LENGTH, TriageRequest};
use serde::{Deserialize, Serialize};

/// `Setting.TICKET_WEBHOOK_SECRET`: `""` unless a row says otherwise; sealed under
/// `setting:ticket_webhook_secret`, or a clear value written before it was encrypted.
pub const WEBHOOK_SECRET_SETTING: &str = "ticket_webhook_secret";
/// `Setting.TICKET_PROVIDER`: `"none"` unless a row says otherwise.
pub const PROVIDER_SETTING: &str = "ticket_provider";
/// `Setting.TICKET_PROJECT`: `""` unless a row says otherwise.
pub const PROJECT_SETTING: &str = "ticket_project";
/// `RequestBodyLimits.ticketWebhook`: 1 MB, counted as the body is read.
pub const BODY_LIMIT: usize = 1024 * 1024;
/// How long a delivery's body is remembered for the replay check.
pub const REPLAY_DAYS: i64 = 30;
/// The review date proposed with a tracker's refusal: an accepted risk carries one and a tracker
/// states none. A proposal — whoever grants the request sets their own.
pub const PROPOSED_REVIEW_DAYS: i64 = 90;
/// How much of the user name a tracker reports goes into a plain update's audit entry.
const CLAIMED_AUTHOR_LENGTH: usize = 200;
/// How `actionTaken` begins for a delivery ignored because the tracker's integration is off: a token
/// a tracker's delivery log can be searched for.
const IGNORED_INTEGRATION_DISABLED: &str = "ignored_integration_disabled";

wire_enum! {
    /// Where a ticket is opened, if anywhere — Java's `TicketProvider`.
    pub enum TicketProvider {
        None => "none",
        Gitlab => "gitlab",
        Github => "github",
        Jira => "jira",
        Servicenow => "servicenow",
    }
}

impl TicketProvider {
    /// `fromWireName`: blank is none, otherwise `String.trim()` and lower-cased.
    #[must_use]
    pub fn lenient(value: &str) -> Option<Self> {
        if java_strip(value).is_empty() {
            return None;
        }
        Self::from_wire(&java_trim(value).to_lowercase())
    }

    /// The configured tracker: an unreadable setting is none.
    #[must_use]
    pub fn configured(stored: Option<&str>) -> Self {
        Self::lenient(stored.unwrap_or("none")).unwrap_or(Self::None)
    }

    /// The Java constant's name, which the audit entries and the actor (`JIRA_webhook`) carry.
    #[must_use]
    pub const fn constant(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::Gitlab => "GITLAB",
            Self::Github => "GITHUB",
            Self::Jira => "JIRA",
            Self::Servicenow => "SERVICENOW",
        }
    }

    /// The integration a governor switches it by (`tracker.jira`, decision 0040); `None` names no
    /// tracker, and has no switch.
    #[must_use]
    pub fn integration_key(self) -> Option<String> {
        (self != Self::None).then(|| format!("tracker.{}", self.wire_name()))
    }

    /// Who decided, in the triage and the audit log: the integration, never the name the payload claims.
    #[must_use]
    pub fn actor(self) -> String {
        format!("{}_webhook", self.constant())
    }
}

/// What the stored secret amounts to: three cases, because two of them refuse differently.
#[derive(Clone, PartialEq, Eq)]
pub enum WebhookSecret {
    /// None set: the route accepts nothing, and says it is not configured.
    Absent,
    /// Set, and no configured key opens it: refused as a wrong signature is — never reopened.
    Unreadable,
    Present(String),
}

impl std::fmt::Debug for WebhookSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Absent => "Absent",
            Self::Unreadable => "Unreadable",
            Self::Present(_) => "Present(<redacted>)",
        })
    }
}

/// What the caller presented, in whichever of the three forms its tracker uses — each header as Java
/// reads it (ISO-8859-1, several values joined by commas).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Presented {
    pub gitlab_token: Option<String>,
    pub github_signature: Option<String>,
    pub shared_token: Option<String>,
}

/// Whether the delivery really came from the tracker — `WebhookAuthenticity.verify`, for a secret
/// that is set: GitLab sends it verbatim in `X-Gitlab-Token`; GitHub signs the body it posted
/// (`X-Hub-Signature-256: sha256=<hex HMAC-SHA256>`); every other provider has no convention and
/// presents it in `X-Vectispire-Token`. Compared in constant time throughout: the route answers
/// anonymous callers by design, and a secret compared byte by byte is guessed byte by byte.
#[must_use]
pub fn authentic(
    provider: TicketProvider,
    secret: &str,
    presented: &Presented,
    body: &str,
) -> bool {
    // A blank secret is no secret (`NOT_CONFIGURED`): the caller has refused it already as absent,
    // and nothing here accepts against it.
    if java_strip(secret).is_empty() {
        return false;
    }
    let (expected, offered) = match provider {
        TicketProvider::Gitlab => (secret.to_owned(), presented.gitlab_token.as_deref()),
        TicketProvider::Github => (
            format!("sha256={}", hmac_sha256_hex(secret.as_bytes(), body)),
            presented.github_signature.as_deref(),
        ),
        _ => (secret.to_owned(), presented.shared_token.as_deref()),
    };
    offered.is_some_and(|offered| constant_time_equals(expected.as_bytes(), offered.as_bytes()))
}

/// The body as Spring hands it to the controller, decoded by the request's charset — UTF-8 unless the
/// `Content-Type` names another; malformed sequences become U+FFFD. The signature and the replay hash
/// are computed over this text's UTF-8 bytes, as Java computes them.
///
/// ISO-8859-1 and US-ASCII are decoded as Java decodes them; any other charset is read as UTF-8.
#[must_use]
pub fn decoded_body(content_type: Option<&str>, bytes: &[u8]) -> String {
    let charset = content_type
        .into_iter()
        .flat_map(|value| value.split(';').skip(1))
        .find_map(|parameter| {
            let (name, value) = parameter.split_once('=')?;
            name.trim()
                .eq_ignore_ascii_case("charset")
                .then(|| value.trim().trim_matches('"').to_ascii_lowercase())
        });
    match charset.as_deref() {
        Some("iso-8859-1" | "iso8859-1" | "iso_8859_1" | "latin1" | "l1") => {
            bytes.iter().map(|b| char::from(*b)).collect()
        }
        Some("us-ascii" | "ascii") => bytes
            .iter()
            .map(|b| {
                if b.is_ascii() {
                    char::from(*b)
                } else {
                    '\u{FFFD}'
                }
            })
            .collect(),
        _ => java_utf8(bytes),
    }
}

/// `new String(bytes, UTF_8)` — the JDK's decoder (`String.decodeUTF8_UTF16`), which replaces a malformed
/// sequence by U+FFFD where Rust's `from_utf8_lossy` does too, except in how much one replacement covers:
/// a well-formed three-byte encoding of a surrogate (`ED A0 80`) is one replacement here and three there.
/// The replay hash covers this text, so the JDK's rule is the one written.
fn java_utf8(bytes: &[u8]) -> String {
    const REPLACEMENT: char = '\u{FFFD}';
    let continuation = |b: u8| b & 0xC0 == 0x80;
    let mut out = String::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&b1) = bytes.get(at) {
        at += 1;
        match b1 {
            0x00..=0x7F => out.push(char::from(b1)),
            0xC2..=0xDF => match bytes.get(at) {
                Some(&b2) if continuation(b2) => {
                    at += 1;
                    out.push(
                        char::from_u32((u32::from(b1 & 0x1F) << 6) | u32::from(b2 & 0x3F))
                            .unwrap_or(REPLACEMENT),
                    );
                }
                Some(_) => out.push(REPLACEMENT),
                None => {
                    out.push(REPLACEMENT);
                    break;
                }
            },
            0xE0..=0xEF => {
                let overlong = |b2: u8| b1 == 0xE0 && b2 & 0xE0 == 0x80;
                match (bytes.get(at), bytes.get(at + 1)) {
                    (Some(&b2), Some(&b3)) => {
                        if overlong(b2) || !continuation(b2) || !continuation(b3) {
                            out.push(REPLACEMENT);
                            // `malformed3`: one byte when the second is not part of it, else two.
                            at += usize::from(!(overlong(b2) || !continuation(b2)));
                        } else {
                            at += 2;
                            let value = (u32::from(b1 & 0x0F) << 12)
                                | (u32::from(b2 & 0x3F) << 6)
                                | u32::from(b3 & 0x3F);
                            out.push(char::from_u32(value).unwrap_or(REPLACEMENT));
                        }
                    }
                    (Some(&b2), None) if overlong(b2) || !continuation(b2) => out.push(REPLACEMENT),
                    _ => {
                        out.push(REPLACEMENT);
                        break;
                    }
                }
            }
            0xF0..=0xF7 => {
                let bad_second = |b2: u8| {
                    (b1 == 0xF0 && !(0x90..=0xBF).contains(&b2))
                        || (b1 == 0xF4 && b2 & 0xF0 != 0x80)
                        || !continuation(b2)
                };
                match (bytes.get(at), bytes.get(at + 1), bytes.get(at + 2)) {
                    (Some(&b2), Some(&b3), Some(&b4)) => {
                        let value = (u32::from(b1 & 0x07) << 18)
                            | (u32::from(b2 & 0x3F) << 12)
                            | (u32::from(b3 & 0x3F) << 6)
                            | u32::from(b4 & 0x3F);
                        if !continuation(b2)
                            || !continuation(b3)
                            || !continuation(b4)
                            || !(0x1_0000..=0x10_FFFF).contains(&value)
                        {
                            out.push(REPLACEMENT);
                            // `malformed4`: how many of the bytes after the first belong to it.
                            at += if b1 > 0xF4 || bad_second(b2) {
                                0
                            } else if !continuation(b3) {
                                1
                            } else {
                                2
                            };
                        } else {
                            at += 3;
                            out.push(char::from_u32(value).unwrap_or(REPLACEMENT));
                        }
                    }
                    (second, third, _) => {
                        if b1 > 0xF4 || second.is_some_and(|&b2| bad_second(b2)) {
                            out.push(REPLACEMENT);
                            continue;
                        }
                        out.push(REPLACEMENT);
                        if second.is_none() {
                            break;
                        }
                        at += 1;
                        if third.is_some_and(|&b3| !continuation(b3)) {
                            continue;
                        }
                        break;
                    }
                }
            }
            _ => out.push(REPLACEMENT),
        }
    }
    out
}

/// The key a delivery is remembered by: SHA-256 of `<provider>:<body>` — the body, which the signature
/// covers, not a delivery id travelling in a header it does not.
#[must_use]
pub fn delivery_hash(provider: TicketProvider, body: &str) -> String {
    crate::digest::sha256_hex(format!("{}:{body}", provider.wire_name()))
}

/// How a webhook was refused — a problem document, its sentence Java's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WebhookRefusal {
    /// 400.
    #[error("Unsupported provider: {0}")]
    UnsupportedProvider(String),
    /// 401. No more than that: a caller learning which header was wrong learns which tracker we expect.
    #[error("Webhook authentication failed")]
    Rejected,
    /// 403. Said plainly: it lands in the tracker's delivery log, where a broken integration is looked for.
    #[error(
        "The ticket webhook is not configured on this instance: an administrator has to set its secret first"
    )]
    NotConfigured,
    /// 400.
    #[error("Malformed JSON body")]
    Malformed,
}

/// Why a refusal earns an audit entry, before the tally decides whether it gets one.
#[must_use]
pub fn refusal_description(
    provider: TicketProvider,
    secret: &WebhookSecret,
    address: &str,
) -> String {
    let provider = provider.constant();
    match secret {
        WebhookSecret::Absent => {
            format!("Refused {provider} webhook from {address}: no webhook secret is configured")
        }
        WebhookSecret::Unreadable => format!(
            "Refused {provider} webhook: the stored secret cannot be decrypted, from {address}"
        ),
        WebhookSecret::Present(_) => {
            format!("Rejected unsigned or wrongly signed {provider} webhook from {address}")
        }
    }
}

/// What a delivery that was read answers — `TicketingWebhookController.WebhookSyncResult`, its names
/// and its `null`s Java's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookSyncResult {
    pub matched: bool,
    /// The first issue carrying the reference — kept for the integrations that read it.
    pub issue_id: Option<i64>,
    /// Every issue carrying it, oldest first.
    pub issue_ids: Vec<i64>,
    pub ticket_ref: Option<String>,
    pub action_taken: String,
}

impl WebhookSyncResult {
    fn unmatched(ticket_ref: Option<String>, action_taken: impl Into<String>) -> Self {
        Self {
            matched: false,
            issue_id: None,
            issue_ids: Vec::new(),
            ticket_ref,
            action_taken: action_taken.into(),
        }
    }

    /// This exact body was acted on already: a replay, or the tracker's own redelivery — 200, since a
    /// tracker retries an error.
    #[must_use]
    pub fn already_processed() -> Self {
        Self::unmatched(None, "Delivery already processed")
    }

    /// Authenticated and read no further: the tracker's integration is off (decision 0040 §3). 200,
    /// not 409: GitLab disables a webhook after repeated failures, which would leave it broken once
    /// the integration is switched back on.
    #[must_use]
    pub fn ignored(integration_key: &str) -> Self {
        Self::unmatched(
            None,
            format!(
                "{IGNORED_INTEGRATION_DISABLED}: the {integration_key} integration is disabled on this installation and nothing was applied; a platform governor enables it with PUT /api/v1/integrations/{integration_key}/enabled"
            ),
        )
    }

    #[must_use]
    pub fn no_reference() -> Self {
        Self::unmatched(None, "No ticket reference extracted from payload")
    }

    #[must_use]
    pub fn no_matching_issue(ticket_ref: &str) -> Self {
        Self::unmatched(
            Some(ticket_ref.to_owned()),
            "No matching Vectispire issue found",
        )
    }

    /// Every issue synced, each one's action named when there are several.
    #[must_use]
    pub fn synced(ticket_ref: &str, actions: &[(i64, String)]) -> Self {
        let action_taken = match actions {
            [(_, only)] => only.clone(),
            many => many
                .iter()
                .map(|(id, action)| format!("issue {id}: {action}"))
                .collect::<Vec<_>>()
                .join("; "),
        };
        let issue_ids: Vec<i64> = actions.iter().map(|(id, _)| *id).collect();
        Self {
            matched: true,
            issue_id: issue_ids.first().copied(),
            issue_ids,
            ticket_ref: Some(ticket_ref.to_owned()),
            action_taken,
        }
    }
}

/// An issue carrying the reference, as the sync reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketedIssue {
    pub id: i64,
    pub ticket_url: Option<String>,
    /// As stored.
    pub triage_status: Option<String>,
}

/// The configured tracker, as `sameTicket` consults it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tracker {
    pub provider: TicketProvider,
    /// `String.trim()`med.
    pub project: String,
}

/// Whether the issue's ticket is the one the event is about, and not merely one with the same number.
/// A GitHub or GitLab number is a repository's: it matches an issue whose ticket URL is the event's
/// own, or — attached without a URL — one in the repository the integration is configured for. A Jira
/// key or a ServiceNow number carries its namespace already.
#[must_use]
pub fn same_ticket(
    issue: &TicketedIssue,
    event: &TicketEvent,
    provider: TicketProvider,
    tracker: &Tracker,
) -> bool {
    if !matches!(provider, TicketProvider::Github | TicketProvider::Gitlab) {
        return true;
    }
    if let Some(url) = issue
        .ticket_url
        .as_deref()
        .filter(|u| !java_strip(u).is_empty())
    {
        return event.url.as_deref().is_some_and(|event_url| {
            java_equals_ignore_case(
                without_trailing_slash(url),
                without_trailing_slash(event_url),
            )
        });
    }
    tracker.provider == provider
        && !java_strip(&tracker.project).is_empty()
        && event
            .project
            .as_deref()
            .is_some_and(|project| java_equals_ignore_case(&tracker.project, project))
}

fn without_trailing_slash(url: &str) -> &str {
    let trimmed = java_trim(url);
    trimmed.strip_suffix('/').unwrap_or(trimmed)
}

/// What one issue carrying the ticket becomes, as the event says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sync {
    /// A refusal or a false positive on an issue a person settled: nothing changes; the tracker's word
    /// is recorded, as a contradiction when it disagrees (`VECTI-SEC-037`).
    Settled {
        action: String,
        operation: AuditOperation,
        description: String,
    },
    /// A refusal or a false positive, queued for approval as the tracker's request.
    Queue { request: TriageRequest },
    /// Anything else: the tracker's status, recorded.
    Update { action: String, description: String },
}

/// What the tracker said, in the triage's words (decision 0041): an explicit false positive is
/// `not_affected` with `vulnerable_code_not_in_execute_path`; any other refusal — won't fix, declined,
/// `not_planned` — is an accepted exposure, `will_not_fix` with no justification and a proposed review.
#[must_use]
pub fn plan(event: &TicketEvent, provider: TicketProvider, current: Option<&str>) -> Sync {
    let name = provider.constant();
    if !event.refused {
        let claimed = non_blank_author(event)
            .map(|author| {
                format!(
                    " (reported by the tracker as: {})",
                    truncate_utf16(author, CLAIMED_AUTHOR_LENGTH)
                )
            })
            .unwrap_or_default();
        return Sync::Update {
            action: format!("Ticket updated on {name} (status: {})", event.status),
            description: format!(
                "Ticket update received from {name} for {} (status: {}){claimed}",
                event.ticket_ref, event.status
            ),
        };
    }
    let (status, justification) = if event.false_positive {
        (
            TriageStatus::NotAffected,
            Some(VexJustification::VulnerableCodeNotInExecutePath),
        )
    } else {
        (TriageStatus::WillNotFix, None)
    };
    let claimed = non_blank_author(event)
        .map(|author| format!(" (reported by the tracker as: {author})"))
        .unwrap_or_default();
    // Clipped, not refused: the tracker wrote it, nobody here can shorten it, and a refusal would drop
    // the decision it carries over the length of its prose.
    let said = if java_strip(&event.comment).is_empty() {
        format!("Status updated from {name} ticket {}", event.ticket_ref)
    } else {
        event.comment.clone()
    };
    let comment = truncate_utf16(&format!("{said}{claimed}"), MAX_COMMENT_LENGTH).to_owned();
    if let Some(settled) = current
        .and_then(TriageStatus::lenient)
        .filter(|s| s.is_settled())
    {
        let agrees = settled == status;
        let action = if agrees {
            format!("Tracker agrees with the settled decision {settled}; nothing changed")
        } else {
            format!("Tracker says {status}, the issue stays {settled}; nothing changed")
        };
        return Sync::Settled {
            description: format!("{name} ticket {}: {action} — {comment}", event.ticket_ref),
            operation: if agrees {
                AuditOperation::TicketSynced
            } else {
                AuditOperation::TriageContradictedByTracker
            },
            action,
        };
    }
    Sync::Queue {
        request: TriageRequest {
            status: Some(status.wire_name().to_owned()),
            justification: justification.map(|j| j.wire_name().to_owned()),
            comment: Some(comment),
            expires_in_days: (status == TriageStatus::WillNotFix).then_some(PROPOSED_REVIEW_DAYS),
        },
    }
}

/// The action and the audit sentence of a queued request, once written: `stored` is the status the
/// issue holds now (`pending_approval`).
#[must_use]
pub fn queued(
    provider: TicketProvider,
    ticket_ref: &str,
    stored: TriageStatus,
    request: &TriageRequest,
) -> (String, String) {
    let asked = request.status.as_deref().unwrap_or_default();
    let why = request
        .justification
        .as_deref()
        .map_or_else(String::new, |j| format!(", {j}"));
    let action = format!(
        "Queued as {stored} ({asked}{why}) from {}",
        provider.actor()
    );
    let description = format!(
        "Issue triage automatically synchronized from {} ticket {ticket_ref}: {action}",
        provider.constant()
    );
    (action, description)
}

fn non_blank_author(event: &TicketEvent) -> Option<&str> {
    (!java_strip(&event.author).is_empty()).then_some(event.author.as_str())
}

#[cfg(test)]
mod tests;
