//! Opening and closing tickets on the configured tracker — Java's `TicketService` and `Tickets`: what a
//! ticket says, which request each tracker is sent, and how its answer is read. Pure: the token, the moment
//! and the answers are parameters, the calls the server's (`tracker`), every one through the outbound guard.
//!
//! **A reference is typed by a person and then pasted into a URL sent with the integration's token.** Each
//! tracker's own grammar is the whole allowance ([`reference_path`]) — digits for GitLab and GitHub, `KEY-123`
//! in the configured project for Jira, a `sys_id` or an incident number for ServiceNow — and what passes is
//! still encoded; the GitHub project is held to `owner/repository` ([`github_repository_path`]). A value read
//! back from a tracker's answer and pasted into the next URL (a ServiceNow `sys_id`, a Jira transition id) is
//! held to its grammar too.

use super::TicketProvider;
use crate::dependency_graph::Directness;
use crate::exports::exportable::FixState;
use crate::issue::{FindingType, Severity};
use crate::outbound::Policy;
use crate::pinned_ca::{PinnedCa, Refused, Subject};
use crate::settings::{Setting, Snapshot};
use serde_json::{Value, json};
use vectispire_kernel::text::{java_trim, truncate_utf16};

/// `Tickets.MAX_TICKETS_PER_SWEEP`: a first pass over a mature backlog would otherwise open several hundred
/// tickets at once — a rate-limiting problem, and above all a social one.
pub const MAX_TICKETS_PER_SWEEP: i64 = 20;

/// How long a description may run inside a ticket body, in UTF-16 units.
const MAX_DESCRIPTION_LENGTH: usize = 1000;

/// `TicketService.TOKEN_CHECK_INTERVAL`: the tracker is asked about its token daily.
pub const TOKEN_CHECK_DAYS: i64 = 1;

/// The resolution reason the sweep closes a ticket with.
pub const RESOLVED_BY_SCAN: &str = "Resolved by clean security scan";

/// The tracker as the settings configure it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackerConfig {
    pub provider: TicketProvider,
    /// `String.trim`, trailing slashes removed.
    pub base_url: String,
    pub project: String,
    /// Jira's and ServiceNow's account, for Basic authentication; blank for none.
    pub user: String,
    pub labels: Vec<String>,
    /// Jira's issue type, as stored.
    pub issue_type: String,
    /// `INTERNAL_ALLOWED` when `ticket_allow_private_url` says so — a self-hosted GitLab or Jira commonly
    /// lives on an internal network — `PUBLIC_ONLY` otherwise. The same policy for the base URL and every
    /// call that follows it.
    pub policy: Policy,
    /// The CA pinned for the tracker (`ticket_ca_pem`), trimmed; empty when none is — the public CAs then.
    pub ca_pem: String,
    /// The configured tracker's integration is switched off (decision 0040 §3).
    pub suspended: bool,
}

impl TrackerConfig {
    #[must_use]
    pub fn of(settings: &Snapshot) -> Self {
        let provider = TicketProvider::configured(Some(settings.value(Setting::TicketProvider)));
        let suspended = provider
            .integration_key()
            .is_some_and(|key| !settings.integration_on(&key));
        Self {
            provider,
            base_url: trim_trailing_slashes(java_trim(settings.value(Setting::TicketBaseUrl))),
            project: java_trim(settings.value(Setting::TicketProject)).to_owned(),
            user: java_trim(settings.value(Setting::TicketUser)).to_owned(),
            labels: parse_labels(settings.value(Setting::TicketLabels)),
            issue_type: settings.value(Setting::TicketIssueType).to_owned(),
            policy: if settings.value(Setting::TicketAllowPrivateUrl) == "true" {
                Policy::InternalAllowed
            } else {
                Policy::PublicOnly
            },
            ca_pem: java_trim(settings.value(Setting::TicketCaPem)).to_owned(),
            suspended,
        }
    }

    /// `TicketService.trust`: the stored CA, **checked current at every use** — the TLS stack does not read a
    /// trust anchor's own dates, and a lapsed CA must not vouch for the tracker. `Ok(None)` when none is
    /// pinned.
    ///
    /// # Errors
    /// The stored text no longer reads, or is no longer valid: the gesture fails and says why, rather than
    /// falling back on the public CAs.
    pub fn trust(
        &self,
        now: vectispire_kernel::instant::Instant,
    ) -> Result<Option<PinnedCa>, Refused> {
        if self.ca_pem.is_empty() {
            return Ok(None);
        }
        PinnedCa::parse(&self.ca_pem, now, Subject::TRACKER).map(Some)
    }

    /// `isConfigured`: a tracker chosen, an address, a project, and a token this installation can read.
    #[must_use]
    pub fn configured(&self, has_token: bool) -> bool {
        self.provider != TicketProvider::None
            && !self.base_url.is_empty()
            && !self.project.is_empty()
            && has_token
    }

    /// `isEnabled`: configured, and not suspended — what every entry that calls the tracker asks first.
    #[must_use]
    pub fn enabled(&self, has_token: bool) -> bool {
        self.configured(has_token) && !self.suspended
    }

    /// How a refusal and a log line name the tracker.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self.provider {
            TicketProvider::Gitlab => "GitLab",
            TicketProvider::Github => "GitHub",
            TicketProvider::Jira => "Jira",
            TicketProvider::Servicenow => "ServiceNow",
            TicketProvider::None => "no tracker",
        }
    }

    /// The headers that carry the token: GitLab's `PRIVATE-TOKEN`, GitHub's bearer and media type, Jira's
    /// Basic when an account is set, ServiceNow's Basic or bearer. Never logged.
    #[must_use]
    pub fn headers(&self, token: &str) -> Vec<(String, String)> {
        let basic = |user: &str| {
            use base64::Engine as _;
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{token}"))
            )
        };
        let pairs: Vec<(&str, String)> = match self.provider {
            TicketProvider::Gitlab => vec![("PRIVATE-TOKEN", token.to_owned())],
            TicketProvider::Github => vec![
                ("Authorization", format!("Bearer {token}")),
                ("Accept", "application/vnd.github+json".to_owned()),
            ],
            TicketProvider::Jira => {
                let mut headers = vec![("Accept", "application/json".to_owned())];
                if !self.user.is_empty() {
                    headers.push(("Authorization", basic(&self.user)));
                }
                headers
            }
            TicketProvider::Servicenow => vec![
                ("Accept", "application/json".to_owned()),
                (
                    "Authorization",
                    if self.user.is_empty() {
                        format!("Bearer {token}")
                    } else {
                        basic(&self.user)
                    },
                ),
            ],
            TicketProvider::None => Vec::new(),
        };
        pairs
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect()
    }

    /// The configured GitHub repository as a path, or the refusal the caller logs and survives — checked
    /// here as well as when saved: a value written straight into the database must not steer the token's
    /// request either.
    fn github_repository(&self) -> Result<String, TrackerFailure> {
        github_repository_path(&self.project).ok_or_else(|| {
            TrackerFailure::Refused(format!(
                "the GitHub project \"{}\" is not an owner/repository pair",
                self.project
            ))
        })
    }

    fn gitlab_project(&self) -> String {
        form_encode(&self.project)
    }

    /// The request that opens a ticket.
    ///
    /// # Errors
    /// [`TrackerFailure::Refused`] for a GitHub project that is not one repository.
    pub fn create(&self, title: &str, body: &str) -> Result<TrackerRequest, TrackerFailure> {
        let base = &self.base_url;
        let labels = &self.labels;
        Ok(match self.provider {
            TicketProvider::Gitlab => TrackerRequest::post(
                format!("{base}/api/v4/projects/{}/issues", self.gitlab_project()),
                json!({"title": title, "description": body, "labels": labels.join(",")}),
            ),
            TicketProvider::Github => {
                let mut payload = json!({"title": title, "body": body});
                if !labels.is_empty() {
                    payload["labels"] = json!(labels);
                }
                TrackerRequest::post(
                    format!("{base}/repos/{}/issues", self.github_repository()?),
                    payload,
                )
            }
            TicketProvider::Jira => {
                let mut fields = json!({
                    "project": {"key": self.project},
                    "summary": title,
                    "issuetype": {"name": self.issue_type},
                    // Atlassian Document Format: Jira Cloud's v3 API refuses a plain string here.
                    "description": atlassian_document(body),
                });
                if !labels.is_empty() {
                    fields["labels"] = json!(labels);
                }
                TrackerRequest::post(
                    format!("{base}/rest/api/3/issue"),
                    json!({ "fields": fields }),
                )
            }
            TicketProvider::Servicenow => TrackerRequest::post(
                format!("{base}/api/now/table/incident"),
                json!({
                    "short_description": title,
                    "description": body,
                    "category": "Security",
                    "urgency": "1",
                    "impact": "1",
                }),
            ),
            TicketProvider::None => {
                return Err(TrackerFailure::Refused(
                    "no tracker is configured".to_owned(),
                ));
            }
        })
    }

    /// The ticket a creation's answer names: GitLab's `#iid` and `web_url`, GitHub's `#number` and
    /// `html_url`, Jira's key and its browse address, ServiceNow's number (its `sys_id` without one) and its
    /// record's address.
    ///
    /// # Errors
    /// [`TrackerFailure::Unreadable`] for an answer that is not JSON.
    pub fn created(&self, answer: &str) -> Result<Ticket, TrackerFailure> {
        let document: Value = serde_json::from_str(answer).map_err(|_| {
            TrackerFailure::Unreadable(
                "The tracker answered with something that is not JSON".to_owned(),
            )
        })?;
        let text =
            |path: &[&str]| as_text(path.iter().try_fold(&document, |node, key| node.get(key)));
        let base = &self.base_url;
        Ok(match self.provider {
            TicketProvider::Gitlab => Ticket {
                reference: format!("#{}", text(&["iid"])),
                url: text(&["web_url"]),
            },
            TicketProvider::Github => Ticket {
                reference: format!("#{}", text(&["number"])),
                url: text(&["html_url"]),
            },
            TicketProvider::Jira => {
                let key = text(&["key"]);
                Ticket {
                    url: if key.is_empty() {
                        String::new()
                    } else {
                        format!("{base}/browse/{key}")
                    },
                    reference: key,
                }
            }
            TicketProvider::Servicenow | TicketProvider::None => {
                let number = text(&["result", "number"]);
                let sys_id = text(&["result", "sys_id"]);
                Ticket {
                    url: format!(
                        "{base}/nav_to.do?uri=incident.do?sys_id={}",
                        if sys_id.is_empty() { &number } else { &sys_id }
                    ),
                    reference: if number.is_empty() { sys_id } else { number },
                }
            }
        })
    }

    /// How a stored reference is closed: the path segment it is held to, then one request — or, for Jira and
    /// a ServiceNow incident number, a lookup first.
    ///
    /// # Errors
    /// [`TrackerFailure::Refused`] for a reference this tracker does not issue in the configured project.
    pub fn closing(&self, reference: &str, reason: &str) -> Result<Closing, TrackerFailure> {
        let segment = reference_path(self.provider, reference, &self.project).ok_or_else(|| {
            TrackerFailure::Refused(format!(
                "it is not a {} reference in project \"{}\"",
                self.provider.constant(),
                self.project
            ))
        })?;
        let base = &self.base_url;
        Ok(match self.provider {
            // PUT: GitLab's "edit an issue". A POST on this path is not routed.
            TicketProvider::Gitlab => Closing::Direct(TrackerRequest {
                method: TrackerMethod::Put,
                url: format!(
                    "{base}/api/v4/projects/{}/issues/{segment}",
                    self.gitlab_project()
                ),
                body: Some(json!({"state_event": "close"}).to_string()),
            }),
            // PATCH, the verb GitHub documents for "update an issue".
            TicketProvider::Github => Closing::Direct(TrackerRequest {
                method: TrackerMethod::Patch,
                url: format!(
                    "{base}/repos/{}/issues/{segment}",
                    self.github_repository()?
                ),
                body: Some(json!({"state": "closed", "state_reason": "completed"}).to_string()),
            }),
            // The transition is asked for, not assumed: ids belong to each project's workflow.
            TicketProvider::Jira => Closing::JiraTransitions(TrackerRequest::get(format!(
                "{base}/rest/api/3/issue/{segment}/transitions"
            ))),
            TicketProvider::Servicenow if is_sys_id(&segment) => {
                Closing::Direct(self.close_incident(&segment, reason))
            }
            // The Table API addresses a record by `sys_id` only: a number is resolved first.
            TicketProvider::Servicenow => Closing::ServiceNowLookup(TrackerRequest::get(format!(
                "{base}/api/now/table/incident?sysparm_query={}&sysparm_fields=sys_id&sysparm_limit=1",
                form_encode(&format!("number={segment}"))
            ))),
            TicketProvider::None => {
                return Err(TrackerFailure::Refused(
                    "no tracker is configured".to_owned(),
                ));
            }
        })
    }

    /// Jira's transition to a done status, from the transitions it lists for the issue.
    ///
    /// # Errors
    /// [`TrackerFailure::Refused`] when none leads to a done status, or its id is not a number.
    pub fn jira_transition(
        &self,
        reference: &str,
        transitions_url: &str,
        listed: &Value,
    ) -> Result<TrackerRequest, TrackerFailure> {
        let key = reference_path(self.provider, reference, &self.project).unwrap_or_default();
        let transition = listed
            .get("transitions")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find(|candidate| {
                candidate
                    .pointer("/to/statusCategory/key")
                    .map(|key| as_text(Some(key)))
                    .is_some_and(|key| key == "done")
            })
            .map(|candidate| as_text(candidate.get("id")))
            .filter(|id| (1..=10).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit()))
            .ok_or_else(|| {
                TrackerFailure::Refused(format!(
                    "No transition to a done status is available for {key} in its workflow; it was left open."
                ))
            })?;
        Ok(TrackerRequest {
            method: TrackerMethod::Post,
            url: transitions_url.to_owned(),
            body: Some(json!({"transition": {"id": transition}}).to_string()),
        })
    }

    /// The incident's close, once its `sys_id` is known.
    #[must_use]
    pub fn close_incident(&self, sys_id: &str, reason: &str) -> TrackerRequest {
        TrackerRequest {
            method: TrackerMethod::Patch,
            url: format!("{}/api/now/table/incident/{sys_id}", self.base_url),
            body: Some(
                json!({
                    "state": "6",
                    "close_code": "Solved (Permanently)",
                    "close_notes": format!("Resolved by Vectispire: {reason}"),
                })
                .to_string(),
            ),
        }
    }

    /// The `sys_id` a number lookup answered — checked before it becomes a path segment: an answer pasted
    /// into the next URL unchecked would let whoever controls the tracker's response steer the token.
    ///
    /// # Errors
    /// [`TrackerFailure::Refused`] when the answer names no usable `sys_id`.
    pub fn sys_id_of(found: &Value, number: &str) -> Result<String, TrackerFailure> {
        let sys_id = as_text(found.pointer("/result/0/sys_id"));
        if is_sys_id(&sys_id) {
            Ok(sys_id)
        } else {
            Err(TrackerFailure::Refused(format!(
                "ServiceNow returned no usable sys_id for incident {number}."
            )))
        }
    }

    /// The request that asks GitLab or GitHub about the token; Jira and ServiceNow have no reliable way to
    /// say, and are not asked.
    ///
    /// # Errors
    /// [`TrackerFailure::Refused`] for a GitHub project that is not one repository.
    pub fn token_check(&self) -> Result<Option<TrackerRequest>, TrackerFailure> {
        Ok(match self.provider {
            TicketProvider::Gitlab => Some(TrackerRequest::get(format!(
                "{}/api/v4/personal_access_tokens/self",
                self.base_url
            ))),
            TicketProvider::Github => Some(TrackerRequest::get(format!(
                "{}/repos/{}",
                self.base_url,
                self.github_repository()?
            ))),
            TicketProvider::Jira | TicketProvider::Servicenow | TicketProvider::None => None,
        })
    }
}

/// A verb a tracker call uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackerMethod {
    Get,
    Post,
    Put,
    Patch,
}

/// One call to the tracker, before its headers: the token is the server's to add.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackerRequest {
    pub method: TrackerMethod,
    pub url: String,
    /// The JSON body; `None` for a `GET`.
    pub body: Option<String>,
}

impl TrackerRequest {
    fn post(url: String, body: Value) -> Self {
        Self {
            method: TrackerMethod::Post,
            url,
            body: Some(body.to_string()),
        }
    }

    fn get(url: String) -> Self {
        Self {
            method: TrackerMethod::Get,
            url,
            body: None,
        }
    }
}

/// How a ticket is closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Closing {
    /// One request does it.
    Direct(TrackerRequest),
    /// Jira: the transitions listed first, then the one to a done status taken.
    JiraTransitions(TrackerRequest),
    /// ServiceNow: the incident's `sys_id` read from its number first.
    ServiceNowLookup(TrackerRequest),
}

/// A ticket as the tracker names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ticket {
    /// What the tracker calls it.
    pub reference: String,
    /// Where a person goes to read it.
    pub url: String,
}

/// Why a call to the tracker did nothing. Never thrown out of the sweep: an unreachable tracker must not
/// stop the other jobs that share the tick.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TrackerFailure {
    /// Refused before anything was sent, or by what an answer said.
    #[error("{0}")]
    Refused(String),
    /// The answer could not be read.
    #[error("{0}")]
    Unreadable(String),
}

/// `JsonNode.asText("")` on a node that may be missing: a string's value, a number's or a boolean's text,
/// `""` for anything else.
fn as_text(node: Option<&Value>) -> String {
    match node {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Bool(flag)) => flag.to_string(),
        _ => String::new(),
    }
}

fn atlassian_document(body: &str) -> Value {
    let paragraphs: Vec<Value> = body
        .split('\n')
        .filter(|line| !line.trim().is_empty())
        .map(|line| json!({"type": "paragraph", "content": [{"type": "text", "text": line}]}))
        .collect();
    json!({"type": "doc", "version": 1, "content": paragraphs})
}

fn trim_trailing_slashes(url: &str) -> String {
    url.trim_end_matches('/').to_owned()
}

/// `Tickets.parseLabels`: comma-separated, each trimmed, the empty ones dropped.
#[must_use]
pub fn parse_labels(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(java_trim)
        .filter(|label| !label.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `URLEncoder.encode(value, UTF_8)`: a form encoder — letters, digits and `.-*_` as they are, a space as
/// `+`, everything else `%XX` in upper case.
#[must_use]
pub fn form_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'*' | b'_' => {
                out.push(char::from(byte));
            }
            b' ' => out.push('+'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

fn is_sys_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `Tickets.githubRepositoryPath`: `owner/repository` by GitHub's own grammar, each name encoded; `.` and
/// `..` refused, which a server would resolve as a step up the path.
#[must_use]
pub fn github_repository_path(project: &str) -> Option<String> {
    let (owner, repository) = java_trim(project).split_once('/')?;
    let owner_ok = !owner.is_empty()
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let repository_ok = !repository.is_empty()
        && repository
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !owner_ok || !repository_ok || repository == "." || repository == ".." {
        return None;
    }
    Some(format!(
        "{}/{}",
        form_encode(owner),
        form_encode(repository)
    ))
}

/// `Tickets.referencePath`: the path segment a reference becomes in a call to the tracker, or `None` when it
/// is not a reference that tracker issues — for Jira, in the configured project (case aside; a blank
/// project checks the syntax alone).
#[must_use]
pub fn reference_path(provider: TicketProvider, reference: &str, project: &str) -> Option<String> {
    let reference = java_trim(reference);
    let digits = |s: &str| (1..=10).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
    let segment = match provider {
        TicketProvider::Gitlab | TicketProvider::Github => {
            let number = reference.strip_prefix('#').unwrap_or(reference);
            digits(number).then(|| number.to_owned())
        }
        TicketProvider::Jira => {
            let (key, number) = reference.rsplit_once('-')?;
            let mut chars = key.chars();
            let key_ok = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
                && key.len() <= 32
                && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
            let in_project =
                project.trim().is_empty() || key.eq_ignore_ascii_case(java_trim(project));
            (key_ok && digits(number) && in_project).then(|| reference.to_uppercase())
        }
        TicketProvider::Servicenow => {
            let number_ok = {
                let letters = reference.bytes().take_while(u8::is_ascii_uppercase).count();
                let rest = &reference[letters..];
                (2..=8).contains(&letters)
                    && (4..=12).contains(&rest.len())
                    && rest.bytes().all(|b| b.is_ascii_digit())
            };
            (is_sys_id(reference) || number_ok).then(|| reference.to_owned())
        }
        TicketProvider::None => None,
    }?;
    Some(form_encode(&segment))
}

/// `TrackerTicketReferences.refusal`: why a person may not attach this reference — `None` when the configured
/// tracker issues such a reference, or when no tracker is configured and the reference is only a label.
#[must_use]
pub fn reference_refusal(
    provider: TicketProvider,
    reference: &str,
    project: &str,
) -> Option<String> {
    if provider == TicketProvider::None || reference_path(provider, reference, project).is_some() {
        return None;
    }
    Some(format!(
        "\"{reference}\" is not a {} reference{}.",
        provider.wire_name(),
        if provider == TicketProvider::Jira && !project.trim().is_empty() {
            format!(" in project {project}")
        } else {
            String::new()
        }
    ))
}

// ------------------------------------------------------------------------------------- what it says

/// What the formatting reads from an issue — `Tickets.TicketableIssue`.
#[derive(Debug, Clone, PartialEq)]
pub struct TicketableIssue {
    pub id: i64,
    pub kind: FindingType,
    pub identifier: Option<String>,
    pub severity: Severity,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub fix_versions: Option<String>,
    pub fix_state: FixState,
    pub directness: Directness,
    pub file_path: Option<String>,
    pub line: Option<i32>,
    pub kev: bool,
    pub epss_score: Option<f64>,
    pub link: Option<String>,
    pub description: Option<String>,
    pub fingerprint: String,
}

fn blank(value: Option<&str>) -> bool {
    value.is_none_or(|v| vectispire_kernel::text::java_strip(v).is_empty())
}

/// `Tickets.title`: short enough for a ticket list, precise enough to be searchable.
#[must_use]
pub fn title(issue: &TicketableIssue, target_name: &str) -> String {
    let subject = if blank(issue.identifier.as_deref()) {
        issue.kind.wire_name()
    } else {
        issue.identifier.as_deref().unwrap_or_default()
    };
    let component = if blank(issue.package_name.as_deref()) {
        String::new()
    } else {
        format!(" — {}", issue.package_name.as_deref().unwrap_or_default())
    };
    format!(
        "[Vectispire][{}] {subject}{component} ({target_name})",
        issue.severity.wire_name().to_uppercase()
    )
}

/// `Tickets.body`: written for whoever picks it up with no context, the fixed version first among the
/// details.
#[must_use]
pub fn body(issue: &TicketableIssue, target_name: &str) -> String {
    let text = |value: &Option<String>| value.clone().unwrap_or_default();
    let mut lines = vec![
        format!("Detected by Vectispire on **{target_name}**."),
        String::new(),
        format!("- Type: {}", issue.kind.wire_name()),
        format!(
            "- Identifier: {}",
            if blank(issue.identifier.as_deref()) {
                "—".to_owned()
            } else {
                text(&issue.identifier)
            }
        ),
        format!("- Severity: {}", issue.severity.wire_name()),
    ];
    if !blank(issue.fix_versions.as_deref()) {
        lines.push(format!("- **Fixed in: {}**", text(&issue.fix_versions)));
    } else if matches!(issue.fix_state, FixState::NotFixed | FixState::WontFix) {
        lines.push("- No published fix to date".to_owned());
    }
    if !blank(issue.package_name.as_deref()) {
        lines.push(format!(
            "- Component: {}{}",
            text(&issue.package_name),
            if blank(issue.package_version.as_deref()) {
                String::new()
            } else {
                format!(" {}", text(&issue.package_version))
            }
        ));
    }
    match issue.directness {
        Directness::Direct => {
            lines.push("- Dependency: direct (declared by the project)".to_owned());
        }
        Directness::Transitive => lines.push("- Dependency: transitive".to_owned()),
        Directness::Unknown => {}
    }
    if !blank(issue.file_path.as_deref()) {
        lines.push(format!(
            "- Location: {}{}",
            text(&issue.file_path),
            issue
                .line
                .map(|line| format!(":{line}"))
                .unwrap_or_default()
        ));
    }
    if issue.kev {
        lines.push("- ⚠️ Known active exploitation (CISA KEV catalog)".to_owned());
    }
    if let Some(epss) = issue.epss_score {
        lines.push(format!(
            "- Exploitation probability (EPSS): {}%",
            java_one_decimal(epss * 100.0)
        ));
    }
    if !blank(issue.link.as_deref()) {
        lines.push(format!("- Reference: {}", text(&issue.link)));
    }
    if let Some(description) = issue.description.as_deref().filter(|d| !blank(Some(d))) {
        // Truncated: a CVE description can run to several kilobytes.
        lines.push(String::new());
        lines.push(truncate_utf16(description, MAX_DESCRIPTION_LENGTH).to_owned());
    }
    lines.push(String::new());
    lines.push(format!(
        "Vectispire issue #{} — fingerprint `{}`.",
        issue.id, issue.fingerprint
    ));
    lines.push(
        "This ticket was opened because this issue would fail a build under the gate policy in force for this target."
            .to_owned(),
    );
    lines.join("\n")
}

/// `String.format(Locale.ROOT, "%.1f", value)`: the shortest decimal that reads back as `value`, rounded
/// half up to one decimal — not the exact binary value rounded half to even, which `format!` writes
/// (`6.25` is `6.3` in Java, `6.2` from `format!("{:.1}")`). JVM-proven (`parity/Tickets.java`).
#[must_use]
pub fn java_one_decimal(value: f64) -> String {
    if value.is_nan() {
        return "NaN".to_owned();
    }
    if value.is_infinite() {
        return if value > 0.0 { "Infinity" } else { "-Infinity" }.to_owned();
    }
    // `Display` writes the shortest round-trip digits, never in scientific notation.
    let shortest = format!("{}", value.abs());
    let (integer, fraction) = shortest.split_once('.').unwrap_or((&shortest, ""));
    let mut fraction = fraction.bytes().map(|b| b - b'0');
    let tenth = fraction.next().unwrap_or(0);
    let rounds_up = fraction.next().unwrap_or(0) >= 5;
    // The integer and the tenth as one decimal number, incremented by a tenth when it rounds up.
    let mut digits: Vec<u8> = integer.bytes().map(|b| b - b'0').chain([tenth]).collect();
    if rounds_up {
        let mut carry = true;
        for digit in digits.iter_mut().rev() {
            if !carry {
                break;
            }
            *digit = (*digit + 1) % 10;
            carry = *digit == 0;
        }
        if carry {
            digits.insert(0, 1);
        }
    }
    let (whole, tenth) = digits.split_at(digits.len() - 1);
    let whole: String = whole.iter().map(|d| char::from(b'0' + d)).collect();
    let sign = if value.is_sign_negative() { "-" } else { "" };
    format!("{sign}{whole}.{}", tenth[0])
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_reference_is_held_to_its_trackers_grammar() {
        assert_eq!(
            reference_path(TicketProvider::Gitlab, " #42 ", ""),
            Some("42".to_owned())
        );
        assert_eq!(
            reference_path(TicketProvider::Github, "42/comments", ""),
            None
        );
        assert_eq!(
            reference_path(TicketProvider::Jira, "sec-12", "SEC"),
            Some("SEC-12".to_owned())
        );
        assert_eq!(reference_path(TicketProvider::Jira, "OPS-12", "SEC"), None);
        assert_eq!(
            reference_path(TicketProvider::Servicenow, "INC0012345", ""),
            Some("INC0012345".to_owned())
        );
        assert_eq!(
            reference_path(
                TicketProvider::Servicenow,
                "../../../../api/now/table/sys_user?",
                ""
            ),
            None
        );
        assert_eq!(
            github_repository_path("acme/api"),
            Some("acme/api".to_owned())
        );
        assert_eq!(github_repository_path("acme/.."), None);
        assert_eq!(github_repository_path("acme/api/issues/12/comments#"), None);
    }

    #[test]
    fn one_decimal_rounds_the_shortest_decimal_half_up() {
        assert_eq!(java_one_decimal(6.25), "6.3");
        assert_eq!(java_one_decimal(0.043), "0.0");
        assert_eq!(java_one_decimal(0.05), "0.1");
        assert_eq!(java_one_decimal(99.95), "100.0");
        assert_eq!(java_one_decimal(12.0), "12.0");
        assert_eq!(java_one_decimal(0.0), "0.0");
    }
}
