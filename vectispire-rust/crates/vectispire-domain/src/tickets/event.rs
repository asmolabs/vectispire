//! A tracker's delivery read as an event — `TicketingWebhookService.extractEvent`, field by field, each
//! read as Jackson's `path(…).asText("")` (or `asText(null)` for the two that may be absent) reads it.

use super::TicketProvider;
use crate::json_tree::JsonNode;
use vectispire_kernel::text::java_equals_ignore_case;

/// What the tracker says happened to one ticket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketEvent {
    /// `""` when the payload names none.
    pub ticket_ref: String,
    pub status: String,
    pub comment: String,
    /// The name the payload claims — reported data, never an identity.
    pub author: String,
    /// A refusal or a false positive: either is queued for approval.
    pub refused: bool,
    pub false_positive: bool,
    /// The ticket's own web address — GitHub and GitLab only.
    pub url: Option<String>,
    /// Its repository (`owner/repository`, `group/project`) — GitHub and GitLab only.
    pub project: Option<String>,
}

impl TicketEvent {
    /// `None` for a provider with no reader (`none`): the delivery names no reference.
    #[must_use]
    pub fn extract(provider: TicketProvider, root: &JsonNode) -> Option<Self> {
        let text = |node: &JsonNode| node.text_or_empty();
        let says = |value: &str, words: &[&str]| {
            let lower = value.to_lowercase();
            words.iter().any(|word| lower.contains(word))
        };
        Some(match provider {
            TicketProvider::Gitlab => {
                let attributes = root.path("object_attributes");
                let state = text(attributes.path("state"));
                let title = text(attributes.path("title"));
                let comment = text(attributes.path("description"));
                let false_positive =
                    says(&title, &["false positive"]) || says(&comment, &["false positive"]);
                let wont_fix = java_equals_ignore_case(&state, "closed")
                    && (says(&title, &["wontfix", "won't fix"]) || false_positive);
                Self {
                    ticket_ref: text(attributes.path("iid")),
                    status: state,
                    author: text(root.path("user").path("username")),
                    comment,
                    refused: wont_fix || false_positive,
                    false_positive,
                    url: attributes.path("url").text_or_none(),
                    project: root
                        .path("project")
                        .path("path_with_namespace")
                        .text_or_none(),
                }
            }
            TicketProvider::Github => {
                let issue = root.path("issue");
                let state_reason = text(issue.path("state_reason"));
                let body = text(issue.path("body"));
                // `not_planned` is GitHub's only way to close without completing: it says nothing of
                // reachability, so it is a refusal. Only the words "false positive" make one.
                let false_positive = says(&body, &["false positive"]);
                Self {
                    ticket_ref: text(issue.path("number")),
                    status: text(issue.path("state")),
                    author: text(root.path("sender").path("login")),
                    refused: false_positive
                        || java_equals_ignore_case(&state_reason, "not_planned"),
                    comment: body,
                    false_positive,
                    url: issue.path("html_url").text_or_none(),
                    project: root.path("repository").path("full_name").text_or_none(),
                }
            }
            TicketProvider::Jira => {
                let issue = root.path("issue");
                let fields = issue.path("fields");
                let resolution = text(fields.path("resolution").path("name"));
                let false_positive = says(&resolution, &["false positive", "cannot reproduce"]);
                Self {
                    ticket_ref: text(issue.path("key")),
                    status: text(fields.path("status").path("name")),
                    author: text(root.path("user").path("displayName")),
                    comment: text(root.path("comment").path("body")),
                    refused: false_positive
                        || says(
                            &resolution,
                            &["won't fix", "wontfix", "declined", "rejected"],
                        ),
                    false_positive,
                    url: None,
                    project: None,
                }
            }
            TicketProvider::Servicenow => {
                let number = text(root.path("number"));
                let close_code = text(root.path("close_code"));
                let false_positive = says(&close_code, &["false positive", "not an issue"]);
                Self {
                    ticket_ref: if number.is_empty() {
                        text(root.path("sys_id"))
                    } else {
                        number
                    },
                    status: text(root.path("state")),
                    author: text(root.path("closed_by")),
                    comment: text(root.path("close_notes")),
                    refused: false_positive
                        || says(&close_code, &["won't fix", "risk accepted", "withdrawn"]),
                    false_positive,
                    url: None,
                    project: None,
                }
            }
            TicketProvider::None => return None,
        })
    }
}
