use super::{
    TicketProvider, TrackerConfig, TrackerFailure, TrackerMethod, TrackerRequest, as_text,
    basic_auth, digits,
};
use serde_json::{Value, json};
use vectispire_kernel::text::java_trim;

pub(super) fn headers(config: &TrackerConfig, token: &str) -> Vec<(&'static str, String)> {
    let mut headers = vec![("Accept", "application/json".to_owned())];
    if !config.user.is_empty() {
        headers.push(("Authorization", basic_auth(&config.user, token)));
    }
    headers
}

pub(super) fn create(config: &TrackerConfig, title: &str, body: &str) -> TrackerRequest {
    let mut fields = json!({
        "project": {"key": config.project},
        "summary": title,
        "issuetype": {"name": config.issue_type},
        // Atlassian Document Format: Jira Cloud's v3 API refuses a plain string here.
        "description": atlassian_document(body),
    });
    if !config.labels.is_empty() {
        fields["labels"] = json!(config.labels);
    }
    TrackerRequest::post(
        format!("{}/rest/api/3/issue", config.base_url),
        json!({ "fields": fields }),
    )
}

pub(super) fn created(config: &TrackerConfig, document: &Value) -> super::Ticket {
    let key = as_text(document.get("key"));
    super::Ticket {
        url: if key.is_empty() {
            String::new()
        } else {
            format!("{}/browse/{key}", config.base_url)
        },
        reference: key,
    }
}

pub(super) fn closing(config: &TrackerConfig, segment: &str) -> super::Closing {
    // The transition is asked for, not assumed: ids belong to each project's workflow.
    super::Closing::JiraTransitions(TrackerRequest::get(format!(
        "{}/rest/api/3/issue/{segment}/transitions",
        config.base_url
    )))
}

pub(super) fn transition(
    config: &TrackerConfig,
    reference: &str,
    transitions_url: &str,
    listed: &Value,
) -> Result<TrackerRequest, TrackerFailure> {
    let key =
        super::reference_path(config.provider, reference, &config.project).unwrap_or_default();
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

pub(super) fn reference_segment(reference: &str, project: &str) -> Option<String> {
    let (key, number) = reference.rsplit_once('-')?;
    let mut chars = key.chars();
    let key_ok = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && key.len() <= 32
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
    let in_project = project.trim().is_empty() || key.eq_ignore_ascii_case(java_trim(project));
    (key_ok && digits(number) && in_project).then(|| reference.to_uppercase())
}

fn atlassian_document(body: &str) -> Value {
    let paragraphs: Vec<Value> = body
        .split('\n')
        .filter(|line| !line.trim().is_empty())
        .map(|line| json!({"type": "paragraph", "content": [{"type": "text", "text": line}]}))
        .collect();
    json!({"type": "doc", "version": 1, "content": paragraphs})
}

const _: TicketProvider = TicketProvider::Jira;
