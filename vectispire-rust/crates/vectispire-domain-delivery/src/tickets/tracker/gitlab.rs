use super::{
    TrackerConfig, TrackerFailure, TrackerMethod, TrackerRequest, as_text, basic_auth, digits,
};
use serde_json::{Value, json};

pub(super) fn headers(token: &str) -> Vec<(&'static str, String)> {
    vec![("PRIVATE-TOKEN", token.to_owned())]
}

pub(super) fn create(config: &TrackerConfig, title: &str, body: &str) -> TrackerRequest {
    TrackerRequest::post(
        format!(
            "{}/api/v4/projects/{}/issues",
            config.base_url,
            super::form_encode(&config.project)
        ),
        json!({"title": title, "description": body, "labels": config.labels.join(",")}),
    )
}

pub(super) fn created(document: &Value) -> super::Ticket {
    super::Ticket {
        reference: format!("#{}", as_text(document.get("iid"))),
        url: as_text(document.get("web_url")),
    }
}

pub(super) fn closing(config: &TrackerConfig, segment: &str) -> super::Closing {
    // PUT: GitLab's "edit an issue". A POST on this path is not routed.
    super::Closing::Direct(TrackerRequest {
        method: TrackerMethod::Put,
        url: format!(
            "{}/api/v4/projects/{}/issues/{segment}",
            config.base_url,
            super::form_encode(&config.project)
        ),
        body: Some(json!({"state_event": "close"}).to_string()),
    })
}

pub(super) fn token_check(config: &TrackerConfig) -> TrackerRequest {
    TrackerRequest::get(format!(
        "{}/api/v4/personal_access_tokens/self",
        config.base_url
    ))
}

pub(super) fn reference_segment(reference: &str) -> Option<String> {
    let number = reference.strip_prefix('#').unwrap_or(reference);
    digits(number).then(|| number.to_owned())
}

// Unused import guard: keep `basic_auth` / `TrackerFailure` in scope only if needed.
const _: fn(&str, &str) -> String = basic_auth;
const _: fn(String) -> TrackerFailure = TrackerFailure::Refused;
