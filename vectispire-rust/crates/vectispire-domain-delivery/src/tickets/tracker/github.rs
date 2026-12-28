use super::{
    TrackerConfig, TrackerFailure, TrackerMethod, TrackerRequest, as_text, digits, form_encode,
};
use serde_json::{Value, json};
use vectispire_kernel::text::java_trim;

pub(super) fn headers(token: &str) -> Vec<(&'static str, String)> {
    vec![
        ("Authorization", format!("Bearer {token}")),
        ("Accept", "application/vnd.github+json".to_owned()),
    ]
}

/// The configured GitHub repository as a path, or the refusal the caller logs and survives — checked
/// here as well as when saved: a value written straight into the database must not steer the token's
/// request either.
pub(super) fn repository(project: &str) -> Result<String, TrackerFailure> {
    github_repository_path(project).ok_or_else(|| {
        TrackerFailure::Refused(format!(
            "the GitHub project \"{project}\" is not an owner/repository pair"
        ))
    })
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

pub(super) fn create(
    config: &TrackerConfig,
    title: &str,
    body: &str,
) -> Result<TrackerRequest, TrackerFailure> {
    let mut payload = json!({"title": title, "body": body});
    if !config.labels.is_empty() {
        payload["labels"] = json!(config.labels);
    }
    Ok(TrackerRequest::post(
        format!(
            "{}/repos/{}/issues",
            config.base_url,
            repository(&config.project)?
        ),
        payload,
    ))
}

pub(super) fn created(document: &Value) -> super::Ticket {
    super::Ticket {
        reference: format!("#{}", as_text(document.get("number"))),
        url: as_text(document.get("html_url")),
    }
}

pub(super) fn closing(
    config: &TrackerConfig,
    segment: &str,
) -> Result<super::Closing, TrackerFailure> {
    // PATCH, the verb GitHub documents for "update an issue".
    Ok(super::Closing::Direct(TrackerRequest {
        method: TrackerMethod::Patch,
        url: format!(
            "{}/repos/{}/issues/{segment}",
            config.base_url,
            repository(&config.project)?
        ),
        body: Some(json!({"state": "closed", "state_reason": "completed"}).to_string()),
    }))
}

pub(super) fn token_check(config: &TrackerConfig) -> Result<TrackerRequest, TrackerFailure> {
    Ok(TrackerRequest::get(format!(
        "{}/repos/{}",
        config.base_url,
        repository(&config.project)?
    )))
}

pub(super) fn reference_segment(reference: &str) -> Option<String> {
    let number = reference.strip_prefix('#').unwrap_or(reference);
    digits(number).then(|| number.to_owned())
}
