use super::{
    TrackerConfig, TrackerFailure, TrackerMethod, TrackerRequest, as_text, basic_auth, form_encode,
};
use serde_json::{Value, json};

pub(super) fn headers(config: &TrackerConfig, token: &str) -> Vec<(&'static str, String)> {
    vec![
        ("Accept", "application/json".to_owned()),
        (
            "Authorization",
            if config.user.is_empty() {
                format!("Bearer {token}")
            } else {
                basic_auth(&config.user, token)
            },
        ),
    ]
}

pub(super) fn create(config: &TrackerConfig, title: &str, body: &str) -> TrackerRequest {
    TrackerRequest::post(
        format!("{}/api/now/table/incident", config.base_url),
        json!({
            "short_description": title,
            "description": body,
            "category": "Security",
            "urgency": "1",
            "impact": "1",
        }),
    )
}

pub(super) fn created(config: &TrackerConfig, document: &Value) -> super::Ticket {
    let number = as_text(document.get("result").and_then(|r| r.get("number")));
    let sys_id = as_text(document.get("result").and_then(|r| r.get("sys_id")));
    super::Ticket {
        url: format!(
            "{}/nav_to.do?uri=incident.do?sys_id={}",
            config.base_url,
            if sys_id.is_empty() { &number } else { &sys_id }
        ),
        reference: if number.is_empty() { sys_id } else { number },
    }
}

pub(super) fn closing(config: &TrackerConfig, segment: &str, reason: &str) -> super::Closing {
    if is_sys_id(segment) {
        super::Closing::Direct(close_incident(config, segment, reason))
    } else {
        // The Table API addresses a record by `sys_id` only: a number is resolved first.
        super::Closing::ServiceNowLookup(TrackerRequest::get(format!(
            "{}/api/now/table/incident?sysparm_query={}&sysparm_fields=sys_id&sysparm_limit=1",
            config.base_url,
            form_encode(&format!("number={segment}"))
        )))
    }
}

pub(super) fn close_incident(config: &TrackerConfig, sys_id: &str, reason: &str) -> TrackerRequest {
    TrackerRequest {
        method: TrackerMethod::Patch,
        url: format!("{}/api/now/table/incident/{sys_id}", config.base_url),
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

pub(super) fn sys_id_of(found: &Value, number: &str) -> Result<String, TrackerFailure> {
    let sys_id = as_text(found.pointer("/result/0/sys_id"));
    if is_sys_id(&sys_id) {
        Ok(sys_id)
    } else {
        Err(TrackerFailure::Refused(format!(
            "ServiceNow returned no usable sys_id for incident {number}."
        )))
    }
}

pub(super) fn reference_segment(reference: &str) -> Option<String> {
    let number_ok = {
        let letters = reference.bytes().take_while(u8::is_ascii_uppercase).count();
        let rest = &reference[letters..];
        (2..=8).contains(&letters)
            && (4..=12).contains(&rest.len())
            && rest.bytes().all(|b| b.is_ascii_digit())
    };
    (is_sys_id(reference) || number_ok).then(|| reference.to_owned())
}

pub(super) fn is_sys_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
