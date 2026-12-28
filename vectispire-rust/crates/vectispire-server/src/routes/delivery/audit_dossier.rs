//! `GET /api/v1/audit-log/dossier.zip?from=&to=` — the audit dossier of a period (lot I §4): the exceptions and
//! their decisions, the standing rules, every triage decision of the period, the audit trail of the period with
//! the whole chain's verification, the targets' coverage and the scanner versions, under one signed manifest
//! (`vectispire_domain::audit_dossier`).
//!
//! **The audit trail's readers** — the governance readers and the audit reader (`Caller<AuditLogReader>`) — and
//! the whole estate for each of them, as the trail is: the dossier is what an auditor tests the exception control
//! on, and one narrowed to some targets would read as complete. A session only: an archive of every account's
//! actions is not a pipeline's to fetch with a key.
//!
//! The reads, the manifest, its signature and the audit entry are `audit_dossier_service`'s.
//!
//! **Signed as a scan's evidence is**: one key looked up once for the manifest's `signing_key_id` and its
//! signature. Audited `AUDIT_DOSSIER_EXPORTED` once the archive exists, with the manifest's SHA-256 — the entry
//! a SOC matches the file it later finds against.

use crate::audit_dossier_service as service;
use crate::auth::{Actor, AuditLogReader, Caller};
use crate::error::{ApiError, ApiResult};
use crate::extract::Params;
use crate::state::AppState;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use vectispire_domain::audit_dossier::{self as dossier, InvalidPeriod, Period};

impl From<InvalidPeriod> for ApiError {
    fn from(error: InvalidPeriod) -> Self {
        Self::bad_request(error.to_string())
    }
}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct DossierQuery {
    /// The first day of the period, `YYYY-MM-DD`, UTC.
    from: Option<String>,
    /// The last day of the period, included whole, `YYYY-MM-DD`, UTC.
    to: Option<String>,
}

/// `GET /api/v1/audit-log/dossier.zip`: the signed audit dossier of `from`..`to`, both days included.
pub(in crate::routes) async fn export(
    State(state): State<AppState>,
    caller: Caller<AuditLogReader>,
    Params(query): Params<DossierQuery>,
) -> ApiResult<Response> {
    let period = Period::parse(query.from.as_deref(), query.to.as_deref())?;
    let content = service::export(&state, &Actor::from(&caller), period).await?;
    let file_name = dossier::file_name(&period);
    let mut response = (StatusCode::OK, content).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/zip"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    let disposition = HeaderValue::from_str(&format!(
        "attachment; filename=\"{file_name}\"; filename*=UTF-8''{file_name}"
    ))
    .map_err(|e| ApiError::internal(&e))?;
    headers.insert(header::CONTENT_DISPOSITION, disposition);
    Ok(response)
}
