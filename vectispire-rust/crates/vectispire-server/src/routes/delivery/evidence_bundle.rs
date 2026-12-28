//! `GET /api/v1/compliance/evidence-bundle.zip` — Java's `EvidenceVaultService` behind
//! `ComplianceController.exportEvidenceBundle`: **a CI/CD contract** (an export key archives it on a
//! schedule), the governance readers' — the archive carries the whole audit trail, which
//! `/api/v1/audit-log` reserves to them.
//!
//! **Within the caller's allowance**: every section is read through the caller's visibility. A credential
//! restricted to some targets takes its own archive — and the two sections that belong to no target (the
//! audit trail, the monthly verdicts) are **withheld and listed with their reason**, so the archive reads
//! as partial by design rather than broken. Audited `REPORT_EXPORTED` **before** the archive is built, as
//! Java does, which puts the export's own entry inside the trail it carries.
//!
//! What a client verifies is `manifest.json` — every entry's size and SHA-256, its byte form Java's (JVM-
//! proven) — and `manifest.json.sig`, signed by the instance's document key (`crate::signing`); each VEX
//! document carries its own detached signature. Section 15, the OWASP Top 10 grid, is computed when the
//! archive is built, over the caller's visibility, with each category's declaration.
//!
//! The entry, the sections and the signatures are `evidence_bundle_service`'s; the allowance is the one the
//! request was admitted with.

use crate::auth::{Actor, ExportScope, GovernanceReader, Scoped};
use crate::error::ApiResult;
use crate::evidence_bundle_service as service;
use crate::state::AppState;
use axum::extract::State;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};

/// `GET /api/v1/compliance/evidence-bundle.zip`.
pub(in crate::routes) async fn export(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<GovernanceReader, ExportScope>,
) -> ApiResult<Response> {
    let archive = service::export(&state, &Actor::from(&caller), &allowance).await?;
    let mut response = archive.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/zip"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"vectispire-audit-evidence-bundle.zip\""),
    );
    Ok(response)
}
