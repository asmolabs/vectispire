//! `/api/v1/crypto/*` — Java's `CryptoController`, kept identical: what a verifier of a Vectispire document
//! fetches (`cosign verify-blob --key`, `openssl dgst -verify`) and the verification a person asks for.
//!
//! The three published-key routes are **anonymous by necessity**: a consumer verifying a document signed
//! before a rotation needs the key it was signed with, and has no account to ask with. They serve public
//! halves only. Verifying and the cosign helper ask for an account, as in Java.

use crate::auth::{AnyAccount, Caller};
use crate::error::{ApiError, ApiResult};
use crate::extract::Body;
use crate::signing::Store;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::signing::{
    CosignCliHelper, PublishedKey, Verification, VerifyRequest, VerifyResponse,
};

/// A PEM file to save, named as Java names it.
fn pem_file(pem: String, file_name: &str) -> Response {
    let mut response = (StatusCode::OK, pem).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-pem-file"),
    );
    if let Ok(disposition) = HeaderValue::from_str(&format!("attachment; filename=\"{file_name}\""))
    {
        headers.insert(header::CONTENT_DISPOSITION, disposition);
    }
    response
}

/// `GET /api/v1/crypto/public-key.pub`: the key the published list calls active.
pub(in crate::routes) async fn public_key(State(state): State<AppState>) -> ApiResult<Response> {
    let pem = state
        .documents
        .signing
        .active_public_pem(Store::from(&state))
        .await?;
    Ok(pem_file(pem, "vectispire-signing-key.pub"))
}

/// `GET /api/v1/crypto/public-keys`: every key this deployment has signed with, the active one first.
pub(in crate::routes) async fn public_keys(
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<PublishedKey>>> {
    Ok(Json(
        state
            .documents
            .signing
            .published(Store::from(&state))
            .await?,
    ))
}

/// `GET /api/v1/crypto/public-keys/{keyId}.pub`: one of them, as the PEM `cosign verify-blob --key` reads.
pub(in crate::routes) async fn public_key_by_id(
    State(state): State<AppState>,
    Path(file): Path<String>,
) -> ApiResult<Response> {
    // Spring's `{keyId}.pub`: a segment that does not end so is no route of this controller's.
    let Some(key_id) = file.strip_suffix(".pub") else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            ProblemCode::NoSuchRoute,
            "No such route.",
        ));
    };
    let key = state
        .documents
        .signing
        .published_key(Store::from(&state), key_id)
        .await?
        .ok_or_else(|| ApiError::not_found("Signing key not found."))?;
    let prefix: String = key.key_id.chars().take(12).collect();
    Ok(pem_file(
        key.public_key,
        &format!("vectispire-signing-key-{prefix}.pub"),
    ))
}

/// `POST /api/v1/crypto/verify`: against Vectispire's keys, or a key the caller supplies — the answer
/// names the key it was checked against. A missing payload or signature is a 200 saying so, as in Java.
pub(in crate::routes) async fn verify(
    State(state): State<AppState>,
    _caller: Caller<AnyAccount>,
    Body(request): Body<VerifyRequest>,
) -> ApiResult<Json<VerifyResponse>> {
    let (Some(payload), Some(signature)) = (&request.payload, &request.signature) else {
        return Ok(Json(Verification::incomplete().into()));
    };
    let checked = state
        .documents
        .signing
        .verify(
            Store::from(&state),
            payload.as_bytes(),
            signature,
            request.public_key.as_deref(),
        )
        .await?
        .map_err(|unreadable| ApiError::bad_request(unreadable.to_string()))?;
    Ok(Json(checked.into()))
}

/// `GET /api/v1/crypto/cosign-cli-helper`.
pub(in crate::routes) async fn cosign_cli_helper(
    State(state): State<AppState>,
    _caller: Caller<AnyAccount>,
) -> ApiResult<Json<CosignCliHelper>> {
    let key_id = state.documents.signing.key_id(Store::from(&state)).await?;
    Ok(Json(CosignCliHelper::for_key(key_id)))
}
