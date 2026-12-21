//! `GET /api/v1/transparency` — what this installation runs, with what, isolated how: the screen an external
//! auditor reads instead of asking for a shell on the host.
//!
//! **Signed in, as the build identity is** ([`super::build`]): exact versions and digests tell somebody who has not
//! signed in which published defects this server carries. Any account reads it, **the audit reader included** — an
//! external auditor's first question — and it names nothing of a target, so no visibility is resolved.
//!
//! **Read off the code, not restated**: the pins are `vectispire_scanning::images`', the isolation is the closed
//! shape `vectispire_scanning::docker` creates every container in, the protocol range is the agent module's. A
//! constant restated here would go on saying what the binary no longer does. The closed flags — no network, a
//! read-only root, every capability dropped, no new privilege, no Docker socket — are the one exception: they are
//! JSON in `docker.rs` and in `kubernetes/pods.rs`, never a value, and a change there is a change of this answer
//! too. Only four things are read at the call: the database's own
//! version, the evidence window, the matcher's database as the newest scan's evidence describes it, and an image a deployment mirrored (`VECTISPIRE_IMAGE_*`) — an image's name, never
//! another variable's value.
//!
//! **Vectispire's own components** are the CycloneDX SBOMs the image was built with (`VECTISPIRE_SBOM_DIR`,
//! `vectispire_domain::transparency_dossier`), served as they are — `GET /api/v1/transparency/sbom/{part}` — and
//! summed up in the answer. A build without them says so (`ownSbom: null`); a file there that does not read as
//! CycloneDX is left out of the summary and logged, never replaced by a list composed here.
//!
//! **Two details are an administrator's and the audit reader's** (RC 1 review, S-8): the registry a deployment
//! mirrors a scanner image from, and the database's exact version. To anybody else the mirror is the image's
//! repository and tag without its registry — still not the pin, still said to be replaced — and the version is its
//! major one: an internal host name maps the network, an exact version names the published defects to try, and
//! neither is what a developer or a champion reads this screen for. `transparency_service::Detail::of` decides it
//! once, for the screen and for the dossier alike.
//!
//! **The dossier** (`GET /api/v1/transparency/dossier.zip`) is this answer and those files under one signed
//! manifest, for the auditor who takes the evidence away. Not audited, unlike the audit dossier: it holds nothing an
//! account did, only what its reader sees on this screen. **Five per account in ten minutes**
//! (`Ceiling::TRANSPARENCY_DOSSIER`, counted across instances): each is a signature by the installation's key,
//! which a loop should not be able to ask for at will.
//!
//! Every reading, the ceiling and the signature are [`crate::transparency_service`]'s; a handler names the part,
//! calls it and sets the attachment's headers.

use crate::auth::{Actor, Caller, InstallationReader};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::transparency_service as service;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use vectispire_domain::api::{SbomPart, Transparency};

pub(in crate::routes) async fn describe(
    State(state): State<AppState>,
    caller: Caller<InstallationReader>,
) -> ApiResult<Json<Transparency>> {
    Ok(Json(service::describe(&state, caller.account.role).await?))
}

/// `GET /api/v1/transparency/sbom/{part}`: one SBOM of Vectispire's own, as the image carries it. 404 for a part
/// this build does not carry.
pub(in crate::routes) async fn sbom(
    State(state): State<AppState>,
    _caller: Caller<InstallationReader>,
    Path(part): Path<String>,
) -> ApiResult<Response> {
    let absent = || ApiError::not_found("This build carries no such SBOM.");
    let part = SbomPart::from_wire(&part).ok_or_else(absent)?;
    let bytes = service::sbom(&state, part).await.ok_or_else(absent)?;
    attachment(bytes, "application/vnd.cyclonedx+json", part.file_name())
}

/// `GET /api/v1/transparency/dossier.zip`: this screen's answer and the SBOMs, under one signed manifest.
pub(in crate::routes) async fn export(
    State(state): State<AppState>,
    caller: Caller<InstallationReader>,
) -> ApiResult<Response> {
    let (content, name) = service::export(&state, &Actor::from(&caller)).await?;
    attachment(content, "application/zip", &name)
}

fn attachment(bytes: Vec<u8>, content_type: &'static str, name: &str) -> ApiResult<Response> {
    let mut response = (StatusCode::OK, bytes).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    let disposition = HeaderValue::from_str(&format!("attachment; filename=\"{name}\""))
        .map_err(|e| ApiError::internal(&e))?;
    headers.insert(header::CONTENT_DISPOSITION, disposition);
    Ok(response)
}
