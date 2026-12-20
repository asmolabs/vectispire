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
//! **The dossier** (`GET /api/v1/transparency/dossier.zip`) is this answer and those files under one signed
//! manifest, for the auditor who takes the evidence away. Not audited, unlike the audit dossier: it holds nothing an
//! account did, only what any account reads on this screen.

use crate::auth::{Caller, InstallationReader};
use crate::error::{ApiError, ApiResult};
use crate::signing::Store;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use vectispire_domain::api::{
    BuildIdentity, DatabaseIdentity, Guarantees, OwnSbom, ProtocolRange, SbomPart, ScannerImage,
    ScannerIsolation, Transparency, VulnerabilityDatabase,
};
use vectispire_domain::audit_dossier::Part;
use vectispire_domain::scan_evidence::EvidenceTool;
use vectispire_domain::settings::Setting;
use vectispire_domain::transparency_dossier as dossier;
use vectispire_kernel::text::java_trim;
use vectispire_scanning::container::{Limits, SCRATCH_MEGABYTES};
use vectispire_scanning::images::ScannerImages;
use vectispire_storage::{Engine, migrate, settings_admin};

/// What the catalogue defaults `evidence_retention_days` to, as the purges read it.
const RETENTION_DEFAULT: i64 = 400;

pub(in crate::routes) async fn describe(
    State(state): State<AppState>,
    _caller: Caller<InstallationReader>,
) -> ApiResult<Json<Transparency>> {
    let sboms = own_sboms(&state).await;
    Ok(Json(facts(&state, &sboms).await?))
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
    let (_, bytes) = own_sboms(&state)
        .await
        .into_iter()
        .find(|(carried, _)| *carried == part)
        .ok_or_else(absent)?;
    attachment(bytes, "application/vnd.cyclonedx+json", part.file_name())
}

/// `GET /api/v1/transparency/dossier.zip`: this screen's answer and the SBOMs, under one signed manifest.
pub(in crate::routes) async fn export(
    State(state): State<AppState>,
    caller: Caller<InstallationReader>,
) -> ApiResult<Response> {
    let sboms = own_sboms(&state).await;
    let answer = facts(&state, &sboms).await?;
    let mut parts = vec![
        Part::json(
            "transparency.json",
            "What the installation runs: build, schema, database, agent protocol, scanner images, their isolation, the vulnerability database the newest scan read, the guarantees and a summary of Vectispire's own components — GET /api/v1/transparency",
            &answer,
        )
        .map_err(|e| ApiError::internal(&e))?,
    ];
    for (part, bytes) in sboms {
        parts.push(Part {
            path: part.file_name(),
            description: match part {
                SbomPart::ControlPlane => {
                    "The CycloneDX SBOM of the control plane's binary, from Cargo.lock when the image was built"
                }
                SbomPart::Verifier => {
                    "The CycloneDX SBOM of the offline verifier's binary, from Cargo.lock when the image was built"
                }
                SbomPart::Interface => {
                    "The CycloneDX SBOM of the interface the browser runs (wasm), from Cargo.lock when the image was built"
                }
            },
            bytes,
        });
    }
    let key = state
        .documents
        .signing
        .material(Store::from(&state))
        .await?;
    let key_id = key.key_id();
    let generated_by = caller.actor();
    let taken = state.clock.now();
    let manifest = dossier::manifest(
        &dossier::Facts {
            generated_at: taken,
            generated_by: &generated_by,
            product_version: env!("CARGO_PKG_VERSION"),
            commit: super::build::commit(),
            signing_key_id: &key_id,
        },
        &parts,
    )
    .map_err(|e| ApiError::internal(&e))?;
    let signature = key.sign(&manifest);
    let content = tokio::task::spawn_blocking(move || dossier::zip(&manifest, &signature, &parts))
        .await
        .map_err(|e| ApiError::internal(&e))?;
    attachment(content, "application/zip", &dossier::file_name(taken))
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

/// The SBOMs the image carries, in the parts' order; none when the build carries none.
async fn own_sboms(state: &AppState) -> Vec<(SbomPart, Vec<u8>)> {
    let Some(dir) = &state.documents.own_sbom else {
        return Vec::new();
    };
    let mut carried = Vec::new();
    for part in SbomPart::ALL {
        match tokio::fs::read(dir.join(part.file_name())).await {
            Ok(bytes) => carried.push((*part, bytes)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => tracing::warn!(
                part = part.wire_name(),
                "an SBOM of Vectispire's own could not be read: {error}"
            ),
        }
    }
    carried
}

/// The SBOMs that read as CycloneDX, summed up; `None` when none does.
fn summary(sboms: &[(SbomPart, Vec<u8>)]) -> Option<OwnSbom> {
    let read: Vec<_> = sboms
        .iter()
        .filter_map(|(part, bytes)| match dossier::components(bytes) {
            Ok(components) => Some((*part, components)),
            Err(unreadable) => {
                tracing::warn!(
                    part = part.wire_name(),
                    "an SBOM of Vectispire's own does not read as CycloneDX: {unreadable:?}"
                );
                None
            }
        })
        .collect();
    (!read.is_empty()).then(|| dossier::own_sbom(&read))
}

async fn facts(state: &AppState, sboms: &[(SbomPart, Vec<u8>)]) -> ApiResult<Transparency> {
    let engine = state.db.engine();
    let schema_version = migrate::migrations(engine)?
        .iter()
        .map(|migration| migration.version)
        .max()
        .unwrap_or_default();
    // A database that does not say its version is still this one: the screen says "unknown", it does not fail.
    let version = state.db.server_version().await.ok();
    let snapshot = settings_admin::snapshot(&state.db).await?;
    let evidence_retention_days = vectispire_domain::sla::java_parse_int(java_trim(
        snapshot.value(Setting::EvidenceRetentionDays),
    ))
    .unwrap_or(RETENTION_DEFAULT);
    // The database a scan actually matched against, read from the evidence its executor reported: the agents'
    // hosts hold it, not this process, and a date stated here without a scan would be a guess.
    let vulnerability_database = vectispire_storage::scan_evidence::newest_matcher_run(&state.db)
        .await?
        .map(|run| VulnerabilityDatabase {
            built: vectispire_domain::scan_evidence::database_built(&run.details),
            used_at: run.ended_at,
            grype_version: run.tool_version,
        });
    Ok(Transparency {
        build: BuildIdentity {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            commit: super::build::commit().map(str::to_owned),
        },
        schema_version,
        database: DatabaseIdentity {
            engine: match engine {
                Engine::MySql => "mysql",
                Engine::Postgres => "postgresql",
            }
            .to_owned(),
            version,
        },
        agent_protocol: ProtocolRange {
            oldest: vectispire_domain::agent::OLDEST_SERVED,
            current: vectispire_domain::agent::CURRENT,
        },
        scanners: scanners(&|name| std::env::var(name).ok()),
        isolation: isolation(),
        vulnerability_database,
        guarantees: Guarantees {
            secrets_at_rest: "AES-256-GCM".to_owned(),
            passwords: "Argon2id".to_owned(),
            document_signing: "ECDSA P-256 / SHA-256".to_owned(),
            evidence_retention_days,
        },
        own_sbom: summary(sboms),
    })
}

/// The five scanners in the order a scan runs them, each with the image this process's worker would pull.
pub(crate) fn scanners(lookup: &dyn Fn(&str) -> Option<String>) -> Vec<ScannerImage> {
    let pinned = ScannerImages::pinned();
    let used = ScannerImages::pinned().with_overrides(lookup);
    [
        (EvidenceTool::Syft, used.syft, pinned.syft),
        (EvidenceTool::Grype, used.grype, pinned.grype),
        (EvidenceTool::Gitleaks, used.gitleaks, pinned.gitleaks),
        (EvidenceTool::Semgrep, used.semgrep, pinned.semgrep),
        (EvidenceTool::Checkov, used.checkov, pinned.checkov),
    ]
    .into_iter()
    .map(|(tool, image, shipped)| ScannerImage {
        tool,
        pinned: image == shipped,
        image,
        // Grype alone fetches its database, in a run of its own before the scans read it offline.
        downloads: tool == EvidenceTool::Grype,
    })
    .collect()
}

/// The closed shape of every scanner container, from the scanning crate's own limits.
pub(crate) fn isolation() -> ScannerIsolation {
    let limits = Limits::default_for_host();
    ScannerIsolation {
        network: false,
        read_only_root: true,
        capabilities_dropped: vec!["ALL".to_owned()],
        no_new_privileges: true,
        memory_mib: u64::try_from(limits.memory_bytes / (1024 * 1024)).unwrap_or_default(),
        processes: u64::try_from(limits.pids).unwrap_or_default(),
        timeout_minutes: limits.timeout.as_secs() / 60,
        scratch_mib: SCRATCH_MEGABYTES,
        docker_socket: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A deployment that mirrors an image says so: the screen names the mirror and stops calling it the pin.
    #[test]
    fn a_mirrored_image_is_named_and_not_called_the_pin() {
        let seen = scanners(&|name| {
            (name == "VECTISPIRE_IMAGE_SEMGREP")
                .then(|| "registry.internal/semgrep:1.99".to_owned())
        });
        let semgrep = seen
            .iter()
            .find(|scanner| scanner.tool == EvidenceTool::Semgrep)
            .expect("semgrep");
        assert_eq!(semgrep.image, "registry.internal/semgrep:1.99");
        assert!(!semgrep.pinned);
        assert!(
            seen.iter()
                .filter(|scanner| scanner.tool != EvidenceTool::Semgrep)
                .all(|scanner| scanner.pinned)
        );
        assert_eq!(
            seen.iter().filter(|scanner| scanner.downloads).count(),
            1,
            "grype alone reaches the network"
        );
    }
}
