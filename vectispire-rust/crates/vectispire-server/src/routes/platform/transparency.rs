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

use crate::auth::{Caller, InstallationReader};
use crate::error::ApiResult;
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use vectispire_domain::api::{
    BuildIdentity, DatabaseIdentity, Guarantees, ProtocolRange, ScannerImage, ScannerIsolation,
    Transparency, VulnerabilityDatabase,
};
use vectispire_domain::scan_evidence::EvidenceTool;
use vectispire_domain::settings::Setting;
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
    Ok(Json(Transparency {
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
    }))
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
