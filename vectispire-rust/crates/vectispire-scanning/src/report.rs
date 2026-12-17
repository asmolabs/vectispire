//! Running a report plugin (decision 0035 §2) — Java's `ReportPluginRenderer`: a container image that reads a
//! project's export and writes one document, in the closed shape every scanner runs in, tightened where a
//! report differs from a check. Here with the scanners because Java keeps it beside them in
//! `vectispire-common`; **only the control plane calls it** — on its own container endpoint, never through an
//! agent, which would have to be handed the export.
//!
//! **Shared with a scanner plugin, as code**: the closed shape ([`ContainerRun`]), the signer verified by the
//! pinned cosign before the pull ([`super::plugins::verify`]), the bounded output, the mirror, never root.
//!
//! **Tightened**, because the input is the most aggregated confidential document the platform builds and the
//! output leaves under its key: no network, ever (the manifest has no field to ask for it); the signer
//! required, with no waiver and no setting; one input, read-only, holding `export.json` alone, written only
//! once the signer is verified; one output bounded by the manifest and sixteen inodes; the manifest's
//! timeout, and exit code `0` or failed.
//!
//! **The output is not checked here**: its bytes come back as the plugin wrote them, and the caller holds
//! them to the declared type (`vectispire_domain::report_output`) before anything is signed.

use super::container::{BoundedOutput, ContainerRun, Containers, Mount, OutputFile, RunAs};
use super::container::{StepFailure, StepFailureKind};
use super::images::{COSIGN, OUTPUT_HOLDER};
use super::plugins::relocate;
use super::workspace::Workspace;
use std::path::{Path, PathBuf};
use std::time::Duration;
use vectispire_domain::plugins::PluginSignature;
use vectispire_domain::report_plugins::ReportPluginManifestExt;
use vectispire_domain::report_plugins::{INPUT, OUTPUT, ReportPluginManifest};
use vectispire_domain::report_runs::{Outcome, RunReason};
use vectispire_domain::scan_artifacts::Refusal;

/// The file the plugin reads, alone in its directory.
pub const EXPORT_FILE: &str = "export.json";
/// A renderer writes one file: room for it, its directory and a few temporary ones.
pub const OUTPUT_INODES: u32 = 16;
/// Where the run's directory keeps the signer's key and the registry login, beside — never inside — the input.
const TRUST_SUBDIR: &str = "trust";
const INPUT_SUBDIR: &str = "input";
/// A process killed by `SIGXFSZ`: it wrote a file past the directory's ceiling.
const FILE_TOO_LARGE_EXIT: i64 = 128 + 25;
/// How much of the plugin's error stream a failure quotes.
const QUOTED: usize = 2000;

/// Renders `export` with the plugin `manifest` describes — validated, and approved by the caller: this
/// checks provenance, not governance. `mirror` is the internal registry plugin images are pulled from
/// (`VECTISPIRE_PLUGIN_REGISTRY`), which must carry their signatures too.
pub async fn render(
    containers: &impl Containers,
    mirror: Option<&str>,
    manifest: &ReportPluginManifest,
    export: &[u8],
) -> Outcome {
    let label = format!("report plugin {}", manifest.id());
    let Some(signer) = manifest.signature() else {
        return Outcome::refused(
            RunReason::Unsigned,
            "Its manifest declares no signer. A report plugin always needs one, with no waiver: the platform signs what it produces. It was not run.",
        );
    };
    let workspace = match Workspace::create() {
        Ok(workspace) => workspace,
        Err(failure) => {
            return Outcome::failed(
                RunReason::ExecutorError,
                format!("The run's directory could not be created: {failure}"),
                false,
            );
        }
    };
    let Some(owner) = super::container::owner_of(workspace.root()) else {
        return Outcome::failed(
            RunReason::ExecutorError,
            "This host reports no owner for the run's directory, so the plugin cannot run as an unprivileged user; it is not run as root instead.",
            false,
        );
    };
    if owner.starts_with("0:") {
        return Outcome::failed(
            RunReason::ExecutorError,
            "Vectispire runs as root here, so the run's directory is root's and the plugin would run as root; it is not run. Run Vectispire as an unprivileged user, as its images do (1000:1000).",
            false,
        );
    }
    let run = Run {
        manifest,
        signer,
        root: workspace.root(),
        owner: &owner,
        label: &label,
    };
    run.carry_out(containers, mirror, export).await
}

/// One run, its signer known and its directory owned by an unprivileged user.
struct Run<'a> {
    manifest: &'a ReportPluginManifest,
    signer: &'a PluginSignature,
    root: &'a Path,
    owner: &'a str,
    label: &'a str,
}

impl Run<'_> {
    async fn carry_out(
        &self,
        containers: &impl Containers,
        mirror: Option<&str>,
        export: &[u8],
    ) -> Outcome {
        let Self {
            manifest,
            signer,
            root,
            owner,
            label,
        } = *self;
        let relocated = |reference: &str| relocate(reference, mirror).map_err(|e| e.to_string());
        let (image, cosign, holder) = match (
            relocated(manifest.image()),
            relocated(COSIGN),
            relocated(OUTPUT_HOLDER),
        ) {
            (Ok(image), Ok(cosign), Ok(holder)) => (image, cosign, holder),
            (Err(refused), _, _) | (_, Err(refused), _) | (_, _, Err(refused)) => {
                return Outcome::failed(RunReason::ExecutorError, refused, false);
            }
        };
        // Before the pull, and before the export is written anywhere a container could read it.
        if let Err(failure) = super::plugins::verify(
            containers,
            &image,
            signer,
            &root.join(TRUST_SUBDIR),
            owner,
            label,
            &cosign,
        )
        .await
        {
            return match failure.kind {
                StepFailureKind::Refused(refusal) => Outcome::refused(
                    match refusal {
                        Refusal::Unsigned => RunReason::Unsigned,
                        Refusal::SignatureUnverified => RunReason::SignatureUnverified,
                        Refusal::RegistryAuthenticationRequired => {
                            RunReason::RegistryAuthenticationRequired
                        }
                    },
                    failure.message,
                ),
                // The verifier did not run: it said nothing about the image, which is not a refusal of it.
                StepFailureKind::Failed | StepFailureKind::TimedOut => {
                    Outcome::failed(RunReason::ExecutorError, failure.message, false)
                }
            };
        }

        let input = match write_input(root, export) {
            Ok(input) => input,
            Err(unwritable) => {
                return Outcome::failed(
                    RunReason::ExecutorError,
                    format!("The export could not be handed to the plugin: {unwritable}"),
                    false,
                );
            }
        };
        let ceiling = u64::try_from(manifest.max_output_bytes())
            .unwrap_or(1)
            .max(1);
        let bounded =
            match BoundedOutput::new(OUTPUT, ceiling, &holder, manifest.output(), OUTPUT_INODES) {
                Ok(bounded) => bounded,
                Err(refused) => {
                    return Outcome::failed(RunReason::ExecutorError, refused.to_string(), false);
                }
            };
        let timeout = u64::try_from(manifest.timeout_seconds()).unwrap_or(0);
        let run = ContainerRun::of(
            &image,
            manifest.command(
                &format!("{INPUT}/{EXPORT_FILE}"),
                &format!("{OUTPUT}/{}", manifest.output()),
            ),
            vec![Mount::read_only(input, INPUT)],
            label,
        )
        .running_as(RunAs::User(owner.to_owned()))
        .with_bounded_output(bounded)
        .with_timeout(Duration::from_secs(timeout));

        let result = match containers.run(run).await {
            Ok(result) => result,
            Err(StepFailure {
                kind: StepFailureKind::TimedOut,
                ..
            }) => {
                return Outcome::failed(
                    RunReason::Timeout,
                    format!("It ran past its {timeout} seconds and was stopped."),
                    true,
                );
            }
            // The pull, the daemon, the holder: whether the plugin started is unknown, so the export may have
            // been read — the audit log says so rather than the opposite.
            Err(failed) => return Outcome::failed(RunReason::ExecutorError, failed.message, true),
        };
        let Some(collected) = result.output else {
            return Outcome::failed(
                RunReason::ExecutorError,
                "Its output directory was not read back.",
                true,
            );
        };
        // Before the exit code: a plugin refused a write usually exits on an error, and the directory being
        // full is the explanation its own words would only hint at.
        if collected.full() || result.exit_code == FILE_TOO_LARGE_EXIT {
            return Outcome::failed(
                RunReason::OutputFull,
                format!(
                    "It filled its output directory — {ceiling} bytes (max_output_bytes), {OUTPUT_INODES} files — so a write was refused, and what could not be written is not in the document."
                ),
                true,
            );
        }
        if result.exit_code != 0 {
            let said = vectispire_kernel::text::java_strip(&result.stderr);
            return Outcome::failed(
                RunReason::ExitCode,
                format!(
                    "It exited with {}. {}",
                    result.exit_code,
                    vectispire_kernel::text::truncate_utf16(said, QUOTED)
                ),
                true,
            );
        }
        match collected.file {
            OutputFile::Read(bytes) => Outcome::Produced(bytes),
            OutputFile::Missing => Outcome::failed(
                RunReason::OutputMissing,
                format!("It exited without writing {OUTPUT}/{}.", manifest.output()),
                true,
            ),
            OutputFile::NotRegular => Outcome::failed(
                RunReason::OutputNotRegular,
                "Its output is not a regular file; a link or a device is not read.",
                true,
            ),
            OutputFile::TooLarge(_) => Outcome::failed(
                RunReason::OutputFull,
                format!("Its output is larger than the {ceiling} bytes its manifest allows."),
                true,
            ),
        }
    }
}

/// The input directory, holding [`EXPORT_FILE`] alone — the file readable by its owner only, the directory
/// writable by its owner so that the workspace's removal can delete the file. What keeps the plugin from
/// writing there is the read-only mount, not the mode: it runs as that owner.
fn write_input(root: &Path, export: &[u8]) -> std::io::Result<PathBuf> {
    let input = root.join(INPUT_SUBDIR);
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&input)?;
    let file = input.join(EXPORT_FILE);
    std::fs::write(&file, export)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o400))?;
    }
    Ok(input)
}
