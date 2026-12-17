//! A task's plugins — Java's `PluginSteps`, `PluginScanner` and `ImageSignatureVerifier`: third-party
//! images confined exactly like the scanners Vectispire ships, each turned into one of its four states.
//!
//! **In order**: every manifest fetched and checked against the task's digest before anything runs (one
//! that cannot be is absent: the executor runs no plugin but the one the control plane decided); the
//! census taken once; then each plugin not applicable, produced, refused or absent — and any failure is
//! that plugin's alone.
//!
//! **What a manifest may widen, each spelt where it is applied**: only the analysed tree is mounted,
//! read-only, never the workspace (its root holds the secrets report in the clear); one writable
//! directory that cannot hold more than the output ceiling; a declared signer verified with cosign
//! **before** the image is pulled, and no unsigned plugin unless the governor waived it; the network only
//! when the manifest asks; never root.

use super::census::Census;
use super::container::{
    BoundedOutput, ContainerRun, Containers, Mount, OUTPUT_INODES, OutputFile, RunAs, StepFailure,
    StepFailureKind,
};
use super::images::{COSIGN, OUTPUT_HOLDER};
use super::workspace::Workspace;
use regex::Regex;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use vectispire_domain::imports::sarif::SarifReport;
use vectispire_domain::plugins::PluginManifestExt;
use vectispire_domain::plugins::PluginManifestRegistryExt;
use vectispire_domain::plugins::{PluginManifest, PluginSignature, SignatureForm};
use vectispire_domain::scan_artifacts::{PluginStep, Produced, Refusal, SarifFinding, Signature};
use vectispire_domain::task::PluginRef;

/// Where the analysed tree is mounted in a plugin's container, and where it writes.
pub const SOURCE: &str = "/repo/source";
pub const OUTPUT: &str = "/repo/output";
const SOURCE_PLACEHOLDER: &str = "{source}";
const OUTPUT_PLACEHOLDER: &str = "{output}";

/// Where the workspace keeps what the plugin machinery needs — a signer's key — outside the tree.
const PLUGINS_SUBDIR: &str = "plugins";
/// A process killed by `SIGXFSZ`: it wrote a file past its `fsize` limit.
const FILE_TOO_LARGE_EXIT: i64 = 128 + 25;
/// Where the declared public key is mounted, read-only, alone.
const KEY_MOUNT: &str = "/trust/cosign.pub";
/// A registry round trip and a trust root: minutes would be a hang, not a verification.
const VERIFY_TIMEOUT: Duration = Duration::from_secs(120);

/// What an executor decides about plugins for itself, whatever the control plane sends it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginSettings {
    /// The internal registry plugin images are pulled from, or `None` for their own.
    pub registry_mirror: Option<String>,
    /// Run no plugin whose manifest declares no signer unless the governor waived it — **on by
    /// default** (decision 0017 §9.1); off is the executor operator's explicit choice.
    pub signature_required: bool,
}

impl Default for PluginSettings {
    fn default() -> Self {
        Self {
            registry_mirror: None,
            signature_required: true,
        }
    }
}

/// Why a mirror is refused — Java's sentences.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MirrorError {
    #[error(
        "The plugin registry mirror is a host, optionally with a port and a path (registry.example.internal:5000/mirror) — no scheme and no credential."
    )]
    Shape,
    #[error("The plugin registry mirror carries a character a registry host cannot.")]
    Character,
}

/// `ImageDigest.requireMirror`: a host, a port and a path prefix at most, lower-cased.
///
/// # Errors
/// See [`MirrorError`].
pub fn require_mirror(mirror: &str) -> Result<String, MirrorError> {
    let trimmed = vectispire_kernel::text::java_strip(mirror).trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed.contains("://")
        || trimmed.contains('@')
        || trimmed.starts_with('/')
    {
        return Err(MirrorError::Shape);
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b".-_/:".contains(&b))
    {
        return Err(MirrorError::Character);
    }
    Ok(trimmed.to_lowercase())
}

/// Why a plugin or helper image reference could not be relocated to a mirror.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RelocateError {
    #[error(
        "A plugin's image is pinned by digest — repository@sha256:… — never by a tag, which moves: \"{0}\"."
    )]
    MissingDigest(String),
    #[error("The image digest is sha256: and 64 lowercase hexadecimal digits.")]
    InvalidDigest,
}

/// `ImageDigest.relocate`: the registry host swapped for the mirror, the path and the digest kept — so
/// the mirror serves a plugin and cannot substitute another. A path with no registry is Docker Hub's,
/// under `library/` for an official image.
///
/// # Errors
/// Returns [`RelocateError`] if the reference is not pinned by digest.
pub fn relocate(reference: &str, mirror: Option<&str>) -> Result<String, RelocateError> {
    let (repository, digest) = image_digest(reference)?;
    let Some(host) = mirror else {
        return Ok(reference.to_owned());
    };
    let path = match repository.split_once('/') {
        Some((first, rest))
            if first.contains('.') || first.contains(':') || first == "localhost" =>
        {
            rest.to_owned()
        }
        Some(_) => repository.to_owned(),
        None => format!("library/{repository}"),
    };
    Ok(format!("{host}/{path}@{digest}"))
}

/// `ImageDigest.parse`: `repository@sha256:` and 64 lower-case hexadecimal digits, never a tag.
fn image_digest(reference: &str) -> Result<(&str, &str), RelocateError> {
    let (repository, digest) = match reference.split_once('@') {
        Some((repository, digest)) if !repository.is_empty() && !digest.contains('@') => {
            (repository, digest)
        }
        _ => return Err(RelocateError::MissingDigest(reference.to_owned())),
    };
    let hex = digest.strip_prefix("sha256:").unwrap_or_default();
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(RelocateError::InvalidDigest);
    }
    Ok((repository, digest))
}

/// How an executor obtains the manifest a task names — over the protocol, on an agent.
pub trait PluginSource: Sync {
    fn plugin(
        &self,
        reference: &PluginRef,
    ) -> impl std::future::Future<Output = Result<Arc<PluginManifest>, String>> + Send;
}

/// The plugins a task names, each turned into its state — Java's `PluginSteps.run`.
pub async fn run(
    containers: &impl Containers,
    settings: &PluginSettings,
    source: &impl PluginSource,
    references: &[PluginRef],
    workspace: &Workspace,
    analysed_root: &Path,
    census: &Census,
) -> Vec<PluginStep> {
    let mut steps = Vec::with_capacity(references.len());
    let mut resolved = Vec::new();
    for reference in references {
        match fetch(source, reference).await {
            Ok(manifest) => resolved.push((reference, manifest)),
            Err(reason) => steps.push(absent(reference, reason)),
        }
    }
    if resolved.is_empty() {
        return steps;
    }
    if !std::fs::symlink_metadata(analysed_root).is_ok_and(|m| m.is_dir()) {
        steps.extend(resolved.iter().map(|(reference, _)| {
            absent(
                reference,
                "the directory this scan is limited to is absent from the checkout".to_owned(),
            )
        }));
        return steps;
    }
    for (reference, manifest) in resolved {
        if !census.applies(manifest.languages()) {
            steps.push(PluginStep::NotApplicable {
                plugin_id: Some(reference.id.clone()),
                manifest_digest: Some(reference.digest.clone()),
                languages: manifest.languages().clone(),
            });
            continue;
        }
        let step = match scan(
            containers,
            settings,
            workspace,
            analysed_root,
            &manifest,
            reference.runs_unsigned,
        )
        .await
        {
            Ok(Some(report)) => produced(reference, report),
            Ok(None) => absent(
                reference,
                "the plugin's report says it computed no results, or carries no run".to_owned(),
            ),
            Err(StepFailure {
                kind: StepFailureKind::Refused(refusal),
                message,
                ..
            }) => PluginStep::Refused {
                plugin_id: Some(reference.id.clone()),
                manifest_digest: Some(reference.digest.clone()),
                refusal: Some(refusal),
                reason: Some(message),
            },
            Err(failure) => absent(reference, failure.message),
        };
        steps.push(step);
    }
    steps
}

/// A manifest believed — the task's own, checked, valid — or the reason it was not.
async fn fetch(
    source: &impl PluginSource,
    reference: &PluginRef,
) -> Result<Arc<PluginManifest>, String> {
    let manifest = source
        .plugin(reference)
        .await
        .map_err(|failure| format!("its definition could not be obtained: {failure}"))?;
    if manifest.id() != Some(reference.id.as_str())
        || manifest.digest().as_str() != reference.digest
    {
        return Err(format!(
            "the definition received is not the one the task names (digest {}); it is not run",
            reference.digest
        ));
    }
    manifest
        .validated()
        .map_err(|invalid| format!("its definition could not be obtained: {invalid}"))?;
    Ok(manifest)
}

fn absent(reference: &PluginRef, reason: String) -> PluginStep {
    PluginStep::Absent {
        plugin_id: Some(reference.id.clone()),
        manifest_digest: Some(reference.digest.clone()),
        reason: Some(reason),
    }
}

/// What a plugin reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginReport {
    pub tool_name: Option<String>,
    pub tool_version: Option<String>,
    pub findings: Vec<SarifFinding>,
    pub signature: Option<Signature>,
}

fn produced(reference: &PluginRef, report: PluginReport) -> PluginStep {
    match Produced::new(
        reference.id.clone(),
        Some(reference.digest.clone()),
        report.findings,
        report.signature,
    ) {
        Ok(mut produced) => {
            produced.tool_name = report.tool_name;
            produced.tool_version = report.tool_version;
            PluginStep::Produced(produced)
        }
        // A blank id never reaches here — the manifest's validation refuses one — and would have no
        // scope to resolve its findings in.
        Err(_) => absent(reference, "the plugin ran under a blank id".to_owned()),
    }
}

/// Runs one plugin over the analysed tree — Java's `PluginScanner.scan`.
///
/// # Errors
/// A refusal ([`StepFailureKind::Refused`]) for an image the executor will not start; a failure for
/// anything else that kept the plugin from producing a believable report.
pub async fn scan(
    containers: &impl Containers,
    settings: &PluginSettings,
    workspace: &Workspace,
    analysed_root: &Path,
    manifest: &PluginManifest,
    runs_unsigned: bool,
) -> Result<Option<PluginReport>, StepFailure> {
    let id = manifest.id().unwrap_or_default();
    let label = format!("plugin {id}");
    let signature = admit(manifest, settings, runs_unsigned, &label)?;
    let owner = super::container::owner_of(workspace.root()).ok_or_else(|| {
        StepFailure::of(
            &label,
            "This host reports no owner for the workspace, so the plugin cannot run as an unprivileged user; it is not run as root instead.",
        )
    })?;
    if owner.starts_with("0:") {
        return Err(StepFailure::of(
            &label,
            "Vectispire runs as root here, so the workspace is root's and the plugin would run as root; it is not run. Run Vectispire as an unprivileged user, as its images do (1000:1000).",
        ));
    }
    let mirror = settings.registry_mirror.as_deref();
    let relocated = |reference: &str| {
        relocate(reference, mirror).map_err(|refused| StepFailure::of(&label, refused.to_string()))
    };
    let image = relocated(manifest.image().unwrap_or_default())?;
    if let Some(declared) = manifest.signature() {
        // Before the run, hence before the pull: an image nobody verified is not even fetched.
        verify(
            containers,
            &image,
            declared,
            &workspace
                .root()
                .join(PLUGINS_SUBDIR)
                .join(format!("{id}-signer")),
            &owner,
            &label,
            &relocated(COSIGN)?,
        )
        .await?;
    }

    let capacity = containers.output_bytes();
    let output = format!("{OUTPUT}/{}", manifest.output());
    let command = manifest
        .arguments()
        .iter()
        .map(|argument| {
            argument
                .replace(SOURCE_PLACEHOLDER, SOURCE)
                .replace(OUTPUT_PLACEHOLDER, &output)
        })
        .collect();
    let bounded = BoundedOutput::new(
        OUTPUT,
        capacity,
        &relocated(OUTPUT_HOLDER)?,
        manifest.output(),
        OUTPUT_INODES,
    )
    .map_err(|refused| StepFailure::of(&label, refused.to_string()))?;
    let mut run = ContainerRun::of(
        &image,
        command,
        vec![Mount::read_only(analysed_root, SOURCE)],
        &label,
    )
    .running_as(RunAs::User(owner))
    .with_bounded_output(bounded);
    if manifest.network() {
        // The governor's declared exception, justified in the manifest and in the audit log.
        run = run.with_network();
    }
    if let Some(seconds) = manifest.timeout_seconds() {
        run = run.with_timeout(Duration::from_secs(u64::try_from(seconds).unwrap_or(0)));
    }

    let result = containers.run(run).await?;
    let collected = result
        .output
        .ok_or_else(|| StepFailure::of(&label, "Its output directory was not read back."))?;
    // Before the exit code: a plugin refused a write usually exits on an error, and the directory being
    // full is the explanation its own words would only hint at.
    if collected.full() {
        return Err(StepFailure::of(
            &label,
            format!(
                "It filled its output directory — {capacity} bytes, {OUTPUT_INODES} files — so a write was refused and its report is not believed. {OUTPUT} holds the report and whatever the plugin writes beside it, never more than a scanner may hand back."
            ),
        ));
    }
    let declared =
        |code: i64| i32::try_from(code).is_ok_and(|code| manifest.exit_codes().contains(&code));
    if result.exit_code == FILE_TOO_LARGE_EXIT && !declared(result.exit_code) {
        return Err(StepFailure::of(
            &label,
            format!(
                "It was stopped for writing a file larger than {capacity} bytes, the most any file of a plugin may weigh (exit {FILE_TOO_LARGE_EXIT}, SIGXFSZ)."
            ),
        ));
    }
    if !declared(result.exit_code) {
        return Err(StepFailure::exited(
            &label,
            result.exit_code,
            &result.stderr,
        ));
    }
    let document = match collected.file {
        OutputFile::Read(bytes) => bytes,
        OutputFile::Missing => {
            return Err(StepFailure::of(
                &label,
                format!("The plugin exited without writing its report to {output}."),
            ));
        }
        OutputFile::NotRegular => {
            return Err(StepFailure::of(
                &label,
                "Its report is not a regular file; a link or a device is not read.",
            ));
        }
        OutputFile::TooLarge(_) => {
            return Err(StepFailure::of(
                &label,
                format!("Its report is larger than the {capacity} bytes a scanner may hand back."),
            ));
        }
    };
    let report = SarifReport::read(
        &document,
        usize::try_from(capacity).unwrap_or(usize::MAX),
        &[SOURCE],
    )
    .map_err(|refused| {
        StepFailure::of(
            &label,
            format!("The plugin's report was refused: {refused}"),
        )
    })?;
    Ok(findings(&report, &label)?.map(|read| PluginReport {
        signature: Some(signature),
        ..read
    }))
}

/// Whether the executor starts the plugin, and on what footing — before anything else, so an image it
/// refuses is never fetched. A declared signer is verified whatever the settings say or the governor
/// waived; only then does the setting speak, and the waiver only when the setting requires a signer.
fn admit(
    manifest: &PluginManifest,
    settings: &PluginSettings,
    runs_unsigned: bool,
    label: &str,
) -> Result<Signature, StepFailure> {
    if manifest.signature().is_some() {
        return Ok(Signature::Verified);
    }
    if !settings.signature_required {
        return Ok(Signature::NotRequired);
    }
    if runs_unsigned {
        return Ok(Signature::Waived);
    }
    Err(StepFailure::refused(
        label,
        Refusal::Unsigned,
        "This executor runs only plugins whose image is signed (VECTISPIRE_PLUGIN_SIGNATURE_REQUIRED), and this plugin's manifest declares no signer nor has the platform governor waived the requirement for it; it was not run. Declare who signs its image, or record a waiver with its justification on the plugin.",
    ))
}

/// The report as findings, or `None` when it says it analysed nothing. **Every run must have succeeded
/// and computed results**: one failed run among three would otherwise hand back the other two's findings
/// as the complete list.
///
/// # Errors
/// A run that says it did not execute successfully.
pub fn findings(report: &SarifReport, label: &str) -> Result<Option<PluginReport>, StepFailure> {
    let Some(first) = report.runs.first() else {
        return Ok(None);
    };
    let mut all = Vec::new();
    for run in &report.runs {
        if !run.successful {
            return Err(StepFailure::of(
                label,
                format!(
                    "The plugin's report says its run \"{}\" did not execute successfully.",
                    run.tool_name
                ),
            ));
        }
        let Some(results) = &run.results else {
            return Ok(None);
        };
        all.extend(results.iter().map(|finding| SarifFinding {
            rule_id: Some(finding.rule_id.clone()),
            severity: Some(finding.severity),
            file: finding.file.clone(),
            line: finding.line,
            message: finding.message.clone(),
            owasp_category: finding.owasp_category.clone(),
            cwes: finding.cwes.clone(),
            asvs_refs: finding.asvs_refs.clone(),
        }));
    }
    Ok(Some(PluginReport {
        tool_name: Some(first.tool_name.clone()),
        tool_version: first.tool_version.clone(),
        findings: all,
        signature: None,
    }))
}

/// Where cosign says the registry would not be read: the distribution specification's error codes as
/// go-containerregistry quotes them, or the status line it prints when the body carries none.
static REGISTRY_REFUSED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u:\b)(?:UNAUTHORIZED|DENIED)(?-u:\b)|(?-u:\b)401 Unauthorized(?-u:\b)|(?-u:\b)403 Forbidden(?-u:\b)")
        .unwrap_or_else(|_| unreachable!("a literal pattern"))
});

/// `cosign verify`, run as a scanner — Java's `ImageSignatureVerifier`. Anything but exit 0 is a
/// refusal, with cosign's own words; a verifier that could not be started said nothing about the image,
/// and that is a failure of the step.
pub(crate) async fn verify(
    containers: &impl Containers,
    reference: &str,
    signature: &PluginSignature,
    key_directory: &PathBuf,
    owner: &str,
    label: &str,
    cosign: &str,
) -> Result<(), StepFailure> {
    let mut command = vec!["verify".to_owned()];
    let mut mounts = Vec::new();
    match signature.form() {
        SignatureForm::Keyless => {
            // `--flag=value`, one argument each: a value can never be read as another flag.
            command.push(format!(
                "--certificate-identity={}",
                signature.identity().unwrap_or_default()
            ));
            command.push(format!(
                "--certificate-oidc-issuer={}",
                signature.issuer().unwrap_or_default()
            ));
        }
        SignatureForm::Key => {
            let key = key_directory.join("cosign.pub");
            std::fs::create_dir_all(key_directory)
                .and_then(|()| std::fs::write(&key, signature.public_key().unwrap_or_default()))
                .map_err(|e| {
                    StepFailure::of(
                        label,
                        format!("The signer's key could not be handed to the verifier: {e}"),
                    )
                })?;
            mounts.push(Mount::read_only(key, KEY_MOUNT));
            command.push(format!("--key={KEY_MOUNT}"));
            // The key is the trust root; the log would only publish the internal image's name.
            command.push("--insecure-ignore-tlog=true".to_owned());
        }
    }
    command.push(reference.to_owned());
    let run = ContainerRun::of(cosign, command, mounts, &format!("{label} signature"))
        .with_network()
        .running_as(RunAs::User(owner.to_owned()))
        .with_timeout(VERIFY_TIMEOUT)
        .with_registry_login_for(reference, key_directory.clone());
    let result = containers.run(run).await.map_err(|failure| {
        StepFailure::of(
            label,
            format!(
                "Its image's signature could not be checked, so it was not run: {}",
                failure.message
            ),
        )
    })?;
    if result.exit_code == 0 {
        return Ok(());
    }
    let said = vectispire_kernel::text::java_strip(&result.stderr);
    let quoted = vectispire_kernel::text::truncate_utf16(said, 2000);
    if REGISTRY_REFUSED.is_match(said) {
        let access = containers.registry_access_for(reference);
        let held = if access.credentials_held {
            format!(
                "The registry {} refused the credentials this executor's pulls use for it",
                access.registry
            )
        } else {
            format!(
                "The registry {} requires authentication to be read, and this executor's Docker configuration holds no credentials for it",
                access.registry
            )
        };
        return Err(StepFailure::refused(
            label,
            Refusal::RegistryAuthenticationRequired,
            format!(
                "{held}, so whether its image is signed could not be read and it was not run. cosign: {quoted}"
            ),
        ));
    }
    Err(StepFailure::refused(
        label,
        Refusal::SignatureUnverified,
        format!(
            "Its image's signature was not verified against the signer its manifest declares, so it was not run. cosign: {quoted}"
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "sha256:bdf57e528e45e4433820e045b29b4597825a1c9e38353532d90a01445013f82e";

    #[test]
    fn a_mirror_relocates_the_host_and_keeps_the_digest() {
        let official = format!("busybox@{DIGEST}");
        assert_eq!(relocate(&official, None), Ok(official.clone()));
        assert_eq!(
            relocate(&official, Some("mirror.internal:5000/hub")),
            Ok(format!("mirror.internal:5000/hub/library/busybox@{DIGEST}"))
        );
        assert_eq!(
            relocate(&format!("ghcr.io/acme/scan@{DIGEST}"), Some("m.internal")),
            Ok(format!("m.internal/acme/scan@{DIGEST}"))
        );
        assert_eq!(
            relocate(&format!("acme/scan@{DIGEST}"), Some("m.internal")),
            Ok(format!("m.internal/acme/scan@{DIGEST}"))
        );
        assert!(relocate("acme/scan:latest", None).is_err());
        assert_eq!(
            require_mirror(" Mirror.Internal:5000/x/ "),
            Ok("mirror.internal:5000/x".to_owned())
        );
        assert_eq!(require_mirror("https://m"), Err(MirrorError::Shape));
        assert_eq!(require_mirror("m internal"), Err(MirrorError::Character));
    }

    #[test]
    fn a_registry_s_refusal_is_told_from_an_unverified_signature() {
        assert!(
            REGISTRY_REFUSED.is_match("GET https://r/v2/: UNAUTHORIZED: authentication required")
        );
        assert!(REGISTRY_REFUSED.is_match("unexpected status code 401 Unauthorized"));
        assert!(!REGISTRY_REFUSED.is_match("no matching signatures"));
        assert!(!REGISTRY_REFUSED.is_match("UNAUTHORIZEDX"));
    }
}
