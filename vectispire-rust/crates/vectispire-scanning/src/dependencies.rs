//! Dependency analysis, in two steps — Java's `DependencyScanner`: syft takes the inventory, grype
//! matches it against known vulnerabilities. Two tools, because the SBOM has value of its own.
//!
//! **Neither has the network.** The cataloguer of a directory has nowhere to look; the cataloguer of an
//! image reads an archive Vectispire exported, never the Docker socket; the matcher reads the host's
//! database generation, mounted read-only ([`super::vulnerability_db`]).
//!
//! **Absent, never empty**: a report of another shape is a failure, never "no vulnerabilities" — an
//! empty list resolves the target's whole backlog.

use super::container::{ContainerRun, Containers, Mount, StepFailure, parse_json};
use super::images::{GRYPE_ENTRYPOINT, SYFT_ENTRYPOINT};
use super::paths;
use super::vulnerability_db::VulnerabilityDatabase;
use super::workspace::{Workspace, private_directory, remove_tree};
use std::path::Path;
use vectispire_domain::issue::Severity;
use vectispire_domain::json_tree::JsonNode;
use vectispire_domain::scan_artifacts::{DependencyFinding, Sbom};
use vectispire_domain::scan_evidence::EvidenceTool;

const SBOM_FILENAME: &str = "sbom.json";
/// The exported image, at the workspace root: not material for another step to analyse.
const IMAGE_ARCHIVE_FILENAME: &str = "image.tar";
const GRYPE: &str = "grype";

/// The inventory of the tree's dependencies, the tree mounted read-only.
///
/// # Errors
/// The cataloguer failed, or printed JSON that is not its catalogue.
pub async fn sbom_of_directory(
    containers: &impl Containers,
    image: &str,
    workspace: &Workspace,
    sub_path: &str,
) -> Result<Option<Sbom>, StepFailure> {
    let label = "syft (directory SBOM)";
    let result = containers
        .run(
            ContainerRun::of(
                image,
                vec![
                    format!("dir:{}", paths::source(Some(sub_path))),
                    "-o".to_owned(),
                    "json".to_owned(),
                ],
                vec![Mount::read_only(workspace.root(), paths::MOUNT)],
                label,
            )
            .running_as_owner_of(workspace.root())
            .with_entrypoint(SYFT_ENTRYPOINT)
            .recorded_as(EvidenceTool::Syft),
        )
        .await?;
    catalogue(parse_json(&result, label, &[0])?, label)
}

/// The inventory of a **container image**, exported by this process into the workspace: the cataloguer
/// sees one read-only file, with neither network nor socket. The platform is applied at the pull.
///
/// # Errors
/// The export or the cataloguer failed.
pub async fn sbom_of_image(
    containers: &impl Containers,
    image: &str,
    workspace: &Workspace,
    reference: &str,
    platform: Option<&str>,
) -> Result<Option<Sbom>, StepFailure> {
    let label = format!("syft (SBOM of image {reference})");
    let archive = workspace.root().join(IMAGE_ARCHIVE_FILENAME);
    // Hundreds of megabytes, which the matcher does not need: gone as soon as the SBOM is read.
    let _archive = RemovedWhenDropped(&archive);
    containers
        .export_image(reference, platform, &archive)
        .await?;
    let result = containers
        .run(
            ContainerRun::of(
                image,
                vec![
                    format!("docker-archive:{}/{IMAGE_ARCHIVE_FILENAME}", paths::MOUNT),
                    "-o".to_owned(),
                    "json".to_owned(),
                ],
                vec![Mount::read_only(workspace.root(), paths::MOUNT)],
                &label,
            )
            .running_as_owner_of(workspace.root())
            .with_entrypoint(SYFT_ENTRYPOINT)
            .recorded_as(EvidenceTool::Syft),
        )
        .await?;
    catalogue(parse_json(&result, &label, &[0])?, &label)
}

struct RemovedWhenDropped<'a>(&'a Path);

impl Drop for RemovedWhenDropped<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0);
    }
}

/// The cataloguer's output, believed only when it is a catalogue.
pub fn catalogue(
    printed: Option<serde_json::Value>,
    label: &str,
) -> Result<Option<Sbom>, StepFailure> {
    printed
        .map(|document| {
            Sbom::catalogue(document).ok_or_else(|| {
                StepFailure::of(
                    label,
                    "syft exited 0 and printed JSON that is not its catalogue (no \"artifacts\" array); it is not read as a tree without dependencies.",
                )
            })
        })
        .transpose()
}

/// Matches a tree's SBOM, written into the workspace beside it.
///
/// # Errors
/// No database, the matcher failed, or its report is of another shape.
pub async fn match_sbom(
    containers: &impl Containers,
    image: &str,
    database: &VulnerabilityDatabase,
    workspace: &Workspace,
    sbom: &Sbom,
) -> Result<Option<Vec<DependencyFinding>>, StepFailure> {
    write_sbom(workspace.root(), sbom)?;
    matched(
        containers,
        image,
        database,
        workspace.root(),
        "grype (SBOM analysis)",
    )
    .await
}

/// Matches an image's SBOM, staged in a directory of its own, removed whatever happens: an image SBOM
/// weighs megabytes, and a scan failing hourly would fill the disk.
///
/// # Errors
/// See [`match_sbom`].
pub async fn match_standalone_sbom(
    containers: &impl Containers,
    image: &str,
    database: &VulnerabilityDatabase,
    sbom: &Sbom,
) -> Result<Option<Vec<DependencyFinding>>, StepFailure> {
    let directory = private_directory(&std::env::temp_dir(), "vectispire-sbom-")
        .map_err(|_| StepFailure::of(GRYPE, "could not stage the SBOM for matching"))?;
    let staged = Staged(directory);
    write_sbom(&staged.0, sbom)?;
    matched(
        containers,
        image,
        database,
        &staged.0,
        "grype (image SBOM analysis)",
    )
    .await
}

struct Staged(std::path::PathBuf);

impl Drop for Staged {
    fn drop(&mut self) {
        remove_tree(&self.0);
    }
}

fn write_sbom(directory: &Path, sbom: &Sbom) -> Result<(), StepFailure> {
    std::fs::write(directory.join(SBOM_FILENAME), sbom.column()).map_err(|e| {
        StepFailure::of(
            GRYPE,
            format!("The SBOM could not be staged for matching: {e}"),
        )
    })
}

/// **The database is the host's, not the scan's**: resolved before the container starts, so whatever is
/// published meanwhile, this scan reads what it mounted. No network, nothing writable but scratch.
async fn matched(
    containers: &impl Containers,
    image: &str,
    database: &VulnerabilityDatabase,
    mounted: &Path,
    label: &str,
) -> Result<Option<Vec<DependencyFinding>>, StepFailure> {
    let generation = database.mountable(containers).await?;
    let result = containers
        .run(
            ContainerRun::of(
                image,
                vec![
                    format!("sbom:{}/{SBOM_FILENAME}", paths::MOUNT),
                    "-o".to_owned(),
                    "json".to_owned(),
                ],
                vec![
                    Mount::read_only(mounted, paths::MOUNT),
                    Mount::read_only(generation, super::container::DATABASE_CACHE_MOUNT),
                ],
                label,
            )
            .running_as_owner_of(mounted)
            .with_entrypoint(GRYPE_ENTRYPOINT)
            .recorded_as(EvidenceTool::Grype),
        )
        .await?;
    super::container::parse_tree(&result, label, &[0])?
        .map(|report| findings(&report))
        .transpose()
}

/// The matcher's report as findings — Java's `DependencyScanner.findings`. **A report without its
/// `matches` array is not a clean one**: grype writes `"matches": []` when nothing matched.
///
/// # Errors
/// No `matches` array, or a match that is not an object.
pub fn findings(payload: &JsonNode) -> Result<Vec<DependencyFinding>, StepFailure> {
    let JsonNode::Array(matches) = payload.path("matches") else {
        return Err(StepFailure::of(
            GRYPE,
            "grype exited 0, and its report carries no \"matches\" array; a report of another shape is not read as dependencies without vulnerabilities.",
        ));
    };
    matches
        .iter()
        .map(|found| {
            if !matches!(found, JsonNode::Object(_)) {
                return Err(StepFailure::of(
                    GRYPE,
                    "grype's report holds a match that is not an object; the report is not read.",
                ));
            }
            let vulnerability = found.path("vulnerability");
            let artifact = found.path("artifact");
            Ok(DependencyFinding {
                identifier: Some(text_or(vulnerability.path("id"), "unknown")),
                // Parsed, never kept as the tool's text: grype says "High", and an unparsed value
                // would meet no gate threshold.
                severity: Severity::lenient(
                    vulnerability.path("severity").text_or_none().as_deref(),
                ),
                package_name: Some(text_or(artifact.path("name"), "unknown")),
                installed_version: Some(text_or(artifact.path("version"), "")),
                fix_versions: Some(fix_versions(vulnerability)),
                description: non_blank_text(vulnerability.path("description")),
                reference_url: non_blank_text(vulnerability.path("dataSource")),
                purl: non_blank_text(artifact.path("purl")),
            })
        })
        .collect()
}

/// `asText(default)`.
fn text_or(node: &JsonNode, default: &str) -> String {
    node.text_or_none().unwrap_or_else(|| default.to_owned())
}

/// A text node that is not blank, or `None`.
fn non_blank_text(node: &JsonNode) -> Option<String> {
    match node {
        JsonNode::Text(text) if !vectispire_kernel::text::java_strip(text).is_empty() => {
            Some(text.clone())
        }
        _ => None,
    }
}

/// The versions that fix it, comma-separated; empty when none exists — a string, because it doubles as
/// the gate's "fixable" flag.
fn fix_versions(vulnerability: &JsonNode) -> String {
    match vulnerability.path("fix").path("versions") {
        JsonNode::Array(versions) => versions
            .iter()
            .map(JsonNode::text)
            .filter(|version| !vectispire_kernel::text::java_strip(version).is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_without_its_matches_is_not_a_clean_one() {
        let refused =
            findings(&JsonNode::read(r#"{"source": {}}"#).expect("json")).expect_err("refused");
        assert!(refused.message.contains("no \"matches\" array"));
        let clean = findings(&JsonNode::read(r#"{"matches": []}"#).expect("json")).expect("read");
        assert!(clean.is_empty());
        let odd =
            findings(&JsonNode::read(r#"{"matches": [1]}"#).expect("json")).expect_err("refused");
        assert!(odd.message.contains("not an object"));
    }
}
