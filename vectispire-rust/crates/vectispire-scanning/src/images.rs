//! The scanner images, **pinned by digest**; these constants are the only source.
//!
//! **A pin is a data contract.** What these tools write — a purl and its qualifiers, a vulnerability's
//! id, a rule's id, a path — is hashed as written into every issue's fingerprint. Java 1.0 shipped
//! syft, grype, checkov and semgrep at other digests (gitleaks' is unchanged); moving one is held to
//! what Java's wrote by `tests/docker.rs`, `the_pinned_scanners_fingerprint_as_java_s_did`, on a witness
//! repository and a witness image. A pin that changes one fingerprint there resolves and refiles the
//! issues it touches on every installation, triage lost: it needs the old image kept or the stored
//! fingerprints converted, never a regenerated reference.
//!
//! These images *are* Vectispire's supply chain: a tool that audits everybody else's cannot pull
//! `:latest`. The digests are the multi-architecture indexes', so they still select the host's
//! architecture; grype's is also what `.github/workflows/rust.yml` pins, so the same scanner version audits
//! Vectispire as audits its targets. Each stays overridable for an internal mirror — blank keeps the pin.

/// The five scanners' images.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannerImages {
    pub syft: String,
    pub grype: String,
    pub gitleaks: String,
    pub checkov: String,
    pub semgrep: String,
}

pub const SYFT: &str =
    "anchore/syft@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a";
pub const GRYPE: &str =
    "anchore/grype@sha256:661583704a253c0448ed63998b5ea2cd9d5a76ee71eedc4aed439b8ce3e93a1c";
pub const GITLEAKS: &str =
    "zricethezav/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f";
pub const CHECKOV: &str =
    "bridgecrew/checkov@sha256:acd111fb24e3d81856817aa2fbd113f39f0d40fcc895fb7670e5421731a053bc";
pub const SEMGREP: &str =
    "semgrep/semgrep@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40";

/// cosign v3.1.6, the version the release workflow signs Vectispire with.
pub const COSIGN: &str = "ghcr.io/sigstore/cosign/cosign@sha256:7d08ec40d6f6fd9ced81a498c367ee6d4dd90d73218f58a791f78661bdbef769";

/// The holder of a plugin's output directory, busybox 1.37.
pub const OUTPUT_HOLDER: &str =
    "busybox@sha256:bdf57e528e45e4433820e045b29b4597825a1c9e38353532d90a01445013f82e";

/// Each tool's entrypoint, declared beside its image: Docker applies the image's own and ignores these;
/// a backend that wraps the program to capture its output has to name it (decision 0045).
pub const SYFT_ENTRYPOINT: &[&str] = &["/syft"];
pub const GRYPE_ENTRYPOINT: &[&str] = &["/grype"];
pub const GITLEAKS_ENTRYPOINT: &[&str] = &["gitleaks"];
pub const CHECKOV_ENTRYPOINT: &[&str] = &["/entrypoint.sh"];
/// None: the scanner's command starts with `semgrep` itself.
pub const SEMGREP_ENTRYPOINT: &[&str] = &[];

impl ScannerImages {
    /// What Vectispire ships with.
    #[must_use]
    pub fn pinned() -> Self {
        Self {
            syft: SYFT.to_owned(),
            grype: GRYPE.to_owned(),
            gitleaks: GITLEAKS.to_owned(),
            checkov: CHECKOV.to_owned(),
            semgrep: SEMGREP.to_owned(),
        }
    }

    /// The pinned set with whatever the operator named instead. **Blank keeps the pin**: configuration
    /// arrives as an empty string far more often than absent, and that is not a choice of "no image".
    #[must_use]
    pub fn with_overrides(self, lookup: &dyn Fn(&str) -> Option<String>) -> Self {
        let pick = |name: &str, pinned: String| {
            lookup(name)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
                .unwrap_or(pinned)
        };
        Self {
            syft: pick("VECTISPIRE_IMAGE_SYFT", self.syft),
            grype: pick("VECTISPIRE_IMAGE_GRYPE", self.grype),
            gitleaks: pick("VECTISPIRE_IMAGE_GITLEAKS", self.gitleaks),
            checkov: pick("VECTISPIRE_IMAGE_CHECKOV", self.checkov),
            semgrep: pick("VECTISPIRE_IMAGE_SEMGREP", self.semgrep),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_blank_override_keeps_the_pinned_digest() {
        let images = ScannerImages::pinned().with_overrides(&|name| match name {
            "VECTISPIRE_IMAGE_SYFT" => Some("  mirror.internal/syft:1  ".to_owned()),
            "VECTISPIRE_IMAGE_GRYPE" => Some("   ".to_owned()),
            _ => None,
        });
        assert_eq!(images.syft, "mirror.internal/syft:1");
        assert_eq!(images.grype, GRYPE);
        assert_eq!(images.semgrep, SEMGREP);
    }

    /// **Vectispire is audited with the same grype as audits its targets**: the `vulnerabilities` job of
    /// `.github/workflows/rust.yml` scans the SBOMs of the Rust binaries with the image [`GRYPE`] pins. A
    /// pin moved here and not there (or there and not here) fails. syft has no counterpart: the
    /// workspace's SBOMs are cargo-cyclonedx's, read from `Cargo.lock`, not from an image.
    #[test]
    fn the_pipeline_audits_vectispire_with_the_targets_grype() {
        let workflow = include_str!("../../../../.github/workflows/rust.yml");
        assert!(
            workflow.contains(&format!("grype={GRYPE}")),
            "rust.yml does not scan with {GRYPE}"
        );
    }

    #[test]
    fn every_pinned_digest_has_64_lowercase_hex_digits() {
        for image in [
            SYFT,
            GRYPE,
            GITLEAKS,
            CHECKOV,
            SEMGREP,
            COSIGN,
            OUTPUT_HOLDER,
        ] {
            let Some((_, hex)) = image.rsplit_once("@sha256:") else {
                panic!("{image} is not pinned by @sha256:");
            };
            assert_eq!(hex.len(), 64, "{image} digest length");
            assert!(
                hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                "{image} digest hex"
            );
        }
    }
}
