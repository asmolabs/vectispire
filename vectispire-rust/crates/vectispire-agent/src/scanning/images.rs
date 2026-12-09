//! The scanner images, **pinned by digest** — Java's `ScannerImages` as it shipped; from here on these
//! constants are the only source.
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
    "anchore/syft@sha256:1288ea4c8b38767b4e620c1e312c8cb26b6e887a99b4f07ab6cd19fc6f225026";
pub const GRYPE: &str =
    "anchore/grype@sha256:1e71065c0a4cff3e6bd3b8add525ffac4343eb4971694eb90a31cf6d4d3e85db";
pub const GITLEAKS: &str =
    "zricethezav/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f";
pub const CHECKOV: &str =
    "bridgecrew/checkov@sha256:12a62da01af22654883aee3b9da18ba4297f123f5122663bf65235db37934144";
pub const SEMGREP: &str =
    "semgrep/semgrep@sha256:bdf7013b2c3634a487671158da77c554f531742326b543a9464d2adf6c433ac8";

/// cosign v3.1.3, the version the release workflow signs Vectispire with.
pub const COSIGN: &str = "ghcr.io/sigstore/cosign/cosign@sha256:9e5c2f2edc34351160407ca3416c61855bdf9403c3c5936e0f0be7fc261611b8";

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
        let workflow = include_str!("../../../../../.github/workflows/rust.yml");
        assert!(
            workflow.contains(&format!("grype={GRYPE}")),
            "rust.yml does not scan with {GRYPE}"
        );
    }
}
