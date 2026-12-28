//! The wire side of the domain's `scan_evidence`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::scan_evidence`.

use vectispire_kernel::wire_enum;

wire_enum! {
    /// The scanners whose runs a scan keeps evidence of (decision 0049 §1), and how each one's output is
    /// kept. The plugins, the signature check and the matcher's database download run through the same
    /// executor and are not among them: the decision covers the five built-in scanners.
    pub enum EvidenceTool {
        Syft => "syft",
        Grype => "grype",
        Gitleaks => "gitleaks",
        Semgrep => "semgrep",
        Checkov => "checkov",
    }
}

impl EvidenceTool {
    /// The file its output is under in an evidence bundle's `raw/` directory.
    #[must_use]
    pub const fn file_name(self) -> &'static str {
        match self {
            Self::Syft => "syft.json",
            Self::Grype => "grype.json",
            Self::Gitleaks => "gitleaks.redacted.json",
            Self::Semgrep => "semgrep.json",
            Self::Checkov => "checkov.json",
        }
    }

    /// Whether its output is kept with its record — every tool's but the cataloguer's, which is the scan's
    /// SBOM, kept on the scan already (decision 0016) and never stored twice.
    #[must_use]
    pub const fn keeps_raw(self) -> bool {
        !matches!(self, Self::Syft)
    }
}
