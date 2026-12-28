//! The wire side of the domain's `imports::source`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::imports::source`.

use vectispire_kernel::text::java_strip;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// What a declared source may deliver (`t_sarif_source.kinds`, comma-separated).
    pub enum SourceKind {
        Sarif => "sarif",
        Coverage => "coverage",
        TestReport => "test_report",
        /// A build's CycloneDX SBOM (decision 0039): it completes the inventory and opens no issue.
        Sbom => "sbom",
    }
}

impl SourceKind {
    /// The kinds as stored. A name this version does not know is left out rather than refused: it
    /// grants nothing here, and a row a later version wrote must not stop this one reading the others.
    #[must_use]
    pub fn from_stored(stored: &str) -> Vec<Self> {
        stored
            .split(',')
            .filter_map(|name| Self::from_wire(java_strip(name)))
            .collect()
    }

    /// The scope a key must hold for a source to be declared with this kind: `sarif_import` for SARIF,
    /// which opens and resolves issues, `report_import` for what records a figure or a component.
    #[must_use]
    pub fn scope(self) -> crate::api_key::ApiKeyScope {
        match self {
            Self::Sarif => crate::api_key::ApiKeyScope::SarifImport,
            Self::Coverage | Self::TestReport | Self::Sbom => {
                crate::api_key::ApiKeyScope::ReportImport
            }
        }
    }

    pub fn scope_name(self) -> &'static str {
        self.scope().wire_name()
    }
}
