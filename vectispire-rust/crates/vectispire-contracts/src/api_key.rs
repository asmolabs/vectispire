//! The wire side of the domain's `api_key`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::api_key`.

use vectispire_kernel::wire_enum;

wire_enum! {
    /// What a key is allowed to do. **Stored** (`t_api_key.scopes`, comma-separated), and named in a
    /// refusal ("This API key lacks the scan scope.").
    pub enum ApiKeyScope {
        Read => "read",
        Scan => "scan",
        Export => "export",
        SarifImport => "sarif_import",
        ReportImport => "report_import",
        /// Running scans as an agent: such a key is its agent's, never an account's.
        Agent => "agent",
    }
}
