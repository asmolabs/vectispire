//! The wire side of the domain's `scan_artifacts`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::scan_artifacts`.

use vectispire_kernel::wire_enum;

wire_enum! {
    /// `ApiVisibility`, by its Java constant's name.
    pub enum ApiVisibility {
        Public => "PUBLIC",
        Internal => "INTERNAL",
        Unknown => "UNKNOWN",
    }
}
