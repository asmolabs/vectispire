//! The wire side of the domain's `license_policy`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::license_policy`.

use vectispire_kernel::wire_enum;

wire_enum! {
    /// Java's `LicenseRiskCategory`, stored by its constants' names.
    pub enum LicenseRiskCategory {
        Permissive => "PERMISSIVE",
        WeakCopyleft => "WEAK_COPYLEFT",
        StrongCopyleft => "STRONG_COPYLEFT",
        Forbidden => "FORBIDDEN",
        Unknown => "UNKNOWN",
    }
}
