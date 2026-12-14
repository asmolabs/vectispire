//! The wire side of the domain's `scan`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::scan`.

use vectispire_kernel::text::java_trim;
use vectispire_kernel::wire_enum;

wire_enum! {
    pub enum ScanStatus {
        Pending => "pending",
        Scanning => "scanning",
        Completed => "completed",
        Failed => "failed",
    }
}

impl ScanStatus {
    #[must_use]
    pub const fn is_in_flight(self) -> bool {
        matches!(self, Self::Pending | Self::Scanning)
    }

    /// Java's `fromWireName`: trimmed and case-folded.
    #[must_use]
    pub fn lenient(value: &str) -> Option<Self> {
        Self::from_wire(&java_trim(value).to_lowercase())
    }
}
