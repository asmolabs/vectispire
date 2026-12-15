//! The wire side of the domain's `gate`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::gate`.

use crate::scan::ScanStatus;

/// Whether the target's backlog is an observation of its code at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observation {
    Ok,
    NeverScanned,
    LastScanFailed,
    InProgress,
}

impl Observation {
    #[must_use]
    pub fn of(latest: Option<ScanStatus>) -> Self {
        match latest {
            None => Self::NeverScanned,
            Some(status) if status.is_in_flight() => Self::InProgress,
            Some(ScanStatus::Failed) => Self::LastScanFailed,
            Some(_) => Self::Ok,
        }
    }

    #[must_use]
    pub const fn examined(self) -> bool {
        matches!(self, Self::Ok)
    }

    /// An empty backlog is not a clean one when nothing looked.
    #[must_use]
    pub const fn refusal(self) -> Option<&'static str> {
        match self {
            Self::Ok => None,
            Self::NeverScanned => Some(
                "no scan of this target has completed — it was never examined, and an empty backlog is not a clean one",
            ),
            Self::LastScanFailed => Some(
                "the last scan of this target failed — its backlog is not an observation of the code as it is",
            ),
            Self::InProgress => Some("no scan of this target has finished yet"),
        }
    }
}
