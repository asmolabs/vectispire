//! The wire side of the domain's `sla`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::sla`.

use crate::issue::Severity;
use std::collections::BTreeMap;
use vectispire_kernel::instant::Duration;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// Where an issue stands against its window, as the backlog sends it (`slaState`).
    pub enum SlaState {
        OnTime => "on_time",
        DueSoon => "due_soon",
        Overdue => "overdue",
    }
}

/// The windows in force. Only positive ones are kept.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RemediationSla {
    pub windows: BTreeMap<Severity, Duration>,
}

impl RemediationSla {
    /// From each severity's window in days; zero and negative are dropped (no deadline).
    #[must_use]
    pub fn of_days(days: impl IntoIterator<Item = (Severity, i64)>) -> Self {
        Self {
            windows: days
                .into_iter()
                .filter(|&(_, days)| days > 0)
                .map(|(severity, days)| (severity, Duration::days(days)))
                .collect(),
        }
    }

    /// The window a severity is given, or `None` when it has none — `RemediationSla.windowFor`.
    #[must_use]
    pub fn window_for(&self, severity: Severity) -> Option<Duration> {
        self.windows.get(&severity).copied()
    }

    /// The instant before which an issue of each severity with a window is late.
    #[must_use]
    pub fn overdue_thresholds(&self, now: Instant) -> BTreeMap<Severity, Instant> {
        self.windows
            .iter()
            .map(|(&severity, &window)| (severity, now - window))
            .collect()
    }
}
