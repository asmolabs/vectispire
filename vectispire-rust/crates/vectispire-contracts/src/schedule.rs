//! The wire side of the domain's `schedule`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::schedule`.

use vectispire_kernel::wire_enum;

wire_enum! {
    pub enum ScheduleMode {
        /// "Never rescan this", set by an operator.
        Manual => "manual",
        Cron => "cron",
        Interval => "interval",
        /// Neither of its own: the installation's default interval, which may be none.
        Default => "default",
    }
}
