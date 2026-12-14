//! The wire side of the domain's `backlog_query`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::backlog_query`.

/// The OWASP Top 10 categories the grid holds, in the standard's order.
pub const OWASP_CATEGORIES: [&str; 10] = [
    "A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10",
];
