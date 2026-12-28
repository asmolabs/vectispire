//! The wire side of the domain's `backlog_query`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::backlog_query`.

/// The OWASP Top 10 categories the grid holds, in the standard's order.
pub const OWASP_CATEGORIES: [&str; 10] = [
    "A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10",
];

/// The columns `GET /api/v1/issues` reads a page in order of (`sort`), each reversed by a leading `-`; absent,
/// the most severe first. The domain's `BacklogSort` spells the same names, a test holding the two equal.
pub const BACKLOG_SORTS: [&str; 8] = [
    "severity",
    "identifier",
    "first_seen",
    "last_seen",
    "tool",
    "epss",
    "cvss",
    "times_seen",
];
