//! The open quality backlog's shape — Java's `GET /api/v1/quality/overview`: the most frequent rules, the
//! most affected files, the densest repositories, within the caller's allowance. A "top offenders" list
//! is a ranking of other people's code, so it is narrowed like every other read.

/// How many rows each ranking holds: enough to see a pattern, few enough to be read.
pub const TOP: i64 = 8;

pub use vectispire_contracts::posture::quality::{Bucket, QualityOverview};
