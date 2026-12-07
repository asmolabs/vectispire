//! The forges, spoken to — Java's `ForgeProbes`, `GitLabClient`, `GitHubClient`, `OutboundPager`,
//! `GitLabLister`, `GitHubLister`, `DiscoveryExecution`, `DiscoveryQueue` and `DiscoveryWorker`. Every request
//! goes through [`crate::pinned::OutboundHttp`]: the outbound guard asked at each one under the connection's
//! policy (`PUBLIC_ONLY` unless the administrator stated the server is internal), the connection pinned to the
//! addresses checked, no redirect, bounded in time and size.
//!
//! **A pinned CA is not honoured yet** (`PinnedCa` is not ported): a connection carrying one is neither probed
//! nor listed — falling back on the runtime's trust store would be the opposite of what was pinned — and its
//! discovery fails `connection_unusable`, saying so.

mod pager;
pub mod probe;
pub mod worker;

pub use pager::{Pager, PagerFailure};
