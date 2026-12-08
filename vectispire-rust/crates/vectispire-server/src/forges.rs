//! The forges, spoken to — Java's `ForgeProbes`, `GitLabClient`, `GitHubClient`, `OutboundPager`,
//! `GitLabLister`, `GitHubLister`, `DiscoveryExecution`, `DiscoveryQueue` and `DiscoveryWorker`. Every request
//! goes through [`crate::pinned::OutboundHttp`]: the outbound guard asked at each one under the connection's
//! policy (`PUBLIC_ONLY` unless the administrator stated the server is internal), the connection pinned to the
//! addresses checked, no redirect, bounded in time and size.
//!
//! **A pinned CA** (`caPem`) is the only authority a connection's requests are presented through, checked
//! current at every use. And [`token_watch`] announces each connection's token expiry — `ForgeTokenWatch`.

mod pager;
pub mod probe;
pub mod token_watch;
pub mod worker;

pub use pager::{Pager, PagerFailure};
