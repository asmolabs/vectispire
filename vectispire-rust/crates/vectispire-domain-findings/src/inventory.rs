//! What a scan's result writes to the inventory — Java's `ScanInventory` and what it calls:
//! `ComponentInventory.record`, `BuildSbomInventory.complete` and `ApiInventoryService.record`.
//!
//! **Absent is not empty, on both halves** (decision 0007). An SBOM absent leaves the target's
//! previous inventory alone; an API half absent leaves its rows alone, and one present and empty
//! clears them — the cataloguer ran and found nothing. The rules are here, pure; the rows are
//! written by `vectispire_storage::inventory`, in the result's own transaction.

pub mod apis;
pub mod completion;
pub mod components;

#[cfg(test)]
mod tests;
