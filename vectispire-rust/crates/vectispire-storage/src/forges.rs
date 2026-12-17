//! Forge connections, their discoveries, their snapshot and the provenance of what was imported
//! (`t_forge_connection`, `t_forge_discovery`, `t_forge_repository`, `t_forge_import_link`) — Java's
//! `ForgeConnectionRepository`, `ForgeDiscoveryRepository`, `ForgeRepositoryRepository` and
//! `ForgeImportLinkRepository`.
//!
//! **Every move of a run is a conditional update naming the state it expects** — the scan queue's pattern: of
//! two control-plane instances racing on one run, exactly one takes it, and a run whose lease went to another
//! instance writes nothing more. **One run per connection at a time**: the connection's id is the run's
//! `active_key`, unique while it is pending or running, cleared when it ends.

use crate::{Result, StorageError};
use uuid::Uuid;

fn uuid_of(column: &str) -> Result<Uuid> {
    Uuid::try_parse(column.trim())
        .map_err(|_| StorageError::Corrupt(format!("a forge connection id: {column:?}")))
}

fn corrupt(what: &str, value: &str) -> StorageError {
    StorageError::Corrupt(format!("a forge {what}: {value:?}"))
}

mod connections;
mod discovery;
mod estate;

pub use connections::{
    NameTaken, connection, connections, delete_connection, imported_counts, insert_connection,
    name_taken, update_connection,
};
pub use discovery::{
    Ending, InProgress, PageWritten, Progress, SnapshotColumn, StoredDiscovery, discoveries,
    discovery, discovery_by_id, finish, give_back, latest_discoveries, latest_selectable,
    listed_by, recover_lapsed, renew, repositories_page, request, set_language,
    set_tracked_branches, take, waiting, waiting_on, write_page,
};
pub use estate::{
    ImportTarget, Imported, Raced, import, import_links, plan_estate, present_by_identity,
    target_branches,
};
