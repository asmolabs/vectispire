//! How the items of a new version relate to the previous version's — Java's `VersionPairing`, which
//! decides what happens to a project's answers when it moves to the new version (decision 0032 §4).
//!
//! Same key and digest: unchanged, the answer carried as current. Same key, another digest: changed, a
//! carried answer waits for somebody to confirm it. A key only one side has: added or removed. **Paired by
//! hand**: the importer says an added item is a removed one reworded; it takes the old key and is always
//! changed.

use super::Invalid;
use super::items::{ChecklistItem, ItemKey};
use std::collections::{BTreeMap, HashMap, HashSet};

/// What became of one item between the two versions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Unchanged {
        previous: ChecklistItem,
        next: ChecklistItem,
    },
    /// `paired_by_hand`: the importer said these two are one control; `next` carries the old key.
    Changed {
        previous: ChecklistItem,
        next: ChecklistItem,
        paired_by_hand: bool,
    },
    Added(ChecklistItem),
    Removed(ChecklistItem),
}

/// "The new version's item `added` is the previous version's `removed`, reworded."
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManualPair {
    pub added: ItemKey,
    pub removed: ItemKey,
}

/// The changes, the new version's items first in their order then the removed ones; and the new
/// version's items with the keys they are stored under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pairing {
    pub changes: Vec<Change>,
    pub next: Vec<ChecklistItem>,
}

/// An item as the importer saw it — its row — rather than a key they never saw.
fn describe(key: &ItemKey, items: &HashMap<&ItemKey, &ChecklistItem>) -> String {
    items.get(key).map_or_else(
        || "an item that does not exist".to_owned(),
        |item| format!("the item on row {}", item.row),
    )
}

/// Pairs two versions' items.
///
/// # Errors
/// [`Invalid`]: a pair naming an item that is not added, or not removed, or an item paired twice.
pub fn pair(
    previous: &[ChecklistItem],
    next: &[ChecklistItem],
    by_hand: &[ManualPair],
) -> Result<Pairing, Invalid> {
    let before: HashMap<&ItemKey, &ChecklistItem> = previous.iter().map(|i| (&i.key, i)).collect();
    let after: HashMap<&ItemKey, &ChecklistItem> = next.iter().map(|i| (&i.key, i)).collect();
    let mut renamed: BTreeMap<&ItemKey, &ItemKey> = BTreeMap::new();
    let mut claimed: HashSet<&ItemKey> = HashSet::new();
    for pair in by_hand {
        if !after.contains_key(&pair.added) || before.contains_key(&pair.added) {
            return Err(Invalid(format!(
                "An item paired by hand must be one the new version adds; {} is not.",
                describe(&pair.added, &after)
            )));
        }
        if !before.contains_key(&pair.removed) || after.contains_key(&pair.removed) {
            return Err(Invalid(format!(
                "An item paired by hand must be one the new version removes; {} is not.",
                describe(&pair.removed, &before)
            )));
        }
        if renamed.insert(&pair.added, &pair.removed).is_some() {
            return Err(Invalid(format!(
                "{} is paired twice.",
                describe(&pair.added, &after)
            )));
        }
        if !claimed.insert(&pair.removed) {
            return Err(Invalid(format!(
                "{} is paired twice.",
                describe(&pair.removed, &before)
            )));
        }
    }
    let mut changes = Vec::new();
    let mut rekeyed = Vec::new();
    for item in next {
        if let Some(old) = renamed.get(&item.key) {
            let paired = item.clone().with_key((*old).clone());
            changes.push(Change::Changed {
                previous: (*before[old]).clone(),
                next: paired.clone(),
                paired_by_hand: true,
            });
            rekeyed.push(paired);
            continue;
        }
        rekeyed.push(item.clone());
        match before.get(&item.key) {
            None => changes.push(Change::Added(item.clone())),
            Some(was) if was.content_digest() == item.content_digest() => {
                changes.push(Change::Unchanged {
                    previous: (*was).clone(),
                    next: item.clone(),
                });
            }
            Some(was) => changes.push(Change::Changed {
                previous: (*was).clone(),
                next: item.clone(),
                paired_by_hand: false,
            }),
        }
    }
    for item in previous {
        if !after.contains_key(&item.key) && !claimed.contains(&item.key) {
            changes.push(Change::Removed(item.clone()));
        }
    }
    Ok(Pairing {
        changes,
        next: rekeyed,
    })
}
