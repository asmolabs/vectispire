//! The audit log's operations and its hash chain — Java's `AuditOperation` and `AuditChain`.
//!
//! Each entry hashes its predecessor's hash with its own content. Deleting or editing a row breaks
//! the chain at that point; [`verify_chain`] says where. Concurrent writers of several instances
//! may legitimately start branches (several roots), never fork one: the storage takes the chain's
//! row lock before reading the head.

use std::collections::{HashMap, HashSet};
use vectispire_kernel::digest::{canonical_instant, sha256_fields};
use vectispire_kernel::instant::Instant;

pub use vectispire_contracts::audit::AuditOperation;

/// The operation of the entry an erasure is recorded by: the account's deletion. Every entry pseudonymised
/// names it (`t_audit_log.erased_by`), and [`verify_chain`] accepts an erased entry only when it does — an
/// erasure that no chained entry announces is a tampering.
pub const ERASURE_OPERATION: AuditOperation = AuditOperation::UserDeleted;

/// What introduces the seal at the end of an erasure entry's description: [`sealed`] writes it,
/// [`verify_chain`] reads it. Part of what the entry's hash covers, so a data contract — an exported log
/// is verified years later by these very bytes.
pub const ERASURE_SEAL_MARK: &str = " — seal sha256:";

/// The UTF-16 length of a seal as written: the mark, then 64 hexadecimal digits.
const ERASURE_SEAL_UNITS: usize = 15 + 64;

/// **The seal of everything erased**: one digest over every pseudonymised entry as it now stands — its id,
/// the erasure it names, and each field its own hash covered but the link — in the order of the ids.
///
/// An erased entry's content is no longer compared with its hash, so nothing in the entry says what it
/// should hold. The seal does: the erasure entry is appended with the digest of the whole erased state in
/// its description, which its hash covers ([`sealed`]), and [`verify_chain`] compares the state with the
/// newest erasure's seal. An entry rewritten and marked erased by an old erasure changes the state; so
/// does an erased entry edited afterwards.
///
/// **The whole state, not the entries of one erasure**: a later erasure rewrites entries an earlier one
/// had pseudonymised — an administrator deleted last year acted on the person deleted today — and takes
/// them over (`erased_by`), which no digest fixed in the earlier entry could follow. **Without the link**
/// (`previous_hash`, `entry_hash`): the chain checks those itself, and a repair that re-links the log
/// ([`rebuild_chain`]) leaves every seal true.
#[must_use]
pub fn erased_state_seal<'a>(entries: impl IntoIterator<Item = &'a VerifiableEntry>) -> String {
    let mut erased: Vec<(&str, &str, &Entry)> = entries
        .into_iter()
        .filter_map(|e| e.erasure().map(|by| (e.id.trim(), by, &e.entry)))
        .collect();
    erased.sort_unstable_by_key(|(id, _, _)| *id);
    let timestamps: Vec<Option<String>> = erased
        .iter()
        .map(|(_, _, entry)| entry.timestamp.map(canonical_instant))
        .collect();
    sha256_fields(
        erased
            .iter()
            .zip(&timestamps)
            .flat_map(|((id, by, entry), timestamp)| {
                [
                    Some(*id),
                    Some(*by),
                    timestamp.as_deref(),
                    Some(entry.operation_type.as_str()),
                    entry.resource_id.as_deref(),
                    entry.user_id.as_deref(),
                    entry.ip_address.as_deref(),
                    entry.user_agent.as_deref(),
                    entry.description.as_deref(),
                ]
            }),
    )
}

/// An erasure entry's description with the seal at its end, within `width` UTF-16 units (the column's):
/// the sentence gives way, never the seal — a seal cut short is a chain that reads as broken.
#[must_use]
pub fn sealed(description: &str, seal: &str, width: usize) -> String {
    let room = width.saturating_sub(ERASURE_SEAL_UNITS);
    format!(
        "{}{ERASURE_SEAL_MARK}{seal}",
        vectispire_kernel::text::truncate_utf16(description, room)
    )
}

/// The seal an entry's description ends with, if it ends with one.
fn seal_in(description: &str) -> Option<&str> {
    let (_, seal) = description.rsplit_once(ERASURE_SEAL_MARK)?;
    (seal.len() == 64 && seal.bytes().all(|b| b.is_ascii_hexdigit())).then_some(seal)
}

/// What the hash covers, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub previous_hash: Option<String>,
    /// As the database returns it; canonicalised here, never by the caller.
    pub timestamp: Option<Instant>,
    pub operation_type: String,
    pub resource_id: Option<String>,
    pub user_id: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiableEntry {
    pub id: String,
    /// `None` or empty for a row written before the chain existed.
    pub entry_hash: Option<String>,
    pub entry: Entry,
    /// The id of the entry recording the erasure that pseudonymised this one (`t_audit_log.erased_by`,
    /// the domain's `erasure` module); `None` for an entry as written.
    pub erased_by: Option<String>,
}

impl VerifiableEntry {
    /// The entry's hash, `None` for a row from before the chain — an empty one is such a row too.
    #[must_use]
    pub fn hash(&self) -> Option<&str> {
        self.entry_hash.as_deref().filter(|h| !h.is_empty())
    }

    fn erasure(&self) -> Option<&str> {
        self.erased_by
            .as_deref()
            .map(str::trim)
            .filter(|e| !e.is_empty())
    }
}

/// The outcome of a verification: the first break found, how many rows predate the chain, and how many
/// chained entries were pseudonymised by an erasure — linked, but their content no longer provable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    pub broken: Option<String>,
    /// The id of the entry the break was found at — what the offline verifier reports as the first broken
    /// link; `None` when the chain holds.
    pub broken_entry: Option<String>,
    pub unverifiable: usize,
    pub erased: usize,
}

#[must_use]
pub fn compute_entry_hash(entry: &Entry) -> String {
    let timestamp = entry.timestamp.map(canonical_instant);
    sha256_fields([
        entry.previous_hash.as_deref(),
        timestamp.as_deref(),
        Some(entry.operation_type.as_str()),
        entry.resource_id.as_deref(),
        entry.user_id.as_deref(),
        entry.ip_address.as_deref(),
        entry.user_agent.as_deref(),
        entry.description.as_deref(),
    ])
}

/// Checks every hash and every link.
///
/// A row without a hash is legitimate only if it is dated *strictly before* the oldest chained
/// entry — a row from before the switchover. One dated after means a row inserted or rewritten
/// by hand. A predecessor that no longer exists means an entry was deleted.
///
/// **An erased entry keeps its hash and its link**, so its successor still verifies and a deletion around
/// it is still caught; only its own content is no longer compared with its hash — it was pseudonymised
/// after it was hashed (the domain's `erasure` module). It is accepted only when it names, in `erased_by`, a chained
/// entry of [`ERASURE_OPERATION`] written at or after it — **and when the erased entries, all together,
/// are what the newest erasure sealed** ([`erased_state_seal`]). Naming an erasure was not enough: any
/// entry older than any account's deletion could be rewritten and marked erased by it, and nothing
/// compared what it then held with anything. An entry rewritten by hand and marked erased to hide it now
/// breaks the chain unless an erasure sealing that very state was also appended, in the open.
///
/// **Erased entries no erasure seals are a break**, not a tolerance: accepted, removing the newest
/// erasure entry — the one deletion the chain cannot see — would have brought the unchecked state back.
/// A log whose entries were erased by a release that wrote no seal reads as broken until the next
/// account deletion, which seals everything erased so far.
#[must_use]
pub fn verify_chain(entries: &[VerifiableEntry]) -> Verification {
    let chained: Vec<&VerifiableEntry> = entries.iter().filter(|e| e.hash().is_some()).collect();
    let unverifiable = entries.len() - chained.len();
    let known: HashSet<&str> = chained.iter().filter_map(|e| e.hash()).collect();
    let by_id: HashMap<&str, &VerifiableEntry> =
        chained.iter().map(|e| (e.id.trim(), *e)).collect();
    let mut erased = 0;
    let broken = |id: &str, reason: String| Verification {
        broken: Some(reason),
        broken_entry: Some(id.trim().to_owned()),
        unverifiable,
        erased: 0,
    };

    if let Some(oldest) = chained.iter().filter_map(|e| e.entry.timestamp).min() {
        let late_unhashed = entries
            .iter()
            .find(|e| e.hash().is_none() && e.entry.timestamp.is_some_and(|at| at > oldest));
        if let Some(entry) = late_unhashed {
            return broken(
                &entry.id,
                format!(
                    "Entry {} has no hash although the chaining had started: the row was inserted or modified.",
                    entry.id
                ),
            );
        }
    }

    for entry in entries {
        if let Some(erasure) = entry.erasure() {
            let recorded = by_id.get(erasure).is_some_and(|by| {
                by.entry.operation_type == ERASURE_OPERATION.wire_name()
                    && by.entry.timestamp >= entry.entry.timestamp
            });
            if !recorded {
                return broken(
                    &entry.id,
                    format!(
                        "Entry {}: it is marked erased by \"{erasure}\", which is no erasure recorded in the chain.",
                        entry.id
                    ),
                );
            }
        }
    }

    // The newest erasure that is itself as written: one pseudonymised since answers to the erasure that
    // did it, which is newer and sealed the state after rewriting it.
    let sealing = chained
        .iter()
        .filter(|e| {
            e.erasure().is_none() && e.entry.operation_type == ERASURE_OPERATION.wire_name()
        })
        .filter_map(|e| {
            let seal = seal_in(e.entry.description.as_deref().unwrap_or_default())?;
            Some((e.entry.timestamp, e.id.trim(), seal))
        })
        .max_by_key(|(at, id, _)| (*at, *id));
    match sealing {
        Some((_, id, seal)) => {
            if seal != erased_state_seal(entries) {
                return broken(
                    id,
                    format!(
                        "Entry {id} sealed the erased entries, and they are no longer what it sealed: one was rewritten after its erasure, or an entry was marked erased by hand."
                    ),
                );
            }
        }
        None => {
            if let Some(unsealed) = entries.iter().find(|e| e.erasure().is_some()) {
                return broken(
                    &unsealed.id,
                    format!(
                        "Entry {} is marked erased and no erasure in the chain seals the erased entries: its content cannot be told from a rewriting.",
                        unsealed.id.trim()
                    ),
                );
            }
        }
    }

    for entry in &chained {
        if entry.erasure().is_some() {
            erased += 1;
        } else if entry.hash() != Some(compute_entry_hash(&entry.entry).as_str()) {
            return broken(
                &entry.id,
                format!(
                    "Entry {}: its own content no longer matches its hash.",
                    entry.id
                ),
            );
        }
        // A `None` predecessor is a root: one per branch, one branch per instance that wrote at
        // the same moment as another.
        if let Some(previous) = entry.entry.previous_hash.as_deref()
            && !known.contains(previous)
        {
            return broken(
                &entry.id,
                format!(
                    "Entry {}: its predecessor \"{previous}\" has vanished from the log — an earlier entry was deleted.",
                    entry.id
                ),
            );
        }
    }
    Verification {
        broken: None,
        broken_entry: None,
        unverifiable,
        erased,
    }
}

/// Where an exported log is out of the order it was written in, if it is: `(entry id, reason)`.
///
/// [`verify_chain`] reads the log as a set — it is how the table is read, in no order of its own. A file is
/// a sequence, and the writer's: oldest first, each entry dated strictly after its predecessor
/// (`storage::audit`'s monotonic clock and the chain's lock). So in an export each entry's timestamp is at
/// least the one before it, and the entry it links to comes before it — a row moved elsewhere in the file
/// breaks one or the other, though no hash changed. A tie on the millisecond is tolerated either way: the
/// file orders ties by id, which says nothing of which was written first.
#[must_use]
pub fn out_of_order(entries: &[VerifiableEntry]) -> Option<(String, String)> {
    let mut seen: HashSet<&str> = HashSet::new();
    let mut latest: Option<Instant> = None;
    for entry in entries {
        let at = entry.entry.timestamp;
        if let (Some(at), Some(latest)) = (at, latest)
            && at < latest
        {
            return Some((
                entry.id.trim().to_owned(),
                format!(
                    "Entry {} is dated before the entry above it: the file is not in the order the log was written.",
                    entry.id.trim()
                ),
            ));
        }
        latest = latest.max(at);
        if let Some(previous) = entry.entry.previous_hash.as_deref()
            && let Some(hash) = entry.hash()
        {
            let tied = entries
                .iter()
                .find(|e| e.hash() == Some(previous))
                .is_some_and(|p| p.entry.timestamp == at);
            if !seen.contains(previous) && !tied {
                return Some((
                    entry.id.trim().to_owned(),
                    format!(
                        "Entry {} links to an entry that comes after it in the file: rows were moved.",
                        entry.id.trim()
                    ),
                ));
            }
            seen.insert(hash);
        } else if let Some(hash) = entry.hash() {
            seen.insert(hash);
        }
    }
    None
}

/// Re-links entries in the order given, each onto the previous one's new hash — the repair an
/// administrator runs after an accepted break, never something done silently.
#[must_use]
pub fn rebuild_chain(entries: &[VerifiableEntry]) -> Vec<VerifiableEntry> {
    let mut previous: Option<String> = None;
    entries
        .iter()
        .map(|source| {
            let entry = Entry {
                previous_hash: previous.take(),
                ..source.entry.clone()
            };
            let hash = compute_entry_hash(&entry);
            previous = Some(hash.clone());
            VerifiableEntry {
                id: source.id.clone(),
                entry_hash: Some(hash),
                entry,
                erased_by: source.erased_by.clone(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(second: u8) -> Instant {
        Instant::utc(2026, 1, 1, 0, 0, second).expect("valid")
    }

    fn entry(second: u8, description: &str) -> VerifiableEntry {
        VerifiableEntry {
            id: format!("e{second}"),
            entry_hash: None,
            entry: Entry {
                previous_hash: None,
                timestamp: Some(at(second)),
                operation_type: AuditOperation::LoginSuccess.wire_name().to_owned(),
                resource_id: Some("1".into()),
                user_id: Some("alice".into()),
                ip_address: None,
                user_agent: None,
                description: Some(description.into()),
            },
            erased_by: None,
        }
    }

    #[test]
    fn an_export_moved_out_of_order_is_seen() {
        let chain = rebuild_chain(&[entry(1, "a"), entry(2, "b"), entry(3, "c")]);
        assert_eq!(out_of_order(&chain), None);
        let mut swapped = chain.clone();
        swapped.swap(1, 2);
        // Still a valid chain as a set: only the order says the file was edited.
        assert!(verify_chain(&swapped).broken.is_none());
        assert_eq!(
            out_of_order(&swapped).map(|(id, _)| id),
            Some("e3".to_owned())
        );
        // Two entries on one millisecond are listed by id, which may put the later one first.
        let mut tied = chain.clone();
        tied[2].entry.timestamp = tied[1].entry.timestamp;
        let mut tied = rebuild_chain(&tied);
        tied.swap(1, 2);
        assert_eq!(out_of_order(&tied), None);
    }

    #[test]
    fn a_break_names_its_entry() {
        let mut chain = rebuild_chain(&[entry(1, "a"), entry(2, "b"), entry(3, "c")]);
        chain[1].entry.description = Some("edited".into());
        assert_eq!(verify_chain(&chain).broken_entry.as_deref(), Some("e2"));
    }

    #[test]
    fn a_rebuilt_chain_verifies() {
        let chain = rebuild_chain(&[entry(1, "a"), entry(2, "b"), entry(3, "c")]);
        assert_eq!(
            verify_chain(&chain),
            Verification {
                broken: None,
                broken_entry: None,
                unverifiable: 0,
                erased: 0,
            }
        );
    }

    /// The chain of `rebuild_chain(a, b, c)` plus the deletion of an account at second 4, recorded as
    /// the erasure — what `accounts::delete` and the deletion's entry leave.
    fn with_erasure() -> Vec<VerifiableEntry> {
        let mut deletion = entry(4, "Account 7 deleted");
        deletion.entry.operation_type = AuditOperation::UserDeleted.wire_name().to_owned();
        rebuild_chain(&[entry(1, "a"), entry(2, "b"), entry(3, "c"), deletion])
    }

    fn erase(entry: &mut VerifiableEntry, by: &str) {
        entry.entry.user_id = Some("erased:7".into());
        entry.entry.description = Some("pseudonymised".into());
        entry.erased_by = Some(by.into());
    }

    /// The newest erasure entry sealing the erased entries as they stand, the log re-linked over it — what
    /// the storage's append leaves, the seal computed under the chain's lock.
    fn seal(mut chain: Vec<VerifiableEntry>) -> Vec<VerifiableEntry> {
        let state = erased_state_seal(&chain);
        let newest = chain
            .iter_mut()
            .filter(|e| {
                e.erased_by.is_none()
                    && e.entry.operation_type == AuditOperation::UserDeleted.wire_name()
            })
            .max_by_key(|e| e.entry.timestamp)
            .expect("an erasure entry");
        let sentence = newest.entry.description.clone().unwrap_or_default();
        let sentence = sentence
            .rsplit_once(ERASURE_SEAL_MARK)
            .map_or(sentence.as_str(), |(before, _)| before);
        newest.entry.description = Some(sealed(sentence, &state, 255));
        rebuild_chain(&chain)
    }

    #[test]
    fn an_erased_entry_keeps_the_chain_verifiable() {
        let mut chain = with_erasure();
        erase(&mut chain[1], "e4");
        let mut chain = seal(chain);
        assert_eq!(
            verify_chain(&chain),
            Verification {
                broken: None,
                broken_entry: None,
                unverifiable: 0,
                erased: 1,
            }
        );
        // Erasure is no licence: a deletion next to an erased entry is still caught.
        chain.remove(0);
        assert!(
            verify_chain(&chain)
                .broken
                .is_some_and(|b| b.contains("vanished"))
        );
    }

    #[test]
    fn an_erasure_no_chained_entry_records_is_a_tampering() {
        // Marked erased by an entry that does not exist.
        let mut chain = with_erasure();
        erase(&mut chain[1], "e9");
        assert!(
            verify_chain(&chain)
                .broken
                .is_some_and(|b| b.contains("e2") && b.contains("e9"))
        );
        // By an entry that is no erasure.
        let mut chain = with_erasure();
        erase(&mut chain[1], "e3");
        assert!(
            verify_chain(&chain)
                .broken
                .is_some_and(|b| b.contains("e2"))
        );
        // By an erasure written before it.
        let mut chain = with_erasure();
        chain[0].entry.operation_type = AuditOperation::UserDeleted.wire_name().to_owned();
        let relinked = rebuild_chain(&chain);
        let mut chain = relinked;
        erase(&mut chain[1], "e1");
        assert!(
            verify_chain(&chain)
                .broken
                .is_some_and(|b| b.contains("e2"))
        );
        // The erasure entry itself, unchained, records nothing.
        let mut chain = with_erasure();
        chain[3].entry_hash = None;
        erase(&mut chain[1], "e4");
        assert!(verify_chain(&chain).broken.is_some());
    }

    #[test]
    fn an_entry_erased_at_the_erasures_own_instant_is_accepted() {
        let mut chain = with_erasure();
        chain[3].entry.timestamp = chain[2].entry.timestamp;
        let mut chain = rebuild_chain(&chain);
        erase(&mut chain[2], "e4");
        assert_eq!(verify_chain(&seal(chain)).broken, None);
    }

    /// The defect the seal closes. Naming a recorded erasure was all an erased entry owed: any entry older
    /// than any account's deletion could be rewritten, marked erased by it, and read as intact.
    #[test]
    fn an_entry_rewritten_and_marked_erased_by_an_old_erasure_breaks_the_chain() {
        let mut chain = with_erasure();
        erase(&mut chain[1], "e4");
        let sealed_chain = seal(chain);
        assert_eq!(verify_chain(&sealed_chain).broken, None);

        // Another entry, as written until now: rewritten, then hidden behind the erasure of months ago.
        let mut hidden = sealed_chain.clone();
        hidden[0].entry.description = Some("something else happened".into());
        hidden[0].erased_by = Some("e4".into());
        let verdict = verify_chain(&hidden);
        assert_eq!(verdict.broken_entry.as_deref(), Some("e4"), "{verdict:?}");
        assert!(
            verdict
                .broken
                .is_some_and(|b| b.contains("no longer what it sealed"))
        );

        // An entry the erasure did pseudonymise, edited afterwards: its hash no longer speaks for it, the seal does.
        for edit in [
            |e: &mut Entry| e.description = Some("pseudonymised, and more".into()),
            |e: &mut Entry| e.user_id = Some("erased:8".into()),
            |e: &mut Entry| e.operation_type = "LOGIN_FAILURE".into(),
            |e: &mut Entry| e.resource_id = Some("2".into()),
            |e: &mut Entry| e.ip_address = Some("10.0.0.1".into()),
            |e: &mut Entry| e.user_agent = Some("curl".into()),
            |e: &mut Entry| e.timestamp = Some(at(0)),
        ] {
            let mut edited = sealed_chain.clone();
            edit(&mut edited[1].entry);
            assert_eq!(
                verify_chain(&edited).broken_entry.as_deref(),
                Some("e4"),
                "{:?}",
                edited[1].entry
            );
        }

        // Taken back out of the erased: its content is not what its hash covered.
        let mut restored = sealed_chain.clone();
        restored[1].erased_by = None;
        assert!(verify_chain(&restored).broken.is_some());
    }

    /// Erased entries nothing seals are a break — or removing the newest erasure entry, the one deletion a
    /// chain cannot see, would bring back the state nothing checks.
    #[test]
    fn erased_entries_no_erasure_seals_break_the_chain() {
        let mut chain = with_erasure();
        erase(&mut chain[1], "e4");
        let verdict = verify_chain(&chain);
        assert_eq!(verdict.broken_entry.as_deref(), Some("e2"), "{verdict:?}");
        assert!(
            verdict
                .broken
                .is_some_and(|b| b.contains("no erasure in the chain seals"))
        );
        // An erasure that pseudonymised nothing seals the empty state, and a log without erasure owes none.
        assert_eq!(verify_chain(&seal(with_erasure())).broken, None);
        assert_eq!(verify_chain(&with_erasure()).broken, None);
        // A seal that is not one — cut, or not hexadecimal — seals nothing.
        let mut cut = seal(chain);
        let whole = cut[3].entry.description.clone().expect("sealed");
        cut[3].entry.description = Some(whole[..whole.len() - 1].to_owned());
        assert!(verify_chain(&rebuild_chain(&cut)).broken.is_some());
    }

    /// The seal follows the erasures: a later one takes over entries an earlier one pseudonymised, and the
    /// newest seal is the one the state answers to. Re-linking the log leaves it true.
    #[test]
    fn the_newest_erasure_seals_what_every_erasure_left() {
        let mut second = entry(5, "Account 8 deleted");
        second.id = "e5".into();
        second.entry.operation_type = AuditOperation::UserDeleted.wire_name().to_owned();
        let mut rows = with_erasure();
        erase(&mut rows[1], "e4");
        let mut rows = seal(rows);
        rows.push(second);
        // The second erasure rewrites an entry the first had pseudonymised, and one of its own.
        rows[1].entry.description = Some("pseudonymised twice".into());
        rows[1].erased_by = Some("e5".into());
        erase(&mut rows[2], "e5");
        let chain = seal(rebuild_chain(&rows));
        assert_eq!(verify_chain(&chain).broken, None);
        assert_eq!(verify_chain(&chain).erased, 2);
        assert_eq!(verify_chain(&rebuild_chain(&chain)).broken, None);
        // The first erasure's seal is of a state that has moved on: only the newest is compared.
        let mut stale = chain.clone();
        stale.pop();
        assert!(verify_chain(&stale).broken.is_some());
    }

    #[test]
    fn a_seal_fits_its_column_and_gives_way_to_nothing() {
        let seal = "a".repeat(64);
        let long = "é".repeat(400);
        let written = sealed(&long, &seal, 255);
        assert_eq!(written.encode_utf16().count(), 255);
        assert_eq!(seal_in(&written), Some(seal.as_str()));
        assert_eq!(
            sealed("Account deleted: erased:7", &seal, 255),
            format!("Account deleted: erased:7 — seal sha256:{seal}")
        );
        assert_eq!(seal_in("Account deleted: erased:7"), None);
        assert_eq!(
            seal_in(&format!("x — seal sha256:{}", "g".repeat(64))),
            None
        );
        // The state is read in the order of the ids, whatever order the rows come in.
        let mut chain = with_erasure();
        erase(&mut chain[1], "e4");
        erase(&mut chain[2], "e4");
        let forward = erased_state_seal(&chain);
        chain.reverse();
        assert_eq!(erased_state_seal(&chain), forward);
    }

    #[test]
    fn an_erasure_entry_may_itself_be_erased_later() {
        let mut deletion = entry(5, "Account 8 deleted");
        deletion.id = "e5".into();
        deletion.entry.operation_type = AuditOperation::UserDeleted.wire_name().to_owned();
        let mut rows = with_erasure();
        rows.push(deletion);
        let mut chain = rebuild_chain(&rows);
        erase(&mut chain[1], "e4");
        erase(&mut chain[3], "e5");
        let chain = seal(chain);
        assert_eq!(verify_chain(&chain).erased, 2);
        assert_eq!(verify_chain(&chain).broken, None);
    }

    #[test]
    fn an_edit_and_a_deletion_are_caught() {
        let mut chain = rebuild_chain(&[entry(1, "a"), entry(2, "b"), entry(3, "c")]);
        let mut edited = chain.clone();
        edited[1].entry.description = Some("B".into());
        assert!(
            verify_chain(&edited)
                .broken
                .is_some_and(|b| b.contains("e2"))
        );
        chain.remove(1);
        assert!(
            verify_chain(&chain)
                .broken
                .is_some_and(|b| b.contains("vanished"))
        );
    }

    #[test]
    fn rows_before_the_chain_are_unverifiable_and_rows_after_are_breaks() {
        let mut rows = vec![entry(0, "old")];
        rows.extend(rebuild_chain(&[entry(1, "a"), entry(2, "b")]));
        assert_eq!(
            verify_chain(&rows),
            Verification {
                broken: None,
                broken_entry: None,
                unverifiable: 1,
                erased: 0,
            }
        );
        rows.push(entry(5, "forged"));
        assert!(verify_chain(&rows).broken.is_some_and(|b| b.contains("e5")));
    }

    #[test]
    fn the_hash_is_the_java_formula() {
        let e = &entry(1, "a").entry;
        let expected = vectispire_kernel::digest::sha256_hex(
            "\u{0}2026-01-01T00:00:01.000Z\u{0}LOGIN_SUCCESS\u{0}1\u{0}alice\u{0}\u{0}\u{0}a",
        );
        assert_eq!(compute_entry_hash(e), expected);
    }
}
