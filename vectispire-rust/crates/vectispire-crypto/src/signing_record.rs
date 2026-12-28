//! The record of every public half this deployment has signed with — Java's `SigningKeyService.Known` and
//! `reconcile`, pure. Sealed into `t_setting` (`internal.document_signing_keys.sealed`) by the server, one
//! line per key: `keyId;activeFrom;retiredAt;base64 DER`, `-` for a time not known. The lines are stored
//! data a migration carries, and written as Java writes them.
//!
//! **The id is recomputed from the key, never read**: everything finds a key by its id — the revocation
//! list, the route serving one id, the verification naming the key it matched — so a line whose id is not
//! its key's own is refused, as is one whose key cannot be read.

use crate::cosign::PublicKey;
use std::collections::BTreeSet;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::signing::KeyStatus;

/// A public half signed with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    pub key_id: String,
    pub active_from: Option<Instant>,
    pub retired_at: Option<Instant>,
    /// The SPKI encoding, base64, as the line holds it.
    pub der: String,
}

impl Known {
    /// The line, or `None` when it cannot be taken as written.
    #[must_use]
    pub fn parse(line: &str) -> Option<Self> {
        let fields: Vec<&str> = line.split(';').collect();
        let [id, from, retired, der] = fields[..] else {
            return None;
        };
        let key = PublicKey::parse(der).ok()?;
        (key.key_id() == id).then_some(())?;
        Some(Self {
            key_id: id.to_owned(),
            active_from: time(from)?,
            retired_at: time(retired)?,
            der: der.to_owned(),
        })
    }

    #[must_use]
    pub fn of(key: &PublicKey, active_from: Option<Instant>, retired_at: Option<Instant>) -> Self {
        Self {
            key_id: key.key_id(),
            active_from,
            retired_at,
            der: key.der_base64(),
        }
    }

    /// The line as Java writes it: an instant as `Instant.toString()`.
    #[must_use]
    pub fn line(&self) -> String {
        let at = |t: Option<Instant>| t.map_or_else(|| "-".to_owned(), Instant::java_string);
        format!(
            "{};{};{};{}",
            self.key_id,
            at(self.active_from),
            at(self.retired_at),
            self.der
        )
    }

    /// Where the key stands: revoked when listed so, otherwise the record's — retired once it has a date.
    #[must_use]
    pub fn status(&self, revoked: &BTreeSet<String>) -> KeyStatus {
        if revoked.contains(&self.key_id) {
            KeyStatus::Revoked
        } else if self.retired_at.is_none() {
            KeyStatus::Active
        } else {
            KeyStatus::Retired
        }
    }

    /// The key itself; the line was read only if it parsed, so this does not fail for a parsed one.
    #[must_use]
    pub fn public_key(&self) -> Option<PublicKey> {
        PublicKey::parse(&self.der).ok()
    }
}

/// `-` for a time not known; `None` (the line refused) for one that does not read.
fn time(field: &str) -> Option<Option<Instant>> {
    if field == "-" {
        Some(None)
    } else {
        Instant::parse(field).ok().map(Some)
    }
}

/// The record as read: the lines taken, and the ones refused, kept verbatim — a rotation writes them back
/// so that whoever investigates finds what was written.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Record {
    pub keys: Vec<Known>,
    pub refused: Vec<String>,
}

impl Record {
    /// Java's `read`: the row `String.trim`med, its lines (`\n`, `\r`, `\r\n`) not blank, each parsed.
    #[must_use]
    pub fn read(row: Option<&str>) -> Self {
        let mut record = Self::default();
        let Some(row) = row.map(vectispire_kernel::text::java_trim) else {
            return record;
        };
        for line in java_lines(row).filter(|l| !is_java_blank(l)) {
            match Known::parse(line) {
                Some(known) => record.keys.push(known),
                None => record.refused.push(line.to_owned()),
            }
        }
        record
    }

    /// The value sealed into the row: the keys' lines, then the refused ones verbatim, `\n`-joined.
    #[must_use]
    pub fn text(keys: &[Known], refused: &[String]) -> String {
        keys.iter()
            .map(Known::line)
            .chain(refused.iter().cloned())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// `String.lines()`: split on `\n`, `\r` and `\r\n`, no trailing empty line.
fn java_lines(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = text;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let end = rest.find(['\n', '\r']).unwrap_or(rest.len());
        let line = &rest[..end];
        rest = &rest[end..];
        if rest.starts_with("\r\n") {
            rest = &rest[2..];
        } else if !rest.is_empty() {
            rest = &rest[1..];
        }
        Some(line)
    })
}

fn is_java_blank(line: &str) -> bool {
    line.chars()
        .all(vectispire_kernel::text::is_java_whitespace)
}

/// What [`reconcile`] needs to know of the instance.
#[derive(Debug)]
pub struct Instance<'a> {
    /// The key this instance signs with.
    pub active: &'a PublicKey,
    /// When this instance started: a key retired after it was retired under this instance.
    pub started_at: Instant,
    pub now: Instant,
    /// The generated key a configured one replaced, when a key is configured and the stored one reads.
    pub replaced_stored: Option<&'a PublicKey>,
}

/// Java's `reconcile`: the active key recorded as such — the one it replaces retired, not removed —, and
/// the stored key a configured one replaced recorded too. `before` unchanged when nothing is to be written,
/// and when the active key was retired *after this instance started* (a rolling restart: an instance not
/// yet restarted never takes the record back).
#[must_use]
pub fn reconcile(before: &[Known], instance: &Instance<'_>) -> Vec<Known> {
    let active_id = instance.active.key_id();
    let mut after = Vec::with_capacity(before.len() + 2);
    let mut present = false;
    for known in before {
        if known.key_id == active_id {
            present = true;
            if known
                .retired_at
                .is_some_and(|retired| retired > instance.started_at)
            {
                return before.to_vec();
            }
            // A key brought back — a rotation rolled back — is active again from now.
            after.push(if known.retired_at.is_none() {
                known.clone()
            } else {
                Known {
                    active_from: Some(instance.now),
                    retired_at: None,
                    ..known.clone()
                }
            });
        } else {
            after.push(if known.retired_at.is_none() {
                Known {
                    retired_at: Some(instance.now),
                    ..known.clone()
                }
            } else {
                known.clone()
            });
        }
    }
    if !present {
        after.push(Known::of(instance.active, Some(instance.now), None));
    }
    if let Some(stored) = instance.replaced_stored {
        let stored_id = stored.key_id();
        if after.iter().all(|k| k.key_id != stored_id) {
            after.push(Known::of(stored, None, Some(instance.now)));
        }
    }
    after
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cosign::SigningKey;

    fn at(seconds: i64) -> Instant {
        Instant::from_unix_millis(seconds * 1000).unwrap_or(Instant::EPOCH)
    }

    #[test]
    fn a_line_reads_back_and_a_forged_id_is_refused() {
        let key = SigningKey::generate().expect("key");
        let known = Known::of(key.public(), Some(at(10)), None);
        assert_eq!(Known::parse(&known.line()), Some(known.clone()));
        let other = SigningKey::generate().expect("key");
        let forged = format!("{};-;-;{}", other.key_id(), known.der);
        assert_eq!(Known::parse(&forged), None);
        assert_eq!(Known::parse("a;b;c"), None);
        assert_eq!(
            Known::parse(&format!("{};never;-;{}", known.key_id, known.der)),
            None
        );
    }

    #[test]
    fn the_record_keeps_its_refused_lines_verbatim() {
        let key = SigningKey::generate().expect("key");
        let line = Known::of(key.public(), None, None).line();
        let record = Record::read(Some(&format!("  {line}\r\n\n  \ngarbage;x\r")));
        assert_eq!(record.keys.len(), 1);
        assert_eq!(record.refused, ["garbage;x"]);
        assert_eq!(
            Record::text(&record.keys, &record.refused),
            format!("{line}\ngarbage;x")
        );
        assert_eq!(Record::read(None), Record::default());
    }

    #[test]
    fn a_new_key_retires_the_old_one_and_a_rollback_is_taken_only_by_a_restarted_instance() {
        let old = SigningKey::generate().expect("key");
        let new = SigningKey::generate().expect("key");
        let before = vec![Known::of(old.public(), Some(at(1)), None)];
        let after = reconcile(
            &before,
            &Instance {
                active: new.public(),
                started_at: at(5),
                now: at(10),
                replaced_stored: None,
            },
        );
        assert_eq!(after[0].retired_at, Some(at(10)));
        assert_eq!(after[1].key_id, new.key_id());
        assert_eq!(after[1].active_from, Some(at(10)));
        // The old instance, started at 5, signs for the first time at 20: retired under it, kept retired.
        let unchanged = reconcile(
            &after,
            &Instance {
                active: old.public(),
                started_at: at(5),
                now: at(20),
                replaced_stored: None,
            },
        );
        assert_eq!(unchanged, after);
        // Restarted on the old key at 30: a rollback, active again from now.
        let rolled_back = reconcile(
            &after,
            &Instance {
                active: old.public(),
                started_at: at(30),
                now: at(31),
                replaced_stored: None,
            },
        );
        assert_eq!(rolled_back[0].retired_at, None);
        assert_eq!(rolled_back[0].active_from, Some(at(31)));
        assert_eq!(rolled_back[1].retired_at, Some(at(31)));
    }

    #[test]
    fn the_stored_key_a_configured_one_replaced_is_recorded_retired() {
        let configured = SigningKey::generate().expect("key");
        let stored = SigningKey::generate().expect("key");
        let after = reconcile(
            &[],
            &Instance {
                active: configured.public(),
                started_at: at(1),
                now: at(2),
                replaced_stored: Some(stored.public()),
            },
        );
        assert_eq!(after.len(), 2);
        assert_eq!(after[1].key_id, stored.key_id());
        assert_eq!(
            (after[1].active_from, after[1].retired_at),
            (None, Some(at(2)))
        );
    }
}
