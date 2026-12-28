//! `vectispire reseal-secrets`: every value still sealed under a previous key sealed again under the current one —
//! the step that ends a rotation of `ENCRYPTION_KEY`, after which the old key leaves
//! `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` without losing anything. Under Vault's custody the same pass moves the
//! values a local key still seals into Vault ([`Kms::open`] calls them `PreviousKey`).
//!
//! **It walks the census's own enumeration** ([`encryption_census::values`]): Java's procedure once named three
//! stores while the signing key and the second factors went on reading under the old key, and removing it disabled
//! sign-in for every account with a second factor. A store the census counts is a store this moves.
//!
//! **Idempotent and resumable.** Only a value a previous key opens is written; one already under the current key,
//! in the clear or empty is left as it is. Each value is written alone and conditionally — while its column still
//! holds what was opened — so the pass can run beside a serving instance, twice at once, or be cut anywhere: what
//! it did stays done, and the next run takes what is left. A value saved in between is counted `changed`, never
//! overwritten with the older secret.
//!
//! **A value no key opens is said, never touched**: deleting it would turn a missing key — one forgotten in
//! `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` — into a lost secret. It is counted and named store by store, and the exit
//! code says it apart ([`Verdict`]).
//!
//! **A seal that fails stops the pass** — Vault not answering, the random source: the next value would fail the
//! same way, and a run that goes on would report a thousand failures for one cause.

use crate::encryption_census::{self, Place, SealedValue};
use crate::kms::{Kms, SealError};
use vectispire_crypto::{Decrypted, is_ciphertext};
use vectispire_domain::encryption_census::{Store, StoreCensus};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::text::java_trim;
use vectispire_storage::{Database, StorageError, mfa, sealed_values, settings, signing};

/// What one pass did in one store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreReseal {
    pub store: Store,
    /// Written under the current key.
    pub resealed: u64,
    /// Opened by a previous key, but saved again by someone else before it was written: left to the value saved.
    pub changed: u64,
    /// No configured key opens it: left as it is.
    pub unreadable: u64,
}

/// Why a pass stopped.
#[derive(Debug, thiserror::Error)]
pub enum ResealError {
    #[error("the database failed: {0}")]
    Storage(#[from] StorageError),
    #[error(
        "{store}: a value could not be sealed again, so the pass stopped there ({reason}); what was re-sealed before stays so, and the next run takes up the rest"
    )]
    Seal { store: Store, reason: SealError },
}

/// What is to be done with one stored value.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    /// Under the current key already, in the clear, or empty.
    Keep,
    /// Opened by a previous key: this, sealed under the current one, takes its place.
    Write(String),
    /// No configured key opens it.
    Unreadable,
}

/// Whether a pass also carries over the HTTPS tokens sealed before their host was part of their place.
///
/// **Asked for by name, once, never done by a routine pass.** The pass seals each such token for the host
/// its row names *that day*: whoever can write to the database and kept a ciphertext from before could put
/// it back beside a host of their choosing and wait for the next rotation to bind it there. A flag is the
/// operator's word that the hosts were looked at; nothing stored in the database can stand for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitTokenHosts {
    /// A token sealed for its row alone is left as it is, and counted with those no key opens.
    Leave,
    /// `--bind-git-token-hosts`: such a token is sealed again for its row and its host.
    Bind,
}

/// Opens `value` as the census does — its column trimmed as Java's `trim` — and seals what a previous key opened;
/// under [`GitTokenHosts::Bind`], also what only its earlier place opens.
async fn step(keys: &Kms, value: &SealedValue, hosts: GitTokenHosts) -> Result<Step, SealError> {
    let stored = java_trim(value.stored.as_deref().unwrap_or_default());
    if stored.is_empty() || !is_ciphertext(stored) {
        return Ok(Step::Keep);
    }
    match keys.open(stored, &value.context).await {
        Decrypted::Current(_) => Ok(Step::Keep),
        Decrypted::PreviousKey(plain) => Ok(Step::Write(
            keys.seal(plain.expose(), &value.context).await?,
        )),
        Decrypted::Unreadable => {
            let (Some(earlier), GitTokenHosts::Bind) = (&value.earlier_context, hosts) else {
                return Ok(Step::Unreadable);
            };
            match keys.open(stored, earlier).await {
                Decrypted::Current(plain) | Decrypted::PreviousKey(plain) => Ok(Step::Write(
                    keys.seal(plain.expose(), &value.context).await?,
                )),
                Decrypted::Unreadable => Ok(Step::Unreadable),
            }
        }
    }
}

/// Writes `replacement` where `place` is, only while it still holds `expected` — the column as read, untrimmed.
async fn write(
    db: &Database,
    place: &Place,
    expected: &str,
    replacement: &str,
    now: Instant,
) -> Result<bool, StorageError> {
    match place {
        Place::Column(column, id) => {
            sealed_values::replace(db, *column, id, expected, replacement).await
        }
        Place::TotpSecret(account) => {
            mfa::replace_secret(
                db,
                vectispire_kernel::ids::UserId(*account),
                expected,
                replacement,
            )
            .await
        }
        Place::BackupCodes(account) => {
            mfa::replace_backup_codes(
                db,
                vectispire_kernel::ids::UserId(*account),
                expected,
                replacement,
                now,
            )
            .await
        }
        Place::Setting(setting) => {
            settings::replace(db, setting.key(), expected, replacement).await
        }
        Place::Signing(row) => signing::replace(db, *row, expected, replacement).await,
        Place::Suggestion(place) => {
            vectispire_storage::checklist_suggestions::reseal(db, place, expected, replacement)
                .await
        }
    }
}

/// One pass over every sealed value. `progress` hears a line per store that had anything to move or to say.
///
/// # Errors
/// [`ResealError`]: the database, or a seal that failed — what was written before stays written.
pub async fn reseal(
    db: &Database,
    keys: &Kms,
    hosts: GitTokenHosts,
    now: Instant,
    progress: &mut dyn FnMut(&str),
) -> Result<Vec<StoreReseal>, ResealError> {
    let values = encryption_census::values(db).await?;
    let mut done: Vec<StoreReseal> = Store::ALL
        .iter()
        .map(|&store| StoreReseal {
            store,
            resealed: 0,
            changed: 0,
            unreadable: 0,
        })
        .collect();
    for value in &values {
        let Some(tally) = done.iter_mut().find(|tally| tally.store == value.store) else {
            continue;
        };
        match step(keys, value, hosts)
            .await
            .map_err(|reason| ResealError::Seal {
                store: value.store,
                reason,
            })? {
            Step::Keep => {}
            Step::Unreadable => tally.unreadable += 1,
            Step::Write(replacement) => {
                let expected = value.stored.as_deref().unwrap_or_default();
                if write(db, &value.place, expected, &replacement, now).await? {
                    tally.resealed += 1;
                } else {
                    tally.changed += 1;
                }
            }
        }
    }
    for tally in done
        .iter()
        .filter(|t| t.resealed + t.changed + t.unreadable > 0)
    {
        progress(&format!(
            "{}: {} re-sealed, {} saved again meanwhile and left as saved, {} no configured key opens",
            tally.store, tally.resealed, tally.changed, tally.unreadable
        ));
    }
    if hosts == GitTokenHosts::Leave {
        let unbound = encryption_census::unbound_git_tokens(db, keys).await?;
        if unbound > 0 {
            progress(&format!(
                "{unbound} HTTPS token(s) are sealed for their row alone, not for their host, and were left as they are: check each token's host, then run `{}` once",
                encryption_census::BIND_GIT_TOKEN_HOSTS
            ));
        }
    }
    Ok(done)
}

/// What the census says once the pass is over, and the exit code it means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// `0` nothing depends on a previous key and every value opens; `1` values remain under a previous key;
    /// `3` nothing depends on a previous key, but values no configured key opens remain.
    pub exit: u8,
    pub lines: Vec<String>,
}

/// The census read as an operator needs it: the stores still holding a value under a previous key, those
/// holding a value nothing opens, and whether the previous keys can go.
#[must_use]
pub fn verdict(census: &[StoreCensus], under_vault: bool) -> Verdict {
    let mut lines = Vec::new();
    for store in census.iter().filter(|s| s.previous_key > 0) {
        lines.push(format!(
            "{}: {} value(s) still sealed under a previous key",
            store.store, store.previous_key
        ));
    }
    for store in census.iter().filter(|s| s.unreadable > 0) {
        lines.push(format!(
            "{}: {} value(s) no configured key opens — not deleted; find the key that sealed them, or enter the secret again ({})",
            store.store, store.unreadable, store.reseal
        ));
    }
    let remaining: u64 = census.iter().map(|s| s.previous_key).sum();
    let unreadable: u64 = census.iter().map(|s| s.unreadable).sum();
    let exit = if remaining > 0 {
        lines.push(format!(
            "{remaining} value(s) remain under a previous key: keep {} and run `vectispire reseal-secrets` again",
            if under_vault {
                "the local ENCRYPTION_KEY"
            } else {
                "VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS"
            }
        ));
        1
    } else {
        lines.push(if under_vault {
            "no value depends on a local key any more: every sealed value is in Vault's custody".to_owned()
        } else {
            "no value depends on a previous key any more: VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS can be removed".to_owned()
        });
        if unreadable > 0 {
            lines.push(format!(
                "{unreadable} value(s) no configured key opens: removing a key cannot lose them, no key opens them already"
            ));
            3
        } else {
            0
        }
    };
    Verdict { exit, lines }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use vectispire_crypto::{Context, EncryptionKey, Keyring, SecretState};
    use vectispire_domain::encryption_census::Seal;

    fn key(seed: u8) -> EncryptionKey {
        EncryptionKey::derive(&base64::engine::general_purpose::STANDARD.encode([seed; 32]))
            .expect("key")
    }

    fn value(stored: Option<&str>, context: Context) -> SealedValue {
        SealedValue {
            store: Store::GitTokens,
            place: Place::TotpSecret(1),
            stored: stored.map(str::to_owned),
            context,
            earlier_context: None,
        }
    }

    /// The rotation's step on one value: a previous key's value sealed again under the current key, for the same
    /// context; nothing else written.
    #[tokio::test]
    async fn only_a_value_a_previous_key_opens_is_sealed_again() {
        let context = Context::git_token("0b6f7d2e-0000-4000-8000-000000000001", "git.example.org");
        let old = Keyring::from(key(1))
            .seal("token", &context)
            .expect("sealed");
        let rotating = Kms::from(Keyring::new(Some(key(2)), [key(1)]));

        let Step::Write(replacement) = step(
            &rotating,
            &value(Some(&format!(" {old}\n")), context.clone()),
            GitTokenHosts::Leave,
        )
        .await
        .expect("sealed") else {
            panic!("a previous key's value is written")
        };
        let reopened = rotating.open(&replacement, &context).await;
        assert_eq!(reopened.state(), SecretState::Current);
        assert_eq!(
            reopened.plain().map(|p| p.expose().to_owned()).as_deref(),
            Some("token")
        );
        // Under the new key alone it opens: the old key can go.
        assert_eq!(
            Kms::from(Keyring::from(key(2)))
                .open(&replacement, &context)
                .await
                .state(),
            SecretState::Current
        );

        // Run again on what it wrote: nothing to do — idempotent.
        assert_eq!(
            step(
                &rotating,
                &value(Some(&replacement), context.clone()),
                GitTokenHosts::Leave
            )
            .await,
            Ok(Step::Keep)
        );
        for kept in [None, Some(""), Some("  "), Some("in the clear")] {
            assert_eq!(
                step(
                    &rotating,
                    &value(kept, context.clone()),
                    GitTokenHosts::Leave
                )
                .await,
                Ok(Step::Keep),
                "{kept:?}"
            );
        }
        // Bound to its row: the same ciphertext under another context opens with no key.
        assert_eq!(
            step(
                &rotating,
                &value(Some(&old), Context::git_token("another", "git.example.org")),
                GitTokenHosts::Leave
            )
            .await,
            Ok(Step::Unreadable)
        );
        // A key that is not configured any more: said, never written.
        let forgotten = Kms::from(Keyring::from(key(2)));
        assert_eq!(
            step(
                &forgotten,
                &value(Some(&old), context),
                GitTokenHosts::Leave
            )
            .await,
            Ok(Step::Unreadable)
        );
    }

    /// A token sealed for its row alone — the JVM's, or this build's before the host was bound — is carried over
    /// by the pass that is asked to, and by no other: a routine rotation that bound it would seal it for whatever
    /// host its row named that day.
    #[tokio::test]
    async fn a_token_is_bound_to_its_host_only_when_the_pass_is_asked_to() {
        let id = "0b6f7d2e-0000-4000-8000-000000000001";
        let bound = Context::git_token(id, "git.example.org");
        let earlier = Context::git_token_without_host(id);
        let token = |stored: &str| SealedValue {
            earlier_context: Some(earlier.clone()),
            ..value(Some(stored), bound.clone())
        };
        for (keys, sealing) in [
            (Kms::from(Keyring::from(key(1))), key(1)),
            // Under a previous key too: one pass binds and rotates.
            (Kms::from(Keyring::new(Some(key(2)), [key(1)])), key(1)),
        ] {
            let before = Keyring::from(sealing)
                .seal("glpat", &earlier)
                .expect("sealed");
            assert_eq!(
                step(&keys, &token(&before), GitTokenHosts::Leave).await,
                Ok(Step::Unreadable)
            );
            let Step::Write(replacement) = step(&keys, &token(&before), GitTokenHosts::Bind)
                .await
                .expect("sealed")
            else {
                panic!("the token is bound")
            };
            let reopened = keys.open(&replacement, &bound).await;
            assert_eq!(reopened.state(), SecretState::Current);
            assert_eq!(
                reopened.plain().map(|p| p.expose().to_owned()).as_deref(),
                Some("glpat")
            );
            // For its host and no other, and no longer for the row alone.
            assert_eq!(
                keys.open(&replacement, &Context::git_token(id, "evil.example"))
                    .await
                    .state(),
                SecretState::Unreadable
            );
            assert_eq!(
                keys.open(&replacement, &earlier).await.state(),
                SecretState::Unreadable
            );
            assert_eq!(
                step(&keys, &token(&replacement), GitTokenHosts::Bind).await,
                Ok(Step::Keep),
                "idempotent"
            );
        }
        // A value with no earlier place is not looked for under one, and a key nobody has opens nothing.
        let before = Keyring::from(key(1))
            .seal("glpat", &earlier)
            .expect("sealed");
        let keys = Kms::from(Keyring::from(key(1)));
        assert_eq!(
            step(
                &keys,
                &value(Some(&before), bound.clone()),
                GitTokenHosts::Bind
            )
            .await,
            Ok(Step::Unreadable)
        );
        assert_eq!(
            step(
                &Kms::from(Keyring::from(key(3))),
                &token(&before),
                GitTokenHosts::Bind
            )
            .await,
            Ok(Step::Unreadable)
        );
    }

    #[tokio::test]
    async fn without_a_current_key_nothing_is_sealed() {
        let context = Context::ticket_token();
        let old = Keyring::from(key(1)).seal("t", &context).expect("sealed");
        let previous_only = Kms::from(Keyring::new(None, [key(1)]));
        assert_eq!(
            step(
                &previous_only,
                &value(Some(&old), context),
                GitTokenHosts::Leave
            )
            .await,
            Err(SealError::NoKey)
        );
    }

    fn census(store: Store, seals: &[Seal]) -> StoreCensus {
        StoreCensus::of(store, seals.iter().copied())
    }

    #[test]
    fn the_verdict_says_whether_the_previous_keys_can_go() {
        let done = verdict(
            &[
                census(Store::SshKeys, &[Seal::Current, Seal::Clear, Seal::Empty]),
                census(Store::TotpSecrets, &[]),
            ],
            false,
        );
        assert_eq!(done.exit, 0);
        assert_eq!(
            done.lines,
            [
                "no value depends on a previous key any more: VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS can be removed"
            ]
        );

        let pending = verdict(
            &[
                census(Store::SshKeys, &[Seal::PreviousKey, Seal::PreviousKey]),
                census(Store::OpenaiKey, &[Seal::Unreadable]),
                census(Store::TotpSecrets, &[Seal::PreviousKey]),
            ],
            false,
        );
        assert_eq!(
            pending.exit, 1,
            "a previous key still needed wins over an unreadable value"
        );
        assert_eq!(
            pending.lines[0],
            "SSH deploy keys: 2 value(s) still sealed under a previous key"
        );
        assert_eq!(
            pending.lines[1],
            "TOTP secrets: 1 value(s) still sealed under a previous key"
        );
        assert!(
            pending.lines[2]
                .starts_with("OpenAI API key: 1 value(s) no configured key opens — not deleted")
        );
        assert_eq!(
            pending.lines[3],
            "3 value(s) remain under a previous key: keep VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS and run `vectispire reseal-secrets` again"
        );

        let lost = verdict(
            &[census(Store::OpenaiKey, &[Seal::Unreadable, Seal::Current])],
            false,
        );
        assert_eq!(lost.exit, 3);
        assert_eq!(lost.lines.len(), 3);
        assert_eq!(
            lost.lines[2],
            "1 value(s) no configured key opens: removing a key cannot lose them, no key opens them already"
        );

        let vault = verdict(&[census(Store::GitTokens, &[Seal::PreviousKey])], true);
        assert!(
            vault.lines[1].contains("keep the local ENCRYPTION_KEY"),
            "{:?}",
            vault.lines
        );
        assert_eq!(
            verdict(&[], true).lines,
            ["no value depends on a local key any more: every sealed value is in Vault's custody"]
        );
    }
}
