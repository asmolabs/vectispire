//! The census of every sealed store — Java's `EncryptionCensus` and the `SealedStore` each module
//! implements, gathered here since the stores are rows this build reads, not beans: `GET
//! /actuator/encryption` and the warning at start while a value depends on a previous key.
//!
//! **Said at start while a previous key is needed**: the previous key is in the environment for exactly as
//! long as a rotation lasts, and an instance starting with rows still under it names the stores — a
//! rotation left half-way is in the log of every restart, not in the first sign-in refused the day the old
//! key is removed.

use crate::kms::Kms;
use crate::state::AppState;
use vectispire_crypto::{Context, SecretState, is_ciphertext};
use vectispire_domain::encryption_census::{Seal, Store, StoreCensus};
use vectispire_domain::settings::Setting;
use vectispire_kernel::text::java_trim;
use vectispire_storage::sealed_values::{self, SealedColumn};
use vectispire_storage::signing::{self as signing_rows, Row};
use vectispire_storage::{Database, Result, settings};

/// `EncryptionService.sealOf`: what a stored value is sealed under, without handing out what it holds. Under
/// Vault's custody a value a local key opens is `PreviousKey` ([`Kms::open`]): one still to move into Vault.
pub(crate) async fn seal_of(keys: &Kms, stored: Option<&str>, context: &Context) -> Seal {
    let value = java_trim(stored.unwrap_or_default());
    if value.is_empty() {
        return Seal::Empty;
    }
    if !is_ciphertext(value) {
        return Seal::Clear;
    }
    match keys.open(value, context).await.state() {
        SecretState::Current => Seal::Current,
        SecretState::PreviousKey => Seal::PreviousKey,
        SecretState::Unreadable => Seal::Unreadable,
    }
}

/// Where one sealed value lives — what a re-seal writes back to ([`crate::reseal`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Place {
    /// A row of a table holding one sealed column, by the id its context names.
    Column(SealedColumn, String),
    /// An account's TOTP secret.
    TotpSecret(i64),
    /// An account's backup codes.
    BackupCodes(i64),
    /// A sealed setting of `t_setting`.
    Setting(Setting),
    /// One of the document signing key's rows.
    Signing(Row),
    /// A scan's ASVS excerpts or a model exchange (decision 0051).
    Suggestion(vectispire_storage::checklist_suggestions::SealedPlace),
}

/// One stored value of a sealed store: where it is, what the column holds as read, and the context it is sealed for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SealedValue {
    pub store: Store,
    pub place: Place,
    pub stored: Option<String>,
    pub context: Context,
    /// The context the value was sealed for before its place named more than it did — an HTTPS token's,
    /// before its host ([`Context::git_token_without_host`]). **Nothing that uses a secret reads it**: the
    /// census counts the values it still opens apart ([`unbound_git_tokens`]) and `vectispire reseal-secrets
    /// --bind-git-token-hosts` seals them again for [`Self::context`].
    pub earlier_context: Option<Context>,
}

/// **Every sealed value, store by store — the one enumeration** the census counts and `vectispire reseal-secrets`
/// re-seals, so a store the census knows is a store the rotation moves. A store with no row has no value here and
/// still its line in the census ([`census`]).
pub(crate) async fn values(db: &Database) -> Result<Vec<SealedValue>> {
    let mut values = java_values(db).await?;
    use vectispire_storage::checklist_suggestions::{self as suggestions, SealedPlace};
    for (place, sealed) in suggestions::sealed_values(db).await? {
        let (store, context) = match &place {
            SealedPlace::Excerpts { scan_id } => {
                (Store::AsvsExcerpts, Context::scan_excerpts(*scan_id))
            }
            SealedPlace::Exchange {
                request_id,
                chapter,
                ..
            } => (
                Store::SuggestionExchanges,
                Context::suggestion_exchange(*request_id, chapter),
            ),
        };
        values.push(SealedValue {
            store,
            place: Place::Suggestion(place),
            stored: Some(sealed),
            context,
            earlier_context: None,
        });
    }
    Ok(values)
}

/// The sealed values of the stores the Java control plane had — every store but the two Rust added with
/// its own tables (V13: the ASVS excerpts, the suggestion exchanges).
///
/// Apart from [`values`] for `vectispire migrate`, which counts the **source**: read with [`values`], a Java
/// database has no such table, the census fails, and the comparison of the sealed values between source
/// and target was skipped without a word on every conversion from the day V13 landed. A store added to
/// Rust with a table of its own goes in [`values`]; one Java had goes here.
pub(crate) async fn java_values(db: &Database) -> Result<Vec<SealedValue>> {
    let mut values = Vec::new();
    for (store, column, context) in [
        (
            Store::SshKeys,
            SealedColumn::SshKeys,
            Context::ssh_private_key as fn(&str) -> Context,
        ),
        (
            Store::ForgeConnections,
            SealedColumn::ForgeConnections,
            Context::forge_connection,
        ),
        (
            Store::SiemAuthorization,
            SealedColumn::SiemAuthorization,
            |_: &str| Context::siem_auth_header(),
        ),
    ] {
        for row in sealed_values::rows(db, column).await? {
            values.push(SealedValue {
                store,
                context: context(&row.id),
                place: Place::Column(column, row.id),
                stored: row.sealed,
                earlier_context: None,
            });
        }
    }
    for row in sealed_values::git_tokens(db).await? {
        values.push(SealedValue {
            store: Store::GitTokens,
            context: Context::git_token(&row.id, &row.host),
            earlier_context: Some(Context::git_token_without_host(&row.id)),
            place: Place::Column(SealedColumn::GitTokens, row.id),
            stored: row.sealed,
        });
    }

    let factors = sealed_values::second_factors(db).await?;
    for factor in &factors {
        values.push(SealedValue {
            store: Store::TotpSecrets,
            place: Place::TotpSecret(factor.id),
            stored: factor.totp_secret.clone(),
            context: Context::totp_secret(factor.id),
            earlier_context: None,
        });
    }
    for factor in factors {
        values.push(SealedValue {
            store: Store::TotpBackupCodes,
            place: Place::BackupCodes(factor.id),
            stored: factor.mfa_backup_codes,
            context: Context::mfa_backup_codes(factor.id),
            earlier_context: None,
        });
    }

    for (store, setting, context) in [
        (
            Store::TrackerToken,
            Setting::TicketToken,
            Context::ticket_token(),
        ),
        (
            Store::TrackerWebhookSecret,
            Setting::TicketWebhookSecret,
            Context::ticket_webhook_secret(),
        ),
        (
            Store::NotificationSigningSecret,
            Setting::NotificationWebhookSecret,
            Context::notification_webhook_secret(),
        ),
        (
            Store::OpenaiKey,
            Setting::AiReviewOpenaiKey,
            Context::openai_key(),
        ),
    ] {
        values.push(SealedValue {
            store,
            place: Place::Setting(setting),
            stored: settings::get(db, setting.key()).await?,
            context,
            earlier_context: None,
        });
    }

    for (store, row, context) in [
        (
            Store::DocumentSigningKey,
            Row::StoredKey,
            Context::document_signing_key(),
        ),
        (
            Store::PublishedSigningKeys,
            Row::SealedRecord,
            Context::document_signing_keys(),
        ),
    ] {
        values.push(SealedValue {
            store,
            place: Place::Signing(row),
            stored: signing_rows::read(db, row).await?,
            context,
            earlier_context: None,
        });
    }

    Ok(values)
}

/// Every store, its values counted against `keys` — a line for each of [`Store::ALL`], rows or none.
pub async fn census(db: &Database, keys: &Kms) -> Result<Vec<StoreCensus>> {
    Ok(count(&values(db).await?, keys).await)
}

/// [`census`] of a Java database ([`java_values`]): the same lines, the stores Java never had at zero —
/// what a converted database must count again, store by store.
pub(crate) async fn java_census(db: &Database, keys: &Kms) -> Result<Vec<StoreCensus>> {
    Ok(count(&java_values(db).await?, keys).await)
}

async fn count(values: &[SealedValue], keys: &Kms) -> Vec<StoreCensus> {
    let mut census = Vec::with_capacity(Store::ALL.len());
    for &store in Store::ALL {
        let mut seals = Vec::new();
        for value in values.iter().filter(|value| value.store == store) {
            seals.push(seal_of(keys, value.stored.as_deref(), &value.context).await);
        }
        census.push(StoreCensus::of(store, seals));
    }
    census
}

/// What an operator runs to bind the HTTPS tokens sealed before their host was part of their place.
pub(crate) const BIND_GIT_TOKEN_HOSTS: &str = "vectispire reseal-secrets --bind-git-token-hosts";

/// **The HTTPS tokens a configured key opens, but only for the place they had before their host was bound**
/// — a database converted from Java, or written by a build before 17/12/2026. The census counts them
/// unreadable, which is what they are to a scan; this tells them from a lost key, so that the start and the
/// re-seal can name the one command that carries them over.
pub(crate) async fn unbound_git_tokens(db: &Database, keys: &Kms) -> Result<u64> {
    Ok(unbound_among(&values(db).await?, keys).await)
}

/// [`unbound_git_tokens`] of a Java database, read through [`java_values`] for the reason given there:
/// [`values`] fails on a database without Rust's tables, and a count that fails on every source is a
/// comparison that never runs.
pub(crate) async fn java_unbound_git_tokens(db: &Database, keys: &Kms) -> Result<u64> {
    Ok(unbound_among(&java_values(db).await?, keys).await)
}

async fn unbound_among(values: &[SealedValue], keys: &Kms) -> u64 {
    let mut unbound = 0;
    for value in values {
        let Some(earlier) = &value.earlier_context else {
            continue;
        };
        if seal_of(keys, value.stored.as_deref(), &value.context).await == Seal::Unreadable
            && matches!(
                seal_of(keys, value.stored.as_deref(), earlier).await,
                Seal::Current | Seal::PreviousKey
            )
        {
            unbound += 1;
        }
    }
    unbound
}

/// Every store, its values counted against the configured keys.
pub(crate) async fn take(state: &AppState) -> Result<Vec<StoreCensus>> {
    census(&state.db, &state.keys).await
}

/// `warnWhileAPreviousKeyIsNeeded`: once, at start. A start is not refused over a report — the route
/// answers the same question on demand.
pub async fn warn_at_start(state: &AppState) {
    let census = match take(state).await {
        Ok(census) => census,
        Err(unreadable) => {
            tracing::warn!(%unreadable, "Could not take the census of the sealed stores at start");
            return;
        }
    };
    let under_vault = state.keys.transit().is_some();
    for store in census.iter().filter(|s| s.depends_on_previous_key()) {
        if under_vault {
            tracing::warn!(
                "{}: {} value(s) are still sealed under a local ENCRYPTION_KEY rather than by Vault; keep that key configured until they are re-sealed — `vectispire reseal-secrets` moves them all, or: {}.",
                store.store,
                store.previous_key,
                store.reseal
            );
            continue;
        }
        tracing::warn!(
            "{}: {} value(s) are still sealed under a previous ENCRYPTION_KEY, which must stay in VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS until they are re-sealed — `vectispire reseal-secrets` moves them all, or: {}.",
            store.store,
            store.previous_key,
            store.reseal
        );
    }
    match unbound_git_tokens(&state.db, &state.keys).await {
        Ok(0) => {}
        Ok(unbound) => tracing::error!(
            "{unbound} HTTPS token(s) are sealed for their row alone, not for the host they are presented to — a database converted from Vectispire 1, or written before the host was bound. They are not used as they are: run `{BIND_GIT_TOKEN_HOSTS}` once, after checking each token's host on the tokens screen."
        ),
        Err(unreadable) => {
            tracing::warn!(%unreadable, "Could not tell which HTTPS tokens are still to be bound to their host");
        }
    }
    for store in census.iter().filter(|s| s.clear > 0) {
        tracing::error!(
            "{}: {} value(s) are stored in the clear, not sealed under ENCRYPTION_KEY — a row written before encryption, or by hand. They are refused, never used; enter the secret again to seal it.",
            store.store,
            store.clear
        );
    }
    for store in census.iter().filter(|s| s.unreadable > 0) {
        tracing::error!(
            "{}: {} value(s) cannot be decrypted by any configured key — the key that sealed them is missing from ENCRYPTION_KEY and VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS, or the value was damaged. Nothing deletes them; enter the secret again once it is known to be lost.",
            store.store,
            store.unreadable
        );
    }
}
