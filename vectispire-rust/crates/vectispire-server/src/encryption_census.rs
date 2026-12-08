//! The census of every sealed store — Java's `EncryptionCensus` and the `SealedStore` each module
//! implements, gathered here since the stores are rows this build reads, not beans: `GET
//! /actuator/encryption` and the warning at start while a value depends on a previous key.
//!
//! **Said at start while a previous key is needed**: the previous key is in the environment for exactly as
//! long as a rotation lasts, and an instance starting with rows still under it names the stores — a
//! rotation left half-way is in the log of every restart, not in the first sign-in refused the day the old
//! key is removed.

use crate::state::AppState;
use vectispire_crypto::{Context, EncryptionKey, FORMAT_PREFIX, SecretState, open_with_any};
use vectispire_domain::encryption_census::{Seal, Store, StoreCensus};
use vectispire_domain::settings::Setting;
use vectispire_domain::text::java_trim;
use vectispire_storage::sealed_values::{self, SealedColumn};
use vectispire_storage::signing::{self as signing_rows, Row};
use vectispire_storage::{Result, settings};

/// A Vault Transit ciphertext — recognised as a ciphertext (never as a value in the clear), though this
/// build opens none: Vault is not ported.
const VAULT_PREFIX: &str = "vault:";

/// `EncryptionService.sealOf`: what a stored value is sealed under, without handing out what it holds.
fn seal_of(keys: &[EncryptionKey], stored: Option<&str>, context: &Context) -> Seal {
    let value = java_trim(stored.unwrap_or_default());
    if value.is_empty() {
        return Seal::Empty;
    }
    if !value.starts_with(FORMAT_PREFIX) && !value.starts_with(VAULT_PREFIX) {
        return Seal::Clear;
    }
    match open_with_any(keys, value, context).state {
        SecretState::Current => Seal::Current,
        SecretState::PreviousKey => Seal::PreviousKey,
        SecretState::Unreadable => Seal::Unreadable,
    }
}

/// Every store, its values counted against the configured keys.
pub async fn take(state: &AppState) -> Result<Vec<StoreCensus>> {
    let keys = &state.keys;
    let db = &state.db;
    let mut census = Vec::with_capacity(12);

    for (store, column, context) in [
        (
            Store::SshKeys,
            SealedColumn::SshKeys,
            Context::ssh_private_key as fn(&str) -> Context,
        ),
        (
            Store::GitTokens,
            SealedColumn::GitTokens,
            Context::git_token,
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
        let rows = sealed_values::rows(db, column).await?;
        census.push(StoreCensus::of(
            store,
            rows.iter()
                .map(|row| seal_of(keys, row.sealed.as_deref(), &context(&row.id))),
        ));
    }

    let factors = sealed_values::second_factors(db).await?;
    census.push(StoreCensus::of(
        Store::TotpSecrets,
        factors
            .iter()
            .map(|f| seal_of(keys, f.totp_secret.as_deref(), &Context::totp_secret(f.id))),
    ));
    census.push(StoreCensus::of(
        Store::TotpBackupCodes,
        factors.iter().map(|f| {
            seal_of(
                keys,
                f.mfa_backup_codes.as_deref(),
                &Context::mfa_backup_codes(f.id),
            )
        }),
    ));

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
        let stored = settings::get(db, setting.key()).await?;
        census.push(StoreCensus::of(
            store,
            [seal_of(keys, stored.as_deref(), &context)],
        ));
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
        let stored = signing_rows::read(db, row).await?;
        census.push(StoreCensus::of(
            store,
            [seal_of(keys, stored.as_deref(), &context)],
        ));
    }
    Ok(census)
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
    for store in census.iter().filter(|s| s.depends_on_previous_key()) {
        tracing::warn!(
            "{}: {} value(s) are still sealed under a previous ENCRYPTION_KEY, which must stay in VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS until they are re-sealed — {}.",
            store.store,
            store.previous_key,
            store.reseal
        );
    }
    for store in census.iter().filter(|s| s.unreadable > 0) {
        tracing::error!(
            "{}: {} value(s) cannot be decrypted by any configured key.",
            store.store,
            store.unreadable
        );
    }
}
