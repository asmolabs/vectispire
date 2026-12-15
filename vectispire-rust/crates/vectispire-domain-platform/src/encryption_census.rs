//! Which key every sealed store depends on — Java's `EncryptionCensus`, `StoreCensus` and `SealedStore`,
//! served at `GET /actuator/encryption` to an administrator's session.
//!
//! **A rotation of `ENCRYPTION_KEY` is finished when no store reports a value under a previous key**, and
//! only the stores know their rows. Java's procedure once named three of them while the signing key, the
//! second factors and the integration secrets went on reading under the old key: removing it disabled
//! sign-in for every account with a second factor and stopped every signature. Every place a value is
//! sealed ([`Store::ALL`]) has its line here; a new place without one makes the census say a rotation is
//! finished while its values still need the old key. It says how many values stand where, never what they
//! hold.

use serde::Serialize;
use vectispire_kernel::wire_enum;

/// Where one stored value stands against the configured keys — `EncryptionService.Seal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seal {
    /// Sealed under the current key.
    Current,
    /// Readable only through `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS`: removing that key loses it.
    PreviousKey,
    /// No configured key opens it.
    Unreadable,
    /// Stored before it was encrypted, and still used as it is.
    Clear,
    /// Nothing stored: nothing to re-seal.
    Empty,
}

wire_enum! {
    /// Every kind of value sealed under `ENCRYPTION_KEY`, by the name an operator knows it by — Java's
    /// stores, in Java's words.
    pub enum Store {
        SshKeys => "SSH deploy keys",
        GitTokens => "HTTPS clone tokens",
        ForgeConnections => "Forge connection tokens",
        DocumentSigningKey => "Document signing key",
        PublishedSigningKeys => "Published document signing keys",
        TotpSecrets => "TOTP secrets",
        TotpBackupCodes => "TOTP backup codes",
        TrackerToken => "Tracker access token",
        TrackerWebhookSecret => "Inbound tracker webhook secret",
        NotificationSigningSecret => "Notification webhook signing secret",
        OpenaiKey => "OpenAI API key",
        SiemAuthorization => "SIEM authorization header",
        AsvsExcerpts => "ASVS excerpts of scans",
        SuggestionExchanges => "Checklist suggestion exchanges",
    }
}

impl Store {
    /// The gesture that moves a value still under a previous key to the current one — Java's sentence.
    #[must_use]
    pub const fn reseal(self) -> &'static str {
        match self {
            Self::SshKeys | Self::GitTokens => {
                "add the key again, move the repositories to it, and delete the old row"
            }
            Self::ForgeConnections => {
                "save the connection (PATCH /api/v1/forge-connections/{id} with {}) or replace its token"
            }
            Self::DocumentSigningKey | Self::PublishedSigningKeys => "re-sealed by the next start",
            Self::TotpSecrets | Self::TotpBackupCodes => {
                "re-sealed at the account's next second-factor check, or by enrolling again"
            }
            Self::TrackerToken => "set the token again on the ticketing settings",
            Self::TrackerWebhookSecret => {
                "set the secret again on the ticketing settings, and in the tracker"
            }
            Self::NotificationSigningSecret => {
                "set the secret again on the notification settings, and in the receiver"
            }
            Self::OpenaiKey => "set the key again on the model review settings",
            Self::SiemAuthorization => "set the header again on the SIEM settings",
            Self::AsvsExcerpts | Self::SuggestionExchanges => {
                "re-sealed by vectispire reseal-secrets"
            }
        }
    }
}

/// How the values of one store stand — `StoreCensus`, in Java's members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct StoreCensus {
    pub store: String,
    pub reseal: String,
    pub current: u64,
    pub previous_key: u64,
    pub unreadable: u64,
    pub clear: u64,
}

impl StoreCensus {
    /// Counts `seals` for `store`, one value at a time.
    #[must_use]
    pub fn of(store: Store, seals: impl IntoIterator<Item = Seal>) -> Self {
        let mut census = Self {
            store: store.wire_name().to_owned(),
            reseal: store.reseal().to_owned(),
            current: 0,
            previous_key: 0,
            unreadable: 0,
            clear: 0,
        };
        for seal in seals {
            match seal {
                Seal::Current => census.current += 1,
                Seal::PreviousKey => census.previous_key += 1,
                Seal::Unreadable => census.unreadable += 1,
                Seal::Clear => census.clear += 1,
                Seal::Empty => {}
            }
        }
        census
    }

    /// Whether this store still needs a previous key.
    #[must_use]
    pub const fn depends_on_previous_key(&self) -> bool {
        self.previous_key > 0
    }
}

/// `GET /actuator/encryption`: `rotationFinished` when no value of any store still needs a previous key —
/// it can then leave `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS`. The stores by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct EncryptionReport {
    pub rotation_finished: bool,
    pub stores: Vec<StoreCensus>,
}

impl From<Vec<StoreCensus>> for EncryptionReport {
    fn from(mut stores: Vec<StoreCensus>) -> Self {
        stores.sort_by(|a, b| a.store.cmp(&b.store));
        Self {
            rotation_finished: !stores.iter().any(StoreCensus::depends_on_previous_key),
            stores,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rotation_is_finished_when_no_store_needs_a_previous_key() {
        let report = EncryptionReport::from(vec![
            StoreCensus::of(
                Store::TotpSecrets,
                [Seal::Current, Seal::Empty, Seal::Clear],
            ),
            StoreCensus::of(Store::SshKeys, [Seal::Current, Seal::Unreadable]),
        ]);
        assert!(report.rotation_finished);
        assert_eq!(report.stores[0].store, "SSH deploy keys", "by name");
        assert_eq!(
            (report.stores[1].current, report.stores[1].clear),
            (1, 1),
            "empty counts nowhere"
        );
        let pending =
            EncryptionReport::from(vec![StoreCensus::of(Store::OpenaiKey, [Seal::PreviousKey])]);
        assert!(!pending.rotation_finished);
        assert_eq!(
            serde_json::to_value(&pending.stores[0]).ok(),
            Some(serde_json::json!({
                "store": "OpenAI API key",
                "reseal": "set the key again on the model review settings",
                "current": 0, "previousKey": 1, "unreadable": 0, "clear": 0
            }))
        );
    }
}
