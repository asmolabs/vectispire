//! The document signing key's public side: what is published of it, and what a verification answers —
//! `/api/v1/crypto/*` (Java's `CryptoController` and `SigningKeyService`).
//!
//! The keys themselves and the arithmetic are `vectispire_crypto::cosign`; the record of every key this
//! deployment has signed with is `vectispire_crypto::signing_record`. What is here is pure and is the
//! wire: the statuses, the sentences an auditor reads, the order of the published list.

use crate::instant::Instant;
use serde::{Deserialize, Serialize};

/// The algorithm every answer names: Java's `CosignSigner.ALGORITHM`.
pub const ALGORITHM: &str = "SHA256withECDSA";

/// The internal row of the generated private key, sealed under `ENCRYPTION_KEY` — a stored value the
/// migration carries.
pub const STORED_KEY: &str = "internal.document_signing_key";
/// The record of every public half signed with, sealed for its row.
pub const SEALED_KNOWN_KEYS: &str = "internal.document_signing_keys.sealed";
/// The unsealed record a pre-1.0 `develop` build kept: read, never trusted, never written.
pub const KNOWN_KEYS: &str = "internal.document_signing_keys";

wire_enum! {
    /// Where a known key stands: the one signing now, one that signed before, or one not to trust.
    pub enum KeyStatus {
        Active => "ACTIVE",
        Retired => "RETIRED",
        Revoked => "REVOKED",
    }
}

/// A public half this deployment has signed with, as `GET /api/v1/crypto/public-keys` answers it —
/// Java's `PublishedKeyResponse`, `null`s written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishedKey {
    pub key_id: String,
    pub status: KeyStatus,
    pub public_key: String,
    /// When this deployment first signed with it; `None` for a key recorded only as the stored key a
    /// configured one replaced, whose first use predates the record.
    pub active_from: Option<Instant>,
    /// When another key replaced it; `None` while it is the active one.
    pub retired_at: Option<Instant>,
}

/// The active key first, then the ones it replaced, most recent first — Java's comparator: active
/// before the rest, then `retiredAt` descending with `null` first. Stable, as Java's sort is.
pub fn publication_order(keys: &mut [PublishedKey]) {
    keys.sort_by(|a, b| {
        (a.status != KeyStatus::Active)
            .cmp(&(b.status != KeyStatus::Active))
            .then_with(|| match (a.retired_at, b.retired_at) {
                (None, None) => std::cmp::Ordering::Equal,
                (None, Some(_)) => std::cmp::Ordering::Less,
                (Some(_), None) => std::cmp::Ordering::Greater,
                (Some(x), Some(y)) => y.cmp(&x),
            })
    });
}

/// `POST /api/v1/crypto/verify`'s body, every member optional as Jackson reads a record.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyRequest {
    pub payload: Option<String>,
    pub signature: Option<String>,
    pub public_key: Option<String>,
}

/// What a signature was found to be.
///
/// `key_id`: the key it was checked against — the caller's own when they supplied one, otherwise the
/// Vectispire key it matched; `None` when it matched none. `vectispire_key`: whether that key is one of
/// Vectispire's. `key_status`: where it stands when it is one of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    pub valid: bool,
    pub key_id: Option<String>,
    pub vectispire_key: bool,
    pub key_status: Option<KeyStatus>,
    pub message: String,
}

impl Verification {
    /// The answer when a payload or a signature is missing — 200, as Java answers it.
    #[must_use]
    pub fn incomplete() -> Self {
        Self {
            valid: false,
            key_id: None,
            vectispire_key: false,
            key_status: None,
            message: "Payload and signature are required.".to_owned(),
        }
    }

    /// No key supplied, and none of the published ones matched.
    #[must_use]
    pub fn matched_none() -> Self {
        Self {
            valid: false,
            key_id: None,
            vectispire_key: true,
            key_status: None,
            message: "Signature does not match any of Vectispire's signing keys for this payload."
                .to_owned(),
        }
    }

    /// A supplied key the signature does not match; `known` is where that key stands among Vectispire's.
    #[must_use]
    pub fn not_the_supplied_key(key_id: String, known: Option<KeyStatus>) -> Self {
        Self {
            valid: false,
            key_id: Some(key_id),
            vectispire_key: known.is_some(),
            key_status: known,
            message: "Signature does not match the supplied key for this payload.".to_owned(),
        }
    }

    /// A supplied key the signature matches, which is none of Vectispire's: valid, and says whose it is.
    #[must_use]
    pub fn a_stranger_key(key_id: String) -> Self {
        Self {
            valid: true,
            key_id: Some(key_id),
            vectispire_key: false,
            key_status: None,
            message: "Signature valid for the key you supplied, which is not Vectispire's signing key nor one it signed with before: this does not show that Vectispire signed the document.".to_owned(),
        }
    }

    /// A signature that matches one of Vectispire's keys, said for the key's status. A revoked key's match
    /// is **not valid**: whoever holds a revoked key can sign anything with it.
    #[must_use]
    pub fn matched(key_id: String, status: KeyStatus, retired_at: Option<Instant>) -> Self {
        let (valid, message) = match status {
            KeyStatus::Active => (
                true,
                "Signature valid: signed with Vectispire's signing key.".to_owned(),
            ),
            // `retiredAt` as Java concatenates an `Instant`: its `toString()`, or "null".
            KeyStatus::Retired => (
                true,
                format!(
                    "Signature valid: signed with a previous Vectispire signing key, replaced on {}. The key was retired, not revoked: what it signed remains authentic.",
                    retired_at.map_or_else(|| "null".to_owned(), Instant::java_string)
                ),
            ),
            KeyStatus::Revoked => (
                false,
                "The signature matches a Vectispire signing key that has been revoked: do not trust this document.".to_owned(),
            ),
        };
        Self {
            valid,
            key_id: Some(key_id),
            vectispire_key: true,
            key_status: Some(status),
            message,
        }
    }
}

/// `POST /api/v1/crypto/verify`'s answer — Java's `VerifyResponse`, `null`s written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyResponse {
    pub valid: bool,
    pub key_id: Option<String>,
    pub vectispire_key: bool,
    pub key_status: Option<KeyStatus>,
    pub algorithm: String,
    pub message: String,
}

impl From<Verification> for VerifyResponse {
    fn from(v: Verification) -> Self {
        Self {
            valid: v.valid,
            key_id: v.key_id,
            vectispire_key: v.vectispire_key,
            key_status: v.key_status,
            algorithm: ALGORITHM.to_owned(),
            message: v.message,
        }
    }
}

/// `GET /api/v1/crypto/cosign-cli-helper` — Java's map, its keys and texts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CosignCliHelper {
    pub key_id: String,
    pub key_algorithm: String,
    pub instructions: String,
    pub commands: CosignCommands,
}

/// `--insecure-ignore-tlog=true` on every cosign command: Vectispire signs with its own key and uploads
/// nothing to Rekor, and cosign 2 looks a signature up in the transparency log by default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CosignCommands {
    pub cosign_verify_manifest: String,
    pub cosign_verify_vex: String,
    pub cosign_verify_cyclone_dx: String,
    pub openssl_verify: String,
}

impl CosignCliHelper {
    #[must_use]
    pub fn for_key(key_id: String) -> Self {
        Self {
            key_id,
            key_algorithm: "ECDSA_P256".to_owned(),
            instructions: "Verify artifacts using standard cosign or openssl CLI".to_owned(),
            commands: CosignCommands {
                cosign_verify_manifest: "cosign verify-blob --key vectispire-signing-key.pub --insecure-ignore-tlog=true --signature manifest.json.sig manifest.json".to_owned(),
                cosign_verify_vex: "cosign verify-blob --key vectispire-signing-key.pub --insecure-ignore-tlog=true --signature 05_openvex_advisory.json.sig 05_openvex_advisory.json".to_owned(),
                cosign_verify_cyclone_dx: "cosign verify-blob --key vectispire-signing-key.pub --insecure-ignore-tlog=true --signature 08_cyclonedx_1_5_vex.json.sig 08_cyclonedx_1_5_vex.json".to_owned(),
                openssl_verify: "openssl dgst -sha256 -verify vectispire-signing-key.pub -signature <(base64 -d manifest.json.sig) manifest.json".to_owned(),
            },
        }
    }
}

/// A Dead Simple Signing Envelope, as Java's `DsseEnvelope` record is written: `payloadType`, `payload`
/// (base64), `signatures` of `{keyid, sig}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DsseEnvelope {
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<DsseSignature>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseSignature {
    pub keyid: String,
    pub sig: String,
}

/// The ids of `vectispire.signing.revoked-keys` and `…adopt-unsealed-keys`: comma-separated, each
/// `String.trim`med, the blanks dropped, lower-cased (`Locale.ROOT`, ASCII for a hex id).
#[must_use]
pub fn key_ids(list: &str) -> std::collections::BTreeSet<String> {
    list.split(',')
        .map(crate::text::java_trim)
        .filter(|id| !id.is_empty())
        .map(str::to_lowercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(id: &str, status: KeyStatus, retired: Option<i64>) -> PublishedKey {
        PublishedKey {
            key_id: id.to_owned(),
            status,
            public_key: String::new(),
            active_from: None,
            retired_at: retired.and_then(Instant::from_unix_millis),
        }
    }

    #[test]
    fn the_active_key_first_then_the_most_recently_retired() {
        let mut keys = vec![
            key("old", KeyStatus::Retired, Some(1_000)),
            key("revoked-unretired", KeyStatus::Revoked, None),
            key("newer", KeyStatus::Retired, Some(5_000)),
            key("active", KeyStatus::Active, None),
        ];
        publication_order(&mut keys);
        let ids: Vec<&str> = keys.iter().map(|k| k.key_id.as_str()).collect();
        assert_eq!(ids, ["active", "revoked-unretired", "newer", "old"]);
    }

    #[test]
    fn a_revoked_match_is_not_valid_and_a_retired_one_says_when() {
        let revoked = Verification::matched("k".into(), KeyStatus::Revoked, None);
        assert!(!revoked.valid);
        assert_eq!(revoked.key_status, Some(KeyStatus::Revoked));
        let at = Instant::utc(2026, 5, 1, 10, 0, 0);
        let retired = Verification::matched("k".into(), KeyStatus::Retired, at);
        assert!(retired.valid);
        assert!(
            retired
                .message
                .contains("replaced on 2026-05-01T10:00:00Z. The key was retired")
        );
    }

    #[test]
    fn ids_are_trimmed_lowered_and_blank_free() {
        let ids = key_ids(" AbC ,, def,\u{1f}");
        assert_eq!(ids.into_iter().collect::<Vec<_>>(), ["abc", "def"]);
    }
}
