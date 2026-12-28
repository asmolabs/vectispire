//! HashiCorp Vault Transit's wire format — what Java's `VaultKmsProvider` sends and reads. Pure: the HTTP
//! exchange is the server's (`vectispire_server::kms`), through the outbound door.
//!
//! **The ciphertext is Vault's own**, `vault:v<version>:<base64>`, stored as Vault answers it: a value the
//! Java control plane wrote opens here through the same Transit key, and a value written here is what Java
//! would have written — the plaintext and the context are both sent as standard, padded base64 of their
//! UTF-8 bytes (`Base64.getEncoder()`), the context being the very associated data [`crate::seal`] binds a
//! `v2:` value to ([`Context`]). On a derived key Vault derives the encryption key from that context, so a
//! ciphertext copied into another row does not open there — the same promise `v2:` keeps.

use crate::Context;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use vectispire_kernel::secret::Secret;
use zeroize::Zeroizing;

/// What every Transit ciphertext starts with — and so what marks a stored value as sealed by Vault,
/// Java's `VaultKmsProvider.CIPHERTEXT_PREFIX`.
pub const CIPHERTEXT_PREFIX: &str = "vault:";

/// Whether `stored` is a Transit ciphertext.
#[must_use]
pub fn is_transit(stored: &str) -> bool {
    stored.starts_with(CIPHERTEXT_PREFIX)
}

/// The key version a ciphertext names (`vault:v3:…` is 3) — `None` for anything else.
#[must_use]
pub fn version_of(ciphertext: &str) -> Option<u32> {
    let rest = ciphertext
        .strip_prefix(CIPHERTEXT_PREFIX)?
        .strip_prefix('v')?;
    rest.split_once(':')?.0.parse().ok()
}

/// `POST /v1/{mount}/encrypt/{key}`'s body — **wiped when dropped**: its `plaintext` is the secret, base64 being
/// no protection. Written by hand rather than through a `serde_json::Value`, which would hold a copy of the
/// encoded secret in an allocation nobody wipes; both members are standard base64, which JSON needs no escape
/// for.
#[must_use]
pub fn encrypt_body(plain: &str, context: &Context) -> Zeroizing<String> {
    let plaintext = Zeroizing::new(STANDARD.encode(plain.as_bytes()));
    let context = STANDARD.encode(context.as_bytes());
    let mut body = Zeroizing::new(String::with_capacity(
        plaintext.len() + context.len() + r#"{"plaintext":"","context":""}"#.len(),
    ));
    body.push_str(r#"{"plaintext":""#);
    body.push_str(&plaintext);
    body.push_str(r#"","context":""#);
    body.push_str(&context);
    body.push_str(r#""}"#);
    body
}

/// `POST /v1/{mount}/decrypt/{key}`'s body.
#[must_use]
pub fn decrypt_body(ciphertext: &str, context: &Context) -> String {
    serde_json::json!({
        "ciphertext": ciphertext,
        "context": STANDARD.encode(context.as_bytes()),
    })
    .to_string()
}

/// An answer of Vault's that does not say what it should — named by what was missing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("Vault Transit answered without a usable {0}")]
pub struct Malformed(pub &'static str);

fn data_field(answer: &str, field: &str) -> Option<serde_json::Value> {
    let root: serde_json::Value = serde_json::from_str(answer).ok()?;
    root.get("data")?.get(field).cloned()
}

/// `data.ciphertext` of an encryption's answer — refused unless it is a Transit ciphertext: a value stored
/// under any other form would be read back as a value in the clear.
///
/// # Errors
/// [`Malformed`] when it is missing, blank, or no `vault:` value.
pub fn ciphertext_of(answer: &str) -> Result<String, Malformed> {
    data_field(answer, "ciphertext")
        .and_then(|value| value.as_str().map(str::to_owned))
        .filter(|ciphertext| version_of(ciphertext).is_some())
        .ok_or(Malformed("data.ciphertext"))
}

/// `data.plaintext` of a decryption's answer, decoded from base64 to UTF-8.
///
/// # Errors
/// [`Malformed`] when it is missing, blank, not base64 or not UTF-8.
pub fn plaintext_of(answer: &str) -> Result<Secret, Malformed> {
    data_field(answer, "plaintext")
        .and_then(|value| {
            value
                .as_str()
                .map(|encoded| Zeroizing::new(encoded.to_owned()))
        })
        .filter(|encoded| !encoded.trim().is_empty())
        .and_then(|encoded| STANDARD.decode(encoded.as_bytes()).ok().map(Zeroizing::new))
        .and_then(|bytes| std::str::from_utf8(&bytes).ok().map(Secret::new))
        .ok_or(Malformed("data.plaintext"))
}

/// What `GET /v1/{mount}/keys/{key}` says of the key: whether it derives per context, and its newest version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyFacts {
    pub derived: bool,
    pub latest_version: u32,
}

/// The key's description.
///
/// # Errors
/// [`Malformed`] when `data.derived` is not a boolean or `data.latest_version` not a number.
pub fn key_facts(answer: &str) -> Result<KeyFacts, Malformed> {
    let derived = data_field(answer, "derived")
        .and_then(|value| value.as_bool())
        .ok_or(Malformed("data.derived"))?;
    let latest_version = data_field(answer, "latest_version")
        .and_then(|value| value.as_u64())
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(Malformed("data.latest_version"))?;
    Ok(KeyFacts {
        derived,
        latest_version,
    })
}

/// What `GET /v1/auth/token/lookup-self` says of the token in use: how long it still lives, whether it may be
/// renewed, and how long it lived when issued. A `ttl` of zero is a token that never expires (a root token, or one
/// created with no TTL): nothing to renew, nothing to warn about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenFacts {
    pub ttl: std::time::Duration,
    pub renewable: bool,
    pub creation_ttl: std::time::Duration,
}

/// The token's description. `creation_ttl` missing is read as `ttl`: an old Vault, or a token whose life was
/// never longer than what is left — the renewal is then due at once rather than never.
///
/// # Errors
/// [`Malformed`] when `data.ttl` is not a number or `data.renewable` not a boolean.
pub fn token_facts(answer: &str) -> Result<TokenFacts, Malformed> {
    let seconds = |field: &str| {
        data_field(answer, field)
            .and_then(|value| value.as_u64())
            .map(std::time::Duration::from_secs)
    };
    let ttl = seconds("ttl").ok_or(Malformed("data.ttl"))?;
    let renewable = data_field(answer, "renewable")
        .and_then(|value| value.as_bool())
        .ok_or(Malformed("data.renewable"))?;
    Ok(TokenFacts {
        ttl,
        renewable,
        creation_ttl: seconds("creation_ttl").unwrap_or(ttl),
    })
}

/// `auth.lease_duration` of `POST /v1/auth/token/renew-self`'s answer: how long the token lives from now.
///
/// # Errors
/// [`Malformed`] when it is missing or not a number.
pub fn renewed_lease(answer: &str) -> Result<std::time::Duration, Malformed> {
    serde_json::from_str::<serde_json::Value>(answer)
        .ok()
        .and_then(|root| root.get("auth")?.get("lease_duration")?.as_u64())
        .map(std::time::Duration::from_secs)
        .ok_or(Malformed("auth.lease_duration"))
}

/// What to do with the token now, looked at every `cadence`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Renewal {
    /// It never expires, or has more than half its life ahead and more than three looks.
    NotYet,
    /// Renew it now: past half its life — Vault Agent's own rule of thumb is two thirds — or so close to its end
    /// that the next looks could miss it.
    Renew,
    /// Due, and not renewable: it ends in this long, and only a new token (its file rewritten) keeps Vault's custody.
    Expiring(std::time::Duration),
}

/// **Renewed at half its life**, so that a renewal that fails leaves as long again to retry and to be said
/// before the token ends — and at three looks from its end whatever its life, so a short-lived token is not
/// missed between two of them.
#[must_use]
pub fn renewal(facts: TokenFacts, cadence: std::time::Duration) -> Renewal {
    if facts.ttl.is_zero() {
        return Renewal::NotYet;
    }
    let due =
        facts.ttl.saturating_mul(2) <= facts.creation_ttl || facts.ttl <= cadence.saturating_mul(3);
    match (due, facts.renewable) {
        (false, _) => Renewal::NotYet,
        (true, true) => Renewal::Renew,
        (true, false) => Renewal::Expiring(facts.ttl),
    }
}

/// Vault's own reasons for a refusal (`{"errors": ["permission denied"]}`), on one line — empty when it gave
/// none. Vault folds several into one string (`"2 errors occurred:\n\t* permission denied\n\t* invalid
/// token\n\n"`): each reason is kept, the count and the layout are not.
#[must_use]
pub fn errors_of(answer: &str) -> String {
    let Ok(root) = serde_json::from_str::<serde_json::Value>(answer) else {
        return String::new();
    };
    let Some(errors) = root.get("errors").and_then(serde_json::Value::as_array) else {
        return String::new();
    };
    errors
        .iter()
        .filter_map(serde_json::Value::as_str)
        .flat_map(str::lines)
        .map(|line| line.trim().trim_start_matches("* ").trim())
        .filter(|line| !line.is_empty() && !line.ends_with("errors occurred:"))
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Java's `VaultKmsProvider` sends `Base64.getEncoder()` of the plaintext's and the context's UTF-8 bytes:
    /// standard alphabet, padded — what the JVM's encoder writes for these two (`"my-secret-token"`,
    /// `"setting:ticket_token"`).
    #[test]
    fn the_bodies_are_javas() {
        assert_eq!(
            encrypt_body("my-secret-token", &Context::ticket_token()).as_str(),
            r#"{"plaintext":"bXktc2VjcmV0LXRva2Vu","context":"c2V0dGluZzp0aWNrZXRfdG9rZW4="}"#
        );
        assert_eq!(
            decrypt_body("vault:v1:8d7f6e5a4b3c", &Context::ticket_token()),
            r#"{"ciphertext":"vault:v1:8d7f6e5a4b3c","context":"c2V0dGluZzp0aWNrZXRfdG9rZW4="}"#
        );
        // A character outside ASCII travels as its UTF-8 bytes.
        assert!(encrypt_body("é", &Context::ticket_token()).contains(r#""plaintext":"w6k=""#));
    }

    /// `VaultKmsProviderTest`'s answers, read as Java reads them.
    #[test]
    fn javas_answers_are_read() {
        assert_eq!(
            ciphertext_of(r#"{"data": {"ciphertext": "vault:v1:8d7f6e5a4b3c"}}"#).as_deref(),
            Ok("vault:v1:8d7f6e5a4b3c")
        );
        assert_eq!(
            plaintext_of(r#"{"data": {"plaintext": "ZGVjcnlwdGVkLWNvbnRlbnQ="}}"#),
            Ok(Secret::new("decrypted-content"))
        );
        assert_eq!(
            key_facts(r#"{"data": {"derived": true, "latest_version": 2}}"#),
            Ok(KeyFacts {
                derived: true,
                latest_version: 2
            })
        );
    }

    #[test]
    fn the_tokens_description_and_renewal_are_read() {
        use std::time::Duration;
        let facts = token_facts(
            r#"{"data": {"ttl": 1800, "renewable": true, "creation_ttl": 3600, "policies": ["default"]}}"#,
        );
        assert_eq!(
            facts,
            Ok(TokenFacts {
                ttl: Duration::from_secs(1800),
                renewable: true,
                creation_ttl: Duration::from_secs(3600),
            })
        );
        assert_eq!(
            token_facts(r#"{"data": {"ttl": 60, "renewable": false}}"#).map(|f| f.creation_ttl),
            Ok(Duration::from_secs(60)),
            "no creation_ttl: due at once rather than never"
        );
        assert_eq!(
            token_facts(r#"{"data": {"renewable": true}}"#),
            Err(Malformed("data.ttl"))
        );
        assert_eq!(
            token_facts(r#"{"data": {"ttl": 5, "renewable": "yes"}}"#),
            Err(Malformed("data.renewable"))
        );
        assert_eq!(
            renewed_lease(r#"{"auth": {"lease_duration": 3600, "renewable": true}}"#),
            Ok(Duration::from_secs(3600))
        );
        assert_eq!(
            renewed_lease(r#"{"data": {}}"#),
            Err(Malformed("auth.lease_duration"))
        );
    }

    #[test]
    fn a_token_is_renewed_at_half_its_life_or_three_looks_from_its_end() {
        use std::time::Duration;
        let minute = Duration::from_secs(60);
        let facts = |ttl: u64, renewable: bool, creation: u64| TokenFacts {
            ttl: Duration::from_secs(ttl),
            renewable,
            creation_ttl: Duration::from_secs(creation),
        };
        assert_eq!(
            renewal(facts(0, true, 0), minute),
            Renewal::NotYet,
            "never expires"
        );
        assert_eq!(renewal(facts(0, false, 3600), minute), Renewal::NotYet);
        assert_eq!(renewal(facts(1801, true, 3600), minute), Renewal::NotYet);
        assert_eq!(
            renewal(facts(1800, true, 3600), minute),
            Renewal::Renew,
            "half its life"
        );
        // A month-long token, three looks from its end.
        let month = 30 * 24 * 3600;
        assert_eq!(renewal(facts(181, true, 181), minute), Renewal::NotYet);
        assert_eq!(renewal(facts(180, true, 180), minute), Renewal::Renew);
        assert_eq!(
            renewal(facts(month - 1, true, month), minute),
            Renewal::NotYet
        );
        assert_eq!(
            renewal(facts(1800, false, 3600), minute),
            Renewal::Expiring(Duration::from_secs(1800))
        );
        assert_eq!(renewal(facts(2000, false, 3600), minute), Renewal::NotYet);
    }

    #[test]
    fn an_answer_without_what_it_should_say_is_refused() {
        assert_eq!(ciphertext_of("{}"), Err(Malformed("data.ciphertext")));
        // Stored, a value that is no Transit ciphertext would read back as a value in the clear.
        assert_eq!(
            ciphertext_of(r#"{"data": {"ciphertext": "plain"}}"#),
            Err(Malformed("data.ciphertext"))
        );
        assert_eq!(
            plaintext_of(r#"{"data": {"plaintext": "   "}}"#),
            Err(Malformed("data.plaintext"))
        );
        assert_eq!(
            plaintext_of(r#"{"data": {"plaintext": "not base64!"}}"#),
            Err(Malformed("data.plaintext"))
        );
        assert_eq!(
            key_facts(r#"{"data": {"latest_version": 1}}"#),
            Err(Malformed("data.derived"))
        );
        assert_eq!(
            errors_of(r#"{"errors": ["permission denied", "2 errors occurred"]}"#),
            "permission denied; 2 errors occurred"
        );
        assert_eq!(
            errors_of(
                r#"{"errors":["2 errors occurred:\n\t* permission denied\n\t* invalid token\n\n"]}"#
            ),
            "permission denied; invalid token"
        );
        assert_eq!(errors_of("<html>"), "");
    }

    #[test]
    fn a_ciphertext_names_its_key_version() {
        assert!(is_transit("vault:v1:abc"));
        assert!(!is_transit("v2:abc"));
        assert_eq!(version_of("vault:v1:abc"), Some(1));
        assert_eq!(version_of("vault:v12:abc"), Some(12));
        assert_eq!(version_of("vault:x1:abc"), None);
        assert_eq!(version_of("vault:v1"), None);
        assert_eq!(version_of("v2:abc"), None);
    }
}
