//! A secret sealed for one agent — Java's `SealedEnvelope` and `SealingKeyAttestation`. **An external
//! contract**: the agent of the previous release opens what this seals, and signs what this verifies.
//!
//! A deployment key or an HTTPS token travels from the control plane to an agent. TLS protects it only
//! until something terminates TLS on the way, and most deployments have a proxy that does. Sealing takes
//! that proxy out of the trust boundary: the agent makes an X25519 pair at every start, announces the
//! public half **signed with the Ed25519 key an administrator pinned for it** (the proxy can drop the
//! announcement, never forge one), and the control plane seals for that key — or delegates nothing
//! (decision 0031). X25519, then HKDF-SHA256 salted with both public keys, then AES-256-GCM with the
//! sender's key and the secret's [`Context`] as associated data, so an envelope moved to another field,
//! or a token's host rewritten beside it, does not open.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
// The OS source behind rand_core's infallible interface, which panics if the source fails — as `OsRng` did:
// an ephemeral key or a nonce made of anything else would be worse than no envelope.
use getrandom::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use vectispire_kernel::digest::sha256;
use vectispire_kernel::ids::AgentId;
use x25519_dalek::{PublicKey, StaticSecret};

/// An envelope's prefix: what tells the agent it has to unseal.
pub const PREFIX: &str = "sealed:v2:";
/// Separates this derivation from any other built on the same exchange.
const HKDF_INFO: &[u8] = b"vectispire:sealed-envelope:v2";
/// The DER header of an X25519 `SubjectPublicKeyInfo` — the encoding the key travels in, as Java writes it.
const SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00,
];
const SPKI_LENGTH: usize = 44;
const NONCE_LENGTH: usize = 12;
const TAG_LENGTH: usize = 16;

/// What a sealed secret is for, authenticated with it: it opens only under the same one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Context(String);

impl Context {
    /// A repository's SSH deployment key.
    #[must_use]
    pub fn deployment_key() -> Self {
        Self("deployment-key".to_owned())
    }

    /// An HTTPS token, for this host and this user name only — `None` when the forge wants no user
    /// name, which is not the empty name. Lengths before values (in UTF-16 units, as Java counts
    /// them), so no host and user name can be cut differently into the same bytes.
    #[must_use]
    pub fn https_token(host: &str, username: Option<&str>) -> Self {
        let part = |value: Option<&str>| match value {
            None => "-;".to_owned(),
            Some(v) => format!("{}:{v};", v.encode_utf16().count()),
        };
        Self(format!(
            "https-token:{}{}",
            part(Some(host)),
            part(username)
        ))
    }
}

/// Why nothing was sealed. Refusing is the point: handing the secret back in the clear "because
/// sealing failed" would cancel the protection at the one moment it matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    #[error("The recipient's sealing key is not a usable X25519 public key.")]
    UnusableKey,
    #[error("The X25519 agreement with the recipient's key produced no shared secret.")]
    NoSharedSecret,
}

/// The 32 bytes of an X25519 key in its base64 SPKI form; `None` for anything else — an RSA key
/// decodes perfectly and survives no exchange, so the encoding is checked, not only the base64.
fn public_key(spki_base64: &str) -> Option<([u8; SPKI_LENGTH], PublicKey)> {
    let bytes: [u8; SPKI_LENGTH] = lenient().decode(spki_base64).ok()?.try_into().ok()?;
    let (prefix, point) = bytes.split_at(SPKI_PREFIX.len());
    if prefix != SPKI_PREFIX {
        return None;
    }
    let point: [u8; 32] = point.try_into().ok()?;
    Some((bytes, PublicKey::from(point)))
}

/// Java's basic decoder: padding accepted, not required.
fn lenient() -> base64::engine::GeneralPurpose {
    base64::engine::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
    )
}

fn spki(key: &PublicKey) -> [u8; SPKI_LENGTH] {
    let mut out = [0; SPKI_LENGTH];
    out[..SPKI_PREFIX.len()].copy_from_slice(&SPKI_PREFIX);
    out[SPKI_PREFIX.len()..].copy_from_slice(key.as_bytes());
    out
}

/// Whether a claim can seal for this key — asked before, so it declines cleanly.
#[must_use]
pub fn is_usable_public_key(value: &str) -> bool {
    !value.is_empty() && public_key(value).is_some()
}

/// An envelope of the format before envelopes were bound to what they carry: recognised, to name it,
/// and never opened — Java's `SealedEnvelope.isPreviousFormat`.
#[must_use]
pub fn is_previous_format(value: &str) -> bool {
    value.starts_with("sealed:v1:")
}

/// Is this value an envelope rather than a secret in the clear?
#[must_use]
pub fn is_sealed(value: &str) -> bool {
    value.starts_with(PREFIX)
}

/// The session key, bound to **both** public keys: the same shared secret towards another recipient
/// derives another key, so an envelope cannot be replayed to it.
fn session_key(shared: &[u8; 32], ephemeral: &[u8], recipient: &[u8]) -> [u8; 32] {
    let salt = sha256(&[ephemeral, recipient]);
    let mut key = [0; 32];
    // 32 bytes are well under HKDF-SHA256's limit of 8160: the expansion cannot fail.
    let _ = hkdf::Hkdf::<sha2::Sha256>::new(Some(&salt), shared).expand(HKDF_INFO, &mut key);
    key
}

fn associated_data(ephemeral: &[u8], context: &Context) -> Vec<u8> {
    [ephemeral, context.0.as_bytes()].concat()
}

/// Seals `secret` for the holder of `recipient` (base64 SPKI). One ephemeral pair per envelope, so two
/// envelopes for one agent share no key material.
pub fn seal(recipient: &str, secret: &str, context: &Context) -> Result<String, SealError> {
    let mut ephemeral = [0; 32];
    let mut nonce = [0; NONCE_LENGTH];
    UnwrapErr(SysRng).fill_bytes(&mut ephemeral);
    UnwrapErr(SysRng).fill_bytes(&mut nonce);
    seal_with(
        recipient,
        secret,
        context,
        StaticSecret::from(ephemeral),
        nonce,
    )
}

fn seal_with(
    recipient: &str,
    secret: &str,
    context: &Context,
    ephemeral: StaticSecret,
    nonce: [u8; NONCE_LENGTH],
) -> Result<String, SealError> {
    let (recipient_spki, recipient_key) = public_key(recipient).ok_or(SealError::UnusableKey)?;
    let ephemeral_spki = spki(&PublicKey::from(&ephemeral));
    let shared = ephemeral.diffie_hellman(&recipient_key);
    // A low-order point gives an all-zero secret, which BouncyCastle refuses: so does this.
    if !shared.was_contributory() {
        return Err(SealError::NoSharedSecret);
    }
    let key = session_key(shared.as_bytes(), &ephemeral_spki, &recipient_spki);
    let aad = associated_data(&ephemeral_spki, context);
    let body = Aes256Gcm::new(&key.into())
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: secret.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| SealError::NoSharedSecret)?;
    Ok(format!(
        "{PREFIX}{}",
        STANDARD.encode([&ephemeral_spki[..], &nonce, &body].concat())
    ))
}

/// An agent's pair, held in memory for the life of one process and never written: a restarted agent
/// is a new recipient.
pub struct KeyPair {
    secret: StaticSecret,
    public: String,
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl KeyPair {
    #[must_use]
    pub fn generate() -> Self {
        let mut scalar = [0; 32];
        UnwrapErr(SysRng).fill_bytes(&mut scalar);
        Self::from_scalar(scalar)
    }

    fn from_scalar(scalar: [u8; 32]) -> Self {
        let secret = StaticSecret::from(scalar);
        let public = STANDARD.encode(spki(&PublicKey::from(&secret)));
        Self { secret, public }
    }

    /// Base64 of the SPKI encoding: what the agent announces.
    #[must_use]
    pub fn public_key(&self) -> &str {
        &self.public
    }

    /// The secret, or `None` for anything that is not exactly an envelope for this pair under this
    /// context — wrong recipient, altered, unknown format, another context: one answer, on purpose.
    #[must_use]
    pub fn open(&self, envelope: &str, context: &Context) -> Option<String> {
        let payload = STANDARD.decode(envelope.strip_prefix(PREFIX)?).ok()?;
        if payload.len() < SPKI_LENGTH + NONCE_LENGTH + TAG_LENGTH {
            return None;
        }
        let (ephemeral_spki, rest) = payload.split_at(SPKI_LENGTH);
        let (nonce, body) = rest.split_at(NONCE_LENGTH);
        let (_, sender) = public_key(&STANDARD.encode(ephemeral_spki))?;
        let shared = self.secret.diffie_hellman(&sender);
        // Same low-order point guard as `seal_with` (parity and ASVS V11.6.1).
        if !shared.was_contributory() {
            return None;
        }
        let (own_spki, _) = public_key(&self.public)?;
        let key = session_key(shared.as_bytes(), ephemeral_spki, &own_spki);
        let aad = associated_data(ephemeral_spki, context);
        let plain = Aes256Gcm::new(&key.into())
            .decrypt(
                &Nonce::try_from(nonce).ok()?,
                Payload {
                    msg: body,
                    aad: &aad,
                },
            )
            .ok()?;
        String::from_utf8(plain).ok()
    }
}

// ------------------------------------------------------------------ the announcement's signature

/// The statement an agent of this envelope format signs.
const KEY_CONTEXT: &[u8] = b"vectispire:agent-sealing-key:v2";
/// What an agent from before bound envelopes signed: recognised to name it, never accepted.
const PREVIOUS_KEY_CONTEXT: &[u8] = b"vectispire:agent-sealing-key:v1";

/// `sha256(context ‖ NUL ‖ agentId ‖ NUL ‖ generation ‖ NUL ‖ sha256(key))`: the agent's id so an
/// announcement cannot be replayed onto another agent sharing the signing key, the generation so an
/// old key cannot be brought back. `None` when there is nothing a signature could honestly cover.
fn statement(
    context: &[u8],
    agent: AgentId,
    generation: i64,
    sealing_key: &str,
) -> Option<[u8; 32]> {
    if generation <= 0 {
        return None;
    }
    let (key, _) = public_key(sealing_key)?;
    let id = agent.to_string();
    let generation = generation.to_string();
    Some(sha256(&[
        context,
        b"\0",
        id.as_bytes(),
        b"\0",
        generation.as_bytes(),
        b"\0",
        &sha256(&[&key]),
    ]))
}

fn verify_statement(
    context: &[u8],
    pinned: &str,
    agent: AgentId,
    generation: i64,
    sealing_key: &str,
    signature: Option<&str>,
) -> bool {
    let decode = |text: Option<&str>| {
        let text = text
            .map(vectispire_kernel::text::java_trim)
            .filter(|t| !t.is_empty())?;
        lenient().decode(text).ok()
    };
    let (Some(key), Some(signature), Some(message)) = (
        decode(Some(pinned)).and_then(|k| <[u8; 32]>::try_from(k).ok()),
        decode(signature).and_then(|s| <[u8; 64]>::try_from(s).ok()),
        statement(context, agent, generation, sealing_key),
    ) else {
        return false;
    };
    VerifyingKey::from_bytes(&key).is_ok_and(|key| {
        key.verify(&message, &Signature::from_bytes(&signature))
            .is_ok()
    })
}

/// Whether the pinned key vouches for this sealing key, for this agent and generation. `false`, never
/// an error: every way this fails is one refusal.
#[must_use]
pub fn verify_announcement(
    pinned: &str,
    agent: AgentId,
    generation: i64,
    sealing_key: &str,
    signature: Option<&str>,
) -> bool {
    verify_statement(
        KEY_CONTEXT,
        pinned,
        agent,
        generation,
        sealing_key,
        signature,
    )
}

/// Asked only once [`verify_announcement`] refused, to name the cause: an agent not yet updated is
/// not somebody forging an announcement. Never a reason to accept.
#[must_use]
pub fn signed_by_a_previous_agent(
    pinned: &str,
    agent: AgentId,
    generation: i64,
    sealing_key: &str,
    signature: Option<&str>,
) -> bool {
    verify_statement(
        PREVIOUS_KEY_CONTEXT,
        pinned,
        agent,
        generation,
        sealing_key,
        signature,
    )
}

/// The agent's side: its announcement's signature, from its result-signing seed in base64.
#[must_use]
pub fn sign_announcement(
    seed: &str,
    agent: AgentId,
    generation: i64,
    sealing_key: &str,
) -> Option<String> {
    let seed: [u8; 32] = lenient()
        .decode(vectispire_kernel::text::java_trim(seed))
        .ok()?
        .try_into()
        .ok()?;
    let message = statement(KEY_CONTEXT, agent, generation, sealing_key)?;
    Some(STANDARD.encode(SigningKey::from_bytes(&seed).sign(&message).to_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// From `java parity/Sealing.java`: the JDK's X25519, HKDF-SHA256 and AES-GCM, recipient scalar
    /// 32 × 0x09, ephemeral scalar 32 × 0x05, nonce 12 × 0x01.
    const RECIPIENT: &str = "MCowBQYDK2VuAyEAV9tLNZ8jrl4Ubk4lEgVnBHIlBjSMFQwUdT0Mkz0E1CE=";
    const JVM: [(&str, &str, &str); 4] = [
        (
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA==\n-----END OPENSSH PRIVATE KEY-----\n",
            "deployment-key",
            "sealed:v2:MCowBQYDK2VuAyEAUKYUCbHd0DJemxa3AOcZ6XcsBwALG9d4bpB8ZT0gSV0BAQEBAQEBAQEBAQFEJBQ7C5gh9VLpEj1ne9YmfUunCZVT2+Xx5Rm3AXjmOLieu1UwtjVo0pkH3/zykBSLhAmmu6A+2IslIaNFCCijBfFpM9eKN2AR96YnQihlw7f++d3uCvBbUGoWNoqoCmKwlaM=",
        ),
        (
            "glpat-é中文token",
            "https-token:18:gitlab.example.org;6:oauth2;",
            "sealed:v2:MCowBQYDK2VuAyEAUKYUCbHd0DJemxa3AOcZ6XcsBwALG9d4bpB8ZT0gSV0BAQEBAQEBAQEBAQEOZUl3UvenG/8fn5ShuewaRWbpHRbmfI0UqKD63SJgprq4Yg==",
        ),
        (
            "ghp_token",
            "https-token:10:github.com;-;",
            "sealed:v2:MCowBQYDK2VuAyEAUKYUCbHd0DJemxa3AOcZ6XcsBwALG9d4bpB8ZT0gSV0BAQEBAQEBAQEBAQEOYUlJUrUP13W0zEd5BVGUx1LIAwj+8lrk",
        ),
        (
            "x",
            "https-token:12:hôst.example;6:ü𝔘ser;",
            "sealed:v2:MCowBQYDK2VuAyEAUKYUCbHd0DJemxa3AOcZ6XcsBwALG9d4bpB8ZT0gSV0BAQEBAQEBAQEBAQERGDpAkRD5coZs2rPN3fY5Ng==",
        ),
    ];
    const AGENT: &str = "6f1c1a52-6a0e-4a35-9a43-0d3c2b1a0001";
    const GENERATION: i64 = 1_767_225_600_000;
    const SEED: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
    const SIGNED_V2: &str =
        "EpeCnXyl4HZmwpVAYhlqQx7bXqQZVceLr7yVn7qslvBLg93UocYGEuLHG6BJ/lydPTjys3s/3UTCZTd1bAKzBw==";
    const SIGNED_V1: &str =
        "0GrL+yZK/z3fwcR/6UrwBCioTNSGkPlV9c79rx/KwERf5P4+gVesqGlGch50Sa46rw5dO6y81XBTjN9cgvv3DQ==";

    fn agent() -> AgentId {
        AgentId(AGENT.parse().unwrap())
    }

    fn context(text: &str) -> Context {
        Context(text.to_owned())
    }

    #[test]
    fn contexts_are_spelled_as_java_spells_them() {
        assert_eq!(
            Context::https_token("gitlab.example.org", Some("oauth2")),
            context(JVM[1].1)
        );
        assert_eq!(Context::https_token("github.com", None), context(JVM[2].1));
        assert_eq!(
            Context::https_token("hôst.example", Some("ü𝔘ser")),
            context(JVM[3].1)
        );
        assert_eq!(Context::deployment_key(), context(JVM[0].1));
    }

    #[test]
    fn seals_the_bytes_the_jvm_seals_and_opens_them() {
        let recipient = KeyPair::from_scalar([9; 32]);
        assert_eq!(recipient.public_key(), RECIPIENT);
        for (secret, ctx, sealed) in JVM {
            let ours = seal_with(
                RECIPIENT,
                secret,
                &context(ctx),
                StaticSecret::from([5; 32]),
                [1; 12],
            )
            .unwrap();
            assert_eq!(ours, sealed, "{ctx}");
            assert_eq!(
                recipient.open(sealed, &context(ctx)).as_deref(),
                Some(secret)
            );
        }
    }

    #[test]
    fn an_envelope_opens_only_for_its_recipient_its_context_and_unaltered() {
        let recipient = KeyPair::generate();
        let sealed = seal(
            recipient.public_key(),
            "token",
            &Context::https_token("git.example", Some("u")),
        )
        .unwrap();
        assert_eq!(
            recipient
                .open(&sealed, &Context::https_token("git.example", Some("u")))
                .as_deref(),
            Some("token")
        );
        assert_eq!(
            recipient.open(&sealed, &Context::https_token("evil.example", Some("u"))),
            None
        );
        assert_eq!(recipient.open(&sealed, &Context::deployment_key()), None);
        assert_eq!(
            KeyPair::generate().open(&sealed, &Context::https_token("git.example", Some("u"))),
            None
        );
        let mut altered = sealed.clone().into_bytes();
        let last = altered.len() - 3;
        altered[last] = if altered[last] == b'A' { b'B' } else { b'A' };
        assert_eq!(
            recipient.open(
                &String::from_utf8(altered).unwrap(),
                &Context::https_token("git.example", Some("u"))
            ),
            None
        );
        assert!(is_sealed(&sealed) && !is_sealed("sealed:v1:abc"));
    }

    #[test]
    fn only_an_x25519_key_is_sealed_for() {
        // An Ed25519 SPKI decodes as well, and survives no exchange.
        let ed25519 = "MCowBQYDK2VwAyEAV9tLNZ8jrl4Ubk4lEgVnBHIlBjSMFQwUdT0Mkz0E1CE=";
        for key in [
            "",
            "not base64",
            ed25519,
            "V9tLNZ8jrl4Ubk4lEgVnBHIlBjSMFQwUdT0Mkz0E1CE=",
        ] {
            assert!(!is_usable_public_key(key), "{key}");
            assert_eq!(
                seal(key, "s", &Context::deployment_key()),
                Err(SealError::UnusableKey)
            );
        }
        // A low-order point leaves no shared secret.
        let zero = STANDARD.encode([&SPKI_PREFIX[..], &[0; 32]].concat());
        assert_eq!(
            seal(&zero, "s", &Context::deployment_key()),
            Err(SealError::NoSharedSecret)
        );
    }

    #[test]
    fn the_announcement_signature_is_the_jvm_s_and_binds_agent_generation_and_key() {
        let pinned = crate::attestation::public_key(SEED).unwrap();
        assert_eq!(
            sign_announcement(SEED, agent(), GENERATION, RECIPIENT).as_deref(),
            Some(SIGNED_V2)
        );
        assert!(verify_announcement(
            &pinned,
            agent(),
            GENERATION,
            RECIPIENT,
            Some(SIGNED_V2)
        ));
        assert!(!verify_announcement(
            &pinned,
            agent(),
            GENERATION + 1,
            RECIPIENT,
            Some(SIGNED_V2)
        ));
        let other = AgentId("6f1c1a52-6a0e-4a35-9a43-0d3c2b1a0002".parse().unwrap());
        assert!(!verify_announcement(
            &pinned,
            other,
            GENERATION,
            RECIPIENT,
            Some(SIGNED_V2)
        ));
        assert!(!verify_announcement(
            &pinned,
            agent(),
            GENERATION,
            KeyPair::generate().public_key(),
            Some(SIGNED_V2)
        ));
        assert!(!verify_announcement(
            &pinned,
            agent(),
            0,
            RECIPIENT,
            Some(SIGNED_V2)
        ));
        assert!(!verify_announcement(
            &pinned,
            agent(),
            GENERATION,
            RECIPIENT,
            None
        ));
        // The previous statement is recognised, and only recognised.
        assert!(!verify_announcement(
            &pinned,
            agent(),
            GENERATION,
            RECIPIENT,
            Some(SIGNED_V1)
        ));
        assert!(signed_by_a_previous_agent(
            &pinned,
            agent(),
            GENERATION,
            RECIPIENT,
            Some(SIGNED_V1)
        ));
        assert!(!signed_by_a_previous_agent(
            &pinned,
            agent(),
            GENERATION,
            RECIPIENT,
            Some(SIGNED_V2)
        ));
    }

    #[test]
    fn open_refuses_low_order_ephemeral_public_key() {
        let pair = KeyPair::generate();
        let zero_spki = spki(&PublicKey::from([0u8; 32]));
        let mut payload = Vec::with_capacity(SPKI_LENGTH + NONCE_LENGTH + TAG_LENGTH);
        payload.extend_from_slice(&zero_spki);
        payload.extend_from_slice(&[0u8; NONCE_LENGTH + TAG_LENGTH]);
        let envelope = format!("{PREFIX}{}", STANDARD.encode(payload));
        assert!(pair.open(&envelope, &Context::deployment_key()).is_none());
    }
}
