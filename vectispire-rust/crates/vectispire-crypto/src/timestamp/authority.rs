//! A time-stamping authority for tests — a CA and a TSA certificate made on the spot, tokens and replies
//! signed with them — so that every test of the anchoring and of the offline verifier runs against a real
//! RFC 3161 exchange without reaching anybody's TSA. Built only for tests (`test-authority`): nothing in a
//! deployment can mint a token.

use super::der::{self, tag};
use super::{
    BASIC_CONSTRAINTS, CONTENT_TYPE, EC_PUBLIC_KEY, ECDSA_SHA256, EXTENDED_KEY_USAGE,
    MESSAGE_DIGEST, P256, SHA256, SHA256_RSA, SIGNED_DATA, TIME_STAMPING, TST_INFO, TokenError,
    message_imprint,
};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _, RSA_PKCS1_SHA256, RsaKeyPair,
};
use std::sync::atomic::{AtomicU64, Ordering};

/// The policy the tokens name.
pub const POLICY: &str = "1.3.6.1.4.1.99999.3161.1";

#[derive(Debug)]
enum Key {
    Ecdsa(EcdsaKeyPair),
    Rsa(RsaKeyPair),
}

impl Key {
    fn ecdsa() -> Result<Self, TokenError> {
        let random = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random)
            .map_err(|_| TokenError("no test key".to_owned()))?;
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &random)
            .map(Self::Ecdsa)
            .map_err(|_| TokenError("no test key".to_owned()))
    }

    fn spki(&self) -> Vec<u8> {
        match self {
            Self::Ecdsa(key) => der::sequence(&[
                &der::sequence(&[
                    &der::object_identifier(EC_PUBLIC_KEY),
                    &der::object_identifier(P256),
                ]),
                &der::bit_string(key.public_key().as_ref()),
            ]),
            Self::Rsa(key) => der::sequence(&[
                &der::sequence(&[
                    &der::object_identifier("1.2.840.113549.1.1.1"),
                    &der::tlv(tag::NULL, &[]),
                ]),
                &der::bit_string(key.public().as_ref()),
            ]),
        }
    }

    fn algorithm(&self) -> Vec<u8> {
        match self {
            Self::Ecdsa(_) => der::sequence(&[&der::object_identifier(ECDSA_SHA256)]),
            Self::Rsa(_) => der::sequence(&[
                &der::object_identifier(SHA256_RSA),
                &der::tlv(tag::NULL, &[]),
            ]),
        }
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let random = SystemRandom::new();
        match self {
            Self::Ecdsa(key) => key
                .sign(&random, message)
                .map(|s| s.as_ref().to_vec())
                .unwrap_or_default(),
            Self::Rsa(key) => {
                let mut signature = vec![0; key.public().modulus_len()];
                match key.sign(&RSA_PKCS1_SHA256, &random, message, &mut signature) {
                    Ok(()) => signature,
                    Err(_) => Vec::new(),
                }
            }
        }
    }
}

fn name(common_name: &str) -> Vec<u8> {
    der::sequence(&[&der::set(&[&der::sequence(&[
        &der::object_identifier("2.5.4.3"),
        &der::tlv(tag::UTF8_STRING, common_name.as_bytes()),
    ])])])
}

/// What the TSA's certificate says of itself — a test changes one to see the verification refuse it.
#[derive(Debug, Clone)]
pub struct TsaProfile {
    /// The extended key usage `timeStamping`.
    pub time_stamping: bool,
    /// Validity, `YYYYMMDDHHMMSSZ`.
    pub not_before: String,
    pub not_after: String,
    /// An RSA key (PKCS #1 `RSAPrivateKey` DER) for the TSA instead of a fresh P-256 one.
    pub rsa_der: Option<Vec<u8>>,
}

impl Default for TsaProfile {
    fn default() -> Self {
        Self {
            time_stamping: true,
            not_before: "20200101000000Z".to_owned(),
            not_after: "20491231235959Z".to_owned(),
            rsa_der: None,
        }
    }
}

/// A test CA and the TSA it certified.
#[derive(Debug)]
pub struct Authority {
    ca_name: Vec<u8>,
    ca_certificate: Vec<u8>,
    tsa_key: Key,
    tsa_certificate: Vec<u8>,
    tsa_serial: u64,
    serial: AtomicU64,
}

impl Authority {
    /// A CA named `name` and its TSA, as [`TsaProfile::default`] describes it.
    ///
    /// # Errors
    /// No key could be generated.
    pub fn new(name: &str) -> Result<Self, TokenError> {
        Self::with(name, &TsaProfile::default())
    }

    /// A CA named `name` and a TSA as `profile` describes it.
    ///
    /// # Errors
    /// No key could be generated, or the RSA key does not read.
    pub fn with(common_name: &str, profile: &TsaProfile) -> Result<Self, TokenError> {
        let ca_key = Key::ecdsa()?;
        let tsa_key = match &profile.rsa_der {
            Some(der) => Key::Rsa(
                RsaKeyPair::from_der(der)
                    .map_err(|_| TokenError("the test RSA key does not read".to_owned()))?,
            ),
            None => Key::ecdsa()?,
        };
        let ca_name = name(&format!("{common_name} test CA"));
        let critical = der::tlv(tag::BOOLEAN, &[0xFF]);
        let ca_extensions = der::sequence(&[
            &der::object_identifier(BASIC_CONSTRAINTS),
            &critical,
            &der::octet_string(&der::sequence(&[&critical])),
        ]);
        let ca_certificate = certificate(
            &ca_key,
            1,
            &ca_name,
            &ca_name,
            &ca_key.spki(),
            ("20200101000000Z", "20491231235959Z"),
            &ca_extensions,
        );
        let tsa_extensions = if profile.time_stamping {
            der::sequence(&[
                &der::object_identifier(EXTENDED_KEY_USAGE),
                &critical,
                &der::octet_string(&der::sequence(&[&der::object_identifier(TIME_STAMPING)])),
            ])
        } else {
            der::sequence(&[
                &der::object_identifier(EXTENDED_KEY_USAGE),
                &der::octet_string(&der::sequence(&[&der::object_identifier(
                    "1.3.6.1.5.5.7.3.1",
                )])),
            ])
        };
        let tsa_serial = 2;
        let tsa_certificate = certificate(
            &ca_key,
            tsa_serial,
            &ca_name,
            &name(&format!("{common_name} TSA")),
            &tsa_key.spki(),
            (&profile.not_before, &profile.not_after),
            &tsa_extensions,
        );
        Ok(Self {
            ca_name,
            ca_certificate,
            tsa_key,
            tsa_certificate,
            tsa_serial,
            serial: AtomicU64::new(1),
        })
    }

    /// The CA's certificate, DER — what a reader pins.
    #[must_use]
    pub fn ca_certificate(&self) -> &[u8] {
        &self.ca_certificate
    }

    #[must_use]
    pub fn ca_pem(&self) -> String {
        super::certificate_pem(&self.ca_certificate)
    }

    /// The TSA's own certificate, DER.
    #[must_use]
    pub fn tsa_certificate(&self) -> &[u8] {
        &self.tsa_certificate
    }

    /// A token stamping `imprint` (SHA-256) at `gen_time` (`YYYYMMDDHHMMSSZ`), the nonce returned when given.
    #[must_use]
    pub fn stamp(&self, imprint: &[u8], nonce: Option<&[u8]>, gen_time: &str) -> Vec<u8> {
        let serial = self.serial.fetch_add(1, Ordering::SeqCst);
        let mut fields = vec![
            der::small_integer(1),
            der::object_identifier(POLICY),
            message_imprint(imprint),
            der::small_integer(serial),
            der::tlv(tag::GENERALIZED_TIME, gen_time.as_bytes()),
        ];
        if let Some(nonce) = nonce {
            fields.push(der::unsigned_integer(nonce));
        }
        let info = der::sequence(&fields.iter().map(Vec::as_slice).collect::<Vec<_>>());
        let digest = ring::digest::digest(&ring::digest::SHA256, &info);
        let attributes = [
            der::sequence(&[
                &der::object_identifier(CONTENT_TYPE),
                &der::set(&[&der::object_identifier(TST_INFO)]),
            ]),
            der::sequence(&[
                &der::object_identifier(MESSAGE_DIGEST),
                &der::set(&[&der::octet_string(digest.as_ref())]),
            ]),
        ]
        .concat();
        let signature = self.tsa_key.sign(&der::tlv(tag::SET, &attributes));
        let sha256 = der::sequence(&[&der::object_identifier(SHA256), &der::tlv(tag::NULL, &[])]);
        let signer = der::sequence(&[
            &der::small_integer(1),
            &der::sequence(&[&self.ca_name, &der::small_integer(self.tsa_serial)]),
            &sha256,
            &der::tlv(0xA0, &attributes),
            &self.tsa_key.algorithm(),
            &der::octet_string(&signature),
        ]);
        let signed_data = der::sequence(&[
            &der::small_integer(3),
            &der::set(&[&sha256]),
            &der::sequence(&[
                &der::object_identifier(TST_INFO),
                &der::explicit(0, &der::octet_string(&info)),
            ]),
            &der::tlv(
                0xA0,
                &[self.tsa_certificate.as_slice(), &self.ca_certificate].concat(),
            ),
            &der::set(&[&signer]),
        ]);
        der::sequence(&[
            &der::object_identifier(SIGNED_DATA),
            &der::explicit(0, &signed_data),
        ])
    }

    /// The reply to a `TimeStampReq`: granted, its imprint stamped at `gen_time` and its nonce returned.
    ///
    /// # Errors
    /// A request that does not read.
    pub fn reply(&self, request: &[u8], gen_time: &str) -> Result<Vec<u8>, TokenError> {
        let fields = der::Tlv::whole(request)?.children()?;
        let imprint = fields.get(1).ok_or(der::Malformed)?.children()?;
        let imprint = imprint.get(1).ok_or(der::Malformed)?.value;
        let nonce = fields
            .iter()
            .skip(2)
            .find(|f| f.tag == tag::INTEGER)
            .map(|f| der::magnitude(f.value));
        let token = self.stamp(imprint, nonce, gen_time);
        Ok(der::sequence(&[
            &der::sequence(&[&der::small_integer(0)]),
            &token,
        ]))
    }

    /// A reply refusing the request (status 2, `rejection`), with its text.
    #[must_use]
    pub fn rejection(text: &str) -> Vec<u8> {
        der::sequence(&[&der::sequence(&[
            &der::small_integer(2),
            &der::sequence(&[&der::tlv(tag::UTF8_STRING, text.as_bytes())]),
        ])])
    }
}

fn certificate(
    issuer_key: &Key,
    serial: u64,
    issuer: &[u8],
    subject: &[u8],
    spki: &[u8],
    (not_before, not_after): (&str, &str),
    extension: &[u8],
) -> Vec<u8> {
    let tbs = der::sequence(&[
        &der::explicit(0, &der::small_integer(2)),
        &der::small_integer(serial),
        &issuer_key.algorithm(),
        issuer,
        &der::sequence(&[
            &der::tlv(tag::GENERALIZED_TIME, not_before.as_bytes()),
            &der::tlv(tag::GENERALIZED_TIME, not_after.as_bytes()),
        ]),
        subject,
        spki,
        &der::explicit(3, &der::sequence(&[extension])),
    ]);
    let signature = issuer_key.sign(&tbs);
    der::sequence(&[&tbs, &issuer_key.algorithm(), &der::bit_string(&signature)])
}
