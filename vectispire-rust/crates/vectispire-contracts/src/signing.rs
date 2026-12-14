//! The wire side of the domain's `signing`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::signing`.

use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::signing::KeyStatus;

/// `POST /api/v1/crypto/verify`'s answer — Java's `VerifyResponse`, `null`s written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct VerifyResponse {
    pub valid: bool,
    pub key_id: Option<String>,
    pub vectispire_key: bool,
    pub key_status: Option<KeyStatus>,
    pub algorithm: String,
    pub message: String,
}

/// `GET /api/v1/crypto/cosign-cli-helper` — Java's map, its keys and texts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct CosignCliHelper {
    pub key_id: String,
    pub key_algorithm: String,
    pub instructions: String,
    pub commands: CosignCommands,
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

/// `--insecure-ignore-tlog=true` on every cosign command: Vectispire signs with its own key and uploads
/// nothing to Rekor, and cosign 2 looks a signature up in the transparency log by default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct CosignCommands {
    pub cosign_verify_manifest: String,
    pub cosign_verify_vex: String,
    pub cosign_verify_cyclone_dx: String,
    pub openssl_verify: String,
}
