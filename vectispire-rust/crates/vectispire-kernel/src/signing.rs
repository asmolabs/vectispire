//! What a signature is said in, where crypto writes it and the domain's answers carry it: a known key's
//! standing, and the DSSE envelope.

use serde::{Deserialize, Serialize};

wire_enum! {
    /// Where a known key stands: the one signing now, one that signed before, or one not to trust.
    pub enum KeyStatus {
        Active => "ACTIVE",
        Retired => "RETIRED",
        Revoked => "REVOKED",
    }
}

/// A Dead Simple Signing Envelope, as Java's `DsseEnvelope` record is written: `payloadType`, `payload`
/// (base64), `signatures` of `{keyid, sig}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct DsseEnvelope {
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<DsseSignature>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DsseSignature {
    pub keyid: String,
    pub sig: String,
}
