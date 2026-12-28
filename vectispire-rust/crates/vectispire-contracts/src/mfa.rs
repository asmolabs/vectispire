//! The wire side of the domain's `mfa`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::mfa`.

use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::secret::Secret;

/// `POST /api/v1/auth/mfa/verify` — Java's spelling, `mfa_token` beside the login's `mfa_code`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MfaVerifyRequest {
    #[serde(default)]
    pub mfa_token: Option<Secret>,
    #[serde(default)]
    pub code: Option<Secret>,
}

/// `POST /api/v1/auth/mfa/enable`: the current password — enrolling a factor is proving who one is, not
/// only holding a session — the secret `/mfa/setup` handed out, and the first code it gives.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MfaEnableRequest {
    #[serde(default)]
    pub password: Option<Secret>,
    #[serde(default)]
    pub secret: Option<Secret>,
    #[serde(default)]
    pub code: Option<Secret>,
}

/// `POST /api/v1/auth/mfa/disable`: a current code, or a backup code.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MfaDisableRequest {
    #[serde(default)]
    pub code: Option<Secret>,
}

/// `POST /api/v1/auth/mfa/replace`: one's own factor replaced on proof of the current one — the password, the
/// new secret `/mfa/setup` handed out, a code from it, and a code of the current factor or a backup code.
/// **A route of the interface's**, so `camelCase`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct MfaReplaceRequest {
    #[serde(default)]
    pub password: Option<Secret>,
    #[serde(default)]
    pub secret: Option<Secret>,
    #[serde(default)]
    pub code: Option<Secret>,
    #[serde(default)]
    pub current_code: Option<Secret>,
}

/// `/mfa/setup`'s answer. Nothing is stored yet: the secret is the client's to hand back with a code. The
/// `otpauth:` URI carries the secret too, so it is one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct MfaSetup {
    pub secret: Secret,
    pub qr_code_uri: Secret,
    pub issuer: String,
}

/// `/mfa/enable`'s answer: the backup codes, shown once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct MfaEnabled {
    pub success: bool,
    pub backup_codes: Vec<Secret>,
    /// The session that enrolled was an administrator's restricted one, and is ended: the person signs in
    /// again, with the factor, for a session of their own.
    #[serde(default)]
    pub sign_in_again: bool,
}

/// `/mfa/replace`'s answer: the new backup codes, shown once — the old ones are void — and how many of the
/// account's other sessions were ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct MfaReplaced {
    pub backup_codes: Vec<Secret>,
    pub sessions_ended: u64,
}

/// `/mfa/disable`'s answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct MfaDisabled {
    pub mfa_enabled: bool,
}
