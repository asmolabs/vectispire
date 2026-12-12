//! The second factor, as the routes read and answer it — Java's `AuthController` records and the rules of
//! `TotpService` and `AuthenticationFlowService` that decide without the database: the bodies parsed at
//! the edge, the challenge's lifetime and its tries, the sentences of every refusal and audit entry.
//!
//! The arithmetic of the codes is `vectispire_crypto::totp`'s; the stored values (the sealed secret, the
//! sealed backup codes, the last step used, the challenge's hashed token) are Java's columns.

use serde::{Deserialize, Serialize};
use vectispire_kernel::instant::Duration;
use vectispire_kernel::secret::Secret;
use vectispire_kernel::text::java_trim;

/// A challenge dies after this many codes, right or wrong: six digits are the whole secret of the factor,
/// so the number of tries is its whole strength. Then the password exchange starts again.
pub const MAX_CHALLENGE_ATTEMPTS: i64 = 3;

/// How many challenges may wait at once. Each password exchange by an account with a second factor
/// leaves one, and an abandoned sign-in leaks it until it expires: past this, refuse rather than grow.
pub const MAX_LIVE_CHALLENGES: i64 = 10_000;

/// How many challenges one account keeps waiting: a new one drops its oldest past this. **One account must
/// not fill [`MAX_LIVE_CHALLENGES`]**: whoever knows one password — their own — could otherwise sign in in a
/// loop until every other account with a second factor is refused its challenge. Three covers a person
/// signing in from a laptop, a phone and a second tab at once.
pub const CHALLENGES_PER_ACCOUNT: usize = 3;

/// How long the code may take to arrive after the password.
pub const CHALLENGE_LIFETIME: Duration = Duration::seconds(300);

/// The width of `t_user.totp_secret`'s plain text this build accepts: a secret an app shows is 32
/// characters; anything near this is not one, and `text` on MySQL holds 64 KiB of ciphertext at most.
pub const MAX_SECRET_LENGTH: usize = 256;

/// The least key a secret may decode to at enrolment — ASVS 6.5's floor; `/mfa/setup` hands out 160.
pub const MIN_KEY_BITS: usize = 128;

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

/// A body refused before anything is looked up: 400, its sentence Java's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MfaInputError {
    #[error("MFA token and verification code are required.")]
    VerificationIncomplete,
    #[error("Secret and verification code are required.")]
    EnrolmentIncomplete,
    #[error("The current password is required to enable MFA.")]
    PasswordRequired,
    #[error("Verification code is required to disable MFA.")]
    CodeRequired,
    #[error("The secret is longer than {MAX_SECRET_LENGTH} characters.")]
    SecretTooLong,
    #[error(
        "The new secret, a code from it, and a code of the current second factor or a backup code are required."
    )]
    ReplacementIncomplete,
    #[error("The current password is required to replace the second factor.")]
    ReplacementPasswordRequired,
}

/// A presented challenge, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presented {
    pub token: Secret,
    pub code: Secret,
}

impl TryFrom<MfaVerifyRequest> for Presented {
    type Error = MfaInputError;

    fn try_from(body: MfaVerifyRequest) -> Result<Self, Self::Error> {
        match (body.mfa_token, body.code) {
            (Some(token), Some(code)) => Ok(Self { token, code }),
            _ => Err(MfaInputError::VerificationIncomplete),
        }
    }
}

/// An enrolment, read: the password exactly as typed (never trimmed — a password is what was typed),
/// the secret as the client sent it, which is what Java seals and stores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrolment {
    pub password: Secret,
    pub secret: Secret,
    pub code: Secret,
}

impl TryFrom<MfaEnableRequest> for Enrolment {
    type Error = MfaInputError;

    /// In Java's order: the secret and the code, then the password.
    fn try_from(body: MfaEnableRequest) -> Result<Self, Self::Error> {
        let (Some(secret), Some(code)) = (body.secret, body.code) else {
            return Err(MfaInputError::EnrolmentIncomplete);
        };
        let password = body
            .password
            .filter(|p| !p.is_empty())
            .ok_or(MfaInputError::PasswordRequired)?;
        if secret.expose().chars().count() > MAX_SECRET_LENGTH {
            return Err(MfaInputError::SecretTooLong);
        }
        Ok(Self {
            password,
            secret,
            code,
        })
    }
}

/// A replacement, read: [`Enrolment`]'s rules for the password and the new secret, and the proof of the
/// current factor beside them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replacement {
    pub password: Secret,
    pub secret: Secret,
    pub code: Secret,
    pub current_code: Secret,
}

impl TryFrom<MfaReplaceRequest> for Replacement {
    type Error = MfaInputError;

    fn try_from(body: MfaReplaceRequest) -> Result<Self, Self::Error> {
        let (Some(secret), Some(code), Some(current_code)) =
            (body.secret, body.code, body.current_code)
        else {
            return Err(MfaInputError::ReplacementIncomplete);
        };
        if secret.is_empty() || code.is_empty() || current_code.is_empty() {
            return Err(MfaInputError::ReplacementIncomplete);
        }
        let password = body
            .password
            .filter(|p| !p.is_empty())
            .ok_or(MfaInputError::ReplacementPasswordRequired)?;
        if secret.expose().chars().count() > MAX_SECRET_LENGTH {
            return Err(MfaInputError::SecretTooLong);
        }
        Ok(Self {
            password,
            secret,
            code,
            current_code,
        })
    }
}

/// The code of a disabling, read.
pub fn disabling_code(body: MfaDisableRequest) -> Result<Secret, MfaInputError> {
    body.code.ok_or(MfaInputError::CodeRequired)
}

/// What an enrolment can be refused for once the password is proved — 400, Java's sentences.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EnrolmentRefusal {
    /// Enrolling over an active factor would replace it with no proof of the old one: disabling asks for
    /// a code, so replacing goes through disabling.
    #[error(
        "MFA is already enabled. Disable it with a current code before enrolling a new device."
    )]
    AlreadyEnabled,
    #[error("Invalid TOTP verification code.")]
    WrongCode,
    /// Not Java's: a secret the client shortened is a weaker factor than the one `/mfa/setup` gave.
    #[error(
        "The secret is shorter than {MIN_KEY_BITS} bits: enrol with the one /mfa/setup handed out."
    )]
    WeakSecret,
}

/// What a replacement can be refused for once the body is read — not Java's: Java had no replacement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReplacementRefusal {
    /// Nothing to replace: enrolling is `/mfa/enable`'s.
    #[error("There is no second factor to replace: turn one on instead.")]
    NotEnrolled,
    /// The session was opened by the password alone (or before the factor existed): replacing the factor is
    /// done from a session that proved it.
    #[error(
        "Replacing the second factor is done from a session that proved it: sign in again with its code, then replace it."
    )]
    SessionWithoutSecondFactor,
    /// The new secret's code: nothing is spent, the current factor stays.
    #[error("Invalid code for the new secret: nothing was replaced.")]
    WrongNewCode,
    #[error(
        "The secret is shorter than {MIN_KEY_BITS} bits: replace with the one /mfa/setup handed out."
    )]
    WeakSecret,
    /// The proof of the current factor: counted against the account's budget of wrong codes.
    #[error(
        "Invalid code or backup code for the current second factor: nothing was replaced, it stays as it was."
    )]
    CurrentFactorRefused,
    /// The factor changed between the proof and the write — removed, reset or replaced meanwhile.
    #[error("The second factor changed while it was being replaced: nothing was replaced.")]
    Changed,
}

/// `/mfa/disable`'s refusal of a wrong code — a 400, and a failure counted against the account.
pub const DISABLE_REFUSED: &str = "Invalid code or backup code. MFA could not be disabled.";

/// What a presented code is, against the account: a time code (the step it matched), one of the backup
/// codes (its position), or nothing. Decided once the secret and the codes are opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeMatch {
    Step(i64),
    Backup(usize),
    Neither,
}

/// Whether a presented value can be a time code at all: Java tries the secret only for six UTF-16 units
/// after `String.trim`, and falls through to the backup codes otherwise.
#[must_use]
pub fn reads_as_time_code(presented: &str) -> bool {
    java_trim(presented).encode_utf16().count() == 6
}

/// The backup codes as Java stores them, joined by commas; and back.
#[must_use]
pub fn join_backup_codes(codes: &[Secret]) -> Secret {
    Secret::new(
        codes
            .iter()
            .map(Secret::expose)
            .collect::<Vec<_>>()
            .join(","),
    )
}

/// `String.split(",")`: the trailing empty strings removed, an empty text one empty code — which no
/// presented code matches, since an empty one is refused before.
#[must_use]
pub fn split_backup_codes(stored: &str) -> Vec<&str> {
    let mut codes: Vec<&str> = stored.split(',').collect();
    while codes.len() > 1 && codes.last().is_some_and(|c| c.is_empty()) {
        codes.pop();
    }
    if codes.as_slice() == [""] {
        return Vec::new();
    }
    codes
}

/// The audit sentences, Java's.
pub mod sentences {
    use super::MAX_CHALLENGE_ATTEMPTS;

    pub const PASSWORD_ACCEPTED: &str = "Password accepted, second factor required";
    pub const LOCKED_SUFFIX: &str = "; second factor locked for this account";
    pub const WRONG_CODE: &str = "Invalid MFA verification code attempt";
    pub const ENROLMENT_WRONG_PASSWORD: &str =
        "MFA enrolment refused: the current password was wrong";

    #[must_use]
    pub fn challenge_destroyed() -> String {
        format!("MFA challenge destroyed after {MAX_CHALLENGE_ATTEMPTS} invalid verification codes")
    }

    #[must_use]
    pub fn signed_in(username: &str) -> String {
        format!("Signed in with MFA / TOTP: {username}")
    }

    #[must_use]
    pub fn enrolment_throttled(seconds: i64) -> String {
        format!("MFA enrolment refused by the throttle ({seconds}s to wait)")
    }

    #[must_use]
    pub fn enabled(username: &str) -> String {
        format!("MFA / TOTP enabled for user: {username}")
    }

    /// An administrator's enrolment from the restricted session its password opened: that session ends.
    #[must_use]
    pub fn enabled_signing_in_again(username: &str) -> String {
        format!(
            "MFA / TOTP enabled for user: {username}; the session it was enrolled from is ended, to sign in again with it"
        )
    }

    /// The refusal of an administrator's own removal.
    pub const ADMINISTRATOR_KEEPS_IT: &str = "An administrator keeps its second factor: another administrator resets it, and it is enrolled again at the next sign-in.";

    #[must_use]
    pub fn disabled(username: &str) -> String {
        format!("MFA / TOTP disabled for user: {username}")
    }

    /// One's own factor replaced on proof of the current one.
    #[must_use]
    pub fn replaced(username: &str, sessions_ended: u64) -> String {
        let sessions = match sessions_ended {
            0 => String::new(),
            1 => "; 1 other session ended".to_owned(),
            n => format!("; {n} other sessions ended"),
        };
        format!(
            "MFA / TOTP second factor replaced by user: {username}; new backup codes issued, the old ones void{sessions}"
        )
    }

    /// A replacement refused on the proof of the current factor.
    pub const REPLACEMENT_WRONG_CURRENT_CODE: &str =
        "MFA replacement refused: the current code or backup code was wrong";

    /// A replacement refused on the password.
    pub const REPLACEMENT_WRONG_PASSWORD: &str =
        "MFA replacement refused: the current password was wrong";

    #[must_use]
    pub fn replacement_throttled(seconds: i64) -> String {
        format!("MFA replacement refused by the throttle ({seconds}s to wait)")
    }

    #[must_use]
    pub fn backup_code_used(username: &str) -> String {
        format!("Emergency backup recovery code used by: {username}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bodies_are_read_in_javas_order() {
        assert_eq!(
            Enrolment::try_from(MfaEnableRequest {
                password: None,
                secret: None,
                code: Some("1".into())
            }),
            Err(MfaInputError::EnrolmentIncomplete)
        );
        assert_eq!(
            Enrolment::try_from(MfaEnableRequest {
                password: Some(Secret::new("")),
                secret: Some("S".into()),
                code: Some("1".into())
            }),
            Err(MfaInputError::PasswordRequired)
        );
        assert_eq!(
            Enrolment::try_from(MfaEnableRequest {
                password: Some(" p ".into()),
                secret: Some("A".repeat(257).into()),
                code: Some("1".into())
            }),
            Err(MfaInputError::SecretTooLong)
        );
        let read = Enrolment::try_from(MfaEnableRequest {
            password: Some(" p ".into()),
            secret: Some("s".into()),
            code: Some("1".into()),
        })
        .map(|e| e.password);
        assert_eq!(read, Ok(Secret::new(" p ")), "a password is never trimmed");
        assert_eq!(
            Presented::try_from(MfaVerifyRequest {
                mfa_token: Some("t".into()),
                code: None
            }),
            Err(MfaInputError::VerificationIncomplete)
        );
        let full = MfaReplaceRequest {
            password: Some(" p ".into()),
            secret: Some("s".into()),
            code: Some("1".into()),
            current_code: Some("2".into()),
        };
        assert_eq!(
            Replacement::try_from(MfaReplaceRequest {
                current_code: None,
                ..full.clone()
            }),
            Err(MfaInputError::ReplacementIncomplete)
        );
        assert_eq!(
            Replacement::try_from(MfaReplaceRequest {
                code: Some(Secret::new("")),
                ..full.clone()
            }),
            Err(MfaInputError::ReplacementIncomplete)
        );
        assert_eq!(
            Replacement::try_from(MfaReplaceRequest {
                password: None,
                ..full.clone()
            }),
            Err(MfaInputError::ReplacementPasswordRequired)
        );
        assert_eq!(
            Replacement::try_from(MfaReplaceRequest {
                secret: Some("A".repeat(257).into()),
                ..full.clone()
            }),
            Err(MfaInputError::SecretTooLong)
        );
        assert_eq!(
            Replacement::try_from(full).map(|r| r.password),
            Ok(Secret::new(" p ")),
            "a password is never trimmed"
        );
        assert_eq!(
            disabling_code(MfaDisableRequest { code: None }),
            Err(MfaInputError::CodeRequired)
        );
    }

    #[test]
    fn backup_codes_are_split_as_string_split_does() {
        assert_eq!(split_backup_codes("a,b"), vec!["a", "b"]);
        assert_eq!(split_backup_codes("a,b,,"), vec!["a", "b"]);
        assert_eq!(split_backup_codes(""), Vec::<&str>::new());
        assert_eq!(split_backup_codes("a"), vec!["a"]);
        assert_eq!(join_backup_codes(&["a".into(), "b".into()]).expose(), "a,b");
        assert!(reads_as_time_code(" 123456\n"));
        assert!(!reads_as_time_code("1234-5678"));
    }

    #[test]
    fn nothing_secret_is_printed() {
        let setup = MfaSetup {
            secret: "JBSWY3DPEHPK3PXP".into(),
            qr_code_uri: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP".into(),
            issuer: "Vectispire".into(),
        };
        vectispire_kernel::secret::assert_redacted(&setup, "JBSWY3DP");
        let enabled = MfaEnabled {
            success: true,
            backup_codes: vec!["a1b2-c3d4".into()],
            sign_in_again: false,
        };
        vectispire_kernel::secret::assert_redacted(&enabled, "a1b2");
        let typed = "hunter2-hunter2";
        vectispire_kernel::secret::assert_redacted(
            &MfaEnableRequest {
                password: Some(typed.into()),
                secret: Some(typed.into()),
                code: Some(typed.into()),
            },
            typed,
        );
        vectispire_kernel::secret::assert_redacted(
            &MfaVerifyRequest {
                mfa_token: Some(typed.into()),
                code: Some(typed.into()),
            },
            typed,
        );
        vectispire_kernel::secret::assert_redacted(
            &MfaReplaceRequest {
                password: Some(typed.into()),
                secret: Some(typed.into()),
                code: Some(typed.into()),
                current_code: Some(typed.into()),
            },
            typed,
        );
        vectispire_kernel::secret::assert_redacted(
            &MfaReplaced {
                backup_codes: vec!["a1b2-c3d4".into()],
                sessions_ended: 1,
            },
            "a1b2",
        );
        vectispire_kernel::secret::assert_redacted(
            &MfaDisableRequest {
                code: Some(typed.into()),
            },
            typed,
        );
    }
}
