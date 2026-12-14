//! Every refusal carries a stable `code` beside its English detail (decision 0043 §6), so that
//! the French interface translates the token rather than parsing a sentence.

use vectispire_kernel::wire_enum;

wire_enum! {
    pub enum ProblemCode {
        InvalidRequest => "invalid-request",
        AuthenticationRequired => "authentication-required",
        Forbidden => "forbidden",
        CredentialNotAccepted => "credential-not-accepted",
        ImportRefused => "import-refused",
        PasswordChangeRequired => "password-change-required",
        /// An administrator's session without a second factor (ASVS V6.3.3): only the enrolment and the
        /// sign-out are open to it; and an administrator's own factor, which is not removed.
        SecondFactorRequired => "second-factor-required",
        /// A gesture that asks for a recent sign-in, from a session that began too long ago (ASVS V7.5.2).
        ReauthenticationRequired => "reauthentication-required",
        NotFound => "not-found",
        NoSuchRoute => "no-such-route",
        MethodNotAllowed => "method-not-allowed",
        NotAcceptable => "not-acceptable",
        Conflict => "conflict",
        AlreadyQueued => "already-queued",
        /// The same repository, branch and sub-path filed a second time.
        TargetAlreadyRegistered => "target-already-registered",
        NotAttestable => "not-attestable",
        SolutionNotEmpty => "solution-not-empty",
        /// A solution name another holds, case aside.
        SolutionNameTaken => "solution-name-taken",
        /// A project name the solution it is (or would end up) in already holds, case aside.
        ProjectNameTaken => "project-name-taken",
        PluginConflict => "plugin-conflict",
        PreconditionFailed => "precondition-failed",
        EncryptionKeyMissing => "encryption-key-missing",
        CredentialWithheld => "credential-withheld",
        ContentTooLarge => "content-too-large",
        UnsupportedMediaType => "unsupported-media-type",
        UnsafeUrl => "unsafe-url",
        Unprocessable => "unprocessable",
        RateLimited => "rate-limited",
        AccountThrottled => "account-throttled",
        UnexpectedFailure => "unexpected-failure",
        Unavailable => "unavailable",
        /// An uploaded file the antivirus found malware in: refused, nothing stored, the signature named.
        UploadInfected => "upload-infected",
        /// The antivirus is configured and could not scan an upload: refused, nothing stored (fails closed).
        AntivirusUnavailable => "antivirus-unavailable",
    }
}

impl ProblemCode {
    /// The code a bare status carries when nothing more precise was said. `None` for a status
    /// with no code of its own, which Java spells `http-<status>`.
    #[must_use]
    pub const fn for_status(status: u16) -> Option<Self> {
        Some(match status {
            400 => Self::InvalidRequest,
            401 => Self::AuthenticationRequired,
            403 => Self::Forbidden,
            404 => Self::NotFound,
            405 => Self::MethodNotAllowed,
            406 => Self::NotAcceptable,
            409 => Self::Conflict,
            412 => Self::PreconditionFailed,
            413 => Self::ContentTooLarge,
            415 => Self::UnsupportedMediaType,
            422 => Self::Unprocessable,
            429 => Self::RateLimited,
            502..=504 => Self::Unavailable,
            500..=599 => Self::UnexpectedFailure,
            _ => return None,
        })
    }
}

pub use vectispire_contracts::problem::Problem;
