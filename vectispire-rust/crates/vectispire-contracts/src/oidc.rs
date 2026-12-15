//! The wire side of the domain's `oidc`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::oidc`.

use vectispire_kernel::wire_enum;

wire_enum! {
    /// Why a sign-on was refused, as the code the sign-in screen translates — `?sso=refused&reason=…`.
    /// **A code, never a sentence**: the sentence used to travel in the redirect, and the screen displayed
    /// whatever a link said in Vectispire's own words.
    pub enum Refusal {
        NoSubject => "no_subject",
        NoAccount => "no_account",
        AlreadyLinked => "already_linked",
        Privileged => "privileged",
        NoUsername => "no_username",
        UnverifiedEmail => "unverified_email",
        Deactivated => "deactivated",
        /// Java's, when the principal was not an OpenID one: an ID token is always read here, so nothing
        /// produces it — the screen still translates it.
        NoIdentity => "no_identity",
        MfaRequired => "mfa_required",
        LocalMfa => "local_mfa",
        /// Linking by a verified email only, and the provider stated none.
        NoVerifiedEmail => "no_verified_email",
    }
}
