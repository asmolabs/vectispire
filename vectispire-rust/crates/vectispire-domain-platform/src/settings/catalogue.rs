//! The catalogue itself — Java's `Setting` enum, one row a setting: its key (a stored value), its type,
//! its section, its English label (the server's refusals quote it), its default, how much protection
//! its value needs, and whether changing it is forwarded to the SIEM.
//!
//! **Every row answers every question.** Java's `governsSecurity` is a switch with no default so that a
//! new setting does not compile until somebody decided; here the table has the column, and a row
//! without it does not compile either.

use super::{MAX_INDEPENDENCE_DAYS, TEXT_MAX};
use crate::repository_url::{carries_credential, java_uri};
use vectispire_kernel::text::java_trim;

pub use vectispire_contracts::settings::catalogue::SettingType;

pub use vectispire_contracts::settings::catalogue::Section;

pub use vectispire_contracts::settings::catalogue::Sensitivity;

pub use vectispire_contracts::settings::catalogue::Setting;

/// `RepositoryUrl.carriesCredential`, or `new URI(value.trim()).getRawUserInfo() != null` — a user
/// info exists only in a server-based authority, where the first `@` ends it.
fn carries_user_info(value: &str) -> bool {
    carries_credential(value)
        || java_uri::parse(java_trim(value)).is_ok_and(|uri| {
            uri.host.is_some() && uri.raw_authority.is_some_and(|a| a.contains('@'))
        })
}

/// What [`Setting`] is built from or answers with this crate's own types: its methods that read the
/// domain, kept here when the view moved to `vectispire_contracts`.
pub trait SettingExt: Sized {
    /// `Setting.validate`: `Ok`, or the problem the 400 shows after the label.
    ///
    /// # Errors
    /// The value's problem, in Java's words.
    fn validate(self, value: &str) -> Result<(), String>;
}

impl SettingExt for Setting {
    fn validate(self, value: &str) -> Result<(), String> {
        if self == Self::FourEyesIndependenceDays
            && SettingType::Integer.validate(value).is_ok()
            && java_trim(value)
                .parse::<i64>()
                .is_ok_and(|days| days > MAX_INDEPENDENCE_DAYS)
        {
            return Err(format!("at most {MAX_INDEPENDENCE_DAYS} days."));
        }
        // The tracker's address carries no credential: a second, unencrypted copy of the token.
        if self == Self::TicketBaseUrl && carries_user_info(value) {
            return Err("the address carries a user name or a token: type the address alone, the token has a field of its own.".to_owned());
        }
        // A model endpoint is an API root, and a path is appended to it.
        if matches!(self, Self::AiReviewOllamaUrl | Self::AiReviewOpenaiUrl)
            && value.contains(['?', '#'])
        {
            return Err("the API root carries a query or a fragment (\"?\" or \"#\"): type the address alone, the path of each call is appended to it.".to_owned());
        }
        // One of a few words: any other would be read as the narrower scope by the approval and shown as
        // neither by the screen.
        if let Some(choices) = self.choices()
            && !choices.contains(&value)
        {
            return Err(format!("Expected value: {}.", choices.join(" or ")));
        }
        self.setting_type().validate(value)
    }
}

/// What [`SettingType`] is built from or answers with this crate's own types: its methods that read the
/// domain, kept here when the view moved to `vectispire_contracts`.
pub trait SettingTypeExt: Sized {
    /// # Errors
    /// Java's sentence for a value of the wrong shape.
    fn validate(self, value: &str) -> Result<(), String>;
}

impl SettingTypeExt for SettingType {
    fn validate(self, value: &str) -> Result<(), String> {
        match self {
            Self::Boolean => matches!(value, "true" | "false")
                .then_some(())
                .ok_or_else(|| "Expected value: \"true\" or \"false\".".to_owned()),
            // `Integer.parseInt(value.trim()) >= 0`: a sign is read, an `int` is the range. Only ASCII
            // digits — `Character.digit` would read others; refusing can only refuse what nobody types.
            Self::Integer => java_trim(value)
                .parse::<i32>()
                .ok()
                .filter(|n| *n >= 0)
                .map(|_| ())
                .ok_or_else(|| "Expected value: a positive integer or zero.".to_owned()),
            Self::Severity => matches!(value, "critical" | "high" | "medium" | "low")
                .then_some(())
                .ok_or_else(|| "Expected value: critical, high, medium or low.".to_owned()),
            // The column's rule, counted as Java counts it: past it the database refused with a 500.
            Self::Text => (value.encode_utf16().count() <= TEXT_MAX)
                .then_some(())
                .ok_or_else(|| format!("The value is longer than {TEXT_MAX} characters.")),
        }
    }
}
