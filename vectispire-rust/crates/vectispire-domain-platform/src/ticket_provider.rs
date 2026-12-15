//! Which tracker tickets are opened in — the vocabulary the settings and the tracker share; the tickets
//! themselves (`tickets`) sit above the settings they read.

use vectispire_kernel::text::{java_strip, java_trim};
use vectispire_kernel::wire_enum;

wire_enum! {
    /// Where a ticket is opened, if anywhere — Java's `TicketProvider`.
    pub enum TicketProvider {
        None => "none",
        Gitlab => "gitlab",
        Github => "github",
        Jira => "jira",
        Servicenow => "servicenow",
    }
}

impl TicketProvider {
    /// `fromWireName`: blank is none, otherwise `String.trim()` and lower-cased.
    #[must_use]
    pub fn lenient(value: &str) -> Option<Self> {
        if java_strip(value).is_empty() {
            return None;
        }
        Self::from_wire(&java_trim(value).to_lowercase())
    }

    /// The configured tracker: an unreadable setting is none.
    #[must_use]
    pub fn configured(stored: Option<&str>) -> Self {
        Self::lenient(stored.unwrap_or("none")).unwrap_or(Self::None)
    }

    /// The Java constant's name, which the audit entries and the actor (`JIRA_webhook`) carry.
    #[must_use]
    pub const fn constant(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::Gitlab => "GITLAB",
            Self::Github => "GITHUB",
            Self::Jira => "JIRA",
            Self::Servicenow => "SERVICENOW",
        }
    }

    /// The integration a governor switches it by (`tracker.jira`, decision 0040); `None` names no
    /// tracker, and has no switch.
    #[must_use]
    pub fn integration_key(self) -> Option<String> {
        (self != Self::None).then(|| format!("tracker.{}", self.wire_name()))
    }

    /// Who decided, in the triage and the audit log: the integration, never the name the payload claims.
    #[must_use]
    pub fn actor(self) -> String {
        format!("{}_webhook", self.constant())
    }
}
