//! The wire side of the domain's `settings::catalogue`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::settings::catalogue`.

use super::DEFAULT_OLLAMA_URL;
use super::DEFAULT_OPENAI_URL;

use vectispire_kernel::wire_enum;

wire_enum! {
    /// What a value has to look like — `SettingType`, validated at entry, never on read.
    pub enum SettingType {
        Boolean => "boolean",
        Integer => "integer",
        /// A threshold: critical, high, medium or low — never negligible nor unknown, which would
        /// notify on everything.
        Severity => "severity",
        Text => "text",
    }
}

macro_rules! catalogue {
    ($( $variant:ident => $key:literal, $ty:ident, $section:ident, $label:literal, $default:expr, $sensitivity:ident, security: $security:literal; )+) => {
        wire_enum! {
            /// A setting, by the key `t_setting` stores it under.
            pub enum Setting {
                $( $variant => $key ),+
            }
        }

        impl Setting {
            #[must_use]
            pub const fn setting_type(self) -> SettingType {
                match self { $( Self::$variant => SettingType::$ty ),+ }
            }

            #[must_use]
            pub const fn section(self) -> Section {
                match self { $( Self::$variant => Section::$section ),+ }
            }

            /// The English label Java's refusals quote.
            #[must_use]
            pub const fn label(self) -> &'static str {
                match self { $( Self::$variant => $label ),+ }
            }

            /// What an absent row is worth.
            #[must_use]
            pub const fn default_value(self) -> &'static str {
                match self { $( Self::$variant => $default ),+ }
            }

            #[must_use]
            pub const fn sensitivity(self) -> Sensitivity {
                match self { $( Self::$variant => Sensitivity::$sensitivity ),+ }
            }

            /// `governsSecurity`: changing it changes what the deployment protects, and is forwarded to
            /// the SOC as `SECURITY_SETTING_CHANGED`. Not the payload retention, the SLA windows nor the
            /// enrichment switches: a SOC flooded with them would learn to ignore the channel.
            #[must_use]
            pub const fn governs_security(self) -> bool {
                match self { $( Self::$variant => $security ),+ }
            }
        }
    };
}

impl Setting {
    /// The key `t_setting` stores it under.
    #[must_use]
    pub const fn key(self) -> &'static str {
        self.wire_name()
    }

    /// Withheld from a non-administrator — true for both protected kinds: a reader asking only for
    /// `Secret` would serve credentials the day one was reclassified.
    #[must_use]
    pub const fn is_secret(self) -> bool {
        matches!(
            self.sensitivity(),
            Sensitivity::Secret | Sensitivity::Encrypted
        )
    }

    #[must_use]
    pub const fn is_encrypted(self) -> bool {
        matches!(self.sensitivity(), Sensitivity::Encrypted)
    }

    /// The credential whose destination this setting decides: **whoever may point a credential
    /// somewhere must be allowed to hold it**.
    #[must_use]
    pub const fn directs_credential(self) -> Option<Self> {
        match self {
            Self::TicketBaseUrl
            | Self::TicketAllowPrivateUrl
            | Self::TicketProject
            | Self::TicketUser
            | Self::TicketCaPem => Some(Self::TicketToken),
            Self::AiReviewOpenaiUrl | Self::AiReviewAllowRemoteUrl => Some(Self::AiReviewOpenaiKey),
            _ => None,
        }
    }

    /// Only an administrator changes it: a credential's destination, the switches that open the
    /// internal network to the SIEM export and the notifications, the token's declared expiry, the
    /// Ollama endpoint — which receives every report's findings and admits private addresses by design —
    /// and the interface's default language, which every account that never chose one reads in.
    #[must_use]
    pub const fn administrator_only(self) -> bool {
        self.directs_credential().is_some()
            || matches!(
                self,
                Self::AiReviewOllamaUrl
                    | Self::DefaultLanguage
                    | Self::TicketTokenExpiresOn
                    | Self::SiemAllowPrivateDestination
                    | Self::NotificationAllowPrivateUrl
            )
    }

    /// Only the platform governor changes it: every setting of the access, triage and checklist
    /// sections, and the evidence window — the roles the evidence judges do not decide how long it
    /// lives.
    #[must_use]
    pub const fn governor_only(self) -> bool {
        matches!(
            self.section(),
            Section::Access | Section::Triage | Section::Checklists
        ) || matches!(self, Self::EvidenceRetentionDays)
    }

    /// Whether `role` may change it through the catalogue — what the screen offers, and what
    /// [`super::plan`] would accept as a change: never a credential (its own route) nor the
    /// acknowledgement (the server's to write).
    #[must_use]
    pub const fn writable_by(self, role: crate::role::Role) -> bool {
        if self.is_encrypted()
            || matches!(
                self,
                Self::AiReviewRiskAcknowledgedBy | Self::AiReviewRiskAcknowledgedAt
            )
        {
            return false;
        }
        if self.governor_only() {
            return role.governs_platform();
        }
        if self.administrator_only() {
            return role.is_administrative();
        }
        role.can_write_governance()
    }
}

impl Setting {
    /// The values a setting is held to when it is one of a few words — what the screen offers as a list and
    /// the save refuses anything outside of. `None` for a setting whose type says everything.
    #[must_use]
    pub const fn choices(self) -> Option<&'static [&'static str]> {
        match self {
            // `crate::triage::ChampionScope`'s spellings, in its order (`tests` hold the two equal).
            Self::FourEyesChampionApproves => {
                Some(&["any_request", "developers_only", "developers_endorsed"])
            }
            // `crate::view::InterfaceLanguage`'s spellings (`tests` hold the two equal).
            Self::DefaultLanguage => Some(&["en", "fr"]),
            _ => None,
        }
    }
}

wire_enum! {
    /// The group the screen files a setting under.
    pub enum Section {
        Access => "access",
        Triage => "triage",
        Enrichment => "enrichment",
        EndOfLife => "end_of_life",
        Scheduling => "scheduling",
        Remediation => "remediation",
        Retention => "retention",
        Notifications => "notifications",
        Licenses => "licenses",
        Checklists => "checklists",
        Tickets => "tickets",
        ModelReview => "model_review",
        Interface => "interface",
    }
}

catalogue! {
    EnrichmentEnabled => "enrichment_enabled", Boolean, Enrichment, "Apply the EPSS scores and the KEV catalog", "true", Plain, security: false;
    EolDetectionEnabled => "eol_detection_enabled", Boolean, EndOfLife, "Detect platforms past their support window", "true", Plain, security: false;
    EolWarnDays => "eol_warn_days", Integer, EndOfLife, "Warning window (days)", "180", Plain, security: false;
    ScanDefaultIntervalDays => "scan_default_interval_days", Integer, Scheduling, "Default rescan interval (days)", "7", Plain, security: false;
    RetentionKeepPerTarget => "retention_keep_per_target", Integer, Retention, "Raw payloads kept per target", "10", Plain, security: false;
    RetentionMaxAgeDays => "retention_max_age_days", Integer, Retention, "Maximum age of raw payloads (days)", "90", Plain, security: false;
    EvidenceRetentionDays => "evidence_retention_days", Integer, Retention, "Evidence kept for (days)", "400", Plain, security: true;
    NotificationWebhookUrl => "notification_webhook_url", Text, Notifications, "Webhook URL", "", Secret, security: false;
    NotificationTeamsEnabled => "notification_teams_enabled", Boolean, Notifications, "Enable Microsoft Teams notifications", "true", Plain, security: false;
    NotificationTeamsUrl => "notification_teams_url", Text, Notifications, "Microsoft Teams webhook URL", "", Secret, security: false;
    NotificationSlackUrl => "notification_slack_url", Text, Notifications, "Slack webhook URL", "", Secret, security: false;
    NotificationDiscordUrl => "notification_discord_url", Text, Notifications, "Discord webhook URL", "", Secret, security: false;
    NotificationWebhookSecret => "notification_webhook_secret", Text, Notifications, "Webhook signing secret", "", Encrypted, security: true;
    NotificationMailTo => "notification_mail_to", Text, Notifications, "E-mail recipients", "", Secret, security: false;
    NotificationDigestEnabled => "notification_digest_enabled", Boolean, Notifications, "Send a weekly posture report", "false", Plain, security: false;
    ChecklistRemindersEnabled => "checklist_reminders_enabled", Boolean, Notifications, "Remind checklist contacts weekly", "false", Plain, security: false;
    NotificationMinSeverity => "notification_min_severity", Severity, Notifications, "Minimum severity notified", "high", Plain, security: false;
    NotificationAlwaysOnKev => "notification_always_on_kev", Boolean, Notifications, "Notify any actively exploited vulnerability", "true", Plain, security: false;
    NotificationAllowPrivateUrl => "notification_allow_private_url", Boolean, Notifications, "Allow a private webhook URL", "false", Plain, security: true;
    SiemAllowPrivateDestination => "siem_allow_private_destination", Boolean, Notifications, "Allow a private SIEM destination", "false", Plain, security: true;
    LicenseBlocklist => "license_blocklist", Text, Licenses, "Forbidden licenses", "", Plain, security: false;
    TargetVisibility => "target_visibility", Text, Access, "What a non-administrator sees", "everyone", Plain, security: true;
    TicketProvider => "ticket_provider", Text, Tickets, "Provider", "none", Plain, security: false;
    TicketBaseUrl => "ticket_base_url", Text, Tickets, "Tracker URL", "", Secret, security: true;
    TicketProject => "ticket_project", Text, Tickets, "Project", "", Plain, security: true;
    TicketToken => "ticket_token", Text, Tickets, "Access token", "", Encrypted, security: true;
    TicketWebhookSecret => "ticket_webhook_secret", Text, Tickets, "Inbound webhook secret", "", Encrypted, security: true;
    TicketTokenExpiresOn => "ticket_token_expires_on", Text, Tickets, "Token expiry date", "", Plain, security: false;
    TicketUser => "ticket_user", Text, Tickets, "Jira account", "", Secret, security: true;
    TicketIssueType => "ticket_issue_type", Text, Tickets, "Jira issue type", "Bug", Plain, security: false;
    TicketLabels => "ticket_labels", Text, Tickets, "Labels", "vectispire,security", Plain, security: false;
    TicketAllowPrivateUrl => "ticket_allow_private_url", Boolean, Tickets, "Allow an internal URL", "true", Plain, security: true;
    TicketCaPem => "ticket_ca_pem", Text, Tickets, "Tracker CA (PEM)", "", Secret, security: true;
    AiReviewEnabled => "ai_review_enabled", Boolean, ModelReview, "Let a model write the OWASP report", "false", Plain, security: false;
    AiReviewOwaspAfterScan => "ai_review_owasp_after_scan", Boolean, ModelReview, "Write the OWASP report after each repository scan", "false", Plain, security: false;
    AiReviewProvider => "ai_review_provider", Text, ModelReview, "Provider", "ollama", Plain, security: false;
    AiReviewOllamaUrl => "ai_review_ollama_url", Text, ModelReview, "Ollama service URL", DEFAULT_OLLAMA_URL, Secret, security: true;
    AiReviewOpenaiUrl => "ai_review_openai_url", Text, ModelReview, "OpenAI-compatible API URL", DEFAULT_OPENAI_URL, Secret, security: true;
    AiReviewOpenaiKey => "ai_review_openai_key", Text, ModelReview, "OpenAI API key", "", Encrypted, security: true;
    AiReviewModel => "ai_review_model", Text, ModelReview, "Model", "gemma4:12b-it-qat", Plain, security: false;
    AiReviewTimeoutSeconds => "ai_review_timeout_seconds", Integer, ModelReview, "How long to wait for the model (seconds)", "300", Plain, security: false;
    AiReviewAllowRemoteUrl => "ai_review_allow_remote_url", Boolean, ModelReview, "Allow a public model endpoint", "false", Plain, security: true;
    AiReviewRiskAcknowledgedBy => "ai_review_risk_acknowledged_by", Text, ModelReview, "Data-leak risk accepted by", "", Plain, security: false;
    AiReviewRiskAcknowledgedAt => "ai_review_risk_acknowledged_at", Text, ModelReview, "Data-leak risk accepted on", "", Plain, security: false;
    DefaultLanguage => "default_language", Text, Interface, "Default language of the interface", "en", Plain, security: false;
    ComplianceFreshnessDays => "compliance_freshness_days", Integer, Remediation, "Compliance: an observation counts as current for", "30", Plain, security: false;
    IsmsScopeStatement => "isms_scope_statement", Text, Retention, "Certified scope", "", Plain, security: false;
    IsmsScopeAssets => "isms_scope_assets", Integer, Retention, "Assets the certified scope covers", "0", Plain, security: false;
    SlaCriticalDays => "sla_critical_days", Integer, Remediation, "Critical: days to remediate", "15", Plain, security: false;
    SlaHighDays => "sla_high_days", Integer, Remediation, "High: days to remediate", "30", Plain, security: false;
    SlaMediumDays => "sla_medium_days", Integer, Remediation, "Medium: days to remediate", "90", Plain, security: false;
    SlaLowDays => "sla_low_days", Integer, Remediation, "Low: days to remediate", "180", Plain, security: false;
    TriageFourEyesRequired => "triage_four_eyes_required", Boolean, Triage, "Require double validation (Four-Eyes approval) for VEX triage", "true", Plain, security: true;
    FourEyesIndependenceDays => "four_eyes_independence_days", Integer, Triage, "Approver independence window (days)", "30", Plain, security: true;
    FourEyesChampionApproves => "four_eyes_champion_approves", Text, Triage, "Requests a security champion may approve", "any_request", Plain, security: true;
    ChecklistAutoAnswer => "checklist_auto_answer", Boolean, Checklists, "Answer measured checklist lines automatically", "true", Plain, security: true;
    ChecklistAiSuggestions => "checklist_ai_suggestions", Boolean, Checklists, "Let a model suggest checklist answers", "false", Plain, security: true;
    ChecklistSuggestionRetentionDays => "checklist_suggestion_retention_days", Integer, Checklists, "Keep a model exchange no answer rests on (days)", "90", Plain, security: true;
}

/// How much protection a value needs — two questions, not one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sensitivity {
    /// Readable by any signed-in account.
    Plain,
    /// Stored as written, hidden from non-administrators: a webhook URL posts in a channel, an internal
    /// endpoint maps the estate. So are the alert recipients (whom to phish), the tracker's account (half a
    /// credential) and the model's endpoint (where the code goes): any account read them (RC 1 review, S-9).
    Secret,
    /// A credential: encrypted at rest, written only by its own route, never returned.
    Encrypted,
}
