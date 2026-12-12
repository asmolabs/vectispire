//! Filing, changing and removing a target — what Java's `RepositoryAdministrationService`,
//! `ContainerAdministrationService` and `ScheduleChoice` decide, as types: a form's body becomes
//! [`RepositorySettings`] or [`ImageSettings`] through a parse that refuses with [`TargetInputError`],
//! and nothing holding one checks it again.
//!
//! **Screen routes** (`POST`, `PATCH`, `DELETE /api/v1/repositories…` and `/api/v1/containers…` are not
//! in `contracts/external-routes.txt`): camelCase bodies and Rust's own text rules. What stays Java's is
//! what is security, not spelling: the URL rules ([`crate::repository_url`]), the image reference's
//! grammar, the sub-path's, the credential pairing — and the duplicate guard, which is compared with
//! the guards Java stored ([`RepositoryIdentity::guard`], proven by the JVM).
//!
//! **Absent leaves a field alone, empty clears it** — on a change. With the opposite convention a screen
//! sending only the two fields it edits would erase the SSH key, the schedule and the agent label, and
//! nothing would say so until a scan waited for an agent nobody requires any more.

use crate::repository_url::{self, UrlRefusal};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vectispire_kernel::wire_enum;

/// The width of every text column a target's form writes.
pub const COLUMN_LENGTH: usize = 255;

/// The branch a clone falls back to.
pub const DEFAULT_BRANCH: &str = "main";

/// The tag an image is pulled at when none is named.
pub const DEFAULT_TAG: &str = "latest";

wire_enum! {
    /// How critical a target is to the business (it sets no deadline: `RemediationSla` does).
    pub enum AssetTier {
        MissionCritical => "TIER_1_MISSION_CRITICAL",
        BusinessOperational => "TIER_2_BUSINESS_OPERATIONAL",
        Internal => "TIER_3_INTERNAL",
    }
}

impl AssetTier {
    /// A submitted tier: blank is the default, anything else must name one, whatever its case. A
    /// misspelt `TIER_1` read as the default would store a mission-critical target with a deadline
    /// four times longer than chosen, and show "Tier 2" as if that had been the choice.
    ///
    /// # Errors
    /// [`TargetInputError::UnknownTier`].
    pub fn from_input(value: Option<&str>) -> Result<Self, TargetInputError> {
        let typed = value.map(str::trim).unwrap_or_default();
        if typed.is_empty() {
            return Ok(Self::BusinessOperational);
        }
        Self::from_wire(&typed.to_ascii_uppercase())
            .ok_or_else(|| TargetInputError::UnknownTier(clip(typed)))
    }
}

/// A field bounded by its column, as the refusal names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bounded {
    Url,
    Branch,
    Name,
    SubPath,
    AgentLabel,
    Registry,
    ImageName,
    Tag,
}

impl Bounded {
    const fn label(self) -> &'static str {
        match self {
            Self::Url => "The repository URL",
            Self::Branch => "The branch",
            Self::Name => "The repository name",
            Self::SubPath => "The sub-path",
            Self::AgentLabel => "The required agent label",
            Self::Registry => "The registry",
            Self::ImageName => "The image name",
            Self::Tag => "The tag",
        }
    }
}

/// Why a target's form is refused — each a 400 carrying its sentence.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TargetInputError {
    #[error("{} is longer than {COLUMN_LENGTH} characters.", .0.label())]
    TooLong(Bounded),
    #[error(transparent)]
    Url(#[from] UrlRefusal),
    /// Decision 0022: a token in the URL is stored in the clear and handed to every agent.
    #[error(
        "The URL carries a credential. Remove it from the URL and attach an HTTPS token instead: it is stored encrypted and sent only to its own host."
    )]
    CredentialInUrl,
    #[error("The sub-path must be relative to the repository root, like services/api.")]
    SubPathNotRelative,
    #[error(
        "The sub-path may only name directories inside the repository: letters, digits and . _ - @ + — no empty, \".\" or \"..\" segment."
    )]
    SubPathSegment,
    #[error(
        "Unknown asset tier \"{0}\". Expected one of: TIER_1_MISSION_CRITICAL, TIER_2_BUSINESS_OPERATIONAL, TIER_3_INTERNAL."
    )]
    UnknownTier(String),
    #[error(
        "Unusable cron expression: \"{0}\". Expected five fields, for example \"0 2 * * *\" (every day at 02:00) or \"0 */6 * * *\" (every six hours)."
    )]
    UnusableCron(String),
    #[error("The rescan interval is a number of minutes, zero or more; zero clears it.")]
    NegativeInterval,
    #[error(
        "A target set to manual only takes no interval and no cron expression: choose one or the other."
    )]
    ManualWithSchedule,
    #[error("\"{0}\" is not a valid SSH key identifier.")]
    MalformedSshKeyId(String),
    /// A well-formed identifier of no key: refused here rather than by the foreign key, as a 500.
    #[error("No SSH key with id {0}.")]
    NoSshKey(Uuid),
    #[error("\"{0}\" is not a valid HTTPS token identifier.")]
    MalformedTokenId(String),
    #[error("No HTTPS token with id {0}.")]
    NoToken(Uuid),
    #[error("A repository uses an SSH key or an HTTPS token, not both.")]
    BothCredentials,
    #[error("An HTTPS token only works with an https:// URL.")]
    TokenWithoutHttps,
    /// What makes a token safe to attach at all: pointed elsewhere, the URL would hand that server the
    /// forge's token (decision 0022).
    #[error(
        "This token is issued for {0} and would be sent to no other host; the URL names another one."
    )]
    TokenForAnotherHost(String),
    #[error(
        "An SSH key is not used over HTTPS. Use an ssh:// or git@ URL, or attach an HTTPS token."
    )]
    SshKeyOverHttps,
    #[error("Invalid registry \"{0}\". Expected a host, optionally followed by \":port\".")]
    InvalidRegistry(String),
    #[error("The image name is required.")]
    ImageNameRequired,
    #[error("Invalid image name \"{0}\". Lower case, digits, \". _ -\" and \"/\".")]
    InvalidImageName(String),
    #[error("Invalid tag \"{0}\". Expected a tag or a \"sha256:…\" digest.")]
    InvalidTag(String),
}

/// A value quoted back in a refusal, cut so an answer cannot be made as large as its request.
fn clip(value: &str) -> String {
    value.chars().take(COLUMN_LENGTH).collect()
}

/// Trimmed, within its column (counted in characters, as both engines size a `varchar`).
fn bounded(value: &str, field: Bounded) -> Result<&str, TargetInputError> {
    let trimmed = value.trim();
    if trimmed.chars().count() > COLUMN_LENGTH {
        return Err(TargetInputError::TooLong(field));
    }
    Ok(trimmed)
}

/// Trimmed, `None` when blank, within its column otherwise.
fn optional(value: &str, field: Bounded) -> Result<Option<String>, TargetInputError> {
    let trimmed = bounded(value, field)?;
    Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
}

/// `POST` and `PATCH /api/v1/repositories…`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RepositoryRequest {
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub sub_path: Option<String>,
    /// Minutes; `0` clears the interval, back to the installation's default.
    #[serde(default)]
    pub scan_interval_minutes: Option<i32>,
    /// Empty clears it.
    #[serde(default)]
    pub scan_cron: Option<String>,
    #[serde(default)]
    pub scan_manual_only: Option<bool>,
    #[serde(default)]
    pub required_agent_label: Option<String>,
    /// Empty detaches the key.
    #[serde(default)]
    pub ssh_key_id: Option<String>,
    /// Empty detaches the token.
    #[serde(default)]
    pub https_token_id: Option<String>,
    #[serde(default)]
    pub tier: Option<String>,
}

/// `POST` and `PATCH /api/v1/containers…`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerRequest {
    #[serde(default)]
    pub registry: Option<String>,
    #[serde(default)]
    pub image_name: Option<String>,
    /// Empty is `latest`.
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub scan_interval_minutes: Option<i32>,
    #[serde(default)]
    pub scan_cron: Option<String>,
    #[serde(default)]
    pub scan_manual_only: Option<bool>,
    #[serde(default)]
    pub required_agent_label: Option<String>,
    #[serde(default)]
    pub tier: Option<String>,
}

/// A target's schedule as its row holds it. **Manual only and a schedule exclude each other**, and a
/// row never holds both once written here: a cron expression the scheduler ignores is a row telling its
/// reader the wrong thing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Schedule {
    pub manual_only: bool,
    /// `None` is "not set" — never `0`, so that a zero is not mistaken for a choice.
    pub interval_minutes: Option<i32>,
    pub cron: Option<String>,
}

impl Schedule {
    /// What the row holds after a request: manual only clears the rest; naming an interval or an
    /// expression without a word on manual only leaves it; naming both is refused, there being no
    /// reading of it that is not a guess.
    ///
    /// # Errors
    /// A negative interval, an unreadable expression, manual only beside a schedule.
    pub fn apply(
        &self,
        manual_only: Option<bool>,
        interval_minutes: Option<i32>,
        cron: Option<&str>,
    ) -> Result<Self, TargetInputError> {
        if interval_minutes.is_some_and(|minutes| minutes < 0) {
            return Err(TargetInputError::NegativeInterval);
        }
        let expression = cron.map(validated_cron).transpose()?;
        let names_schedule = interval_minutes.is_some_and(|minutes| minutes > 0)
            || expression.as_ref().is_some_and(Option::is_some);
        if manual_only == Some(true) && names_schedule {
            return Err(TargetInputError::ManualWithSchedule);
        }
        if manual_only.unwrap_or(!names_schedule && self.manual_only) {
            return Ok(Self {
                manual_only: true,
                interval_minutes: None,
                cron: None,
            });
        }
        Ok(Self {
            manual_only: false,
            interval_minutes: match interval_minutes {
                None => self.interval_minutes,
                Some(0) => None,
                Some(minutes) => Some(minutes),
            },
            cron: expression.unwrap_or_else(|| self.cron.clone()),
        })
    }
}

/// A cron expression as the form stores it: trimmed, `None` when emptied, refused when the scheduler
/// could not read it — found out at the entry rather than by watching scans not happen.
///
/// # Errors
/// [`TargetInputError::UnusableCron`].
pub fn validated_cron(expression: &str) -> Result<Option<String>, TargetInputError> {
    // `cron::is_valid` trims as the scheduler reads; the stored value is trimmed the same way.
    let trimmed = vectispire_kernel::text::java_trim(expression);
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !crate::cron::is_valid(trimmed) {
        return Err(TargetInputError::UnusableCron(clip(trimmed)));
    }
    Ok(Some(trimmed.to_owned()))
}

/// The required agent label: **one** label, lower-cased, or none. Anything that does not reduce to
/// exactly one is none — a value with a comma is unsatisfiable by construction (an agent's labels are
/// split on commas), and storing it would block the queue for ever with nothing saying why.
///
/// # Errors
/// [`TargetInputError::TooLong`].
pub fn required_label(value: &str) -> Result<Option<String>, TargetInputError> {
    let labels: Vec<String> = value
        .split(',')
        .map(|label| label.trim().to_lowercase())
        .filter(|label| !label.is_empty())
        .collect();
    match labels.as_slice() {
        [one] if one.chars().count() > COLUMN_LENGTH => {
            Err(TargetInputError::TooLong(Bounded::AgentLabel))
        }
        [one] => Ok(Some(one.clone())),
        _ => Ok(None),
    }
}

/// The directory a scan is limited to, as stored: trimmed, without a trailing slash, `None` for the
/// root. **A security control like the URL**: it is resolved against a clone on the scanning host, so
/// only relative segments of ordinary characters pass, and `.` and `..` are refused rather than
/// normalised away.
///
/// # Errors
/// Too long, absolute, or a segment that is not a plain directory name.
pub fn sub_path(value: &str) -> Result<Option<String>, TargetInputError> {
    let trimmed = bounded(value, Bounded::SubPath)?;
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.starts_with('/') || trimmed.contains(['\\', ':']) {
        return Err(TargetInputError::SubPathNotRelative);
    }
    let stripped = trimmed.trim_end_matches('/');
    let plain = |segment: &str| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._@+-".contains(&b))
    };
    if !stripped.split('/').all(plain) {
        return Err(TargetInputError::SubPathSegment);
    }
    Ok(Some(stripped.to_owned()))
}

/// A credential's identifier: the canonical `8-4-4-4-12` form only, blank for none.
fn credential_id(
    value: &str,
    malformed: fn(String) -> TargetInputError,
) -> Result<Option<Uuid>, TargetInputError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let canonical = trimmed.len() == 36
        && trimmed
            .char_indices()
            .all(|(i, c)| matches!(i, 8 | 13 | 18 | 23) == (c == '-'));
    canonical
        .then(|| Uuid::try_parse(trimmed).ok())
        .flatten()
        .map(Some)
        .ok_or_else(|| malformed(clip(trimmed)))
}

/// The SSH keys and HTTPS tokens a repository may be attached to — **never their secrets**: a name to
/// choose by, and a token's host, which decides where it may be sent. The form's choices, and what a
/// submitted identifier is checked against.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct CredentialChoices {
    pub ssh_keys: Vec<SshKeyChoice>,
    pub https_tokens: Vec<HttpsTokenChoice>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SshKeyChoice {
    pub id: Uuid,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct HttpsTokenChoice {
    pub id: Uuid,
    pub name: String,
    /// The one host the token is sent to.
    pub host: String,
}

impl CredentialChoices {
    fn ssh_key(&self, id: Uuid) -> Result<Uuid, TargetInputError> {
        self.ssh_keys
            .iter()
            .any(|key| key.id == id)
            .then_some(id)
            .ok_or(TargetInputError::NoSshKey(id))
    }

    fn token_host(&self, id: Uuid) -> Result<&str, TargetInputError> {
        self.https_tokens
            .iter()
            .find(|token| token.id == id)
            .map(|token| token.host.as_str())
            .ok_or(TargetInputError::NoToken(id))
    }

    /// The tokens a URL may carry: those bound to its host. The form offers no other, so the server's
    /// refusal never has to name a mismatch the screen could have prevented.
    #[must_use]
    pub fn tokens_for(&self, url: &str) -> Vec<&HttpsTokenChoice> {
        self.https_tokens
            .iter()
            .filter(|token| repository_url::has_host(url, &token.host))
            .collect()
    }
}

/// A project a target may be filed into, as the targets screen offers it: its id and `Solution / Project`
/// — a project's name is unique only within its solution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ProjectChoice {
    pub id: i64,
    pub name: String,
}

/// A repository URL a form may file: within its column, readable by the clone's rules, and carrying no
/// credential. Whether the operator's host list allows it is asked by the server, which resolves names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewUrl(String);

impl NewUrl {
    /// # Errors
    /// Too long, any [`UrlRefusal`], or [`TargetInputError::CredentialInUrl`].
    pub fn parse(raw: &str) -> Result<Self, TargetInputError> {
        let url = bounded(raw, Bounded::Url)?;
        // Validated **here and not only at scan time**: an unvalidated URL reaching a git clone is
        // arbitrary code execution, not a typo.
        repository_url::validate(url)?;
        if repository_url::carries_credential(url) {
            return Err(TargetInputError::CredentialInUrl);
        }
        Ok(Self(url.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What an administrator sets on a repository — the row's own columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositorySettings {
    /// As stored: an old row may carry a credential (decision 0022 refuses new ones), so this is never
    /// displayed — [`crate::target::redact_url`] is.
    pub url: String,
    pub branch: String,
    pub name: Option<String>,
    pub sub_path: Option<String>,
    pub schedule: Schedule,
    pub required_agent_label: Option<String>,
    pub ssh_key_id: Option<Uuid>,
    pub https_token_id: Option<Uuid>,
    /// As stored, which an old row may spell however it was written.
    pub tier: String,
}

impl RepositorySettings {
    /// A new repository from its form.
    ///
    /// # Errors
    /// The first field refused, in the form's order.
    pub fn create(
        url: NewUrl,
        request: &RepositoryRequest,
        credentials: &CredentialChoices,
    ) -> Result<Self, TargetInputError> {
        let blank = Self {
            url: url.0,
            branch: DEFAULT_BRANCH.to_owned(),
            name: None,
            sub_path: None,
            schedule: Schedule::default(),
            required_agent_label: None,
            ssh_key_id: None,
            https_token_id: None,
            tier: AssetTier::BusinessOperational.wire_name().to_owned(),
        };
        let mut settings = blank.changed(request, credentials)?;
        settings.tier = AssetTier::from_input(request.tier.as_deref())?
            .wire_name()
            .to_owned();
        settings.require_matching_credential(credentials)?;
        Ok(settings)
    }

    /// The URL a change asks to check and store, or `None` when it leaves the URL alone — absent, or
    /// **the masked form sent back**: the list shows `https://***@host/…`, and a form saved untouched
    /// must not replace a working URL with one whose credential is three asterisks.
    #[must_use]
    pub fn url_asked<'r>(&self, request: &'r RepositoryRequest) -> Option<&'r str> {
        request.url.as_deref().filter(|submitted| {
            let submitted = submitted.trim();
            submitted == self.url || crate::target::redact_url(&self.url) != submitted
        })
    }

    /// This repository after a change: what was sent applied, the rest left.
    ///
    /// # Errors
    /// The first field refused, in the form's order.
    pub fn change(
        &self,
        url: Option<NewUrl>,
        request: &RepositoryRequest,
        credentials: &CredentialChoices,
    ) -> Result<Self, TargetInputError> {
        let mut changed = Self {
            url: url.map_or_else(|| self.url.clone(), |url| url.0),
            ..self.clone()
        }
        .changed(request, credentials)?;
        // Checked whenever what a credential is paired with changes — not on an unrelated edit of a row
        // that predates the rule, which renaming must not fail over.
        if changed.url != self.url
            || request.ssh_key_id.is_some()
            || request.https_token_id.is_some()
        {
            changed.require_matching_credential(credentials)?;
        }
        if let Some(tier) = &request.tier {
            changed.tier = AssetTier::from_input(Some(tier))?.wire_name().to_owned();
        }
        Ok(changed)
    }

    fn changed(
        mut self,
        request: &RepositoryRequest,
        credentials: &CredentialChoices,
    ) -> Result<Self, TargetInputError> {
        if let Some(branch) = &request.branch {
            self.branch =
                optional(branch, Bounded::Branch)?.unwrap_or_else(|| DEFAULT_BRANCH.to_owned());
        }
        if let Some(name) = &request.name {
            self.name = optional(name, Bounded::Name)?;
        }
        if let Some(path) = &request.sub_path {
            self.sub_path = sub_path(path)?;
        }
        self.schedule = self.schedule.apply(
            request.scan_manual_only,
            request.scan_interval_minutes,
            request.scan_cron.as_deref(),
        )?;
        if let Some(label) = &request.required_agent_label {
            self.required_agent_label = required_label(label)?;
        }
        if let Some(key) = &request.ssh_key_id {
            self.ssh_key_id = credential_id(key, TargetInputError::MalformedSshKeyId)?
                .map(|id| credentials.ssh_key(id))
                .transpose()?;
        }
        if let Some(token) = &request.https_token_id {
            self.https_token_id = credential_id(token, TargetInputError::MalformedTokenId)?;
        }
        Ok(self)
    }

    /// One credential, of the kind the URL uses, and a token only towards its own host.
    fn require_matching_credential(
        &self,
        credentials: &CredentialChoices,
    ) -> Result<(), TargetInputError> {
        let https = repository_url::is_https(&self.url);
        match (self.ssh_key_id, self.https_token_id) {
            (Some(_), Some(_)) => Err(TargetInputError::BothCredentials),
            (None, Some(_)) if !https => Err(TargetInputError::TokenWithoutHttps),
            (None, Some(token)) => {
                let host = credentials.token_host(token)?;
                if repository_url::has_host(&self.url, host) {
                    Ok(())
                } else {
                    Err(TargetInputError::TokenForAnotherHost(host.to_owned()))
                }
            }
            (Some(_), None) if https => Err(TargetInputError::SshKeyOverHttps),
            _ => Ok(()),
        }
    }

    /// What makes this filing the same target as another, `None` for a URL naming no host.
    #[must_use]
    pub fn identity(&self) -> Option<RepositoryIdentity> {
        RepositoryIdentity::of(&self.url, Some(&self.branch), self.sub_path.as_deref())
    }
}

/// What makes two repository targets one: the repository ([`repository_url::identity`]), the branch —
/// compared exactly, as git does — and the sub-path. A monorepo filed once per service is several
/// targets on purpose; the same directory filed twice is one target with its triage split in two.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryIdentity {
    /// `host/path`, stored as `t_repository.url_identity`.
    pub repository: String,
    pub branch: String,
    /// Empty for the root.
    pub sub_path: String,
}

impl RepositoryIdentity {
    /// Lenient on the branch and the sub-path, which rows written before their rules may hold
    /// untrimmed or with a trailing slash — Java's `RepositoryIdentity.of`, whose guards are carried
    /// over by the migration and compared with these: its whitespace rules are kept for that reason.
    #[must_use]
    pub fn of(url: &str, branch: Option<&str>, sub_path: Option<&str>) -> Option<Self> {
        let branch = match branch {
            Some(branch) if vectispire_kernel::text::non_blank(Some(branch)).is_some() => {
                vectispire_kernel::text::java_trim(branch).to_owned()
            }
            _ => DEFAULT_BRANCH.to_owned(),
        };
        let sub_path = vectispire_kernel::text::java_trim(sub_path.unwrap_or_default())
            .trim_end_matches('/')
            .to_owned();
        repository_url::identity(url).map(|repository| Self {
            repository,
            branch,
            sub_path,
        })
    }

    /// The value the database holds unique (`t_repository.identity_guard`): the SHA-256 of the three
    /// parts, 64 characters whatever their lengths.
    #[must_use]
    pub fn guard(&self) -> String {
        vectispire_kernel::digest::sha256_fields([
            Some(self.repository.as_str()),
            Some(self.branch.as_str()),
            Some(self.sub_path.as_str()),
        ])
    }
}

/// The same repository, branch and sub-path filed twice: a 409. **Named only to a caller who sees the
/// existing target** — to another, the database refuses the row whoever asks, so the only honest
/// answers are to say so or to pretend, and naming it would hand out the estate the visibility
/// withholds.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AlreadyRegistered {
    #[error("This repository is already registered, on this branch and sub-path.")]
    Hidden,
    #[error(
        "This repository is already registered as \"{name}\" (id {id}), on branch {branch}, {}. Edit that target, or choose another branch or sub-path.",
        if sub_path.is_empty() { "at its root".to_owned() } else { format!("under {sub_path}") }
    )]
    Visible {
        id: i64,
        name: String,
        branch: String,
        sub_path: String,
    },
}

impl AlreadyRegistered {
    /// The existing target's id, for the screen to lead to — when the caller sees it.
    #[must_use]
    pub const fn existing_id(&self) -> Option<i64> {
        match self {
            Self::Hidden => None,
            Self::Visible { id, .. } => Some(*id),
        }
    }
}

/// What an administrator sets on a container image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageSettings {
    pub registry: Option<String>,
    pub image_name: String,
    pub tag: String,
    pub schedule: Schedule,
    pub required_agent_label: Option<String>,
    pub tier: String,
}

impl ImageSettings {
    /// # Errors
    /// The first field refused.
    pub fn create(request: &ContainerRequest) -> Result<Self, TargetInputError> {
        let blank = Self {
            registry: None,
            image_name: String::new(),
            tag: DEFAULT_TAG.to_owned(),
            schedule: Schedule::default(),
            required_agent_label: None,
            tier: AssetTier::BusinessOperational.wire_name().to_owned(),
        };
        let request = ContainerRequest {
            image_name: Some(request.image_name.clone().unwrap_or_default()),
            tier: Some(request.tier.clone().unwrap_or_default()),
            ..request.clone()
        };
        blank.change(&request)
    }

    /// This image after a change. The reference is validated as a whole: a registry, a name and a tag
    /// are only legal together, and a reference reaching a `docker pull` unchecked is whatever the
    /// daemon will fetch — as true of a row edited later as of a row added.
    ///
    /// # Errors
    /// The first field refused.
    pub fn change(&self, request: &ContainerRequest) -> Result<Self, TargetInputError> {
        let mut changed = self.clone();
        if let Some(registry) = &request.registry {
            changed.registry = optional(registry, Bounded::Registry)?;
        }
        if let Some(name) = &request.image_name {
            changed.image_name = bounded(name, Bounded::ImageName)?.to_owned();
        }
        if let Some(tag) = &request.tag {
            let tag = bounded(tag, Bounded::Tag)?;
            changed.tag = if tag.is_empty() { DEFAULT_TAG } else { tag }.to_owned();
        }
        changed.validate_reference()?;
        changed.schedule = changed.schedule.apply(
            request.scan_manual_only,
            request.scan_interval_minutes,
            request.scan_cron.as_deref(),
        )?;
        if let Some(label) = &request.required_agent_label {
            changed.required_agent_label = required_label(label)?;
        }
        if let Some(tier) = &request.tier {
            changed.tier = AssetTier::from_input(Some(tier))?.wire_name().to_owned();
        }
        Ok(changed)
    }

    /// OCI's grammar is wider; anything not obviously an image is refused. The cost of a refusal is a
    /// message, the cost of one acceptance too many is not.
    fn validate_reference(&self) -> Result<(), TargetInputError> {
        if let Some(registry) = self.registry.as_deref().filter(|r| !r.is_empty())
            && !is_registry(registry)
        {
            return Err(TargetInputError::InvalidRegistry(registry.to_owned()));
        }
        if self.image_name.is_empty() {
            return Err(TargetInputError::ImageNameRequired);
        }
        if !is_image_name(&self.image_name) {
            return Err(TargetInputError::InvalidImageName(self.image_name.clone()));
        }
        if !is_tag(&self.tag) && !is_digest(&self.tag) {
            return Err(TargetInputError::InvalidTag(self.tag.clone()));
        }
        Ok(())
    }

    /// What a registry expects, and what the audit entries name.
    #[must_use]
    pub fn reference(&self) -> String {
        crate::target_view::image_reference(self.registry.as_deref(), &self.image_name, &self.tag)
    }
}

/// `[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:\d{1,5})?`
fn is_registry(value: &str) -> bool {
    let (host, port) = match value.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (value, None),
    };
    let bytes = host.as_bytes();
    let host_ok = matches!((bytes.first(), bytes.last()), (Some(f), Some(l)) if f.is_ascii_alphanumeric() && l.is_ascii_alphanumeric())
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    let port_ok = port.is_none_or(|port| {
        (1..=5).contains(&port.len()) && port.bytes().all(|b| b.is_ascii_digit())
    });
    host_ok && port_ok
}

/// `[a-z0-9]+([._-][a-z0-9]+)*(/[a-z0-9]+([._-][a-z0-9]+)*)*`: upper case is refused by the registry
/// itself — better said at the entry than at the first scan, in a log.
fn is_image_name(value: &str) -> bool {
    value.split('/').all(|component| {
        component.split(['.', '_', '-']).all(|run| {
            !run.is_empty()
                && run
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
    })
}

/// `[A-Za-z0-9_][A-Za-z0-9._-]{0,127}`
fn is_tag(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=128).contains(&bytes.len())
        && (bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// `sha256:` and 64 lower-case hexadecimal digits.
fn is_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: Uuid = Uuid::from_u128(1);
    const TOKEN: Uuid = Uuid::from_u128(2);

    fn credentials() -> CredentialChoices {
        CredentialChoices {
            ssh_keys: vec![SshKeyChoice {
                id: KEY,
                name: "deploy".to_owned(),
            }],
            https_tokens: vec![HttpsTokenChoice {
                id: TOKEN,
                name: "forge".to_owned(),
                host: "github.com".to_owned(),
            }],
        }
    }

    fn create(
        url: &str,
        request: RepositoryRequest,
    ) -> Result<RepositorySettings, TargetInputError> {
        RepositorySettings::create(NewUrl::parse(url)?, &request, &credentials())
    }

    fn filed() -> RepositorySettings {
        create(
            "ssh://git@example.com/team/billing.git",
            RepositoryRequest {
                sub_path: Some("services/billing".to_owned()),
                required_agent_label: Some("linux-x64".to_owned()),
                scan_interval_minutes: Some(60),
                ..Default::default()
            },
        )
        .expect("filed")
    }

    #[test]
    fn a_new_repository_takes_the_defaults() {
        let new = create(
            "https://github.com/org/app.git",
            RepositoryRequest::default(),
        )
        .expect("created");
        assert_eq!(new.branch, "main");
        assert_eq!(new.tier, "TIER_2_BUSINESS_OPERATIONAL");
        assert_eq!(new.schedule, Schedule::default());
        assert_eq!(new.sub_path, None);
    }

    #[test]
    fn the_url_is_refused_as_the_clone_would_be() {
        assert_eq!(
            NewUrl::parse("file:///etc/passwd"),
            Err(TargetInputError::Url(UrlRefusal::SchemeNotAllowed {
                scheme: "file".to_owned()
            }))
        );
        assert_eq!(
            NewUrl::parse("ext::sh -c whoami"),
            Err(TargetInputError::Url(UrlRefusal::Unreadable))
        );
        assert_eq!(
            NewUrl::parse("https://alice:ghp_secret@github.com/org/private.git"),
            Err(TargetInputError::CredentialInUrl)
        );
        assert_eq!(
            NewUrl::parse(""),
            Err(TargetInputError::Url(UrlRefusal::Required))
        );
        let long = format!("ssh://git@example.com/{}.git", "a".repeat(250));
        assert_eq!(
            NewUrl::parse(&long),
            Err(TargetInputError::TooLong(Bounded::Url))
        );
        assert_eq!(
            TargetInputError::TooLong(Bounded::Url).to_string(),
            "The repository URL is longer than 255 characters."
        );
    }

    #[test]
    fn absent_leaves_and_empty_clears() {
        let stored = filed();
        let kept = stored
            .change(
                None,
                &RepositoryRequest {
                    branch: Some("develop".to_owned()),
                    ..Default::default()
                },
                &credentials(),
            )
            .expect("changed");
        assert_eq!(kept.branch, "develop");
        assert_eq!(kept.sub_path.as_deref(), Some("services/billing"));
        assert_eq!(kept.required_agent_label.as_deref(), Some("linux-x64"));
        assert_eq!(kept.schedule.interval_minutes, Some(60));

        let cleared = stored
            .change(
                None,
                &RepositoryRequest {
                    required_agent_label: Some(String::new()),
                    sub_path: Some(String::new()),
                    branch: Some("  ".to_owned()),
                    ..Default::default()
                },
                &credentials(),
            )
            .expect("changed");
        assert_eq!(cleared.required_agent_label, None);
        assert_eq!(cleared.sub_path, None);
        assert_eq!(cleared.branch, "main");
    }

    #[test]
    fn the_masked_url_sent_back_changes_nothing() {
        let stored = RepositorySettings {
            url: "https://alice:ghp_secret@github.com/org/private.git".to_owned(),
            ..filed()
        };
        let masked = RepositoryRequest {
            url: Some("https://***@github.com/org/private.git".to_owned()),
            ..Default::default()
        };
        assert_eq!(stored.url_asked(&masked), None);
        // The stored URL sent whole is checked again — and refused for its credential.
        let whole = RepositoryRequest {
            url: Some(stored.url.clone()),
            ..Default::default()
        };
        assert_eq!(stored.url_asked(&whole), Some(stored.url.as_str()));
        let moved = RepositoryRequest {
            url: Some("git@example.com:team/billing.git".to_owned()),
            ..Default::default()
        };
        assert_eq!(
            stored.url_asked(&moved),
            Some("git@example.com:team/billing.git")
        );
    }

    #[test]
    fn credentials_are_paired_with_their_transport_and_host() {
        let https = "https://github.com/org/app.git";
        let ssh = "git@github.com:org/app.git";
        let key = |id: &str| RepositoryRequest {
            ssh_key_id: Some(id.to_owned()),
            ..Default::default()
        };
        let token = |id: &str| RepositoryRequest {
            https_token_id: Some(id.to_owned()),
            ..Default::default()
        };
        assert!(create(ssh, key(&KEY.to_string())).is_ok());
        assert!(create(https, token(&TOKEN.to_string())).is_ok());
        assert_eq!(
            create(https, key(&KEY.to_string())),
            Err(TargetInputError::SshKeyOverHttps)
        );
        assert_eq!(
            create(ssh, token(&TOKEN.to_string())),
            Err(TargetInputError::TokenWithoutHttps)
        );
        assert_eq!(
            create("https://gitlab.com/org/app.git", token(&TOKEN.to_string())),
            Err(TargetInputError::TokenForAnotherHost(
                "github.com".to_owned()
            ))
        );
        let nobody = Uuid::from_u128(9);
        assert_eq!(
            create(ssh, key(&nobody.to_string())),
            Err(TargetInputError::NoSshKey(nobody))
        );
        assert_eq!(
            create(https, token(&nobody.to_string())),
            Err(TargetInputError::NoToken(nobody))
        );
        assert_eq!(
            create(ssh, key("1-1-1-1-1")),
            Err(TargetInputError::MalformedSshKeyId("1-1-1-1-1".to_owned()))
        );
        assert_eq!(
            create(ssh, key(&KEY.simple().to_string())),
            Err(TargetInputError::MalformedSshKeyId(
                KEY.simple().to_string()
            ))
        );
        assert_eq!(
            create(
                https,
                RepositoryRequest {
                    ssh_key_id: Some(KEY.to_string()),
                    https_token_id: Some(TOKEN.to_string()),
                    ..Default::default()
                }
            ),
            Err(TargetInputError::BothCredentials)
        );
        // An unrelated edit of a row that predates the pairing rule does not fail over it.
        let legacy = RepositorySettings {
            url: https.to_owned(),
            ssh_key_id: Some(KEY),
            ..filed()
        };
        assert!(
            legacy
                .change(
                    None,
                    &RepositoryRequest {
                        name: Some("renamed".to_owned()),
                        ..Default::default()
                    },
                    &credentials()
                )
                .is_ok()
        );
        // Detaching is the empty string.
        let detached = legacy
            .change(None, &key(""), &credentials())
            .expect("detached");
        assert_eq!(detached.ssh_key_id, None);
    }

    #[test]
    fn the_schedule_rules() {
        let none = Schedule::default();
        let hourly = Schedule {
            interval_minutes: Some(60),
            ..Schedule::default()
        };
        let manual = Schedule {
            manual_only: true,
            ..Schedule::default()
        };
        assert_eq!(none.apply(Some(true), None, None), Ok(manual.clone()));
        assert_eq!(
            hourly.apply(Some(true), Some(30), None),
            Err(TargetInputError::ManualWithSchedule)
        );
        assert_eq!(
            hourly.apply(Some(true), None, Some("0 2 * * *")),
            Err(TargetInputError::ManualWithSchedule)
        );
        assert_eq!(
            hourly.apply(Some(true), Some(0), Some("")),
            Ok(manual.clone())
        );
        assert_eq!(manual.apply(None, None, None), Ok(manual.clone()));
        assert_eq!(
            manual.apply(None, Some(120), None).map(|s| s.manual_only),
            Ok(false)
        );
        assert_eq!(manual.apply(Some(false), None, None), Ok(none.clone()));
        assert_eq!(
            hourly.apply(None, Some(-5), None),
            Err(TargetInputError::NegativeInterval)
        );
        assert_eq!(hourly.apply(None, Some(0), None), Ok(none.clone()));
        let both = Schedule {
            interval_minutes: Some(60),
            cron: Some("0 2 * * *".to_owned()),
            ..Schedule::default()
        };
        assert_eq!(both.apply(None, None, Some("")), Ok(hourly));
        assert_eq!(
            none.apply(None, None, Some("nightly")),
            Err(TargetInputError::UnusableCron("nightly".to_owned()))
        );
        assert_eq!(
            none.apply(None, None, Some("  0 2 * * *  "))
                .map(|s| s.cron),
            Ok(Some("0 2 * * *".to_owned()))
        );
    }

    #[test]
    fn sub_paths_stay_inside_the_repository() {
        assert_eq!(
            sub_path(" services/api/ "),
            Ok(Some("services/api".to_owned()))
        );
        assert_eq!(sub_path("  "), Ok(None));
        assert_eq!(sub_path("a/.hidden"), Ok(Some("a/.hidden".to_owned())));
        for absolute in ["/", "/abs", "a\\b", "c:x"] {
            assert_eq!(
                sub_path(absolute),
                Err(TargetInputError::SubPathNotRelative)
            );
        }
        for escaping in ["..", ".", "a/../b", "./a", "a//b", "a b", "a/é"] {
            assert_eq!(
                sub_path(escaping),
                Err(TargetInputError::SubPathSegment),
                "{escaping}"
            );
        }
        assert_eq!(
            sub_path(&"a".repeat(256)),
            Err(TargetInputError::TooLong(Bounded::SubPath))
        );
        assert!(sub_path(&"a".repeat(255)).is_ok());
    }

    #[test]
    fn labels_and_tiers() {
        assert_eq!(
            required_label(" Linux-X64 "),
            Ok(Some("linux-x64".to_owned()))
        );
        assert_eq!(required_label("a,b"), Ok(None));
        assert_eq!(required_label(" , a , "), Ok(Some("a".to_owned())));
        assert_eq!(required_label(""), Ok(None));
        assert_eq!(
            required_label(&"l".repeat(256)),
            Err(TargetInputError::TooLong(Bounded::AgentLabel))
        );
        assert_eq!(
            AssetTier::from_input(None),
            Ok(AssetTier::BusinessOperational)
        );
        assert_eq!(
            AssetTier::from_input(Some(" tier_3_internal ")),
            Ok(AssetTier::Internal)
        );
        assert_eq!(
            AssetTier::from_input(Some("TIER_1")).map_err(|e| e.to_string()),
            Err("Unknown asset tier \"TIER_1\". Expected one of: TIER_1_MISSION_CRITICAL, TIER_2_BUSINESS_OPERATIONAL, TIER_3_INTERNAL.".to_owned())
        );
    }

    #[test]
    fn images_are_checked_as_a_whole() {
        let image = |registry: Option<&str>, name: &str, tag: Option<&str>| {
            ImageSettings::create(&ContainerRequest {
                registry: registry.map(str::to_owned),
                image_name: Some(name.to_owned()),
                tag: tag.map(str::to_owned),
                ..Default::default()
            })
        };
        assert_eq!(
            image(Some(" "), " nginx ", Some("")).map(|i| i.reference()),
            Ok("nginx:latest".to_owned())
        );
        assert_eq!(
            image(
                Some("registry.example.com:5000"),
                "team/service",
                Some("v1.2.3")
            )
            .map(|i| i.reference()),
            Ok("registry.example.com:5000/team/service:v1.2.3".to_owned())
        );
        let digest = format!("sha256:{}", "a".repeat(64));
        assert_eq!(
            image(None, "a", Some(&digest)).map(|i| i.reference()),
            Ok(format!("a@{digest}"))
        );
        assert_eq!(
            image(None, "Team/Service", None),
            Err(TargetInputError::InvalidImageName(
                "Team/Service".to_owned()
            ))
        );
        for bad in ["a//b", "a__b", "a.-b", "/a", "a/"] {
            assert!(
                matches!(
                    image(None, bad, None),
                    Err(TargetInputError::InvalidImageName(_))
                ),
                "{bad}"
            );
        }
        assert_eq!(
            image(None, "  ", None),
            Err(TargetInputError::ImageNameRequired)
        );
        for bad in ["registry:123456", "-bad", "bad-", "a_b"] {
            assert!(
                matches!(
                    image(Some(bad), "a", None),
                    Err(TargetInputError::InvalidRegistry(_))
                ),
                "{bad}"
            );
        }
        for bad in ["-tag", "la test", "sha256:abc", &"t".repeat(129)] {
            assert!(
                matches!(
                    image(None, "a", Some(bad)),
                    Err(TargetInputError::InvalidTag(_))
                ),
                "{bad}"
            );
        }
        assert!(image(None, "a", Some(&"t".repeat(128))).is_ok());
        assert!(image(None, "a", Some("_tag")).is_ok());
        assert_eq!(
            image(Some(&"r".repeat(256)), "nginx", None),
            Err(TargetInputError::TooLong(Bounded::Registry))
        );
        assert_eq!(
            image(None, &"a".repeat(256), None),
            Err(TargetInputError::TooLong(Bounded::ImageName))
        );
    }

    #[test]
    fn an_image_change_keeps_what_it_does_not_name() {
        let stored = ImageSettings::create(&ContainerRequest {
            image_name: Some("team/service".to_owned()),
            scan_interval_minutes: Some(60),
            required_agent_label: Some("linux-x64".to_owned()),
            ..Default::default()
        })
        .expect("filed");
        let changed = stored
            .change(&ContainerRequest {
                tag: Some("1.2.3".to_owned()),
                ..Default::default()
            })
            .expect("changed");
        assert_eq!(changed.tag, "1.2.3");
        assert_eq!(changed.schedule.interval_minutes, Some(60));
        assert_eq!(changed.required_agent_label.as_deref(), Some("linux-x64"));
        assert_eq!(
            stored.change(&ContainerRequest {
                image_name: Some("Team/Service".to_owned()),
                ..Default::default()
            }),
            Err(TargetInputError::InvalidImageName(
                "Team/Service".to_owned()
            ))
        );
    }

    #[test]
    fn duplicates_are_named_only_to_who_sees_them() {
        let visible = AlreadyRegistered::Visible {
            id: 7,
            name: "org/app".to_owned(),
            branch: "main".to_owned(),
            sub_path: String::new(),
        };
        assert_eq!(
            visible.to_string(),
            "This repository is already registered as \"org/app\" (id 7), on branch main, at its root. Edit that target, or choose another branch or sub-path."
        );
        assert_eq!(visible.existing_id(), Some(7));
        assert_eq!(AlreadyRegistered::Hidden.existing_id(), None);
    }

    #[test]
    fn the_tokens_a_url_may_carry() {
        let choices = credentials();
        assert_eq!(choices.tokens_for("https://GitHub.com./org/app").len(), 1);
        assert!(choices.tokens_for("https://gitlab.com/org/app").is_empty());
    }
}
