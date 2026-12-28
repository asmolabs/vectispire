//! The wire side of the domain's `api`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::api`.

pub use crate::problem::Problem;
pub use crate::target_view::RepositorySummary;
use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;
use vectispire_kernel::secret::Secret;
use vectispire_kernel::wire_enum;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LoginRequest {
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<Secret>,
    #[serde(default)]
    pub mfa_code: Option<Secret>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct UserSummary {
    pub username: String,
    #[serde(default)]
    pub display_name: Option<String>,
    pub role: crate::role::Role,
    pub must_change_password: bool,
    pub mfa_enabled: bool,
    /// An administrator signed in without a second factor: this session may enrol one and sign out,
    /// nothing else, until the person signs in again with it (ASVS V6.3.3).
    #[serde(default)]
    pub second_factor_required: bool,
    /// The view the interface opens in: the account's last choice, or its role's while it never chose.
    /// Defaulted on reading: during a rolling upgrade the new interface may sign in against a replica that
    /// does not answer it yet, and a missing preference is no reason to refuse the sign-in.
    #[serde(default = "crate::view::ViewMode::unstated")]
    pub view: crate::view::ViewMode,
    /// The language the account last chose; `null` while it never chose, and the installation's
    /// `defaultLanguage` ([`SignInMethods`]) applies. Not resolved here on purpose: an account that never
    /// chose follows the default when an administrator changes it.
    #[serde(default)]
    pub language: Option<crate::view::InterfaceLanguage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LoginResponse {
    /// The session's bearer token, the only time it is sent.
    #[serde(default)]
    pub token: Option<Secret>,
    #[serde(rename = "expiresAt", default)]
    pub expires_at: Option<Instant>,
    #[serde(default)]
    pub user: Option<UserSummary>,
    pub mfa_required: bool,
    #[serde(default)]
    pub mfa_token: Option<Secret>,
}

/// `POST /auth/change-password`: a screen's route, so the interface's spelling — `camelCase`, as its answer
/// ([`PasswordChanged`]). **Both members are required**: Java read an absent one as `""` and answered a body
/// sent without the current password "Current password is incorrect", a 401 and a try of the throttle's
/// budget; here it is the 400 of a body that is not this route's shape.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ChangePasswordRequest {
    pub current_password: Secret,
    pub new_password: Secret,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct PasswordChanged {
    pub must_change_password: bool,
    /// So the screen can say which pipelines are about to answer 401.
    pub revoked_api_keys: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SignInMethods {
    pub password: bool,
    pub configured: bool,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub gitlab_url: Option<String>,
    #[serde(default)]
    pub brand_name: Option<String>,
    /// The language the interface opens in for whoever has not chosen one (`default_language`): read
    /// before sign-in, so the sign-in page itself is in it. Defaulted on reading, for a server that does
    /// not answer it yet.
    #[serde(default = "crate::view::InterfaceLanguage::unstated")]
    pub default_language: crate::view::InterfaceLanguage,
}

/// `GET /api/v1/transparency`: what this installation runs, with what, isolated how — for an auditor who has an
/// account and no shell on the host. **Read off the code**, the pins, the isolation and the algorithms being
/// constants the scanning and crypto crates hold, so the screen cannot say something the binary does not do;
/// only the database's version, the evidence window and an image mirrored by the deployment are read at the call.
/// Never an environment variable's value beyond an image's name: those hold secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Transparency {
    pub build: BuildIdentity,
    /// The newest schema migration this binary applies (`18` for `V18`).
    pub schema_version: u32,
    pub database: DatabaseIdentity,
    /// The agent protocol versions this control plane serves, oldest first.
    pub agent_protocol: ProtocolRange,
    /// The scanners in the order a scan runs them.
    pub scanners: Vec<ScannerImage>,
    pub isolation: ScannerIsolation,
    /// The matcher's database as the newest scan read it; `null` before any scan reported its evidence.
    #[serde(default)]
    pub vulnerability_database: Option<VulnerabilityDatabase>,
    pub guarantees: Guarantees,
    /// What Vectispire itself is built from, as the image carries it; `null` for a build without one (a
    /// development run, an image built otherwise than by `vectispire-rust/Dockerfile`).
    #[serde(default)]
    pub own_sbom: Option<OwnSbom>,
}

vectispire_kernel::wire_enum! {
    /// The parts of this installation an SBOM of Vectispire's own describes: the binaries the image ships and the
    /// interface the browser runs.
    pub enum SbomPart {
        ControlPlane => "control-plane",
        Verifier => "verifier",
        Interface => "interface",
    }
}

impl SbomPart {
    /// The file the image carries it as, and the name it downloads and sits in the dossier under.
    #[must_use]
    pub const fn file_name(self) -> &'static str {
        match self {
            Self::ControlPlane => "vectispire-control-plane.cdx.json",
            Self::Verifier => "vectispire-verifier.cdx.json",
            Self::Interface => "vectispire-interface.cdx.json",
        }
    }
}

/// Vectispire's own components, read from the CycloneDX SBOMs the image was built with (`cargo cyclonedx`, from
/// `Cargo.lock`): what the code is made of, which an image scan cannot see in a Rust binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct OwnSbom {
    /// Each SBOM the image carries, with its component count.
    pub parts: Vec<SbomFile>,
    /// Every component once, by name then version, with the parts that use it.
    pub components: Vec<OwnComponent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SbomFile {
    pub part: SbomPart,
    pub components: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct OwnComponent {
    pub name: String,
    pub version: String,
    /// The licence as the SBOM states it — an SPDX id or expression; `null` when it states none.
    #[serde(default)]
    pub licence: Option<String>,
    pub parts: Vec<SbomPart>,
}

/// The vulnerability database the newest scan matched against — what an auditor asks first: "current as of when?"
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct VulnerabilityDatabase {
    /// When the database was built, as the matcher said; `null` when its report did not say.
    #[serde(default)]
    pub built: Option<Instant>,
    /// When that scan's matcher run ended.
    pub used_at: Instant,
    #[serde(default)]
    pub grype_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct DatabaseIdentity {
    /// `mysql` or `postgresql`.
    pub engine: String,
    /// The server's own `version()`; `null` when it did not answer, never guessed.
    #[serde(default)]
    pub version: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ProtocolRange {
    pub oldest: u32,
    pub current: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScannerImage {
    pub tool: crate::scan_evidence::EvidenceTool,
    /// The image this control plane's own worker runs, by digest unless a mirror names it otherwise.
    pub image: String,
    /// Whether it is the digest Vectispire ships; `false` when the deployment replaced it (`VECTISPIRE_IMAGE_*`).
    pub pinned: bool,
    /// The one tool that reaches the network, to download its database — never during a scan.
    pub downloads: bool,
}

/// The shape every scanner container is created in, on Docker and on Kubernetes alike.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScannerIsolation {
    pub network: bool,
    pub read_only_root: bool,
    pub capabilities_dropped: Vec<String>,
    pub no_new_privileges: bool,
    pub memory_mib: u64,
    pub processes: u64,
    pub timeout_minutes: u64,
    /// The writable scratch space, mounted `noexec`.
    pub scratch_mib: u32,
    /// Whether the scanner sees the Docker socket: never, an image is handed over as a read-only file.
    pub docker_socket: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Guarantees {
    pub secrets_at_rest: String,
    pub passwords: String,
    pub document_signing: String,
    /// `evidence_retention_days`; `0` keeps everything.
    pub evidence_retention_days: i64,
}

/// `GET /api/v1/build`: which build an installation runs, for the footer of every screen — Java's `BuildIdentity`.
/// The version alone does not say it: every build between two releases states the same one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct BuildIdentity {
    /// The version this installation states about itself.
    pub version: String,
    /// The full commit it was built from; `null` when the build could not tell — an image built from a context
    /// without `.git` and without the commit handed to it. Never guessed.
    #[serde(default)]
    pub commit: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AuditEntryView {
    pub id: uuid::Uuid,
    pub timestamp: Instant,
    pub operation_type: String,
    pub resource_id: String,
    pub description: String,
    pub user_id: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub previous_hash: Option<String>,
    pub entry_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Page<T> {
    pub items: Vec<T>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AuditVerification {
    pub intact: bool,
    pub broken: Option<String>,
    pub total: u64,
    pub verified: u64,
    pub unverifiable: u32,
    /// Entries pseudonymised when their account was deleted: still linked in the chain, their content no
    /// longer provable (`erasure`). Absent from a 1.x answer, so read as zero.
    #[serde(default)]
    pub erased: u32,
    pub mirrored: bool,
    pub missing_from_mirror: u32,
    pub missing_from_table: u32,
    pub checked_at: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ViolationView {
    pub rule: String,
    pub issue_id: Option<i64>,
    pub identifier: Option<String>,
    pub severity: Option<Lenient<crate::issue::Severity>>,
    #[serde(rename = "package")]
    pub package_name: Option<String>,
    pub fix_versions: Option<String>,
    pub reason: String,
}

wire_enum! {
    /// What a listed gate policy applies to — computed from its scope, never read back as text.
    pub enum PolicyKind {
        BuiltIn => "built_in",
        Global => "global",
        Repository => "repository",
        Container => "container",
    }
}

/// A stored gate policy version, or the built-in one (`kind: "built_in"`, version 0). The policies
/// screen's own type — not a contract another program reads — so it is spelled as every other
/// screen type is, in camel case, where Java's mixed snake case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct GatePolicyView {
    pub kind: PolicyKind,
    pub target_id: Option<i64>,
    pub target_name: Option<String>,
    pub version: i32,
    pub fail_on_severity: Option<String>,
    pub fail_on_kev: bool,
    pub fixable_only: bool,
    pub include_triaged: bool,
    pub include_ai_review: bool,
    pub fail_on_uncovered_languages: bool,
    pub include_plugins: bool,
    pub note: Option<String>,
    pub created_by: Option<String>,
    pub created_at: Option<Instant>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct PoliciesResponse {
    pub policies: Vec<GatePolicyView>,
    pub built_in: GatePolicyView,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct PolicyRequest {
    pub fail_on_severity: Option<String>,
    pub fail_on_kev: Option<bool>,
    pub fixable_only: Option<bool>,
    pub include_triaged: Option<bool>,
    pub include_ai_review: Option<bool>,
    pub fail_on_uncovered_languages: Option<bool>,
    pub include_plugins: Option<bool>,
    pub note: Option<String>,
}
