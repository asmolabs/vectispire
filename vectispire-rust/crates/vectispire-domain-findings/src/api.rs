//! The wire types of the HTTP contract, shared by the server and the interface.
//!
//! **One definition.** Java and TypeScript each had theirs, kept in step by a generator from
//! `openapi.json`; a renamed field touched no front-end file and was found by the nightly. Here
//! the interface compiles against the very structs the server serialises, so a rename fails the
//! interface's build. **An absent value is written `null`**, as Jackson writes a record's null field
//! — only the problem document omits its empty members, as Spring's `ProblemDetail` does. Field names follow the contract — mixed `camelCase` and `snake_case` where
//! the Java records mixed them — because existing clients (pipelines, the CLI) read them.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use vectispire_kernel::instant::Instant;

pub use crate::problem::Problem;

// ---- access -------------------------------------------------------------------------------

pub use vectispire_contracts::api::PolicyKind;
pub use vectispire_contracts::api::{
    AuditEntryView, AuditVerification, BuildIdentity, ChangePasswordRequest, GatePolicyView,
    LoginRequest, LoginResponse, Page, PasswordChanged, PoliciesResponse, PolicyRequest,
    SignInMethods, UserSummary, ViolationView,
};
pub use vectispire_contracts::api::{
    DatabaseIdentity, Guarantees, OwnComponent, OwnSbom, ProtocolRange, SbomFile, SbomPart,
    ScannerImage, ScannerIsolation, Transparency, VulnerabilityDatabase,
};

// ---- build ---------------------------------------------------------------------------------

// ---- audit --------------------------------------------------------------------------------

// ---- targets ------------------------------------------------------------------------------

/// The repository list's row and its latest scan — defined with the container list's, an external contract.
pub use crate::target_view::{LastScan, RepositorySummary};

// ---- gate ---------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct GateRequest {
    pub repository_id: Option<i64>,
    pub container_id: Option<i64>,
    pub fail_on_severity: Option<String>,
    pub fail_on_kev: Option<bool>,
    pub fixable_only: Option<bool>,
    pub include_triaged: Option<bool>,
    pub include_ai_review: Option<bool>,
    pub include_plugins: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AppliedPolicy {
    pub fail_on_severity: Option<String>,
    pub fail_on_kev: bool,
    pub fixable_only: bool,
    pub include_triaged: bool,
    pub include_ai_review: bool,
    pub include_plugins: bool,
    pub fail_on_uncovered_languages: bool,
    pub source: String,
    pub version: Option<i32>,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct GateResponse {
    pub passed: bool,
    pub violations: Vec<ViolationView>,
    pub evaluated: u64,
    pub counts_by_severity: BTreeMap<String, u64>,
    pub ignored_relaxations: Vec<String>,
    pub policy: AppliedPolicy,
}

// ---- agent protocol (an external contract: the previous agent reads and writes these) -----

use crate::agent::Executor;

/// `POST /api/v1/agent/hello`. Snake case, as the agent has always sent it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct HelloRequest {
    #[serde(default)]
    pub contract_version: Option<String>,
    /// Ignored by a current control plane, which believes only the signed announcement; still sent
    /// for an older one.
    #[serde(default)]
    pub sealing_public_key: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub scanner_engine: Option<String>,
    #[serde(default)]
    pub capabilities: Option<String>,
    /// Absent from an older agent, which then claims as it always did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executors: Option<Vec<Option<Executor>>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct HelloResponse {
    pub id: uuid::Uuid,
    pub name: String,
    pub contract_version: String,
    pub max_concurrent: i32,
    pub credentials_mode: String,
}

/// `PUT /api/v1/agent/executors`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ExecutorsReport {
    #[serde(default)]
    pub executors: Option<Vec<Option<Executor>>>,
}

/// `POST /api/v1/agent/jobs/{scanId}/failure`, the body the signature covers.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FailureReportRequest {
    #[serde(default)]
    pub attempt: Option<i32>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct FailureReportResponse {
    pub retried: bool,
    pub attempt: i32,
    pub max_attempts: i32,
    pub permanent: bool,
    pub retry_at: Option<Instant>,
}

// ---- health -------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Health {
    pub status: String,
}

/// `POST /api/v1/agent/sealing-key`: the agent's X25519 key (base64 SPKI), when it made it (epoch
/// milliseconds) and the signature of its pinned key over both.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SealingKeyRequest {
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub generation: Option<i64>,
    #[serde(default)]
    pub signature: Option<String>,
}
