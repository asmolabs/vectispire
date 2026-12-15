//! The wire side of the domain's `api_inventory`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::api_inventory`.

use crate::scan_artifacts::ApiVisibility;
use serde::Serialize;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// Where an endpoint stands against the repository's declared contracts.
    pub enum ShadowStatus {
        /// Declared by a contract the repository holds.
        Documented => "DOCUMENTED",
        /// The repository declares contracts, and none of them this endpoint.
        ShadowApi => "SHADOW_API",
        /// The repository declares no contract at all.
        Undocumented => "UNDOCUMENTED",
    }
}

/// One endpoint as the screen shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct EndpointView {
    pub id: i64,
    pub scan_id: i64,
    pub repository_id: Option<i64>,
    pub method: String,
    pub path: String,
    pub auth_required: bool,
    pub auth_type: Option<String>,
    pub visibility: Lenient<ApiVisibility>,
    pub file_path: Option<String>,
    pub line_number: Option<i32>,
    pub framework: Option<String>,
    pub operation_id: Option<String>,
    pub summary: Option<String>,
    pub tags: Option<String>,
    pub shadow_status: ShadowStatus,
    pub created_at: Instant,
}

/// `RepositoryApisOverview`: the endpoints, the contracts and the counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RepositoryApis {
    pub repository_id: i64,
    pub endpoints: Vec<EndpointView>,
    pub contracts: Vec<ContractView>,
    pub summary: AttackSurfaceSummary,
}

/// `GlobalAttackSurface`: the counts over every repository the caller may see, the frameworks those
/// repositories' endpoints were written with, the endpoints exposed without authentication on a sensitive
/// or public path, and every endpoint.
///
/// **A screen's route**: each repository's endpoints deduplicated and judged against **its own** contracts,
/// as its overview judges them — Java compared the estate's endpoints with every repository's contracts at
/// once —, and the frameworks are those of the caller's repositories, where Java listed the whole
/// platform's to any reader.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct GlobalAttackSurface {
    pub summary: AttackSurfaceSummary,
    pub frameworks: Vec<String>,
    pub high_risk_endpoints: Vec<EndpointView>,
    pub all_endpoints: Vec<EndpointView>,
}

/// A row of `t_api_contract`, as a route answers it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ContractView {
    pub id: i64,
    pub repository_id: i64,
    pub scan_id: Option<i64>,
    pub contract_path: String,
    pub format: Option<String>,
    pub title: Option<String>,
    pub version: Option<String>,
    pub endpoints_count: i32,
    pub created_at: Instant,
}

/// `AttackSurfaceSummary`: the counts over the endpoints shown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AttackSurfaceSummary {
    pub total_endpoints: usize,
    pub public_endpoints: usize,
    pub internal_endpoints: usize,
    pub unauthenticated_endpoints: usize,
    pub shadow_endpoints: usize,
    pub sensitive_unprotected_endpoints: usize,
}
