//! What a scan discovered of a repository's API surface — Java's `ApiInventoryService.record`, before
//! its rows are written.
//!
//! **Each half is replaced only when its analyzer ran, and that is the whole signature.** Absent means
//! "did not run", empty means "ran, found nothing" (decision 0007). Java's ingestor once flattened both
//! with `orElse(List.of())`, and a contract cataloguer that fell over erased every contract the
//! repository had — which `ShadowApiDiff` then read as "nothing declared", turning every endpoint into
//! a shadow API. An empty but present half still clears: leaving yesterday's would be the opposite
//! mistake.

use crate::scan_artifacts::{ApiContract, ApiEndpoint, ApiVisibility};
use std::collections::HashMap;
use vectispire_kernel::ids::RepositoryId;
use vectispire_kernel::text::truncate_utf16;

/// `ApiEndpoint.MAX_PER_REPOSITORY`: the most endpoints one discovery may report. Past it the
/// discovery fails rather than cut; a remote agent that sent more anyway is not believed for the half.
pub const MAX_ENDPOINTS: usize = 50_000;

/// A row of `t_api_endpoint`, its columns clipped to their widths in UTF-16 units, as Java clips them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointRow {
    pub http_method: String,
    pub path: String,
    pub auth_required: bool,
    pub auth_type: Option<String>,
    pub visibility: ApiVisibility,
    pub file_path: Option<String>,
    pub line_number: Option<i32>,
    pub framework: Option<String>,
    pub operation_id: Option<String>,
    pub summary: Option<String>,
    pub tags: Option<String>,
}

/// A row of `t_api_contract`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractRow {
    pub contract_path: String,
    pub format: Option<String>,
    pub title: Option<String>,
    pub version: Option<String>,
    pub endpoints_count: i32,
}

/// One half of the surface: left as it is, or replaced by these rows (none clears it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Half<T> {
    Kept(Kept),
    Replaced(Vec<T>),
}

/// Why a half is left as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Kept {
    /// Its analyzer did not run.
    #[error("not reported")]
    NotReported,
    /// More endpoints than [`MAX_ENDPOINTS`]: the previous inventory is kept.
    #[error("{reported} API endpoints reported, more than the {MAX_ENDPOINTS} kept")]
    PastCeiling { reported: usize },
    /// An endpoint with no method, which `t_api_endpoint.http_method` cannot hold. Java's write failed
    /// on it (a `NullPointerException` deduplicating), the whole result with it.
    #[error("an API endpoint without a method")]
    EndpointWithoutMethod,
    /// A contract with no path, which `t_api_contract.contract_path` cannot hold — a constraint
    /// violation that failed Java's whole result.
    #[error("an API contract without a path")]
    ContractWithoutPath,
    /// Contracts of a scan of no repository: `t_api_contract.repository_id` is a non-null key to a
    /// repository. Java wrote `0`, which the key refused, failing the whole result.
    #[error("API contracts of a scan of no repository")]
    NoRepository,
}

impl<T> Half<T> {
    /// Whether the half's rows are deleted and written again.
    #[must_use]
    pub const fn replaced(&self) -> Option<&Vec<T>> {
        match self {
            Self::Replaced(rows) => Some(rows),
            Self::Kept(_) => None,
        }
    }
}

/// What a scan's result does to its repository's API inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiSurface {
    pub endpoints: Half<EndpointRow>,
    pub contracts: Half<ContractRow>,
}

impl ApiSurface {
    /// The two halves as the scan reported them — `None` for a half whose analyzer did not run.
    ///
    /// **Not believed, rather than failing the result**, where Java's write failed: past the ceiling (as
    /// Java), an endpoint without a method, a contract without a path, contracts of an image's scan.
    /// That half is kept as it was and the rest of the result is recorded.
    #[must_use]
    pub fn of(
        repository: Option<RepositoryId>,
        endpoints: Option<&[ApiEndpoint]>,
        contracts: Option<&[ApiContract]>,
    ) -> Self {
        Self {
            endpoints: endpoints.map_or(Half::Kept(Kept::NotReported), endpoint_rows),
            contracts: contracts.map_or(Half::Kept(Kept::NotReported), |contracts| {
                contract_rows(repository, contracts)
            }),
        }
    }
}

/// Deduplicated by method and path — the order of each pair's first appearance, the values of its
/// last, as Java's `LinkedHashMap.put` keeps them.
fn endpoint_rows(endpoints: &[ApiEndpoint]) -> Half<EndpointRow> {
    if endpoints.len() > MAX_ENDPOINTS {
        return Half::Kept(Kept::PastCeiling {
            reported: endpoints.len(),
        });
    }
    let mut order: Vec<&ApiEndpoint> = Vec::with_capacity(endpoints.len());
    let mut index: HashMap<(&str, &str), usize> = HashMap::with_capacity(endpoints.len());
    for endpoint in endpoints {
        let Some(method) = endpoint.method.as_deref() else {
            return Half::Kept(Kept::EndpointWithoutMethod);
        };
        match index.get(&(method, endpoint.path.as_str())) {
            Some(&at) => order[at] = endpoint,
            None => {
                index.insert((method, endpoint.path.as_str()), order.len());
                order.push(endpoint);
            }
        }
    }
    Half::Replaced(
        order
            .into_iter()
            .map(|e| EndpointRow {
                http_method: clip(e.method.as_deref().unwrap_or_default(), 20),
                path: clip(&e.path, 1000),
                auth_required: e.auth_required,
                auth_type: clip_some(e.auth_type.as_deref(), 50),
                visibility: e.visibility,
                file_path: clip_some(e.file_path.as_deref(), 1000),
                line_number: e.line_number,
                framework: clip_some(e.framework.as_deref(), 50),
                operation_id: clip_some(e.operation_id.as_deref(), 255),
                summary: clip_some(e.summary.as_deref(), 500),
                tags: clip_some(e.tags.as_deref(), 255),
            })
            .collect(),
    )
}

/// Kept in the order reported, duplicates included: Java does not deduplicate contracts.
fn contract_rows(repository: Option<RepositoryId>, contracts: &[ApiContract]) -> Half<ContractRow> {
    if repository.is_none() && !contracts.is_empty() {
        return Half::Kept(Kept::NoRepository);
    }
    contracts
        .iter()
        .map(|c| {
            let path = c
                .contract_path
                .as_deref()
                .ok_or(Kept::ContractWithoutPath)?;
            Ok(ContractRow {
                contract_path: clip(path, 1000),
                format: clip_some(c.format.as_deref(), 50),
                title: clip_some(c.title.as_deref(), 255),
                version: clip_some(c.version.as_deref(), 50),
                endpoints_count: c.endpoints_count,
            })
        })
        .collect::<Result<Vec<_>, Kept>>()
        .map_or_else(Half::Kept, Half::Replaced)
}

fn clip(value: &str, width: usize) -> String {
    truncate_utf16(value, width).to_owned()
}

fn clip_some(value: Option<&str>, width: usize) -> Option<String> {
    value.map(|v| clip(v, width))
}
