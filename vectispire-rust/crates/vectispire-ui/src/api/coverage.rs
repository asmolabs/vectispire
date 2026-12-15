//! The scan coverage report's reads (lot I §2): the targets' coverage a page at a time, the forges' inventory,
//! and both as CSV. **Every path is written whole**, so that the router test reading the interface's paths sees it.

use super::{Api, ApiResult, Document};
use crate::session::Bearer;
use vectispire_contracts::scan_coverage::{
    CoverageReport, DEFAULT_STALE_AFTER_DAYS, ForgeInventoryReport, StateFilter,
};
use vectispire_contracts::target::TargetKind;

/// How many targets a page of the screen holds.
pub const COVERAGE_PAGE: u32 = 100;

/// What the screen asks of the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoverageQuery {
    pub stale_after_days: i64,
    pub state: Option<StateFilter>,
    pub kind: Option<TargetKind>,
    pub offset: u32,
}

impl Default for CoverageQuery {
    fn default() -> Self {
        Self {
            stale_after_days: DEFAULT_STALE_AFTER_DAYS,
            state: None,
            kind: None,
            offset: 0,
        }
    }
}

impl CoverageQuery {
    /// The filters as query members, after the window: `&state=…&kind=…`, either left out when absent.
    fn filters(self) -> String {
        let mut members = String::new();
        if let Some(state) = self.state {
            members.push_str("&state=");
            members.push_str(state.wire_name());
        }
        if let Some(kind) = self.kind {
            members.push_str("&kind=");
            members.push_str(kind.wire_name());
        }
        members
    }

    /// The report's page.
    #[must_use]
    pub fn path(self) -> String {
        format!(
            "/api/v1/scan-coverage?staleAfterDays={}{}&limit={COVERAGE_PAGE}&offset={}",
            self.stale_after_days,
            self.filters(),
            self.offset
        )
    }

    /// The same targets as a CSV — every one the filters admit, not the page.
    #[must_use]
    pub fn csv(self) -> Document {
        Document {
            path: format!(
                "/api/v1/scan-coverage.csv?staleAfterDays={}{}",
                self.stale_after_days,
                self.filters()
            ),
            file: "scan-coverage.csv".to_owned(),
        }
    }
}

/// The forges' inventory as a CSV.
#[must_use]
pub fn forges_csv(stale_after_days: i64) -> Document {
    Document {
        path: format!("/api/v1/scan-coverage/forges.csv?staleAfterDays={stale_after_days}"),
        file: "scan-coverage-forges.csv".to_owned(),
    }
}

impl Api {
    pub async fn scan_coverage(
        &self,
        token: &Bearer,
        query: CoverageQuery,
    ) -> ApiResult<CoverageReport> {
        self.get(&query.path(), token).await
    }

    pub async fn forge_inventory(
        &self,
        token: &Bearer,
        stale_after_days: i64,
    ) -> ApiResult<ForgeInventoryReport> {
        self.get(
            &format!("/api/v1/scan-coverage/forges?staleAfterDays={stale_after_days}"),
            token,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_paths_carry_the_window_and_the_filters_alone() {
        let query = CoverageQuery {
            stale_after_days: 7,
            state: Some(StateFilter::Failing),
            kind: Some(TargetKind::Container),
            offset: 100,
        };
        assert_eq!(
            query.path(),
            "/api/v1/scan-coverage?staleAfterDays=7&state=failing&kind=container&limit=100&offset=100"
        );
        assert_eq!(
            query.csv().path,
            "/api/v1/scan-coverage.csv?staleAfterDays=7&state=failing&kind=container"
        );
        assert_eq!(
            CoverageQuery::default().path(),
            "/api/v1/scan-coverage?staleAfterDays=30&limit=100&offset=0"
        );
    }
}
