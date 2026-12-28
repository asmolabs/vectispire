//! "Do we ship this library, and in which release?" — the component inventory searched by name, narrowed
//! to the targets the caller may see (Java's `InventoryQueryService.search` and `versions`).
//!
//! **The question the backlog cannot answer.** An issue exists only where something is wrong, so the day a
//! vulnerability is published no scanner knows about it and every backlog is silent on exactly the
//! component being asked about. The inventory is the component list itself, flagged or not — and every row
//! carries the project's own version beside the component's, since "it went out in 1.17.6" is what names
//! the affected deliveries.
//!
//! **A screen's route**: camelCase, the target as one object, and the search term's `%` and `_` matched
//! as themselves (Java handed them to `like` as wildcards).

use crate::inventory::completion::Origin;
use crate::target::TargetKind;
use serde::Deserialize;
use vectispire_kernel::text::java_trim;

/// The answer's cap — a component in a monorepo appears in thousands of scans. The cap is on the answer, not
/// on the search, and it is said: a capped list read as complete is a wrong answer.
pub const MAX_ROWS: usize = 500;

/// The longest search term, in UTF-16 units (`BoundedText.SEARCH_MAX`).
pub const SEARCH_MAX: usize = 500;

/// Why a search was refused; the sentence is the 400's detail.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidSearch {
    #[error("A component name is required.")]
    NoName,
    #[error("{0} is longer than {SEARCH_MAX} characters.")]
    TooLong(&'static str),
}

/// A search term, trimmed, present and bounded — `BoundedText.search`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchTerm(String);

impl SearchTerm {
    /// `None` for an absent or blank term; refused past [`SEARCH_MAX`] UTF-16 units.
    ///
    /// # Errors
    /// [`InvalidSearch::TooLong`], naming `parameter`.
    pub fn optional(
        raw: Option<&str>,
        parameter: &'static str,
    ) -> Result<Option<Self>, InvalidSearch> {
        let trimmed = java_trim(raw.unwrap_or_default());
        if trimmed.is_empty() {
            return Ok(None);
        }
        if trimmed.encode_utf16().count() > SEARCH_MAX {
            return Err(InvalidSearch::TooLong(parameter));
        }
        Ok(Some(Self(trimmed.to_owned())))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The `like` pattern matching the term anywhere, case aside — the term lower-cased, its `\`, `%` and
    /// `_` escaped with `\` so that they match themselves (the default escape of both engines).
    #[must_use]
    pub fn contains_pattern(&self) -> String {
        let mut pattern = String::with_capacity(self.0.len() + 2);
        pattern.push('%');
        for c in self.0.to_lowercase().chars() {
            if matches!(c, '\\' | '%' | '_') {
                pattern.push('\\');
            }
            pattern.push(c);
        }
        pattern.push('%');
        pattern
    }
}

/// `GET /api/v1/inventory/search`'s parameters.
#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SearchParams {
    pub name: Option<String>,
    pub version: Option<String>,
}

/// A search, parsed: the name required, the version matched exactly when given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentQuery {
    pub name: SearchTerm,
    /// Trimmed; `None` when blank. Exact — a search for `2.14.1` must not answer `2.14.10`.
    pub version: Option<String>,
}

impl TryFrom<&SearchParams> for ComponentQuery {
    type Error = InvalidSearch;

    fn try_from(params: &SearchParams) -> Result<Self, Self::Error> {
        let name =
            SearchTerm::optional(params.name.as_deref(), "name")?.ok_or(InvalidSearch::NoName)?;
        let version = SearchTerm::optional(params.version.as_deref(), "version")?.map(|v| v.0);
        Ok(Self { name, version })
    }
}

pub use vectispire_contracts::component_search::ListedBy;
pub use vectispire_contracts::component_search::{ComponentRow, Occurrence, SearchResults};

pub use vectispire_contracts::component_search::NamedTarget;
pub use vectispire_contracts::component_search::{InventorySummary, WIDEST, WidestComponent};

/// What [`SearchResults`] is built from or answers with this crate's own types: its methods that read the
/// domain, kept here when the view moved to `vectispire_contracts`.
pub trait SearchResultsExt: Sized {
    /// The rows read — at most one past the cap, so "there are more" is known rather than guessed — named
    /// by `name_of`. A row naming no target is the estate's and is left out: nothing shows it.
    #[must_use]
    fn of(rows: Vec<ComponentRow>, name_of: impl Fn(Option<i64>, Option<i64>) -> String) -> Self;
}

impl SearchResultsExt for SearchResults {
    fn of(rows: Vec<ComponentRow>, name_of: impl Fn(Option<i64>, Option<i64>) -> String) -> Self {
        let mut occurrences: Vec<Occurrence> = rows
            .into_iter()
            .filter_map(|row| {
                let (kind, id) = match (row.repository_id, row.container_id) {
                    (Some(id), _) => (TargetKind::Repository, id),
                    (None, Some(id)) => (TargetKind::Container, id),
                    (None, None) => return None,
                };
                let origin = Origin::of_stored(row.origin.as_deref());
                Some(Occurrence {
                    target: NamedTarget {
                        kind,
                        id,
                        name: name_of(row.repository_id, row.container_id),
                    },
                    component: row.name,
                    component_version: row.version,
                    purl: row.purl,
                    kind: row.kind,
                    direct: row.direct,
                    branch: row.branch,
                    project_version: row.project_version,
                    scan_id: row.scan_id,
                    scanned_at: row.scanned_at,
                    source: origin.into(),
                    scanner_version: (origin == Origin::Both)
                        .then_some(row.scanned_version)
                        .flatten(),
                })
            })
            .collect();
        let truncated = occurrences.len() > MAX_ROWS;
        occurrences.truncate(MAX_ROWS);
        Self {
            total: occurrences.len(),
            occurrences,
            truncated,
        }
    }
}

impl From<Origin> for ListedBy {
    fn from(origin: Origin) -> Self {
        match origin {
            Origin::Scanner => Self::Scanner,
            Origin::Build => Self::Build,
            Origin::Both => Self::Both,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(scan: i64, repository: Option<i64>, origin: Option<&str>) -> ComponentRow {
        ComponentRow {
            name: "log4j-core".into(),
            version: Some("2.14.1".into()),
            purl: None,
            kind: Some("java-archive".into()),
            direct: Some(true),
            repository_id: repository,
            container_id: repository.is_none().then_some(4),
            scan_id: scan,
            scanned_at: None,
            origin: origin.map(str::to_owned),
            scanned_version: Some("UNKNOWN".into()),
            branch: Some("main".into()),
            project_version: Some("1.17.6".into()),
        }
    }

    #[test]
    fn a_name_is_required_and_bounded_and_wildcards_match_themselves() {
        let blank = SearchParams {
            name: Some("  ".into()),
            version: None,
        };
        assert_eq!(ComponentQuery::try_from(&blank), Err(InvalidSearch::NoName));
        let long = SearchParams {
            name: Some("é".repeat(501)),
            version: None,
        };
        assert_eq!(
            ComponentQuery::try_from(&long).map_err(|e| e.to_string()),
            Err("name is longer than 500 characters.".into())
        );
        let query = ComponentQuery::try_from(&SearchParams {
            name: Some(" Log4J_%\\ ".into()),
            version: Some(" ".into()),
        })
        .expect("query");
        assert_eq!(query.name.contains_pattern(), "%log4j\\_\\%\\\\%");
        assert_eq!(query.version, None);
    }

    #[test]
    fn the_cap_is_said_and_the_scanner_version_only_for_both() {
        let rows: Vec<ComponentRow> = (0..=500).map(|i| row(i, Some(1), Some("both"))).collect();
        let results = SearchResults::of(rows, |_, _| "app".into());
        assert!(results.truncated);
        assert_eq!(results.total, 500);
        assert_eq!(
            results.occurrences[0].scanner_version.as_deref(),
            Some("UNKNOWN")
        );
        assert_eq!(results.occurrences[0].source, ListedBy::Both);

        let results = SearchResults::of(
            vec![row(1, None, None), row(2, None, Some("build"))],
            |_, c| format!("image {}", c.unwrap_or_default()),
        );
        assert!(!results.truncated);
        assert_eq!(results.occurrences[0].target.kind, TargetKind::Container);
        assert_eq!(results.occurrences[0].target.name, "image 4");
        assert_eq!(results.occurrences[0].scanner_version, None);
        assert_eq!(results.occurrences[1].source, ListedBy::Build);
    }
}

/// A component as an open vulnerability names it on a target: the package and its version.
pub type VulnerableOn = (crate::target::ScanTarget, String, Option<String>);

/// The estate's inventory summed up off the newest completed scan of each target. **A component is a name
/// in a version**: the same library on five targets is one component carried by five, and two versions of
/// it are two — the count a consolidation lowers.
#[must_use]
pub fn summarize(
    targets: usize,
    newest: &std::collections::HashMap<
        crate::target::ScanTarget,
        crate::exports::cyclonedx::NewestScan,
    >,
    listed: &[crate::exports::cyclonedx::ListedComponent],
    vulnerable: &std::collections::HashSet<VulnerableOn>,
) -> InventorySummary {
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    let target_of: HashMap<i64, crate::target::ScanTarget> = newest
        .iter()
        .map(|(target, scan)| (scan.scan_id, *target))
        .collect();
    // name → version → the targets carrying it
    let mut by_name: BTreeMap<&str, BTreeMap<Option<&str>, BTreeSet<crate::target::ScanTarget>>> =
        BTreeMap::new();
    for component in listed {
        let Some(target) = target_of.get(&component.scan_id) else {
            continue;
        };
        by_name
            .entry(component.name.as_str())
            .or_default()
            .entry(component.version.as_deref())
            .or_default()
            .insert(*target);
    }
    let is_vulnerable = |name: &str, version: Option<&str>, carriers: &BTreeSet<_>| {
        carriers.iter().any(|target| {
            vulnerable.contains(&(*target, name.to_owned(), version.map(str::to_owned)))
        })
    };
    let mut widest: Vec<WidestComponent> = by_name
        .iter()
        .map(|(name, versions)| {
            let carriers: BTreeSet<_> = versions.values().flatten().collect();
            WidestComponent {
                name: (*name).to_owned(),
                versions: versions.len(),
                targets: carriers.len(),
                vulnerable_versions: versions
                    .iter()
                    .filter(|(version, on)| is_vulnerable(name, **version, on))
                    .count(),
            }
        })
        .collect();
    let components = widest.iter().map(|w| w.versions).sum();
    let vulnerable_count = widest.iter().map(|w| w.vulnerable_versions).sum();
    let several_versions = widest.iter().filter(|w| w.versions > 1).count();
    widest.sort_by(|a, b| b.targets.cmp(&a.targets).then_with(|| a.name.cmp(&b.name)));
    widest.truncate(WIDEST);
    let mut listing: BTreeSet<i64> = BTreeSet::new();
    listing.extend(listed.iter().map(|c| c.scan_id));
    InventorySummary {
        components,
        vulnerable: vulnerable_count,
        several_versions,
        targets,
        targets_with_inventory: newest
            .values()
            .filter(|scan| listing.contains(&scan.scan_id))
            .count(),
        widest,
    }
}

#[cfg(test)]
mod summary_tests {
    use super::*;
    use crate::exports::cyclonedx::{ListedComponent, NewestScan};
    use crate::inventory::completion::Origin;
    use crate::target::ScanTarget;
    use std::collections::{HashMap, HashSet};
    use vectispire_kernel::ids::{ContainerId, RepositoryId};
    use vectispire_kernel::instant::Instant;

    fn newest(scan_id: i64) -> NewestScan {
        NewestScan {
            scan_id,
            has_sbom: true,
            created_at: Instant::from(time::OffsetDateTime::UNIX_EPOCH),
        }
    }

    fn listed(scan_id: i64, name: &str, version: &str) -> ListedComponent {
        ListedComponent {
            scan_id,
            name: name.to_owned(),
            version: Some(version.to_owned()),
            purl: None,
            kind: None,
            origin: Origin::Scanner,
        }
    }

    #[test]
    fn a_component_is_a_name_in_a_version_carried_by_its_targets() {
        let api = ScanTarget::Repository(RepositoryId(1));
        let web = ScanTarget::Repository(RepositoryId(2));
        let image = ScanTarget::Container(ContainerId(3));
        let scans = HashMap::from([(api, newest(10)), (web, newest(20)), (image, newest(30))]);
        let rows = [
            listed(10, "jackson", "2.15"),
            listed(20, "jackson", "2.15"),
            listed(30, "jackson", "2.17"),
            listed(10, "lodash", "4.17"),
            // An older scan's row is not today's inventory.
            listed(99, "log4j", "2.14"),
        ];
        let vulnerable = HashSet::from([(web, "jackson".to_owned(), Some("2.15".to_owned()))]);
        let summary = summarize(4, &scans, &rows, &vulnerable);
        assert_eq!(summary.components, 3);
        assert_eq!(summary.vulnerable, 1);
        assert_eq!(summary.several_versions, 1);
        assert_eq!((summary.targets, summary.targets_with_inventory), (4, 3));
        assert_eq!(
            summary.widest[0],
            WidestComponent {
                name: "jackson".to_owned(),
                versions: 2,
                targets: 3,
                vulnerable_versions: 1
            }
        );
        assert_eq!(summary.widest[1].name, "lodash");
        assert_eq!(summary.widest.len(), 2);
    }
}
