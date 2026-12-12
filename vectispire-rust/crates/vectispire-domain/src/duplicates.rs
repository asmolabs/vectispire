//! The repositories filed more than once — `RepositoryAdministrationService.duplicates`: those the duplicate
//! refusal found already there when it arrived (V73). Read for the administrator who merges them by hand;
//! nothing deletes a row, since either may hold the triage.

use crate::target_admin::RepositoryIdentity;
use crate::target_view::RepositorySummary;
use serde::{Deserialize, Serialize};

/// One filing as the grouping reads it: its URL as stored, not redacted — the identity is the URL's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filing {
    pub id: i64,
    pub url: String,
    pub branch: String,
    pub sub_path: Option<String>,
}

/// One target filed more than once, and each of its filings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct DuplicateTarget {
    /// `host/path`, the identity the URLs share — no scheme, no user part, no port.
    pub repository: String,
    pub branch: String,
    /// Empty for the root.
    pub sub_path: String,
    /// Its filings, oldest first: the oldest is the one new filings are compared with.
    pub targets: Vec<RepositorySummary>,
}

/// The ids filing each identity twice or more: groups ordered by their oldest member, each oldest first.
/// Computed from the URLs as they are rather than from the stored identity, so a row the keying has not
/// reached yet is grouped all the same. `filings` are those the caller sees.
#[must_use]
pub fn groups(filings: &[Filing]) -> Vec<(RepositoryIdentity, Vec<i64>)> {
    let mut by_id: Vec<&Filing> = filings.iter().collect();
    by_id.sort_by_key(|f| f.id);
    let mut groups: Vec<(RepositoryIdentity, Vec<i64>)> = Vec::new();
    for filing in by_id {
        let Some(identity) = RepositoryIdentity::of(
            &filing.url,
            Some(&filing.branch),
            filing.sub_path.as_deref(),
        ) else {
            continue;
        };
        match groups.iter_mut().find(|(known, _)| *known == identity) {
            Some((_, ids)) => ids.push(filing.id),
            None => groups.push((identity, vec![filing.id])),
        }
    }
    groups.retain(|(_, ids)| ids.len() > 1);
    groups
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filing(id: i64, url: &str, branch: &str, sub_path: Option<&str>) -> Filing {
        Filing {
            id,
            url: url.to_owned(),
            branch: branch.to_owned(),
            sub_path: sub_path.map(str::to_owned),
        }
    }

    #[test]
    fn one_repository_on_one_branch_and_path_is_one_target_whatever_its_spelling() {
        let found = groups(&[
            filing(5, "https://GitHub.com/acme/api.git", "main", None),
            filing(2, "git@github.com:acme/api", "main", Some("")),
            filing(3, "https://github.com/acme/api", "dev", None),
            filing(4, "https://github.com/acme/api", "main", Some("svc/")),
            filing(9, "https://github.com/acme/api", "main", Some("svc")),
        ]);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].1, vec![2, 5]);
        assert_eq!(found[0].0.branch, "main");
        assert_eq!(found[1].1, vec![4, 9]);
        assert_eq!(found[1].0.sub_path, "svc");
    }
}
