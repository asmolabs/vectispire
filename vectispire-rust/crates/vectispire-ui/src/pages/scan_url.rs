//! **The address is the scan history's filter**, as it is the backlog's (`backlog_url`): `/scans?status=failed`
//! opens the failures, a copied link reopens the same view, and the way back returns to the list as it was
//! narrowed. Read leniently — a value this screen does not know is dropped, never sent for a 400 — and written
//! canonically, every default left out so that a plain visit stays `/scans`. Encoded twice, for the reason
//! `backlog_url` gives.

use super::backlog_url::{bounded, decoded, disordered, id, iso_day, switch};
use crate::api::{SCAN_TABS, ScanFilter, encoded};
use crate::app::Route;

/// The server's bound on a branch name (`scan_history::BRANCH_MAX`).
const BRANCH_MAX: usize = 255;
/// The columns the history sorts by on the server.
const SORTS: [&str; 5] = ["created", "status", "duration", "findings", "new_issues"];

impl ScanFilter {
    /// The query string's pairs, in a fixed order, every default left out, the values not yet encoded.
    #[must_use]
    pub fn url_pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(status) = &self.status {
            pairs.push(("status", status.clone()));
        }
        for (name, id) in [
            ("repository_id", self.repository_id),
            ("container_id", self.container_id),
        ] {
            if let Some(id) = id {
                pairs.push((name, id.to_string()));
            }
        }
        for (name, value) in [
            ("branch", &self.branch),
            ("from", &self.from),
            ("to", &self.to),
        ] {
            if let Some(value) = value {
                pairs.push((name, value.clone()));
            }
        }
        if self.new_issues {
            pairs.push(("new_issues", "true".to_owned()));
        }
        if let Some(sort) = &self.sort {
            pairs.push(("sort", sort.clone()));
        }
        pairs
    }

    fn read_pair(&mut self, name: &str, value: &str) {
        let text = value.trim();
        match name {
            "status" => {
                let status = text.to_lowercase();
                if SCAN_TABS.contains(&status.as_str()) {
                    self.status = Some(status);
                }
            }
            "repository_id" => self.repository_id = id(text).or(self.repository_id),
            "container_id" => self.container_id = id(text).or(self.container_id),
            "branch" => self.branch = bounded(text, BRANCH_MAX).or(self.branch.take()),
            "from" => self.from = iso_day(text).or(self.from.take()),
            "to" => self.to = iso_day(text).or(self.to.take()),
            "new_issues" => self.new_issues |= switch(text),
            "sort" => {
                let wanted = text.to_lowercase();
                if SORTS.contains(&wanted.strip_prefix('-').unwrap_or(&wanted)) {
                    self.sort = Some(wanted);
                }
            }
            // `limit`, `offset` and anything else: not this screen's to take from a link.
            _ => {}
        }
    }

    /// What a link may not ask together: a repository and an image at once matched nothing — the repository
    /// stays —, and a period whose end comes before its start is refused by the server.
    fn reconciled(mut self) -> Self {
        if self.repository_id.is_some() {
            self.container_id = None;
        }
        disordered(&mut self.from, &mut self.to);
        self
    }
}

/// The query string as the router hands it — already percent-decoded once.
impl From<&str> for ScanFilter {
    fn from(query: &str) -> Self {
        let mut filter = Self::default();
        for pair in query.trim_start_matches('?').split('&') {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            filter.read_pair(&decoded(name), &decoded(value));
        }
        filter.reconciled()
    }
}

/// The query string the router writes after `?`.
impl std::fmt::Display for ScanFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = self
            .url_pairs()
            .into_iter()
            .map(|(name, value)| format!("{name}={}", encoded(&encoded(&value))))
            .collect::<Vec<_>>()
            .join("&");
        f.write_str(&text)
    }
}

impl Route {
    /// The scan history narrowed by `filter` — the address a link writes and the router reads back as one value.
    #[must_use]
    pub fn scans(filter: ScanFilter) -> Self {
        Self::Scans { query: filter }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_filter_survives_its_address() {
        let filter = ScanFilter {
            status: Some("failed".to_owned()),
            repository_id: Some(7),
            branch: Some("feature/a&b".to_owned()),
            from: Some("2026-12-10".to_owned()),
            to: Some("2026-12-17".to_owned()),
            new_issues: true,
            sort: Some("-duration".to_owned()),
            ..ScanFilter::default()
        };
        // The router decodes once before handing the query over.
        let written = filter.to_string();
        let routed = decoded(&written);
        assert_eq!(ScanFilter::from(routed.as_str()), filter);
        assert_eq!(ScanFilter::default().to_string(), "");
    }

    #[test]
    fn what_the_screen_does_not_know_is_dropped_not_sent() {
        let read = ScanFilter::from(
            "status=broken&repository_id=x&from=17/12/2026&sort=repo_id&new_issues=perhaps&limit=5",
        );
        assert_eq!(read, ScanFilter::default());
        // A repository and an image at once: the repository stays. A reversed period: dropped, as the backlog drops one.
        let read = ScanFilter::from("repository_id=3&container_id=4&from=2026-12-17&to=2026-12-10");
        assert_eq!((read.repository_id, read.container_id), (Some(3), None));
        assert_eq!((read.from.as_deref(), read.to.as_deref()), (None, None));
    }

    #[test]
    fn in_flight_is_sent_as_both_statuses_still_running() {
        let pairs = ScanFilter {
            status: Some("in_flight".to_owned()),
            repository_id: Some(2),
            ..ScanFilter::default()
        }
        .pairs(50, 0);
        assert!(pairs.contains(&("status", "pending,scanning".to_owned())));
        assert!(pairs.contains(&("repo_id", "2".to_owned())));
    }
}
