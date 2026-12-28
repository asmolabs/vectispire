//! Selection table filters and glob matching over repository paths.

use super::super::FormRefusal;
use super::super::branches::{self, Answer, BranchPresence, MAX_TRACKED, TrackedBranches};
use super::super::discovery::{LANGUAGE_LENGTH, PATH_LENGTH};
use super::rows::Row;
use super::{optional, refused, without_slashes};
use std::collections::BTreeSet;
use vectispire_contracts::forges::selection::{Judged, SelectionFilters};
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::text::java_trim;
use vectispire_kernel::wire_enum;

/// Ten years: past that the filter hides nothing a forge still holds.
const MAX_INACTIVE_DAYS: i32 = 3_650;

wire_enum! {
    /// Whether a kind of repository is shown, hidden, or the only one shown.
    pub enum Shown {
        Hide => "hide",
        Show => "show",
        Only => "only",
    }
}

impl Shown {
    fn parse(raw: Option<&str>, default: Self, what: &str) -> Result<Self, FormRefusal> {
        let Some(raw) = raw.filter(|r| !r.trim().is_empty()) else {
            return Ok(default);
        };
        Self::from_wire(&raw.trim().to_lowercase()).ok_or_else(|| {
            FormRefusal(format!(
                "\"{}\" is not a choice for {what}: hide, show or only.",
                raw.trim().chars().take(40).collect::<String>()
            ))
        })
    }

    const fn shows(self, value: bool) -> bool {
        match self {
            Self::Show => true,
            Self::Hide => !value,
            Self::Only => value,
        }
    }
}

/// The filters, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionFilter {
    archived: Shown,
    forks: Shown,
    inactive_days: Option<i32>,
    language: Option<String>,
    visibility: Option<String>,
    namespace: Option<String>,
    path: Option<String>,
    personal: Shown,
    present: Shown,
    branches: BTreeSet<String>,
}

impl SelectionFilter {
    /// What the table shows before anybody touches a filter: no archived repository, no fork.
    pub const DEFAULT: Self = Self {
        archived: Shown::Hide,
        forks: Shown::Hide,
        inactive_days: None,
        language: None,
        visibility: None,
        namespace: None,
        path: None,
        personal: Shown::Show,
        present: Shown::Show,
        branches: BTreeSet::new(),
    };

    /// The filters as a request spells them. A branch the installation does not track is refused rather than
    /// matched against nothing: no discovery reads it, and "no repository has trunk" would be the answer.
    ///
    /// # Errors
    /// [`FormRefusal`] in Java's words.
    pub fn parse(raw: &SelectionFilters, tracked: &TrackedBranches) -> Result<Self, FormRefusal> {
        if raw
            .inactive_days
            .is_some_and(|days| !(1..=MAX_INACTIVE_DAYS).contains(&days))
        {
            return refused(format!(
                "inactiveDays is a number of days between 1 and {MAX_INACTIVE_DAYS}."
            ));
        }
        Ok(Self {
            archived: Shown::parse(raw.archived.as_deref(), Shown::Hide, "archived")?,
            forks: Shown::parse(raw.forks.as_deref(), Shown::Hide, "forks")?,
            inactive_days: raw.inactive_days,
            language: optional(raw.language.as_deref(), LANGUAGE_LENGTH, "The language")?,
            visibility: optional(raw.visibility.as_deref(), 20, "The visibility")?,
            namespace: optional(raw.namespace.as_deref(), PATH_LENGTH, "The namespace")?
                .map(|n| without_slashes(&n)),
            path: optional(raw.path.as_deref(), PATH_LENGTH, "The path pattern")?,
            personal: Shown::parse(raw.personal.as_deref(), Shown::Show, "personal")?,
            present: Shown::parse(raw.present.as_deref(), Shown::Show, "present")?,
            branches: branch_filter(raw.branches.as_deref(), tracked)?,
        })
    }

    /// Whether every filter keeps the row, and the filters that alone could not judge it.
    #[must_use]
    pub fn judge(&self, row: &Row, now: Instant) -> (bool, BTreeSet<Judged>) {
        let r = &row.repository;
        let mut failed = BTreeSet::new();
        let mut unknown = BTreeSet::new();
        shown(
            self.archived,
            r.archived,
            Judged::Archived,
            &mut failed,
            &mut unknown,
        );
        shown(self.forks, r.fork, Judged::Fork, &mut failed, &mut unknown);
        if let Some(days) = self.inactive_days {
            match r.last_activity_at {
                None => {
                    unknown.insert(Judged::Activity);
                }
                Some(at) if at < now - Duration::days(i64::from(days)) => {
                    failed.insert(Judged::Activity);
                }
                Some(_) => {}
            }
        }
        required(
            self.language.as_deref(),
            r.language.as_deref(),
            Judged::Language,
            &mut failed,
            &mut unknown,
        );
        required(
            self.visibility.as_deref(),
            r.visibility.as_deref(),
            Judged::Visibility,
            &mut failed,
            &mut unknown,
        );
        let mut others = true;
        if let Some(wanted) = &self.namespace {
            let wanted = wanted.to_lowercase();
            let actual = without_slashes(&r.namespace_path).to_lowercase();
            others &= actual == wanted || actual.starts_with(&format!("{wanted}/"));
        }
        if let Some(pattern) = &self.path {
            others &= path_matches(pattern, &r.full_path);
        }
        judge_branches(&self.branches, &row.branches(), &mut failed, &mut unknown);
        others &= self.personal.shows(r.personal);
        others &= self.present.shows(
            row.not_selectable.is_some()
                && (row.imported_as.is_some() || !row.present_as.is_empty()),
        );
        let matches = others && failed.is_empty();
        let mut unjudged = BTreeSet::new();
        if others {
            for filter in &unknown {
                if failed.iter().all(|f| f == filter) {
                    unjudged.insert(*filter);
                }
            }
        }
        (matches, unjudged)
    }
}

/// The branch filter's names: blank ones dropped, each one a name a branch could have, at most as many as an
/// installation tracks, and each tracked here.
fn branch_filter(
    raw: Option<&[String]>,
    tracked: &TrackedBranches,
) -> Result<BTreeSet<String>, FormRefusal> {
    let mut names = BTreeSet::new();
    for value in raw.unwrap_or_default() {
        let name = java_trim(value);
        if name.is_empty() {
            continue;
        }
        if let Some(refusal) = branches::refusal(name) {
            return refused(format!(
                "\"{}\" is not a branch to filter on: {refusal}.",
                name.chars().take(40).collect::<String>()
            ));
        }
        names.insert(name.to_owned());
    }
    if names.len() > MAX_TRACKED {
        return refused(format!(
            "The branch filter names at most {MAX_TRACKED} branches."
        ));
    }
    if let Some(untracked) = names.iter().find(|name| !tracked.contains(name)) {
        return refused(format!(
            "\"{}\" is not a tracked branch: discoveries read {}.",
            untracked.chars().take(60).collect::<String>(),
            tracked.listed()
        ));
    }
    Ok(names)
}

/// Any one of the names present keeps it; all of them absent leaves it out; otherwise it is unjudged, and left out.
fn judge_branches(
    wanted: &BTreeSet<String>,
    presence: &BranchPresence,
    failed: &mut BTreeSet<Judged>,
    unknown: &mut BTreeSet<Judged>,
) {
    if wanted.is_empty() {
        return;
    }
    let mut unsaid = false;
    for name in wanted {
        match presence.of(name) {
            Answer::Present => return,
            Answer::Unknown => unsaid = true,
            Answer::Absent => {}
        }
    }
    failed.insert(Judged::Branch);
    if unsaid {
        unknown.insert(Judged::Branch);
    }
}

fn shown(
    shown: Shown,
    value: Option<bool>,
    filter: Judged,
    failed: &mut BTreeSet<Judged>,
    unknown: &mut BTreeSet<Judged>,
) {
    if shown == Shown::Show {
        return;
    }
    match value {
        None => {
            unknown.insert(filter);
            if shown == Shown::Only {
                failed.insert(filter);
            }
        }
        Some(value) => {
            if (shown == Shown::Hide && value) || (shown == Shown::Only && !value) {
                failed.insert(filter);
            }
        }
    }
}

fn required(
    wanted: Option<&str>,
    value: Option<&str>,
    filter: Judged,
    failed: &mut BTreeSet<Judged>,
    unknown: &mut BTreeSet<Judged>,
) {
    let Some(wanted) = wanted else {
        return;
    };
    match value {
        None => {
            unknown.insert(filter);
            failed.insert(filter);
        }
        Some(value)
            if !value.eq_ignore_ascii_case(wanted)
                && value.to_lowercase() != wanted.to_lowercase() =>
        {
            failed.insert(filter);
        }
        Some(_) => {}
    }
}

/// A glob over the whole path, `*` crossing slashes, case aside; without a wildcard, a search. Matched by
/// hand, at most the pattern's length times the path's — a regular expression of many stars backtracks.
#[must_use]
pub fn path_matches(pattern: &str, full_path: &str) -> bool {
    let path: Vec<char> = full_path.to_lowercase().chars().collect();
    let wanted: Vec<char> = pattern.to_lowercase().chars().collect();
    if !wanted.contains(&'*') && !wanted.contains(&'?') {
        return full_path.to_lowercase().contains(&pattern.to_lowercase());
    }
    let (mut p, mut w) = (0, 0);
    let (mut star, mut resume) = (None, 0);
    while p < path.len() {
        if w < wanted.len() && (wanted[w] == '?' || wanted[w] == path[p]) {
            p += 1;
            w += 1;
        } else if w < wanted.len() && wanted[w] == '*' {
            star = Some(w);
            w += 1;
            resume = p;
        } else if let Some(at) = star {
            w = at + 1;
            resume += 1;
            p = resume;
        } else {
            return false;
        }
    }
    while w < wanted.len() && wanted[w] == '*' {
        w += 1;
    }
    w == wanted.len()
}
