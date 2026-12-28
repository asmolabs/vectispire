//! What a coverage report counted per package, beside its totals — Java's `CoveragePackages`, what a
//! scoped `coverage_threshold` rule reads (decision 0032, amendment of 2026-10-03).
//!
//! **A package is a path**: JaCoCo's `org/example/service`, Cobertura's `org.example.service` (its dots
//! read as slashes, coverage.py's `.` the empty path), an lcov file counted in the directory that holds
//! it. **Kept whole, or not at all — and saying which** ([`State`]): more than 10,000 packages, a path
//! past the column or carrying a control character (never clipped: two clipped paths could become one),
//! or packages that do not add up to the report's totals keep none, and the import says why. The totals
//! are recorded either way.

use super::coverage::Counts;
use super::{is_iso_control, utf16_len};
use std::collections::BTreeMap;
use vectispire_kernel::wire_enum;

/// Above any real project's package count, well below a flood a pipeline repeats at every commit.
pub const MAX_PACKAGES: usize = 10_000;
/// The column's bound.
pub const MAX_PATH: usize = 1_000;

wire_enum! {
    /// Why a report's packages were kept or not — stored with the import (`packages_state`).
    pub enum State {
        Kept => "kept",
        TooMany => "too_many",
        PathRefused => "path_refused",
        Inconsistent => "inconsistent",
    }
}

/// One package's counts; `branches` is `None` when the report counted no branch at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    pub path: String,
    pub lines: Counts,
    pub branches: Option<Counts>,
}

/// The packages, sorted by path and each counting something — listed when [`State::Kept`], and only
/// then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoveragePackages {
    state: State,
    packages: Vec<Package>,
}

impl CoveragePackages {
    fn refused(state: State) -> Self {
        Self {
            state,
            packages: Vec::new(),
        }
    }

    #[must_use]
    pub const fn state(&self) -> State {
        self.state
    }

    #[must_use]
    pub fn packages(&self) -> &[Package] {
        &self.packages
    }
}

/// A package's or a directory's name as a path: backslashes — and, for the dotted formats, dots — read
/// as slashes, empty and `.` segments dropped.
#[must_use]
pub fn path(raw: Option<&str>, dotted: bool) -> String {
    let mut value = raw.unwrap_or("").replace('\\', "/");
    if dotted {
        value = value.replace('.', "/");
    }
    value
        .split('/')
        .filter(|segment| !segment.is_empty() && *segment != ".")
        .collect::<Vec<_>>()
        .join("/")
}

/// The directory holding an lcov source file, as a path.
#[must_use]
pub fn directory_of(file: &str) -> String {
    let path = path(Some(file), false);
    path.rfind('/')
        .map_or_else(String::new, |slash| path[..slash].to_owned())
}

/// What a reader adds up as it walks a report, then checks against the report's totals.
#[derive(Debug, Default)]
pub(crate) struct Tally {
    sums: BTreeMap<String, [i64; 4]>,
    refused: Option<State>,
}

impl Tally {
    /// One more package's — or file's, or line's — counts, its path already read as one.
    pub(crate) fn add(
        &mut self,
        path: &str,
        lines_covered: i64,
        lines_total: i64,
        branches_covered: i64,
        branches_total: i64,
    ) {
        if self.refused.is_some() {
            return;
        }
        if utf16_len(path) > MAX_PATH || path.chars().any(is_iso_control) {
            self.refuse(State::PathRefused);
            return;
        }
        if !self.sums.contains_key(path) && self.sums.len() == MAX_PACKAGES {
            self.refuse(State::TooMany);
            return;
        }
        let sum = self.sums.entry(path.to_owned()).or_insert([0; 4]);
        let added = [lines_covered, lines_total, branches_covered, branches_total];
        let mut next = *sum;
        for (slot, value) in next.iter_mut().zip(added) {
            match slot.checked_add(value) {
                Some(total) => *slot = total,
                None => {
                    self.refuse(State::Inconsistent);
                    return;
                }
            }
        }
        *sum = next;
    }

    /// A count under a package did not read: the packages cannot be told to add up.
    pub(crate) fn unreadable(&mut self) {
        self.refuse(State::Inconsistent);
    }

    fn refuse(&mut self, state: State) {
        if self.refused.is_none() {
            self.refused = Some(state);
            self.sums.clear();
        }
    }

    pub(crate) fn finish(self, lines: Counts, branches: Option<Counts>) -> CoveragePackages {
        if let Some(state) = self.refused {
            return CoveragePackages::refused(state);
        }
        let mut packages = Vec::new();
        let mut total = [0_i64; 4];
        for (path, sum) in self.sums {
            for (slot, value) in total.iter_mut().zip(sum) {
                let Some(next) = slot.checked_add(value) else {
                    return CoveragePackages::refused(State::Inconsistent);
                };
                *slot = next;
            }
            if sum[1] == 0 && sum[3] == 0 {
                continue; // counts nothing: no scope gains or loses anything by it
            }
            if sum[0] > sum[1] || sum[2] > sum[3] {
                return CoveragePackages::refused(State::Inconsistent);
            }
            packages.push(Package {
                path,
                lines: Counts::unchecked(sum[0], sum[1]),
                branches: branches.map(|_| Counts::unchecked(sum[2], sum[3])),
            });
        }
        let lines_agree = total[0] == lines.covered && total[1] == lines.total;
        let branches_agree = branches.is_none_or(|b| b.covered == total[2] && b.total == total[3]);
        if !lines_agree || !branches_agree || packages.is_empty() {
            return CoveragePackages::refused(State::Inconsistent);
        }
        CoveragePackages {
            state: State::Kept,
            packages,
        }
    }
}

impl State {
    /// Why a report's packages were not kept, as a measurement's evidence words it.
    #[must_use]
    pub fn why(self) -> String {
        match self {
            Self::Kept => "its packages were kept".to_owned(),
            Self::TooMany => format!(
                "the report names more than {MAX_PACKAGES} packages, and the counts of none of them were kept"
            ),
            Self::PathRefused => format!(
                "a package path in the report is longer than {MAX_PATH} characters or carries a control character, and the counts of no package were kept"
            ),
            Self::Inconsistent => {
                "the report's per-package counts do not add up to its totals, and were not kept"
                    .to_owned()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_is_its_segments_joined_by_slashes() {
        assert_eq!(
            path(Some("org.example.service"), true),
            "org/example/service"
        );
        assert_eq!(
            path(Some("org/example/service/"), false),
            "org/example/service"
        );
        assert_eq!(path(Some("./src//app"), false), "src/app");
        assert_eq!(path(Some("v1.2/api"), false), "v1.2/api");
        assert_eq!(directory_of("main.ts"), "");
        assert_eq!(directory_of("src\\app\\x.ts"), "src/app");
    }

    #[test]
    fn the_reasons_are_said() {
        assert!(State::TooMany.why().contains("more than 10000 packages"));
        assert_eq!(State::PathRefused.wire_name(), "path_refused");
    }
}
