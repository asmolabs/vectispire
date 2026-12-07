//! Which languages a checked-out tree is written in — Java's `LanguageCensus`: enough to say whether a
//! plugin applies, and what the screens show of a project.
//!
//! **A third answer, so the census must never under-report.** A plugin whose languages are absent is not
//! run and reported *not applicable* — neither empty, which resolves its issues, nor absent, which is a
//! failure. A missed language would turn a plugin that should have run into that state, so a walk that
//! hits its bounds says so ([`Census::complete`] false) and every plugin then runs.
//!
//! Names only, never a file opened; links neither followed nor counted; bounded by entries and time.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::{Duration, Instant};
use vectispire_domain::rules::Language;

/// More than any real repository's source files; less than a tree built to exhaust the walk.
pub const MAX_ENTRIES: usize = 200_000;
pub const DEADLINE: Duration = Duration::from_secs(60);

/// Never looked into: a clone's metadata, and the dependency tree that outnumbers the code (its
/// `package.json` names JavaScript on its own).
const SKIPPED: [&str; 2] = [".git", "node_modules"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Census {
    pub found: BTreeSet<Language>,
    /// False when the walk stopped before the end of the tree: an absent language proves nothing.
    pub complete: bool,
}

impl Census {
    /// Whether a plugin declaring these languages should run. An incomplete census runs it: "not
    /// applicable" is a claim it cannot make.
    #[must_use]
    pub fn applies(&self, declared: &BTreeSet<Language>) -> bool {
        !self.complete
            || declared
                .iter()
                .any(|language| self.found.contains(language))
    }
}

/// The census of `root`, stopping early once every language in `wanted` has been seen.
#[must_use]
pub fn of(root: &Path, wanted: &BTreeSet<Language>) -> Census {
    of_bounded(root, wanted, MAX_ENTRIES, Instant::now() + DEADLINE)
}

/// [`of`] with its bounds given, for the tests that exhaust them.
#[must_use]
pub fn of_bounded(
    root: &Path,
    wanted: &BTreeSet<Language>,
    max_entries: usize,
    give_up_at: Instant,
) -> Census {
    if !std::fs::symlink_metadata(root).is_ok_and(|m| m.is_dir()) {
        // Nothing to count is not "no language": the caller decides what a missing tree means.
        return Census {
            found: BTreeSet::new(),
            complete: false,
        };
    }
    let mut walk = Walk {
        wanted,
        found: BTreeSet::new(),
        entries: 0,
        max_entries,
        give_up_at,
        complete: true,
    };
    // The root counts as an entry, as Java's first `preVisitDirectory` does.
    if walk.spend() == Flow::Continue {
        walk.directory(root);
    }
    Census {
        found: walk.found,
        complete: walk.complete,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Flow {
    Continue,
    Stop,
}

struct Walk<'a> {
    wanted: &'a BTreeSet<Language>,
    found: BTreeSet<Language>,
    entries: usize,
    max_entries: usize,
    give_up_at: Instant,
    complete: bool,
}

impl Walk<'_> {
    fn spend(&mut self) -> Flow {
        self.entries += 1;
        if self.entries > self.max_entries || Instant::now() > self.give_up_at {
            self.complete = false;
            return Flow::Stop;
        }
        Flow::Continue
    }

    fn directory(&mut self, directory: &Path) -> Flow {
        let Ok(entries) = std::fs::read_dir(directory) else {
            // An unreadable directory hides what is under it: no absence can be proven any more, and
            // the walk goes on for what it can see.
            self.complete = false;
            return Flow::Continue;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                self.complete = false;
                continue;
            };
            let Ok(kind) = entry.file_type() else {
                self.complete = false;
                continue;
            };
            if self.spend() == Flow::Stop {
                return Flow::Stop;
            }
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if kind.is_dir() {
                if SKIPPED.contains(&name.as_str()) {
                    continue;
                }
                if self.directory(&entry.path()) == Flow::Stop {
                    return Flow::Stop;
                }
                continue;
            }
            if kind.is_file() {
                self.found
                    .extend(Language::of_file_name(&entry.file_name().to_string_lossy()));
            }
            if !self.wanted.is_empty() && self.wanted.is_subset(&self.found) {
                // Everything anybody asked about is here: the rest of the tree changes no answer.
                return Flow::Stop;
            }
        }
        Flow::Continue
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanning::workspace::{private_directory, remove_tree};

    #[test]
    fn a_walk_cut_short_is_incomplete_and_runs_every_plugin() {
        let root = private_directory(&std::env::temp_dir(), "vectispire-census-").expect("root");
        std::fs::create_dir_all(root.join("src/node_modules")).expect("tree");
        std::fs::write(root.join("src/App.java"), "").expect("java");
        std::fs::write(root.join("src/node_modules/x.py"), "").expect("skipped");
        std::fs::write(root.join("build.gradle.kts"), "").expect("gradle");
        let census = of(&root, &BTreeSet::new());
        assert!(census.complete);
        assert_eq!(
            census.found,
            BTreeSet::from([Language::Java, Language::Kotlin])
        );
        assert!(!census.applies(&BTreeSet::from([Language::Python])));
        let cut = of_bounded(&root, &BTreeSet::new(), 2, Instant::now() + DEADLINE);
        assert!(!cut.complete);
        assert!(cut.applies(&BTreeSet::from([Language::Python])));
        remove_tree(&root);
    }
}
