//! Which of the tracked branches — `main`, `master` and `develop` unless an installation names others — each
//! discovered repository has (decision 0037 §3–5): Java's `BranchPresence` and `TrackedBranches`. The selection
//! filters on them, and an import naming branches creates one target per branch a repository has.
//!
//! **Unknown is not absent** (decision 0007). A branch is present when it is the default branch the forge names —
//! no request asks that — or when the reading found it; absent only when the reading asked the forge about it and
//! was told it does not exist. Everything else is unknown: a repository whose branches were never read, one where
//! a request of the reading went unanswered or was refused, and a name the reading did not ask — an installation
//! that tracks `trunk` since its last discovery knows nothing yet of `trunk`. An import never creates a target on
//! a branch nobody saw.

use std::collections::BTreeSet;
use vectispire_kernel::instant::Instant;

/// The most names an installation tracks: each costs up to one request per repository per discovery.
pub const MAX_TRACKED: usize = 10;
/// A branch name's width, as `t_repository.branch` holds it.
pub const NAME_LENGTH: usize = 255;
pub use vectispire_contracts::forges::branches::DEFAULT_WORD;
/// What an installation tracks when it names nothing.
pub const DEFAULT_TRACKED: [&str; 3] = ["main", "master", "develop"];

/// What a reading says of one name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Present,
    Absent,
    Unknown,
}

/// Which tracked branches one repository has, as far as a discovery read them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BranchPresence {
    /// The default branch the forge names; `None` for an empty repository.
    pub default_branch: Option<String>,
    /// The tracked names the reading asked about; `None` when the branches were never read.
    pub asked: Option<BTreeSet<String>>,
    /// The tracked names it found; `None` when the forge did not answer for every one of them.
    pub present: Option<BTreeSet<String>>,
}

impl BranchPresence {
    /// A snapshot row's columns, as [`encode`] wrote them.
    #[must_use]
    pub fn stored(
        default_branch: Option<&str>,
        asked: Option<&str>,
        present: Option<&str>,
    ) -> Self {
        Self {
            default_branch: default_branch.map(str::to_owned),
            asked: decode(asked),
            present: decode(present),
        }
    }

    #[must_use]
    pub fn of(&self, name: &str) -> Answer {
        if self.default_branch.as_deref() == Some(name) {
            return Answer::Present;
        }
        match (&self.asked, &self.present) {
            (Some(asked), Some(present)) if asked.contains(name) => {
                if present.contains(name) {
                    Answer::Present
                } else {
                    Answer::Absent
                }
            }
            _ => Answer::Unknown,
        }
    }
}

/// Names as a column holds them: sorted, distinct, comma-separated — the empty text for none, which is an
/// answer; `None` stays `None`, which is not.
#[must_use]
pub fn encode<S: AsRef<str>>(names: Option<&[S]>) -> Option<String> {
    names.map(|names| {
        names
            .iter()
            .map(AsRef::as_ref)
            .collect::<BTreeSet<&str>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(",")
    })
}

/// [`encode`]'s inverse.
#[must_use]
pub fn decode(stored: Option<&str>) -> Option<BTreeSet<String>> {
    stored.map(|stored| {
        stored
            .split(',')
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect()
    })
}

/// Why a value cannot be a tracked branch name, or `None` when it can: empty, longer than a target's branch
/// column, holding whitespace, a control character or a comma (the column's separator), or the word that names
/// the default branch.
#[must_use]
pub fn refusal(name: &str) -> Option<String> {
    if name.is_empty() {
        return Some("a tracked branch name is empty".to_owned());
    }
    if name.encode_utf16().count() > NAME_LENGTH {
        return Some(format!(
            "a tracked branch name is longer than {NAME_LENGTH} characters"
        ));
    }
    if name
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == ',')
    {
        return Some(
            "a tracked branch name holds whitespace, a control character or a comma".to_owned(),
        );
    }
    if name == DEFAULT_WORD {
        return Some(format!(
            "\"{DEFAULT_WORD}\" names the default branch, whatever it is called, and cannot be tracked"
        ));
    }
    None
}

/// The branch names a discovery asks every repository about, in the configured order
/// (`VECTISPIRE_FORGES_DISCOVERY_TRACKED_BRANCHES`, Java's `vectispire.forges.discovery.tracked-branches`).
///
/// **A short list, checked at start**: each name costs up to one request per repository a discovery asks, so ten
/// at most; a name that could not be a branch an import names stops the start rather than being skipped — a
/// configuration silently narrowed reads as "no repository has trunk".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedBranches(Vec<String>);

impl Default for TrackedBranches {
    fn default() -> Self {
        Self(DEFAULT_TRACKED.iter().map(|n| (*n).to_owned()).collect())
    }
}

/// Why a tracked-branches configuration is invalid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TrackedBranchesError {
    #[error("{0}.")]
    InvalidBranch(String),
    #[error("names {count} branches; at most {max}, each costing a request per repository.")]
    TooMany { count: usize, max: usize },
}

impl TrackedBranches {
    /// The names a setting lists, comma-separated. **Unset is the default list; set and blank — empty or
    /// spaces only — is no name at all**, which tracks no branch: a discovery asks the forge about none, only the
    /// default branch it names is known, and a filter or an import naming any branch but `default` is refused.
    /// Java's did the same: Spring binds an empty or blank property to an empty list (`@Value`'s default applies
    /// only to a property that is missing), and its reading returned before the first request.
    ///
    /// # Errors
    /// The refusal naming what the setting cannot hold.
    pub fn parse(raw: Option<&str>) -> Result<Self, TrackedBranchesError> {
        let Some(raw) = raw else {
            return Ok(Self::default());
        };
        let mut names: Vec<String> = Vec::new();
        if !raw.trim().is_empty() {
            for value in raw.split(',') {
                let name = value.trim();
                if let Some(refusal) = refusal(name) {
                    return Err(TrackedBranchesError::InvalidBranch(refusal));
                }
                if !names.iter().any(|n| n == name) {
                    names.push(name.to_owned());
                }
            }
        }
        if names.len() > MAX_TRACKED {
            return Err(TrackedBranchesError::TooMany {
                count: names.len(),
                max: MAX_TRACKED,
            });
        }
        Ok(Self(names))
    }

    #[must_use]
    pub fn names(&self) -> &[String] {
        &self.0
    }

    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.0.iter().any(|n| n == name)
    }

    /// The names for a sentence: comma-separated, or the words that say there are none.
    #[must_use]
    pub fn listed(&self) -> String {
        if self.0.is_empty() {
            "none, the installation tracking no branch".to_owned()
        } else {
            self.0.join(", ")
        }
    }

    /// The names as a snapshot row records what its reading asked ([`encode`]).
    #[must_use]
    pub fn asked(&self) -> String {
        encode(Some(&self.0)).unwrap_or_default()
    }
}

/// What the snapshot knew of a repository's branches before this run listed it again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LastReading<'a> {
    pub asked: Option<&'a str>,
    pub activity: Option<Instant>,
    pub default_branch: Option<&'a str>,
}

/// Whether a repository's tracked branches are worth reading again: never read under the names tracked now,
/// active since — a branch is created by a push — or given another default branch, which the reading counts
/// without a request. A repository whose activity the forge does not state is asked every run: there is no
/// other sign that a branch appeared.
#[must_use]
pub fn stale(
    last: &LastReading<'_>,
    asked_now: &str,
    activity: Option<Instant>,
    default_branch: Option<&str>,
) -> bool {
    last.asked != Some(asked_now)
        || activity.is_none()
        || last.activity != activity
        || last.default_branch != default_branch
}

/// A repository whose tracked branches are to be read: its id, the path GitHub addresses it by, its default
/// branch, and the activity the reading is recorded at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchQuestion {
    pub forge_id: String,
    pub full_path: String,
    pub default_branch: Option<String>,
    pub activity: Option<Instant>,
}

/// The sentence a discovery's detail carries when the reading of branches stopped with `left` repositories
/// unread, which keep what they had and are asked at the next run.
#[must_use]
pub fn left_sentence(left: usize, why: &str) -> String {
    format!(
        "The tracked branches of {left} {} were not read ({why}); the next discovery asks them.",
        if left == 1 {
            "repository"
        } else {
            "repositories"
        }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn presence(
        default: Option<&str>,
        asked: Option<&str>,
        present: Option<&str>,
    ) -> BranchPresence {
        BranchPresence::stored(default, asked, present)
    }

    #[test]
    fn unknown_is_never_absent() {
        let read = presence(Some("main"), Some("develop,main,master"), Some("develop"));
        assert_eq!(
            read.of("main"),
            Answer::Present,
            "the default needs no reading"
        );
        assert_eq!(read.of("develop"), Answer::Present);
        assert_eq!(read.of("master"), Answer::Absent);
        assert_eq!(read.of("trunk"), Answer::Unknown, "a name never asked");
        let unanswered = presence(Some("main"), Some("develop,main,master"), None);
        assert_eq!(unanswered.of("develop"), Answer::Unknown);
        assert_eq!(unanswered.of("main"), Answer::Present);
        let never = presence(Some("main"), None, None);
        assert_eq!(never.of("develop"), Answer::Unknown);
        let empty = presence(None, Some("main"), Some(""));
        assert_eq!(
            empty.of("main"),
            Answer::Absent,
            "the empty text is an answer"
        );
    }

    #[test]
    fn a_column_is_sorted_distinct_and_none_stays_none() {
        assert_eq!(
            encode(Some(&["master", "develop", "master"])),
            Some("develop,master".to_owned())
        );
        assert_eq!(encode::<&str>(Some(&[])), Some(String::new()));
        assert_eq!(encode::<&str>(None), None);
        assert_eq!(decode(Some("")), Some(BTreeSet::new()));
        assert_eq!(decode(None), None);
        assert_eq!(
            decode(Some("develop,master")),
            Some(["develop".to_owned(), "master".to_owned()].into())
        );
    }

    #[test]
    fn a_setting_is_checked_whole() {
        assert_eq!(
            TrackedBranches::parse(None).expect("default").names(),
            ["main", "master", "develop"]
        );
        assert_eq!(
            TrackedBranches::parse(Some(" trunk , release ,trunk"))
                .expect("two")
                .names(),
            ["trunk", "release"]
        );
        // Set and blank tracks nothing — not the default list, which only an unset setting gives.
        for blank in ["", "   "] {
            let none = TrackedBranches::parse(Some(blank)).expect("none");
            assert!(none.names().is_empty(), "{blank:?}");
            assert_eq!(none.asked(), "");
            assert_eq!(none.listed(), "none, the installation tracking no branch");
        }
        assert_eq!(TrackedBranches::default().listed(), "main, master, develop");
        assert!(
            TrackedBranches::parse(Some("main,,develop")).is_err(),
            "an empty name"
        );
        assert!(TrackedBranches::parse(Some("default")).is_err());
        assert!(TrackedBranches::parse(Some("a b")).is_err());
        let eleven = (0..11)
            .map(|i| format!("b{i}"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(TrackedBranches::parse(Some(&eleven)).is_err());
        let ten = (0..10)
            .map(|i| format!("b{i}"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            TrackedBranches::parse(Some(&ten))
                .expect("ten")
                .names()
                .len(),
            10
        );
        assert!(refusal(&"x".repeat(NAME_LENGTH)).is_none());
        assert!(refusal(&"x".repeat(NAME_LENGTH + 1)).is_some());
        assert!(refusal("a\u{7}").is_some());
        assert_eq!(TrackedBranches::default().asked(), "develop,main,master");
    }

    #[test]
    fn a_repository_is_asked_again_only_when_something_says_a_branch_may_have_moved() {
        let at = Instant::utc(2026, 5, 1, 0, 0, 0);
        let later = Instant::utc(2026, 5, 2, 0, 0, 0);
        let last = LastReading {
            asked: Some("develop,main,master"),
            activity: at,
            default_branch: Some("main"),
        };
        assert!(!stale(&last, "develop,main,master", at, Some("main")));
        assert!(
            stale(&last, "develop,main,master", later, Some("main")),
            "active since"
        );
        assert!(
            stale(&last, "develop,main,master", None, Some("main")),
            "no activity stated"
        );
        assert!(
            stale(&last, "main,trunk", at, Some("main")),
            "other names tracked"
        );
        assert!(
            stale(&last, "develop,main,master", at, Some("trunk")),
            "another default"
        );
        let never = LastReading {
            asked: None,
            activity: at,
            default_branch: Some("main"),
        };
        assert!(stale(&never, "develop,main,master", at, Some("main")));
    }

    #[test]
    fn the_sentence_counts_what_is_left() {
        assert_eq!(
            left_sentence(1, "the run's time bound"),
            "The tracked branches of 1 repository were not read (the run's time bound); the next discovery asks them."
        );
        assert!(left_sentence(2, "x").contains("2 repositories were"));
    }
}
