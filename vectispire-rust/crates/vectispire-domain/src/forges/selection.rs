//! Choosing which of a discovery's repositories to import, seeing what the import would do, and planning it
//! (decision 0037 §4–5) — Java's `SelectionFilter`, `ImportMapping`, `ImportSkip`, `ForgeSelectionService`,
//! `ImportPlanner` and the wire types of `ForgeImports`.
//!
//! **The selection is a set of forge ids** the screen holds and sends with each gesture: what is imported is
//! what was ticked, never what a filter matches at import time. **One planner for the preview and the
//! import**: the preview shows the plan and writes nothing; the import plans again inside its transaction and
//! applies that plan, so whatever became a target in between is skipped and replaying an import creates
//! nothing. **"Already present" is the repository form's rule**: the identity of the repository's HTTPS or SSH
//! clone URL equals an existing target's, whatever its branch and sub-path.
//!
//! **Unknown is never judged — either way**: a filter that hides keeps a repository it cannot judge, one that
//! requires leaves it out, and either way the repository is counted against that filter as unjudged.

use super::ForgeKind;
use super::FormRefusal;
use super::branches::{self, Answer, BranchPresence, DEFAULT_WORD, MAX_TRACKED, TrackedBranches};
use super::discovery::{FORGE_ID_LENGTH, ForgeRepositoryView, LANGUAGE_LENGTH, PATH_LENGTH};
use crate::paging::ListWindow;
use crate::repository_url;
use crate::target_admin::{CredentialChoices, NewUrl, RepositoryRequest, RepositorySettings};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use uuid::Uuid;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::text::java_trim;
use vectispire_kernel::wire_enum;

/// The most repositories one import creates, in one transaction; a larger selection is several.
pub const MAX_IMPORT: usize = 1_000;
/// The most forge ids a selection carries: a discovery's own bound.
pub const MAX_SELECTION: usize = 20_000;
const DEFAULT_SPACING_SECONDS: i64 = 60;
const MIN_SPACING_SECONDS: i32 = 10;
const MAX_SPACING_SECONDS: i32 = 600;
/// `t_repository.name`'s width: a full path longer than it leaves the name to the URL.
const TARGET_NAME_LENGTH: usize = 255;
/// `t_solution.name` and `t_project.name`.
pub const PLACE_NAME_LENGTH: usize = 100;
const MAX_RULES: usize = 5_000;
/// Ten years: past that the filter hides nothing a forge still holds.
const MAX_INACTIVE_DAYS: i32 = 3_650;

fn refused<T>(sentence: impl Into<String>) -> Result<T, FormRefusal> {
    Err(FormRefusal(sentence.into()))
}

/// `BoundedText.optional`: trimmed, blank as absent, within the column.
fn optional(raw: Option<&str>, max: usize, what: &str) -> Result<Option<String>, FormRefusal> {
    let trimmed = java_trim(raw.unwrap_or_default());
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.encode_utf16().count() > max {
        return refused(format!("{what} is longer than {max} characters."));
    }
    Ok(Some(trimmed.to_owned()))
}

fn without_slashes(value: &str) -> String {
    value.trim().trim_matches('/').to_owned()
}

// ------------------------------------------------------------------------------------------ the filters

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

wire_enum! {
    /// The filters that may meet a value the forge did not give.
    pub enum Judged {
        Archived => "archived",
        Fork => "fork",
        Activity => "activity",
        Language => "language",
        Visibility => "visibility",
        Branch => "branch",
    }
}

/// The selection table's filters as a request spells them; blank is each one's default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SelectionFilters {
    #[serde(default)]
    pub archived: Option<String>,
    #[serde(default)]
    pub forks: Option<String>,
    #[serde(default)]
    pub inactive_days: Option<i32>,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub visibility: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub personal: Option<String>,
    #[serde(default)]
    pub present: Option<String>,
    /// Tracked branch names: only repositories having any one of them — not all: "has master or develop" is the
    /// question a person importing both asks. A repository whose branches the forge did not say is left out and
    /// counted unjudged, unless one of the names is its default branch, which needs no reading.
    #[serde(default)]
    pub branches: Option<Vec<String>>,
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

// ------------------------------------------------------------------------------------------ the mapping

/// Where one repository goes: both `None` for no project, both set otherwise.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Placement {
    pub solution: Option<String>,
    pub project: Option<String>,
}

impl Placement {
    #[must_use]
    pub const fn filed(&self) -> bool {
        self.project.is_some()
    }

    /// The proposal for a repository, before any rule (answer 3): GitLab's top-level group is the solution
    /// and the parent group below it the project; GitHub's organisation is the solution and each repository
    /// its own project; a personal namespace neither.
    #[must_use]
    pub fn proposed(kind: ForgeKind, namespace_path: &str, name: &str, personal: bool) -> Self {
        let namespace = without_slashes(namespace_path);
        if personal || namespace.is_empty() {
            return Self::default();
        }
        match kind {
            ForgeKind::Gitlab => match namespace.split_once('/') {
                None => Self {
                    solution: Some(namespace.clone()),
                    project: Some(namespace),
                },
                Some((top, rest)) => Self {
                    solution: Some(top.to_owned()),
                    project: Some(rest.to_owned()),
                },
            },
            ForgeKind::Github => Self {
                solution: Some(namespace),
                project: Some(name.to_owned()),
            },
        }
    }
}

/// A change to the proposed mapping, per namespace (and below) or per repository.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MappingRule {
    #[serde(default)]
    pub namespace_path: Option<String>,
    #[serde(default)]
    pub forge_id: Option<String>,
    #[serde(default)]
    pub solution: Option<String>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub no_project: Option<bool>,
}

/// The rules, validated: each names a namespace or a repository, changes something, and is the only one
/// for what it names. The most specific word on each field wins.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportMapping(Vec<MappingRule>);

fn place_name(raw: &str, what: &str) -> Result<String, FormRefusal> {
    let name = java_trim(raw);
    if name.is_empty() {
        return refused(format!("{what} is required."));
    }
    if name.encode_utf16().count() > PLACE_NAME_LENGTH {
        return refused(format!(
            "{what} is longer than {PLACE_NAME_LENGTH} characters."
        ));
    }
    Ok(name.to_owned())
}

impl ImportMapping {
    /// # Errors
    /// [`FormRefusal`] in Java's words.
    pub fn of(raw: Option<&[MappingRule]>) -> Result<Self, FormRefusal> {
        let Some(raw) = raw.filter(|r| !r.is_empty()) else {
            return Ok(Self::default());
        };
        if raw.len() > MAX_RULES {
            return refused(format!("At most {MAX_RULES} mapping rules per import."));
        }
        let mut rules = Vec::new();
        let mut named = HashSet::new();
        for rule in raw {
            let namespace = rule
                .namespace_path
                .as_deref()
                .map(java_trim)
                .filter(|n| !n.is_empty());
            let forge_id = rule
                .forge_id
                .as_deref()
                .map(java_trim)
                .filter(|n| !n.is_empty());
            let (namespace, forge_id) = match (namespace, forge_id) {
                (Some(namespace), None) => {
                    let namespace = without_slashes(namespace);
                    if namespace.encode_utf16().count() > PATH_LENGTH {
                        return refused(format!(
                            "A mapping rule's namespacePath is longer than {PATH_LENGTH} characters."
                        ));
                    }
                    (Some(namespace), None)
                }
                (None, Some(forge_id)) => {
                    if forge_id.encode_utf16().count() > FORGE_ID_LENGTH {
                        return refused(format!(
                            "A mapping rule's forgeId is longer than {FORGE_ID_LENGTH} characters."
                        ));
                    }
                    (None, Some(forge_id.to_owned()))
                }
                _ => {
                    return refused(
                        "A mapping rule names a namespacePath or a forgeId, not both and not neither.",
                    );
                }
            };
            let no_project = rule.no_project == Some(true);
            let solution = rule
                .solution
                .as_deref()
                .map(|s| place_name(s, "A solution name"))
                .transpose()?;
            let project = rule
                .project
                .as_deref()
                .map(|p| place_name(p, "A project name"))
                .transpose()?;
            let what = namespace.as_ref().map_or_else(
                || format!("repository {}", forge_id.as_deref().unwrap_or_default()),
                |n| format!("namespace {n}"),
            );
            if no_project && (solution.is_some() || project.is_some()) {
                return refused(format!(
                    "The rule for {what} files into no project and names one: choose."
                ));
            }
            if !no_project && solution.is_none() && project.is_none() {
                return refused(format!(
                    "The rule for {what} changes nothing: name a solution, a project, or no project."
                ));
            }
            let key = namespace.as_ref().map_or_else(
                || format!("r:{}", forge_id.as_deref().unwrap_or_default()),
                |n| format!("n:{}", n.to_lowercase()),
            );
            if !named.insert(key) {
                return refused(format!("Two mapping rules name {what}."));
            }
            rules.push(MappingRule {
                namespace_path: namespace,
                forge_id,
                solution,
                project,
                no_project: Some(no_project),
            });
        }
        Ok(Self(rules))
    }

    /// Where the repository goes once the rules are applied, from the shallowest namespace to the deepest
    /// and then the repository's own; or why it cannot be filed so.
    #[must_use]
    pub fn place(
        &self,
        kind: ForgeKind,
        forge_id: &str,
        namespace_path: &str,
        name: &str,
        personal: bool,
    ) -> (Placement, Option<String>) {
        let mut placed = Placement::proposed(kind, namespace_path, name, personal);
        let namespace = without_slashes(namespace_path).to_lowercase();
        let mut covering: Vec<&MappingRule> = self
            .0
            .iter()
            .filter(|rule| {
                rule.namespace_path.as_deref().is_some_and(|ns| {
                    let ns = ns.to_lowercase();
                    namespace == ns || namespace.starts_with(&format!("{ns}/"))
                })
            })
            .collect();
        covering.sort_by_key(|rule| {
            rule.namespace_path
                .as_deref()
                .map_or(0, |ns| ns.encode_utf16().count())
        });
        let own = self
            .0
            .iter()
            .find(|rule| rule.forge_id.as_deref() == Some(forge_id));
        for rule in covering.into_iter().chain(own) {
            placed = if rule.no_project == Some(true) {
                Placement::default()
            } else {
                Placement {
                    solution: rule.solution.clone().or(placed.solution),
                    project: rule.project.clone().or(placed.project),
                }
            };
        }
        let refusal = match (&placed.solution, &placed.project) {
            (None, Some(project)) => Some(format!(
                "A project belongs to a solution: name the solution of project \"{project}\"."
            )),
            (Some(solution), None) => Some(format!(
                "A repository is filed into a project of solution \"{solution}\": name the project, or choose no project."
            )),
            (Some(solution), Some(project)) => {
                if solution.encode_utf16().count() > PLACE_NAME_LENGTH {
                    Some(format!(
                        "The solution name is longer than {PLACE_NAME_LENGTH} characters."
                    ))
                } else if project.encode_utf16().count() > PLACE_NAME_LENGTH {
                    Some(format!(
                        "The project name is longer than {PLACE_NAME_LENGTH} characters."
                    ))
                } else {
                    None
                }
            }
            (None, None) => None,
        };
        (placed, refusal)
    }
}

wire_enum! {
    /// Why a discovered repository is not offered, or not imported, as a new target.
    pub enum ImportSkip {
        AlreadyImported => "already_imported",
        AlreadyPresent => "already_present",
        NoDefaultBranch => "no_default_branch",
        NoCloneUrl => "no_clone_url",
        DuplicateInSelection => "duplicate_in_selection",
        /// An import asked for a tracked branch the discovery read as absent from this repository: no target on a
        /// branch nobody saw.
        BranchAbsent => "branch_absent",
        /// An import asked for a tracked branch the forge did not say whether this repository has — a token that
        /// may not read its branches, an error, a discovery that has not asked yet. Unknown is neither absent nor
        /// present: no target is created on it until a discovery has seen it.
        BranchUnknown => "branch_unknown",
    }
}

// --------------------------------------------------------------------------------------------- the rows

/// One repository of the discovery as the selection judges it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub repository: ForgeRepositoryView,
    /// The targets filing it by identity, sorted.
    pub present_as: Vec<i64>,
    /// The target an earlier import from this connection made of it — the first, when it made one per branch.
    pub imported_as: Option<i64>,
    /// Every target the imports from this connection made of it, sorted.
    pub imported_targets: Vec<i64>,
    pub not_selectable: Option<ImportSkip>,
    pub proposed: Placement,
}

impl Row {
    /// Which tracked branches the repository has, as its discovery read them.
    #[must_use]
    pub fn branches(&self) -> BranchPresence {
        let r = &self.repository;
        BranchPresence {
            default_branch: r.default_branch.clone(),
            asked: branches::decode(r.branches_asked.as_deref()),
            present: r
                .tracked_branches
                .as_ref()
                .map(|names| names.iter().cloned().collect()),
        }
    }
}

/// The identities of the forge's two clone URLs — matched through both, the SSH host may differ.
#[must_use]
pub fn identities_of(repository: &ForgeRepositoryView) -> Vec<String> {
    let mut identities = Vec::with_capacity(2);
    for url in [&repository.http_url, &repository.ssh_url]
        .into_iter()
        .flatten()
    {
        if let Some(identity) = repository_url::identity(url)
            && !identities.contains(&identity)
        {
            identities.push(identity);
        }
    }
    identities
}

/// Every repository the discovery listed, by full path (case aside) then forge id.
#[must_use]
pub fn rows(
    kind: ForgeKind,
    listed: Vec<ForgeRepositoryView>,
    imported: &HashMap<String, Vec<i64>>,
    present: &HashMap<String, Vec<i64>>,
) -> Vec<Row> {
    let mut rows: Vec<Row> = listed
        .into_iter()
        .map(|repository| {
            let present_as: Vec<i64> = identities_of(&repository)
                .iter()
                .flat_map(|identity| present.get(identity).cloned().unwrap_or_default())
                .collect::<BTreeSet<i64>>()
                .into_iter()
                .collect();
            let imported_targets: Vec<i64> = imported
                .get(&repository.forge_id)
                .map(|ids| {
                    ids.iter()
                        .copied()
                        .collect::<BTreeSet<i64>>()
                        .into_iter()
                        .collect()
                })
                .unwrap_or_default();
            let imported_as = imported_targets.first().copied();
            let not_selectable = if imported_as.is_some() {
                Some(ImportSkip::AlreadyImported)
            } else if !present_as.is_empty() {
                Some(ImportSkip::AlreadyPresent)
            } else if repository.default_branch.is_none() {
                Some(ImportSkip::NoDefaultBranch)
            } else if repository.http_url.is_none() && repository.ssh_url.is_none() {
                Some(ImportSkip::NoCloneUrl)
            } else {
                None
            };
            let proposed = Placement::proposed(
                kind,
                &repository.namespace_path,
                &repository.name,
                repository.personal,
            );
            Row {
                repository,
                present_as,
                imported_as,
                imported_targets,
                not_selectable,
                proposed,
            }
        })
        .collect();
    rows.sort_by(|a, b| {
        a.repository
            .full_path
            .to_lowercase()
            .cmp(&b.repository.full_path.to_lowercase())
            .then_with(|| a.repository.forge_id.cmp(&b.repository.forge_id))
    });
    rows
}

/// One repository as the selection table shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeCandidate {
    pub repository: ForgeRepositoryView,
    pub present_as: Vec<i64>,
    /// The first target an import from this connection made of it.
    pub imported_as: Option<i64>,
    /// Every target the imports from this connection made of it, one per branch imported.
    pub imported_targets: Vec<i64>,
    pub selectable: bool,
    pub not_selectable: Option<ImportSkip>,
    /// Proposed ticked: selectable, kept by the default filters, not in a personal namespace.
    pub offered: bool,
    pub proposed_solution: Option<String>,
    pub proposed_project: Option<String>,
}

/// One page of the table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeCandidatePage {
    pub discovery_id: i64,
    pub items: Vec<ForgeCandidate>,
    pub total: usize,
    pub limit: u32,
    pub offset: u32,
    pub listed: usize,
    pub unjudged: BTreeMap<Judged, usize>,
    /// The branch names discoveries read on this installation, which the branch filter and an import's
    /// `branches` may name.
    pub tracked_branches: Vec<String>,
}

/// The table's page.
#[must_use]
pub fn candidates(
    discovery_id: i64,
    rows: &[Row],
    filter: &SelectionFilter,
    tracked: &TrackedBranches,
    window: ListWindow,
    now: Instant,
) -> ForgeCandidatePage {
    let mut unjudged: BTreeMap<Judged, usize> = BTreeMap::new();
    let mut matching = Vec::new();
    for row in rows {
        let (matches, judged) = filter.judge(row, now);
        for filter in judged {
            *unjudged.entry(filter).or_default() += 1;
        }
        if matches {
            let offered = row.not_selectable.is_none()
                && !row.repository.personal
                && SelectionFilter::DEFAULT.judge(row, now).0;
            matching.push(ForgeCandidate {
                repository: row.repository.clone(),
                present_as: row.present_as.clone(),
                imported_as: row.imported_as,
                imported_targets: row.imported_targets.clone(),
                selectable: row.not_selectable.is_none(),
                not_selectable: row.not_selectable,
                offered,
                proposed_solution: row.proposed.solution.clone(),
                proposed_project: row.proposed.project.clone(),
            });
        }
    }
    ForgeCandidatePage {
        discovery_id,
        total: matching.len(),
        items: window.cut(&matching),
        limit: window.limit(),
        offset: window.offset(),
        listed: rows.len(),
        unjudged,
        tracked_branches: tracked.names().to_vec(),
    }
}

wire_enum! {
    /// A selection's operations.
    pub enum Operation {
        Proposed => "proposed",
        All => "all",
        None => "none",
        Invert => "invert",
        Add => "add",
        Remove => "remove",
    }
}

/// A change to the selection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SelectionChange {
    #[serde(default)]
    pub filters: Option<SelectionFilters>,
    #[serde(default)]
    pub selected: Option<Vec<String>>,
    #[serde(default)]
    pub operation: Option<String>,
    #[serde(default)]
    pub forge_ids: Option<Vec<String>>,
}

/// The selection after a change, in the table's order; `dropped` the ids that may not stay ticked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeSelection {
    pub discovery_id: i64,
    pub selected: Vec<String>,
    pub count: usize,
    pub dropped: Vec<String>,
}

/// The forge ids of a request: distinct, in the order given, at most `max`.
///
/// # Errors
/// [`FormRefusal`].
pub fn forge_ids(
    raw: Option<&[String]>,
    max: usize,
    what: &str,
) -> Result<Vec<String>, FormRefusal> {
    let mut ids: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for id in raw.unwrap_or_default() {
        let id = java_trim(id);
        if id.is_empty() {
            return refused("A forge id is empty.");
        }
        if id.encode_utf16().count() > FORGE_ID_LENGTH {
            return refused(format!(
                "A forge id is longer than {FORGE_ID_LENGTH} characters."
            ));
        }
        if seen.insert(id.to_owned()) {
            ids.push(id.to_owned());
        }
    }
    if ids.len() > max {
        return refused(format!(
            "{what} takes at most {} repositories; this one names {}. Import a larger selection in several parts.",
            thousands(max),
            thousands(ids.len())
        ));
    }
    Ok(ids)
}

fn thousands(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// The selection after one operation, over what the filters match. Only a selectable repository stays.
///
/// # Errors
/// [`FormRefusal`].
pub fn select(
    discovery_id: i64,
    rows: &[Row],
    change: &SelectionChange,
    tracked: &TrackedBranches,
    now: Instant,
) -> Result<ForgeSelection, FormRefusal> {
    let operation = change.operation.as_deref().unwrap_or_default();
    let operation =
        Operation::from_wire(&java_trim(operation).to_lowercase()).ok_or_else(|| {
            FormRefusal(format!(
                "\"{}\" is not a selection operation: proposed, all, none, invert, add or remove.",
                java_trim(operation).chars().take(40).collect::<String>()
            ))
        })?;
    let filter = SelectionFilter::parse(&change.filters.clone().unwrap_or_default(), tracked)?;
    let selected = forge_ids(change.selected.as_deref(), MAX_SELECTION, "A selection")?;
    let named = forge_ids(change.forge_ids.as_deref(), MAX_SELECTION, "A selection")?;
    let names = matches!(operation, Operation::Add | Operation::Remove);
    if names == named.is_empty() {
        return refused(if names {
            format!("Name the forge ids to {}.", operation.wire_name())
        } else {
            format!(
                "forgeIds is for add and remove; {} applies to what the filters match.",
                operation.wire_name()
            )
        });
    }
    let named: HashSet<&String> = named.iter().collect();
    let mut result: Vec<String> = if operation == Operation::Proposed {
        Vec::new()
    } else {
        selected.clone()
    };
    let mut set: HashSet<String> = result.iter().cloned().collect();
    for row in rows {
        let id = &row.repository.forge_id;
        let matches = filter.judge(row, now).0;
        let (add, remove) = match operation {
            Operation::Proposed => (matches && !row.repository.personal, false),
            Operation::All => (matches, false),
            Operation::None => (false, matches),
            Operation::Invert => (matches && !set.contains(id), matches && set.contains(id)),
            Operation::Add => (named.contains(id), false),
            Operation::Remove => (false, named.contains(id)),
        };
        if add && set.insert(id.clone()) {
            result.push(id.clone());
        } else if remove && set.remove(id) {
            result.retain(|kept| kept != id);
        }
    }
    let selectable: HashSet<&String> = rows
        .iter()
        .filter(|row| row.not_selectable.is_none())
        .map(|row| &row.repository.forge_id)
        .collect();
    let ordered: Vec<String> = rows
        .iter()
        .filter(|row| row.not_selectable.is_none() && set.contains(&row.repository.forge_id))
        .map(|row| row.repository.forge_id.clone())
        .collect();
    let mut asked = selected;
    if operation == Operation::Add {
        for id in &named {
            if !asked.contains(id) {
                asked.push((*id).clone());
            }
        }
    }
    let dropped = asked
        .into_iter()
        .filter(|id| {
            !selectable.contains(id) && !(operation == Operation::Remove && named.contains(id))
        })
        .collect();
    Ok(ForgeSelection {
        discovery_id,
        count: ordered.len(),
        selected: ordered,
        dropped,
    })
}

// ------------------------------------------------------------------------------------------- the plan

/// The credential for the repositories cloned from one host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialChoice {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub ssh_key_id: Option<String>,
    #[serde(default)]
    pub https_token_id: Option<String>,
}

/// What a preview and an import are given — the same body for both.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportRequest {
    #[serde(default)]
    pub discovery_id: Option<i64>,
    #[serde(default)]
    pub forge_ids: Option<Vec<String>>,
    #[serde(default)]
    pub mapping: Option<Vec<MappingRule>>,
    #[serde(default)]
    pub credentials: Option<Vec<CredentialChoice>>,
    #[serde(default)]
    pub first_scan: Option<bool>,
    #[serde(default)]
    pub spacing_seconds: Option<i32>,
    #[serde(default)]
    pub required_agent_label: Option<String>,
    /// The branches to import of each repository, one target per branch: `default` for its default branch
    /// whatever it is called, or a tracked name; one it does not have is skipped `branch_absent`, one the forge
    /// did not say `branch_unknown`. Absent or empty: one target on the default branch, the repository judged
    /// whole, as before branches could be named.
    #[serde(default)]
    pub branches: Option<Vec<String>>,
    /// The rescan schedule of every target the import creates: `daily`, `weekly` or `monthly` (thirty
    /// days), an interval of its own; `default`, as absent, the installation's default. Any other word is 400.
    #[serde(default)]
    pub schedule: Option<String>,
}

wire_enum! {
    /// The rescan schedule an import gives every target it creates (decision 0037 §5): the installation's
    /// default, or one interval of their own.
    ///
    /// **Intervals, not cron expressions.** An interval counts from each target's own last round, so a
    /// thousand targets imported in one gesture keep the slots the import gives them; one expression for
    /// all of them would start a thousand clones of one forge in the same minute, every day.
    ///
    /// **Monthly is thirty days**, not a calendar month: an interval is a number of minutes on the
    /// target's row, which is what the repository form stores too.
    pub enum ImportSchedule {
        /// No interval of the target's own: the installation's default, at the target's slot within it.
        Default => "default",
        Daily => "daily",
        Weekly => "weekly",
        Monthly => "monthly",
    }
}

impl ImportSchedule {
    /// The interval written on each new target, in minutes; `None` for [`Self::Default`].
    #[must_use]
    pub const fn interval_minutes(self) -> Option<i32> {
        match self {
            Self::Default => None,
            Self::Daily => Some(1_440),
            Self::Weekly => Some(10_080),
            Self::Monthly => Some(43_200),
        }
    }

    /// The schedule a request names: absent or blank is [`Self::Default`], case and surrounding
    /// spaces aside.
    ///
    /// # Errors
    /// [`FormRefusal`] for anything else, naming the four choices and the word, clipped to 40.
    pub fn parse(raw: Option<&str>) -> Result<Self, FormRefusal> {
        let word = java_trim(raw.unwrap_or_default()).to_lowercase();
        if word.is_empty() {
            return Ok(Self::Default);
        }
        Self::from_wire(&word).ok_or_else(|| {
            FormRefusal(format!(
                "The schedule of the imported targets is one of {}; \"{}\" is none of them.",
                Self::ALL
                    .iter()
                    .map(|s| s.wire_name())
                    .collect::<Vec<_>>()
                    .join(", "),
                word.chars().take(40).collect::<String>()
            ))
        })
    }

    /// The instant stamped on the k-th of `n` new targets as its last scheduled round, which its
    /// schedule counts from (`ImportPlanner.scheduledFrom`). Never left empty: a target never taken up is
    /// due at the scheduler's next tick, and a thousand imported targets would all be cloned in that
    /// minute — "no first scan" would have been a lie, and a forge's abuse detection the answer.
    ///
    /// - **The default**: the import's instant. The default rule anchors each target on a slot of its
    ///   own within the interval, so the crowd comes apart by itself.
    /// - **An interval of its own, with a first scan**: when that scan may start — the interval counts
    ///   from it, and the rounds keep the first scans' spacing.
    /// - **An interval of its own, without one**: spread over the coming interval, the k-th's first
    ///   round falling at `(k + 1) / n` of it. An interval counts from the last round, unlike the
    ///   default, so targets stamped with one instant would come due in the same minute at every round,
    ///   for ever. The stamp is then in the past: the reference the schedule counts from, no scan claimed.
    ///   Whole microseconds, what the column keeps, so the stamp reads back as written.
    #[must_use]
    pub fn scheduled_from(
        self,
        at: Instant,
        first_scan_not_before: Option<Instant>,
        k: usize,
        n: usize,
    ) -> Instant {
        let Some(minutes) = self.interval_minutes() else {
            return at;
        };
        if let Some(first) = first_scan_not_before {
            return first;
        }
        let interval = Duration::minutes(i64::from(minutes));
        let k = i128::try_from(k).unwrap_or(i128::MAX - 1);
        let n = i128::try_from(n.max(1)).unwrap_or(i128::MAX);
        let slot = interval.whole_microseconds().saturating_mul(k + 1) / n;
        at - interval + Duration::microseconds(i64::try_from(slot).unwrap_or(i64::MAX))
    }
}

wire_enum! {
    /// A clone credential's kind, as the preview names it.
    pub enum CredentialUse {
        SshKey => "ssh_key",
        HttpsToken => "https_token",
        None => "none",
    }
}

/// A clone credential as the preview and the result name it — never the secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeCredentialView {
    pub kind: CredentialUse,
    pub id: Option<Uuid>,
    pub name: Option<String>,
}

/// The credential applied to one host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeHostCredential {
    pub host: String,
    pub credential: ForgeCredentialView,
    /// Chosen by the proposal rather than by the request.
    pub proposed: bool,
    pub repositories: usize,
}

/// One target the import creates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgePlannedTarget {
    pub forge_id: String,
    pub full_path: String,
    pub url: String,
    pub branch: String,
    pub credential: ForgeCredentialView,
    pub solution: Option<String>,
    pub project: Option<String>,
    /// Who will see it, in words.
    pub visible_to: String,
    pub first_scan_not_before: Option<Instant>,
    /// A private repository with no credential fails its first scan with "requires authentication".
    pub warning: Option<String>,
}

/// A repository asked for and not imported, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeSkippedImport {
    pub forge_id: String,
    pub full_path: String,
    pub reason: ImportSkip,
    pub repository_ids: Vec<i64>,
    /// The branch skipped, when the import named branches and judged this one apart; `None` when the whole
    /// repository is skipped.
    pub branch: Option<String>,
}

/// A repository the import would refuse — the form's refusal, or a mapping it cannot apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeRefusedImport {
    pub forge_id: String,
    pub full_path: String,
    pub refusal: String,
}

/// A solution the import files into: `existingId` when reused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeSolutionPlan {
    pub name: String,
    pub existing_id: Option<i64>,
}

/// A project the import files into: reused with the grants it carries, or created with none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeProjectPlan {
    pub solution: String,
    pub name: String,
    pub existing_id: Option<i64>,
    pub accounts: i64,
    pub teams: i64,
    pub targets: usize,
}

/// The first scans: one every `spacingSeconds`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeFirstScans {
    pub count: usize,
    pub spacing_seconds: i64,
    pub first_at: Option<Instant>,
    pub last_at: Option<Instant>,
}

/// What an import would do, nothing written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeImportPreview {
    pub connection_id: Uuid,
    pub discovery_id: i64,
    pub targets: Vec<ForgePlannedTarget>,
    pub skipped: Vec<ForgeSkippedImport>,
    pub refused: Vec<ForgeRefusedImport>,
    pub solutions: Vec<ForgeSolutionPlan>,
    pub projects: Vec<ForgeProjectPlan>,
    pub credentials: Vec<ForgeHostCredential>,
    /// The installation's default schedule, in days; 0 for none — what the new targets take when the
    /// request gives them none of their own (`scheduleIntervalMinutes` null).
    pub default_interval_days: i64,
    /// The rescan interval every new target is given, in minutes — 1440, 10080 or 43200 for a daily,
    /// weekly or monthly schedule; null when they take the installation's default.
    pub schedule_interval_minutes: Option<i32>,
    /// `everyone` or `assigned`.
    pub visibility_mode: String,
    pub first_scans: Option<ForgeFirstScans>,
}

/// One target an import created.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeImportedTarget {
    pub forge_id: String,
    pub full_path: String,
    pub repository_id: i64,
    pub url: String,
    pub solution: Option<String>,
    pub project: Option<String>,
    pub first_scan_id: Option<i64>,
    pub first_scan_not_before: Option<Instant>,
    /// The branch the target scans.
    pub branch: String,
}

/// What an import did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ForgeImportResult {
    pub connection_id: Uuid,
    pub discovery_id: i64,
    pub created: Vec<ForgeImportedTarget>,
    pub skipped: Vec<ForgeSkippedImport>,
    pub solutions_created: Vec<String>,
    pub projects_created: Vec<String>,
    pub first_scans: Option<ForgeFirstScans>,
}

/// The estate the plan files into: the solutions and projects by name, and how far each project's grants
/// reach.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlanEstate {
    pub solutions: Vec<(i64, String)>,
    /// `(id, solution id, name)`.
    pub projects: Vec<(i64, i64, String)>,
    /// Accounts and teams granted each project.
    pub reach: HashMap<i64, (i64, i64)>,
    pub everyone_sees_everything: bool,
    pub default_interval_days: i64,
}

impl PlanEstate {
    fn solution(&self, name: &str) -> Option<&(i64, String)> {
        let name = name.to_lowercase();
        self.solutions
            .iter()
            .find(|(_, n)| n.to_lowercase() == name)
    }

    fn project(&self, solution: i64, name: &str) -> Option<&(i64, i64, String)> {
        let name = name.to_lowercase();
        self.projects
            .iter()
            .find(|(_, s, n)| *s == solution && n.to_lowercase() == name)
    }
}

/// One target the plan creates, with what the store writes for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedTarget {
    pub view: ForgePlannedTarget,
    pub settings: RepositorySettings,
    /// Stamped as its last scheduled round: what its schedule counts from
    /// ([`ImportSchedule::scheduled_from`]).
    pub scheduled_from: Instant,
}

/// What an import would do, and what it writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub preview: ForgeImportPreview,
    pub targets: Vec<PlannedTarget>,
    pub spacing: Option<Duration>,
    /// The request named branches, each judged apart.
    pub per_branch: bool,
    pub schedule: ImportSchedule,
}

impl Plan {
    /// What the plan creates, as a set a second reading compares — after a failed import, whether anything
    /// got there first.
    #[must_use]
    pub fn creations(&self) -> BTreeSet<String> {
        let mut creations: BTreeSet<String> = self
            .targets
            .iter()
            .map(|t| format!("repository {} on {}", t.view.forge_id, t.view.branch))
            .collect();
        for solution in self
            .preview
            .solutions
            .iter()
            .filter(|s| s.existing_id.is_none())
        {
            creations.insert(format!("solution {}", solution.name.to_lowercase()));
        }
        for project in self
            .preview
            .projects
            .iter()
            .filter(|p| p.existing_id.is_none())
        {
            creations.insert(format!(
                "project {} / {}",
                project.solution.to_lowercase(),
                project.name.to_lowercase()
            ));
        }
        creations
    }
}

/// What the planner reads.
#[derive(Debug, Clone)]
pub struct PlanInputs<'a> {
    pub connection_id: Uuid,
    pub discovery_id: i64,
    pub kind: ForgeKind,
    /// The connection's web address: the one host an import may clone from.
    pub base_url: &'a str,
    pub rows: &'a [Row],
    pub credentials: &'a CredentialChoices,
    pub estate: &'a PlanEstate,
    /// The URLs the operator's host list refuses, with the sentence — asked by the server, which resolves.
    pub host_refusals: &'a HashMap<String, String>,
    /// The branch names discoveries read here.
    pub tracked: &'a TrackedBranches,
    /// The branch each target already filing a selected repository scans, `None` for the remote's default —
    /// read only when the request names branches ([`targets_to_read`]).
    pub scanned: &'a HashMap<i64, Option<String>>,
    pub now: Instant,
}

fn normalized_host(url: &str) -> Option<String> {
    repository_url::host(url).map(|host| host.to_lowercase().trim_end_matches('.').to_owned())
}

fn parse_uuid(value: Option<&str>, what: &str) -> Result<Option<Uuid>, FormRefusal> {
    let Some(value) = value.map(java_trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    Uuid::try_parse(value).map(Some).map_err(|_| {
        FormRefusal(format!(
            "\"{}\" is not a valid {what} identifier.",
            value.chars().take(60).collect::<String>()
        ))
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Choice {
    ssh_key: Option<Uuid>,
    https_token: Option<Uuid>,
    proposed: bool,
}

/// Plans the import the request asks for. A request out of its bounds is refused whole; a repository the
/// import could not create is listed (`refused`) for the preview to show against its row.
///
/// # Errors
/// [`FormRefusal`] in Java's words.
#[allow(clippy::too_many_lines)]
pub fn plan(inputs: &PlanInputs<'_>, request: &ImportRequest) -> Result<Plan, FormRefusal> {
    let wanted = forge_ids(request.forge_ids.as_deref(), MAX_IMPORT, "An import")?;
    if wanted.is_empty() {
        return refused("Select at least one repository to import.");
    }
    let mapping = ImportMapping::of(request.mapping.as_deref())?;
    if request
        .spacing_seconds
        .is_some_and(|s| !(MIN_SPACING_SECONDS..=MAX_SPACING_SECONDS).contains(&s))
    {
        return refused(format!(
            "The spacing between first scans is between {MIN_SPACING_SECONDS} seconds and {} minutes.",
            MAX_SPACING_SECONDS / 60
        ));
    }
    let spacing = (request.first_scan == Some(true)).then(|| {
        Duration::seconds(
            request
                .spacing_seconds
                .map_or(DEFAULT_SPACING_SECONDS, i64::from),
        )
    });
    let schedule = ImportSchedule::parse(request.schedule.as_deref())?;
    let choices = choices(request.credentials.as_deref(), inputs.credentials)?;
    let named = requested_branches(request.branches.as_deref(), inputs.tracked)?;
    let wanted_set: HashSet<&String> = wanted.iter().collect();
    let rows: Vec<&Row> = inputs
        .rows
        .iter()
        .filter(|row| wanted_set.contains(&row.repository.forge_id))
        .collect();
    if rows.len() < wanted.len() {
        let found: HashSet<&String> = rows.iter().map(|row| &row.repository.forge_id).collect();
        let missing: Vec<&str> = wanted
            .iter()
            .filter(|id| !found.contains(id))
            .take(5)
            .map(String::as_str)
            .collect();
        let absent = wanted.len() - rows.len();
        return refused(format!(
            "{absent} of the selected repositories are not listed by discovery {}: {}{}.",
            inputs.discovery_id,
            missing.join(", "),
            if absent > missing.len() { ", …" } else { "" }
        ));
    }
    let forge_host = normalized_host(inputs.base_url).unwrap_or_default();
    let mut targets = Vec::new();
    let mut skipped = Vec::new();
    let mut refusals = Vec::new();
    let mut hosts: Vec<(String, Choice, ForgeCredentialView, usize)> = Vec::new();
    let mut identities: HashSet<String> = HashSet::new();

    for row in rows {
        let r = &row.repository;
        // Named branches are judged one by one against the targets already there, below; the repository whole
        // only for what no branch changes.
        let whole = row.not_selectable.filter(|skip| {
            named.is_empty()
                || !matches!(
                    skip,
                    ImportSkip::AlreadyImported | ImportSkip::AlreadyPresent
                )
        });
        if let Some(skip) = whole {
            skipped.push(ForgeSkippedImport {
                forge_id: r.forge_id.clone(),
                full_path: r.full_path.clone(),
                reason: skip,
                repository_ids: match skip {
                    ImportSkip::AlreadyImported => row.imported_targets.clone(),
                    ImportSkip::AlreadyPresent => row.present_as.clone(),
                    _ => Vec::new(),
                },
                branch: None,
            });
            continue;
        }
        let own = identities_of(r);
        if own.iter().any(|identity| identities.contains(identity)) {
            skipped.push(ForgeSkippedImport {
                forge_id: r.forge_id.clone(),
                full_path: r.full_path.clone(),
                reason: ImportSkip::DuplicateInSelection,
                repository_ids: Vec::new(),
                branch: None,
            });
            continue;
        }
        identities.extend(own);
        let host = r
            .http_url
            .as_deref()
            .and_then(normalized_host)
            .or_else(|| r.ssh_url.as_deref().and_then(normalized_host))
            .unwrap_or_default();
        let choice = choices
            .get(&host)
            .copied()
            .unwrap_or_else(|| proposal(&host, inputs.credentials));
        let url = if choice.ssh_key.is_some() {
            r.ssh_url.clone()
        } else {
            r.http_url.clone()
        };
        let Some(url) = url else {
            skipped.push(ForgeSkippedImport {
                forge_id: r.forge_id.clone(),
                full_path: r.full_path.clone(),
                reason: ImportSkip::NoCloneUrl,
                repository_ids: Vec::new(),
                branch: None,
            });
            continue;
        };
        let url_host = normalized_host(&url);
        if forge_host.is_empty() || url_host.as_deref() != Some(forge_host.as_str()) {
            refusals.push(ForgeRefusedImport {
                forge_id: r.forge_id.clone(),
                full_path: r.full_path.clone(),
                refusal: format!(
                    "The forge gives a clone URL on {}, not on {forge_host}, this connection's host: an import clones only from the forge it was discovered on. Add the repository by hand if that host is meant.",
                    url_host.map_or_else(
                        || "a host that cannot be read".to_owned(),
                        |h| h.chars().take(100).collect()
                    )
                ),
            });
            continue;
        }
        let credential = credential_view(choice, inputs.credentials);
        let use_at = match hosts.iter().position(|(h, ..)| *h == host) {
            Some(at) => at,
            None => {
                hosts.push((host.clone(), choice, credential.clone(), 0));
                hosts.len() - 1
            }
        };
        if named.is_empty() {
            // Counted before the refusal, as it always was: a refused repository refuses the whole import.
            hosts[use_at].3 += 1;
        }
        let (placement, placement_refusal) = mapping.place(
            inputs.kind,
            &r.forge_id,
            &r.namespace_path,
            &r.name,
            r.personal,
        );
        let onto: Vec<String> = if named.is_empty() {
            r.default_branch.iter().cloned().collect()
        } else {
            branches_of(row, &named, inputs.scanned, &mut skipped)
        };
        for branch in onto {
            let form = RepositoryRequest {
                url: Some(url.clone()),
                branch: Some(branch.clone()),
                name: target_name(r, &branch, !named.is_empty()),
                scan_interval_minutes: schedule.interval_minutes(),
                required_agent_label: request.required_agent_label.clone(),
                ssh_key_id: choice.ssh_key.map(|id| id.to_string()),
                https_token_id: choice.https_token.map(|id| id.to_string()),
                ..RepositoryRequest::default()
            };
            let settings = placement_refusal
                .clone()
                .map(Err)
                .unwrap_or(Ok(()))
                .and_then(|()| match inputs.host_refusals.get(&url) {
                    Some(refusal) => Err(refusal.clone()),
                    None => Ok(()),
                })
                .and_then(|()| {
                    NewUrl::parse(&url)
                        .and_then(|url| RepositorySettings::create(url, &form, inputs.credentials))
                        .map_err(|refused| refused.to_string())
                });
            let settings = match settings {
                Ok(settings) => settings,
                Err(refusal) => {
                    refusals.push(ForgeRefusedImport {
                        forge_id: r.forge_id.clone(),
                        full_path: r.full_path.clone(),
                        refusal,
                    });
                    break;
                }
            };
            if !named.is_empty() {
                hosts[use_at].3 += 1;
            }
            let warning = (choice.ssh_key.is_none() && choice.https_token.is_none())
                .then(|| r.visibility.clone())
                .and_then(|visibility| match visibility {
                    Some(v) if v.eq_ignore_ascii_case("public") => None,
                    Some(v) => Some(format!("This repository is {v} and is imported with no clone credential: its scans will fail with \"requires authentication\" unless it can be cloned anonymously.")),
                    None => Some("The forge did not say whether this repository is public and is imported with no clone credential: its scans will fail with \"requires authentication\" unless it can be cloned anonymously.".to_owned()),
                });
            targets.push((
                ForgePlannedTarget {
                    forge_id: r.forge_id.clone(),
                    full_path: r.full_path.clone(),
                    url: settings.url.clone(),
                    branch: settings.branch.clone(),
                    credential: credential.clone(),
                    solution: placement.solution.clone(),
                    project: placement.project.clone(),
                    visible_to: String::new(),
                    first_scan_not_before: None,
                    warning,
                },
                settings,
            ));
        }
    }

    // The solutions and projects, each once, compared case aside, each found existing or not.
    let mut solutions: Vec<ForgeSolutionPlan> = Vec::new();
    let mut projects: Vec<ForgeProjectPlan> = Vec::new();
    for (target, _) in &targets {
        let (Some(solution), Some(project)) = (&target.solution, &target.project) else {
            continue;
        };
        let existing = inputs.estate.solution(solution);
        let solution_name = existing.map_or_else(|| solution.clone(), |(_, name)| name.clone());
        if !solutions
            .iter()
            .any(|s| s.name.to_lowercase() == solution.to_lowercase())
        {
            solutions.push(ForgeSolutionPlan {
                name: solution_name.clone(),
                existing_id: existing.map(|(id, _)| *id),
            });
        }
        match projects.iter_mut().find(|p| {
            p.solution.to_lowercase() == solution.to_lowercase()
                && p.name.to_lowercase() == project.to_lowercase()
        }) {
            Some(planned) => planned.targets += 1,
            None => {
                let found = existing.and_then(|(id, _)| inputs.estate.project(*id, project));
                let (accounts, teams) = found
                    .and_then(|(id, ..)| inputs.estate.reach.get(id).copied())
                    .unwrap_or((0, 0));
                projects.push(ForgeProjectPlan {
                    solution: solution_name,
                    name: found.map_or_else(|| project.clone(), |(.., name)| name.clone()),
                    existing_id: found.map(|(id, ..)| *id),
                    accounts,
                    teams,
                    targets: 1,
                });
            }
        }
    }

    // The k-th new target's first scan waits k spacings: clones reach the forge one by one.
    let visible_to = |solution: &Option<String>, project: &Option<String>| -> String {
        if inputs.estate.everyone_sees_everything {
            return "every signed-in account: visibility is not restricted on this installation"
                .to_owned();
        }
        let base = "administrators and the roles that see the whole estate";
        let (Some(solution), Some(project)) = (solution, project) else {
            return format!("{base} — it is filed into no project");
        };
        let Some(planned) = projects.iter().find(|p| {
            p.solution.to_lowercase() == solution.to_lowercase()
                && p.name.to_lowercase() == project.to_lowercase()
        }) else {
            return base.to_owned();
        };
        let name = format!("{} / {}", planned.solution, planned.name);
        if planned.existing_id.is_none() {
            format!("{base} only — project {name} is new and nobody holds a grant on it yet")
        } else if planned.accounts == 0 && planned.teams == 0 {
            format!("{base} only — nobody holds a grant on project {name}")
        } else {
            format!(
                "{base}, and the {} account(s) and {} team(s) granted project {name}",
                planned.accounts, planned.teams
            )
        }
    };
    let count = targets.len();
    let planned: Vec<PlannedTarget> = targets
        .into_iter()
        .enumerate()
        .map(|(k, (mut view, settings))| {
            view.first_scan_not_before = spacing.map(|gap| {
                inputs.now
                    + Duration::seconds(
                        gap.whole_seconds()
                            .saturating_mul(i64::try_from(k).unwrap_or(i64::MAX)),
                    )
            });
            view.visible_to = visible_to(&view.solution, &view.project);
            let scheduled_from =
                schedule.scheduled_from(inputs.now, view.first_scan_not_before, k, count);
            PlannedTarget {
                view,
                settings,
                scheduled_from,
            }
        })
        .collect();
    let first_scans = spacing.map(|gap| ForgeFirstScans {
        count: planned.len(),
        spacing_seconds: gap.whole_seconds(),
        first_at: planned.first().and_then(|t| t.view.first_scan_not_before),
        last_at: planned.last().and_then(|t| t.view.first_scan_not_before),
    });
    Ok(Plan {
        preview: ForgeImportPreview {
            connection_id: inputs.connection_id,
            discovery_id: inputs.discovery_id,
            targets: planned.iter().map(|t| t.view.clone()).collect(),
            skipped,
            refused: refusals,
            solutions,
            projects,
            credentials: hosts
                .into_iter()
                .filter(|(.., count)| named.is_empty() || *count > 0)
                .map(
                    |(host, choice, credential, repositories)| ForgeHostCredential {
                        host,
                        credential,
                        proposed: choice.proposed,
                        repositories,
                    },
                )
                .collect(),
            default_interval_days: inputs.estate.default_interval_days,
            schedule_interval_minutes: schedule.interval_minutes(),
            visibility_mode: if inputs.estate.everyone_sees_everything {
                crate::visibility::VisibilityMode::Everyone
            } else {
                crate::visibility::VisibilityMode::Assigned
            }
            .wire_name()
            .to_owned(),
            first_scans,
        },
        targets: planned,
        spacing,
        per_branch: !named.is_empty(),
        schedule,
    })
}

/// The targets whose branch an import naming branches compares with: those filing the selected repositories,
/// by identity or by an earlier import. Empty when the request names no branch — nothing is read then.
#[must_use]
pub fn targets_to_read(rows: &[Row], request: &ImportRequest) -> Vec<i64> {
    if request.branches.as_deref().is_none_or(<[String]>::is_empty) {
        return Vec::new();
    }
    let wanted: HashSet<&str> = request
        .forge_ids
        .iter()
        .flatten()
        .map(|id| java_trim(id))
        .collect();
    rows.iter()
        .filter(|row| wanted.contains(row.repository.forge_id.as_str()))
        .flat_map(|row| row.present_as.iter().chain(&row.imported_targets).copied())
        .collect::<BTreeSet<i64>>()
        .into_iter()
        .collect()
}

/// The branches a request names, distinct and in its order: `default` (case aside) or a tracked name; empty when
/// it names none, which is the import of one target on the default branch.
fn requested_branches(
    raw: Option<&[String]>,
    tracked: &TrackedBranches,
) -> Result<Vec<String>, FormRefusal> {
    let mut names: Vec<String> = Vec::new();
    for value in raw.unwrap_or_default() {
        let name = java_trim(value);
        let name = if name.eq_ignore_ascii_case(DEFAULT_WORD) {
            DEFAULT_WORD
        } else if tracked.contains(name) {
            name
        } else {
            return refused(format!(
                "\"{}\" is not a branch an import can name: {DEFAULT_WORD}, or one of the branches discoveries read — {}.",
                name.chars().take(60).collect::<String>(),
                tracked.listed()
            ));
        };
        if !names.iter().any(|n| n == name) {
            names.push(name.to_owned());
        }
    }
    Ok(names)
}

/// The branches of one repository to create a target on, each requested one judged apart — the rest skipped into
/// `skipped` with its reason and its branch. `default` and the default branch named are one branch.
fn branches_of(
    row: &Row,
    requested: &[String],
    scanned: &HashMap<i64, Option<String>>,
    skipped: &mut Vec<ForgeSkippedImport>,
) -> Vec<String> {
    let r = &row.repository;
    let presence = row.branches();
    let mut seen: HashSet<String> = HashSet::new();
    let mut onto: Vec<String> = Vec::new();
    for wanted in requested {
        let branch = if wanted == DEFAULT_WORD {
            r.default_branch.clone()
        } else {
            Some(wanted.clone())
        };
        let Some(branch) = branch else {
            skipped.push(ForgeSkippedImport {
                forge_id: r.forge_id.clone(),
                full_path: r.full_path.clone(),
                reason: ImportSkip::NoDefaultBranch,
                repository_ids: Vec::new(),
                branch: Some(DEFAULT_WORD.to_owned()),
            });
            continue;
        };
        if !seen.insert(branch.clone()) {
            continue;
        }
        let mut skip = match presence.of(&branch) {
            Answer::Absent => Some((ImportSkip::BranchAbsent, Vec::new())),
            Answer::Unknown => Some((ImportSkip::BranchUnknown, Vec::new())),
            Answer::Present => None,
        };
        if skip.is_none() {
            let imported = scanning(&row.imported_targets, &branch, r, scanned);
            let present = scanning(&row.present_as, &branch, r, scanned);
            if !imported.is_empty() {
                skip = Some((ImportSkip::AlreadyImported, imported));
            } else if !present.is_empty() {
                skip = Some((ImportSkip::AlreadyPresent, present));
            }
        }
        match skip {
            Some((reason, repository_ids)) => skipped.push(ForgeSkippedImport {
                forge_id: r.forge_id.clone(),
                full_path: r.full_path.clone(),
                reason,
                repository_ids,
                branch: Some(branch),
            }),
            None => onto.push(branch),
        }
    }
    onto
}

/// Those of the targets that scan `branch`: by name, or by naming none when it is the default branch.
fn scanning(
    ids: &[i64],
    branch: &str,
    repository: &ForgeRepositoryView,
    scanned: &HashMap<i64, Option<String>>,
) -> Vec<i64> {
    ids.iter()
        .copied()
        .filter(|id| {
            scanned.get(id).is_some_and(|scans| {
                scans.as_deref().or(repository.default_branch.as_deref()) == Some(branch)
            })
        })
        .collect()
}

/// A new target's name: the repository's full path — with its branch beside it for a branch other than the
/// default when the import names branches, so that a project's two targets of one repository read apart.
/// `None`, leaving the name to the URL, past the column's width.
fn target_name(
    repository: &ForgeRepositoryView,
    branch: &str,
    branches_named: bool,
) -> Option<String> {
    let name = if !branches_named || repository.default_branch.as_deref() == Some(branch) {
        repository.full_path.clone()
    } else {
        format!("{} ({branch})", repository.full_path)
    };
    (name.encode_utf16().count() <= TARGET_NAME_LENGTH).then_some(name)
}

/// The credentials the request chose, by host: each host once, one credential each, a token only for its
/// host — refused in the request's words rather than once per repository.
fn choices(
    raw: Option<&[CredentialChoice]>,
    credentials: &CredentialChoices,
) -> Result<HashMap<String, Choice>, FormRefusal> {
    let mut chosen = HashMap::new();
    for choice in raw.unwrap_or_default() {
        let host = java_trim(choice.host.as_deref().unwrap_or_default())
            .to_lowercase()
            .trim_end_matches('.')
            .to_owned();
        if chosen.contains_key(&host) {
            return refused(format!(
                "Two credentials are chosen for {host}: choose one."
            ));
        }
        let key = parse_uuid(choice.ssh_key_id.as_deref(), "SSH key")?;
        let token = parse_uuid(choice.https_token_id.as_deref(), "HTTPS token")?;
        if key.is_some() && token.is_some() {
            return refused(format!(
                "The repositories of {host} are cloned with an SSH key or an HTTPS token, not both."
            ));
        }
        if let Some(key) = key
            && !credentials.ssh_keys.iter().any(|k| k.id == key)
        {
            return refused(format!("No SSH key with id {key}."));
        }
        if let Some(token) = token {
            let bound = credentials
                .https_tokens
                .iter()
                .any(|t| t.id == token && t.host.to_lowercase() == host);
            if !bound {
                let exists = credentials.https_tokens.iter().any(|t| t.id == token);
                return refused(if exists {
                    format!(
                        "This HTTPS token is issued for another host and would be sent to no other: the repositories of {host} need a token bound to {host}."
                    )
                } else {
                    format!("No HTTPS token with id {token}.")
                });
            }
        }
        chosen.insert(
            host,
            Choice {
                ssh_key: key,
                https_token: token,
                proposed: false,
            },
        );
    }
    Ok(chosen)
}

/// The one HTTPS token bound to the host when there is exactly one; none otherwise.
fn proposal(host: &str, credentials: &CredentialChoices) -> Choice {
    let bound: Vec<Uuid> = credentials
        .https_tokens
        .iter()
        .filter(|t| t.host.to_lowercase() == host)
        .map(|t| t.id)
        .collect();
    Choice {
        ssh_key: None,
        https_token: (bound.len() == 1).then(|| bound[0]),
        proposed: true,
    }
}

fn credential_view(choice: Choice, credentials: &CredentialChoices) -> ForgeCredentialView {
    if let Some(id) = choice.ssh_key {
        return ForgeCredentialView {
            kind: CredentialUse::SshKey,
            id: Some(id),
            name: credentials
                .ssh_keys
                .iter()
                .find(|k| k.id == id)
                .map(|k| k.name.clone()),
        };
    }
    if let Some(id) = choice.https_token {
        return ForgeCredentialView {
            kind: CredentialUse::HttpsToken,
            id: Some(id),
            name: credentials
                .https_tokens
                .iter()
                .find(|t| t.id == id)
                .map(|t| t.name.clone()),
        };
    }
    ForgeCredentialView {
        kind: CredentialUse::None,
        id: None,
        name: None,
    }
}

/// An import with a repository it would refuse is refused whole, naming the first ones.
///
/// # Errors
/// [`FormRefusal`].
pub fn refuse_if_any_refused(refused: &[ForgeRefusedImport]) -> Result<(), FormRefusal> {
    if refused.is_empty() {
        return Ok(());
    }
    let first: Vec<String> = refused
        .iter()
        .take(3)
        .map(|r| format!("{}: {}", r.full_path, r.refusal))
        .collect();
    Err(FormRefusal(format!(
        "{} of the selected repositories would be refused — {}{} Untick them or change what the preview names, then import again.",
        refused.len(),
        first.join(" "),
        if refused.len() > 3 { " …" } else { "" }
    )))
}

/// `FORGE_IMPORT_APPLIED`'s sentence: the counts first, which the SOC's event carries.
#[must_use]
pub fn applied_description(
    connection_name: &str,
    discovery_id: i64,
    plan: &Plan,
    created: usize,
    solutions: usize,
    projects: usize,
) -> String {
    let mut skipped: BTreeMap<&str, usize> = BTreeMap::new();
    for skip in &plan.preview.skipped {
        *skipped.entry(skip.reason.wire_name()).or_default() += 1;
    }
    let skipped_words = if skipped.is_empty() {
        String::new()
    } else {
        let mut ordered: Vec<(ImportSkip, usize)> = ImportSkip::ALL
            .iter()
            .filter_map(|skip| skipped.get(skip.wire_name()).map(|n| (*skip, *n)))
            .collect();
        ordered.sort_by_key(|(skip, _)| *skip);
        format!(
            " ({})",
            ordered
                .iter()
                .map(|(skip, n)| format!("{n} {}", skip.wire_name()))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    format!(
        "Forge import, connection {}, discovery {discovery_id}: {created} target(s) created, schedule {}, {} skipped{skipped_words}, {solutions} solution(s) and {projects} project(s) created, first scans {}, no grant; credentials {}",
        connection_name.chars().take(40).collect::<String>(),
        plan.schedule.wire_name(),
        plan.preview.skipped.len(),
        plan.spacing.map_or_else(
            || "none".to_owned(),
            |gap| format!("{created} {} s apart", gap.whole_seconds())
        ),
        if plan.preview.credentials.is_empty() {
            "none".to_owned()
        } else {
            plan.preview
                .credentials
                .iter()
                .map(|c| format!("{} {}", c.host, c.credential.kind.wire_name()))
                .collect::<Vec<_>>()
                .join(", ")
        }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daily_weekly_and_monthly_are_minutes_and_the_default_is_none() {
        let parsed =
            |raw: &str| ImportSchedule::parse(Some(raw)).map(ImportSchedule::interval_minutes);
        assert_eq!(parsed("daily"), Ok(Some(1_440)));
        assert_eq!(parsed("weekly"), Ok(Some(10_080)));
        assert_eq!(parsed("monthly"), Ok(Some(43_200)), "thirty days");
        assert_eq!(parsed("default"), Ok(None));
        assert_eq!(ImportSchedule::parse(None), Ok(ImportSchedule::Default));
        assert_eq!(
            ImportSchedule::parse(Some("  ")),
            Ok(ImportSchedule::Default)
        );
        assert_eq!(
            ImportSchedule::parse(Some(" Weekly ")),
            Ok(ImportSchedule::Weekly)
        );
    }

    #[test]
    fn a_schedule_of_no_known_word_is_refused_naming_the_choices() {
        assert_eq!(
            ImportSchedule::parse(Some("hourly")),
            Err(FormRefusal(
                "The schedule of the imported targets is one of default, daily, weekly, monthly; \"hourly\" is none of them.".into()
            ))
        );
        assert!(ImportSchedule::parse(Some("1440")).is_err());
        let long = ImportSchedule::parse(Some(&"x".repeat(500))).expect_err("refused");
        assert!(
            long.0.contains(&format!("\"{}\" is none", "x".repeat(40))),
            "{}",
            long.0
        );
    }

    #[test]
    fn an_imported_targets_schedule_counts_from_its_own_round() {
        use crate::schedule::{Schedulable, Scheduled};
        use crate::target::ScanTarget;
        use vectispire_kernel::ids::RepositoryId;
        let at = Instant::utc(2026, 11, 20, 10, 0, 0).expect("instant");
        let later = at + Duration::seconds(180);
        // The default: the import's instant, the default rule spreading the targets by itself.
        assert_eq!(ImportSchedule::Default.scheduled_from(at, None, 3, 10), at);
        assert_eq!(
            ImportSchedule::Default.scheduled_from(at, Some(later), 3, 10),
            at
        );
        // An interval with a first scan: counted from that scan.
        assert_eq!(
            ImportSchedule::Daily.scheduled_from(at, Some(later), 3, 10),
            later
        );
        // Without one: the first rounds spread over the coming interval, none now, the last at its end.
        let day = Duration::days(1);
        let n = 1_000;
        let mut rounds = BTreeSet::new();
        for k in 0..n {
            let from = ImportSchedule::Daily.scheduled_from(at, None, k, n);
            let scheduled = Scheduled {
                target: ScanTarget::Repository(RepositoryId(1)),
                schedule: Schedulable {
                    manual_only: false,
                    cron: None,
                    interval_minutes: Some(1_440),
                },
                last_scheduled_at: Some(from),
            };
            assert!(
                !scheduled.is_due(Duration::days(7), at),
                "not due at the import: no first scan was asked"
            );
            assert!(
                scheduled.is_due(Duration::days(7), from + day),
                "due at its own round"
            );
            assert!(from + day > at && from + day <= at + day);
            assert_eq!(from, from.truncated_to_micros(), "what the column keeps");
            rounds.insert(from);
        }
        assert_eq!(rounds.len(), n, "each target its own round");
        assert_eq!(
            ImportSchedule::Daily.scheduled_from(at, None, n - 1, n) + day,
            at + day,
            "the last at the interval's end"
        );
        assert_eq!(
            ImportSchedule::Weekly.scheduled_from(at, None, 0, 4) + Duration::days(7),
            at + Duration::hours(42)
        );
        assert_eq!(
            ImportSchedule::Monthly.scheduled_from(at, None, 0, 1),
            at,
            "alone: one interval on"
        );
    }

    #[test]
    fn a_glob_crosses_slashes_and_a_word_is_a_search() {
        assert!(path_matches("acme/payments/*", "Acme/Payments/api/v2"));
        assert!(path_matches("a?c", "abc"));
        assert!(!path_matches("a?c", "abbc"));
        assert!(path_matches("pay", "acme/payments"));
        assert!(path_matches("*", ""));
    }

    #[test]
    fn the_proposal_follows_each_forges_layout() {
        assert_eq!(
            Placement::proposed(ForgeKind::Gitlab, "acme/backend/payments", "api", false),
            Placement {
                solution: Some("acme".into()),
                project: Some("backend/payments".into())
            }
        );
        assert_eq!(
            Placement::proposed(ForgeKind::Gitlab, "acme", "api", false),
            Placement {
                solution: Some("acme".into()),
                project: Some("acme".into())
            }
        );
        assert_eq!(
            Placement::proposed(ForgeKind::Github, "acme", "web", false),
            Placement {
                solution: Some("acme".into()),
                project: Some("web".into())
            }
        );
        assert_eq!(
            Placement::proposed(ForgeKind::Github, "alice", "dotfiles", true),
            Placement::default()
        );
    }

    #[test]
    fn the_most_specific_rule_wins_each_field() {
        let mapping = ImportMapping::of(Some(&[
            MappingRule {
                namespace_path: Some("acme".into()),
                solution: Some("Acme".into()),
                ..MappingRule::default()
            },
            MappingRule {
                forge_id: Some("7".into()),
                no_project: Some(true),
                ..MappingRule::default()
            },
        ]))
        .unwrap_or_default();
        let (placed, refusal) = mapping.place(ForgeKind::Gitlab, "1", "acme/backend", "api", false);
        assert_eq!(
            placed,
            Placement {
                solution: Some("Acme".into()),
                project: Some("backend".into())
            }
        );
        assert_eq!(refusal, None);
        assert_eq!(
            mapping
                .place(ForgeKind::Gitlab, "7", "acme/backend", "api", false)
                .0,
            Placement::default()
        );
        assert!(
            ImportMapping::of(Some(&[MappingRule {
                namespace_path: Some("x".into()),
                ..MappingRule::default()
            }]))
            .is_err()
        );
        assert_eq!(thousands(20_000), "20,000");
    }

    fn view(
        forge_id: &str,
        path: &str,
        asked: Option<&str>,
        found: Option<&[&str]>,
    ) -> ForgeRepositoryView {
        let at = Instant::utc(2026, 5, 1, 0, 0, 0).expect("instant");
        ForgeRepositoryView {
            id: 1,
            connection_id: Uuid::nil(),
            forge_id: forge_id.into(),
            full_path: path.into(),
            namespace_path: "acme".into(),
            personal: false,
            name: path.rsplit('/').next().unwrap_or(path).into(),
            default_branch: Some("main".into()),
            archived: Some(false),
            fork: Some(false),
            visibility: Some("public".into()),
            last_activity_at: Some(at),
            language: None,
            tracked_branches: found.map(|names| names.iter().map(|n| (*n).to_owned()).collect()),
            branches_asked: asked.map(str::to_owned),
            branches_read_activity_at: None,
            size_bytes: None,
            http_url: Some(format!("https://git.example.org/{path}.git")),
            ssh_url: None,
            web_url: None,
            first_seen_by: 1,
            first_seen_at: at,
            last_seen_by: 1,
            last_seen_at: at,
            changed_by: None,
            change_summary: None,
            gone_by: None,
            gone_at: None,
        }
    }

    const ASKED: &str = "develop,main,master";

    #[test]
    fn the_branch_filter_keeps_any_one_name_present_and_counts_the_unsaid_apart() {
        let tracked = TrackedBranches::default();
        let listed = vec![
            view("1", "acme/both", Some(ASKED), Some(&["develop", "main"])),
            view("2", "acme/main-only", Some(ASKED), Some(&["main"])),
            view("3", "acme/unread", None, None),
        ];
        let rows = rows(ForgeKind::Gitlab, listed, &HashMap::new(), &HashMap::new());
        let now = Instant::utc(2026, 6, 1, 0, 0, 0).expect("instant");
        let filtered = |names: &[&str]| {
            let filter = SelectionFilter::parse(
                &SelectionFilters {
                    branches: Some(names.iter().map(|n| (*n).to_owned()).collect()),
                    ..SelectionFilters::default()
                },
                &tracked,
            )
            .expect("filter");
            candidates(
                7,
                &rows,
                &filter,
                &tracked,
                ListWindow::with_default(None, None, 100).expect("window"),
                now,
            )
        };
        let develop = filtered(&["develop"]);
        let paths: Vec<&str> = develop
            .items
            .iter()
            .map(|c| c.repository.full_path.as_str())
            .collect();
        assert_eq!(paths, ["acme/both"]);
        assert_eq!(
            develop.unjudged.get(&Judged::Branch),
            Some(&1),
            "the unread one, counted apart"
        );
        let either = filtered(&["develop", "master"]);
        assert_eq!(either.total, 1);
        // The default branch needs no reading: the unread repository has `main`.
        let main = filtered(&["main"]);
        assert_eq!(main.total, 3);
        assert_eq!(main.unjudged.get(&Judged::Branch), None);
        assert_eq!(main.tracked_branches, ["main", "master", "develop"]);
        // A name the installation does not track is refused, not matched against nothing.
        let untracked = SelectionFilter::parse(
            &SelectionFilters {
                branches: Some(vec!["trunk".into()]),
                ..SelectionFilters::default()
            },
            &tracked,
        )
        .expect_err("refused");
        assert!(
            untracked.0.contains("is not a tracked branch"),
            "{}",
            untracked.0
        );
        assert!(
            SelectionFilter::parse(
                &SelectionFilters {
                    branches: Some(vec!["a,b".into()]),
                    ..SelectionFilters::default()
                },
                &tracked,
            )
            .is_err()
        );
    }

    /// An installation that tracks no branch (`VECTISPIRE_FORGES_DISCOVERY_TRACKED_BRANCHES` set and blank, as Java's
    /// empty property): `default` is the one branch an import names, any other is refused and the sentence says none
    /// is tracked, rather than listing nothing.
    #[test]
    fn with_no_tracked_branch_only_the_default_one_is_named() {
        let none = TrackedBranches::parse(Some("")).expect("none");
        let filter = SelectionFilter::parse(
            &SelectionFilters {
                branches: Some(vec!["main".into()]),
                ..SelectionFilters::default()
            },
            &none,
        )
        .expect_err("main is not tracked");
        assert!(
            filter
                .0
                .ends_with("discoveries read none, the installation tracking no branch."),
            "{}",
            filter.0
        );
        assert_eq!(
            requested_branches(Some(&["Default".into()]), &none).expect("default"),
            ["default"]
        );
        let import = requested_branches(Some(&["main".into()]), &none).expect_err("refused");
        assert!(
            import
                .0
                .ends_with("— none, the installation tracking no branch."),
            "{}",
            import.0
        );
    }

    fn inputs<'a>(
        rows: &'a [Row],
        estate: &'a PlanEstate,
        credentials: &'a CredentialChoices,
        refusals: &'a HashMap<String, String>,
        tracked: &'a TrackedBranches,
        scanned: &'a HashMap<i64, Option<String>>,
    ) -> PlanInputs<'a> {
        PlanInputs {
            connection_id: Uuid::nil(),
            discovery_id: 7,
            kind: ForgeKind::Gitlab,
            base_url: "https://git.example.org",
            rows,
            credentials,
            estate,
            host_refusals: refusals,
            tracked,
            scanned,
            now: Instant::utc(2026, 6, 1, 0, 0, 0).expect("instant"),
        }
    }

    #[test]
    fn an_import_naming_branches_makes_one_target_per_branch_seen() {
        let tracked = TrackedBranches::default();
        let (estate, credentials, refusals) = (
            PlanEstate::default(),
            CredentialChoices::default(),
            HashMap::new(),
        );
        let mut imported = HashMap::new();
        // `acme/web` was imported once, on its default branch, as target 40.
        imported.insert("2".to_owned(), vec![40]);
        let rows = rows(
            ForgeKind::Gitlab,
            vec![
                view("1", "acme/api", Some(ASKED), Some(&["develop", "main"])),
                view("2", "acme/web", Some(ASKED), Some(&["develop", "main"])),
                view("3", "acme/unread", None, None),
            ],
            &imported,
            &HashMap::new(),
        );
        let scanned: HashMap<i64, Option<String>> = [(40, None)].into();
        let request = ImportRequest {
            forge_ids: Some(vec!["1".into(), "2".into(), "3".into()]),
            branches: Some(vec![
                "Default".into(),
                "develop".into(),
                "master".into(),
                "main".into(),
            ]),
            ..ImportRequest::default()
        };
        assert_eq!(targets_to_read(&rows, &request), [40]);
        let planned = plan(
            &inputs(&rows, &estate, &credentials, &refusals, &tracked, &scanned),
            &request,
        )
        .expect("planned");
        assert!(planned.per_branch);
        let made: Vec<(&str, &str, Option<&str>)> = planned
            .targets
            .iter()
            .map(|t| {
                (
                    t.view.full_path.as_str(),
                    t.view.branch.as_str(),
                    t.settings.name.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            made,
            [
                ("acme/api", "main", Some("acme/api")),
                ("acme/api", "develop", Some("acme/api (develop)")),
                ("acme/unread", "main", Some("acme/unread")),
                ("acme/web", "develop", Some("acme/web (develop)")),
            ]
        );
        let skips: Vec<(&str, ImportSkip, Option<&str>, &[i64])> = planned
            .preview
            .skipped
            .iter()
            .map(|s| {
                (
                    s.full_path.as_str(),
                    s.reason,
                    s.branch.as_deref(),
                    s.repository_ids.as_slice(),
                )
            })
            .collect();
        assert_eq!(
            skips,
            [
                (
                    "acme/api",
                    ImportSkip::BranchAbsent,
                    Some("master"),
                    &[][..]
                ),
                (
                    "acme/unread",
                    ImportSkip::BranchUnknown,
                    Some("develop"),
                    &[][..]
                ),
                (
                    "acme/unread",
                    ImportSkip::BranchUnknown,
                    Some("master"),
                    &[][..]
                ),
                (
                    "acme/web",
                    ImportSkip::AlreadyImported,
                    Some("main"),
                    &[40][..]
                ),
                (
                    "acme/web",
                    ImportSkip::BranchAbsent,
                    Some("master"),
                    &[][..]
                ),
            ]
        );
        assert_eq!(
            planned.preview.credentials[0].repositories, 4,
            "one per target"
        );
        assert!(planned.creations().contains("repository 1 on develop"));

        // `default` alone still judges each branch apart; without branches, the repository is judged whole.
        let whole = plan(
            &inputs(
                &rows,
                &estate,
                &credentials,
                &refusals,
                &tracked,
                &HashMap::new(),
            ),
            &ImportRequest {
                forge_ids: Some(vec!["2".into()]),
                ..ImportRequest::default()
            },
        )
        .expect("planned");
        assert!(!whole.per_branch);
        assert!(whole.targets.is_empty());
        assert_eq!(whole.preview.skipped[0].reason, ImportSkip::AlreadyImported);
        assert_eq!(whole.preview.skipped[0].branch, None);

        let refused = plan(
            &inputs(&rows, &estate, &credentials, &refusals, &tracked, &scanned),
            &ImportRequest {
                forge_ids: Some(vec!["1".into()]),
                branches: Some(vec!["trunk".into()]),
                ..ImportRequest::default()
            },
        )
        .expect_err("trunk is not tracked");
        assert!(
            refused.0.contains("is not a branch an import can name"),
            "{}",
            refused.0
        );
    }

    #[test]
    fn a_target_present_by_identity_on_another_branch_leaves_this_one_to_import() {
        let tracked = TrackedBranches::default();
        let (estate, credentials, refusals) = (
            PlanEstate::default(),
            CredentialChoices::default(),
            HashMap::new(),
        );
        let identity =
            repository_url::identity("https://git.example.org/acme/api.git").expect("identity");
        let present: HashMap<String, Vec<i64>> = [(identity, vec![50])].into();
        let rows = rows(
            ForgeKind::Gitlab,
            vec![view(
                "1",
                "acme/api",
                Some(ASKED),
                Some(&["develop", "main"]),
            )],
            &HashMap::new(),
            &present,
        );
        // Target 50, filed by hand, scans `develop`.
        let scanned: HashMap<i64, Option<String>> = [(50, Some("develop".to_owned()))].into();
        let plan = plan(
            &inputs(&rows, &estate, &credentials, &refusals, &tracked, &scanned),
            &ImportRequest {
                forge_ids: Some(vec!["1".into()]),
                branches: Some(vec!["default".into(), "develop".into()]),
                ..ImportRequest::default()
            },
        )
        .expect("planned");
        let made: Vec<&str> = plan
            .targets
            .iter()
            .map(|t| t.view.branch.as_str())
            .collect();
        assert_eq!(made, ["main"]);
        assert_eq!(plan.preview.skipped[0].reason, ImportSkip::AlreadyPresent);
        assert_eq!(plan.preview.skipped[0].repository_ids, [50]);
        assert_eq!(plan.preview.skipped[0].branch.as_deref(), Some("develop"));
    }
}
