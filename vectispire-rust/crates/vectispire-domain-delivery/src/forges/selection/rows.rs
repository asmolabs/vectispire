//! Discovered repository rows, candidate paging, and selection gestures.

use super::super::ForgeKind;
use super::super::FormRefusal;
use super::super::branches::{self, BranchPresence, TrackedBranches};
use super::super::discovery::{FORGE_ID_LENGTH, ForgeRepositoryView};
use super::filter::SelectionFilter;
use super::mapping::Placement;
use super::refused;
use crate::paging::ListWindow;
use crate::repository_url;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use vectispire_contracts::forges::selection::{
    ForgeCandidate, ForgeCandidatePage, ForgeSelection, ImportSkip, Judged, SelectionChange,
};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::text::java_trim;
use vectispire_kernel::wire_enum;

/// The most forge ids a selection carries: a discovery's own bound.
pub const MAX_SELECTION: usize = 20_000;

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

pub(super) fn thousands(n: usize) -> String {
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
