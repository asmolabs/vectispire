//! Import planning, preview construction, credential choice, and schedule parsing.

use super::super::ForgeKind;
use super::super::FormRefusal;
use super::super::branches::{Answer, DEFAULT_WORD, TrackedBranches};
use super::super::discovery::ForgeRepositoryView;
use super::mapping::ImportMapping;
use super::refused;
use super::rows::{Row, forge_ids, identities_of};
use crate::repository_url;
use crate::target_admin::{CredentialChoices, NewUrl, RepositoryRequest, RepositorySettings};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use uuid::Uuid;
use vectispire_contracts::forges::selection::{
    CredentialChoice, CredentialUse, ForgeCredentialView, ForgeFirstScans, ForgeHostCredential,
    ForgeImportPreview, ForgePlannedTarget, ForgeProjectPlan, ForgeRefusedImport,
    ForgeSkippedImport, ForgeSolutionPlan, ImportRequest, ImportSchedule, ImportSkip,
};
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::text::java_trim;

/// The most repositories one import creates, in one transaction; a larger selection is several.
pub const MAX_IMPORT: usize = 1_000;
const DEFAULT_SPACING_SECONDS: i64 = 60;
const MIN_SPACING_SECONDS: i32 = 10;
const MAX_SPACING_SECONDS: i32 = 600;
/// `t_repository.name`'s width: a full path longer than it leaves the name to the URL.
const TARGET_NAME_LENGTH: usize = 255;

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
#[expect(clippy::too_many_lines)]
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
pub(super) fn requested_branches(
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

/// What [`ImportSchedule`] is built from or answers with this crate's own types: its methods that read the
/// domain, kept here when the view moved to `vectispire_contracts`.
pub trait ImportScheduleExt: Sized {
    /// The schedule a request names: absent or blank is [`Self::Default`], case and surrounding
    /// spaces aside.
    ///
    /// # Errors
    /// [`FormRefusal`] for anything else, naming the four choices and the word, clipped to 40.
    fn parse(raw: Option<&str>) -> Result<Self, FormRefusal>;
}

impl ImportScheduleExt for ImportSchedule {
    fn parse(raw: Option<&str>) -> Result<Self, FormRefusal> {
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
}
