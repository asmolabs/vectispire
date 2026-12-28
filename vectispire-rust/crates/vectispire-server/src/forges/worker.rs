//! The control plane's discoveries at work — Java's `DiscoveryWorker`, `DiscoveryQueue`, `DiscoveryExecution`,
//! `GitLabLister` and `GitHubLister`: waiting runs claimed under a lease, each carried out to the end it
//! calls for.
//!
//! **On every instance, whatever runs the scans**: a discovery is an outbound listing from the control plane —
//! never from an agent, which would need the connection's token. Two instances share the table: the
//! conditional take gives each run to one of them, and a run whose instance died is resumed by the next turn
//! of either, three attempts at most. **A run of a suspended connection waits**: the claim passes it over,
//! neither failed nor counted, so switching the forge back on resumes it as it was queued.
//!
//! **Ended by what stopped it**: a bound ends it `partial` and nothing is marked gone; a rejected token, a
//! refused address, a forge that does not answer end it `failed`; a next page elsewhere or an address the guard
//! refuses ends it failed **and** is recorded `FORGE_CONNECTION_REFUSED` (`VECTI-SEC-036`) in the requester's
//! name — how a forge pointing the token elsewhere, or a name rebound to the internal network, shows itself.
//!
//! **The tracked branches are read after the listing** ([`read_branches`]), of the repositories new, active or
//! given another default branch since their last reading: a request per name but the default branch. A rate
//! limit, the run's time bound or a forge that stops answering ends that reading, **not the run** — the listing is
//! whole by then, and up to ten requests per repository would otherwise turn a discovery of thousands into a
//! partial one, run after run, marking nothing gone. The repositories left keep what they had and are asked at
//! the next run; the run's detail says how many.

use super::pager::{Pager, PagerFailure, Renewal};
use super::probe::Target;
use crate::state::AppState;
use serde_json::Value;
use std::collections::HashSet;
use std::future::Future;
use std::sync::Arc;
use tokio::sync::Semaphore;
use uuid::Uuid;
use vectispire_crypto::Context;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::forges::branches::{self, Answer, BranchQuestion};
use vectispire_domain::forges::discovery::UnreadableNamespaceExt;
use vectispire_domain::forges::discovery::{
    CANDIDATES, DiscoveredRepository, DiscoveryReason, DiscoveryState, LANGUAGE_LENGTH, LEASE,
    MAX_ATTEMPTS, MAX_DURATION, MAX_REPOSITORIES, UnreadableNamespace, detail_column,
    unreadable_detail,
};
use vectispire_domain::forges::listing::{
    GITHUB_USER, GITHUB_USER_ORGS, GITHUB_USER_REPOS, GITLAB_GROUPS, GITLAB_PROJECTS,
    github_refusal, github_repository, gitlab_repository, main_language, path_segment,
    withheld_organisations,
};
use vectispire_domain::forges::{ForgeKind, GITHUB_API_VERSION, policy_of};
use vectispire_kernel::secret::Secret;
use vectispire_storage::audit::Record;
use vectispire_storage::forges::{self as store, Ending};
use vectispire_storage::integrations;

/// How often the worker looks for waiting runs.
pub(crate) const TICK: std::time::Duration = std::time::Duration::from_secs(5);
/// How many runs one instance carries out at once.
const CONCURRENCY: usize = 2;

/// Why a listing stopped short of its end.
#[derive(Debug)]
enum Stop {
    Pager(PagerFailure),
    Listing(DiscoveryReason, String),
    RepositoryBound(String),
    /// Switched off between the claim and here: given back as taken.
    Suspended,
}

impl From<PagerFailure> for Stop {
    fn from(failure: PagerFailure) -> Self {
        Self::Pager(failure)
    }
}

impl From<vectispire_storage::StorageError> for Stop {
    fn from(error: vectispire_storage::StorageError) -> Self {
        Self::Pager(PagerFailure::Storage(error))
    }
}

/// One run's state while it lists.
struct Run<'a> {
    state: &'a AppState,
    connection: Uuid,
    pager: Pager<'a>,
    namespaces: HashSet<String>,
    listed: HashSet<String>,
    /// By lower-case path: GitHub's logins are case-insensitive.
    unreadable: Vec<(String, UnreadableNamespace)>,
    withheld: Vec<UnreadableNamespace>,
    languages: Vec<String>,
    /// The repositories whose tracked branches are to be read, in the order listed.
    branches: Vec<BranchQuestion>,
    /// Why the reading of branches stopped short, and how many repositories it left.
    branches_left: Option<String>,
}

impl Run<'_> {
    fn sync_progress(&mut self) {
        let progress = &mut self.pager.renewal.progress;
        progress.namespaces = i32::try_from(self.namespaces.len()).unwrap_or(i32::MAX);
        progress.repositories = i32::try_from(self.listed.len()).unwrap_or(i32::MAX);
    }

    fn namespace(&mut self, path: &str) {
        if !path.is_empty() {
            self.namespaces.insert(path.to_owned());
        }
    }

    fn unreadable(&mut self, path: &str, reason: &str) {
        self.namespaces.insert(path.to_owned());
        let key = path.to_lowercase();
        if !self.unreadable.iter().any(|(k, _)| *k == key) {
            self.unreadable
                .push((key, UnreadableNamespace::new(Some(path), reason)));
        }
    }

    fn withheld(&mut self, reason: &str) {
        self.withheld.push(UnreadableNamespace::new(None, reason));
    }

    /// A page of repositories into the snapshot, each once per run, within the run's bound.
    async fn repositories(&mut self, page: Vec<DiscoveredRepository>) -> Result<(), Stop> {
        let mut fresh: Vec<DiscoveredRepository> = Vec::new();
        for repository in page {
            if !self.listed.contains(&repository.forge_id)
                && !fresh.iter().any(|r| r.forge_id == repository.forge_id)
            {
                fresh.push(repository);
            }
        }
        let room = MAX_REPOSITORIES.saturating_sub(self.listed.len());
        let over = fresh.len() > room;
        fresh.truncate(room);
        let mut storable = Vec::new();
        for repository in fresh {
            match repository.unstorable() {
                Some(why) => {
                    self.pager.renewal.progress.skipped += 1;
                    tracing::warn!(
                        discovery = self.pager.renewal.discovery,
                        "repository {} not kept — {why}.",
                        repository.forge_id.chars().take(64).collect::<String>()
                    );
                }
                None => storable.push(repository.bounded()),
            }
        }
        for repository in &storable {
            self.listed.insert(repository.forge_id.clone());
        }
        self.sync_progress();
        let now = self.state.clock.now();
        let written = store::write_page(
            &self.state.db,
            self.connection,
            self.pager.renewal.discovery,
            &self.pager.renewal.owner,
            now + LEASE,
            self.pager.progress(),
            &storable,
            &self.state.work.tracked_branches.asked(),
            now,
        )
        .await?
        .ok_or(Stop::Pager(PagerFailure::LeaseLost))?;
        self.pager.renewal.renewed = now;
        for id in written.languages_wanted {
            if !self.languages.contains(&id) {
                self.languages.push(id);
            }
        }
        for question in written.branches_wanted {
            if !self
                .branches
                .iter()
                .any(|q| q.forge_id == question.forge_id)
            {
                self.branches.push(question);
            }
        }
        if over {
            return Err(Stop::RepositoryBound(format!(
                "The discovery stopped at {MAX_REPOSITORIES} repositories, its bound; the rest were not listed, and nothing is marked gone."
            )));
        }
        Ok(())
    }

    async fn language(&self, forge_id: &str, language: Option<String>) -> Result<(), Stop> {
        let value = language
            .filter(|l| !l.trim().is_empty() && l.encode_utf16().count() <= LANGUAGE_LENGTH);
        store::set_language(&self.state.db, self.connection, forge_id, value.as_deref()).await?;
        Ok(())
    }

    fn next(response: &crate::pinned::Response, url: &str, gitlab: bool) -> Option<String> {
        Pager::<Renewal>::next(response, url, gitlab)
    }
}

fn rejected(forge: &str) -> Stop {
    Stop::Listing(
        DiscoveryReason::TokenRejected,
        format!(
            "{forge} rejected this token (HTTP 401): it is wrong, expired or revoked. Replace it on the connection."
        ),
    )
}

fn list_of(response: &crate::pinned::Response, unavailable: String) -> Result<Vec<Value>, Stop> {
    match serde_json::from_str::<Value>(&response.body) {
        Ok(Value::Array(items)) => Ok(items),
        _ => Err(Stop::Listing(
            DiscoveryReason::ForgeUnavailable,
            unavailable,
        )),
    }
}

/// GitLab: the groups the token belongs to, then its projects through one keyset listing, then the language
/// of the projects worth asking about.
async fn list_gitlab(run: &mut Run<'_>, api: &str) -> Result<(), Stop> {
    for (first, what, projects) in [
        (format!("{api}{GITLAB_GROUPS}"), "the groups", false),
        (format!("{api}{GITLAB_PROJECTS}"), "the projects", true),
    ] {
        let mut url = Some(first);
        while let Some(current) = url {
            let answer = run.pager.get(&current).await?;
            match answer.status {
                200 => {}
                401 => return Err(rejected("GitLab")),
                403 | 404 => {
                    return Err(Stop::Listing(
                        DiscoveryReason::ForgeRefused,
                        format!(
                            "GitLab refused to list {what} with this token (HTTP {}): it needs the read_api scope.",
                            answer.status
                        ),
                    ));
                }
                status => {
                    return Err(Stop::Listing(
                        DiscoveryReason::ForgeRefused,
                        format!("GitLab answered the listing of {what} with HTTP {status}."),
                    ));
                }
            }
            let items = list_of(
                &answer,
                format!("GitLab answered the listing of {what} with no list."),
            )?;
            if projects {
                let page: Vec<DiscoveredRepository> = items.iter().map(gitlab_repository).collect();
                for repository in &page {
                    run.namespace(&repository.namespace_path.clone());
                }
                run.repositories(page).await?;
            } else {
                for group in &items {
                    if let Some(path) = group
                        .get("full_path")
                        .and_then(Value::as_str)
                        .filter(|p| !p.trim().is_empty())
                    {
                        run.namespace(path);
                    }
                }
                run.sync_progress();
            }
            url = Run::next(&answer, &current, true);
        }
    }
    for forge_id in run.languages.clone() {
        // The id is the forge's own, a number — encoded all the same, since a text would pick the endpoint.
        let Some(segment) = path_segment(&forge_id) else {
            run.language(&forge_id, None).await?;
            continue;
        };
        let answer = run
            .pager
            .get(&format!("{api}/projects/{segment}/languages"))
            .await?;
        match answer.status {
            200 => {
                let languages: Option<Value> = serde_json::from_str(&answer.body).ok();
                run.language(&forge_id, main_language(languages.as_ref()))
                    .await?;
            }
            401 => return Err(rejected("GitLab")),
            // A Guest cannot read a private project's languages: unknown, and the run goes on.
            _ => run.language(&forge_id, None).await?,
        }
    }
    Ok(())
}

/// GitHub: per owner — the connection's, and for a classic token every organisation its user belongs to —
/// then the user's own repositories, a personal namespace.
async fn list_github(run: &mut Run<'_>, api: &str, owner: Option<&str>) -> Result<(), Stop> {
    let user = run.pager.get(&format!("{api}{GITHUB_USER}")).await?;
    match user.status {
        200 => {}
        401 => return Err(rejected("GitHub")),
        status => {
            return Err(Stop::Listing(
                DiscoveryReason::ForgeRefused,
                format!(
                    "GitHub refused to name the token's user (HTTP {status}): the discovery cannot tell its own repositories from an organisation's."
                ),
            ));
        }
    }
    let login = serde_json::from_str::<Value>(&user.body)
        .ok()
        .and_then(|body| {
            body.get("login")
                .and_then(Value::as_str)
                .filter(|l| !l.trim().is_empty())
                .map(str::to_owned)
        })
        .ok_or_else(|| {
            Stop::Listing(
                DiscoveryReason::ForgeUnavailable,
                "GitHub answered the token's user with no login.".to_owned(),
            )
        })?;
    let classic = user.header("x-oauth-scopes").is_some();
    let owner_is_user = owner.is_none_or(|o| o.eq_ignore_ascii_case(&login));
    let mut organisations: Vec<String> = Vec::new();
    if !owner_is_user && let Some(owner) = owner {
        organisations.push(owner.to_owned());
    }
    if classic {
        for found in organisations_of(run, api).await? {
            if !organisations.iter().any(|o| o.eq_ignore_ascii_case(&found)) {
                organisations.push(found);
            }
        }
    }
    for organisation in organisations {
        run.namespace(&organisation);
        let Some(segment) = path_segment(&organisation) else {
            run.unreadable(
                &organisation,
                "GitHub named this organisation in a form no API path can carry.",
            );
            continue;
        };
        walk_github(
            run,
            format!("{api}/orgs/{segment}/repos?type=all&sort=full_name&per_page=100"),
            &organisation,
            false,
        )
        .await?;
    }
    if classic || owner_is_user {
        run.namespace(&login);
        walk_github(run, format!("{api}{GITHUB_USER_REPOS}"), &login, true).await?;
    }
    Ok(())
}

async fn organisations_of(run: &mut Run<'_>, api: &str) -> Result<Vec<String>, Stop> {
    let mut found = Vec::new();
    let mut url = Some(format!("{api}{GITHUB_USER_ORGS}"));
    while let Some(current) = url {
        let answer = run.pager.get(&current).await?;
        match answer.status {
            200 => {}
            401 => return Err(rejected("GitHub")),
            status => {
                run.withheld(&format!("GitHub refused to list the organisations this token belongs to (HTTP {status} — a classic token needs read:org for it): only the connection's owner and the user's own repositories were listed."));
                return Ok(found);
            }
        }
        if let Some(ids) = answer
            .header("x-github-sso")
            .and_then(withheld_organisations)
        {
            run.withheld(&format!(
                "GitHub left out {} (id {}) enforcing SAML single sign-on this token is not authorised for: authorise the token for each on GitHub, then discover again.",
                if ids.len() == 1 { "1 organisation".to_owned() } else { format!("{} organisations", ids.len()) },
                ids.join(", ")
            ));
        }
        let items = list_of(
            &answer,
            "GitHub answered the list of organisations with no list.".to_owned(),
        )?;
        found.extend(items.iter().filter_map(|org| {
            org.get("login")
                .and_then(Value::as_str)
                .filter(|l| !l.trim().is_empty())
                .map(str::to_owned)
        }));
        url = Run::next(&answer, &current, false);
    }
    Ok(found)
}

/// Every page of one owner's repositories; a refusal on any page makes the owner unreadable, not the run failed.
async fn walk_github(
    run: &mut Run<'_>,
    first: String,
    namespace: &str,
    personal: bool,
) -> Result<(), Stop> {
    let mut url = Some(first);
    while let Some(current) = url {
        let answer = run.pager.get(&current).await?;
        match answer.status {
            200 => {}
            401 => return Err(rejected("GitHub")),
            status => {
                run.unreadable(
                    namespace,
                    &github_refusal(status, answer.header("x-github-sso"), personal),
                );
                return Ok(());
            }
        }
        let items = list_of(
            &answer,
            format!("GitHub answered the repositories of {namespace} with no list."),
        )?;
        let page = items
            .iter()
            .map(|r| github_repository(r, namespace, personal))
            .collect();
        run.repositories(page).await?;
        url = Run::next(&answer, &current, false);
    }
    Ok(())
}

/// Where one branch of one repository is asked about. GitLab addresses a project by its id and the name as one
/// segment — `release/2.x` is `release%2F2.x`; GitHub by owner and name, which the listing gave as the full path.
/// `None` when a part cannot be carried by a path: no answer, so unknown.
fn branch_url(kind: ForgeKind, api: &str, question: &BranchQuestion, name: &str) -> Option<String> {
    let branch = path_segment(name)?;
    match kind {
        ForgeKind::Gitlab => {
            let project = path_segment(&question.forge_id)?;
            Some(format!(
                "{api}/projects/{project}/repository/branches/{branch}"
            ))
        }
        ForgeKind::Github => {
            let (owner, repository) = question.full_path.split_once('/')?;
            Some(format!(
                "{api}/repos/{}/{}/branches/{branch}",
                path_segment(owner)?,
                path_segment(repository)?
            ))
        }
    }
}

/// Which tracked branches each repository the listing wants read has, asked of the forge but the default branch,
/// which it already named. A 404 is "no such branch" — the repository was listed by this very run; a 403 (a
/// GitLab Guest, who may not read the code), a redirect (a repository renamed between the listing and the
/// question) or any other status is no answer, and one unknown answer makes the repository's whole reading
/// unknown: its other names are not asked, nothing would be stored of them. A rejected token fails the run.
async fn read_branches(run: &mut Run<'_>, api: &str, kind: ForgeKind) -> Result<(), Stop> {
    let tracked = run.state.work.tracked_branches.clone();
    if tracked.names().is_empty() {
        return Ok(());
    }
    let asked = tracked.asked();
    let wanted = std::mem::take(&mut run.branches);
    for (done, question) in wanted.iter().enumerate() {
        let mut present: Vec<&str> = Vec::new();
        let mut unknown = false;
        for name in tracked.names() {
            let answer = if question.default_branch.as_deref() == Some(name.as_str()) {
                Answer::Present
            } else if let Some(url) = branch_url(kind, api, question, name) {
                match run.pager.get(&url).await {
                    Ok(response) => match response.status {
                        200 => Answer::Present,
                        404 => Answer::Absent,
                        401 => {
                            return Err(rejected(match kind {
                                ForgeKind::Gitlab => "GitLab",
                                ForgeKind::Github => "GitHub",
                            }));
                        }
                        _ => Answer::Unknown,
                    },
                    Err(
                        stopped @ (PagerFailure::RateLimited { .. }
                        | PagerFailure::Deadline(_)
                        | PagerFailure::Unavailable(_)),
                    ) => {
                        let left = wanted.len() - done;
                        let why = match stopped {
                            PagerFailure::RateLimited { .. } => {
                                "a rate limit longer than the run waits"
                            }
                            PagerFailure::Deadline(_) => "the run's time bound",
                            _ => "the forge stopped answering",
                        };
                        tracing::info!(
                            discovery = run.pager.renewal.discovery,
                            "Forge discovery: the tracked branches of {left} repositories left for the next run ({why})."
                        );
                        run.branches_left = Some(branches::left_sentence(left, why));
                        return Ok(());
                    }
                    Err(other) => return Err(other.into()),
                }
            } else {
                Answer::Unknown
            };
            match answer {
                Answer::Present => present.push(name),
                Answer::Absent => {}
                Answer::Unknown => {
                    unknown = true;
                    break;
                }
            }
        }
        let read = (!unknown).then(|| branches::encode(Some(&present)).unwrap_or_default());
        store::set_tracked_branches(
            &run.state.db,
            run.connection,
            &question.forge_id,
            read.as_deref(),
            &asked,
            question.activity,
        )
        .await?;
    }
    Ok(())
}

/// Carries out the run `owner` claimed, to its end — or to the moment it learns the run is no longer its.
#[expect(clippy::too_many_lines)]
pub async fn execute(state: &AppState, id: i64, owner: &str) {
    let Ok(Some(stored)) = store::discovery_by_id(&state.db, id).await else {
        return;
    };
    if stored.claimed_by.as_deref() != Some(owner) {
        return;
    }
    let connection_id = stored.view.connection_id;
    let opened = open(state, connection_id).await;
    let (target, token) = match opened {
        Ok(opened) => opened,
        Err(Stop::Suspended) => {
            if matches!(store::give_back(&state.db, id, owner).await, Ok(true)) {
                tracing::info!(
                    discovery = id,
                    "Forge discovery left waiting: its forge's integration is disabled."
                );
            }
            return;
        }
        Err(stop) => {
            let progress = vectispire_storage::forges::Progress::default();
            finish(
                state,
                &stored,
                owner,
                stop,
                None,
                progress,
                &Default::default(),
            )
            .await;
            return;
        }
    };
    let now = state.clock.now();
    let credential = match target.address.edition.kind() {
        ForgeKind::Gitlab => vec![("PRIVATE-TOKEN".to_owned(), token.expose().to_owned())],
        ForgeKind::Github => vec![
            (
                "Authorization".to_owned(),
                format!("Bearer {}", token.expose()),
            ),
            (
                "X-GitHub-Api-Version".to_owned(),
                GITHUB_API_VERSION.to_owned(),
            ),
        ],
    };
    let mut run = Run {
        state,
        connection: connection_id,
        pager: Pager::new(
            state,
            &target,
            credential,
            now + MAX_DURATION,
            Renewal {
                discovery: id,
                owner: owner.to_owned(),
                renewed: now,
                progress: vectispire_storage::forges::Progress::default(),
            },
        ),
        namespaces: HashSet::new(),
        listed: HashSet::new(),
        unreadable: Vec::new(),
        withheld: Vec::new(),
        languages: Vec::new(),
        branches: Vec::new(),
        branches_left: None,
    };
    let api = target.address.api_root.clone();
    let kind = target.address.edition.kind();
    let listed = match kind {
        ForgeKind::Gitlab => list_gitlab(&mut run, &api).await,
        ForgeKind::Github => list_github(&mut run, &api, target.owner.as_deref()).await,
    };
    let listed = match listed {
        Ok(()) => read_branches(&mut run, &api, kind).await,
        stopped => stopped,
    };
    run.sync_progress();
    let progress = run.pager.progress();
    let read = Read {
        namespaces: run.namespaces.iter().map(|n| n.to_lowercase()).collect(),
        unreadable: run.unreadable.clone(),
        withheld: run.withheld.clone(),
        branches_left: run.branches_left.clone(),
    };
    let stop = match listed {
        Ok(()) => None,
        Err(Stop::Pager(PagerFailure::LeaseLost)) => {
            tracing::info!(
                discovery = id,
                "Forge discovery is no longer this instance's; left to its new owner."
            );
            return;
        }
        Err(stop) => Some(stop),
    };
    match stop {
        None => finish_completed(state, &stored, owner, &target, progress, &read).await,
        Some(stop) => finish(state, &stored, owner, stop, Some(&target), progress, &read).await,
    }
}

/// The connection as stored now, its token opened for this run alone.
async fn open(state: &AppState, connection: Uuid) -> Result<(Target, Secret), Stop> {
    let stored = store::connection(&state.db, connection)
        .await?
        .ok_or(Stop::Pager(PagerFailure::LeaseLost))?;
    // Before the token is decrypted: a disabled forge is handed nothing.
    if !integrations::is_enabled(&state.db, stored.kind.integration()).await? {
        return Err(Stop::Suspended);
    }
    // Checked current at every use: the TLS stack does not read an anchor's own dates.
    let trust = stored.trust(state.clock.now()).map_err(|unusable| {
        Stop::Listing(
            DiscoveryReason::ConnectionUnusable,
            format!("{unusable} Replace the CA on the connection."),
        )
    })?;
    let opened = state
        .keys
        .open(
            &stored.sealed_token,
            &Context::forge_connection(&connection.to_string()),
        )
        .await;
    let Some(token) = opened.into_plain() else {
        return Err(Stop::Listing(
            DiscoveryReason::ConnectionUnusable,
            "The connection's token can no longer be decrypted by any configured key: replace it on the connection.".to_owned(),
        ));
    };
    let address = stored
        .address()
        .map_err(|refused| Stop::Listing(DiscoveryReason::ConnectionUnusable, refused.0))?;
    Ok((
        Target {
            address,
            owner: stored.owner.clone(),
            policy: policy_of(stored.internal_network),
            trust,
        },
        token,
    ))
}

/// What a run read, for its comparison.
#[derive(Debug, Default)]
struct Read {
    namespaces: Vec<String>,
    unreadable: Vec<(String, UnreadableNamespace)>,
    withheld: Vec<UnreadableNamespace>,
    branches_left: Option<String>,
}

impl Read {
    fn recorded(&self) -> Vec<UnreadableNamespace> {
        self.unreadable
            .iter()
            .map(|(_, n)| n.clone())
            .chain(self.withheld.iter().cloned())
            .collect()
    }
}

async fn finish_completed(
    state: &AppState,
    stored: &store::StoredDiscovery,
    owner: &str,
    target: &Target,
    progress: vectispire_storage::forges::Progress,
    read: &Read,
) {
    let recorded = read.recorded();
    let unreadable: Vec<String> = read.unreadable.iter().map(|(k, _)| k.clone()).collect();
    let ending = Ending {
        state: DiscoveryState::Completed,
        reason: None,
        detail: match (&read.branches_left, unreadable_detail(&recorded)) {
            (None, detail) => detail,
            (Some(left), None) => Some(left.clone()),
            (Some(left), Some(detail)) => Some(format!("{left} {detail}")),
        }
        .map(|d| detail_column(&d)),
        rate_limit_reset_at: None,
        gone_within: (!read.withheld.is_empty()).then(|| {
            read.namespaces
                .iter()
                .filter(|n| !unreadable.contains(n))
                .cloned()
                .collect::<HashSet<_>>()
                .into_iter()
                .collect()
        }),
        unreadable,
        unreadable_column: UnreadableNamespace::encode(&recorded),
    };
    end(state, stored, owner, &ending, progress, Some(target)).await;
}

async fn finish(
    state: &AppState,
    stored: &store::StoredDiscovery,
    owner: &str,
    stop: Stop,
    target: Option<&Target>,
    progress: vectispire_storage::forges::Progress,
    read: &Read,
) {
    let (reason, detail, reset) = match stop {
        Stop::RepositoryBound(sentence) => (DiscoveryReason::RepositoryBound, sentence, None),
        Stop::Listing(reason, sentence) => (reason, sentence, None),
        Stop::Pager(PagerFailure::Deadline(_)) => (
            DiscoveryReason::TimeBound,
            format!(
                "The discovery reached its bound of {} minutes; what it listed is kept, nothing is marked gone.",
                MAX_DURATION.whole_minutes()
            ),
            None,
        ),
        Stop::Pager(PagerFailure::RateLimited { sentence, lifts_at }) => (
            DiscoveryReason::RateLimited,
            format!(
                "{sentence} What was listed is kept; run the discovery again once the limit lifts."
            ),
            Some(lifts_at),
        ),
        Stop::Pager(PagerFailure::CrossOrigin(sentence)) => {
            (DiscoveryReason::CrossOriginPage, sentence, None)
        }
        Stop::Pager(PagerFailure::Blocked(sentence)) => {
            (DiscoveryReason::DestinationBlocked, sentence, None)
        }
        Stop::Pager(PagerFailure::Unavailable(sentence)) => {
            (DiscoveryReason::ForgeUnavailable, sentence, None)
        }
        Stop::Pager(PagerFailure::Storage(error)) => {
            tracing::error!(discovery = stored.view.id, %error, "Forge discovery failed unexpectedly");
            (
                DiscoveryReason::InternalError,
                "The discovery stopped on an error this version did not foresee; the control plane's log has it.".to_owned(),
                None,
            )
        }
        Stop::Pager(PagerFailure::LeaseLost) | Stop::Suspended => return,
    };
    let recorded = read.recorded();
    let ending = Ending {
        state: reason.state(),
        reason: Some(reason),
        detail: Some(detail_column(&detail)),
        rate_limit_reset_at: reset,
        gone_within: None,
        unreadable: Vec::new(),
        unreadable_column: UnreadableNamespace::encode(&recorded),
    };
    end(state, stored, owner, &ending, progress, target).await;
}

async fn end(
    state: &AppState,
    stored: &store::StoredDiscovery,
    owner: &str,
    ending: &Ending,
    progress: vectispire_storage::forges::Progress,
    target: Option<&Target>,
) {
    let id = stored.view.id;
    let ended = store::finish(
        &state.db,
        stored.view.connection_id,
        id,
        owner,
        ending,
        progress,
        state.clock.now(),
    )
    .await;
    match ended {
        Ok(true) => {
            tracing::info!(discovery = id, state = %ending.state, reason = ?ending.reason.map(DiscoveryReason::wire_name), "Forge discovery ended");
            if let Some(reason) = ending.reason.filter(|r| r.security_event()) {
                let where_ = target.map_or_else(
                    || format!("connection {}", stored.view.connection_id),
                    Target::where_,
                );
                state
                    .audit(
                        Record::new(
                            AuditOperation::ForgeConnectionRefused,
                            stored.view.connection_id.to_string(),
                            format!(
                                "Forge discovery {id} stopped ({}, {where_}): {}",
                                reason.wire_name(),
                                ending.detail.clone().unwrap_or_default()
                            ),
                        )
                        .by(stored.view.requested_by.clone()),
                    )
                    .await;
            }
        }
        Ok(false) => {}
        Err(error) => tracing::error!(discovery = id, %error, "Forge discovery could not be ended"),
    }
}

/// The forge kinds switched off.
async fn suspended(state: &AppState) -> vectispire_storage::Result<Vec<ForgeKind>> {
    let mut off = Vec::new();
    for kind in ForgeKind::ALL {
        if !integrations::is_enabled(&state.db, kind.integration()).await? {
            off.push(*kind);
        }
    }
    Ok(off)
}

async fn recover(state: &AppState) -> vectispire_storage::Result<()> {
    store::recover_lapsed(
        &state.db,
        state.clock.now(),
        MAX_ATTEMPTS,
        &format!("The instances that took this discovery stopped answering {MAX_ATTEMPTS} times before it ended. What it listed is kept; request it again."),
    )
    .await
    .map(drop)
}

/// Takes the oldest waiting run of a connection whose forge is enabled.
async fn claim(state: &AppState) -> vectispire_storage::Result<Option<i64>> {
    let off = suspended(state).await?;
    let now = state.clock.now();
    for id in store::waiting(&state.db, &off, CANDIDATES).await? {
        if store::take(
            &state.db,
            id,
            state.work.instance.claimant("discovery").as_str(),
            now,
            now + LEASE,
        )
        .await?
        {
            return Ok(Some(id));
        }
    }
    Ok(None)
}

/// The turn on the calling task, run to the end of the queue — what the tick does, without the pool, so a test
/// observes the same claim and the same execution. How many runs it carried out.
pub async fn drain(state: &AppState) -> usize {
    if let Err(error) = recover(state).await {
        tracing::error!(%error, "The discovery turn failed");
        return 0;
    }
    // A run is carried out once a turn: one given back — its forge switched off meanwhile — waits for the
    // next turn rather than being taken again at once.
    let mut carried: Vec<i64> = Vec::new();
    while let Ok(Some(id)) = claim(state).await {
        if carried.contains(&id) {
            break;
        }
        execute(
            state,
            id,
            state.work.instance.claimant("discovery").as_str(),
        )
        .await;
        carried.push(id);
    }
    carried.len()
}

async fn dispatch_available<C, CFut, R, RFut>(
    tasks: &tokio_util::task::TaskTracker,
    shutdown: &tokio_util::sync::CancellationToken,
    slots: &Arc<Semaphore>,
    mut claim_next: C,
    mut run_claimed: R,
) where
    C: FnMut() -> CFut,
    CFut: Future<Output = vectispire_storage::Result<Option<i64>>>,
    R: FnMut(i64) -> RFut,
    RFut: Future<Output = ()> + Send + 'static,
{
    while let Ok(permit) = Arc::clone(slots).try_acquire_owned() {
        match claim_next().await {
            Ok(Some(id)) => {
                crate::maintenance::spawn_in_slot(
                    tasks,
                    shutdown.clone(),
                    permit,
                    "forge-discovery",
                    id,
                    run_claimed(id),
                );
            }
            Ok(None) => break,
            Err(error) => {
                tracing::error!(%error, "The discovery turn failed");
                break;
            }
        }
    }
}

/// The worker for the life of the process: every five seconds, the lapsed runs recovered and what the pool
/// has room for claimed and carried out.
pub(crate) fn spawn(
    state: AppState,
    pulse: crate::maintenance::Pulse,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let slots = Arc::new(Semaphore::new(CONCURRENCY));
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            pulse.beat(tick.period());
            if let Err(error) = recover(&state).await {
                tracing::error!(%error, "The discovery turn failed");
                continue;
            }
            dispatch_available(
                &state.work.tasks,
                &state.work.shutdown,
                &slots,
                || claim(&state),
                |id| {
                    let run_state = state.clone();
                    async move {
                        execute(
                            &run_state,
                            id,
                            run_state.work.instance.claimant("discovery").as_str(),
                        )
                        .await;
                    }
                },
            )
            .await;
        }
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic)]

    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio_util::sync::CancellationToken;
    use tokio_util::task::TaskTracker;

    #[tokio::test]
    async fn a_panicking_discovery_task_releases_its_concurrency_slot() {
        let tasks = TaskTracker::new();
        let shutdown = CancellationToken::new();
        let slots = Arc::new(Semaphore::new(1));
        let queue = Arc::new(Mutex::new(VecDeque::from([101_i64, 102_i64])));
        let finished = Arc::new(AtomicUsize::new(0));

        // First turn with concurrency=1 claims run 101, which panics.
        {
            let queue = Arc::clone(&queue);
            let finished = Arc::clone(&finished);
            dispatch_available(
                &tasks,
                &shutdown,
                &slots,
                move || {
                    let next = queue.lock().expect("lock").pop_front();
                    async move { Ok(next) }
                },
                move |id| {
                    let finished = Arc::clone(&finished);
                    async move {
                        if id == 101 {
                            panic!("simulated forge discovery panic");
                        }
                        finished.fetch_add(1, Ordering::SeqCst);
                    }
                },
            )
            .await;
        }

        // Wait for the panicking task to unwind; its permit must return so run 102 can be dispatched.
        for _ in 0..50 {
            if slots.available_permits() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(
            slots.available_permits(),
            1,
            "panicking discovery task must release its concurrency slot"
        );

        // Second turn claims and completes run 102 in the recovered slot.
        {
            let queue = Arc::clone(&queue);
            let finished = Arc::clone(&finished);
            dispatch_available(
                &tasks,
                &shutdown,
                &slots,
                move || {
                    let next = queue.lock().expect("lock").pop_front();
                    async move { Ok(next) }
                },
                move |_id| {
                    let finished = Arc::clone(&finished);
                    async move {
                        finished.fetch_add(1, Ordering::SeqCst);
                    }
                },
            )
            .await;
        }

        assert!(crate::pipeline::drain(&tasks, std::time::Duration::from_secs(1)).await);
        assert_eq!(finished.load(Ordering::SeqCst), 1);
    }
}
