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

use super::pager::{Pager, PagerFailure, Renewal};
use super::probe::Target;
use crate::state::AppState;
use serde_json::Value;
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use uuid::Uuid;
use vectispire_crypto::{Context, SecretState, open_with_any};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::forges::discovery::{
    CANDIDATES, DiscoveredRepository, DiscoveryReason, DiscoveryState, LANGUAGE_LENGTH, LEASE,
    MAX_ATTEMPTS, MAX_DURATION, MAX_REPOSITORIES, UnreadableNamespace, detail_column,
    unreadable_detail,
};
use vectispire_domain::forges::listing::{
    GITHUB_USER, GITHUB_USER_ORGS, GITHUB_USER_REPOS, GITLAB_GROUPS, GITLAB_PROJECTS,
    github_refusal, github_repository, gitlab_next, gitlab_repository, link_next, main_language,
    path_segment, resolve, withheld_organisations,
};
use vectispire_domain::forges::{ForgeKind, GITHUB_API_VERSION, policy_of};
use vectispire_storage::audit::Record;
use vectispire_storage::forges::{self as store, Ending};
use vectispire_storage::integrations;

/// How often the worker looks for waiting runs.
pub const TICK: std::time::Duration = std::time::Duration::from_secs(5);
/// How many runs one instance carries out at once.
const CONCURRENCY: usize = 2;

/// What this instance calls itself in `claimed_by`: two instances on one host must not share a claim.
fn owner() -> &'static str {
    static OWNER: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    OWNER.get_or_init(|| {
        let host = std::env::var("HOSTNAME").unwrap_or_else(|_| "control-plane".to_owned());
        let host: String = host.chars().take(80).collect();
        format!(
            "{host}/discovery-{}",
            &Uuid::new_v4().simple().to_string()[..8]
        )
    })
}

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
        let link = response.joined("link");
        let target = if gitlab {
            gitlab_next(link.as_deref(), response.header("x-next-page"), url)
        } else {
            link_next(link.as_deref())
        };
        target.map(|target| resolve(url, &target))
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

/// Carries out the run `owner` claimed, to its end — or to the moment it learns the run is no longer its.
#[allow(clippy::too_many_lines)]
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
        ForgeKind::Gitlab => vec![("PRIVATE-TOKEN".to_owned(), token)],
        ForgeKind::Github => vec![
            ("Authorization".to_owned(), format!("Bearer {token}")),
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
    };
    let api = target.address.api_root.clone();
    let listed = match target.address.edition.kind() {
        ForgeKind::Gitlab => list_gitlab(&mut run, &api).await,
        ForgeKind::Github => list_github(&mut run, &api, target.owner.as_deref()).await,
    };
    run.sync_progress();
    let progress = run.pager.progress();
    let read = Read {
        namespaces: run.namespaces.iter().map(|n| n.to_lowercase()).collect(),
        unreadable: run.unreadable.clone(),
        withheld: run.withheld.clone(),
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
async fn open(state: &AppState, connection: Uuid) -> Result<(Target, String), Stop> {
    let stored = store::connection(&state.db, connection)
        .await?
        .ok_or(Stop::Pager(PagerFailure::LeaseLost))?;
    // Before the token is decrypted: a disabled forge is handed nothing.
    if !integrations::is_enabled(&state.db, stored.kind.integration()).await? {
        return Err(Stop::Suspended);
    }
    if stored.ca_pem.is_some() {
        return Err(Stop::Listing(
            DiscoveryReason::ConnectionUnusable,
            "A CA is pinned for this server, and this build does not honour a pinned CA yet: nothing is listed rather than trusting the runtime's store instead.".to_owned(),
        ));
    }
    let opened = open_with_any(
        &state.keys,
        &stored.sealed_token,
        &Context::forge_connection(&connection.to_string()),
    );
    if opened.state == SecretState::Unreadable {
        return Err(Stop::Listing(
            DiscoveryReason::ConnectionUnusable,
            "The connection's token can no longer be decrypted by any configured key: replace it on the connection.".to_owned(),
        ));
    }
    let address = stored
        .address()
        .map_err(|refused| Stop::Listing(DiscoveryReason::ConnectionUnusable, refused.0))?;
    Ok((
        Target {
            address,
            owner: stored.owner.clone(),
            policy: policy_of(stored.internal_network),
            ca_pinned: false,
        },
        opened.plain,
    ))
}

/// What a run read, for its comparison.
#[derive(Debug, Default)]
struct Read {
    namespaces: Vec<String>,
    unreadable: Vec<(String, UnreadableNamespace)>,
    withheld: Vec<UnreadableNamespace>,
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
        detail: unreadable_detail(&recorded).map(|d| detail_column(&d)),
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
        if store::take(&state.db, id, owner(), now, now + LEASE).await? {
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
        execute(state, id, owner()).await;
        carried.push(id);
    }
    carried.len()
}

/// The worker for the life of the process: every five seconds, the lapsed runs recovered and what the pool
/// has room for claimed and carried out.
pub fn spawn(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let in_flight = Arc::new(AtomicUsize::new(0));
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if let Err(error) = recover(&state).await {
                tracing::error!(%error, "The discovery turn failed");
                continue;
            }
            while in_flight.load(Ordering::SeqCst) < CONCURRENCY {
                match claim(&state).await {
                    Ok(Some(id)) => {
                        in_flight.fetch_add(1, Ordering::SeqCst);
                        let state = state.clone();
                        let in_flight = Arc::clone(&in_flight);
                        tokio::spawn(async move {
                            execute(&state, id, owner()).await;
                            in_flight.fetch_sub(1, Ordering::SeqCst);
                        });
                    }
                    Ok(None) => break,
                    Err(error) => {
                        tracing::error!(%error, "The discovery turn failed");
                        break;
                    }
                }
            }
        }
    })
}
