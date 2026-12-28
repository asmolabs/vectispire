//! The change-review readings at work (decision 0037, lot G3) — Java's `ForgeReviewService`, `ChangeReviewTask`,
//! `GitLabReviewReader` and `GitHubReviewReader`: through each repository's forge connection, how changes reach the
//! branches the checklists' `change_review` lines ask about, kept for the rule to read without calling the forge.
//! Called by the hourly maintenance turn ([`spawn`], started by [`crate::maintenance::spawn`]) and by nothing
//! else — never on a request: a reading is pages of merge requests and a request per change.
//!
//! **Which repositories**: those the lines ask about, for their branch, as far back as the widest window bound
//! to them; a reading no line asks for any more is deleted. Each is read again once older than the bounds'
//! refresh, or narrower than the window now asked. **Which forge**: the connection that imported the target, else
//! one whose snapshot lists a repository with the target's URL identity, by the forge's id; neither, the reading
//! says `unlinked`. **Which branch, when the line names none**: the one the target scans, and the default branch
//! the forge names only for a target that names none. An import may make one target per branch of a repository
//! (decision 0037 §5), filed in one project and so measured by the same line: reading the default branch for each
//! would vouch for `develop` with the reviews of `master`. The row stays keyed by the line's branch.
//!
//! **One instance reads each**: a reading is claimed by a conditional update first, and only the instance that
//! changed the row calls the forge. **No transaction around a forge**. **A reading that did not happen leaves the
//! previous one** — a long rate limit, the deadline, a forge that does not answer: the claim is let go. A refusal
//! is a reading, written as one. **A suspended connection is sent nothing** (decision 0040 §2): the claim is let
//! go with the link noted, the stored reading kept, and the turn says so once.
//!
//! **Every request through the pinned door** ([`Pager`] over [`crate::pinned::OutboundHttp`]): the guard asked at
//! each one under the connection's policy, the connection's pinned CA alone when it has one — checked current
//! at every reading —, the next page held to the forge's API origin before it is sent.

use super::pager::{Pager, PagerFailure, Unleased};
use super::probe::Target;
use crate::state::AppState;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap, HashSet};
use vectispire_crypto::Context;
use vectispire_domain::checklists::measurement::{
    ChangeReviewEvidence, MergedChange, ReviewHistory, ReviewSettings,
};
use vectispire_domain::forges::listing::path_segment;
use vectispire_domain::forges::reviews::{
    self as rules, GithubSettings, GitlabPush, ReviewBounds, ReviewState, UNLINKED, Wanted,
    elements, instant, int, non_blank, path, plain_text, text,
};
use vectispire_domain::forges::{ForgeKind, GITHUB_API_VERSION, policy_of};
use vectispire_domain::repository_url;
use vectispire_kernel::digest::sha256_hex;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::secret::Secret;
use vectispire_storage::forge_reviews::{self as store, Link, Written};
use vectispire_storage::{forges, integrations};

/// What one forge said about a project's branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reading {
    /// The forge answered about the project: each source read or saying why not.
    Read(ChangeReviewEvidence),
    /// The forge would not answer about the project at all.
    Unreadable(String),
}

/// Why a reading did not happen.
#[derive(Debug)]
pub enum Failed {
    Pager(PagerFailure),
    /// The forge answered a listing with something that is not one.
    NoList(&'static str),
}

impl From<PagerFailure> for Failed {
    fn from(failure: PagerFailure) -> Self {
        Self::Pager(failure)
    }
}

/// A source read, unread with its reason, or the token rejected — which makes the whole reading unreadable.
enum Source<T> {
    Read(T),
    Unread(String),
    Rejected,
}

/// What became of one claimed reading.
enum Outcome {
    Written,
    LetGo,
    Suspended,
}

fn body(response: &crate::pinned::Response) -> Option<Value> {
    serde_json::from_str(&response.body).ok()
}

/// The headers that authenticate `token` to the forge's API, attached by the pager to its origin alone.
fn credential(kind: ForgeKind, token: &Secret) -> Vec<(String, String)> {
    match kind {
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
    }
}

/// One turn: the readings no line asks for deleted, then every due reading read, up to the turn's bounds. How many
/// readings were written.
pub async fn read_due(state: &AppState, bounds: &ReviewBounds) -> usize {
    match turn(state, bounds).await {
        Ok(written) => {
            if written > 0 {
                tracing::info!(written, "change-review readings of forge projects written");
            }
            written
        }
        Err(error) => {
            tracing::warn!(%error, "change-review readings skipped");
            0
        }
    }
}

async fn turn(
    state: &AppState,
    bounds: &ReviewBounds,
) -> Result<usize, vectispire_storage::StorageError> {
    let turn_ends = state.clock.now() + bounds.turn_duration;
    let uses = store::bound_rules(&state.db).await?;
    let projects: Vec<i64> = uses
        .iter()
        .map(|(project, _)| *project)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let members = store::project_repositories(&state.db, &projects).await?;
    let wanted = rules::wanted(&uses, &members);
    sweep(state, &wanted).await?;
    if wanted.is_empty() {
        return Ok(0);
    }
    // Only once a reading is due: matching by URL walks every snapshot, and most turns read nothing.
    let mut linked: Option<HashMap<i64, Link>> = None;
    let mut scanned: Option<HashMap<i64, Option<String>>> = None;
    let mut suspended: BTreeSet<ForgeKind> = BTreeSet::new();
    let (mut written, mut skipped) = (0, 0);
    for want in &wanted {
        let now = state.clock.now();
        if written >= bounds.max_readings || now >= turn_ends {
            tracing::info!(
                written,
                "change-review readings: the turn's bound was reached; the rest at the next"
            );
            break;
        }
        let Some(id) = store::row(
            &state.db,
            want.repository_id,
            want.stored_branch(),
            want.window_days,
        )
        .await?
        else {
            continue;
        };
        if !store::claim(
            &state.db,
            id,
            now,
            now + bounds.claim,
            now - bounds.refresh,
            want.window_days,
        )
        .await?
        {
            continue;
        }
        let links = match &linked {
            Some(links) => links,
            None => linked.insert(links(state, &wanted).await?),
        };
        let link = links.get(&want.repository_id).cloned();
        let branch = match &want.branch {
            Some(branch) => Some(branch.clone()),
            None => {
                let scanned = match &scanned {
                    Some(scanned) => scanned,
                    None => scanned.insert(scanned_branches(state, &wanted).await?),
                };
                scanned.get(&want.repository_id).cloned().flatten()
            }
        };
        let claimed = Claimed {
            id,
            want,
            branch: branch.as_deref(),
            link: link.as_ref(),
        };
        match read(state, bounds, &claimed, &mut suspended, turn_ends).await {
            Outcome::Written => written += 1,
            Outcome::Suspended => skipped += 1,
            Outcome::LetGo => {}
        }
    }
    if skipped > 0 {
        let keys: Vec<&str> = suspended.iter().map(|k| k.integration().key()).collect();
        tracing::info!(
            "Change-review readings: {skipped} not taken, the {} integration(s) disabled; their connections are suspended and their lines read no data until a governor re-enables them.",
            keys.join(", ")
        );
    }
    Ok(written)
}

/// The branch each target asked about with no branch of the line's scans, for those that name one.
async fn scanned_branches(
    state: &AppState,
    wanted: &[Wanted],
) -> Result<HashMap<i64, Option<String>>, vectispire_storage::StorageError> {
    let ids: Vec<i64> = wanted
        .iter()
        .filter(|w| w.branch.is_none())
        .map(|w| w.repository_id)
        .collect();
    vectispire_storage::forges::target_branches(&state.db, &ids).await
}

/// One claimed row and what to read for it: the branch — the line's, else the target's, else `None` for the
/// forge's default — and the forge it is read through.
struct Claimed<'a> {
    id: i64,
    want: &'a Wanted,
    branch: Option<&'a str>,
    link: Option<&'a Link>,
}

/// Deletes the readings of the repositories no line asks about — unbound, filed out of the project, or deleted.
async fn sweep(
    state: &AppState,
    wanted: &[Wanted],
) -> Result<(), vectispire_storage::StorageError> {
    let asked: HashSet<i64> = wanted.iter().map(|w| w.repository_id).collect();
    let unasked: Vec<i64> = store::repositories_read(&state.db)
        .await?
        .into_iter()
        .filter(|id| !asked.contains(id))
        .collect();
    store::delete_for(&state.db, &unasked).await?;
    Ok(())
}

/// Each target's link: its provenance first, then the snapshots' URLs by identity, only for the targets left.
async fn links(
    state: &AppState,
    wanted: &[Wanted],
) -> Result<HashMap<i64, Link>, vectispire_storage::StorageError> {
    let repositories: Vec<i64> = wanted
        .iter()
        .map(|w| w.repository_id)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut linked = store::import_links(&state.db, &repositories).await?;
    let left: Vec<i64> = repositories
        .into_iter()
        .filter(|id| !linked.contains_key(id))
        .collect();
    if left.is_empty() {
        return Ok(linked);
    }
    // Each snapshot row under the identities of both its clone URLs, the first in the store's order kept.
    let mut by_identity: HashMap<String, Link> = HashMap::new();
    for row in store::current_snapshot_urls(&state.db).await? {
        for url in [&row.http_url, &row.ssh_url].into_iter().flatten() {
            if let Some(identity) = repository_url::identity(url) {
                by_identity
                    .entry(identity)
                    .or_insert_with(|| row.link.clone());
            }
        }
    }
    for (id, url) in store::repository_urls(&state.db, &left).await? {
        if let Some(link) = repository_url::identity(&url).and_then(|i| by_identity.get(&i)) {
            linked.insert(id, link.clone());
        }
    }
    Ok(linked)
}

/// Reads one claimed row and writes what was read, or lets the claim go.
async fn read(
    state: &AppState,
    bounds: &ReviewBounds,
    claimed: &Claimed<'_>,
    suspended: &mut BTreeSet<ForgeKind>,
    turn_ends: Instant,
) -> Outcome {
    let (id, want) = (claimed.id, claimed.want);
    match attempt(state, bounds, claimed, suspended, turn_ends).await {
        Ok(outcome) => outcome,
        Err(error) => {
            tracing::error!(repository = want.repository_id, %error, "change-review reading failed unexpectedly");
            let _ = store::release(&state.db, id).await;
            Outcome::LetGo
        }
    }
}

async fn attempt(
    state: &AppState,
    bounds: &ReviewBounds,
    claimed: &Claimed<'_>,
    suspended: &mut BTreeSet<ForgeKind>,
    turn_ends: Instant,
) -> Result<Outcome, vectispire_storage::StorageError> {
    let (id, want, link) = (claimed.id, claimed.want, claimed.link);
    let now = state.clock.now();
    let write = |kind: ReviewState,
                 link: Option<&Link>,
                 reason: Option<String>,
                 evidence: Option<&ChangeReviewEvidence>| {
        Write {
            id,
            window_days: want.window_days,
            read_at: now,
            kind,
            link: link.cloned(),
            reason,
            evidence: evidence.map(ChangeReviewEvidence::json),
        }
        .to(state)
    };
    let Some(link) = link else {
        return write(ReviewState::Unlinked, None, Some(UNLINKED.to_owned()), None).await;
    };
    let Some(connection) = forges::connection(&state.db, link.connection).await? else {
        return write(ReviewState::Unlinked, None, Some(UNLINKED.to_owned()), None).await;
    };
    let kind = connection.kind;
    // Before the token is decrypted: a disabled forge is handed nothing. Asked per reading, not once per turn —
    // a switch made during a turn holds at once.
    if !integrations::is_enabled(&state.db, kind.integration()).await? {
        suspended.insert(kind);
        store::suspend(&state.db, id, link).await?;
        return Ok(Outcome::Suspended);
    }
    let unreadable = |why: String| Some(why);
    // Checked current at every use: the TLS stack does not read an anchor's own dates.
    let trust = match connection.trust(now) {
        Ok(trust) => trust,
        Err(unusable) => {
            let why = format!("{unusable} Replace the CA on the connection.");
            return write(ReviewState::Unreadable, Some(link), unreadable(why), None).await;
        }
    };
    let opened = state
        .keys
        .open(
            &connection.sealed_token,
            &Context::forge_connection(&link.connection.to_string()),
        )
        .await;
    let Some(token) = opened.into_plain() else {
        let why = "the connection's token can no longer be decrypted by any configured key: replace it on the connection".to_owned();
        return write(ReviewState::Unreadable, Some(link), unreadable(why), None).await;
    };
    let address = match connection.address() {
        Ok(address) => address,
        Err(refused) => {
            return write(
                ReviewState::Unreadable,
                Some(link),
                unreadable(refused.0),
                None,
            )
            .await;
        }
    };
    let target = Target {
        address,
        owner: connection.owner.clone(),
        policy: policy_of(connection.internal_network),
        trust,
    };
    let deadline = std::cmp::min(now + bounds.reading_duration, turn_ends);
    let since = now - Duration::days(want.window_days);
    let reading = read_project(
        state,
        &target,
        token,
        &link.forge_id,
        claimed.branch,
        Window {
            since,
            days: want.window_days,
            max_changes: bounds.max_changes,
            deadline,
            max_rate_limit_wait: bounds.max_rate_limit_wait,
        },
    )
    .await;
    match reading {
        Ok(Reading::Read(evidence)) => {
            write(ReviewState::Read, Some(link), None, Some(&evidence)).await
        }
        Ok(Reading::Unreadable(why)) => {
            write(ReviewState::Unreadable, Some(link), Some(why), None).await
        }
        // A next page elsewhere, an address the guard refuses: the forge's answer, written down.
        Err(Failed::Pager(PagerFailure::CrossOrigin(why) | PagerFailure::Blocked(why))) => {
            write(ReviewState::Unreadable, Some(link), Some(why), None).await
        }
        Err(Failed::Pager(PagerFailure::Storage(error))) => Err(error),
        Err(other) => {
            tracing::warn!(
                repository = want.repository_id,
                failure = ?other,
                "change-review reading did not happen; the previous one stands"
            );
            store::release(&state.db, id).await?;
            Ok(Outcome::LetGo)
        }
    }
}

/// A reading written: its state, its link, its reason or its evidence — the evidence's SHA-256 beside it.
struct Write {
    id: i64,
    window_days: i64,
    read_at: Instant,
    kind: ReviewState,
    link: Option<Link>,
    reason: Option<String>,
    evidence: Option<String>,
}

impl Write {
    async fn to(self, state: &AppState) -> Result<Outcome, vectispire_storage::StorageError> {
        let digest = self.evidence.as_deref().map(sha256_hex);
        store::write(
            &state.db,
            self.id,
            &Written {
                state: self.kind,
                link: self.link.as_ref(),
                window_days: self.window_days,
                read_at: self.read_at,
                reason: self.reason.as_deref(),
                evidence: self.evidence.as_deref().zip(digest.as_deref()),
            },
        )
        .await
        .map(|()| Outcome::Written)
    }
}

/// How far back a reading reaches, and its bounds.
#[derive(Debug, Clone, Copy)]
pub struct Window {
    /// The window's start: the changes merged from then on are read.
    pub since: Instant,
    pub days: i64,
    /// Past this many merged changes in the window, the history is cut short and says so.
    pub max_changes: usize,
    pub deadline: Instant,
    pub max_rate_limit_wait: Duration,
}

/// Reads one project's branch through `target` with `token` — the forge's reader, every request through one pager
/// opened on the API's origin.
///
/// # Errors
/// [`Failed`]: the reading did not happen.
pub async fn read_project(
    state: &AppState,
    target: &Target,
    token: Secret,
    forge_id: &str,
    branch: Option<&str>,
    window: Window,
) -> Result<Reading, Failed> {
    let kind = target.address.edition.kind();
    let mut pager = Pager::new(
        state,
        target,
        credential(kind, &token),
        window.deadline,
        Unleased,
    )
    .waiting_at_most(window.max_rate_limit_wait);
    let api = target.address.api_root.clone();
    match kind {
        ForgeKind::Gitlab => gitlab(&mut pager, &api, forge_id, branch, &window).await,
        ForgeKind::Github => github(&mut pager, &api, forge_id, branch, &window).await,
    }
}

// ------------------------------------------------------------------ GitLab

fn gitlab_rejected() -> Reading {
    Reading::Unreadable(
        "GitLab rejected the connection's token (HTTP 401): it is wrong, expired or revoked. Replace it on the connection."
            .to_owned(),
    )
}

/// GitLab's answer — gitlab.com, self-managed and Dedicated, Community Edition included, through `read_api`. The
/// settings are the paid tiers' (404 on the Community Edition, said and passed over); the history — merged merge
/// requests into the branch, then each one's `approved_by` — works on every edition.
async fn gitlab(
    pager: &mut Pager<'_, Unleased>,
    api: &str,
    forge_id: &str,
    wanted: Option<&str>,
    window: &Window,
) -> Result<Reading, Failed> {
    let Some(id) = path_segment(forge_id) else {
        return Ok(Reading::Unreadable(format!(
            "Project id \"{forge_id}\" cannot be named in a GitLab API path."
        )));
    };
    let project_url = format!("{api}/projects/{id}");
    let project = pager.get(&project_url).await?;
    match project.status {
        200 => {}
        401 => return Ok(gitlab_rejected()),
        other => {
            return Ok(Reading::Unreadable(format!(
                "GitLab does not show project {forge_id} to the connection's token (HTTP {other}): deleted, moved out of the token's reach, or its access revoked."
            )));
        }
    }
    let described = body(&project);
    let path_name = described.as_ref().map_or_else(
        || forge_id.to_owned(),
        |b| text(b.get("path_with_namespace"), forge_id),
    );
    let branch = wanted
        .map(str::to_owned)
        .or_else(|| non_blank(described.as_ref(), "default_branch"));
    let Some(branch) = branch else {
        return Ok(Reading::Unreadable(format!(
            "GitLab names no default branch for {path_name}: the repository is empty."
        )));
    };
    let Some(segment) = path_segment(&branch) else {
        return Ok(Reading::Unreadable(format!(
            "Branch \"{branch}\" of {path_name} cannot be named in a GitLab API path."
        )));
    };
    let settings = match gitlab_settings(pager, &project_url, &branch, &segment).await? {
        Source::Read(settings) => Ok(settings),
        Source::Unread(why) => Err(why),
        Source::Rejected => return Ok(gitlab_rejected()),
    };
    let history = match gitlab_history(pager, &project_url, &segment, window).await? {
        Source::Read(history) => Ok(history),
        Source::Unread(why) => Err(why),
        Source::Rejected => return Ok(gitlab_rejected()),
    };
    Ok(Reading::Read(rules::evidence(
        "gitlab",
        &path_name,
        &branch,
        window.days,
        settings,
        history,
    )))
}

async fn gitlab_settings(
    pager: &mut Pager<'_, Unleased>,
    project_url: &str,
    branch: &str,
    segment: &str,
) -> Result<Source<ReviewSettings>, Failed> {
    let configuration = pager.get(&format!("{project_url}/approvals")).await?;
    match configuration.status {
        200 => {}
        401 => return Ok(Source::Rejected),
        404 => {
            return Ok(Source::Unread(
                "GitLab answers no approval settings (HTTP 404): Community Edition or Free tier, which has no approval rule \u{2014} judged on the history".to_owned(),
            ));
        }
        other => {
            return Ok(Source::Unread(format!(
                "GitLab refused the approval settings to this token (HTTP {other})"
            )));
        }
    }
    // `true` means the author MAY approve; a field GitLab did not state is not "prevented".
    let author_prevented = matches!(
        path(
            body(&configuration).as_ref(),
            "merge_requests_author_approval"
        ),
        Some(Value::Bool(false))
    );
    let protection = pager
        .get(&format!("{project_url}/protected_branches/{segment}"))
        .await?;
    let Some(push) = GitlabPush::of(protection.status, body(&protection).as_ref()) else {
        return Ok(Source::Rejected);
    };
    let answered = pager
        .get(&format!("{project_url}/approval_rules?per_page=100"))
        .await?;
    let listed = match answered.status {
        200 => body(&answered),
        401 => return Ok(Source::Rejected),
        other => {
            return Ok(Source::Unread(format!(
                "GitLab refused the approval rules to this token (HTTP {other})"
            )));
        }
    };
    Ok(Source::Read(rules::gitlab_settings(
        branch,
        author_prevented,
        &push,
        elements(listed.as_ref()),
    )))
}

async fn gitlab_history(
    pager: &mut Pager<'_, Unleased>,
    project_url: &str,
    segment: &str,
    window: &Window,
) -> Result<Source<ReviewHistory>, Failed> {
    let mut merged: Vec<(String, Instant, String)> = Vec::new();
    let mut complete = true;
    let mut url = Some(format!(
        "{project_url}/merge_requests?state=merged&target_branch={segment}&updated_after={}&order_by=updated_at&sort=desc&per_page=100",
        window.since
    ));
    'pages: while let Some(current) = url {
        let page = pager.get(&current).await?;
        match page.status {
            200 => {}
            401 => return Ok(Source::Rejected),
            other => {
                return Ok(Source::Unread(format!(
                    "GitLab refused the merge requests to this token (HTTP {other}): it needs the read_api scope and at least the Reporter role on the project"
                )));
            }
        }
        let Some(Value::Array(requests)) = body(&page) else {
            return Err(Failed::NoList(
                "GitLab answered the merge requests with no list.",
            ));
        };
        for request in &requests {
            let at = instant(request.get("merged_at"))
                .or_else(|| instant(request.get("closed_at")))
                .or_else(|| instant(request.get("updated_at")));
            let Some(at) = at.filter(|at| *at >= window.since) else {
                continue;
            };
            if merged.len() == window.max_changes {
                complete = false;
                break 'pages;
            }
            merged.push((
                plain_text(request.get("iid")),
                at,
                text(path(request.get("author"), "id"), ""),
            ));
        }
        url = Pager::<Unleased>::next(&page, &current, true);
    }
    let mut changes = Vec::with_capacity(merged.len());
    for (iid, merged_at, author) in merged {
        let Some(segment) = path_segment(&iid) else {
            return Ok(Source::Unread(
                "GitLab answered a merge request without a number to ask its approvals by"
                    .to_owned(),
            ));
        };
        let approvals = pager
            .get(&format!("{project_url}/merge_requests/{segment}/approvals"))
            .await?;
        match approvals.status {
            200 => {}
            401 => return Ok(Source::Rejected),
            other => {
                return Ok(Source::Unread(format!(
                    "GitLab refused the approvals of !{iid} to this token (HTTP {other})"
                )));
            }
        }
        let (peer_approvals, author_approved) =
            rules::gitlab_approvals(body(&approvals).as_ref(), &author);
        changes.push(MergedChange {
            reference: format!("!{iid}"),
            merged_at,
            peer_approvals,
            author_approved,
        });
    }
    Ok(Source::Read(rules::history(complete, changes)))
}

// ------------------------------------------------------------------ GitHub

fn github_rejected() -> Reading {
    Reading::Unreadable(
        "GitHub rejected the connection's token (HTTP 401): it is wrong, expired or revoked. Replace it on the connection."
            .to_owned(),
    )
}

/// GitHub's answer — github.com, the data-residency cloud and Enterprise Server alike. The settings where the token
/// may read them (the rules of the branch, readable with Metadata: read; the classic protection, which needs
/// Administration: read — a 403 there written down); the history — closed pull requests into the branch until one
/// updated before the window, then each one's reviews.
async fn github(
    pager: &mut Pager<'_, Unleased>,
    api: &str,
    forge_id: &str,
    wanted: Option<&str>,
    window: &Window,
) -> Result<Reading, Failed> {
    let Some(id) = path_segment(forge_id) else {
        return Ok(Reading::Unreadable(format!(
            "Repository id \"{forge_id}\" cannot be named in a GitHub API path."
        )));
    };
    let repository = pager.get(&format!("{api}/repositories/{id}")).await?;
    match repository.status {
        200 => {}
        401 => return Ok(github_rejected()),
        other => {
            return Ok(Reading::Unreadable(format!(
                "GitHub does not show repository {forge_id} to the connection's token (HTTP {other}): deleted, transferred out of the token's reach, or its access revoked."
            )));
        }
    }
    let described = body(&repository);
    let Some(full_name) = non_blank(described.as_ref(), "full_name").filter(|n| n.contains('/'))
    else {
        return Ok(Reading::Unreadable(format!(
            "GitHub answered repository {forge_id} without its full name."
        )));
    };
    let Some(branch) = wanted
        .map(str::to_owned)
        .or_else(|| non_blank(described.as_ref(), "default_branch"))
    else {
        return Ok(Reading::Unreadable(format!(
            "GitHub names no default branch for {full_name}."
        )));
    };
    // The owner and the name, each a path segment of its own: both are the forge's text, and an owner carrying a
    // slash or a question mark would otherwise choose the endpoint asked.
    let (owner, name) = full_name.split_once('/').unwrap_or((&full_name, ""));
    let (Some(owner), Some(name), Some(segment)) = (
        path_segment(owner),
        path_segment(name),
        path_segment(&branch),
    ) else {
        return Ok(Reading::Unreadable(format!(
            "GitHub named repository {full_name} or its branch {branch} in a form no API path can carry."
        )));
    };
    let repo = format!("{api}/repos/{owner}/{name}");

    let mut read = GithubSettings::default();
    let rules_answer = pager
        .get(&format!("{repo}/rules/branches/{segment}?per_page=100"))
        .await?;
    match rules_answer.status {
        200 => read.from_rules = Some(GithubSettings::rules_required(body(&rules_answer).as_ref())),
        401 => return Ok(github_rejected()),
        other => read.unread.push(format!(
            "the rules of the branch not readable (HTTP {other})"
        )),
    }
    let protection = pager
        .get(&format!("{repo}/branches/{segment}/protection"))
        .await?;
    match protection.status {
        200 => {
            let found = body(&protection);
            read.from_protection = Some(int(
                path(
                    path(found.as_ref(), "required_pull_request_reviews"),
                    "required_approving_review_count",
                ),
                0,
            ));
            read.admins_bound = rules::boolean(
                path(path(found.as_ref(), "enforce_admins"), "enabled"),
                false,
            );
        }
        401 => return Ok(github_rejected()),
        // GitHub's "Branch not protected".
        404 => read.from_protection = Some(0),
        other => read.unread.push(format!(
            "the branch protection not readable (HTTP {other}): it needs Administration: read"
        )),
    }
    let settings = read.evidence(&branch).map_err(|e| e.to_string());
    let history = match github_history(pager, &repo, &segment, window).await? {
        Source::Read(history) => Ok(history),
        Source::Unread(why) => Err(why),
        Source::Rejected => return Ok(github_rejected()),
    };
    Ok(Reading::Read(rules::evidence(
        "github",
        &full_name,
        &branch,
        window.days,
        settings,
        history,
    )))
}

async fn github_history(
    pager: &mut Pager<'_, Unleased>,
    repo: &str,
    segment: &str,
    window: &Window,
) -> Result<Source<ReviewHistory>, Failed> {
    let mut merged: Vec<(i64, Instant, String)> = Vec::new();
    let mut complete = true;
    let mut url = Some(format!(
        "{repo}/pulls?state=closed&base={segment}&sort=updated&direction=desc&per_page=100"
    ));
    'pages: while let Some(current) = url {
        let page = pager.get(&current).await?;
        match page.status {
            200 => {}
            401 => return Ok(Source::Rejected),
            other => {
                return Ok(Source::Unread(format!(
                    "GitHub refused the pull requests to this token (HTTP {other}): a fine-grained token needs Pull requests: read"
                )));
            }
        }
        let Some(Value::Array(requests)) = body(&page) else {
            return Err(Failed::NoList(
                "GitHub answered the pull requests with no list.",
            ));
        };
        for request in &requests {
            // Sorted by update, newest first: everything after this one was updated before the window.
            if instant(request.get("updated_at")).is_some_and(|updated| updated < window.since) {
                break 'pages;
            }
            let Some(at) = instant(request.get("merged_at")).filter(|at| *at >= window.since)
            else {
                continue;
            };
            if merged.len() == window.max_changes {
                complete = false;
                break 'pages;
            }
            merged.push((
                int(request.get("number"), 0),
                at,
                text(path(request.get("user"), "id"), ""),
            ));
        }
        url = Pager::<Unleased>::next(&page, &current, false);
    }
    let mut changes = Vec::with_capacity(merged.len());
    for (number, merged_at, author) in merged {
        let mut reviews: Vec<Value> = Vec::new();
        let mut url = Some(format!("{repo}/pulls/{number}/reviews?per_page=100"));
        while let Some(current) = url {
            let page = pager.get(&current).await?;
            match page.status {
                200 => {}
                401 => return Ok(Source::Rejected),
                other => {
                    return Ok(Source::Unread(format!(
                        "GitHub refused the reviews of #{number} to this token (HTTP {other}): a fine-grained token needs Pull requests: read"
                    )));
                }
            }
            reviews.extend(elements(body(&page).as_ref()).iter().cloned());
            url = Pager::<Unleased>::next(&page, &current, false);
        }
        let (peer_approvals, author_approved) = rules::github_decisions(&reviews, &author);
        changes.push(MergedChange {
            reference: format!("#{number}"),
            merged_at,
            peer_approvals,
            author_approved,
        });
    }
    Ok(Source::Read(rules::history(complete, changes)))
}

/// How often the turn runs — Java's hourly maintenance cadence; each reading is due only every few hours, so most
/// turns cost a query and a few conditional updates.
pub(crate) const TICK: std::time::Duration = std::time::Duration::from_secs(3_600);

/// The hourly turn, on every instance: the claim gives each reading to one of them. Never fails.
pub(crate) fn spawn(
    state: AppState,
    pulse: crate::maintenance::Pulse,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let bounds = ReviewBounds::default();
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            pulse.beat(tick.period());
            read_due(&state, &bounds).await;
        }
    })
}
