//! A listing read page by page — Java's `OutboundPager`. Opened for one API root, used by one run: a discovery,
//! whose lease it renews ([`Renewal`]), or a change-review reading, which holds none ([`Unleased`]).
//!
//! **Before anything is sent**: the URL held to the root's origin and path ([`same_origin`]), the deadline,
//! the run's lease renewed when it is due. **Then**: a 5xx or no answer retried three times with back-off
//! (one, two, four seconds); a rate limit waited out up to the bound and sent again, a longer one ending the
//! run partial with when it lifts; every other status handed back for the lister to read.

use super::probe::{Target, get};
use crate::send::SendError;
use crate::state::AppState;
use vectispire_domain::forges::discovery::{LEASE, MAX_RATE_LIMIT_WAIT, RENEWAL};
use vectispire_domain::forges::listing::{rate_limited, rate_wait, same_origin};
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_storage::forges::{self as store, Progress};

const RETRIES: u32 = 3;

/// Why a listing stopped.
#[derive(Debug)]
pub enum PagerFailure {
    /// A next page elsewhere: nothing was sent there — a security event.
    CrossOrigin(String),
    /// The guard refused the address — a security event.
    Blocked(String),
    /// A rate limit asked for longer than a listing waits.
    RateLimited {
        sentence: String,
        lifts_at: Instant,
    },
    /// The listing reached its time bound.
    Deadline(String),
    /// The forge did not answer, three retries over.
    Unavailable(String),
    /// The run is no longer this instance's.
    LeaseLost,
    Storage(vectispire_storage::StorageError),
}

impl From<vectispire_storage::StorageError> for PagerFailure {
    fn from(error: vectispire_storage::StorageError) -> Self {
        Self::Storage(error)
    }
}

/// The run's lease and progress, renewed before the requests it makes.
#[derive(Debug)]
pub struct Renewal {
    pub discovery: i64,
    pub owner: String,
    pub renewed: Instant,
    pub progress: Progress,
}

/// What a run holds while it pages: a lease to renew before its requests, or nothing.
pub trait Held: Send + std::fmt::Debug {
    /// Called before each request, with how long the pager slept on rate limits so far.
    fn before_request(
        &mut self,
        state: &AppState,
        waited: Duration,
    ) -> impl std::future::Future<Output = Result<(), PagerFailure>> + Send;
}

/// A change-review reading: claimed by a conditional update beforehand, it renews nothing while it pages.
#[derive(Debug, Clone, Copy, Default)]
pub struct Unleased;

impl Held for Unleased {
    async fn before_request(&mut self, _: &AppState, _: Duration) -> Result<(), PagerFailure> {
        Ok(())
    }
}

impl Held for Renewal {
    async fn before_request(
        &mut self,
        state: &AppState,
        waited: Duration,
    ) -> Result<(), PagerFailure> {
        if state.clock.now() - self.renewed >= RENEWAL {
            self.renew(state, waited).await?;
        }
        self.progress.requests += 1;
        Ok(())
    }
}

impl Renewal {
    async fn renew(&mut self, state: &AppState, waited: Duration) -> Result<(), PagerFailure> {
        let now = state.clock.now();
        let progress = Progress {
            waited_seconds: waited.whole_seconds(),
            ..self.progress
        };
        if !store::renew(
            &state.db,
            self.discovery,
            &self.owner,
            now + LEASE,
            progress,
        )
        .await?
        {
            return Err(PagerFailure::LeaseLost);
        }
        self.renewed = now;
        Ok(())
    }
}

/// One run's pager.
#[derive(Debug)]
pub struct Pager<'a, H: Held = Renewal> {
    state: &'a AppState,
    target: &'a Target,
    label: String,
    credential: Vec<(String, String)>,
    deadline: Instant,
    /// The longest rate limit waited out rather than ending the run.
    max_rate_limit_wait: Duration,
    pub renewal: H,
    waited: Duration,
}

impl<'a, H: Held> Pager<'a, H> {
    #[must_use]
    pub fn new(
        state: &'a AppState,
        target: &'a Target,
        credential: Vec<(String, String)>,
        deadline: Instant,
        renewal: H,
    ) -> Self {
        Self {
            state,
            target,
            label: target.where_(),
            credential,
            deadline,
            max_rate_limit_wait: MAX_RATE_LIMIT_WAIT,
            renewal,
            waited: Duration::ZERO,
        }
    }

    /// The longest rate limit this pager waits out; a longer one ends the run.
    #[must_use]
    pub const fn waiting_at_most(mut self, wait: Duration) -> Self {
        self.max_rate_limit_wait = wait;
        self
    }

    /// The next page's URL, resolved against `url` when the forge wrote it relative; `None` on the last
    /// page. Not checked here: [`Self::get`] refuses it before anything is sent if it leads elsewhere.
    #[must_use]
    pub fn next(response: &crate::pinned::Response, url: &str, gitlab: bool) -> Option<String> {
        let link = response.joined("link");
        let target = if gitlab {
            vectispire_domain::forges::listing::gitlab_next(
                link.as_deref(),
                response.header("x-next-page"),
                url,
            )
        } else {
            vectispire_domain::forges::listing::link_next(link.as_deref())
        };
        target.map(|target| vectispire_domain::forges::listing::resolve(url, &target))
    }

    fn before_deadline(&self, ahead: Duration) -> Result<(), PagerFailure> {
        if self.state.clock.now() + ahead >= self.deadline {
            return Err(PagerFailure::Deadline(format!(
                "{}: the listing reached its time bound.",
                self.label
            )));
        }
        Ok(())
    }

    /// Fetches one page of the pager's origin, the credential attached — whatever its status but a 5xx or a
    /// rate limit.
    ///
    /// # Errors
    /// [`PagerFailure`].
    pub async fn get(&mut self, url: &str) -> Result<crate::pinned::Response, PagerFailure> {
        same_origin(&self.label, &self.target.address.api_root, url)
            .map_err(|e| PagerFailure::CrossOrigin(e.to_string()))?;
        let mut failures = 0;
        loop {
            self.before_deadline(Duration::ZERO)?;
            self.renewal.before_request(self.state, self.waited).await?;
            let answer = match get(self.state, self.target, url, &self.label, &self.credential)
                .await
            {
                Ok(answer) => answer,
                Err(SendError::Refused(sentence)) => return Err(PagerFailure::Blocked(sentence)),
                Err(unanswered) => {
                    failures = self.back_off(failures, unanswered.to_string()).await?;
                    continue;
                }
            };
            if answer.status / 100 == 5 {
                let sentence = format!("{}: HTTP {}.", self.label, answer.status);
                failures = self.back_off(failures, sentence).await?;
                continue;
            }
            let header = |name: &str| answer.header(name).map(str::to_owned);
            if rate_limited(answer.status, header) {
                let now = self.state.clock.now();
                let wait = rate_wait(header, now).unwrap_or(self.max_rate_limit_wait);
                if wait > self.max_rate_limit_wait {
                    return Err(PagerFailure::RateLimited {
                        sentence: format!(
                            "{}: rate limited for {} s, longer than the {} s a listing waits.",
                            self.label,
                            wait.whole_seconds(),
                            self.max_rate_limit_wait.whole_seconds()
                        ),
                        lifts_at: now + wait,
                    });
                }
                // At least a second: a limit lifting "now" by the server's clock is often a second ahead.
                let slept = if wait < Duration::seconds(1) {
                    Duration::seconds(1)
                } else {
                    wait
                };
                self.before_deadline(slept)?;
                tokio::time::sleep(std::time::Duration::from_secs(
                    u64::try_from(slept.whole_seconds()).unwrap_or(1),
                ))
                .await;
                self.waited += slept;
                continue;
            }
            return Ok(answer);
        }
    }

    async fn back_off(&mut self, failures: u32, sentence: String) -> Result<u32, PagerFailure> {
        if failures >= RETRIES {
            return Err(PagerFailure::Unavailable(sentence));
        }
        let pause = Duration::seconds(1_i64 << failures);
        self.before_deadline(pause)?;
        tokio::time::sleep(std::time::Duration::from_secs(1_u64 << failures)).await;
        Ok(failures + 1)
    }
}

impl Pager<'_, Renewal> {
    /// The progress as the run's row should say it now.
    #[must_use]
    pub fn progress(&self) -> Progress {
        Progress {
            waited_seconds: self.waited.whole_seconds(),
            ..self.renewal.progress
        }
    }

    /// Renews the lease and writes the progress, now.
    ///
    /// # Errors
    /// [`PagerFailure::LeaseLost`] when the run is another instance's.
    pub async fn renew(&mut self) -> Result<(), PagerFailure> {
        self.renewal.renew(self.state, self.waited).await
    }
}
