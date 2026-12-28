//! endoflife.date, fetched and cached — the I/O half of Java's `EndOfLifeService` (the rules are
//! [`vectispire_domain::end_of_life`]).
//!
//! **Only an answer is cached, never an outage.** Java once cached a failure as an empty index for the
//! whole day: one unreachable minute blinded the step for 24 hours and — while the step still answered an
//! empty list — resolved every end-of-life issue on each scan of that day. A failure here makes the step
//! absent and the next scan asks again. An unknown product (a 404, or an answer with no `result`) **is**
//! an answer, cached like any other, so it is not asked for once per package of every scan.
//!
//! **No lock around a fetch.** Two scans may look the same product up at once and both ask; that costs a
//! redundant request, where serialising every lookup would put a network round trip in front of every other
//! scan being ingested. The maps are behind a mutex held only to read or write them, never across a
//! request.

use crate::pinned::OutboundJson;
use crate::send::SendError;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use vectispire_domain::catalogue::Catalogue;
use vectispire_domain::end_of_life::{
    self as rules, API_ROOT, Candidate, EndOfLifeFinding, Product, PurlIndex, UnreadableVersion,
    WarningWindow,
};
use vectispire_domain::outbound::Policy;
use vectispire_kernel::instant::{Duration, Instant};

/// How long an answer is kept: the catalogue changes by the day, not by the scan.
pub(crate) const CACHE_TTL: Duration = Duration::hours(24);

/// Why the step did not run.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum LookupFailed {
    /// The guard refused the catalogue, or it did not answer usefully: Java's `OutboundFailureException`.
    #[error(transparent)]
    Lookup(#[from] SendError),
    /// A version past an `int`, which Java's `Integer.parseInt` throws on.
    #[error(transparent)]
    Version(#[from] UnreadableVersion),
}

#[derive(Debug, Clone)]
struct Cached<T> {
    value: T,
    fetched_at: Instant,
}

impl<T: Clone> Cached<T> {
    fn fresh(&self, now: Instant) -> Option<T> {
        (now - self.fetched_at < CACHE_TTL).then(|| self.value.clone())
    }
}

/// The catalogue's answers, kept for a day. One per process, shared by every result's ingestion.
#[derive(Debug)]
pub struct EndOfLifeLookup {
    root: String,
    policy: Policy,
    index: Mutex<Option<Cached<Arc<PurlIndex>>>>,
    products: Mutex<HashMap<String, Cached<Option<Arc<Product>>>>>,
}

impl Default for EndOfLifeLookup {
    fn default() -> Self {
        Self::endoflife_date()
    }
}

impl EndOfLifeLookup {
    /// `https://endoflife.date/api/v1`, public addresses only — Java's `OutboundPolicy.PUBLIC_ONLY`.
    #[must_use]
    pub(crate) fn endoflife_date() -> Self {
        Self::at(API_ROOT, Policy::PublicOnly)
    }

    /// Another root and policy: a test's server on loopback, or a mirror.
    #[must_use]
    pub fn at(root: &str, policy: Policy) -> Self {
        Self {
            root: root.trim_end_matches('/').to_owned(),
            policy,
            index: Mutex::new(None),
            products: Mutex::new(HashMap::new()),
        }
    }

    /// `EndOfLifeService.findings`: the distribution first — when its id is a product the catalogue knows
    /// — then the packages the purl index names; one finding per cycle past its end or inside the window.
    ///
    /// # Errors
    /// Any lookup that did not answer, even one of several: a partial pass would declare the type examined
    /// while one product was never looked at, resolving that product's issue and not its neighbours'.
    pub(crate) async fn findings(
        &self,
        http: &OutboundJson,
        catalogue: &Catalogue,
        window: WarningWindow,
        now: Instant,
    ) -> Result<Vec<EndOfLifeFinding>, LookupFailed> {
        let mut products: HashMap<String, Option<Arc<Product>>> = HashMap::new();
        let mut candidates = Vec::new();
        if let Some(distro) = &catalogue.distro {
            // A distribution's id is the product's name in most cases (`debian`, `alpine`, `rhel`): asking
            // for it costs less than the product list, and a 404 is an answer in itself.
            let product = self.product(http, &distro.id, now).await?;
            if product.is_some() {
                candidates.push(Candidate::of_distro(distro));
            }
            products.insert(distro.id.clone(), product);
        }
        // Asked even for an SBOM with no package, as Java does: the index's failure is the step's.
        let index = self.index(http, now).await?;
        candidates.extend(Candidate::of_packages(catalogue, &index));
        for candidate in &candidates {
            if !products.contains_key(&candidate.product) {
                let product = self.product(http, &candidate.product, now).await?;
                products.insert(candidate.product.clone(), product);
            }
        }
        Ok(rules::assess(
            &candidates,
            |name| products.get(name).and_then(Option::as_deref),
            now,
            window,
        )?)
    }

    async fn index(&self, http: &OutboundJson, now: Instant) -> Result<Arc<PurlIndex>, SendError> {
        let cached = self
            .index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(|cached| cached.fresh(now));
        if let Some(index) = cached {
            return Ok(index);
        }
        let answer = http
            .get(
                &rules::index_url(&self.root),
                self.policy,
                "end-of-life index",
            )
            .await?;
        let index = Arc::new(answer.as_ref().map(PurlIndex::parse).unwrap_or_default());
        tracing::info!(matches = index.len(), "end-of-life index fetched");
        *self.index.lock().unwrap_or_else(PoisonError::into_inner) = Some(Cached {
            value: Arc::clone(&index),
            fetched_at: now,
        });
        Ok(index)
    }

    async fn product(
        &self,
        http: &OutboundJson,
        name: &str,
        now: Instant,
    ) -> Result<Option<Arc<Product>>, SendError> {
        let cached = self
            .products
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .and_then(|cached| cached.fresh(now));
        if let Some(product) = cached {
            return Ok(product);
        }
        let label = format!("end-of-life product {name}");
        let answer = http
            .get(&rules::product_url(&self.root, name), self.policy, &label)
            .await?;
        // Cached absent too: an unknown product must not be asked for on every package of every scan.
        let product = answer.as_ref().and_then(rules::parse_product).map(Arc::new);
        self.products
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                name.to_owned(),
                Cached {
                    value: product.clone(),
                    fetched_at: now,
                },
            );
        Ok(product)
    }
}
