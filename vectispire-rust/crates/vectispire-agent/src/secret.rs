//! A secret this process holds — its API key, its result-signing seed, a credential it opened. The type is
//! the domain's ([`vectispire_domain::secret::Secret`]), one for every crate: wiped on drop, never printed.

pub use vectispire_domain::secret::Secret;
