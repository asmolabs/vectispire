//! The vocabulary every other crate speaks, and nothing that decides.
//!
//! **Below everything.** The domain, crypto, storage, the server, the agent and the browser all build on it, so
//! it holds what more than one of them must spell the same way and no rule of the product: an enumeration's
//! stored spelling (`wire_enum!`, [`lenient::Lenient`]), Java's string rules where a value is stored or hashed
//! ([`text`]), the moment ([`instant`]), the digests ([`digest`]), a secret that never prints ([`secret`]),
//! Jackson's way of writing a document ([`jackson_json`]), the ids ([`ids`]) and the words crypto and the domain
//! both say about a signature or a sealed value ([`signing`], [`encryption`]).
//!
//! **Pure and light by construction**: no I/O, no clock, nothing heavier than serde, `time` and the RustCrypto
//! hashes. `vectispire-crypto` depends on it and not on the domain, so the domain's 88k lines — its readers of
//! XML and zip, its certificate parser — are not in crypto's graph.

#[macro_use]
pub mod wire;

pub mod digest;
pub mod encryption;
pub mod ids;
pub mod instant;
pub mod jackson_json;
pub mod lenient;
pub mod secret;
pub mod signing;
pub mod text;
