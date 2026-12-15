//! A repository URL's rules — Java's `RepositoryUrl` (`validate`, `host`, `port`, `identity`,
//! `normalizeHost`, `hasHost`, `isHttps`, `carriesCredential`); `redact` and `shortName` are in
//! [`crate::target`].
//!
//! **This is not input validation, it is a security control.** The URL lands in a `git clone` run
//! by an agent: an uncontrolled value there is arbitrary code execution on the machine doing the
//! scanning, and a URL naming the metadata endpoint hands the agent's cloud credentials to whoever
//! typed it. It is checked at entry *and* before a scan's task is handed out — rows can predate any
//! validation — so the functions taking a `&str` read stored values too, not only [`RepositoryUrl`].
//!
//! **A contract, to the character.** A Java and a Rust control plane share the database: a URL one
//! accepts and the other refuses is a repository that scans or not depending on which process
//! claims it, and [`identity`] is stored (`t_repository.url_identity`). Java reads URLs with
//! `java.net.URI`, so this reads them with a port of its parser ([`java_uri`]); the answers are
//! proven by values the JVM computed (`tests/java_parity.rs`, from `parity/Golden.java`).
//!
//! Two forms are accepted and nothing else: a URL whose scheme is `https` or `ssh`, or the short SCP
//! form `git@host:path` everyone copies out of GitHub. `git://` only to this machine's loopback — see
//! [`UrlRefusal::CleartextGit`], the one place this departs from Java on purpose.

pub use vectispire_contracts::repository_url::*;
