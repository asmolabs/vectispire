//! This process as the recipient of delegated credentials (decision 0031) — the agent's half of
//! `vectispire_crypto::sealing`, what the control plane's dispatch seals for.
//!
//! **One X25519 pair per process, never written.** A restarted agent is a new recipient; there is no
//! key file to protect, rotate or forget, and nothing to recover from the disk of a compromised
//! scanning machine. The pair's private half is zeroized when the process drops it.

use vectispire_crypto::sealing::{self, Context, KeyPair};
use vectispire_domain::api::SealingKeyRequest;
use vectispire_domain::task::{AgentTask, Target};
use vectispire_kernel::ids::AgentId;
use vectispire_kernel::secret::Secret;
use vectispire_scanning::executor::{Assignment, Credentials, HttpsToken};

#[derive(Debug)]
pub struct Recipient {
    pair: KeyPair,
    /// When the pair was made, in epoch milliseconds — the generation its signature covers, so the
    /// control plane keeps the newest it accepted and refuses an older one replayed.
    generation: i64,
}

/// A claimed task this agent cannot use: a credential that will not open, or a clear one where a
/// sealed one was due. **Permanent** — the credential this agent was handed will not open for it, and
/// taking the scan again would hand it the same one — and the scan is claimed all the same, so it is
/// reported rather than left to its lease.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Unusable(pub String);

impl Recipient {
    /// A fresh pair, made at `generation` (epoch milliseconds, from the caller's clock).
    #[must_use]
    pub fn generate(generation: i64) -> Self {
        Self {
            pair: KeyPair::generate(),
            generation,
        }
    }

    /// Base64 of the SPKI encoding — what the hello carries unsigned, for an older control plane.
    #[must_use]
    pub fn public_key(&self) -> &str {
        self.pair.public_key()
    }

    /// The announcement, signed with the pinned key's seed for this agent and generation; `None` when
    /// it cannot be signed — no seed, or one that does not decode.
    #[must_use]
    pub fn announcement(&self, agent: AgentId, seed: &Secret) -> Option<SealingKeyRequest> {
        let signature = sealing::sign_announcement(
            seed.expose(),
            agent,
            self.generation,
            self.pair.public_key(),
        )?;
        Some(SealingKeyRequest {
            public_key: Some(self.pair.public_key().to_owned()),
            generation: Some(self.generation),
            signature: Some(signature),
        })
    }

    /// The task with its credentials opened and taken out of it.
    ///
    /// **Refused rather than handed over as it stands.** An envelope nobody opens is a string that
    /// looks like a key: it would be written to a file, handed to git, and the failure would look like
    /// a repository or a permission problem.
    pub fn open(&self, claimed: AgentTask) -> Result<Assignment, Unusable> {
        let AgentTask {
            scan_id,
            attempt,
            mut task,
        } = claimed;
        let credentials = match &mut task.target {
            Target::Image(_) => Credentials::default(),
            Target::Repository(repository) => {
                let deployment_key = self.open_one(
                    repository.private_key.take().as_ref().map(Secret::expose),
                    "deployment key",
                    &Context::deployment_key(),
                )?;
                let https = match repository.https.take() {
                    None => None,
                    // Opened under the host and user name it arrived with, which the clone binds it
                    // to: a proxy that rewrote either gets an envelope that no longer opens.
                    Some(https) => self
                        .open_one(
                            Some(https.token.expose()),
                            "HTTPS token",
                            &Context::https_token(&https.host, https.username.as_deref()),
                        )?
                        .map(|token| HttpsToken {
                            host: https.host,
                            username: https.username,
                            token,
                        }),
                };
                Credentials {
                    deployment_key,
                    https,
                }
            }
        };
        Ok(Assignment {
            scan_id,
            attempt,
            task,
            credentials,
        })
    }

    /// One credential, if it arrived — Java's `AgentProtocol.open`, its sentences word for word: they
    /// become the scan's stored error.
    ///
    /// **A clear credential is a downgrade, not a choice.** This agent always announces a sealing key,
    /// and the control plane seals for any agent that did; a clear one means the announcement did not
    /// arrive — what a TLS-terminating proxy stripping it from the hello looks like from here.
    fn open_one(
        &self,
        value: Option<&str>,
        what: &str,
        context: &Context,
    ) -> Result<Option<Secret>, Unusable> {
        let Some(value) = value.filter(|v| !v.trim().is_empty()) else {
            return Ok(None);
        };
        if sealing::is_previous_format(value) {
            return Err(Unusable(format!(
                "A {what} arrived sealed in the format of a control plane older than this agent, which does not bind it \
                 to its destination. Refusing it: update the control plane."
            )));
        }
        if !sealing::is_sealed(value) {
            return Err(Unusable(format!(
                "A {what} arrived unsealed although this agent announced a sealing key: the announcement was removed on \
                 the way. Refusing it rather than using it."
            )));
        }
        self.pair
            .open(value, context)
            .map(|opened| Some(Secret::new(opened)))
            .ok_or_else(|| {
                Unusable(format!(
                    "The sealed {what} could not be opened: it is not addressed to this process, or it or what it is \
                     bound to was altered on the way."
                ))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vectispire_domain::task::{HttpsCredential, RepositoryTarget, ScanTask, Step};

    fn repository(private_key: Option<String>, https: Option<HttpsCredential>) -> AgentTask {
        let private_key = private_key.map(Secret::new);
        AgentTask {
            scan_id: 7,
            attempt: 2,
            task: ScanTask {
                asvs_excerpts: false,
                target: Target::Repository(RepositoryTarget {
                    url: "git@git.example:team/api.git".into(),
                    branch: "main".into(),
                    sub_path: String::new(),
                    private_key,
                    https,
                }),
                rules_hash: None,
                steps: [Step::Dependencies].into(),
                plugins: Vec::new(),
            },
        }
    }

    #[test]
    fn credentials_sealed_for_this_process_open_and_leave_the_task() {
        let me = Recipient::generate(1);
        let key = sealing::seal(
            me.public_key(),
            "-----BEGIN KEY-----",
            &Context::deployment_key(),
        )
        .expect("sealed");
        let token = sealing::seal(
            me.public_key(),
            "glpat-x",
            &Context::https_token("git.example", Some("oauth2")),
        )
        .expect("sealed");
        let https = HttpsCredential {
            host: "git.example".into(),
            username: Some("oauth2".into()),
            token: token.into(),
        };
        let opened = me.open(repository(Some(key), Some(https))).expect("opens");
        assert_eq!(
            opened
                .credentials
                .deployment_key
                .as_ref()
                .map(Secret::expose),
            Some("-----BEGIN KEY-----")
        );
        let https = opened.credentials.https.as_ref().expect("https");
        assert_eq!(
            (https.host.as_str(), https.token.expose()),
            ("git.example", "glpat-x")
        );
        let Target::Repository(left) = &opened.task.target else {
            panic!("a repository")
        };
        assert_eq!((&left.private_key, &left.https), (&None, &None));
        assert_eq!((opened.scan_id, opened.attempt), (7, 2));
    }

    #[test]
    fn a_clear_a_previous_a_foreign_or_a_rebound_credential_is_refused() {
        let me = Recipient::generate(1);
        let other = Recipient::generate(1);
        let refused = |task| me.open(task).expect_err("refused").0;

        assert!(
            refused(repository(Some("-----BEGIN KEY-----".into()), None))
                .contains("arrived unsealed")
        );
        assert!(
            refused(repository(Some("sealed:v1:AAAA".into()), None))
                .contains("older than this agent")
        );
        let foreign =
            sealing::seal(other.public_key(), "k", &Context::deployment_key()).expect("sealed");
        assert!(refused(repository(Some(foreign), None)).contains("could not be opened"));
        // Sealed for this process, for another host: a proxy rewrote the host beside it.
        let token = sealing::seal(
            me.public_key(),
            "glpat-x",
            &Context::https_token("git.example", Some("oauth2")),
        )
        .expect("sealed");
        let rebound = HttpsCredential {
            host: "evil.example".into(),
            username: Some("oauth2".into()),
            token: token.into(),
        };
        assert!(
            refused(repository(None, Some(rebound)))
                .contains("The sealed HTTPS token could not be opened")
        );
        // Nothing to open is nothing to refuse.
        assert!(me.open(repository(None, None)).is_ok());
        assert!(me.open(repository(Some("  ".into()), None)).is_ok());
    }

    #[test]
    fn the_announcement_verifies_against_the_pinned_key() {
        const SEED: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
        let me = Recipient::generate(1_767_225_600_000);
        let agent = AgentId(uuid::Uuid::from_u128(1));
        let announced = me
            .announcement(agent, &Secret::new(SEED.to_owned()))
            .expect("signed");
        let pinned = vectispire_crypto::attestation::public_key(SEED).expect("public");
        assert!(sealing::verify_announcement(
            &pinned,
            agent,
            1_767_225_600_000,
            me.public_key(),
            announced.signature.as_deref()
        ));
        assert!(
            me.announcement(agent, &Secret::new("short".to_owned()))
                .is_none()
        );
    }
}
