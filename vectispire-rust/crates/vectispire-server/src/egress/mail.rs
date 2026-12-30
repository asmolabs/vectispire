//! The mail relay — Java's `MailConfiguration`, `MailProperties` and the sending half of
//! `MailNotificationChannel`: where to send is the deployment's (`VECTISPIRE_MAIL_*`), who receives is a
//! setting (`notification_mail_to`) or an account's own address.
//!
//! **No host, no relay**: a deployment that does not send mail carries no sender, no channel and nothing queued.
//!
//! **STARTTLS required, not offered** (`VECTISPIRE_MAIL_STARTTLS`, on by default): these messages name a
//! company's unfixed vulnerabilities. Java asked for the upgrade with `mail.smtp.starttls.enable` alone, which
//! JavaMail skips when the relay does not offer it — the message then left in clear, the opposite of what its
//! configuration said. Here a relay that does not offer it fails the send. And a password is never sent over a
//! connection without TLS: a username with STARTTLS off stops the start.
//!
//! **The relay's certificate** is verified against the webpki roots, or — `VECTISPIRE_MAIL_CA[_FILE]` — against a
//! pinned CA alone (`PinnedCa`'s rule): Java trusted the JVM's `cacerts`, where an internal relay's CA had to be
//! imported for every outbound connection at once. The name is verified either way.
//!
//! **Not through the outbound guard**, as in Java: the relay is the operator's configuration, read at start,
//! like the database's address — not a value a user of the application can point anywhere.
//!
//! **Bounded**: ten seconds to connect and for each exchange (Java's `mail.smtp.*timeout`), and the whole send
//! abandoned at twice that. **No header from data is written raw**: the subject is put on one line (every
//! control character a space), every address is parsed as one, and the crate encodes the rest.

use crate::config::{ConfigError, boolean};
use lettre::message::Mailbox;
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Certificate, CertificateStore, Tls, TlsParameters};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use std::time::Duration;
use vectispire_domain::notifications::mail::MailContent;
use vectispire_domain::pinned_ca::{PinnedCa, Subject};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::text::java_trim;
use zeroize::Zeroizing;

/// Java's `mail.smtp.connectiontimeout`, `timeout` and `writetimeout`: a relay that accepts a connection and
/// never answers must not hold the relay's tick for ever.
pub(crate) const TIMEOUT: Duration = Duration::from_secs(10);

/// `vectispire.mail.from`'s default.
pub(crate) const DEFAULT_FROM: &str = "vectispire@localhost";

/// Why a message did not leave — said in the log and in the outbox row's `last_error`, never to a client.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MailError {
    /// An address that is not one — a recipient setting, an account's address.
    #[error("{0:?} is not an e-mail address")]
    Address(String),
    /// Nobody to write to.
    #[error("A message needs an addressee.")]
    NoAddressee,
    /// The relay refused, or could not be reached, or did not answer in time.
    #[error("{0}")]
    Relay(String),
}

/// The relay, as the deployment configured it.
pub struct Relay {
    host: String,
    port: u16,
    from: Mailbox,
    username: String,
    password: Zeroizing<String>,
    starttls: bool,
    trust: Option<PinnedCa>,
    timeout: Duration,
}

impl std::fmt::Debug for Relay {
    /// Never the password.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Relay")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("from", &self.from.to_string())
            .field("username", &self.username)
            .field("starttls", &self.starttls)
            .field("trust", &self.trust.as_ref().map(PinnedCa::subject))
            .finish_non_exhaustive()
    }
}

impl Relay {
    /// From any source — the tests hand in maps. Secrets as the rest of the configuration reads them: the
    /// variable, `<NAME>_FILE`, or `/run/secrets/<NAME>`.
    ///
    /// # Errors
    /// A value that cannot be what it names stops the start, naming the variable. `Ok(None)`: no host, no
    /// relay.
    pub fn from_lookup(
        env: &dyn Fn(&str) -> Option<String>,
        read_file: &dyn Fn(&str) -> Option<String>,
        now: Instant,
    ) -> Result<Option<Self>, ConfigError> {
        let secret = |name: &str| -> Option<String> {
            env(name)
                .filter(|v| !v.is_empty())
                .or_else(|| {
                    env(&format!("{name}_FILE"))
                        .filter(|p| !p.is_empty())
                        .and_then(|p| read_file(&p))
                })
                .or_else(|| read_file(&format!("/run/secrets/{name}")))
                .map(|v| v.trim_end_matches(['\r', '\n']).to_owned())
        };
        // A blank host is no host: Spring's condition took one mapped from an unset variable as present, and
        // built a sender that failed at every send.
        let Some(host) = env("VECTISPIRE_MAIL_HOST")
            .map(|host| java_trim(&host).to_owned())
            .filter(|host| !host.is_empty())
        else {
            return Ok(None);
        };
        let port = match env("VECTISPIRE_MAIL_PORT").filter(|p| !p.trim().is_empty()) {
            None => 587,
            Some(raw) => raw
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|port| *port > 0)
                .ok_or_else(|| ConfigError::Invalid {
                    name: "VECTISPIRE_MAIL_PORT",
                    reason: format!("{raw:?} is not a port"),
                })?,
        };
        let from_text = env("VECTISPIRE_MAIL_FROM")
            .map(|from| java_trim(&from).to_owned())
            .filter(|from| !from.is_empty())
            .unwrap_or_else(|| DEFAULT_FROM.to_owned());
        let from = from_text
            .parse::<Mailbox>()
            .map_err(|_| ConfigError::Invalid {
                name: "VECTISPIRE_MAIL_FROM",
                reason: format!("{from_text:?} is not an e-mail address"),
            })?;
        let username = env("VECTISPIRE_MAIL_USERNAME")
            .map(|user| java_trim(&user).to_owned())
            .unwrap_or_default();
        let starttls = boolean(env, "VECTISPIRE_MAIL_STARTTLS", true)?;
        if !username.is_empty() && !starttls {
            return Err(ConfigError::Invalid {
                name: "VECTISPIRE_MAIL_STARTTLS",
                reason: "a relay password is never sent over a connection without TLS: turn STARTTLS on, or authenticate the relay otherwise".to_owned(),
            });
        }
        let trust = secret("VECTISPIRE_MAIL_CA")
            .filter(|pem| !pem.trim().is_empty())
            .map(|pem| PinnedCa::parse(&pem, now, Subject::MAIL_RELAY))
            .transpose()
            .map_err(|refused| ConfigError::Invalid {
                name: "VECTISPIRE_MAIL_CA",
                reason: refused.0,
            })?;
        if trust.is_some() && !starttls {
            return Err(ConfigError::Invalid {
                name: "VECTISPIRE_MAIL_CA",
                reason: "a CA is pinned for the relay and STARTTLS is off: nothing would be verified against it"
                    .to_owned(),
            });
        }
        let password = if username.is_empty() {
            String::new()
        } else {
            secret("VECTISPIRE_MAIL_PASSWORD")
                .filter(|p| !p.is_empty())
                .ok_or_else(|| ConfigError::Invalid {
                    name: "VECTISPIRE_MAIL_PASSWORD",
                    reason: "VECTISPIRE_MAIL_USERNAME is set but VECTISPIRE_MAIL_PASSWORD is missing or empty"
                        .to_owned(),
                })?
        };
        Ok(Some(Self {
            host,
            port,
            from,
            password: Zeroizing::new(password),
            username,
            starttls,
            trust,
            timeout: TIMEOUT,
        }))
    }

    /// A test's shorter bound.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sends `content` to `to`, as plain text. **Fails on anything that is not the relay's acceptance**: the
    /// caller is what turns a failure into a retry, and a swallowed failure is never retried.
    ///
    /// # Errors
    /// [`MailError`].
    pub async fn send(
        &self,
        to: &[String],
        content: &MailContent,
        now: Instant,
    ) -> Result<(), MailError> {
        if to.is_empty() {
            return Err(MailError::NoAddressee);
        }
        let mut message = Message::builder()
            .from(self.from.clone())
            .subject(content.one_line_subject())
            .date(
                std::time::UNIX_EPOCH
                    + Duration::from_millis(u64::try_from(now.unix_millis()).unwrap_or_default()),
            )
            .header(ContentType::TEXT_PLAIN)
            // A `Message-ID` as JavaMail writes one: what a mail client threads and deduplicates on.
            .message_id(None);
        for address in to {
            let mailbox = java_trim(address)
                .parse::<Mailbox>()
                .map_err(|_| MailError::Address(address.clone()))?;
            message = message.to(mailbox);
        }
        let message = message.body(content.body.clone()).map_err(|built| {
            MailError::Relay(format!("the message could not be built: {built}"))
        })?;
        let transport = self.transport()?;
        let deadline = self.timeout.saturating_mul(2);
        tokio::time::timeout(deadline, transport.send(message))
            .await
            .map_err(|_| {
                MailError::Relay(format!(
                    "the mail relay {}:{} gave no complete answer within {} s; the message was abandoned.",
                    self.host,
                    self.port,
                    deadline.as_secs()
                ))
            })?
            .map(drop)
            .map_err(|refused| {
                MailError::Relay(format!(
                    "the mail relay {}:{} did not take the message: {refused}",
                    self.host, self.port
                ))
            })
    }

    /// One transport per message, like the HTTP door's one client per request: nothing pooled outlives the
    /// configuration it was opened under.
    fn transport(&self) -> Result<AsyncSmtpTransport<Tokio1Executor>, MailError> {
        let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&self.host)
            .port(self.port)
            .timeout(Some(self.timeout));
        if self.starttls {
            let parameters = match &self.trust {
                // The pinned CA **in place of** the public roots, never beside them.
                Some(ca) => ca.anchors().iter().try_fold(
                    TlsParameters::builder(self.host.clone())
                        .certificate_store(CertificateStore::None),
                    |builder, anchor| {
                        Certificate::from_der(anchor.der.clone())
                            .map(|certificate| builder.add_root_certificate(certificate))
                    },
                ),
                None => Ok(TlsParameters::builder(self.host.clone())
                    .certificate_store(CertificateStore::WebpkiRoots)),
            }
            .and_then(lettre::transport::smtp::client::TlsParametersBuilder::build_rustls)
            .map_err(|unusable| {
                MailError::Relay(format!("the relay's TLS could not be prepared: {unusable}"))
            })?;
            builder = builder.tls(Tls::Required(parameters));
        }
        if !self.username.is_empty() {
            builder = builder.credentials(Credentials::new(
                self.username.clone(),
                self.password.as_str().to_owned(),
            ));
        }
        Ok(builder.build())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_without_password_stops_the_start() {
        let now = Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant");
        let missing = Relay::from_lookup(
            &|name| match name {
                "VECTISPIRE_MAIL_HOST" => Some("smtp.example.invalid".to_owned()),
                "VECTISPIRE_MAIL_USERNAME" => Some("relay-user".to_owned()),
                _ => None,
            },
            &|_| None,
            now,
        );
        assert!(matches!(
            missing,
            Err(ConfigError::Invalid {
                name: "VECTISPIRE_MAIL_PASSWORD",
                ..
            })
        ));

        let empty = Relay::from_lookup(
            &|name| match name {
                "VECTISPIRE_MAIL_HOST" => Some("smtp.example.invalid".to_owned()),
                "VECTISPIRE_MAIL_USERNAME" => Some("relay-user".to_owned()),
                "VECTISPIRE_MAIL_PASSWORD" => Some("\r\n".to_owned()),
                _ => None,
            },
            &|_| None,
            now,
        );
        assert!(matches!(
            empty,
            Err(ConfigError::Invalid {
                name: "VECTISPIRE_MAIL_PASSWORD",
                ..
            })
        ));
    }
}
