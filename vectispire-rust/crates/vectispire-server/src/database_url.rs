//! The database's URL — Java's `jdbc:mysql://…` or `jdbc:postgresql://…`, or sqlx's own `mysql://…` and
//! `postgres://…` — as the URL sqlx connects with, **its TLS options translated, never dropped**.
//!
//! The JDBC query string was once cut off whole: `sslMode=VERIFY_IDENTITY`, `useSSL=true`, `sslmode=verify-full`
//! and `sslrootcert` were lost with it, and sqlx fell back to "TLS if the server offers it". On MySQL that
//! fallback also lets the password travel to whatever RSA public key the other end hands out when no TLS was
//! negotiated. So:
//!
//! - every TLS option either form can carry is read into one [`Tls`] mode and one root certificate, and
//!   written back in sqlx's spelling (`ssl-mode`/`ssl-ca` on MySQL, `sslmode`/`sslrootcert` on PostgreSQL);
//! - **any other option stops the start, named**: an option this process does not apply is one the operator
//!   believes in and nothing enforces;
//! - `VECTISPIRE_DB_SSL_MODE` and `VECTISPIRE_DB_SSL_ROOT_CERT` say the same beside the URL; the two must agree
//!   where both speak;
//! - **with nothing said, a database that is not on this machine or on a container network requires TLS**
//!   ([`default_for`]): a host name with a dot or an address that is not loopback is reached over a network
//!   this process does not own. A loopback address or a one-label name (a compose service, a pod's sidecar)
//!   keeps sqlx's "TLS when offered";
//! - **a root certificate given with no mode verifies the server's name against it** (`verify-identity`), and
//!   every start whose connection leaves the certificate unchecked says so at warning level, unless the
//!   database is on this machine.

use crate::config::ConfigError;
use std::net::IpAddr;
use vectispire_domain::outbound::{self, ReservedHost};

/// How the connection to the database is protected — MySQL's five modes, PostgreSQL's read onto them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tls {
    Disabled,
    /// TLS when the server offers it, plain otherwise.
    Preferred,
    /// TLS or no connection; the certificate is not checked.
    Required,
    /// TLS, the certificate signed by a trusted authority.
    VerifyCa,
    /// TLS, the certificate signed by a trusted authority and naming the host connected to.
    VerifyIdentity,
}

impl Tls {
    /// `VECTISPIRE_DB_SSL_MODE`, or a URL's mode: MySQL's spellings (`VERIFY_IDENTITY`) and PostgreSQL's
    /// (`verify-full`), case aside. PostgreSQL's `allow` — plain first, TLS if refused — is read as `prefer`,
    /// the stronger of the two: sqlx's `allow` would try the connection without TLS first.
    #[must_use]
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "disabled" | "disable" => Some(Self::Disabled),
            "preferred" | "prefer" | "allow" => Some(Self::Preferred),
            "required" | "require" => Some(Self::Required),
            "verify-ca" => Some(Self::VerifyCa),
            "verify-identity" | "verify-full" => Some(Self::VerifyIdentity),
            _ => None,
        }
    }

    /// Whether no connection is made without TLS.
    #[must_use]
    pub(crate) const fn required(self) -> bool {
        matches!(self, Self::Required | Self::VerifyCa | Self::VerifyIdentity)
    }

    /// Whether the server's certificate is checked against an authority.
    #[must_use]
    pub(crate) const fn verifies(self) -> bool {
        matches!(self, Self::VerifyCa | Self::VerifyIdentity)
    }

    const fn spelled(self, engine: Engine) -> &'static str {
        match (engine, self) {
            (Engine::MySql, Self::Disabled) => "DISABLED",
            (Engine::MySql, Self::Preferred) => "PREFERRED",
            (Engine::MySql, Self::Required) => "REQUIRED",
            (Engine::MySql, Self::VerifyCa) => "VERIFY_CA",
            (Engine::MySql, Self::VerifyIdentity) => "VERIFY_IDENTITY",
            (Engine::Postgres, Self::Disabled) => "disable",
            (Engine::Postgres, Self::Preferred) => "prefer",
            (Engine::Postgres, Self::Required) => "require",
            (Engine::Postgres, Self::VerifyCa) => "verify-ca",
            (Engine::Postgres, Self::VerifyIdentity) => "verify-full",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Engine {
    MySql,
    Postgres,
}

impl Engine {
    const fn names(self) -> (&'static str, &'static str) {
        match self {
            Self::MySql => ("ssl-mode", "ssl-ca"),
            Self::Postgres => ("sslmode", "sslrootcert"),
        }
    }
}

/// What the operator states beside the URL: `VECTISPIRE_DB_SSL_MODE` and `VECTISPIRE_DB_SSL_ROOT_CERT`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TlsSettings<'a> {
    pub mode: Option<&'a str>,
    /// A PEM file: the authority the server's certificate is checked against, in place of the public ones.
    pub root_certificate: Option<&'a str>,
}

/// The user and password for a URL that carries none; `None` leaves sqlx's default.
#[derive(Clone, Copy, Default)]
pub(crate) struct Credentials<'a> {
    pub user: Option<&'a str>,
    pub password: Option<&'a str>,
}

impl std::fmt::Debug for Credentials<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("user", &self.user)
            .field("password", &self.password.map(|_| "<redacted>"))
            .finish()
    }
}

/// A database URL as configured, and what goes with it.
#[derive(Clone, Copy)]
pub(crate) struct DatabaseUrl<'a> {
    /// What a refusal names: `VECTISPIRE_DB_URL`, or `--from`/`--to`.
    pub setting: &'static str,
    pub url: &'a str,
    /// Written into the URL; a URL already carrying credentials is then refused, as two sources of one
    /// password are one too many.
    pub credentials: Option<Credentials<'a>>,
    pub tls: TlsSettings<'a>,
}

impl std::fmt::Debug for DatabaseUrl<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatabaseUrl")
            .field("setting", &self.setting)
            .field("url", &redact_database_url(self.url))
            .field("credentials", &self.credentials)
            .field("tls", &self.tls)
            .finish()
    }
}

/// Redacts any embedded password (`scheme://user:password@host`, `jdbc:mysql://user:password@host`, or query
/// parameters naming a password) before a `DatabaseUrl` is formatted with `Debug`.
fn redact_database_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return "<unreadable database URL>".to_owned();
    };
    let (before_query, query) = match rest.split_once('?') {
        Some((before, q)) => (before, Some(q)),
        None => (rest, None),
    };
    let authority_end = before_query.find('/').unwrap_or(before_query.len());
    let (authority, path) = before_query.split_at(authority_end);
    let redacted_authority = match authority.rfind('@') {
        Some(at) => {
            let (user_info, host) = authority.split_at(at);
            match user_info.split_once(':') {
                Some((user, _)) => format!("{user}:<redacted>{host}"),
                None => authority.to_owned(),
            }
        }
        None => authority.to_owned(),
    };
    let redacted_query = query.map(|q| {
        q.split('&')
            .map(|pair| match pair.split_once('=') {
                Some((name, _)) if name.to_ascii_lowercase().contains("password") => {
                    format!("{name}=<redacted>")
                }
                _ => pair.to_owned(),
            })
            .collect::<Vec<_>>()
            .join("&")
    });
    match redacted_query {
        Some(q) => format!("{scheme}://{redacted_authority}{path}?{q}"),
        None => format!("{scheme}://{redacted_authority}{path}"),
    }
}

impl DatabaseUrl<'_> {
    /// The URL sqlx connects with: `mysql://…?ssl-mode=…[&ssl-ca=…]` or `postgres://…?sslmode=…[&sslrootcert=…]`.
    ///
    /// # Errors
    /// Not a URL of either engine, an option that is not translated, a TLS option the settings contradict, or
    /// hosts that cannot be read.
    pub(crate) fn to_sqlx(self) -> Result<String, ConfigError> {
        let invalid = |reason: String| ConfigError::Invalid {
            name: self.setting,
            reason,
        };
        let (engine, jdbc, scheme, rest) = form(self.url).ok_or_else(|| {
            invalid(
                "jdbc:mysql://host:port/database or jdbc:postgresql://host:port/database"
                    .to_owned(),
            )
        })?;
        let (address, query) = rest.split_once('?').unwrap_or((rest, ""));
        let stated = Stated::read(engine, jdbc, query).map_err(invalid)?;

        let configured = self
            .tls
            .mode
            .filter(|m| !m.trim().is_empty())
            .map(|m| {
                Tls::parse(m).ok_or_else(|| ConfigError::Invalid {
                    name: "VECTISPIRE_DB_SSL_MODE",
                    reason: format!(
                        "{m:?} is not a mode: disabled, preferred, required, verify-ca or verify-identity"
                    ),
                })
            })
            .transpose()?;
        let mode = match (stated.mode, configured) {
            (Some(url), Some(setting)) if url != setting => {
                return Err(ConfigError::Invalid {
                    name: "VECTISPIRE_DB_SSL_MODE",
                    reason: format!(
                        "{setting:?} contradicts the {url:?} the URL's own options state: say it in one place"
                    ),
                });
            }
            (url, setting) => url.or(setting),
        };
        let configured_root = self
            .tls
            .root_certificate
            .map(str::trim)
            .filter(|r| !r.is_empty());
        let root = match (stated.root.as_deref(), configured_root) {
            (Some(url), Some(setting)) if url != setting => {
                return Err(ConfigError::Invalid {
                    name: "VECTISPIRE_DB_SSL_ROOT_CERT",
                    reason: "names another file than the URL's own root certificate: say it in one place"
                        .to_owned(),
                });
            }
            (url, setting) => url.or(setting),
        };
        // **An authority given and no mode said verifies the server's name against it.** The default used to
        // ignore the authority — `REQUIRED`, or "when offered" for a one-label name such as a Kubernetes
        // service — so an operator who had handed over the database's CA still connected to any certificate
        // at all, and believed the opposite.
        let mode = match (mode, root) {
            (Some(mode), _) => mode,
            (None, Some(_)) => Tls::VerifyIdentity,
            (None, None) => default_for(engine, address)?,
        };
        if !mode.verifies() && !on_this_machine(engine, address) {
            // Not refused: a compose database with a self-signed certificate is the common first install, and
            // PostgreSQL's image offers no TLS at all. Said at every start, so that it is a choice and not an
            // oversight — the password and every row cross that connection.
            tracing::warn!(
                setting = self.setting,
                mode = mode.spelled(engine),
                "the database's certificate is not checked: anyone between this process and the database can \
                 read and change what crosses the connection. Give its authority in VECTISPIRE_DB_SSL_ROOT_CERT \
                 (verify-identity then follows), or set VECTISPIRE_DB_SSL_MODE=verify-identity"
            );
        }
        if stated.forbids_key_retrieval && !mode.required() {
            return Err(invalid(
                "allowPublicKeyRetrieval=false cannot be honoured without TLS: on a connection without it, \
                 this control plane asks the server for its RSA key to send the password. Require TLS \
                 (sslMode=REQUIRED or stronger), or drop the option"
                    .to_owned(),
            ));
        }

        let user_info = match self.credentials {
            Some(credentials) => {
                if !jdbc && address.split('/').next().is_some_and(|a| a.contains('@')) {
                    return Err(invalid(
                        "the URL carries a user or a password, and they are given separately as well: give them in one place"
                            .to_owned(),
                    ));
                }
                match (credentials.user, credentials.password) {
                    (Some(user), Some(password)) => {
                        format!("{}:{}@", encode(user), encode(password))
                    }
                    (Some(user), None) => format!("{}@", encode(user)),
                    (None, Some(password)) => format!(":{}@", encode(password)),
                    (None, None) => String::new(),
                }
            }
            None => String::new(),
        };
        let (mode_name, root_name) = engine.names();
        let mut options = vec![(mode_name, mode.spelled(engine).to_owned())];
        options.extend(root.map(|path| (root_name, path.to_owned())));
        let query = options
            .iter()
            .map(|(name, value)| format!("{name}={}", encode(value)))
            .collect::<Vec<_>>()
            .join("&");
        Ok(format!("{scheme}://{user_info}{address}?{query}"))
    }
}

/// The engine, whether the URL is a JDBC one, sqlx's scheme, and what follows `//`.
fn form(url: &str) -> Option<(Engine, bool, &'static str, &str)> {
    [
        ("jdbc:mysql://", Engine::MySql, true, "mysql"),
        ("jdbc:postgresql://", Engine::Postgres, true, "postgres"),
        ("mysql://", Engine::MySql, false, "mysql"),
        ("postgres://", Engine::Postgres, false, "postgres"),
        ("postgresql://", Engine::Postgres, false, "postgres"),
    ]
    .into_iter()
    .find_map(|(prefix, engine, jdbc, scheme)| {
        url.strip_prefix(prefix)
            .map(|rest| (engine, jdbc, scheme, rest))
    })
}

/// What a URL's own options say of TLS.
#[derive(Debug, Default)]
struct Stated {
    mode: Option<Tls>,
    root: Option<String>,
    /// Connector/J's `allowPublicKeyRetrieval=false`.
    forbids_key_retrieval: bool,
}

/// Connector/J's keystores: a Java format this process does not read.
const KEYSTORES: [&str; 6] = [
    "trustcertificatekeystoreurl",
    "trustcertificatekeystoretype",
    "trustcertificatekeystorepassword",
    "clientcertificatekeystoreurl",
    "clientcertificatekeystoretype",
    "clientcertificatekeystorepassword",
];

impl Stated {
    fn read(engine: Engine, jdbc: bool, query: &str) -> Result<Self, String> {
        let pairs: Vec<(String, String)> = if query.is_empty() {
            Vec::new()
        } else {
            reqwest::Url::parse(&format!("http://query.invalid/?{query}"))
                .map_err(|_| "the URL's options cannot be read".to_owned())?
                .query_pairs()
                .into_owned()
                .collect()
        };
        let mut seen: Vec<String> = Vec::new();
        let mut stated = Self::default();
        // Connector/J's options before `sslMode` existed, combined as it combines them.
        let (mut use_ssl, mut require_ssl, mut verify_certificate) = (None, None, None);
        let mut postgres_ssl = None;
        for (name, value) in &pairs {
            let key = name.to_ascii_lowercase();
            if seen.contains(&key) {
                return Err(format!("the option {name} is given twice"));
            }
            seen.push(key.clone());
            let mode =
                || Tls::parse(value).ok_or_else(|| format!("{name}={value} is not a TLS mode"));
            let flag = || match value.trim().to_ascii_lowercase().as_str() {
                "true" | "yes" => Ok(true),
                "false" | "no" => Ok(false),
                _ => Err(format!("{name}={value} is not true or false")),
            };
            match (engine, jdbc, key.as_str()) {
                (Engine::MySql, true, "sslmode")
                | (Engine::MySql, false, "ssl-mode" | "sslmode")
                | (Engine::Postgres, _, "sslmode")
                | (Engine::Postgres, false, "ssl-mode") => stated.mode = Some(mode()?),
                (Engine::MySql, true, "usessl") => use_ssl = Some(flag()?),
                (Engine::MySql, true, "requiressl") => require_ssl = Some(flag()?),
                (Engine::MySql, true, "verifyservercertificate") => {
                    verify_certificate = Some(flag()?);
                }
                (Engine::MySql, true, "allowpublickeyretrieval") => {
                    stated.forbids_key_retrieval = !flag()?;
                }
                (Engine::MySql, false, "ssl-ca" | "sslca")
                | (Engine::Postgres, _, "sslrootcert")
                | (Engine::Postgres, false, "ssl-root-cert" | "ssl-ca") => {
                    stated.root = Some(value.clone());
                }
                (Engine::Postgres, true, "ssl") => postgres_ssl = Some(flag()?),
                (Engine::MySql, true, keystore) if KEYSTORES.contains(&keystore) => {
                    return Err(format!(
                        "{name} names a Java keystore, which this control plane does not read: give the \
                         server's certificate authority as a PEM file in VECTISPIRE_DB_SSL_ROOT_CERT (or \
                         ssl-ca), and drop the keystore options"
                    ));
                }
                _ => {
                    return Err(format!(
                        "the option {name} is not one this control plane applies — only the TLS options are \
                         (sslMode, useSSL, requireSSL, verifyServerCertificate, allowPublicKeyRetrieval on MySQL; \
                         sslmode, ssl, sslrootcert on PostgreSQL): remove it, or say TLS in VECTISPIRE_DB_SSL_MODE"
                    ));
                }
            }
        }
        // `sslMode` wins over the older options, as in Connector/J; `sslmode` over `ssl`, as in pgjdbc —
        // whose `ssl=true` alone means `verify-full`.
        if stated.mode.is_none()
            && (use_ssl.is_some() || require_ssl.is_some() || verify_certificate.is_some())
        {
            stated.mode = Some(if use_ssl == Some(false) {
                Tls::Disabled
            } else if verify_certificate == Some(true) {
                Tls::VerifyCa
            } else if require_ssl == Some(true) {
                Tls::Required
            } else {
                Tls::Preferred
            });
        }
        if stated.mode.is_none() {
            stated.mode = postgres_ssl.map(|on| {
                if on {
                    Tls::VerifyIdentity
                } else {
                    Tls::Disabled
                }
            });
        }
        Ok(stated)
    }
}

/// The mode when nothing says one: TLS required unless every host is this machine or a one-label name on a
/// container network. The hosts are read as the outbound guard reads them, so an address it cannot read
/// stops the start in its words.
fn default_for(engine: Engine, address: &str) -> Result<Tls, ConfigError> {
    let vendor = match engine {
        Engine::MySql => "mysql",
        Engine::Postgres => "postgresql",
    };
    let endpoints = outbound::of_datasource(&format!("jdbc:{vendor}://{address}"))?;
    let local = !endpoints.is_empty()
        && endpoints.iter().all(|endpoint| match &endpoint.host {
            ReservedHost::Named(host) => is_local(host),
            ReservedHost::Every => false,
        });
    Ok(if local { Tls::Preferred } else { Tls::Required })
}

/// Every host is this machine: nothing between the two to read or change the connection. An address that
/// cannot be read is not.
fn on_this_machine(engine: Engine, address: &str) -> bool {
    let vendor = match engine {
        Engine::MySql => "mysql",
        Engine::Postgres => "postgresql",
    };
    outbound::of_datasource(&format!("jdbc:{vendor}://{address}")).is_ok_and(|endpoints| {
        !endpoints.is_empty()
            && endpoints.iter().all(|endpoint| match &endpoint.host {
                ReservedHost::Named(host) => {
                    let host = host.trim_start_matches('[').trim_end_matches(']');
                    host.eq_ignore_ascii_case("localhost")
                        || host.parse::<IpAddr>().is_ok_and(|a| a.is_loopback())
                }
                ReservedHost::Every => false,
            })
    })
}

/// This machine, or a name with one label — a compose service or a sidecar, on a network the deployment owns.
fn is_local(host: &str) -> bool {
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(address) => address.is_loopback(),
        Err(_) => !host.is_empty() && !host.contains('.'),
    }
}

fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sqlx(url: &str, tls: TlsSettings<'_>) -> Result<String, String> {
        DatabaseUrl {
            setting: "VECTISPIRE_DB_URL",
            url,
            credentials: url.starts_with("jdbc:").then_some(Credentials {
                user: Some("v"),
                password: Some("p@ss"),
            }),
            tls,
        }
        .to_sqlx()
        .map_err(|e| e.to_string())
    }

    fn plain(url: &str) -> Result<String, String> {
        sqlx(url, TlsSettings::default())
    }

    /// Every TLS option of either driver reaches sqlx, in its spelling — the defect was all of them dropped.
    #[test]
    fn the_jdbc_tls_options_are_translated() {
        for (url, expected) in [
            (
                "jdbc:mysql://db.example.org:3306/v?sslMode=VERIFY_IDENTITY",
                "mysql://v:p%40ss@db.example.org:3306/v?ssl-mode=VERIFY_IDENTITY",
            ),
            (
                "jdbc:mysql://db:3306/v?sslMode=required",
                "mysql://v:p%40ss@db:3306/v?ssl-mode=REQUIRED",
            ),
            (
                "jdbc:mysql://db/v?useSSL=true",
                "mysql://v:p%40ss@db/v?ssl-mode=PREFERRED",
            ),
            (
                "jdbc:mysql://db/v?useSSL=true&requireSSL=true",
                "mysql://v:p%40ss@db/v?ssl-mode=REQUIRED",
            ),
            (
                "jdbc:mysql://db/v?requireSSL=true",
                "mysql://v:p%40ss@db/v?ssl-mode=REQUIRED",
            ),
            (
                "jdbc:mysql://db/v?useSSL=true&verifyServerCertificate=true",
                "mysql://v:p%40ss@db/v?ssl-mode=VERIFY_CA",
            ),
            (
                "jdbc:mysql://db/v?useSSL=false",
                "mysql://v:p%40ss@db/v?ssl-mode=DISABLED",
            ),
            (
                "jdbc:mysql://db/v?useSSL=false&sslMode=VERIFY_CA",
                "mysql://v:p%40ss@db/v?ssl-mode=VERIFY_CA",
            ),
            (
                "jdbc:postgresql://pg.example.org/v?sslmode=require",
                "postgres://v:p%40ss@pg.example.org/v?sslmode=require",
            ),
            (
                "jdbc:postgresql://pg/v?sslmode=verify-full&sslrootcert=/etc/ca%20root.pem",
                "postgres://v:p%40ss@pg/v?sslmode=verify-full&sslrootcert=%2Fetc%2Fca%20root.pem",
            ),
            (
                "jdbc:postgresql://pg/v?sslmode=verify-ca",
                "postgres://v:p%40ss@pg/v?sslmode=verify-ca",
            ),
            (
                "jdbc:postgresql://pg/v?ssl=true",
                "postgres://v:p%40ss@pg/v?sslmode=verify-full",
            ),
            (
                "jdbc:postgresql://pg/v?ssl=false",
                "postgres://v:p%40ss@pg/v?sslmode=disable",
            ),
            (
                "postgres://u:p@pg:5433/v?sslmode=verify-full&sslrootcert=/ca.pem",
                "postgres://u:p@pg:5433/v?sslmode=verify-full&sslrootcert=%2Fca.pem",
            ),
            (
                "mysql://u:p@db/v?ssl-mode=verify_identity&ssl-ca=/ca.pem",
                "mysql://u:p@db/v?ssl-mode=VERIFY_IDENTITY&ssl-ca=%2Fca.pem",
            ),
        ] {
            assert_eq!(plain(url).as_deref(), Ok(expected), "{url}");
        }
        // `allowPublicKeyRetrieval=true` is what this control plane does anyway; `false` holds only under TLS.
        assert_eq!(
            plain("jdbc:mysql://127.0.0.1/v?allowPublicKeyRetrieval=true&useSSL=false").as_deref(),
            Ok("mysql://v:p%40ss@127.0.0.1/v?ssl-mode=DISABLED")
        );
        assert!(plain("jdbc:mysql://db/v?allowPublicKeyRetrieval=false").is_err());
        assert!(plain("jdbc:mysql://db/v?allowPublicKeyRetrieval=false&sslMode=REQUIRED").is_ok());
    }

    /// An option that is not applied is refused, by its name; so is a keystore, with what to give instead.
    #[test]
    fn an_option_not_translated_stops_the_start() {
        for (url, named) in [
            ("jdbc:mysql://db/v?serverTimezone=UTC", "serverTimezone"),
            (
                "jdbc:postgresql://pg/v?sslfactory=org.x.Factory",
                "sslfactory",
            ),
            ("postgres://u:p@pg/v?options=-c%20x", "options"),
            ("mysql://u:p@db/v?ssl-cert=/c.pem", "ssl-cert"),
            (
                "jdbc:mysql://db/v?sslMode=VERIFY_IDENTITY&trustCertificateKeyStoreUrl=file:/t.p12",
                "VECTISPIRE_DB_SSL_ROOT_CERT",
            ),
            ("jdbc:mysql://db/v?sslMode=sometimes", "sometimes"),
            (
                "jdbc:mysql://db/v?sslMode=REQUIRED&sslmode=DISABLED",
                "twice",
            ),
        ] {
            let refused = plain(url).expect_err(url);
            assert!(refused.starts_with("VECTISPIRE_DB_URL: "), "{refused}");
            assert!(refused.contains(named), "{url}: {refused}");
            assert!(!refused.contains("p@ss"), "{refused}");
        }
    }

    /// Nothing said: TLS required for a host on someone else's network, sqlx's "when offered" for this machine
    /// or a container's name.
    #[test]
    fn a_remote_database_requires_tls_unless_told_otherwise() {
        for (url, expected) in [
            ("jdbc:mysql://localhost:3306/v", "PREFERRED"),
            ("jdbc:mysql://127.0.0.1:3317/v", "PREFERRED"),
            ("jdbc:mysql://[::1]:3306/v", "PREFERRED"),
            ("jdbc:mysql://db:3306/v", "PREFERRED"),
            ("jdbc:mysql://db.example.org:3306/v", "REQUIRED"),
            ("jdbc:mysql://10.0.0.5:3306/v", "REQUIRED"),
            ("jdbc:mysql://db,db.example.org:3306/v", "REQUIRED"),
            ("mysql://root:x@mysql.internal/v", "REQUIRED"),
        ] {
            let url_out = plain(url).expect(url);
            assert!(
                url_out.ends_with(&format!("ssl-mode={expected}")),
                "{url}: {url_out}"
            );
        }
        assert!(
            plain("postgres://u:p@pg.example.org/v")
                .expect("read")
                .ends_with("sslmode=require")
        );
        assert!(
            plain("postgres://u:p@pg/v")
                .expect("read")
                .ends_with("sslmode=prefer")
        );
    }

    /// An authority handed over is used: with no mode said it verifies the server's name, on either engine and
    /// for a one-label name too — the defect was a Kubernetes service `mysql` reached "when offered" with the
    /// CA in hand. A mode said keeps its word.
    #[test]
    fn a_root_certificate_given_verifies_the_server() {
        let root = |mode| TlsSettings {
            mode,
            root_certificate: Some("/ca.pem"),
        };
        for (url, expected) in [
            (
                "jdbc:mysql://mysql:3306/v",
                "mysql://v:p%40ss@mysql:3306/v?ssl-mode=VERIFY_IDENTITY&ssl-ca=%2Fca.pem",
            ),
            (
                "jdbc:mysql://db.example.org/v",
                "mysql://v:p%40ss@db.example.org/v?ssl-mode=VERIFY_IDENTITY&ssl-ca=%2Fca.pem",
            ),
            (
                "jdbc:postgresql://pg/v",
                "postgres://v:p%40ss@pg/v?sslmode=verify-full&sslrootcert=%2Fca.pem",
            ),
        ] {
            assert_eq!(sqlx(url, root(None)).as_deref(), Ok(expected), "{url}");
        }
        assert_eq!(
            sqlx("jdbc:mysql://mysql/v", root(Some("required"))).as_deref(),
            Ok("mysql://v:p%40ss@mysql/v?ssl-mode=REQUIRED&ssl-ca=%2Fca.pem"),
            "an operator's explicit mode"
        );
        assert!(on_this_machine(Engine::MySql, "127.0.0.1:3306/v"));
        assert!(on_this_machine(Engine::Postgres, "localhost/v"));
        assert!(
            !on_this_machine(Engine::MySql, "mysql:3306/v"),
            "a container network is a network"
        );
        assert!(!on_this_machine(
            Engine::MySql,
            "127.0.0.1,db.example.org/v"
        ));
    }

    /// `VECTISPIRE_DB_SSL_MODE` and `…_ROOT_CERT` beside the URL: applied, and refused where they contradict it.
    #[test]
    fn the_settings_beside_the_url_agree_with_it() {
        let set = |mode, root| TlsSettings {
            mode,
            root_certificate: root,
        };
        assert_eq!(
            sqlx(
                "jdbc:mysql://db.example.org/v",
                set(Some("verify-identity"), Some("/ca.pem"))
            )
            .as_deref(),
            Ok("mysql://v:p%40ss@db.example.org/v?ssl-mode=VERIFY_IDENTITY&ssl-ca=%2Fca.pem")
        );
        assert_eq!(
            sqlx("jdbc:mysql://db.example.org/v", set(Some("disabled"), None)).as_deref(),
            Ok("mysql://v:p%40ss@db.example.org/v?ssl-mode=DISABLED"),
            "an operator's explicit choice"
        );
        assert_eq!(
            sqlx(
                "jdbc:postgresql://pg/v?sslmode=verify-full",
                set(Some("VERIFY_IDENTITY"), None)
            )
            .as_deref(),
            Ok("postgres://v:p%40ss@pg/v?sslmode=verify-full"),
            "the same mode, spelled by each engine"
        );
        let contradicted = sqlx(
            "jdbc:mysql://db/v?useSSL=false",
            set(Some("required"), None),
        )
        .expect_err("contradiction");
        assert!(
            contradicted.starts_with("VECTISPIRE_DB_SSL_MODE: "),
            "{contradicted}"
        );
        assert!(sqlx("jdbc:mysql://db/v", set(Some("maybe"), None)).is_err());
        assert!(
            sqlx(
                "jdbc:postgresql://pg/v?sslrootcert=/a.pem",
                set(None, Some("/b.pem"))
            )
            .expect_err("two roots")
            .starts_with("VECTISPIRE_DB_SSL_ROOT_CERT: ")
        );
    }

    #[test]
    fn credentials_given_twice_are_refused() {
        let given = DatabaseUrl {
            setting: "--from",
            url: "mysql://root:secret@db/v",
            credentials: Some(Credentials {
                user: Some("root"),
                password: None,
            }),
            tls: TlsSettings::default(),
        };
        assert!(given.to_sqlx().is_err());
        let separately = DatabaseUrl {
            url: "mysql://db/v",
            ..given
        };
        assert_eq!(
            separately.to_sqlx().as_deref().ok(),
            Some("mysql://root@db/v?ssl-mode=PREFERRED")
        );
    }

    #[test]
    fn debug_redacts_passwords_in_credentials_and_embedded_database_urls() {
        let cred_secret = "hunter2-cred-secret";
        let url_secret = "hunter2-url-secret";
        let ks_secret = "hunter2-keystore-secret";

        let creds = Credentials {
            user: Some("vectispire"),
            password: Some(cred_secret),
        };
        let printed_creds = format!("{creds:?}");
        assert!(printed_creds.contains("<redacted>"), "{printed_creds}");
        vectispire_kernel::secret::assert_redacted(&creds, cred_secret);

        let no_pass = Credentials {
            user: Some("vectispire"),
            password: None,
        };
        assert!(format!("{no_pass:?}").contains("password: None"));

        for embedded in [
            format!(
                "mysql://vectispire:{url_secret}@db.internal:3306/vectispire?ssl-mode=REQUIRED"
            ),
            format!("postgres://:{url_secret}@127.0.0.1:5432/vectispire"),
            format!(
                "jdbc:mysql://admin:p@ss-{url_secret}@db/v?trustCertificateKeyStorePassword={ks_secret}"
            ),
            format!("raw-accidental-password-{url_secret}"),
        ] {
            let db_url = DatabaseUrl {
                setting: "VECTISPIRE_DB_URL",
                url: &embedded,
                credentials: Some(creds),
                tls: TlsSettings::default(),
            };
            let debug_out = format!("{db_url:?}");
            let pretty_out = format!("{db_url:#?}");
            assert!(debug_out.contains("<redacted>"), "{debug_out}");
            vectispire_kernel::secret::assert_redacted(&db_url, cred_secret);
            vectispire_kernel::secret::assert_redacted(&db_url, url_secret);
            assert!(!debug_out.contains(ks_secret), "{debug_out}");
            assert!(!pretty_out.contains(cred_secret), "{pretty_out}");
            assert!(!pretty_out.contains(url_secret), "{pretty_out}");
            assert!(!pretty_out.contains(ks_secret), "{pretty_out}");
        }
    }
}
