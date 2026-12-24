//! `vectispire reset-second-factor`: the one way back for an account whose phone and recovery codes are
//! all gone when no other administrator can reset it from the users screen — typically a lone
//! administrator.
//!
//! **No privilege it adds.** Whoever runs it holds the server and the database's credentials, and could
//! already clear the columns by hand. What it adds is what a hand-written statement lacks: the same
//! transaction as the screen's reset (`accounts::reset_second_factor` — the factor cleared and the sessions
//! closed together), a name that must exist, be active and hold a factor, and an **audit entry** in the
//! chain, mirrored and signalled to the SIEM as the screen's is (`USER_UPDATED`, `ACCOUNT_CHANGED`), naming
//! the operator and the host. No route, no setting: a subcommand of the binary, which serves nothing and
//! opens no secret.
//!
//! **The screen first.** When another active administrator holds a factor, the reset is theirs to make,
//! from the screen, under their own name: the command refuses and says so unless `--force` is given.

use vectispire_domain::account::Username;
use vectispire_domain::audit::AuditOperation;
use vectispire_kernel::instant::Instant;
use vectispire_storage::audit::{AuditWriter, Record};
use vectispire_storage::{Database, StorageError, accounts, users};

/// The command's arguments, read: `<username> --confirm <username> [--force]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arguments {
    pub username: Username,
    pub force: bool,
}

/// Reads the arguments. The name is asked twice, so a slip of the keyboard or of the shell's history
/// resets nobody else's.
///
/// # Errors
/// What is wrong, in a sentence; nothing has been done.
pub fn arguments(given: &[String]) -> Result<Arguments, String> {
    let (mut named, mut confirmed, mut force) = (None, None, false);
    let mut rest = given.iter();
    while let Some(argument) = rest.next() {
        match argument.as_str() {
            "--confirm" => confirmed = Some(rest.next().cloned().unwrap_or_default()),
            "--force" => force = true,
            other if !other.starts_with('-') && named.is_none() => named = Some(other.to_owned()),
            other => return Err(format!("{other:?} is not understood")),
        }
    }
    let named = named.ok_or("the account's username is missing")?;
    let confirmed = confirmed.ok_or("--confirm <username> is missing")?;
    if named != confirmed {
        return Err("the name given to --confirm is not the account's".to_owned());
    }
    let username = Username::try_from(named.as_str()).map_err(|refused| refused.to_string())?;
    Ok(Arguments { username, force })
}

/// What the command did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The factor cleared, the sessions closed, the entry written.
    Reset { account: i64 },
    /// The account holds no factor: nothing to do, nothing written.
    NoFactor,
}

/// Why nothing was changed — or, for [`Refused::Unaudited`], why the change's entry is not chained yet.
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    #[error("no account is named {0:?}")]
    NoSuchAccount(String),
    #[error("{0:?} is deactivated: an administrator reactivates it before anything else")]
    Deactivated(String),
    #[error(
        "{others} other active administrator(s) hold a second factor: one of them resets {username:?}'s from the users screen, under their own name. Add --force only if none of them can"
    )]
    AnotherAdministratorCan { username: String, others: i64 },
    #[error("the database: {0}")]
    Storage(#[from] StorageError),
    /// The reset happened and its entry could not be written: said, never hidden.
    #[error(
        "the second factor of {username:?} was reset and its audit entry kept with it, but the entry could not be added to the audit chain yet ({cause}): a running control plane adds it within a minute"
    )]
    Unaudited {
        username: String,
        cause: StorageError,
    },
}

/// Clears `username`'s second factor and closes its sessions, audited under `operator`.
///
/// # Errors
/// [`Refused`]: nothing written, except [`Refused::Unaudited`].
pub async fn reset(
    db: &Database,
    audit: &AuditWriter,
    username: &Username,
    operator: &str,
    force: bool,
    now: Instant,
) -> Result<Outcome, Refused> {
    let name = username.as_str().to_owned();
    let account = users::find_by_username(db, username)
        .await?
        .ok_or_else(|| Refused::NoSuchAccount(name.clone()))?;
    if !account.active {
        return Err(Refused::Deactivated(name));
    }
    if !account.mfa_enabled {
        return Ok(Outcome::NoFactor);
    }
    let others = accounts::administrators_able_to_reset(db, account.id).await?;
    if others > 0 && !force {
        return Err(Refused::AnotherAdministratorCan {
            username: name,
            others,
        });
    }
    let record = Record {
        user_id: Some(operator.to_owned()),
        ..Record::new(
            AuditOperation::UserUpdated,
            account.id.to_string(),
            format!(
                "Account {}: second factor reset from the command line (vectispire reset-second-factor{}), sessions closed and API keys revoked",
                account.username,
                if force { " --force" } else { "" }
            ),
        )
    };
    // Held with the reset: the reset and its entry commit together, or neither does.
    let held = accounts::reset_second_factor(db, account.id, None, now, &[record]).await?;
    for entry in held {
        audit
            .try_chain_held(db, entry, now)
            .await
            .map_err(|cause| Refused::Unaudited {
                username: account.username.clone(),
                cause,
            })?;
    }
    Ok(Outcome::Reset {
        account: account.id,
    })
}

/// Who ran the command, as the entry names them: the operating system's user and the host —
/// `HOSTNAME` read as the control plane reads it.
#[must_use]
pub fn operator(user: Option<&str>, host: Option<&str>) -> String {
    let clean = |value: Option<&str>| {
        value.map(str::trim).filter(|v| !v.is_empty()).map(|v| {
            v.chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect::<String>()
        })
    };
    let user = clean(user).unwrap_or_else(|| "an operator".to_owned());
    match clean(host) {
        Some(host) => format!("{user} on {host} (command line)"),
        None => format!("{user} (command line)"),
    }
}

#[cfg(test)]
mod tests {
    use super::{arguments, operator};

    fn given(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| (*w).to_owned()).collect()
    }

    #[test]
    fn the_name_is_asked_twice_and_nothing_else_is_read() {
        let read = arguments(&given(&["alice", "--confirm", "alice"])).expect("read");
        assert_eq!(read.username.as_str(), "alice");
        assert!(!read.force);
        assert!(
            arguments(&given(&["--force", "--confirm", "alice", "alice"]))
                .expect("read")
                .force
        );
        for refused in [
            &["alice"][..],
            &["alice", "--confirm"],
            &["alice", "--confirm", "alicе"],
            &["alice", "--confirm", "bob"],
            &["alice", "bob", "--confirm", "alice"],
            &["alice", "--confirm", "alice", "--yes"],
            &[],
        ] {
            assert!(arguments(&given(refused)).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn the_operator_is_named_by_user_and_host_without_control_characters() {
        assert_eq!(
            operator(Some("root"), Some("vectispire-0")),
            "root on vectispire-0 (command line)"
        );
        assert_eq!(operator(None, Some(" ")), "an operator (command line)");
        assert_eq!(
            operator(Some("eve\nforged line"), None),
            "eveforged line (command line)"
        );
    }
}
