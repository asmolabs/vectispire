//! The first account, from `VECTISPIRE_BOOTSTRAP_USERNAME`/`_PASSWORD`, when there is none: a SUPERUSER
//! that must change its password at first sign-in — Java's `BootstrapService` — and then, an administrator
//! like any other, enrol a second factor before its session administers anything (ASVS V6.3.3,
//! `session::Standing`).
//!
//! **The password is held to every rule a password set on a screen is** (`NewPassword::parse`: length,
//! the common list, the context words). Java checks the length and, refused, logs an error and starts
//! with nobody able to sign in; here a refusal **stops the start**, naming the variable and the rule —
//! a SUPERUSER is the account that opens everything else, and a first install that "started" with no way
//! in is the mistake found latest. Once an account exists the variables are not read, so a password the
//! rules would refuse today does not stop an installation that no longer uses it.

use crate::state::AppState;
use vectispire_domain::account::{InvalidPassword, InvalidUsername, NewPassword, Username};
use vectispire_domain::password_policy::PasswordContext;
use vectispire_kernel::secret::Secret;
use vectispire_storage::{StorageError, users};

/// Why the bootstrap account was not created; the start stops on it.
#[derive(Debug, thiserror::Error)]
pub enum BootstrapRefused {
    #[error("VECTISPIRE_BOOTSTRAP_USERNAME: {0}")]
    Username(InvalidUsername),
    #[error(
        "VECTISPIRE_BOOTSTRAP_PASSWORD: {0} A first account is a SUPERUSER, and it opens everything else."
    )]
    Password(InvalidPassword),
    #[error("the bootstrap account could not be created: {0}")]
    Storage(#[from] StorageError),
    #[error("the bootstrap password could not be hashed")]
    Hash,
}

/// What the bootstrap did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bootstrapped {
    Created,
    /// An account existed already (or another instance created the first one).
    AccountsExist,
}

/// Creates the first account when the table is empty.
///
/// # Errors
/// A username or a password the rules refuse while no account exists, or the database failing.
pub async fn first_account(
    state: &AppState,
    username: &str,
    password: Secret,
) -> Result<Bootstrapped, BootstrapRefused> {
    let username = Username::try_from(username).map_err(BootstrapRefused::Username)?;
    if users::count(&state.db).await? > 0 {
        return Ok(Bootstrapped::AccountsExist);
    }
    let password = NewPassword::parse(
        password,
        &PasswordContext::new(&state.documents.brand, username.as_str()),
    )
    .map_err(BootstrapRefused::Password)?;
    state
        .access
        .screen(&password)
        .await
        .map_err(BootstrapRefused::Password)?;
    let hash = state
        .hash_password(password.into_secret())
        .await
        .map_err(|_| BootstrapRefused::Hash)?;
    if users::create_first(&state.db, &username, &hash, state.clock.now()).await? {
        tracing::info!(%username, "SUPERUSER account created — password change and second factor required at first sign-in");
        Ok(Bootstrapped::Created)
    } else {
        Ok(Bootstrapped::AccountsExist)
    }
}
