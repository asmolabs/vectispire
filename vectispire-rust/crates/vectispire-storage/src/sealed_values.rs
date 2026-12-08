//! Every value sealed under `ENCRYPTION_KEY` in a table of its own, with the id its context names — what the
//! encryption census reads ([`vectispire_domain::encryption_census`]). The settings and the signing rows
//! are read through `settings` and `signing`. Ciphertexts only: nothing here opens one.

use crate::{Database, Result, on};

/// A table holding one sealed column per row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealedColumn {
    /// `t_ssh_key.private_key`, bound to the key's id.
    SshKeys,
    /// `t_git_token.token`, bound to the token's id.
    GitTokens,
    /// `t_forge_connection.token`, bound to the connection's id.
    ForgeConnections,
    /// `t_siem_config.auth_header`, bound to nothing but its place.
    SiemAuthorization,
}

impl SealedColumn {
    const fn statement(self) -> &'static str {
        match self {
            Self::SshKeys => "select id, private_key as sealed from t_ssh_key",
            Self::GitTokens => "select id, token as sealed from t_git_token",
            Self::ForgeConnections => "select id, token as sealed from t_forge_connection",
            // One row at most, and its context names no id.
            Self::SiemAuthorization => "select '' as id, auth_header as sealed from t_siem_config",
        }
    }
}

/// A row's id, as its context spells it, and what the column holds.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct SealedRow {
    pub id: String,
    pub sealed: Option<String>,
}

/// Every row of `column`'s table. A `char(36)` id is trimmed: PostgreSQL pads it, and a padded id names
/// another context.
pub async fn rows(db: &Database, column: SealedColumn) -> Result<Vec<SealedRow>> {
    let rows = on!(db, |pool, engine| {
        sqlx::query_as::<_, SealedRow>(&engine.sql(column.statement()))
            .fetch_all(pool)
            .await
    })?;
    Ok(rows
        .into_iter()
        .map(|row| SealedRow {
            id: row.id.trim().to_owned(),
            ..row
        })
        .collect())
}

/// An account's second factor as stored: the secret and the backup codes, each sealed under the account's id.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct SecondFactorRow {
    pub id: i64,
    pub totp_secret: Option<String>,
    pub mfa_backup_codes: Option<String>,
}

/// `findHoldingSecondFactorSecrets`: the accounts holding a secret or backup codes.
pub async fn second_factors(db: &Database) -> Result<Vec<SecondFactorRow>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_as::<_, SecondFactorRow>(&engine.sql(
            "select id, totp_secret, mfa_backup_codes from t_user
              where totp_secret is not null or mfa_backup_codes is not null",
        ))
        .fetch_all(pool)
        .await?)
    })
}
