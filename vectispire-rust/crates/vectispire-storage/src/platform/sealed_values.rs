//! Every value sealed under `ENCRYPTION_KEY` in a table of its own, with the id its context names — what the
//! encryption census reads ([`vectispire_domain::encryption_census`]) and `vectispire reseal-secrets` writes
//! back. The settings and the signing rows are read through `settings` and `signing`. Ciphertexts only: nothing
//! here opens one.
//!
//! **A re-seal is conditional on the value read**, as every re-seal here is: written only while the column still
//! holds what was opened, so a secret saved in between — by a screen, by the same command run elsewhere — is never
//! overwritten with the older one re-sealed.

use crate::{Database, Result, on};

/// A table holding one sealed column per row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealedColumn {
    /// `t_ssh_key.private_key`, bound to the key's id.
    SshKeys,
    /// `t_git_token.token`, bound to the token's id and host ([`git_tokens`] reads them).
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

impl SealedColumn {
    const fn replacement(self) -> &'static str {
        match self {
            Self::SshKeys => {
                "update t_ssh_key set private_key = ? where id = ? and private_key = ?"
            }
            Self::GitTokens => "update t_git_token set token = ? where id = ? and token = ?",
            Self::ForgeConnections => {
                "update t_forge_connection set token = ? where id = ? and token = ?"
            }
            // One row at most, found by its header alone: no id is bound.
            Self::SiemAuthorization => {
                "update t_siem_config set auth_header = ? where auth_header = ?"
            }
        }
    }
}

/// Writes `replacement` into the row `id` of `column`'s table only while it still holds `expected`; `true` when
/// this call wrote it, `false` when the value changed since it was read (or the row is gone).
pub async fn replace(
    db: &Database,
    column: SealedColumn,
    id: &str,
    expected: &str,
    replacement: &str,
) -> Result<bool> {
    crate::eviction::rerun_on_eviction(|| async move {
        on!(db, |pool, engine| {
            let statement = engine.sql(column.replacement());
            let query = sqlx::query(&statement).bind(replacement);
            let query = if column == SealedColumn::SiemAuthorization {
                query
            } else {
                query.bind(id)
            };
            let done = query.bind(expected).execute(pool).await?;
            Ok(done.rows_affected() == 1)
        })
    })
    .await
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

/// A stored HTTPS token: its id and the host its context names with it, and what the column holds.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct GitTokenRow {
    pub id: String,
    pub host: String,
    pub sealed: Option<String>,
}

/// Every HTTPS token, with the host its seal is bound to.
pub async fn git_tokens(db: &Database) -> Result<Vec<GitTokenRow>> {
    let rows = on!(db, |pool, engine| {
        sqlx::query_as::<_, GitTokenRow>(
            &engine.sql("select id, host, token as sealed from t_git_token"),
        )
        .fetch_all(pool)
        .await
    })?;
    Ok(rows
        .into_iter()
        .map(|row| GitTokenRow {
            id: row.id.trim().to_owned(),
            ..row
        })
        .collect())
}

/// An account's second factor as stored: the secret and the backup codes, each sealed under the account's id.
#[derive(Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct SecondFactorRow {
    pub id: i64,
    pub totp_secret: Option<String>,
    pub mfa_backup_codes: Option<String>,
}

impl std::fmt::Debug for SecondFactorRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecondFactorRow")
            .field("id", &self.id)
            .field(
                "totp_secret",
                &self.totp_secret.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "mfa_backup_codes",
                &self.mfa_backup_codes.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_factor_row_debug_redacts_secrets() {
        let row = SecondFactorRow {
            id: 42,
            totp_secret: Some("JBSWY3DPEHPK3PXP-SUPER-SECRET".to_owned()),
            mfa_backup_codes: Some("CODE-1111,CODE-2222".to_owned()),
        };
        let debug = format!("{row:?}");
        let pretty = format!("{row:#?}");
        for rendered in [&debug, &pretty] {
            assert!(
                !rendered.contains("JBSWY3DPEHPK3PXP"),
                "leaked totp_secret: {rendered}"
            );
            assert!(
                !rendered.contains("CODE-1111"),
                "leaked mfa_backup_codes: {rendered}"
            );
            assert!(
                rendered.contains("<redacted>"),
                "missing redaction marker: {rendered}"
            );
        }
    }
}
