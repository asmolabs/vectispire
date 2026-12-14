//! The access screens' calls: the sign-in's second step, one's own second factor and sessions, the account
//! requests of four-eyes, a team's own channel.

use super::signed_in;
use super::{Api, ApiResult};
use crate::session::{Bearer, Credential};
use serde::{Deserialize, Serialize};
use vectispire_contracts::account_admin::AccountSummary;
use vectispire_contracts::account_requests::{AccountRequestListing, AccountRequestView};
use vectispire_contracts::api::LoginResponse;
use vectispire_contracts::mfa::{
    MfaDisableRequest, MfaDisabled, MfaEnableRequest, MfaEnabled, MfaReplaceRequest, MfaReplaced,
    MfaSetup, MfaVerifyRequest,
};
use vectispire_contracts::session::{SessionView, SessionsEnded};
use vectispire_contracts::team::{TeamSummary, WebhookRequest};
use vectispire_kernel::ids::SessionId;
use vectispire_kernel::secret::Secret;

/// What an account's creation or change came to: filed under four-eyes — the request — or applied —
/// the account. Read by shape: only a request carries `kind` and `requestedById`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AccountOutcome {
    Filed(AccountRequestView),
    Applied(AccountSummary),
}

#[derive(Serialize)]
struct Nothing {}

impl Api {
    /// The second step of a sign-in: the challenge's token and a code, for the session.
    pub async fn verify_mfa(&self, challenge: Secret, code: Secret) -> ApiResult<LoginResponse> {
        let body = MfaVerifyRequest {
            mfa_token: Some(challenge),
            code: Some(code),
        };
        self.post("/api/v1/auth/mfa/verify", &body, None).await
    }

    pub async fn mfa_setup(&self, token: &Bearer) -> ApiResult<MfaSetup> {
        self.post("/api/v1/auth/mfa/setup", &Nothing {}, Some(token))
            .await
    }

    pub async fn mfa_enable(
        &self,
        token: &Bearer,
        password: Secret,
        secret: Secret,
        code: Secret,
    ) -> ApiResult<MfaEnabled> {
        let body = MfaEnableRequest {
            password: Some(password),
            secret: Some(secret),
            code: Some(code),
        };
        // A wrong password is a `401` too: it answers the proof, the session stands.
        self.send_as(
            self.http
                .post(self.url("/api/v1/auth/mfa/enable"))
                .json(&body),
            Credential::Proving(signed_in(token)?),
        )
        .await
    }

    /// One's own factor replaced on proof of the current one: the new secret `/mfa/setup` handed out and its
    /// code, a current code or a backup code, the password.
    pub async fn mfa_replace(
        &self,
        token: &Bearer,
        password: Secret,
        secret: Secret,
        code: Secret,
        current_code: Secret,
    ) -> ApiResult<MfaReplaced> {
        let body = MfaReplaceRequest {
            password: Some(password),
            secret: Some(secret),
            code: Some(code),
            current_code: Some(current_code),
        };
        // A wrong password is a `401` too: it answers the proof, the session stands.
        self.send_as(
            self.http
                .post(self.url("/api/v1/auth/mfa/replace"))
                .json(&body),
            Credential::Proving(signed_in(token)?),
        )
        .await
    }

    pub async fn mfa_disable(&self, token: &Bearer, code: Secret) -> ApiResult<MfaDisabled> {
        let body = MfaDisableRequest { code: Some(code) };
        self.post("/api/v1/auth/mfa/disable", &body, Some(token))
            .await
    }

    /// One's own live sessions, the newest first, the one asking marked.
    pub async fn my_sessions(&self, token: &Bearer) -> ApiResult<Vec<SessionView>> {
        self.get("/api/v1/me/sessions", token).await
    }

    /// Ends one of one's own sessions — this one too, which is signing out.
    pub async fn end_session(&self, token: &Bearer, id: &SessionId) -> ApiResult<()> {
        self.delete(&format!("/api/v1/me/sessions/{}", id.as_str()), token)
            .await
    }

    /// Ends every session of one's own but this one.
    pub async fn end_other_sessions(&self, token: &Bearer) -> ApiResult<SessionsEnded> {
        self.delete("/api/v1/me/sessions?others=true", token).await
    }

    /// Every request waiting, oldest first.
    pub async fn account_requests(&self, token: &Bearer) -> ApiResult<AccountRequestListing> {
        self.get("/api/v1/account-requests", token).await
    }

    pub async fn approve_request(&self, token: &Bearer, id: i64) -> ApiResult<AccountSummary> {
        self.post(
            &format!("/api/v1/account-requests/{id}/approve"),
            &Nothing {},
            Some(token),
        )
        .await
    }

    pub async fn reject_request(&self, token: &Bearer, id: i64) -> ApiResult<()> {
        self.post(
            &format!("/api/v1/account-requests/{id}/reject"),
            &Nothing {},
            Some(token),
        )
        .await
    }

    /// Sets the team's own channel; empty removes it. Write-only: nothing answers the URL back.
    pub async fn set_team_webhook(
        &self,
        token: &Bearer,
        id: i64,
        url: String,
    ) -> ApiResult<TeamSummary> {
        let body = WebhookRequest { url: Some(url) };
        self.put(&format!("/api/v1/teams/{id}/webhook"), &body, token)
            .await
    }
}
