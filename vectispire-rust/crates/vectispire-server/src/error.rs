//! Every refusal as an RFC 9457 problem carrying its `code` (decision 0043 §6).
//!
//! **Nothing internal reaches the client** (ASVS 13.4): a storage failure is a 500 that quotes a
//! correlation id, and the cause goes to the log under that id.

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use vectispire_domain::problem::{Problem, ProblemCode};

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: String,
    pub detail: String,
    pub retry_after_seconds: Option<u64>,
    pub correlation_id: Option<String>,
    pub existing_repository_id: Option<i64>,
    /// Extension members of the problem, beside its standard ones.
    /// Boxed: an `ApiError` travels in every handler's `Result`, and the map is large.
    pub members: Box<serde_json::Map<String, serde_json::Value>>,
}

impl ApiError {
    #[must_use]
    pub fn new(status: StatusCode, code: ProblemCode, detail: impl Into<String>) -> Self {
        Self {
            status,
            code: code.wire_name().to_owned(),
            detail: detail.into(),
            retry_after_seconds: None,
            correlation_id: None,
            existing_repository_id: None,
            members: Box::default(),
        }
    }

    #[must_use]
    pub fn bad_request(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, ProblemCode::InvalidRequest, detail)
    }

    #[must_use]
    pub fn unauthorized(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            ProblemCode::AuthenticationRequired,
            detail,
        )
    }

    #[must_use]
    pub fn forbidden(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, ProblemCode::Forbidden, detail)
    }

    /// The one refusal a route naming a target answers when the caller may not see it: a 403
    /// would confirm the thing exists.
    #[must_use]
    pub fn not_found(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, ProblemCode::NotFound, detail)
    }

    /// A 429 saying how long to wait, in whole seconds and at least one — `Retry-After`, and
    /// `retryAfterSeconds` in the problem, where the sign-in screen reads it.
    #[must_use]
    pub fn throttled(code: ProblemCode, wait: vectispire_domain::instant::Duration) -> Self {
        let seconds = u64::try_from(wait.whole_seconds()).unwrap_or(0).max(1);
        Self {
            retry_after_seconds: Some(seconds),
            ..Self::new(
                StatusCode::TOO_MANY_REQUESTS,
                code,
                format!("Too many attempts. Try again in {seconds}s."),
            )
        }
    }

    /// An unexpected failure: logged with its cause, answered with a reference only.
    #[must_use]
    pub fn internal(cause: &dyn std::fmt::Display) -> Self {
        let reference = uuid::Uuid::new_v4().to_string();
        tracing::error!(correlation_id = %reference, error = %cause, "unexpected failure");
        Self {
            correlation_id: Some(reference.clone()),
            ..Self::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                ProblemCode::UnexpectedFailure,
                format!("An unexpected error occurred. Reference: {reference}."),
            )
        }
    }
}

impl From<vectispire_storage::StorageError> for ApiError {
    fn from(error: vectispire_storage::StorageError) -> Self {
        Self::internal(&error)
    }
}

impl From<vectispire_domain::paging::InvalidWindow> for ApiError {
    fn from(error: vectispire_domain::paging::InvalidWindow) -> Self {
        Self::bad_request(error.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let problem = Problem {
            kind: "about:blank".to_owned(),
            title: self.status.canonical_reason().unwrap_or("Error").to_owned(),
            status: self.status.as_u16(),
            detail: Some(self.detail),
            instance: None,
            code: Some(self.code),
            retry_after_seconds: self.retry_after_seconds,
            correlation_id: self.correlation_id,
            existing_repository_id: self.existing_repository_id,
            members: *self.members,
        };
        let mut response = (self.status, Json(problem)).into_response();
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        if let Some(seconds) = self.retry_after_seconds {
            let value = HeaderValue::from(seconds);
            headers.insert(header::RETRY_AFTER, value.clone());
            headers.insert("x-rate-limit-retry-after-seconds", value);
        }
        response
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

/// A target out of the caller's sight is answered as one that does not exist: a 403 would confirm
/// it does.
impl From<vectispire_domain::visibility::NotVisible> for ApiError {
    fn from(_: vectispire_domain::visibility::NotVisible) -> Self {
        Self::not_found("Target not found.")
    }
}

/// Input refused by a domain rule: a 400 carrying the rule's own sentence.
macro_rules! bad_request_from {
    ($($error:ty),+ $(,)?) => {
        $(impl From<$error> for ApiError {
            fn from(error: $error) -> Self {
                Self::bad_request(error.to_string())
            }
        })+
    };
}

bad_request_from!(
    vectispire_domain::gate::PolicyRequestError,
    vectispire_domain::gate::VerdictQueryError,
    vectispire_domain::account::InvalidUsername,
    vectispire_domain::account::MissingCurrentPassword,
    vectispire_domain::backlog_query::BacklogQueryError,
    vectispire_domain::query_param::Unconvertible,
);

/// A refused password: 400 with the rule's sentence under the rule's own `code` — Java answered every one
/// `invalid-request` — and a 500 when the common list could not be read, rather than a password let
/// through unchecked.
impl From<vectispire_domain::account::InvalidPassword> for ApiError {
    fn from(refused: vectispire_domain::account::InvalidPassword) -> Self {
        if refused == vectispire_domain::account::InvalidPassword::ListUnavailable {
            return Self::internal(&refused);
        }
        let error = Self::bad_request(refused.to_string());
        match refused.code() {
            Some(code) => Self {
                code: code.to_owned(),
                ..error
            },
            None => error,
        }
    }
}

/// A gesture needing an integration the governor switched off: 409 `integration-disabled`, the key in the
/// member `integration`, so that a screen names it in its own language.
impl From<vectispire_domain::integrations::IntegrationDisabled> for ApiError {
    fn from(refused: vectispire_domain::integrations::IntegrationDisabled) -> Self {
        let mut error = Self {
            code: "integration-disabled".to_owned(),
            ..Self::new(
                StatusCode::CONFLICT,
                ProblemCode::Conflict,
                refused.to_string(),
            )
        };
        error
            .members
            .insert("integration".to_owned(), refused.0.key().into());
        error
    }
}

/// Switching off an integration a configuration uses: 409 `integration-in-use`, the key in `integration`.
impl From<vectispire_domain::integrations::IntegrationInUse> for ApiError {
    fn from(refused: vectispire_domain::integrations::IntegrationInUse) -> Self {
        let mut error = Self {
            code: "integration-in-use".to_owned(),
            ..Self::new(
                StatusCode::CONFLICT,
                ProblemCode::Conflict,
                refused.to_string(),
            )
        };
        error
            .members
            .insert("integration".to_owned(), refused.integration.key().into());
        error
    }
}

bad_request_from!(vectispire_domain::integrations::NoState);
