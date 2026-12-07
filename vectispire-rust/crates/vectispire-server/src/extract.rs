//! Request bodies and query strings read into types, refused as problems.
//!
//! axum's own extractors answer a malformed body in plain text, and a well-formed body of the
//! wrong shape with a 422. Java answers both with a 400 problem saying the same sentence, and
//! clients branch on the problem's `code`; so every route reads its input through these.

use crate::error::ApiError;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{FromRequest, FromRequestParts, Query, Request};
use axum::http::StatusCode;
use axum::http::request::Parts;
use serde::de::DeserializeOwned;
use vectispire_domain::problem::ProblemCode;

/// Java's `ApiExceptionHandler.handleHttpMessageNotReadable`.
const UNREADABLE: &str =
    "The request body could not be read: it is not JSON, or not the shape this route expects.";

/// A JSON body.
#[derive(Debug)]
pub struct Body<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for Body<T> {
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        match axum::Json::<T>::from_request(request, state).await {
            Ok(axum::Json(value)) => Ok(Self(value)),
            Err(JsonRejection::MissingJsonContentType(_)) => Err(ApiError::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                ProblemCode::UnsupportedMediaType,
                "The request body must be sent as application/json.",
            )),
            Err(JsonRejection::BytesRejection(rejection))
                if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE =>
            {
                Err(ApiError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    ProblemCode::ContentTooLarge,
                    "The request body is too large.",
                ))
            }
            Err(_) => Err(ApiError::bad_request(UNREADABLE)),
        }
    }
}

/// A query string. A parameter given twice, or of the wrong type, is a 400 rather than a guess.
#[derive(Debug)]
pub struct Params<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequestParts<S> for Params<T> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Query::<T>::from_request_parts(parts, state)
            .await
            .map(|Query(value)| Self(value))
            .map_err(|rejection: QueryRejection| {
                ApiError::bad_request(format!(
                    "The query string could not be read: {}",
                    rejection.body_text()
                ))
            })
    }
}

/// A body read as bytes, as a signature covers it, under a ceiling of `LIMIT` bytes — the same number
/// the route's `DefaultBodyLimit` sets. Past it, the 413 problem Java's `RequestBodyLimitFilter`
/// answers, naming the ceiling, rather than axum's plain text.
#[derive(Debug)]
pub struct RawBody<const LIMIT: usize>(pub axum::body::Bytes);

impl<S: Send + Sync, const LIMIT: usize> FromRequest<S> for RawBody<LIMIT> {
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        match axum::body::Bytes::from_request(request, state).await {
            Ok(body) => Ok(Self(body)),
            Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
                Err(ApiError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    ProblemCode::ContentTooLarge,
                    format!(
                        "The request body is larger than the {LIMIT} bytes this route accepts."
                    ),
                ))
            }
            Err(_) => Err(ApiError::bad_request(UNREADABLE)),
        }
    }
}

/// A JSON body a route reads when one is sent — Java's `@RequestBody(required = false)`: no body is
/// `None`; a body is held to [`Body`]'s rules.
#[derive(Debug)]
pub struct OptionalBody<T>(pub Option<T>);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for OptionalBody<T> {
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let (parts, body) = request.into_parts();
        let bytes =
            match axum::body::Bytes::from_request(Request::from_parts(parts.clone(), body), state)
                .await
            {
                Ok(bytes) => bytes,
                Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
                    return Err(ApiError::new(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        ProblemCode::ContentTooLarge,
                        "The request body is too large.",
                    ));
                }
                Err(_) => return Err(ApiError::bad_request(UNREADABLE)),
            };
        if bytes.is_empty() {
            return Ok(Self(None));
        }
        let request = Request::from_parts(parts, axum::body::Body::from(bytes));
        Body::<T>::from_request(request, state)
            .await
            .map(|Body(value)| Self(Some(value)))
    }
}
