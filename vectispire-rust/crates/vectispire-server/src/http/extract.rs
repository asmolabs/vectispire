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

/// The parameters of a query struct a client may give as a list — repeated (`?branches=main&branches=develop`) or
/// comma-separated (`?branches=main,develop`), as Spring binds a `List<String>`. Each is read as one text, its
/// values joined by commas, for the route to split.
pub trait ListedParams {
    const LISTS: &'static [&'static str];
}

/// A query string whose [`ListedParams`] may be repeated; any other parameter given twice is still a 400.
#[derive(Debug)]
pub struct ListParams<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned + ListedParams> FromRequestParts<S> for ListParams<T> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let unreadable = |reason: String| {
            ApiError::bad_request(format!("The query string could not be read: {reason}"))
        };
        let mut kept: Vec<String> = Vec::new();
        let mut lists: Vec<(&str, Vec<&str>)> = Vec::new();
        for pair in parts.uri.query().unwrap_or_default().split('&') {
            if pair.is_empty() {
                continue;
            }
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            match T::LISTS.iter().find(|listed| **listed == key) {
                Some(listed) => match lists.iter_mut().find(|(k, _)| k == listed) {
                    Some((_, values)) => values.push(value),
                    None => lists.push((listed, vec![value])),
                },
                None => kept.push(pair.to_owned()),
            }
        }
        for (key, values) in lists {
            kept.push(format!("{key}={}", values.join("%2C")));
        }
        let uri: axum::http::Uri = format!("/?{}", kept.join("&"))
            .parse()
            .map_err(|e: axum::http::uri::InvalidUri| unreadable(e.to_string()))?;
        Query::<T>::try_from_uri(&uri)
            .map(|Query(value)| Self(value))
            .map_err(|rejection| unreadable(rejection.body_text()))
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
                Err(too_large(LIMIT))
            }
            Err(_) => Err(ApiError::bad_request(UNREADABLE)),
        }
    }
}

fn too_large(limit: usize) -> ApiError {
    ApiError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        ProblemCode::ContentTooLarge,
        format!("The request body is larger than the {limit} bytes this route accepts."),
    )
}

/// A body too large to hold, written to a file as it arrives, under the same ceiling and with the same
/// refusals as [`RawBody`] — the route's `DefaultBodyLimit` no longer reads it, this does.
///
/// **Why not bytes.** An agent's result runs to 256 MiB. Read whole, every agent sending one held that much
/// of the control plane's memory before its signature had been looked at — a few of them at once is the
/// process killed, by callers whose results may all be refused. Here a frame is in memory at a time: what
/// the signature covers is the body's SHA-256, taken as the frames pass, and the document is parsed from
/// the file afterwards.
///
/// **The file has no name.** It is created in the temporary directory (`TMPDIR`, the work directory in the
/// images), readable by this process's user alone, and unlinked at once: a result holds an SBOM and
/// findings, and a process killed half-way leaves nothing behind to read or to fill the disk.
#[derive(Debug)]
pub struct SpooledBody<const LIMIT: usize>(pub Spooled);

impl<S: Send + Sync, const LIMIT: usize> FromRequest<S> for SpooledBody<LIMIT> {
    type Rejection = ApiError;

    async fn from_request(request: Request, _: &S) -> Result<Self, Self::Rejection> {
        Spooled::read(request, LIMIT).await.map(Self)
    }
}

/// What [`SpooledBody`] holds of a body: where it is, how long, and its digest.
#[derive(Debug)]
pub struct Spooled {
    file: std::fs::File,
    length: u64,
    sha256: [u8; 32],
    /// The file's name where unlinking an open file is refused (not Unix): removed when this is dropped.
    named: Option<std::path::PathBuf>,
}

impl Spooled {
    async fn read(request: Request, limit: usize) -> Result<Self, ApiError> {
        use sha2::Digest as _;
        use tokio::io::AsyncWriteExt as _;

        // A length declared past the ceiling is refused before a byte is read, as `DefaultBodyLimit` did:
        // an agent that says 300 MiB is not made to send them.
        let declared = request
            .headers()
            .get(axum::http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok());
        if declared.is_some_and(|declared| declared > limit as u64) {
            return Err(too_large(limit));
        }
        let mut body = request.into_body();
        let (file, named) = spool_file().await.map_err(|e| ApiError::internal(&e))?;
        let mut spooled = Self {
            file: file.into_std().await,
            length: 0,
            sha256: [0; 32],
            named,
        };
        let mut file = tokio::fs::File::from_std(
            spooled
                .file
                .try_clone()
                .map_err(|e| ApiError::internal(&e))?,
        );
        let mut digest = sha2::Sha256::new();
        let mut length = 0_usize;
        loop {
            let frame = std::future::poll_fn(|context| {
                http_body::Body::poll_frame(std::pin::Pin::new(&mut body), context)
            })
            .await;
            let Some(frame) = frame else { break };
            // A connection that ends half-way, or a chunk that does not parse: what was sent is the problem.
            let frame = frame.map_err(|_| ApiError::bad_request(UNREADABLE))?;
            let Ok(data) = frame.into_data() else {
                continue;
            };
            length = length.saturating_add(data.len());
            // Counted here and not trusted to the declared length: a chunked body declares none.
            if length > limit {
                return Err(too_large(limit));
            }
            digest.update(&data);
            file.write_all(&data)
                .await
                .map_err(|e| ApiError::internal(&e))?;
        }
        file.flush().await.map_err(|e| ApiError::internal(&e))?;
        spooled.length = length as u64;
        spooled.sha256 = digest.finalize().into();
        Ok(spooled)
    }

    /// The SHA-256 of the body as it arrived — what a signature over the body covers.
    #[must_use]
    pub const fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }

    #[must_use]
    pub const fn length(&self) -> u64 {
        self.length
    }

    /// The body from its first byte. Blocking: call it where blocking is allowed.
    ///
    /// # Errors
    /// What the file refuses.
    pub fn reader(&mut self) -> std::io::Result<impl std::io::Read + '_> {
        use std::io::Seek as _;
        self.file.rewind()?;
        Ok(std::io::BufReader::new(&self.file))
    }
}

impl Drop for Spooled {
    fn drop(&mut self) {
        if let Some(path) = self.named.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// A new file nobody else can open, and its name where it could not be taken away at once.
async fn spool_file() -> std::io::Result<(tokio::fs::File, Option<std::path::PathBuf>)> {
    let path = std::env::temp_dir().join(format!("vectispire-body-{}", uuid::Uuid::new_v4()));
    let mut options = tokio::fs::OpenOptions::new();
    // `create_new`: a name that exists is someone else's file, or a link planted where ours would be.
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let file = options.open(&path).await?;
    let named = tokio::fs::remove_file(&path).await.is_err().then_some(path);
    Ok((file, named))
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

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]
    use super::*;
    use std::io::Read as _;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, ReadBuf};
    use tokio_util::io::ReaderStream;

    /// A body of `left` bytes of `x`, handed over a chunk at a time, counting what was taken from it.
    struct Counted {
        left: usize,
        taken: Arc<AtomicUsize>,
    }

    impl AsyncRead for Counted {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let give = self.left.min(buffer.remaining());
            buffer.put_slice(&vec![b'x'; give]);
            self.left -= give;
            self.taken.fetch_add(give, Ordering::SeqCst);
            Poll::Ready(Ok(()))
        }
    }

    const CHUNK: usize = 4096;

    fn streamed(length: usize) -> (Request, Arc<AtomicUsize>) {
        let taken = Arc::new(AtomicUsize::new(0));
        let body = Counted {
            left: length,
            taken: Arc::clone(&taken),
        };
        let request = Request::new(axum::body::Body::from_stream(ReaderStream::with_capacity(
            body, CHUNK,
        )));
        (request, taken)
    }

    #[tokio::test]
    async fn a_body_is_spooled_with_its_length_and_its_digest_and_read_back() {
        let (request, _) = streamed(10 * CHUNK + 7);
        let SpooledBody(mut spooled) = SpooledBody::<{ 16 * CHUNK }>::from_request(request, &())
            .await
            .expect("under the ceiling");
        let expected = vec![b'x'; 10 * CHUNK + 7];
        assert_eq!(spooled.length(), expected.len() as u64);
        assert_eq!(
            spooled.sha256(),
            &vectispire_kernel::digest::sha256(&[expected.as_slice()])
        );
        for _ in 0..2 {
            let mut read = Vec::new();
            spooled
                .reader()
                .expect("reader")
                .read_to_end(&mut read)
                .expect("read");
            assert_eq!(read, expected, "read from its first byte, each time");
        }
        // Nothing of it is left under a name: a killed process leaves no result behind.
        #[cfg(unix)]
        assert_eq!(spooled.named, None);
    }

    #[tokio::test]
    async fn a_body_at_the_ceiling_passes_and_one_byte_more_is_the_413_a_raw_body_answers() {
        const LIMIT: usize = 8 * CHUNK;
        let (request, _) = streamed(LIMIT);
        assert!(
            SpooledBody::<LIMIT>::from_request(request, &())
                .await
                .is_ok()
        );

        let (request, _) = streamed(LIMIT + 1);
        let refused = SpooledBody::<LIMIT>::from_request(request, &())
            .await
            .expect_err("over the ceiling");
        // Word for word what `RawBody` answers on its routes (`tests/http.rs` reads it on a failure report).
        assert_eq!(
            (refused.code.as_str(), refused.detail.as_str()),
            (
                "content-too-large",
                "The request body is larger than the 32768 bytes this route accepts."
            )
        );
        assert_eq!(refused.status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    /// The point of spooling: a body without end is given up at the ceiling, not read to see how long it is.
    #[tokio::test]
    async fn a_body_past_the_ceiling_is_not_read_further() {
        const LIMIT: usize = 8 * CHUNK;
        let (request, taken) = streamed(1000 * CHUNK);
        assert!(
            SpooledBody::<LIMIT>::from_request(request, &())
                .await
                .is_err()
        );
        assert!(
            taken.load(Ordering::SeqCst) <= LIMIT + 2 * CHUNK,
            "{} bytes were taken of a body refused at {LIMIT}",
            taken.load(Ordering::SeqCst)
        );
    }

    #[tokio::test]
    async fn a_length_declared_past_the_ceiling_is_refused_before_a_byte_is_read() {
        const LIMIT: usize = 8 * CHUNK;
        let (mut request, taken) = streamed(LIMIT + 1);
        request.headers_mut().insert(
            axum::http::header::CONTENT_LENGTH,
            axum::http::HeaderValue::from(LIMIT as u64 + 1),
        );
        let refused = SpooledBody::<LIMIT>::from_request(request, &())
            .await
            .expect_err("declared over the ceiling");
        assert_eq!(refused.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(taken.load(Ordering::SeqCst), 0);
    }
}
