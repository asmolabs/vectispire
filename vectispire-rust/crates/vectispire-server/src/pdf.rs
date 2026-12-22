//! A [`Document`] as a PDF: laid out as Java's `ReportCursor` lays it out ([`layout`]), then written with
//! an embedded face ([`writer`]). The four documents — posture, compliance, history, OWASP — say what they
//! say in `vectispire_domain::report`; this module only draws.
//!
//! **Bounded**: a document stops at [`MAX_PAGES`] — every input is already bounded (50,000 issues for a
//! posture, 200 scans of 500 issues for a history, a model's stored answer), and this is the ceiling the
//! sum of them cannot pass unnoticed. Rendering is CPU work, run on a blocking thread
//! ([`render_blocking`]).

mod font;
#[rustfmt::skip]
mod helvetica;
mod layout;
mod writer;

use crate::error::ApiError;
use axum::http::StatusCode;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::report::Document;

/// The most pages one document may have: three times the longest a 50,000-issue posture reaches (about
/// 900), and more than a history of 200 scans of 500 undecided issues (about 3,700).
pub(crate) const MAX_PAGES: usize = 5_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RenderError {
    #[error(
        "The document would run past {MAX_PAGES} pages. Narrow what it covers and export it again."
    )]
    TooLarge,
    /// The embedded faces did not read or cut — a defect of this build, never of the input.
    #[error("the embedded font could not be read or subset")]
    Font,
}

impl From<RenderError> for ApiError {
    fn from(error: RenderError) -> Self {
        match error {
            RenderError::TooLarge => {
                let mut refused = Self::new(
                    StatusCode::CONFLICT,
                    ProblemCode::Conflict,
                    error.to_string(),
                );
                refused.code = "document-too-large".to_owned();
                refused
            }
            RenderError::Font => Self::internal(&error),
        }
    }
}

/// The document's bytes.
///
/// # Errors
/// Past [`MAX_PAGES`], or the build's own faces unreadable.
pub fn render(document: &Document) -> Result<Vec<u8>, RenderError> {
    let mut layout = layout::Layout::new();
    for step in &document.steps {
        layout.step(step)?;
    }
    writer::write(&layout.finish(document.footer.as_deref())?)
}

/// [`render`] on a blocking thread: a 900-page document is not work for the request's executor.
///
/// # Errors
/// As [`render`], and a 500 if the thread was lost.
pub(crate) async fn render_blocking(document: Document) -> Result<Vec<u8>, ApiError> {
    tokio::task::spawn_blocking(move || render(&document))
        .await
        .map_err(|e| ApiError::internal(&e))?
        .map_err(ApiError::from)
}
