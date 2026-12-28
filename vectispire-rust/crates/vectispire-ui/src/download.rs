//! A file's bytes handed to the browser to save — never to open: `application/octet-stream` whatever the file
//! says it is.
//!
//! **In the browser (`wasm32`), an Object URL over a `Blob`, revoked when the last holder drops.** Encoding up to
//! 32 MiB of scanner evidence as a Base64 `data:` link expanded the payload by a third in JavaScript string memory
//! and wrote the whole string into `<a href="…">`; a `Blob` keeps the bytes out of the DOM and
//! `Url::revoke_object_url` frees them once both the state signal and the rendered component props let go of the
//! handle. Outside the browser (host SSR tests), a deterministic `data:application/octet-stream;base64,…` link
//! stands in so every pure component renders without a DOM.

use base64::Engine as _;
use std::fmt;
use std::ops::Deref;
use std::sync::Arc;

/// A reference-counted download URL whose browser `blob:` registration is revoked once the last clone drops.
#[derive(Clone)]
pub struct DownloadHref(Arc<Inner>);

struct Inner {
    url: String,
    #[cfg(target_arch = "wasm32")]
    revocable: bool,
    #[cfg(test)]
    on_drop: Option<Arc<std::sync::atomic::AtomicUsize>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        #[cfg(target_arch = "wasm32")]
        if self.revocable {
            let _ = web_sys::Url::revoke_object_url(&self.url);
        }
        #[cfg(test)]
        if let Some(counter) = &self.on_drop {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

impl DownloadHref {
    /// Builds a `application/octet-stream` download URL for `bytes`.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        #[cfg(target_arch = "wasm32")]
        if let Some(url) = create_blob_url(bytes) {
            return Self(Arc::new(Inner {
                url,
                revocable: true,
                #[cfg(test)]
                on_drop: None,
            }));
        }
        Self(Arc::new(Inner {
            url: data_href(bytes),
            #[cfg(target_arch = "wasm32")]
            revocable: false,
            #[cfg(test)]
            on_drop: None,
        }))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0.url
    }
}

#[cfg(target_arch = "wasm32")]
fn create_blob_url(bytes: &[u8]) -> Option<String> {
    use wasm_bindgen_futures::js_sys::{Array, Uint8Array};
    let buffer = Uint8Array::from(bytes);
    let parts = Array::of1(&buffer);
    let options = web_sys::BlobPropertyBag::new();
    options.set_type("application/octet-stream");
    let blob = web_sys::Blob::new_with_u8_array_sequence_and_options(&parts, &options).ok()?;
    web_sys::Url::create_object_url_with_blob(&blob).ok()
}

fn data_href(bytes: &[u8]) -> String {
    format!(
        "data:application/octet-stream;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(bytes)
    )
}

impl Deref for DownloadHref {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for DownloadHref {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for DownloadHref {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let url = self.as_str();
        let preview = match url.char_indices().nth(96) {
            Some((at, _)) => format!("{}…({} bytes)", &url[..at], url.len()),
            None => url.to_owned(),
        };
        f.debug_tuple("DownloadHref").field(&preview).finish()
    }
}

impl PartialEq for DownloadHref {
    fn eq(&self, other: &Self) -> bool {
        self.0.url == other.0.url
    }
}

impl Eq for DownloadHref {}

impl From<String> for DownloadHref {
    fn from(url: String) -> Self {
        Self(Arc::new(Inner {
            url,
            #[cfg(target_arch = "wasm32")]
            revocable: false,
            #[cfg(test)]
            on_drop: None,
        }))
    }
}

impl From<&str> for DownloadHref {
    fn from(url: &str) -> Self {
        Self::from(url.to_owned())
    }
}

/// A file's bytes as a link the browser saves — never opens: `application/octet-stream` whatever the file says
/// it is.
#[must_use]
pub fn save_href(bytes: &[u8]) -> DownloadHref {
    DownloadHref::from_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn host_fallback_encodes_octet_stream_and_raii_drops_only_with_the_last_clone() {
        let href = save_href(b"PK\x03\x04");
        assert_eq!(
            href.as_str(),
            "data:application/octet-stream;base64,UEsDBA=="
        );
        assert_eq!(href.to_string(), href.as_str());

        let drops = Arc::new(AtomicUsize::new(0));
        let first = DownloadHref(Arc::new(Inner {
            url: "blob:https://vectispire.example/1".to_owned(),
            // Not revocable: the URL is made up, and the test counts drops, not what the browser is told.
            #[cfg(target_arch = "wasm32")]
            revocable: false,
            on_drop: Some(drops.clone()),
        }));
        let prop_clone = first.clone();
        drop(first);
        assert_eq!(
            drops.load(Ordering::SeqCst),
            0,
            "a live prop or signal clone keeps the object URL valid"
        );
        drop(prop_clone);
        assert_eq!(
            drops.load(Ordering::SeqCst),
            1,
            "dropping the last clone revokes the object URL once"
        );
    }
}
