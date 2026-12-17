//! The security headers, on every response — the interface's `index.html` included, which is the
//! document an injected string would be rendered into.
//!
//! Java's policy, with **three changes**, each stated in the ASVS register
//! (`docs/architecture/security/*/ASVS_RUST.*.md`):
//!
//! - `'wasm-unsafe-eval'` in `script-src`: the interface is WebAssembly, and a browser refuses to
//!   compile a module without it. It allows compiling WebAssembly and nothing else — `eval` and
//!   inline scripts stay refused.
//! - `base-uri 'none'` where Java has `'self'`: ASVS 5.0 V3.4.3 asks for `'none'`, and the
//!   interface has no `<base>` element to allow. Stricter, at no cost.
//! - `style-src 'self'` where Java has `'self' 'unsafe-inline'`: Angular emitted its component styles as
//!   `<style>` elements and Optimus UI set `style` attributes; the Rust interface has one stylesheet, a file
//!   (`vectispire-ui/public/vectispire.css`), and sets no style inline — no component has a `style:`
//!   attribute, dx writes none into `index.html`, and Dioxus' interpreter writes one only for such an
//!   attribute. An injected `<style>` or `style=` can no longer redress the page.
//!
//! **No HSTS, as in Java**: Vectispire is routinely reached over plain HTTP on an internal
//! address, and a Strict-Transport-Security header seen once makes that origin unreachable. The
//! TLS-terminating proxy in front of a public deployment sets it.

use axum::extract::Request;
use axum::http::{HeaderName, HeaderValue, header};
use axum::middleware::Next;
use axum::response::Response;

pub const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; \
    style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; \
    object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

// No `bluetooth`: Chromium does not know the feature and logs a warning on every page — a header that
// names what the browser ignores protects nothing (Java's carried it).
pub const PERMISSIONS_POLICY: &str = "accelerometer=(), camera=(), display-capture=(), geolocation=(), \
    gyroscope=(), hid=(), magnetometer=(), microphone=(), midi=(), payment=(), serial=(), usb=()";

pub async fn security_headers(request: Request, next: Next) -> Response {
    let api = request.uri().path().starts_with("/api/");
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    // Spring Security's cache writer leaves a response that set its own `Cache-Control` alone — the
    // published badge's `max-age=300, public` — and adds no `Pragma` beside it.
    let cached_by_its_route = headers.contains_key(header::CACHE_CONTROL);
    let mut set = |name: HeaderName, value: &'static str| {
        // A route that set its own (the published badge) keeps it.
        headers
            .entry(name)
            .or_insert(HeaderValue::from_static(value));
    };
    set(header::CONTENT_SECURITY_POLICY, CONTENT_SECURITY_POLICY);
    set(
        HeaderName::from_static("permissions-policy"),
        PERMISSIONS_POLICY,
    );
    set(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(header::X_FRAME_OPTIONS, "DENY");
    set(header::REFERRER_POLICY, "no-referrer");
    set(
        HeaderName::from_static("cross-origin-opener-policy"),
        "same-origin",
    );
    set(
        HeaderName::from_static("cross-origin-embedder-policy"),
        "require-corp",
    );
    set(
        HeaderName::from_static("cross-origin-resource-policy"),
        "same-origin",
    );
    if api && !cached_by_its_route {
        // An API answer is about one caller at one moment: no cache keeps it.
        set(
            header::CACHE_CONTROL,
            "no-cache, no-store, max-age=0, must-revalidate",
        );
        set(header::PRAGMA, "no-cache");
    }
    response
}

#[cfg(test)]
mod tests {
    use super::CONTENT_SECURITY_POLICY;

    /// ASVS 5.0 V3.4.3 (L2): a global policy with `object-src 'none'` and `base-uri 'none'` and an
    /// allowlist; V3.4.6: `frame-ancestors`. `'unsafe-eval'` would undo V1.3.2.
    #[test]
    fn the_policy_carries_what_asvs_asks_and_no_eval() {
        let directives: Vec<&str> = CONTENT_SECURITY_POLICY.split(';').map(str::trim).collect();
        for required in [
            "default-src 'self'",
            "object-src 'none'",
            "base-uri 'none'",
            "frame-ancestors 'none'",
        ] {
            assert!(directives.contains(&required), "missing {required}");
        }
        assert!(!CONTENT_SECURITY_POLICY.contains("'unsafe-eval'"));
        // Neither a script nor a style inline: the interface's stylesheet is a file.
        assert!(!CONTENT_SECURITY_POLICY.contains("'unsafe-inline'"));
        assert!(directives.contains(&"style-src 'self'"));
    }
}
