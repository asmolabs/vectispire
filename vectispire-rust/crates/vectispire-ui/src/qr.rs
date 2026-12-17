//! A QR code drawn as one SVG path — for the second factor's enrolment link, which an authenticator app scans.
//!
//! **Drawn here, never fetched**: the link carries the secret, and a QR service would receive it. The modules
//! are one path rather than one `rect` each — a version-10 code is ~3,000 squares — and every colour comes
//! from the stylesheet (the CSP refuses inline styles).

use dioxus::prelude::*;
use qrcodegen::{QrCode, QrCodeEcc};

/// The path of `text`'s dark modules, and the side of the code, its quiet zone of four modules included.
#[must_use]
pub fn qr_path(text: &str) -> Option<(String, i32)> {
    let code = QrCode::encode_text(text, QrCodeEcc::Medium).ok()?;
    let size = code.size();
    let mut path = String::new();
    for y in 0..size {
        for x in 0..size {
            if code.get_module(x, y) {
                path.push_str(&format!("M{} {}h1v1h-1z", x + 4, y + 4));
            }
        }
    }
    Some((path, size + 8))
}

/// The code for `text`, named for a screen reader by `label`; nothing when `text` is too long to encode.
#[component]
pub fn QrCodeImage(text: String, label: String) -> Element {
    let Some((path, side)) = qr_path(&text) else {
        return rsx! {};
    };
    rsx! {
        svg { class: "qr-code", role: "img", "aria-label": "{label}", "viewBox": "0 0 {side} {side}",
            "shape-rendering": "crispEdges",
            rect { class: "qr-light", width: "{side}", height: "{side}" }
            path { class: "qr-dark", d: "{path}" }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::qr_path;

    #[test]
    fn an_enrolment_link_is_drawn_with_its_quiet_zone() {
        let (path, side) =
            qr_path("otpauth://totp/Vectispire:alice?secret=GEZDGNBVGY3TQOJQ&issuer=Vectispire")
                .expect("encoded");
        // A version-4 code or so is 33 modules a side: with four on each edge, 41.
        assert!(side > 25 && side < 60, "{side}");
        // The finder pattern's corner sits inside the quiet zone, never on the edge.
        assert!(path.starts_with("M4 4h1v1h-1z"), "{path}");
    }
}
