//! The wire side of the domain's `forges::listing`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::forges::listing`.

/// `ForgePath.segment`: everything but RFC 3986's unreserved characters percent-encoded, the slash included;
/// `None` for a value no segment can carry — empty, or only dots, which a server would resolve as a step.
#[must_use]
pub fn path_segment(value: &str) -> Option<String> {
    if value.is_empty() || value.chars().all(|c| c == '.') {
        return None;
    }
    let mut encoded = String::with_capacity(value.len() + 8);
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    Some(encoded)
}
