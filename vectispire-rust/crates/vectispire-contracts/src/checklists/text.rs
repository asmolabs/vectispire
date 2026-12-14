//! The wire side of the domain's `checklists::text`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::checklists::text`.

/// `BoundedText.clip` for a sentence: at most `max` characters of a value quoted back to its writer.
#[must_use]
pub fn clip(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}
