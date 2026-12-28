//! One-pass `{{name}}` placeholder substitution.

/// `{{name}}` replaced by its value, in one pass: a value is never read again for placeholders, so a name
/// someone typed — `{{count}}` for a repository — is shown as typed. Before, each value was substituted in
/// turn over the whole text, and a value holding a later name was filled in as well.
///
/// **A placeholder without its value is the caller's defect**: a debug build stops on it — every rendering
/// test is one, and `tests/placeholders.rs` checks the calls it can read —, a release shows "…" in its place
/// rather than the raw `{{name}}`.
#[must_use]
pub fn fill(template: &str, values: &[(&str, &str)]) -> String {
    substitute(template, values).unwrap_or_else(|missing| {
        debug_assert!(
            missing.is_empty(),
            "`fill` has no value for {{{{{missing}}}}} in {template:?}"
        );
        let shown: Vec<(&str, &str)> = placeholders(template)
            .into_iter()
            .map(|name| {
                let value = values
                    .iter()
                    .find(|(known, _)| *known == name)
                    .map_or("…", |(_, value)| *value);
                (name, value)
            })
            .collect();
        substitute(template, &shown).unwrap_or_default()
    })
}

/// The text with every `{{name}}` replaced, or the first name `values` lacks.
pub(super) fn substitute<'t>(
    template: &'t str,
    values: &[(&str, &str)],
) -> Result<String, &'t str> {
    let mut text = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        text.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            break;
        };
        let name = &after[..end];
        let value = values
            .iter()
            .find(|(known, _)| *known == name)
            .ok_or(name)?;
        text.push_str(value.1);
        rest = &after[end + 2..];
    }
    text.push_str(rest);
    Ok(text)
}

/// The names a template quotes, in order, each once.
#[must_use]
pub fn placeholders(template: &str) -> Vec<&str> {
    let mut names = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            break;
        };
        if !names.contains(&&after[..end]) {
            names.push(&after[..end]);
        }
        rest = &after[end + 2..];
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_is_never_read_again_for_placeholders() {
        assert_eq!(
            fill(
                "{{name}}: {{count}}",
                &[("name", "{{count}}"), ("count", "3")]
            ),
            "{{count}}: 3"
        );
        assert_eq!(fill("no placeholder", &[("unused", "x")]), "no placeholder");
        assert_eq!(placeholders("{{a}} {{b}} {{a}}"), vec!["a", "b"]);
    }

    #[test]
    #[should_panic(expected = "no value for {{count}}")]
    fn a_placeholder_without_its_value_stops_a_debug_build() {
        let _ = fill("{{count}} issues", &[("name", "x")]);
    }
}
