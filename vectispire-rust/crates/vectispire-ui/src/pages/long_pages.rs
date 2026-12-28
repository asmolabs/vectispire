//! A long page kept readable, without a script: an explanation says its first sentence and folds the rest, a
//! section folds under its heading.
//!
//! The scan's detail, the checklists and the SIEM export put paragraphs of three or four sentences at the same
//! level as what they explain, and the screen read as prose with figures in it (RC 1 review, E-11). The first
//! sentence says what the thing is; the rest — the edge cases, the why — is one click away, for whoever asks.
//!
//! The checklist templates, the OWASP coverage and the audit log ran 3,700 to 5,000 px at 1280 px (E-10): a
//! section the reader does not need at every visit is a `details` under its own heading — opened by keyboard,
//! read by a screen reader, no JavaScript and nothing for the content security policy to allow.

use crate::i18n::{Lang, Text};
use dioxus::prelude::*;

/// The text's first sentence, and what follows it when anything does. A sentence ends at `.`, `!` or `?` followed
/// by a space and a capital (or an opening quote): "e.g. a file" and "v1.2" are not ends, and a text with no such
/// end is one sentence.
#[must_use]
pub fn first_sentence(text: &str) -> (&str, Option<&str>) {
    for (at, c) in text.char_indices() {
        if !matches!(c, '.' | '!' | '?') {
            continue;
        }
        let mut after = text[at + c.len_utf8()..].chars();
        if after.next() == Some(' ')
            && after
                .next()
                .is_some_and(|next| next.is_uppercase() || matches!(next, '«' | '"' | '“'))
        {
            let rest = text[at + c.len_utf8()..].trim();
            return (&text[..at + c.len_utf8()], Some(rest));
        }
    }
    (text, None)
}

/// A paragraph that shows its first sentence and folds the rest under "Learn more" / "En savoir plus" — a
/// `details`, so it opens by keyboard and is read by a screen reader without any script.
#[component]
pub fn Explained(lang: Lang, text: String, #[props(default)] class: String) -> Element {
    let (lead, rest) = first_sentence(&text);
    rsx! {
        p { class: "{class}", "{lead}" }
        if let Some(rest) = rest {
            details { class: "explain more",
                summary { {Text::ScansLearnMore.get(lang)} }
                p { "{rest}" }
            }
        }
    }
}

/// A section folded under its heading: `open` says how it starts; the reader opens and closes it from there.
/// `heading` is the level of the heading the summary holds (2 or 3), so the page's outline stays whole.
#[component]
pub fn Fold(
    title: String,
    #[props(default)] open: bool,
    #[props(default = 3)] heading: u8,
    #[props(default)] class: String,
    children: Element,
) -> Element {
    rsx! {
        details { class: "fold {class}", open,
            summary {
                if heading == 2 { h2 { "{title}" } } else { h3 { "{title}" } }
            }
            {children}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::first_sentence;

    #[test]
    fn the_first_sentence_is_cut_where_a_sentence_ends() {
        assert_eq!(
            first_sentence("Opens a new revision. On the same template each answer is carried."),
            (
                "Opens a new revision.",
                Some("On the same template each answer is carried.")
            )
        );
        assert_eq!(
            first_sentence("La révision reste. « Rouvrir » ouvre un brouillon."),
            (
                "La révision reste.",
                Some("« Rouvrir » ouvre un brouillon.")
            )
        );
        assert_eq!(
            first_sentence("Use e.g. a file in v1.2 here."),
            ("Use e.g. a file in v1.2 here.", None)
        );
        assert_eq!(first_sentence("One sentence."), ("One sentence.", None));
    }
}
