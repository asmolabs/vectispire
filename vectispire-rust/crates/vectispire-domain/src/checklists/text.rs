//! `ChecklistText.normalize`: the one normalisation a template's words go through before they identify
//! or fingerprint an item.
//!
//! **A data contract, like an issue's fingerprint.** An item's key and its content digest are computed
//! over this form and stored; a step changed here and every stored key stops matching the one computed
//! for the same words, so the next version pairs nothing — every answer carried across it becomes a new
//! line to answer from scratch. Proven against the JVM (`parity/Checklists.java`).
//!
//! What it absorbs is what a workbook changes without anybody changing the words: NFKC, every run of
//! separators and controls as one space (`[\p{javaWhitespace}\p{Z}\p{Cc}]+` — Java's whitespace is a
//! subset of the other two), format characters (`\p{Cf}`) removed, the ends stripped as
//! `String.strip` strips them. It keeps case.

use regex::Regex;
use std::sync::LazyLock;
use unicode_normalization::UnicodeNormalization as _;
use vectispire_kernel::text::java_strip;

fn pattern(text: &str) -> Regex {
    Regex::new(text).unwrap_or_else(|e| unreachable!("a constant pattern compiles: {e}"))
}

static FORMAT: LazyLock<Regex> = LazyLock::new(|| pattern(r"\p{Cf}"));
static SPACES: LazyLock<Regex> = LazyLock::new(|| pattern(r"[\p{Z}\p{Cc}]+"));

/// The normalised form; an absent value reads as the empty string, the same as a blank cell.
#[must_use]
pub fn normalize(value: &str) -> String {
    let composed: String = value.nfkc().collect();
    let formatless = FORMAT.replace_all(&composed, "");
    let spaced = SPACES.replace_all(&formatless, " ");
    java_strip(&spaced).to_owned()
}

/// Case aside, as a spreadsheet's list validation compares two words (`AnswerWords.same`).
#[must_use]
pub fn same_word(left: &str, right: &str) -> bool {
    normalize(left).to_lowercase() == normalize(right).to_lowercase()
}

/// `BoundedText.clip` for a sentence: at most `max` characters of a value quoted back to its writer.
#[must_use]
pub fn clip(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separators_collapse_format_characters_vanish_and_case_stays() {
        assert_eq!(normalize("  Two\u{00A0}\n words\u{200B}!  "), "Two words!");
        assert_eq!(normalize("ﬁle １２"), "file 12");
        assert_eq!(normalize(""), "");
        assert_eq!(normalize("A\u{2028}b\u{0007}c"), "A b c");
        assert!(same_word(" Oui ", "OUI"));
    }
}
