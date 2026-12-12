//! The model's Markdown, read once into blocks — Java's `OwaspMarkdown`.
//!
//! **The screen is never handed Markdown to render**: the text is model prose derived from findings whose
//! descriptions the audited repository and upstream rule authors wrote. Blocks carry no markup; the
//! client places text into elements it chose, and nothing is interpreted. What the prompt asks for is
//! recognised; **anything else becomes a paragraph rather than disappearing**.
//!
//! Java's patterns are read as the JDK reads them (`\s` and `\d` ASCII, `.` stopping at every line
//! terminator) and the emphasis rule, written with look-arounds the `regex` crate does not have, is
//! walked by hand; both are proven against the JVM (`parity/Owasp.java`).

use super::coverage::category;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// What a block is. Deliberately few: this is a report, not a document format.
    pub enum Kind {
        Heading => "HEADING",
        /// A heading naming one of the Top 10.
        Category => "CATEGORY",
        Paragraph => "PARAGRAPH",
        Bullet => "BULLET",
        Numbered => "NUMBERED",
        Blockquote => "BLOCKQUOTE",
        Table => "TABLE",
    }
}

/// One block of the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Block {
    pub kind: Kind,
    /// 1 to 4 for a heading, 0 otherwise.
    pub level: u8,
    /// The number of a numbered item.
    pub marker: Option<String>,
    pub text: String,
    pub headers: Option<Vec<String>>,
    pub rows: Option<Vec<Vec<String>>>,
    /// The Top 10 code a category heading names; `null` on every other block.
    pub category: Option<String>,
}

impl Block {
    fn simple(kind: Kind, marker: Option<String>, text: String) -> Self {
        Self {
            kind,
            level: 0,
            marker,
            text,
            headers: None,
            rows: None,
            category: None,
        }
    }
}

/// Java's `\s`.
const fn ascii_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r')
}

/// What Java's `.` does not match.
const fn terminator(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

/// `.*` to the end: the rest holds no line terminator.
fn rest_of_line(rest: &str) -> Option<&str> {
    (!rest.chars().any(terminator)).then_some(rest)
}

fn skip_spaces(text: &str) -> &str {
    text.trim_start_matches(ascii_space)
}

/// `^(#{1,4})\s+(.*)$`.
fn heading(line: &str) -> Option<(u8, &str)> {
    let hashes = line.chars().take_while(|c| *c == '#').count();
    if !(1..=4).contains(&hashes) {
        return None;
    }
    let after = &line[hashes..];
    let rest = skip_spaces(after);
    if rest.len() == after.len() {
        return None;
    }
    rest_of_line(rest).map(|r| (u8::try_from(hashes).unwrap_or(4), r))
}

/// `^\s*[-*+]\s+(.*)$`.
fn bullet(line: &str) -> Option<&str> {
    let after = skip_spaces(line).strip_prefix(['-', '*', '+'])?;
    let rest = skip_spaces(after);
    if rest.len() == after.len() {
        return None;
    }
    rest_of_line(rest)
}

/// `^\s*(\d+)[.)]\s+(.*)$`.
fn numbered(line: &str) -> Option<(&str, &str)> {
    let start = skip_spaces(line);
    let digits = start.chars().take_while(char::is_ascii_digit).count();
    if digits == 0 {
        return None;
    }
    let after = start[digits..].strip_prefix(['.', ')'])?;
    let rest = skip_spaces(after);
    if rest.len() == after.len() {
        return None;
    }
    rest_of_line(rest).map(|r| (&start[..digits], r))
}

/// `^\s*>\s?(.*)$`.
fn blockquote(line: &str) -> Option<&str> {
    let after = skip_spaces(line).strip_prefix('>')?;
    let rest = match after.chars().next() {
        Some(c) if ascii_space(c) && rest_of_line(&after[c.len_utf8()..]).is_some() => {
            &after[c.len_utf8()..]
        }
        _ => after,
    };
    rest_of_line(rest)
}

fn is_table_row(line: &str) -> bool {
    let trimmed = vectispire_kernel::text::java_trim(line);
    trimmed.starts_with('|') && trimmed.ends_with('|') && trimmed.encode_utf16().count() > 2
}

static SEPARATOR: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^\|?[ \t\n\x0B\x0C\r]*:?-+:?[ \t\n\x0B\x0C\r]*(\|[ \t\n\x0B\x0C\r]*:?-+:?[ \t\n\x0B\x0C\r]*)+\|?$").ok()
});

fn is_table_separator(line: &str) -> bool {
    SEPARATOR
        .as_ref()
        .is_some_and(|r| r.is_match(vectispire_kernel::text::java_trim(line)))
}

fn parse_cells(line: &str) -> Vec<String> {
    let mut trimmed = vectispire_kernel::text::java_trim(line);
    trimmed = trimmed.strip_prefix('|').unwrap_or(trimmed);
    trimmed = trimmed.strip_suffix('|').unwrap_or(trimmed);
    trimmed
        .split('|')
        .map(|part| strip(vectispire_kernel::text::java_trim(part)))
        .collect()
}

/// The Top 10 code a heading opens with — `^(A(?:0[1-9]|10))(?!\d)` on the upper-cased heading.
fn category_of(heading: &str) -> Option<String> {
    let upper = vectispire_kernel::text::java_strip(heading).to_uppercase();
    let code = upper.get(..3)?;
    let next_is_digit = upper[3..]
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_digit());
    if next_is_digit {
        return None;
    }
    category(code).map(str::to_owned)
}

static BOLD: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\*\*([^\n\r\u{85}\u{2028}\u{2029}]+?)\*\*").ok());
static CODE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"`([^`]+)`").ok());

/// `(?<!\*)\*(?!\*)(.+?)(?<!\*)\*(?!\*)` → `$1`, walked by hand: a lone asterisk, the shortest run of at
/// least one character on one line, a lone asterisk — "lone" read in the text as it was before the pass.
fn single_emphasis(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let star = |i: usize| chars.get(i) == Some(&'*');
    let lone = |i: usize| star(i) && !(i > 0 && star(i - 1)) && !star(i + 1);
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        if lone(i) {
            // The closing star: the first lone one after at least one character, before a terminator.
            let mut j = i + 2;
            let mut close = None;
            while j < chars.len() && !terminator(chars[j - 1]) {
                if lone(j) {
                    close = Some(j);
                    break;
                }
                j += 1;
            }
            if let Some(j) = close
                && i + 1 < j
                && !terminator(chars[i + 1])
            {
                out.extend(&chars[i + 1..j]);
                i = j + 1;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Emphasis removed rather than carried, then stripped.
fn strip(value: &str) -> String {
    let replace = |regex: &LazyLock<Option<Regex>>, text: String| match regex.as_ref() {
        Some(r) => r.replace_all(&text, "$1").into_owned(),
        None => text,
    };
    let bold = replace(&BOLD, value.to_owned());
    let single = single_emphasis(&bold);
    let code = replace(&CODE, single);
    vectispire_kernel::text::java_strip(&code).to_owned()
}

/// The blocks of a report; none for a blank one.
#[must_use]
pub fn parse(markdown: &str) -> Vec<Block> {
    if vectispire_kernel::text::java_strip(markdown).is_empty() {
        return Vec::new();
    }
    let mut blocks = Vec::new();
    let mut paragraph = String::new();
    let mut quote = String::new();
    let mut table: Vec<String> = Vec::new();
    let mut separator = false;

    let flush_paragraph = |blocks: &mut Vec<Block>, paragraph: &mut String| {
        if !paragraph.is_empty() {
            blocks.push(Block::simple(Kind::Paragraph, None, strip(paragraph)));
            paragraph.clear();
        }
    };
    let flush_quote = |blocks: &mut Vec<Block>, quote: &mut String| {
        if !quote.is_empty() {
            blocks.push(Block::simple(Kind::Blockquote, None, strip(quote)));
            quote.clear();
        }
    };
    let flush_table = |blocks: &mut Vec<Block>, table: &mut Vec<String>, separator: bool| {
        if table.is_empty() {
            return;
        }
        if separator {
            blocks.push(Block {
                headers: Some(parse_cells(&table[0])),
                rows: Some(table[1..].iter().map(|l| parse_cells(l)).collect()),
                ..Block::simple(Kind::Table, None, String::new())
            });
        } else {
            for line in table.iter() {
                blocks.push(Block::simple(Kind::Paragraph, None, strip(line)));
            }
        }
        table.clear();
    };

    for raw in markdown.split('\n') {
        let line = raw.trim_end_matches(vectispire_kernel::text::is_java_whitespace);
        if line
            .chars()
            .all(vectispire_kernel::text::is_java_whitespace)
        {
            flush_paragraph(&mut blocks, &mut paragraph);
            flush_quote(&mut blocks, &mut quote);
            flush_table(&mut blocks, &mut table, separator);
            separator = false;
            continue;
        }
        if is_table_row(line) {
            flush_paragraph(&mut blocks, &mut paragraph);
            flush_quote(&mut blocks, &mut quote);
            if is_table_separator(line) {
                separator = true;
            } else {
                table.push(line.to_owned());
            }
            continue;
        } else if !table.is_empty() {
            flush_table(&mut blocks, &mut table, separator);
            separator = false;
        }
        if let Some(text) = blockquote(line) {
            flush_paragraph(&mut blocks, &mut paragraph);
            if !quote.is_empty() {
                quote.push(' ');
            }
            quote.push_str(vectispire_kernel::text::java_strip(text));
            continue;
        } else if !quote.is_empty() {
            flush_quote(&mut blocks, &mut quote);
        }
        if let Some((level, text)) = heading(vectispire_kernel::text::java_strip(line)) {
            flush_paragraph(&mut blocks, &mut paragraph);
            let text = strip(text);
            let category = category_of(&text);
            blocks.push(Block {
                kind: if category.is_some() {
                    Kind::Category
                } else {
                    Kind::Heading
                },
                level,
                category,
                ..Block::simple(Kind::Heading, None, text)
            });
            continue;
        }
        if let Some(text) = bullet(line) {
            flush_paragraph(&mut blocks, &mut paragraph);
            blocks.push(Block::simple(Kind::Bullet, None, strip(text)));
            continue;
        }
        if let Some((marker, text)) = numbered(line) {
            flush_paragraph(&mut blocks, &mut paragraph);
            blocks.push(Block::simple(
                Kind::Numbered,
                Some(marker.to_owned()),
                strip(text),
            ));
            continue;
        }
        // Consecutive lines are one paragraph, Markdown's own rule.
        if !paragraph.is_empty() {
            paragraph.push(' ');
        }
        paragraph.push_str(vectispire_kernel::text::java_strip(line));
    }
    flush_paragraph(&mut blocks, &mut paragraph);
    flush_quote(&mut blocks, &mut quote);
    flush_table(&mut blocks, &mut table, separator);
    blocks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_patterns_compile() {
        assert!(SEPARATOR.is_some() && BOLD.is_some() && CODE.is_some());
    }

    #[test]
    fn a_category_heading_names_its_code_and_a100_is_not_a10() {
        let blocks = parse("## A03 — Injection\n## A100 things\n# a01:2021 – x");
        assert_eq!(blocks[0].kind, Kind::Category);
        assert_eq!(blocks[0].category.as_deref(), Some("A03"));
        assert_eq!(blocks[1].kind, Kind::Heading);
        assert_eq!(blocks[2].category.as_deref(), Some("A01"));
    }

    #[test]
    fn emphasis_goes_and_its_words_stay() {
        assert_eq!(
            strip("**bold** and *it* and `code`"),
            "bold and it and code"
        );
        assert_eq!(strip("a ** b"), "a ** b");
        assert_eq!(strip("*a**b*"), "a**b");
    }
}
