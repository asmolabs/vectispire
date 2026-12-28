//! The rules one rule file holds, read and kept **one rule at a time** — Java's `CatalogueRules`
//! (`e1df7550e`).
//!
//! A file may declare several rules whose metadata differs: a `vuln` beside an `audit`, a `HIGH` beside a
//! `LOW`. Filtering by file would keep the audit rule for its neighbour's sake or drop the neighbour for the
//! audit rule's, so the file is cut at its rules and written back with only those that pass.
//!
//! **Read by its layout, not by a YAML parser.** A parser would have to *write* the file back, which
//! reformats it — and a rule's text is what an operator reads when a finding is disputed. Cutting at the
//! rule list's own items leaves every kept byte as written, and a file whose rules all pass comes back as
//! the very same string, so its set's content hash does not move. When the layout is not the usual one the
//! file is **kept whole** rather than guessed at: unknown is not low. Vectispire still never *parses* a rule
//! (see [`crate::rule_set`]); this reads three keys' text, over size-capped input.
//!
//! **A rule's id is never touched**: it enters an issue's fingerprint, and a filter that renamed a rule would
//! resolve and recreate every issue it had found.

use std::collections::BTreeSet;

/// What one rule's metadata says about how far to trust it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub id: String,
    /// `metadata.confidence` in upper case; `None` when the rule does not say.
    pub confidence: Option<String>,
    /// `metadata.subcategory` in lower case — a list in the upstream's schema, a single value in some of its
    /// files —, empty when the rule does not say.
    pub subcategories: BTreeSet<String>,
    /// The item's lines as written, terminators included.
    pub text: String,
}

impl Rule {
    /// `audit`: the rule points at a construct to review, not at a flaw it has confirmed.
    #[must_use]
    pub fn is_audit(&self) -> bool {
        self.subcategories.contains("audit")
    }

    /// `confidence: LOW`. A rule that does not say is not low: unknown is not low.
    #[must_use]
    pub fn is_low_confidence(&self) -> bool {
        self.confidence.as_deref() == Some("LOW")
    }
}

/// The rules a file declares, each with its own text; `None` when the file is not laid out as a top-level
/// `rules:` block sequence this can cut without guessing.
#[must_use]
pub fn rules_of(content: &str) -> Option<Vec<Rule>> {
    split(content).map(|split| split.rules)
}

/// The file with only the rules `keep` accepts.
///
/// `Some(content)` unchanged — byte for byte — when every rule passes, and when the file cannot be cut (kept
/// whole: unknown is not low); `None` when no rule passes, so the file is dropped rather than stored as a rule
/// file without rules.
#[must_use]
pub fn keep(content: &str, keep: impl Fn(&Rule) -> bool) -> Option<String> {
    let Some(split) = split(content) else {
        return Some(content.to_owned());
    };
    let kept: Vec<&Rule> = split.rules.iter().filter(|rule| keep(rule)).collect();
    if kept.len() == split.rules.len() {
        return Some(content.to_owned());
    }
    if kept.is_empty() {
        return None;
    }
    let mut rewritten = split.head;
    for rule in kept {
        rewritten.push_str(&rule.text);
    }
    rewritten.push_str(&split.tail);
    Some(rewritten)
}

struct Split {
    head: String,
    rules: Vec<Rule>,
    tail: String,
}

fn split(content: &str) -> Option<Split> {
    let lines = lines_of(content);
    let rules_key = lines.iter().position(|line| is_rules_key(strip(line)))?;

    // The first item fixes the sequence's indentation; every item after it sits at exactly that.
    let first = (rules_key + 1..lines.len()).find(|&i| !is_blank_or_comment(lines[i]))?;
    let (indent, _) = item(strip(lines[first]))?;

    let mut items: Vec<(usize, usize)> = Vec::new();
    let mut start = first;
    let mut end = lines.len();
    for (index, raw) in lines.iter().enumerate().skip(first + 1) {
        let line = strip(raw);
        if is_blank_or_comment(line) {
            continue;
        }
        let column = indent_of(line);
        if column > indent {
            continue;
        }
        if column == indent && item(line).is_some_and(|(at, _)| at == indent) {
            items.push((start, index));
            start = index;
            continue;
        }
        if column == 0 {
            // Another top-level key: the sequence ended. Whatever follows is kept as it is.
            end = index;
            break;
        }
        // Less indented than the items and not at the margin: not a layout this reads safely.
        return None;
    }
    items.push((start, end));

    let rules = items
        .iter()
        .map(|&(from, to)| rule_of(&lines[from..to], indent))
        .collect::<Option<Vec<Rule>>>()?;
    Some(Split {
        head: lines[..first].concat(),
        rules,
        tail: lines[end..].concat(),
    })
}

/// One item of the sequence. It must name an id, or it is not a rule this can account for.
fn rule_of(text: &[&str], indent: usize) -> Option<Rule> {
    let keys = key_indent_of(text, indent);
    let id = text.iter().find_map(|raw| {
        let line = strip(raw);
        let column = indent_of(line);
        rule_id(line)
            .filter(|_| column == indent || column == keys)
            .map(str::to_owned)
    })?;

    let mut confidence = None;
    let mut subcategories = BTreeSet::new();
    if let Some(index) = (0..text.len())
        .find(|&i| is_key_at(text[i], keys, "metadata") && value_of(text[i]).is_empty())
    {
        let mut children: Option<usize> = None;
        for child in index + 1..text.len() {
            let line = strip(text[child]);
            if is_blank_or_comment(line) {
                continue;
            }
            let column = indent_of(line);
            if column <= keys {
                break;
            }
            let children = *children.get_or_insert(column);
            if column != children {
                continue;
            }
            if is_key_at(line, children, "confidence") {
                let value = unquote(value_of(line));
                if !value.is_empty() {
                    confidence = Some(value.to_uppercase());
                }
            } else if is_key_at(line, children, "subcategory") {
                subcategories.extend(subcategories_of(text, child, children));
            }
        }
    }
    Some(Rule {
        id,
        confidence,
        subcategories,
        text: text.concat(),
    })
}

/// Inline (`[vuln, audit]`, `audit`) or as a block sequence under the key.
fn subcategories_of(text: &[&str], at: usize, column: usize) -> Vec<String> {
    let inline = value_of(text[at]);
    if !inline.is_empty() {
        let list = inline
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(inline);
        return list
            .split(',')
            .map(|value| unquote(java_trim(value)))
            .filter(|value| !value.is_empty())
            .map(str::to_lowercase)
            .collect();
    }
    let mut values = Vec::new();
    for raw in &text[at + 1..] {
        let line = strip(raw);
        if is_blank_or_comment(line) {
            continue;
        }
        // YAML lets a sequence under a key sit at the key's own column, which is how the upstream writes it.
        let Some((_, after)) = item(line).filter(|_| indent_of(line) >= column) else {
            break;
        };
        let cleaned = unquote(java_trim(without_comment(&line[after..])));
        if !cleaned.is_empty() {
            values.push(cleaned.to_lowercase());
        }
    }
    values
}

/// Where an item's keys sit: just past its dash, as `- id: …` puts them.
fn key_indent_of(text: &[&str], indent: usize) -> usize {
    let first = strip(text[0]);
    if let Some((_, end)) = item(first).filter(|&(_, end)| end < first.len()) {
        return end;
    }
    text.iter()
        .skip(1)
        .map(|raw| strip(raw))
        .find(|line| !is_blank_or_comment(line))
        .map_or(indent + 2, indent_of)
}

fn is_key_at(raw: &str, column: usize, name: &str) -> bool {
    let line = strip(raw);
    if indent_of(line) == column {
        return key_name(line) == Some(name);
    }
    // The item's first key shares its line with the dash.
    item(line).is_some_and(|(_, end)| end == column && key_name(&line[end..]) == Some(name))
}

/// `^( *)-( +|$)`: the dash's column and where the item's content starts.
fn item(line: &str) -> Option<(usize, usize)> {
    let indent = indent_of(line);
    let rest = line[indent..].strip_prefix('-')?;
    let spaces = rest.len() - rest.trim_start_matches(' ').len();
    (rest.is_empty() || spaces > 0).then_some((indent, indent + 1 + spaces))
}

/// `^( *)([A-Za-z_][A-Za-z0-9_-]*):(.*)$` over the whole line: the key's name.
fn key_name(line: &str) -> Option<&str> {
    let rest = &line[indent_of(line)..];
    let colon = rest.find(':')?;
    let name = &rest[..colon];
    let mut chars = name.chars();
    let starts = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    let continues = chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    // Java's `.` stops at a line terminator, so `(.*)$` refuses a value holding one.
    let value_on_one_line =
        !rest[colon + 1..].contains(['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}']);
    (starts && continues && value_on_one_line).then_some(name)
}

/// `^ *-? *id: *["']?([^"'#\s]+)`: the id an item's line names.
fn rule_id(line: &str) -> Option<&str> {
    let rest = line.trim_start_matches(' ');
    let rest = rest
        .strip_prefix('-')
        .unwrap_or(rest)
        .trim_start_matches(' ');
    let rest = rest.strip_prefix("id:")?.trim_start_matches(' ');
    let rest = rest.strip_prefix(['"', '\'']).unwrap_or(rest);
    let end = rest
        .find(|c: char| matches!(c, '"' | '\'' | '#') || is_java_space(c))
        .unwrap_or(rest.len());
    (end > 0).then(|| &rest[..end])
}

/// `^rules:\s*(#.*)?$`.
fn is_rules_key(line: &str) -> bool {
    line.strip_prefix("rules:").is_some_and(|rest| {
        let rest = rest.trim_start_matches(is_java_space);
        rest.is_empty() || rest.starts_with('#')
    })
}

fn value_of(raw: &str) -> &str {
    let line = strip(raw);
    line.find(':')
        .map_or("", |colon| java_trim(without_comment(&line[colon + 1..])))
}

fn without_comment(value: &str) -> &str {
    value.find(" #").map_or(value, |hash| &value[..hash])
}

fn unquote(value: &str) -> &str {
    ['"', '\'']
        .iter()
        .find_map(|&quote| {
            (value.len() >= 2 && value.starts_with(quote) && value.ends_with(quote))
                .then(|| &value[1..value.len() - 1])
        })
        .unwrap_or(value)
}

/// Lines with their terminators, so that joining them gives back exactly the original text.
fn lines_of(content: &str) -> Vec<&str> {
    content.split_inclusive('\n').collect()
}

fn strip(line: &str) -> &str {
    line.trim_end_matches(['\r', '\n'])
}

/// `String.trim`: every code unit up to U+0020.
fn java_trim(value: &str) -> &str {
    value.trim_matches(|c: char| c <= ' ')
}

/// Java's `\s`.
const fn is_java_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\x0B' | '\x0C' | '\r')
}

fn is_blank_or_comment(line: &str) -> bool {
    let trimmed = java_trim(strip(line));
    trimmed.is_empty() || trimmed.starts_with('#')
}

fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

#[cfg(test)]
mod tests;
