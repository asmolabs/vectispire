//! Reads a golden file the JVM wrote — `parity/<Driver>.java` through `parity/Jsonl.java`, one case per line, every
//! field named — and runs every case, so that a divergence names its case and its field instead of failing once
//! over four hundred anonymous tuples.
//!
//! A test declares what a line holds as a `#[derive(Deserialize)]` struct (without `id`, which [`run`] reads), and
//! checks a case by recording each comparison in [`Diffs`]. Every case runs; the test fails once at the end, listing
//! each case that diverged by its `id`, with the fields and both values. A member the struct does not declare is
//! refused, so a value the driver writes and the test forgets to check fails instead of passing unread.
//!
//! The files are only ever written by a driver: regenerate rather than edit. The `parity/` drivers left this
//! branch with the Java tree (`b751b96e3`; its parent holds them); `drivers/` keeps the ones written since, each
//! with the command that runs it against Java's sources as the history holds them.

#![allow(dead_code, unreachable_pub, clippy::panic)]

use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use std::fmt::Debug;

/// One line of a golden file, for what serde cannot give back: a member's exact text.
pub struct Line<'a>(&'a str);

impl<'a> Line<'a> {
    /// The text of the top-level member `name` exactly as the driver wrote it — a document Jackson wrote, to compare
    /// byte for byte (re-serialising a parsed `Value` would respell its numbers and escapes).
    pub fn raw(&self, name: &str) -> &'a str {
        top_level_members(self.0)
            .into_iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value)
            .unwrap_or_else(|| panic!("no member {name:?} in {}", self.0))
    }
}

/// What one case's comparisons found.
#[derive(Default)]
pub struct Diffs(Vec<String>);

impl Diffs {
    /// `field` as Rust computed it against the JVM's.
    pub fn eq<R, J>(&mut self, field: &str, rust: R, jvm: J)
    where
        R: PartialEq<J> + Debug,
        J: Debug,
    {
        if rust != jvm {
            self.0.push(format!("{field}: rust {rust:?}, jvm {jvm:?}"));
        }
    }

    /// Two texts that must be equal to the byte: on a difference, where it starts and both texts.
    pub fn text(&mut self, field: &str, rust: &str, jvm: &str) {
        if rust != jvm {
            let at = rust
                .char_indices()
                .zip(jvm.chars())
                .find(|((_, r), j)| r != j)
                .map_or(rust.len().min(jvm.len()), |((i, _), _)| i);
            self.0.push(format!(
                "{field} differs from byte {at}\n      rust: {rust}\n      jvm:  {jvm}"
            ));
        }
    }

    /// A difference found otherwise (an error where the JVM computed a value, …).
    pub fn note(&mut self, what: String) {
        self.0.push(what);
    }
}

/// Runs `check` over every case of `golden` (the file's name, for the message, and its text) and fails once, naming
/// every case that diverged. Returns how many cases ran, for the test to pin: a truncated file must not pass.
pub fn run<T: DeserializeOwned>(
    file: &str,
    golden: &str,
    mut check: impl FnMut(&T, &Line<'_>, &mut Diffs),
) -> usize {
    let all = parse::<T>(file, golden);
    let failures: Vec<String> = all
        .iter()
        .filter_map(|(id, at, case, line)| {
            let mut diffs = Diffs::default();
            check(case, line, &mut diffs);
            (!diffs.0.is_empty()).then(|| format!("  {id} ({at})\n    {}", diffs.0.join("\n    ")))
        })
        .collect();
    assert!(
        failures.is_empty(),
        "{} of {} cases of {file} diverge from the JVM:\n{}",
        failures.len(),
        all.len(),
        failures.join("\n")
    );
    all.len()
}

/// Every case of `golden` by its id — a table other cases refer to by name.
pub fn cases<T: DeserializeOwned>(file: &str, golden: &str) -> Vec<(String, T)> {
    parse(file, golden)
        .into_iter()
        .map(|(id, _, case, _)| (id, case))
        .collect()
}

fn parse<'a, T: DeserializeOwned>(
    file: &str,
    golden: &'a str,
) -> Vec<(String, String, T, Line<'a>)> {
    let mut seen = std::collections::HashSet::new();
    let all: Vec<_> = golden
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
        .map(|(number, text)| {
            let at = format!("{file}:{}", number + 1);
            let mut members: Map<String, Value> = serde_json::from_str(text)
                .unwrap_or_else(|e| panic!("{at}: not a JSON object: {e}"));
            let id = match members.remove("id") {
                Some(Value::String(id)) => id,
                other => panic!("{at}: no string id, found {other:?}"),
            };
            assert!(seen.insert(id.clone()), "{at}: a second case named {id:?}");
            let case: T = serde_json::from_value(Value::Object(members))
                .unwrap_or_else(|e| panic!("{at} ({id}): {e}"));
            (id, at, case, Line(text))
        })
        .collect();
    assert!(!all.is_empty(), "{file} holds no case");
    all
}

/// The top-level members of a JSON object, each value's exact text. The line is valid JSON (it was parsed first).
fn top_level_members(line: &str) -> Vec<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut members = Vec::new();
    let mut i = skip_space(bytes, 0) + 1; // past `{`
    loop {
        i = skip_space(bytes, i);
        if bytes.get(i).is_none_or(|b| *b == b'}') {
            return members;
        }
        let key_end = string_end(bytes, i);
        let key = &line[i + 1..key_end - 1];
        i = skip_space(bytes, key_end) + 1; // past `:`
        i = skip_space(bytes, i);
        let start = i;
        let mut depth = 0usize;
        while let Some(&b) = bytes.get(i) {
            match b {
                b'"' => {
                    i = string_end(bytes, i);
                    continue;
                }
                b'{' | b'[' => depth += 1,
                b'}' | b']' if depth == 0 => break,
                b'}' | b']' => depth -= 1,
                b',' if depth == 0 => break,
                _ => {}
            }
            i += 1;
        }
        members.push((key, line[start..i].trim_end()));
        if bytes.get(i) == Some(&b',') {
            i += 1;
        }
    }
}

fn skip_space(bytes: &[u8], mut i: usize) -> usize {
    while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
        i += 1;
    }
    i
}

/// Past the closing quote of the string opening at `i`.
fn string_end(bytes: &[u8], mut i: usize) -> usize {
    i += 1;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'\\' => i += 2,
            b'"' => return i + 1,
            _ => i += 1,
        }
    }
    i
}
