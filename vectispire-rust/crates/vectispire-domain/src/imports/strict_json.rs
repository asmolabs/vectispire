//! JSON read under the guards `SarifReport` and `BuildSbom` give Jackson (`StreamReadConstraints`:
//! nesting at 64, a string at 1,000,000 characters, a number at 100; `STRICT_DUPLICATE_DETECTION`), then
//! held as a tree the readers walk the way they walk Jackson's `JsonNode`.
//!
//! **Why not `serde_json::from_slice`**: it resolves a key given twice by keeping the last, nests to
//! 128, and takes a number of any length. A document built to cost more to read than to send, or to
//! say two things at once, is refused here as Jackson refuses it — the refusal's first line is
//! Jackson's own wording for these four guards; a plain syntax error is described in `serde_json`'s.

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use std::fmt;

const MAX_DEPTH: usize = 64;
const MAX_STRING: usize = 1_000_000;
const MAX_NUMBER: usize = 100;

/// Why a document did not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unreadable {
    /// Not JSON, or past a guard: the parser's first line, without its position.
    Syntax(String),
    /// A whole value, then more: Jackson's `nextToken() != null`.
    Trailing,
}

/// The document's one value, or `None` for a document of whitespace only — Jackson's `readTree` then
/// answers `null`, which the readers refuse as "not a JSON object".
pub(crate) fn read(document: &[u8]) -> Result<Option<Value>, Unreadable> {
    if document
        .iter()
        .all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
    {
        return Ok(None);
    }
    longest_number(document)?;
    let mut parser = serde_json::Deserializer::from_slice(document);
    let value = Seed { depth: 0 }
        .deserialize(&mut parser)
        .map_err(|error| Unreadable::Syntax(first_line(&error)))?;
    parser.end().map_err(|_| Unreadable::Trailing)?;
    Ok(Some(value))
}

/// serde_json's message without the ` at line L column C` it appends: Jackson's first line names no
/// position either, the position is on its second.
fn first_line(error: &serde_json::Error) -> String {
    let text = error.to_string();
    let cut = match text.rfind(" at line ") {
        Some(at) if text[at..].contains(" column ") => &text[..at],
        _ => text.as_str(),
    };
    cut.lines().next().unwrap_or("no detail").to_owned()
}

/// `maxNumberLength`: a number token outside the strings, longer than a hundred characters.
fn longest_number(document: &[u8]) -> Result<(), Unreadable> {
    let mut in_string = false;
    let mut escaped = false;
    let mut run = 0_usize;
    for &byte in document {
        if in_string {
            match (escaped, byte) {
                (true, _) => escaped = false,
                (false, b'\\') => escaped = true,
                (false, b'"') => in_string = false,
                _ => {}
            }
            continue;
        }
        if matches!(byte, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E') {
            run += 1;
            if run > MAX_NUMBER {
                return Err(Unreadable::Syntax(format!(
                    "Number value length ({run}) exceeds the maximum allowed ({MAX_NUMBER}, from `StreamReadConstraints.getMaxNumberLength()`)"
                )));
            }
        } else {
            run = 0;
            in_string = byte == b'"';
        }
    }
    Ok(())
}

/// Builds the tree, counting the depth on the way down.
struct Seed {
    depth: usize,
}

impl Seed {
    fn deeper<E: de::Error>(&self) -> Result<Self, E> {
        let depth = self.depth + 1;
        if depth > MAX_DEPTH {
            return Err(E::custom(format!(
                "Document nesting depth ({depth}) exceeds the maximum allowed ({MAX_DEPTH}, from `StreamReadConstraints.getMaxNestingDepth()`)"
            )));
        }
        Ok(Self { depth })
    }
}

impl<'de> DeserializeSeed<'de> for Seed {
    type Value = Value;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Seed {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("a number that is not finite"))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        let length = super::utf16_len(value);
        if length > MAX_STRING {
            return Err(E::custom(format!(
                "String value length ({length}) exceeds the maximum allowed ({MAX_STRING}, from `StreamReadConstraints.getMaxStringLength()`)"
            )));
        }
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Value, E> {
        self.visit_str(&value)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        loop {
            let seed = self.deeper()?;
            match seq.next_element_seed(seed)? {
                Some(item) => items.push(item),
                None => return Ok(Value::Array(items)),
            }
        }
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        let deeper = self.deeper::<A::Error>()?;
        while let Some(key) = map.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(de::Error::custom(format!("Duplicate field '{key}'")));
            }
            let value = map.next_value_seed(Seed {
                depth: deeper.depth,
            })?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

/// The node at `field` of an object — `JsonNode.get`: `None` for a missing field or a non-object.
pub(crate) fn get<'a>(node: Option<&'a Value>, field: &str) -> Option<&'a Value> {
    node.and_then(Value::as_object).and_then(|o| o.get(field))
}

/// `JsonNode`'s iteration: an array's elements, an object's values, nothing for anything else.
pub(crate) fn elements(node: Option<&Value>) -> Vec<&Value> {
    match node {
        Some(Value::Array(items)) => items.iter().collect(),
        Some(Value::Object(object)) => object.values().collect(),
        _ => Vec::new(),
    }
}

/// The readers' `text(node, field)`: a string field, stripped, `None` when absent, not a string or
/// blank.
pub(crate) fn text(node: Option<&Value>, field: &str) -> Option<String> {
    match get(node, field) {
        Some(Value::String(value)) => Some(vectispire_kernel::text::java_strip(value))
            .filter(|v| !v.is_empty())
            .map(str::to_owned),
        _ => None,
    }
}

/// `JsonNode.asText(default)`: absent and `null` take the default; a string is itself, a number and a
/// boolean their text, a container the empty string.
pub(crate) fn as_text(node: Option<&Value>, default: &str) -> String {
    crate::scan_artifacts::jackson::as_text(node).unwrap_or_else(|| default.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unreadable(document: &str) -> String {
        match read(document.as_bytes()) {
            Err(Unreadable::Syntax(why)) => why,
            other => panic!("{document}: {other:?}"),
        }
    }

    #[test]
    fn a_key_given_twice_is_refused_in_jacksons_words() {
        assert_eq!(
            unreadable(r#"{"version":"2.1.0","version":"2.1.0"}"#),
            "Duplicate field 'version'"
        );
    }

    #[test]
    fn nesting_is_held_at_sixty_four() {
        let at_bound = format!("{}{}", "[".repeat(64), "]".repeat(64));
        assert!(read(at_bound.as_bytes()).is_ok());
        let past = format!("{}{}", "[".repeat(65), "]".repeat(65));
        assert!(unreadable(&past).starts_with("Document nesting depth (65) exceeds"));
        let objects = format!("{}1{}", r#"{"a":"#.repeat(65), "}".repeat(65));
        assert!(unreadable(&objects).contains("nesting depth"));
    }

    #[test]
    fn a_number_past_a_hundred_characters_is_refused_and_a_string_holding_one_is_not() {
        let long = "1".repeat(101);
        assert!(unreadable(&format!("[{long}]")).starts_with("Number value length (101)"));
        assert!(read(format!("[\"{long}\"]").as_bytes()).is_ok());
        assert!(read(format!("[\"\\\"{long}\"]").as_bytes()).is_ok());
    }

    #[test]
    fn trailing_content_and_whitespace_alone() {
        assert_eq!(read(b"{} {}"), Err(Unreadable::Trailing));
        assert_eq!(read(b" \n "), Ok(None));
        assert!(read(b"{} \n").is_ok());
    }

    #[test]
    fn a_string_past_the_bound_is_refused() {
        let long = "a".repeat(1_000_001);
        assert!(unreadable(&format!("[\"{long}\"]")).starts_with("String value length (1000001)"));
    }

    #[test]
    fn iteration_and_text_read_as_jackson_does() {
        let value: Value = serde_json::json!({"a": {"x": 1, "y": 2}, "s": "  v ", "n": 5, "b": ""});
        assert_eq!(elements(get(Some(&value), "a")).len(), 2);
        assert_eq!(text(Some(&value), "s").as_deref(), Some("v"));
        assert_eq!(text(Some(&value), "n"), None);
        assert_eq!(text(Some(&value), "b"), None);
        assert_eq!(as_text(get(Some(&value), "n"), "d"), "5");
        assert_eq!(as_text(get(Some(&value), "a"), "d"), "");
        assert_eq!(as_text(get(Some(&value), "missing"), "d"), "d");
    }
}
