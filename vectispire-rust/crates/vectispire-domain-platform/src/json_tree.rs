//! A JSON document read as Jackson 2's `ObjectMapper.readTree(String)` reads it, with the control plane's
//! mapper (`CoreConfiguration.objectMapper`, every parser feature at its default), and its nodes read as
//! `JsonNode.path(…)` and `asText(…)` read them.
//!
//! **Why not `serde_json::Value`**: the readers that use this answer an outside caller — a tracker's
//! webhook, whose body decides a 200 or a 400 — and serde parts with Jackson where a caller can see it:
//! it refuses what follows the first value (Jackson ignores it: `{"a":1}xyz` reads), nests to 128 (Jackson
//! to 1,000), refuses a number past a double's range (Jackson reads `1e400` as `Infinity`), and keeps an
//! integer past 64 bits only as a double (Jackson keeps it whole, and `asText` prints every digit). Every
//! rule below was measured on Jackson 2.22.4, the version `libs.versions.toml` pins; the cases are in the
//! tests.
//!
//! **One difference, stated**: a lone surrogate escape (`"\uD800"`) is a `String` Java can hold and Rust
//! cannot; it reads as U+FFFD here.

use vectispire_kernel::jackson_json::java_double_text;

/// `StreamReadConstraints.DEFAULT_MAX_DEPTH`: arrays and objects open at once.
const MAX_DEPTH: usize = 1_000;
/// `StreamReadConstraints.DEFAULT_MAX_NUM_LEN`, counted as Jackson counts it (see [`Parser::number`]).
const MAX_NUMBER_LENGTH: usize = 1_000;
/// `StreamReadConstraints.DEFAULT_MAX_NAME_LEN`, in UTF-16 units.
const MAX_NAME_LENGTH: usize = 50_000;

/// A node of the tree. A number keeps the text Jackson's node would print.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonNode {
    /// `MissingNode`: what `path` answers for a member that is not there, and what an empty document reads as.
    Missing,
    Null,
    Bool(bool),
    /// An `IntNode`, `LongNode` or `BigIntegerNode`, or a `DoubleNode`: the text `asText()` gives.
    Number(String),
    Text(String),
    Array(Vec<JsonNode>),
    /// Members in document order; a name given twice keeps its first place and its last value.
    Object(Vec<(String, JsonNode)>),
}

/// The document is not JSON, as Jackson's parser refuses it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a JSON document")]
pub struct Malformed;

static MISSING: JsonNode = JsonNode::Missing;

impl JsonNode {
    /// `ObjectMapper.readTree(String)`: the first value, whatever follows it (`FAIL_ON_TRAILING_TOKENS`
    /// is off); a document of whitespace only is [`JsonNode::Missing`].
    pub fn read(document: &str) -> Result<Self, Malformed> {
        let mut parser = Parser {
            bytes: document.as_bytes(),
            text: document,
            at: 0,
        };
        parser.skip_whitespace();
        if parser.at == parser.bytes.len() {
            return Ok(Self::Missing);
        }
        parser.value(0)
    }

    /// `ObjectReader.with(FAIL_ON_TRAILING_TOKENS).readTree(String)`: [`Self::read`], and anything but
    /// whitespace after the first value is refused — a report followed by something else is not what the
    /// tool wrote.
    pub fn read_entire(document: &str) -> Result<Self, Malformed> {
        let mut parser = Parser {
            bytes: document.as_bytes(),
            text: document,
            at: 0,
        };
        parser.skip_whitespace();
        if parser.at == parser.bytes.len() {
            return Ok(Self::Missing);
        }
        let value = parser.value(0)?;
        parser.skip_whitespace();
        if parser.at != parser.bytes.len() {
            return Err(Malformed);
        }
        Ok(value)
    }

    /// `isIntegralNumber()`: an `IntNode`, a `LongNode` or a `BigIntegerNode` — a `DoubleNode` prints with
    /// a `.`, always.
    #[must_use]
    pub fn is_integral_number(&self) -> bool {
        matches!(self, Self::Number(text) if !text.contains(['.', 'E']))
    }

    /// `asInt(defaultValue)`: a number cut to an `int` as Java casts it — an integer's low 32 bits, a
    /// double toward zero and saturated —, a text as `NumberInput.parseAsInt` reads it, a boolean as 1 or
    /// 0, and the default for anything else, `null` included.
    #[must_use]
    pub fn as_int(&self, default: i32) -> i32 {
        match self {
            Self::Number(text) if self.is_integral_number() => wrapped_int(text),
            Self::Number(text) => text.parse::<f64>().map_or(default, saturated_int),
            Self::Text(text) => parse_as_int(text, default),
            Self::Bool(flag) => i32::from(*flag),
            Self::Missing | Self::Null | Self::Array(_) | Self::Object(_) => default,
        }
    }

    /// `JsonNode.path(name)`: the member, or [`JsonNode::Missing`] — on anything but an object too.
    #[must_use]
    pub fn path(&self, name: &str) -> &Self {
        match self {
            Self::Object(members) => members
                .iter()
                .find(|(key, _)| key == name)
                .map_or(&MISSING, |(_, value)| value),
            _ => &MISSING,
        }
    }

    /// `asText(defaultValue)` with `null` as the default: absent and `null` are `None`, an object or an
    /// array is `""`, a scalar is its text.
    #[must_use]
    pub fn text_or_none(&self) -> Option<String> {
        match self {
            Self::Missing | Self::Null => None,
            Self::Array(_) | Self::Object(_) => Some(String::new()),
            Self::Bool(flag) => Some(flag.to_string()),
            Self::Number(text) | Self::Text(text) => Some(text.clone()),
        }
    }

    /// `asText("")`.
    #[must_use]
    pub fn text_or_empty(&self) -> String {
        self.text_or_none().unwrap_or_default()
    }

    /// `asText()`: absent is `""`, `null` is the text `"null"`.
    #[must_use]
    pub fn text(&self) -> String {
        match self {
            Self::Null => "null".to_owned(),
            other => other.text_or_empty(),
        }
    }

    /// `isTextual()`.
    #[must_use]
    pub const fn is_textual(&self) -> bool {
        matches!(self, Self::Text(_))
    }

    /// `hasNonNull(name)`: the member is there and is not `null`.
    #[must_use]
    pub fn has_non_null(&self, name: &str) -> bool {
        !matches!(self.path(name), Self::Missing | Self::Null)
    }

    /// `has(name)`: the member is there, `null` included.
    #[must_use]
    pub fn has(&self, name: &str) -> bool {
        !matches!(self.path(name), Self::Missing)
    }
}

/// `NumberInput.parseAsInt(text, default)`: trimmed; digits after an optional sign are an `int` or the
/// default when they overflow; anything else is `Double.parseDouble`, cut toward zero, or the default.
fn parse_as_int(text: &str, default: i32) -> i32 {
    let trimmed = vectispire_kernel::text::java_trim(text);
    if trimmed.is_empty() {
        return default;
    }
    let (unsigned, digits_from) = match trimmed.as_bytes()[0] {
        b'+' => (&trimmed[1..], 0),
        b'-' => (trimmed, 1),
        _ => (trimmed, 0),
    };
    if unsigned
        .bytes()
        .skip(digits_from)
        .all(|b| b.is_ascii_digit())
    {
        return unsigned.parse().unwrap_or(default);
    }
    java_parse_double(unsigned).map_or(default, saturated_int)
}

/// `Double.parseDouble` on what a scanner prints: a decimal, its `d`/`f` suffix allowed, `Infinity` and
/// `NaN` spelt as Java spells them; hexadecimal floats are not read.
fn java_parse_double(text: &str) -> Option<f64> {
    let text = vectispire_kernel::text::java_trim(text);
    let body = text.strip_suffix(['d', 'D', 'f', 'F']).unwrap_or(text);
    let unsigned = body.trim_start_matches(['+', '-']);
    match unsigned {
        "Infinity" | "NaN" => body.replace("Infinity", "inf").parse().ok(),
        _ if unsigned.starts_with(|c: char| c.is_ascii_digit() || c == '.') => body.parse().ok(),
        _ => None,
    }
}

/// `(int) longValue`, or `BigInteger.intValue()`: the low 32 bits of the integer, two's complement.
fn wrapped_int(text: &str) -> i32 {
    let (negative, digits) = text
        .strip_prefix('-')
        .map_or((false, text), |digits| (true, digits));
    let low = digits.bytes().fold(0_u32, |low, digit| {
        low.wrapping_mul(10).wrapping_add(u32::from(digit - b'0'))
    });
    let low = if negative { low.wrapping_neg() } else { low };
    i32::from_ne_bytes(low.to_ne_bytes())
}

/// `(int) double`: toward zero, saturated, `NaN` as 0.
fn saturated_int(value: f64) -> i32 {
    // `as` from a float saturates and maps NaN to 0, which is Java's narrowing conversion.
    #[expect(clippy::cast_possible_truncation)]
    let cut = value as i32;
    cut
}

struct Parser<'a> {
    bytes: &'a [u8],
    text: &'a str,
    at: usize,
}

impl Parser<'_> {
    /// JSON's four whitespace characters, and no other (a BOM is refused, as Jackson refuses it).
    fn skip_whitespace(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.bytes.get(self.at) {
            self.at += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn value(&mut self, depth: usize) -> Result<JsonNode, Malformed> {
        match self.peek().ok_or(Malformed)? {
            b'{' => self.object(depth + 1),
            b'[' => self.array(depth + 1),
            b'"' => self.string().map(JsonNode::Text),
            b't' => self.literal("true", JsonNode::Bool(true)),
            b'f' => self.literal("false", JsonNode::Bool(false)),
            b'n' => self.literal("null", JsonNode::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(Malformed),
        }
    }

    /// A keyword, which an identifier character must not follow (`truex` is refused).
    fn literal(&mut self, word: &str, node: JsonNode) -> Result<JsonNode, Malformed> {
        let end = self.at + word.len();
        if self.bytes.get(self.at..end) != Some(word.as_bytes()) {
            return Err(Malformed);
        }
        if self
            .bytes
            .get(end)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b >= 0x80)
        {
            return Err(Malformed);
        }
        self.at = end;
        Ok(node)
    }

    fn object(&mut self, depth: usize) -> Result<JsonNode, Malformed> {
        if depth > MAX_DEPTH {
            return Err(Malformed);
        }
        self.at += 1;
        let mut members: Vec<(String, JsonNode)> = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(JsonNode::Object(members));
        }
        loop {
            self.skip_whitespace();
            if self.peek() != Some(b'"') {
                return Err(Malformed);
            }
            let name = self.string()?;
            if name.encode_utf16().count() > MAX_NAME_LENGTH {
                return Err(Malformed);
            }
            self.skip_whitespace();
            if self.peek() != Some(b':') {
                return Err(Malformed);
            }
            self.at += 1;
            self.skip_whitespace();
            let value = self.value(depth)?;
            // `ObjectNode.replace`: the last value, at the first place.
            match members.iter_mut().find(|(key, _)| *key == name) {
                Some(member) => member.1 = value,
                None => members.push((name, value)),
            }
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    return Ok(JsonNode::Object(members));
                }
                _ => return Err(Malformed),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<JsonNode, Malformed> {
        if depth > MAX_DEPTH {
            return Err(Malformed);
        }
        self.at += 1;
        let mut values = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.at += 1;
            return Ok(JsonNode::Array(values));
        }
        loop {
            self.skip_whitespace();
            values.push(self.value(depth)?);
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b']') => {
                    self.at += 1;
                    return Ok(JsonNode::Array(values));
                }
                _ => return Err(Malformed),
            }
        }
    }

    /// A string: no unescaped control character, the eight escapes and `\uXXXX`.
    fn string(&mut self) -> Result<String, Malformed> {
        self.at += 1;
        let mut out = String::new();
        loop {
            let start = self.at;
            while let Some(b) = self.peek() {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.at += 1;
            }
            // Whole UTF-8 sequences only: the loop stops on ASCII bytes.
            out.push_str(self.text.get(start..self.at).ok_or(Malformed)?);
            match self.peek().ok_or(Malformed)? {
                b'"' => {
                    self.at += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.at += 1;
                    let escaped = self.peek().ok_or(Malformed)?;
                    self.at += 1;
                    match escaped {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let unit = self.hex4()?;
                            out.push(self.code_point(unit)?);
                        }
                        _ => return Err(Malformed),
                    }
                }
                _ => return Err(Malformed),
            }
        }
    }

    fn hex4(&mut self) -> Result<u16, Malformed> {
        let digits = self.text.get(self.at..self.at + 4).ok_or(Malformed)?;
        if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Malformed);
        }
        self.at += 4;
        u16::from_str_radix(digits, 16).map_err(|_| Malformed)
    }

    /// A UTF-16 unit, joined with the low surrogate escaped right after it; a lone surrogate is U+FFFD.
    fn code_point(&mut self, unit: u16) -> Result<char, Malformed> {
        if (0xD800..0xDC00).contains(&unit)
            && self.bytes.get(self.at..self.at + 2) == Some(b"\\u".as_slice())
        {
            let rewind = self.at;
            self.at += 2;
            let low = self.hex4()?;
            if (0xDC00..0xE000).contains(&low) {
                let joined =
                    0x10000 + ((u32::from(unit) - 0xD800) << 10) + (u32::from(low) - 0xDC00);
                return Ok(char::from_u32(joined).unwrap_or('\u{FFFD}'));
            }
            self.at = rewind;
        }
        Ok(char::from_u32(u32::from(unit)).unwrap_or('\u{FFFD}'))
    }

    /// `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`. An integer prints as its value (`-0` is `0`,
    /// every digit past 64 bits kept); a floating-point number as `Double.toString` of the nearest double.
    ///
    /// Jackson's length ceiling counts the integer digits, the fraction's and the exponent's — the sign
    /// and a lone leading `0` not counted, as measured: `0.` and a thousand digits reads, a thousand and
    /// one does not.
    fn number(&mut self) -> Result<JsonNode, Malformed> {
        let start = self.at;
        let negative = self.peek() == Some(b'-');
        if negative {
            self.at += 1;
        }
        let integer = self.digits();
        let integer_text = &self.text[integer.clone()];
        if integer_text.is_empty() || (integer_text.len() > 1 && integer_text.starts_with('0')) {
            return Err(Malformed);
        }
        let mut counted = if integer_text == "0" {
            0
        } else {
            integer_text.len()
        };
        let mut floating = false;
        if self.peek() == Some(b'.') {
            self.at += 1;
            let fraction = self.digits();
            if fraction.is_empty() {
                return Err(Malformed);
            }
            counted += fraction.len();
            floating = true;
        }
        if let Some(b'e' | b'E') = self.peek() {
            self.at += 1;
            if let Some(b'+' | b'-') = self.peek() {
                self.at += 1;
            }
            let exponent = self.digits();
            if exponent.is_empty() {
                return Err(Malformed);
            }
            counted += exponent.len();
            floating = true;
        }
        if counted > MAX_NUMBER_LENGTH {
            return Err(Malformed);
        }
        // A number runs into nothing but a separator or the end (`1x` is refused).
        if self
            .peek()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
        {
            return Err(Malformed);
        }
        let text = &self.text[start..self.at];
        if floating {
            let value: f64 = text.parse().map_err(|_| Malformed)?;
            return Ok(JsonNode::Number(java_double_text(value)));
        }
        let digits = integer_text.to_owned();
        Ok(JsonNode::Number(if negative && digits != "0" {
            format!("-{digits}")
        } else {
            digits
        }))
    }

    fn digits(&mut self) -> std::ops::Range<usize> {
        let start = self.at;
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.at += 1;
        }
        start..self.at
    }
}

#[cfg(test)]
mod tests;
