//! A stored vocabulary read as its enum, **without losing what the enum does not know**.
//!
//! A column written by Java — or by hand, or by a version that knew one more value — may hold a spelling no
//! variant carries. Reading it as the enum alone would drop the row or rewrite the value; reading it as a
//! `String` and comparing with `wire_name()` everywhere is how a typo compares false forever and no compiler
//! says so. [`Lenient`] is both: the variant when the stored text is **exactly** its wire spelling, the text
//! itself otherwise, written back byte for byte. The fingerprint and the stored data are contracts: a value is
//! never case-folded, trimmed or replaced on its way through.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// An enumeration declared by `wire_enum!`: its spelling, both ways, exact.
pub trait WireEnum: Copy + 'static {
    fn wire_name(self) -> &'static str;
    fn from_wire(value: &str) -> Option<Self>;
}

/// A stored value of `T`'s vocabulary, as it was stored.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Lenient<T> {
    /// The text was exactly `T`'s wire spelling.
    Known(T),
    /// A spelling `T` does not carry — kept, and written back, as it was.
    Unknown(String),
}

impl<T: WireEnum> Lenient<T> {
    /// The stored text read exactly: `Known` only for a wire spelling, byte for byte.
    #[must_use]
    pub fn read(stored: impl Into<String> + AsRef<str>) -> Self {
        T::from_wire(stored.as_ref()).map_or_else(|| Self::Unknown(stored.into()), Self::Known)
    }

    /// The variant, when the stored text is one.
    #[must_use]
    pub const fn known(&self) -> Option<T> {
        match self {
            Self::Known(value) => Some(*value),
            Self::Unknown(_) => None,
        }
    }

    /// The text as stored — what a reading that folds case or trims (`Severity::lenient`) starts from.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Known(value) => value.wire_name(),
            Self::Unknown(text) => text,
        }
    }

    /// Whether the stored value is exactly `value`.
    #[must_use]
    pub fn is(&self, value: T) -> bool
    where
        T: PartialEq,
    {
        self.known() == Some(value)
    }
}

/// The text as stored, read where text is wanted — a label, a sort key, a column. Reading the vocabulary goes
/// through [`Lenient::known`] or [`Lenient::is`]: an exact variant, never a string compared by hand. This is what
/// lets a contract field move from `String` to `Lenient<T>` without every reader of its text changing.
impl<T: WireEnum> std::ops::Deref for Lenient<T> {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl<T: WireEnum> AsRef<str> for Lenient<T> {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl<T> From<T> for Lenient<T> {
    fn from(value: T) -> Self {
        Self::Known(value)
    }
}

/// A column read as text, typed once where the row is read (`#[sqlx(try_from = "String")]`).
impl<T: WireEnum> From<String> for Lenient<T> {
    fn from(stored: String) -> Self {
        Self::read(stored)
    }
}

impl<T: WireEnum> From<&str> for Lenient<T> {
    fn from(stored: &str) -> Self {
        Self::read(stored)
    }
}

impl<T: WireEnum> fmt::Display for Lenient<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The contract's shape: one of `T`'s spellings, or any other text — what `Deserialize` accepts and `Serialize`
/// writes back. Published as `T`'s vocabulary *or* a string, so a client learns the known values without
/// being told that the others cannot come.
#[cfg(feature = "schema")]
impl<T: WireEnum + schemars::JsonSchema> schemars::JsonSchema for Lenient<T> {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        format!("Lenient_{}", T::schema_name()).into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let known = generator.subschema_for::<T>();
        schemars::json_schema!({"anyOf": [known, {"type": "string"}]})
    }
}

impl<T: WireEnum> Serialize for Lenient<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de, T: WireEnum> Deserialize<'de> for Lenient<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    wire_enum! {
        /// A stored vocabulary, as `issue::Severity` spells its first values.
        enum Severity {
            Critical => "critical",
            High => "high",
        }
    }

    #[test]
    fn a_known_spelling_is_its_variant_and_anything_else_comes_back_as_it_was() {
        for known in Severity::ALL {
            assert_eq!(Lenient::read(known.wire_name()), Lenient::Known(*known));
        }
        for stored in ["HIGH", " high", "severe", ""] {
            let read: Lenient<Severity> = Lenient::read(stored);
            assert_eq!(read, Lenient::Unknown(stored.to_owned()), "{stored:?}");
            assert_eq!(read.as_str(), stored);
            assert_eq!(read.known(), None);
            let json = serde_json::to_string(&read).expect("json");
            assert_eq!(json, serde_json::to_string(stored).expect("json"));
            let back: Lenient<Severity> = serde_json::from_str(&json).expect("read");
            assert_eq!(back, read, "round trip of {stored:?}");
        }
        // A column read as text (`#[sqlx(try_from = "String")]`) is the same reading, owned or borrowed.
        for stored in ["high", "HIGH", ""] {
            let read: Lenient<Severity> = Lenient::read(stored);
            assert_eq!(Lenient::<Severity>::from(stored.to_owned()), read);
            assert_eq!(Lenient::<Severity>::from(stored), read);
        }
        let known: Lenient<Severity> = serde_json::from_str("\"critical\"").expect("read");
        assert!(known.is(Severity::Critical));
        assert_eq!(serde_json::to_string(&known).expect("json"), "\"critical\"");
    }
}
