//! A path segment as the contract publishes it: a number, a UUID — read as the text the client sent.
//!
//! Every route parses its own identifiers so that a malformed one is a 400 problem naming what it is
//! ("Invalid account id") or a 404, never axum's plain-text rejection. Typing the extractor `Path<i64>` would
//! have changed those answers; leaving it `Path<String>` published every identifier as a string, and the first
//! `v2.*` tag would have frozen that — a later integer counted as a break by `api-compat`. These types keep the
//! text, and the parsing where it was, and only say in the schema what the handler accepts.
//!
//! A segment typed here that the handler does not parse as said would publish a lie: the classification is
//! held by `tests/openapi.rs`, which names every path parameter's schema.

use serde::{Deserialize, Deserializer};
use std::borrow::Cow;
use std::ops::Deref;

macro_rules! segment {
    ($(#[$doc:meta])* $name:ident => $schema:tt) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $name(String);

        impl $name {
            /// The text as the client sent it.
            #[must_use]
            pub fn into_string(self) -> String {
                self.0
            }
        }

        impl Deref for $name {
            type Target = str;

            fn deref(&self) -> &str {
                &self.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                String::deserialize(deserializer).map(Self)
            }
        }

        impl schemars::JsonSchema for $name {
            fn inline_schema() -> bool {
                true
            }

            fn schema_name() -> Cow<'static, str> {
                stringify!($name).into()
            }

            fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
                schemars::json_schema!($schema)
            }
        }
    };
}

segment! {
    /// A row's identifier: a 64-bit integer.
    Id => {"type": "integer", "format": "int64"}
}

segment! {
    /// A small ordinal — a checklist's revision, a template's version, a schema's major: a 32-bit integer.
    Number => {"type": "integer", "format": "int32"}
}

segment! {
    /// An agent's, an API key's, a forge connection's or a credential's identifier.
    Uuid => {"type": "string", "format": "uuid"}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_text_is_kept_whatever_the_schema_says() {
        // The handler's own parser refuses it, with the problem it always gave.
        let id: Id = serde_json::from_value(serde_json::json!("twelve")).expect("any text");
        assert_eq!(&*id, "twelve");
        let generator = &mut schemars::SchemaGenerator::default();
        assert_eq!(
            serde_json::to_value(<Id as schemars::JsonSchema>::json_schema(generator))
                .expect("schema"),
            serde_json::json!({"type": "integer", "format": "int64"})
        );
    }
}
