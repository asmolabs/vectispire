//! Enumerations whose spelling is a contract — on the wire, in a column, inside a hash.

/// Declares an enum together with its wire spelling, written once.
///
/// The spelling sits beside the variant rather than being derived from its name, because it is
/// stored: renaming a variant must not silently rename what the database holds or what a
/// fingerprint hashed. `from_wire` is exact; callers that accepted a lenient form in Java say so
/// with their own function.
#[macro_export]
macro_rules! wire_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $( $(#[$vmeta:meta])* $variant:ident => $wire:literal ),+ $(,)?
        }
    ) => {
        // The derives before the caller's attributes: a `schemars(rename)` among them is a helper of the
        // `JsonSchema` derive, and a helper must follow the derive that introduces it.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, ::serde::Serialize, ::serde::Deserialize)]
        #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
        $(#[$meta])*
        $vis enum $name {
            $( $(#[$vmeta])* #[serde(rename = $wire)] $variant ),+
        }

        // The methods are as visible as the enum, which `$vis` decides: in a private module they are
        // unreachable, and saying `pub` here is what lets every caller's enum carry them.
        #[allow(unreachable_pub)]
        impl $name {
            /// Every value, in declaration order.
            pub const ALL: &'static [Self] = &[$( Self::$variant ),+];

            /// The spelling stored and sent.
            #[must_use]
            pub const fn wire_name(self) -> &'static str {
                match self { $( Self::$variant => $wire ),+ }
            }

            /// The value spelled exactly so, or `None`.
            #[must_use]
            pub fn from_wire(value: &str) -> Option<Self> {
                match value { $( $wire => Some(Self::$variant), )+ _ => None }
            }
        }

        impl $crate::lenient::WireEnum for $name {
            fn wire_name(self) -> &'static str {
                Self::wire_name(self)
            }

            fn from_wire(value: &str) -> Option<Self> {
                Self::from_wire(value)
            }
        }

        impl ::core::fmt::Display for $name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                f.write_str(self.wire_name())
            }
        }

        impl ::core::str::FromStr for $name {
            type Err = $crate::wire::UnknownWireName;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Self::from_wire(value).ok_or_else(|| $crate::wire::UnknownWireName {
                    kind: stringify!($name),
                    value: value.chars().take(64).collect(),
                })
            }
        }
    };
}

/// A spelling no variant carries. The value is cut at 64 characters: it ends up in a 400's
/// detail, and a client must not be able to make the answer as large as its request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown {kind}: \"{value}\"")]
pub struct UnknownWireName {
    pub kind: &'static str,
    pub value: String,
}
