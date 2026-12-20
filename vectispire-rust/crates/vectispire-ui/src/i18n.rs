//! Every string of the interface, in English and in French — taken from the Angular interface's
//! `public/i18n/{en,fr}.json`, so the words a user knows do not change with the framework.
//!
//! **A key is an enum variant, and both languages are arms of one `match`**: a string added in
//! English and forgotten in French does not compile. Angular checked this with a spec over two
//! JSON files; here it is the type checker's.

/// Declares a vocabulary: an enum whose every word is written in English and in French, side by side, with
/// `get` choosing one and `ALL` listing them for the tests that walk them. **The one macro of the interface's
/// words** — each screen's vocabulary is an invocation, never a copy of it: eight copies had drifted apart
/// (one took doc comments, the others did not).
macro_rules! words {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $( $(#[$vmeta:meta])* $variant:ident => $en:literal, $fr:literal; )+
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        $vis enum $name {
            $( $(#[$vmeta])* $variant ),+
        }

        impl $name {
            /// Every word, in declaration order.
            pub const ALL: &'static [Self] = &[$( Self::$variant ),+];

            #[must_use]
            pub const fn get(self, lang: $crate::i18n::Lang) -> &'static str {
                match (self, lang) {
                    $(
                        (Self::$variant, $crate::i18n::Lang::En) => $en,
                        (Self::$variant, $crate::i18n::Lang::Fr) => $fr,
                    )+
                }
            }
        }
    };
}

pub mod access;
pub mod adoption;
pub mod approvals;
pub mod asvs;
pub mod audit_operations;
pub mod checklists;
pub mod compliance_prose;
pub mod configuration;
pub mod coverage;
pub mod evidence;
pub mod exploration;
pub mod fix_plan;
pub mod glossary;
pub mod governance;
pub mod integrations;
pub mod issue_filters;
pub mod my_work;
pub mod owasp;
pub mod posture;
pub mod project_glance;
pub mod release;
pub mod scan_evidence;
pub mod security_roles;
pub mod setting_words;
pub mod shell;
pub mod transparency;
pub mod triage_rules;
// Lot 4: projects, repositories, remediation, OWASP and exposure.
pub mod projects;

/// The interface's language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Lang {
    #[default]
    En,
    Fr,
}

impl Lang {
    /// The language as the server keeps it — the account's choice and the installation's default.
    #[must_use]
    pub const fn interface(self) -> vectispire_contracts::view::InterfaceLanguage {
        match self {
            Self::En => vectispire_contracts::view::InterfaceLanguage::English,
            Self::Fr => vectispire_contracts::view::InterfaceLanguage::French,
        }
    }

    #[must_use]
    pub const fn of(language: vectispire_contracts::view::InterfaceLanguage) -> Self {
        match language {
            vectispire_contracts::view::InterfaceLanguage::English => Self::En,
            vectispire_contracts::view::InterfaceLanguage::French => Self::Fr,
        }
    }
}

mod problems;
mod template;
mod text;

pub use problems::{KnownProblem, problem};
pub use template::{fill, placeholders};
pub use text::Text;
