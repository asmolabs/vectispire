//! What a new password may not be beyond its length: one of the passwords attackers try first, or a word
//! of this installation or of the account with digits and symbols around it (ASVS 5.0 V6.2.4, V6.1.2,
//! V6.2.11). **Beyond Java**, which accepts both.
//!
//! **Checked offline.** The list is SecLists' million most common passwords cut to the 46,296 of at least
//! twelve characters (`assets/common-passwords/NOTICE.md`: provenance, licence, hashes), embedded in the
//! binary deflated and inflated once, at the first password set. Nothing is sent anywhere. A binary that
//! never sets a password (the agent, the interface) never references it, and the linker drops it.
//!
//! **Compared as a person would read it.** Both sides are folded the same way — NFKC, then lower case,
//! then NFKC again (a lower-casing can leave a composed form behind) — so `PASSWORD1234`,
//! `Password1234` and a full-width `ｐａｓｓｗｏｒｄ1234` are the same entry. The password itself is
//! hashed exactly as typed (V6.2.8): only the comparison folds.
//!
//! **A context word** is the product's name (`vectispire`), the installation's name (`VECTISPIRE_BRAND_NAME`)
//! and the account's username, each also split into its parts (`laurent.boucher` → `laurent`,
//! `boucher`); a word or a part shorter than [`MIN_CONTEXT_WORD`] is no word. A password is **built on** them
//! when, folded and stripped to its letters and digits, removing every occurrence of every word leaves
//! **no letter**: the words with only digits and symbols added (`Vectispire2026!`, `admin-vectispire-1`).
//! A password that holds a word among other letters (`my vectispire horse battery`) is accepted: those
//! letters are the strength the rule is about. Look-alike substitutions are not undone (`v3ctispire` is
//! not `vectispire`): the rule is the trivial case ASVS names, defined so a person can predict it.

use crate::report::Brand;
use std::collections::HashSet;
use std::sync::LazyLock;
use unicode_normalization::UnicodeNormalization;

/// The product's own name, whatever the installation calls itself.
pub const PRODUCT_NAME: &str = "vectispire";

/// Shorter, a part of a name is noise: a username `al` would refuse every password holding `al` and
/// digits only by accident.
pub const MIN_CONTEXT_WORD: usize = 3;

/// The list, as `build.py` wrote it.
const EMBEDDED: &[u8] = include_bytes!("../assets/common-passwords/common-passwords.zlib");

/// The uncompressed list's ceiling: four times its size, so a list grown by a refresh still inflates and a
/// corrupted stream cannot take the memory.
const INFLATED_CEILING: usize = 4 * 1024 * 1024;

/// The common passwords, folded, read once. `None` only if the embedded bytes do not inflate — which the
/// crate's test rules out for the bytes it ships; the check then fails closed.
static COMMON: LazyLock<Option<HashSet<String>>> = LazyLock::new(|| read_list(EMBEDDED));

/// A deflated list, one password a line, folded; `None` when it does not inflate within the ceiling or is
/// not UTF-8.
fn read_list(deflated: &[u8]) -> Option<HashSet<String>> {
    let bytes =
        miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(deflated, INFLATED_CEILING).ok()?;
    let text = String::from_utf8(bytes).ok()?;
    Some(text.split('\n').map(fold).collect())
}

/// NFKC, lower case, NFKC: the one way a password and a list entry are compared.
#[must_use]
pub fn fold(text: &str) -> String {
    text.nfkc()
        .collect::<String>()
        .to_lowercase()
        .nfkc()
        .collect()
}

/// Folded and kept to its letters and digits: what a context word is looked for in.
fn skeleton(text: &str) -> String {
    fold(text).chars().filter(|c| c.is_alphanumeric()).collect()
}

/// Whether `password` is on the embedded list; `None` when the list cannot be read.
#[must_use]
pub fn is_common(password: &str) -> Option<bool> {
    on_list(COMMON.as_ref(), password)
}

fn on_list(list: Option<&HashSet<String>>, password: &str) -> Option<bool> {
    list.map(|common| common.contains(&fold(password)))
}

/// Which word a password was built on, in the order they are looked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextWord {
    Username,
    Brand,
    Product,
}

/// The words one account's new password is judged against: the installation's name and the account's.
#[derive(Debug, Clone, Copy)]
pub struct PasswordContext<'a> {
    brand: &'a Brand,
    username: &'a str,
}

impl<'a> PasswordContext<'a> {
    #[must_use]
    pub fn new(brand: &'a Brand, username: &'a str) -> Self {
        Self { brand, username }
    }

    /// The first word kind — username, then the installation's name, then the product's — the password is
    /// built on, if any. Every word is removed together, so `admin-vectispire-2026` is built on the
    /// username `admin` even though it needs the product's name too.
    #[must_use]
    pub fn built_on(&self, password: &str) -> Option<ContextWord> {
        let kinds = [
            (ContextWord::Username, words(self.username)),
            (ContextWord::Brand, words(self.brand.as_str())),
            (ContextWord::Product, words(PRODUCT_NAME)),
        ];
        let mut all: Vec<&str> = kinds
            .iter()
            .flat_map(|(_, w)| w.iter().map(String::as_str))
            .collect();
        // Longest first, so a whole name goes before its parts.
        all.sort_by_key(|w| std::cmp::Reverse(w.len()));
        let mut rest = skeleton(password);
        loop {
            let before = rest.len();
            for word in &all {
                rest = rest.replace(word, "");
            }
            if rest.len() == before {
                break;
            }
        }
        if rest.chars().any(char::is_alphabetic) {
            return None;
        }
        let folded = skeleton(password);
        kinds
            .iter()
            .find(|(_, w)| w.iter().any(|word| folded.contains(word.as_str())))
            .map(|(kind, _)| *kind)
    }
}

/// A name's skeleton and its parts (split where it is not a letter or a digit), each at least
/// [`MIN_CONTEXT_WORD`] characters.
fn words(name: &str) -> Vec<String> {
    let folded = fold(name);
    let mut words: Vec<String> = folded
        .split(|c: char| !c.is_alphanumeric())
        .map(str::to_owned)
        .collect();
    words.push(skeleton(name));
    words.retain(|w| w.chars().count() >= MIN_CONTEXT_WORD);
    words.sort();
    words.dedup();
    words
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn the_embedded_list_is_the_one_its_notice_describes() {
        let bytes =
            miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(EMBEDDED, INFLATED_CEILING)
                .expect("inflates");
        assert_eq!(
            hex::encode(Sha256::digest(&bytes)),
            "3fae15212a60448cf29f2eee0fca572f5c7e3c38a5d77022f3a2b9a5fb24d0e6",
            "the hash NOTICE.md records"
        );
        let text = String::from_utf8(bytes).expect("utf-8");
        assert_eq!(text.split('\n').count(), 46_296);
        assert!(
            text.split('\n')
                .all(|entry| entry.encode_utf16().count() >= 12),
            "only what the length rule lets through"
        );
        assert!(COMMON.as_ref().is_some_and(|c| c.len() > 40_000));
    }

    #[test]
    fn common_passwords_are_found_whatever_their_case_and_width() {
        for typed in [
            "qwerty123456",
            "QWERTY123456",
            "Qwerty123456",
            "１qaz２wsx３edc", // full-width digits fold to ASCII under NFKC
            "ｑｗｅｒｔｙ１２３４５６", // full-width letters too
            "PASSWORD1234",
        ] {
            assert_eq!(is_common(typed), Some(true), "{typed}");
        }
        for typed in [
            "correct horse battery staple",
            "qwerty1234567890zz",
            "qwerty123456 ",
        ] {
            assert_eq!(is_common(typed), Some(false), "{typed}");
        }
    }

    #[test]
    fn a_password_built_on_a_context_word_is_found() {
        let brand = Brand::new(Some("Acme Security"));
        let context = PasswordContext::new(&brand, "laurent.boucher");
        for (typed, kind) in [
            ("Laurent.Boucher1", ContextWord::Username),
            ("boucher!!2026!!", ContextWord::Username),
            ("laurentboucher", ContextWord::Username),
            ("ACME-Security-2026", ContextWord::Brand),
            ("security123456", ContextWord::Brand),
            ("Vectispire2026!", ContextWord::Product),
            ("vectispire vectispire", ContextWord::Product),
            ("ＶＥＣＴＩＳＰＩＲＥ_2026", ContextWord::Product),
            // Every word removed together; the first kind it holds is named.
            ("acme-vectispire-laurent-9", ContextWord::Username),
        ] {
            assert_eq!(context.built_on(typed), Some(kind), "{typed}");
        }
        for typed in [
            "my vectispire horse battery",
            "v3ctispire2026!!",
            "a long enough passphrase",
            "123456789012345",
            "!!!!!!!!!!!!!!",
        ] {
            assert_eq!(context.built_on(typed), None, "{typed}");
        }
    }

    #[test]
    fn a_list_that_cannot_be_read_checks_nothing_and_says_so() {
        assert_eq!(read_list(b"not deflated"), None);
        let bomb = miniz_oxide::deflate::compress_to_vec_zlib(&vec![b'a'; INFLATED_CEILING + 1], 9);
        assert_eq!(read_list(&bomb), None, "past the ceiling");
        assert_eq!(on_list(None, "qwerty123456"), None);
        let small = miniz_oxide::deflate::compress_to_vec_zlib(b"Hunter2Hunter2\nother", 6);
        let list = read_list(&small).expect("reads");
        assert_eq!(on_list(Some(&list), "HUNTER2hunter2"), Some(true));
    }

    #[test]
    fn a_short_name_is_no_word() {
        let brand = Brand::default();
        let context = PasswordContext::new(&brand, "al");
        assert_eq!(context.built_on("al2026al2026al"), None);
        assert_eq!(
            words("a.bc.def"),
            vec!["abcdef".to_owned(), "def".to_owned()]
        );
    }
}
