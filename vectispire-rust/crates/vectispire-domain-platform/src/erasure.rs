//! A deleted account's personal data, erased — what replaces the person's names where a record of what
//! they did must outlive them (the audit log, the triage and checklist attributions), and how an audit
//! entry is pseudonymised without breaking the chain.
//!
//! **Pseudonymised, not anonymised, and on purpose.** Every trace of one account becomes the same
//! [`pseudonym`], `erased:<id>`: the record still shows that one person proposed a rule and another
//! approved it (four-eyes stays readable), and nothing in the database maps the pseudonym back to a name
//! once the account row is gone. The `:` is outside the username grammar (`account::Username`), so no
//! account created later — not even one given the deleted person's name — can be mistaken for it, nor
//! inherit their triage: an attribution left as the bare username would have passed to whoever took the
//! name next.
//!
//! **Names are replaced as whole tokens**, never as substrings: erasing `al` must not touch `alice` or
//! `total`. A token ends where a character no username, address or name continues with stands — a space,
//! a quote, a bracket, a colon, a sentence's final full stop. Matching ignores case: an address is typed
//! in any case and still names the same person.

use vectispire_kernel::text::truncate_utf16;

/// Width of the audit log's text columns (`resource_id`, `user_id`, `description`).
const AUDIT_TEXT_COLUMN: usize = 255;

/// The operation of the entry an erasure is recorded by — the audit chain's rule, defined with it.
pub use crate::audit::ERASURE_OPERATION;

/// The deletion's own entry — the erasure every pseudonymised entry names. **It names the account by its
/// pseudonym only**: an entry written after the erasure with the username in it would undo it.
#[must_use]
pub fn deletion_recorded(
    lead: &str,
    account_id: i64,
    audit_entries: u64,
    attributions: u64,
) -> String {
    format!(
        "{lead}: {} — personal data erased: {audit_entries} audit entr{} and {attributions} attribution{} pseudonymised",
        pseudonym(account_id),
        if audit_entries == 1 { "y" } else { "ies" },
        if attributions == 1 { "" } else { "s" },
    )
}

/// What a deleted account is called from now on, wherever it is named.
#[must_use]
pub fn pseudonym(account_id: i64) -> String {
    format!("erased:{account_id}")
}

/// The names a person is known by: what is searched for, and replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    pub account_id: i64,
    pub username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
}

impl Person {
    /// The names to replace, longest first — an address holding the username is replaced whole, not left
    /// as `erased:7@example.org` — blanks and single characters left out: a one-letter display name
    /// would rewrite every article in every sentence.
    #[must_use]
    pub fn names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = [
            Some(self.username.as_str()),
            self.email.as_deref(),
            self.display_name.as_deref(),
        ]
        .into_iter()
        .flatten()
        .map(str::trim)
        .filter(|name| name.chars().count() >= 2)
        .collect();
        names.sort_by_key(|name| std::cmp::Reverse(name.chars().count()));
        names.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
        names
    }

    #[must_use]
    pub fn pseudonym(&self) -> String {
        pseudonym(self.account_id)
    }

    /// `text` with every one of the person's names replaced by their pseudonym.
    #[must_use]
    pub fn redact(&self, text: &str) -> String {
        let pseudonym = self.pseudonym();
        self.names()
            .into_iter()
            .fold(text.to_owned(), |text, name| {
                replace_tokens(&text, name, &pseudonym)
            })
    }

    /// Whether an entry's `user_id` is this person acting: the username itself, or the attribution of one
    /// of their API keys (`alice (API key ci)`, `api_key::java_attribution`).
    #[must_use]
    pub fn is_actor(&self, user_id: &str) -> bool {
        user_id == self.username
            || user_id
                .strip_prefix(self.username.as_str())
                .is_some_and(|rest| rest.starts_with(" (API key "))
    }
}

/// A character a name may continue with: letters, digits and the joiners of usernames and addresses.
fn continues_name(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-' | '@' | '+')
}

/// Whether the name ending before `chars[at]` stops there. A `.` stops it unless a name character follows
/// (`alice.` ends a sentence, `alice.b` is another name); so does a `:` unless a digit follows, so that a
/// pseudonym already written, `erased:7`, is not taken for a person called `erased`.
fn ends_at(chars: &[char], at: usize) -> bool {
    let Some(&next) = chars.get(at) else {
        return true;
    };
    let after = chars.get(at + 1).copied();
    match next {
        '.' => !after.is_some_and(continues_name),
        ':' => !after.is_some_and(|c| c.is_ascii_digit()),
        c => !continues_name(c),
    }
}

/// Whether a name may start at `chars[at]`: nothing name-like right before it, a `.` included when a name
/// character precedes it (`x.alice` is another name).
fn starts_at(chars: &[char], at: usize) -> bool {
    let Some(previous) = at.checked_sub(1).map(|i| chars[i]) else {
        return true;
    };
    match previous {
        '.' => !at.checked_sub(2).is_some_and(|i| continues_name(chars[i])),
        c => !continues_name(c),
    }
}

fn same_letter(a: char, b: char) -> bool {
    a == b || a.to_lowercase().eq(b.to_lowercase())
}

/// `text` with every whole-token occurrence of `name`, in any case, replaced by `with`.
#[must_use]
pub fn replace_tokens(text: &str, name: &str, with: &str) -> String {
    let needle: Vec<char> = name.chars().collect();
    if needle.is_empty() {
        return text.to_owned();
    }
    let hay: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < hay.len() {
        let end = i + needle.len();
        let here = end <= hay.len()
            && hay[i..end]
                .iter()
                .zip(&needle)
                .all(|(&a, &b)| same_letter(a, b))
            && starts_at(&hay, i)
            && ends_at(&hay, end);
        if here {
            out.push_str(with);
            i = end;
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    out
}

/// The personal fields of an audit entry, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditFields {
    pub resource_id: String,
    pub user_id: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub description: String,
}

/// What an entry becomes once the person is erased from it, or `None` when it does not name them.
///
/// **The client goes only with the actor**: an entry where the person acted loses its address and agent,
/// which are theirs; one where an administrator acted *on* them keeps the administrator's, which are not.
#[must_use]
pub fn erase_entry(fields: &AuditFields, person: &Person) -> Option<AuditFields> {
    let acting = fields
        .user_id
        .as_deref()
        .is_some_and(|u| person.is_actor(u));
    let column = |text: String| truncate_utf16(&text, AUDIT_TEXT_COLUMN).to_owned();
    let erased = AuditFields {
        resource_id: column(person.redact(&fields.resource_id)),
        user_id: fields.user_id.as_deref().map(|u| {
            if acting {
                person.pseudonym()
            } else {
                column(person.redact(u))
            }
        }),
        ip_address: if acting {
            None
        } else {
            fields.ip_address.clone()
        },
        user_agent: if acting {
            None
        } else {
            fields.user_agent.clone()
        },
        description: column(person.redact(&fields.description)),
    };
    (erased != *fields).then_some(erased)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alice() -> Person {
        Person {
            account_id: 7,
            username: "alice".into(),
            email: Some("Alice.Martin@example.org".into()),
            display_name: Some("Alice Martin".into()),
        }
    }

    #[test]
    fn the_deletion_names_the_pseudonym_and_what_was_erased() {
        assert_eq!(
            deletion_recorded("Account deleted", 7, 12, 1),
            "Account deleted: erased:7 — personal data erased: 12 audit entries and 1 attribution pseudonymised"
        );
        assert_eq!(
            deletion_recorded("SCIM deleted account", 7, 1, 0),
            "SCIM deleted account: erased:7 — personal data erased: 1 audit entry and 0 attributions pseudonymised"
        );
    }

    #[test]
    fn the_pseudonym_is_no_username() {
        assert_eq!(pseudonym(7), "erased:7");
        assert!(crate::account::Username::try_from(pseudonym(7).as_str()).is_err());
    }

    #[test]
    fn names_are_replaced_as_whole_tokens_in_any_case() {
        let person = alice();
        assert_eq!(
            person.redact("Account deleted: alice"),
            "Account deleted: erased:7"
        );
        assert_eq!(person.redact("ALICE signed in."), "erased:7 signed in.");
        assert_eq!(
            person.redact("mail to alice.martin@EXAMPLE.org, cc alice"),
            "mail to erased:7, cc erased:7"
        );
        assert_eq!(
            person.redact("Contact: Alice Martin (alice)"),
            "Contact: erased:7 (erased:7)"
        );
        assert_eq!(person.redact("\"alice\""), "\"erased:7\"");
    }

    #[test]
    fn other_names_holding_hers_are_left_alone() {
        let person = alice();
        for text in [
            "malice",
            "alice2",
            "alice_b",
            "alice-b",
            "alice.b",
            "x.alice",
            "alice@other.org",
            "bob.alice@example.org",
        ] {
            assert_eq!(person.redact(text), text, "{text}");
        }
    }

    #[test]
    fn a_pseudonym_already_written_is_no_name() {
        let erased = Person {
            account_id: 9,
            username: "erased".into(),
            email: None,
            display_name: None,
        };
        assert_eq!(
            erased.redact("erased:7 and erased"),
            "erased:7 and erased:9"
        );
        assert_eq!(erased.redact("erased: done"), "erased:9: done");
    }

    #[test]
    fn blank_and_single_letter_names_are_never_searched() {
        let person = Person {
            account_id: 3,
            username: "jo".into(),
            email: Some("  ".into()),
            display_name: Some("J".into()),
        };
        assert_eq!(person.names(), vec!["jo"]);
        assert_eq!(person.redact("J and jo"), "J and erased:3");
    }

    #[test]
    fn the_longest_name_goes_first() {
        let person = Person {
            account_id: 1,
            username: "alice".into(),
            email: Some("alice@example.org".into()),
            display_name: None,
        };
        assert_eq!(person.names(), vec!["alice@example.org", "alice"]);
        assert_eq!(person.redact("alice@example.org"), "erased:1");
    }

    #[test]
    fn the_actor_is_the_username_or_one_of_its_keys() {
        let person = alice();
        assert!(person.is_actor("alice"));
        assert!(person.is_actor("alice (API key ci)"));
        assert!(!person.is_actor("alice2"));
        assert!(!person.is_actor("alice2 (API key ci)"));
        assert!(!person.is_actor("bob"));
    }

    fn fields(user: &str, description: &str) -> AuditFields {
        AuditFields {
            resource_id: "alice".into(),
            user_id: Some(user.into()),
            ip_address: Some("192.0.2.1".into()),
            user_agent: Some("curl".into()),
            description: description.into(),
        }
    }

    #[test]
    fn her_own_entry_loses_its_client() {
        let erased = erase_entry(&fields("alice (API key ci)", "Login succeeded"), &alice());
        assert_eq!(
            erased,
            Some(AuditFields {
                resource_id: "erased:7".into(),
                user_id: Some("erased:7".into()),
                ip_address: None,
                user_agent: None,
                description: "Login succeeded".into(),
            })
        );
    }

    #[test]
    fn an_administrators_entry_about_her_keeps_the_administrators_client() {
        let mut entry = fields("bob", "Account alice: role ADMIN");
        entry.resource_id = "7".into();
        let erased = erase_entry(&entry, &alice()).expect("names her");
        assert_eq!(erased.user_id.as_deref(), Some("bob"));
        assert_eq!(erased.ip_address.as_deref(), Some("192.0.2.1"));
        assert_eq!(erased.user_agent.as_deref(), Some("curl"));
        assert_eq!(erased.resource_id, "7");
        assert_eq!(erased.description, "Account erased:7: role ADMIN");
    }

    #[test]
    fn an_entry_that_does_not_name_her_is_untouched() {
        let mut entry = fields("bob", "Login succeeded");
        entry.resource_id = "bob".into();
        assert_eq!(erase_entry(&entry, &alice()), None);
    }

    #[test]
    fn the_erased_text_still_fits_its_column() {
        let long = format!("{} al", "x".repeat(253));
        let person = Person {
            account_id: 123_456,
            username: "al".into(),
            email: None,
            display_name: None,
        };
        let mut entry = fields("bob", &long);
        entry.resource_id = "1".into();
        let erased = erase_entry(&entry, &person).expect("names al");
        assert_eq!(erased.description.encode_utf16().count(), 255);
    }
}
