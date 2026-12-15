//! The weekly reminder of the checklist lines still to fill in (decision 0044) — Java's `ChecklistReminder`:
//! to the account a project linked to a profile, that profile's lines; to the CISOs, the profiles nobody can be
//! reminded for.
//!
//! **A pure function of what the sender read**, like the posture report: which lines, accounts and projects is
//! the server's question; what the message says is answered here. **Plain text, in English**, as every message
//! Vectispire mails. Proven against the JVM (`parity/Mail.java`, `tests/java_parity_mail.rs`).

use super::contacts::Gap;
use super::text::normalize;
use crate::day::Day;
use crate::notifications::mail::MailContent;
use vectispire_kernel::text::java_strip;

/// The lines named per project and profile; the rest are counted, and the page lists them all.
pub const LINES_NAMED: usize = 20;

/// A control is a sentence of the template's, and a mail line is not a page: cut past this many UTF-16 units,
/// and marked as cut.
pub const CONTROL_SHOWN: usize = 160;

/// A line to fill in: its place in the checklist, and what it asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub position: i64,
    pub control: String,
}

/// One profile's lines on one project, for the account linked to it there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileLines {
    pub project_id: i64,
    pub project_name: String,
    pub profile: String,
    pub lines: Vec<Line>,
}

/// Why a profile with lines to fill in reminds nobody — `ChecklistReminder.Gap`: nobody linked, or the linked
/// account's own gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    NobodyLinked,
    Linked(Gap),
}

impl Reason {
    /// What the CISO is told.
    #[must_use]
    pub const fn words(self) -> &'static str {
        match self {
            Self::NobodyLinked => "no account is linked to it",
            Self::Linked(Gap::AccountGone) => "the account linked to it no longer exists",
            Self::Linked(Gap::AccountInactive) => "the account linked to it is deactivated",
            Self::Linked(Gap::NoEmail) => "the account linked to it has no e-mail address",
            Self::Linked(Gap::CannotFill) => {
                "the account linked to it can no longer fill in this project's checklist"
            }
        }
    }
}

/// A profile with lines to fill in on a project, and why nobody is reminded of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unreached {
    pub project_id: i64,
    pub project_name: String,
    pub profile: String,
    pub lines: usize,
    pub reason: Reason,
}

/// `toContact`: every line of theirs still to fill in, by project. `name` is how the account is addressed —
/// `None` when it has no name a message may print.
#[must_use]
pub fn to_contact(
    name: Option<&str>,
    profiles: &[ProfileLines],
    week_of: Day,
    public_url: Option<&str>,
) -> MailContent {
    let total: usize = profiles.iter().map(|profile| profile.lines.len()).sum();
    let mut body = name.map_or_else(|| "Hello,".to_owned(), |person| format!("Hello {person},"));
    body.push_str("\n\n");
    body.push_str(&if total == 1 {
        "One checklist line".to_owned()
    } else {
        format!("{total} checklist lines")
    });
    body.push_str(" for which you are the contact ");
    body.push_str(if total == 1 { "is" } else { "are" });
    body.push_str(
        " not filled in yet: unanswered, or carried from an earlier version and waiting for confirmation.\n",
    );
    for profile in profiles {
        body.push_str(&format!(
            "\nProject \"{}\", profile {} — {}\n",
            profile.project_name,
            profile.profile,
            count(profile.lines.len())
        ));
        for line in profile.lines.iter().take(LINES_NAMED) {
            body.push_str(&format!(
                "  Line {}: {}\n",
                line.position,
                shown(&line.control)
            ));
        }
        if profile.lines.len() > LINES_NAMED {
            body.push_str(&format!(
                "  … and {} more\n",
                count(profile.lines.len() - LINES_NAMED)
            ));
        }
        if let Some(url) = link(public_url, profile.project_id) {
            body.push_str(&format!("  {url}\n"));
        }
    }
    body.push_str(&format!(
        "\nYou receive this once a week, for the week of {week_of}, while lines of a profile a project linked to your account wait to be filled in. Whoever edits the project's checklist can link the profile to somebody else.\n"
    ));
    let waits = if total == 1 {
        "1 checklist line waits".to_owned()
    } else {
        format!("{total} checklist lines wait")
    };
    MailContent {
        subject: format!("[Vectispire] {waits} for you"),
        body,
    }
}

/// `toCiso`: the profiles whose lines remind nobody, by project, each with its reason.
#[must_use]
pub fn to_ciso(unreached: &[Unreached], week_of: Day, public_url: Option<&str>) -> MailContent {
    let mut body = String::from("Hello,\n\n");
    body.push_str(&if unreached.len() == 1 {
        "One profile has".to_owned()
    } else {
        format!("{} profiles have", unreached.len())
    });
    body.push_str(" checklist lines to fill in that nobody is reminded of:\n\n");
    for profile in unreached {
        body.push_str(&format!(
            "Project \"{}\", profile {} — {}: {}\n",
            profile.project_name,
            profile.profile,
            count(profile.lines),
            profile.reason.words()
        ));
        if let Some(url) = link(public_url, profile.project_id) {
            body.push_str(&format!("  {url}\n"));
        }
    }
    body.push_str(&format!(
        "\nLink each profile to an account that can fill in the project's checklist, on the checklist's page, under Contacts. You receive this once a week, for the week of {week_of}, as a CISO, while a profile with lines to fill in reminds nobody.\n"
    ));
    let profiles = if unreached.len() == 1 {
        "1 checklist profile".to_owned()
    } else {
        format!("{} checklist profiles", unreached.len())
    };
    MailContent {
        subject: format!("[Vectispire] {profiles} without a contact"),
        body,
    }
}

fn count(lines: usize) -> String {
    if lines == 1 {
        "1 line".to_owned()
    } else {
        format!("{lines} lines")
    }
}

/// One line of text: a control may hold line breaks, and a long one is cut where the reader sees it is —
/// never between the two halves of a surrogate pair, which no character is.
fn shown(control: &str) -> String {
    let single = normalize(control);
    let units: Vec<u16> = single.encode_utf16().collect();
    if units.len() <= CONTROL_SHOWN {
        return single;
    }
    let mut end = CONTROL_SHOWN - 1;
    if (0xD800..0xDC00).contains(&units[end - 1]) {
        end -= 1;
    }
    let cut = String::from_utf16_lossy(&units[..end]);
    format!("{}…", java_strip(&cut))
}

fn link(public_url: Option<&str>, project_id: i64) -> Option<String> {
    public_url.map(|url| {
        format!(
            "{}/projects/{project_id}/checklist",
            url.trim_end_matches('/')
        )
    })
}
