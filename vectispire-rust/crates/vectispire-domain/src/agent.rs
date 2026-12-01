//! What an agent and the control plane must agree on — Java's `AgentContract`.
//!
//! The control plane serves an agent of its own minor and of the previous one (decision 0043
//! §2), so the contract is a range. A change the previous agent would not understand is made in
//! two releases: the first raises [`CURRENT`] and keeps the old form beside the new, the next
//! raises [`OLDEST_SERVED`] and deletes it. Never both in one release.

use crate::text::java_trim;

pub const CURRENT: u32 = 1;
pub const OLDEST_SERVED: u32 = 1;

/// The announced number, read strictly: `[1-9][0-9]{0,8}` once trimmed.
#[must_use]
pub fn parse(announced: &str) -> Option<u32> {
    let trimmed = java_trim(announced);
    let well_formed = (1..=9).contains(&trimmed.len())
        && trimmed.bytes().all(|b| b.is_ascii_digit())
        && !trimmed.starts_with('0');
    well_formed.then(|| trimmed.parse().ok()).flatten()
}

#[must_use]
pub fn is_compatible(announced: &str) -> bool {
    parse(announced).is_some_and(|n| (OLDEST_SERVED..=CURRENT).contains(&n))
}

/// The range served, as an error message names it.
#[must_use]
pub fn served() -> String {
    if OLDEST_SERVED == CURRENT {
        CURRENT.to_string()
    } else {
        format!("{OLDEST_SERVED} to {CURRENT}")
    }
}

/// What the operator of a refused agent should do.
#[must_use]
pub fn remedy(announced: &str) -> &'static str {
    if parse(announced).is_some_and(|n| n > CURRENT) {
        "Upgrade the control plane first, then its agents."
    } else {
        "Update the agent."
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_number_is_read_strictly() {
        assert_eq!(parse(" 1 "), Some(1));
        assert_eq!(parse("01"), None);
        assert_eq!(parse("+1"), None);
        assert_eq!(parse("1234567890"), None);
        assert!(is_compatible("1"));
        assert!(!is_compatible("2"));
        assert_eq!(
            remedy("2"),
            "Upgrade the control plane first, then its agents."
        );
        assert_eq!(remedy("x"), "Update the agent.");
    }
}
