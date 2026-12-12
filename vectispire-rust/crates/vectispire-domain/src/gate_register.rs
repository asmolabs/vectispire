//! The gate's register as `GET /api/v1/gate/verdicts` answers it — Java's `GateRegisterService.page`,
//! `RegisterCursor` and `GateController.VerdictRegister`. **A CI/CD contract**: Java's names, its `null`s,
//! its cursor format.
//!
//! **This route is the whole point of recording verdicts**: "every target passes" is ambiguous between a
//! clean estate and a gate that never stopped anything, and a list holding refusals tells them apart.
//!
//! **The limit bounds what is read, and the cursor names the last row read** — within what the reader
//! may see, since a restricted reader's rows are read through a visibility clause: a cursor taken from a
//! row they may not see would hand them its instant and its id, page after empty page.

use crate::target::ScanTarget;
use crate::target_names::TargetNames;
use crate::visibility::Visibility;
use serde::Serialize;
use vectispire_kernel::instant::Instant;

/// A register is read, not paged through to its end: past a few hundred rows nobody reads on.
pub const MAX_VERDICTS: i32 = 500;
pub const DEFAULT_VERDICTS: i32 = 100;

/// One row of `t_gate_verdict`, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerdictRow {
    pub id: String,
    pub repo_id: Option<i64>,
    pub container_id: Option<i64>,
    pub passed: bool,
    pub evaluated: i32,
    pub violations: i32,
    /// Critical, high, medium, low.
    pub counts: [i64; 4],
    pub fail_on_severity: Option<String>,
    pub policy_source: String,
    pub policy_version: Option<i64>,
    pub relaxations_ignored: bool,
    pub decided_at: Instant,
    pub decided_by: Option<String>,
}

impl VerdictRow {
    /// The target the verdict was given about — the repository when it names one — or none for a row
    /// naming neither, which the gate never writes and a restore may: listed to a reader of the whole
    /// estate, to nobody else.
    #[must_use]
    pub fn target(&self) -> Option<ScanTarget> {
        ScanTarget::of_columns(self.repo_id, self.container_id)
    }
}

/// Where a register's next page starts: the last row's instant, **in epoch milliseconds**, and its id —
/// `<millis>:<id>`.
///
/// The columns keep microseconds and the cursor milliseconds, Java's format: a verdict recorded in the
/// boundary's millisecond after the boundary row is not on the next page (`decided_at < cursor`). Kept,
/// since a client echoes the cursor to whichever control plane answers; see `ARCHITECTURE.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterCursor {
    pub at: Instant,
    pub id: uuid::Uuid,
}

impl RegisterCursor {
    /// A cursor a client sent back, or none. **Unreadable reads as absent — the first page** — never as
    /// a refusal: the client echoed what it was given, and the worst a wrong position does is start the
    /// reader where they already were.
    #[must_use]
    pub fn parse(encoded: Option<&str>) -> Option<Self> {
        let encoded = encoded.filter(|e| !vectispire_kernel::text::java_strip(e).is_empty())?;
        let (millis, id) = encoded.split_once(':')?;
        if millis.is_empty() || id.is_empty() {
            return None;
        }
        Some(Self {
            at: Instant::from_unix_millis(java_parse_long(millis, 10)?)?,
            id: java_uuid(id)?,
        })
    }

    #[must_use]
    pub fn encoded(&self) -> String {
        format!("{}:{}", self.at.unix_millis(), self.id)
    }
}

/// `Long.parseLong(text, radix)` over ASCII digits: an optional sign, at least one digit, no overflow.
fn java_parse_long(text: &str, radix: u32) -> Option<i64> {
    let (negative, digits) = match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    // Accumulated negatively, as Java does, so that `Long.MIN_VALUE` is read.
    let mut value: i64 = 0;
    for c in digits.chars() {
        let digit = i64::from(c.to_digit(radix)?);
        value = value.checked_mul(i64::from(radix))?.checked_sub(digit)?;
    }
    if negative {
        Some(value)
    } else {
        value.checked_neg()
    }
}

/// `UUID.fromString`: five groups of hexadecimal digits split by four dashes, each read as
/// `Long.parseLong(group, 16)` and masked to its width — `1-2-3-4-5` included, as Java reads it.
#[must_use]
pub fn java_uuid(text: &str) -> Option<uuid::Uuid> {
    if text.len() > 36 {
        return None;
    }
    let groups: Vec<&str> = text.split('-').collect();
    let [a, b, c, d, e] = groups.as_slice() else {
        return None;
    };
    let read = |group: &str| java_parse_long(group, 16);
    let most = ((read(a)? & 0xffff_ffff) << 32) | ((read(b)? & 0xffff) << 16) | (read(c)? & 0xffff);
    let least = ((read(d)? & 0xffff) << 48) | (read(e)? & 0xffff_ffff_ffff);
    #[allow(clippy::cast_sign_loss)]
    let bits = (u128::from(most as u64) << 64) | u128::from(least as u64);
    Some(uuid::Uuid::from_u128(bits))
}

/// The severity counts, in this order. `Map.of(…)` in Java, whose iteration order is drawn at each JVM
/// start: Java writes these four keys in an order that changes from one run to the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CountsBySeverity {
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
}

/// One verdict as the register lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RegisteredVerdict {
    pub id: String,
    /// `REPOSITORY` or `CONTAINER`, none for a verdict naming no target.
    pub target_kind: Option<&'static str>,
    pub target_id: Option<i64>,
    /// The target's name, for a target the reader may see; none for a verdict naming no target.
    pub target_name: Option<String>,
    pub passed: bool,
    pub evaluated: i32,
    pub violations: i32,
    pub counts_by_severity: CountsBySeverity,
    pub fail_on_severity: Option<String>,
    pub policy_source: String,
    pub policy_version: Option<i64>,
    pub relaxations_ignored: bool,
    pub decided_at: Instant,
    pub decided_by: Option<String>,
}

/// One page: the rows the reader may see, how many of **this page** passed and were refused (not of
/// the register, which would mean reading all of it), and where the next page starts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct VerdictRegister {
    pub verdicts: Vec<RegisteredVerdict>,
    pub passed: i64,
    pub refused: i64,
    pub next_cursor: Option<String>,
}

impl RegisteredVerdict {
    fn of(row: &VerdictRow, names: &TargetNames, visible: &Visibility) -> Self {
        let target = row.target();
        let (target_kind, target_id) = match target {
            Some(ScanTarget::Repository(id)) => (Some("REPOSITORY"), Some(id.0)),
            Some(ScanTarget::Container(id)) => (Some("CONTAINER"), Some(id.0)),
            None => (None, None),
        };
        Self {
            id: row.id.clone(),
            target_kind,
            target_id,
            // Named only for a target the reader may see: the name is the second thing a row gives away.
            target_name: target
                .filter(|t| visible.permits(*t))
                .map(|_| names.of(row.repo_id, row.container_id)),
            passed: row.passed,
            evaluated: row.evaluated,
            violations: row.violations,
            counts_by_severity: CountsBySeverity {
                critical: row.counts[0],
                high: row.counts[1],
                medium: row.counts[2],
                low: row.counts[3],
            },
            fail_on_severity: row.fail_on_severity.clone(),
            policy_source: row.policy_source.clone(),
            policy_version: row.policy_version,
            relaxations_ignored: row.relaxations_ignored,
            decided_at: row.decided_at,
            decided_by: row.decided_by.clone(),
        }
    }
}

impl VerdictRegister {
    /// The page of `read` — at most `limit` rows, read within what `visible` permits — with the rows a
    /// reader may not see dropped once more (the second lock Java keeps) and the cursor taken from the
    /// last row **read**: a short read means the register is exhausted.
    #[must_use]
    pub fn page(
        read: &[VerdictRow],
        limit: usize,
        visible: &Visibility,
        names: &TargetNames,
    ) -> Self {
        let verdicts: Vec<RegisteredVerdict> = read
            .iter()
            .filter(|row| visible.permits_row(row.target()))
            .map(|row| RegisteredVerdict::of(row, names, visible))
            .collect();
        let passed = verdicts.iter().filter(|v| v.passed).count();
        let next_cursor = if read.len() < limit {
            None
        } else {
            read.last().and_then(|last| {
                // A stored id is a UUID the gate wrote; one that is not cannot be pointed at.
                java_uuid(&last.id).map(|id| {
                    RegisterCursor {
                        at: last.decided_at,
                        id,
                    }
                    .encoded()
                })
            })
        };
        Self {
            passed: i64::try_from(passed).unwrap_or(i64::MAX),
            refused: i64::try_from(verdicts.len() - passed).unwrap_or(i64::MAX),
            verdicts,
            next_cursor,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_cursor_reads_back_and_anything_unreadable_is_the_first_page() {
        let id = uuid::Uuid::parse_str("0b3a8f8e-2c1f-4c55-9d0c-6a2b0f9e1d11").unwrap();
        let cursor = RegisterCursor {
            at: Instant::from_unix_millis(1_780_000_000_123).unwrap(),
            id,
        };
        assert_eq!(
            cursor.encoded(),
            "1780000000123:0b3a8f8e-2c1f-4c55-9d0c-6a2b0f9e1d11"
        );
        assert_eq!(RegisterCursor::parse(Some(&cursor.encoded())), Some(cursor));
        for unreadable in [
            None,
            Some(""),
            Some("  "),
            Some(":x"),
            Some("12:"),
            Some("abc:0b3a8f8e-2c1f-4c55-9d0c-6a2b0f9e1d11"),
            Some("12:not-a-uuid"),
        ] {
            assert_eq!(RegisterCursor::parse(unreadable), None, "{unreadable:?}");
        }
    }

    #[test]
    fn an_identifier_is_read_as_uuid_from_string_reads_it() {
        assert_eq!(
            java_uuid("1-2-3-4-5").map(|u| u.to_string()).as_deref(),
            Some("00000001-0002-0003-0004-000000000005")
        );
        assert_eq!(
            java_uuid("0B3A8F8E-2C1F-4C55-9D0C-6A2B0F9E1D11")
                .map(|u| u.to_string())
                .as_deref(),
            Some("0b3a8f8e-2c1f-4c55-9d0c-6a2b0f9e1d11")
        );
        assert_eq!(java_uuid("1-2-3-4"), None);
        assert_eq!(java_uuid("1-2-3-4-5-6"), None);
        assert_eq!(java_uuid("1--3-4-5"), None);
        assert_eq!(java_uuid("0b3a8f8e2c1f4c559d0c6a2b0f9e1d11"), None);
    }
}
