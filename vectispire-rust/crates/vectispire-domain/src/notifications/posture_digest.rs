//! The week's posture, for people who are not watching the dashboard — Java's `PostureDigest`.
//!
//! **Why a periodic report exists at all**: every other notification fires when something *appears*. On a
//! quiet week nobody is told anything, and a quiet week is also the week a target was silently not scanned
//! for twenty days. So this says how much there is, which way it is moving, and what was **not looked at** —
//! the figure no alert can ever carry, because nothing happened.
//!
//! **Direction is reported, never judged**: opened and resolved side by side, never reduced to "improving".
//!
//! The webhook's body is Jackson's form of the record (snake_case, `mean_days_to_resolve` left out when there
//! is none); its `backlog_by_severity` is written worst first — Java's `Map.copyOf` iterates in an order salted
//! per JVM run, so no receiver can depend on one. Proven against the JVM (`parity/Mail.java`).

use crate::issue::Severity;
use crate::posture::day::Day;
use serde_json::{Value, json};

/// The figures a caller supplies — `PostureDigest.Counts`, every one from a reading a screen already makes.
#[derive(Debug, Clone, PartialEq)]
pub struct Counts {
    pub open_total: u64,
    /// The open backlog by severity, the dashboard's clause; a severity with none is absent.
    pub backlog_by_severity: Vec<(Severity, i64)>,
    pub opened_this_week: u64,
    pub resolved_this_week: u64,
    pub overdue_count: i64,
    pub failing_targets: usize,
    pub total_targets: usize,
    pub never_scanned: usize,
    pub last_scan_failed: usize,
    /// `None` when nothing was resolved this week — not zero, which reads as "fixed the day it appeared".
    pub mean_days_to_resolve: Option<f64>,
}

/// The report of one week.
#[derive(Debug, Clone, PartialEq)]
pub struct PostureDigest {
    /// The one line a chat receiver that reads only `text` shows.
    pub text: String,
    pub week_of: Day,
    pub counts: Counts,
}

impl PostureDigest {
    /// `PostureDigest.of`.
    #[must_use]
    pub fn of(week_of: Day, counts: Counts) -> Self {
        Self {
            text: summary(week_of, &counts),
            week_of,
            counts,
        }
    }

    /// The webhook's body, as Jackson writes the record.
    #[must_use]
    pub fn webhook_body(&self) -> Value {
        let counts = &self.counts;
        let mut body = serde_json::Map::new();
        body.insert("text".to_owned(), json!(self.text));
        body.insert("week_of".to_owned(), json!(self.week_of.to_string()));
        body.insert("open_total".to_owned(), json!(counts.open_total));
        body.insert(
            "backlog_by_severity".to_owned(),
            Value::Object(
                counts
                    .backlog_by_severity
                    .iter()
                    .map(|(severity, count)| (severity.wire_name().to_owned(), json!(count)))
                    .collect(),
            ),
        );
        body.insert(
            "opened_this_week".to_owned(),
            json!(counts.opened_this_week),
        );
        body.insert(
            "resolved_this_week".to_owned(),
            json!(counts.resolved_this_week),
        );
        body.insert("overdue_count".to_owned(), json!(counts.overdue_count));
        body.insert("failing_targets".to_owned(), json!(counts.failing_targets));
        body.insert("total_targets".to_owned(), json!(counts.total_targets));
        body.insert("never_scanned".to_owned(), json!(counts.never_scanned));
        body.insert(
            "last_scan_failed".to_owned(),
            json!(counts.last_scan_failed),
        );
        // `@JsonInclude(NON_NULL)`: absent, never `null`.
        if let Some(mean) = counts.mean_days_to_resolve {
            body.insert("mean_days_to_resolve".to_owned(), json!(mean));
        }
        Value::Object(body)
    }

    /// `asPlainText`: the body of the e-mail, for a reader rather than a parser.
    #[must_use]
    pub fn as_plain_text(&self) -> String {
        let counts = &self.counts;
        let mut body = format!("{}\n\n", self.text);
        body.push_str("Open issues by severity\n");
        if counts.backlog_by_severity.is_empty() {
            body.push_str("  none\n");
        } else {
            for (severity, count) in &counts.backlog_by_severity {
                body.push_str(&format!("  {}: {count}\n", severity.wire_name()));
            }
        }
        body.push('\n');
        body.push_str(&format!(
            "Appeared this week: {}\n",
            counts.opened_this_week
        ));
        body.push_str(&format!(
            "Resolved this week: {}\n",
            counts.resolved_this_week
        ));
        body.push_str(&format!("Past their deadline: {}\n", counts.overdue_count));
        // Absent rather than "0 days": zero would read as "everything is fixed the day it appears".
        body.push_str(&format!(
            "Mean days to resolve: {}\n",
            counts.mean_days_to_resolve.map_or_else(
                || "no issue was resolved this week".to_owned(),
                java_one_decimal
            )
        ));
        body.push('\n');
        body.push_str(&format!(
            "Targets failing the gate: {} of {}\n",
            counts.failing_targets, counts.total_targets
        ));
        body.push_str(&format!("Never scanned: {}\n", counts.never_scanned));
        body.push_str(&format!("Last scan failed: {}\n", counts.last_scan_failed));
        body
    }

    /// `asSubject`: what most recipients will actually read.
    #[must_use]
    pub fn as_subject(&self) -> String {
        let late = if self.counts.overdue_count > 0 {
            format!(", {} late", self.counts.overdue_count)
        } else {
            String::new()
        };
        format!(
            "Vectispire — week of {}: {} open{late}",
            self.week_of, self.counts.open_total
        )
    }
}

/// Ordered by what somebody has to act on: lateness first, then the direction, then what was never examined
/// — last in the sentence and first in consequence: an unscanned target has an empty backlog and passes every
/// policy, so it is named whenever it is there.
fn summary(week_of: Day, counts: &Counts) -> String {
    let mut text = format!("Vectispire — week of {week_of}: {} open", counts.open_total);
    if counts.overdue_count > 0 {
        text.push_str(&format!(
            ", {} past their remediation deadline",
            counts.overdue_count
        ));
    }
    text.push_str(&format!(
        ". {} appeared, {} resolved. {} of {} targets failing.",
        counts.opened_this_week,
        counts.resolved_this_week,
        counts.failing_targets,
        counts.total_targets
    ));
    if counts.never_scanned > 0 || counts.last_scan_failed > 0 {
        text.push_str(&format!(
            " Not examined: {} never scanned, {} whose last scan failed.",
            counts.never_scanned, counts.last_scan_failed
        ));
    }
    text
}

/// `String.format("%.1f", value)` in an English locale: the shortest decimal that reads back as the value
/// (`Double.toString`'s digits), rounded **half up** to one decimal — Java's `Formatter` rounds the decimal
/// digits, not the binary value, so `0.15` is `0.2` where Rust's `{:.1}` writes `0.1`.
#[must_use]
pub fn java_one_decimal(value: f64) -> String {
    if !value.is_finite() {
        return if value.is_nan() {
            "NaN".to_owned()
        } else if value > 0.0 {
            "Infinity".to_owned()
        } else {
            "-Infinity".to_owned()
        };
    }
    let negative = value.is_sign_negative();
    // Rust's `Display` for a float is the shortest round-trip decimal, never in exponent form.
    let shortest = format!("{}", value.abs());
    let (whole, fraction) = shortest.split_once('.').unwrap_or((&shortest, ""));
    let mut digits: Vec<u8> = whole
        .bytes()
        .chain(fraction.bytes().take(1))
        .map(|byte| byte - b'0')
        .collect();
    if fraction.is_empty() {
        digits.push(0);
    }
    if fraction.as_bytes().get(1).is_some_and(|&next| next >= b'5') {
        // Carry from the last digit up.
        let mut at = digits.len();
        loop {
            if at == 0 {
                digits.insert(0, 1);
                break;
            }
            at -= 1;
            if digits[at] == 9 {
                digits[at] = 0;
            } else {
                digits[at] += 1;
                break;
            }
        }
    }
    let (integer, decimal) = digits.split_at(digits.len() - 1);
    let integer: String = integer.iter().map(|d| char::from(b'0' + d)).collect();
    // Java writes `-0.0` for a negative value that rounds to zero, and so does this.
    let sign = if negative { "-" } else { "" };
    format!("{sign}{integer}.{}", char::from(b'0' + decimal[0]))
}

#[cfg(test)]
mod tests {
    use super::java_one_decimal;

    #[test]
    fn one_decimal_rounds_the_decimal_digits_half_up() {
        assert_eq!(java_one_decimal(0.15), "0.2");
        assert_eq!(java_one_decimal(0.25), "0.3");
        assert_eq!(java_one_decimal(9.95), "10.0");
        assert_eq!(java_one_decimal(3.0), "3.0");
        assert_eq!(java_one_decimal(0.04), "0.0");
    }
}
