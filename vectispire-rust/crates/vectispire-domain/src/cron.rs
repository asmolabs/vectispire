//! Whether a target's cron expression is one the scheduler can read — Java's `CronExpressions.isValid`
//! over Spring Framework's `CronExpression.parse` (7.0.10, the version Spring Boot 4.1.2 manages).
//!
//! **A stored value, read by another program.** The expression is written to `t_repository.scan_cron`
//! and `t_container.scan_cron`, and the Java scheduler parses it with Spring: an expression accepted
//! here that Spring refuses is a target that silently never runs (`CronSchedule.NEVER`), which is the
//! defect `CronExpressions` was written to end. So this is Spring's grammar, field by field, and the
//! answers are the JVM's (`parity/Cron.java`, `tests/java_parity_targets.rs`).
//!
//! **One deliberate difference, stricter**: Spring reads numbers with `Integer.parseInt`, which takes
//! any Unicode decimal digit (`٣`, `０`). This reads ASCII digits only, so such an expression is
//! refused rather than stored. It can only refuse; nobody types an Arabic-Indic hour into a crontab.
//!
//! Five fields, the crontab form everything in the product teaches, are read with a seconds field of
//! `0` put in front — never `*`, which would fire sixty times a minute. Six are read as written.

/// The day-of-week names, `MON` = 1, in Spring's order of replacement.
const DAYS: [&str; 7] = ["MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN"];
const MONTHS: [&str; 12] = [
    "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
];

/// Spring's `CronExpression.MACROS`.
const MACROS: [(&str, &str); 7] = [
    ("@yearly", "0 0 0 1 1 *"),
    ("@annually", "0 0 0 1 1 *"),
    ("@monthly", "0 0 0 1 * *"),
    ("@weekly", "0 0 0 * * 0"),
    ("@daily", "0 0 0 * * *"),
    ("@midnight", "0 0 0 * * *"),
    ("@hourly", "0 0 * * * *"),
];

/// A field of the expression, with the range `ChronoField.checkValidIntValue` holds it to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Second,
    Minute,
    Hour,
    DayOfMonth,
    Month,
    DayOfWeek,
}

impl Field {
    const fn range(self) -> (i64, i64) {
        match self {
            Self::Second | Self::Minute => (0, 59),
            Self::Hour => (0, 23),
            Self::DayOfMonth => (1, 31),
            Self::Month => (1, 12),
            Self::DayOfWeek => (1, 7),
        }
    }

    /// `Type.checkValidValue`: within the range — and `0` for a day of the week, which cron reads as
    /// Sunday.
    fn check(self, value: i64) -> Option<i64> {
        let (min, max) = self.range();
        ((min..=max).contains(&value) || (self == Self::DayOfWeek && value == 0)).then_some(value)
    }
}

/// Whether `expression` is a cron expression a target may carry: `CronExpressions.isValid`.
#[must_use]
pub fn is_valid(expression: &str) -> bool {
    // `isBlank`: Java's whitespace, which is not the set `String.trim` removes.
    !expression.chars().all(crate::text::is_java_whitespace) && parses(&normalize(expression))
}

/// `CronExpressions.normalize`: five fields gain a seconds field of `0`. The count splits on Java's
/// `\s+` — ASCII whitespace only — after `String.trim`.
fn normalize(expression: &str) -> String {
    let trimmed = crate::text::java_trim(expression);
    let fields = trimmed
        .split([' ', '\t', '\n', '\u{b}', '\u{c}', '\r'])
        .filter(|f| !f.is_empty())
        .count();
    if fields == 5 {
        format!("0 {trimmed}")
    } else {
        trimmed.to_owned()
    }
}

/// `CronExpression.parse` succeeding.
fn parses(expression: &str) -> bool {
    if expression.is_empty() {
        return false;
    }
    let trimmed = crate::text::java_trim(expression);
    let resolved = MACROS
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(trimmed))
        .map_or(trimmed, |(_, six)| six);
    // `StringUtils.tokenizeToStringArray(expression, " ")`: split on the space only, each token
    // trimmed (`String.trim`), empty ones dropped — a tab stays inside its field and fails it.
    let fields: Vec<&str> = resolved
        .split(' ')
        .map(crate::text::java_trim)
        .filter(|t| !t.is_empty())
        .collect();
    let [seconds, minutes, hours, days_of_month, months, days_of_week] = fields.as_slice() else {
        return false;
    };
    bits(seconds, Field::Second)
        && bits(minutes, Field::Minute)
        && bits(hours, Field::Hour)
        && days_of_month_field(days_of_month)
        && bits(&replace_names(months, &MONTHS), Field::Month)
        && days_of_week_field(&replace_names(days_of_week, &DAYS))
}

/// `CronField.replaceOrdinals`: upper-cased by Unicode's full mapping (`ſ` becomes `S`), then each
/// name replaced by its number, in order.
fn replace_names(value: &str, names: &[&str]) -> String {
    let mut upper = value.to_uppercase();
    for (index, name) in names.iter().enumerate() {
        upper = upper.replace(name, &(index + 1).to_string());
    }
    upper
}

/// `CronField.parseDaysOfMonth`: `L` and `W` read field by field when any is there.
fn days_of_month_field(value: &str) -> bool {
    if !value.contains(['L', 'W']) {
        return date_bits(value, Field::DayOfMonth);
    }
    value.split(',').all(|field| {
        if field.contains(['L', 'W']) {
            quartz_day_of_month(field)
        } else {
            date_bits(field, Field::DayOfMonth)
        }
    })
}

/// `CronField.parseDaysOfWeek`: `L` and `#` read field by field when any is there.
fn days_of_week_field(value: &str) -> bool {
    if !value.contains(['L', '#']) {
        return date_bits(value, Field::DayOfWeek);
    }
    value.split(',').all(|field| {
        if field.contains(['L', '#']) {
            quartz_day_of_week(field)
        } else {
            date_bits(field, Field::DayOfWeek)
        }
    })
}

/// `BitsCronField.parseDate`: `?` alone is `*`.
fn date_bits(value: &str, field: Field) -> bool {
    bits(if value == "?" { "*" } else { value }, field)
}

/// `BitsCronField.parseField`: a comma-separated list — empty items included, and refused — of
/// ranges, each with an optional `/step`.
fn bits(value: &str, field: Field) -> bool {
    !value.is_empty()
        && value.split(',').all(|item| match item.split_once('/') {
            None => range(item, field).is_some(),
            Some((range_part, step)) => {
                range(range_part, field).is_some() && parse_int(step).is_some_and(|step| step > 0)
            }
        })
}

/// `BitsCronField.parseRange`: `*`, a value, or `min-max` with `min <= max` (`ValueRange.of`), a
/// day-of-week range starting at 7 starting at Sunday's 0.
fn range(value: &str, field: Field) -> Option<(i64, i64)> {
    if value == "*" {
        return Some(field.range());
    }
    let Some((low, high)) = value.split_once('-') else {
        let single = field.check(parse_int(value)?)?;
        return Some((single, single));
    };
    let mut min = field.check(parse_int(low)?)?;
    let max = field.check(parse_int(high)?)?;
    if field == Field::DayOfWeek && min == 7 {
        min = 0;
    }
    (min <= max).then_some((min, max))
}

/// `QuartzCronField.parseDaysOfMonth`: `L`, `LW`, `L-n` (n > 0), or `nW` for a valid day.
fn quartz_day_of_month(value: &str) -> bool {
    if let Some(at) = value.rfind('L') {
        return at == 0
            && (value == "L"
                || value == "LW"
                || parse_int(&value[1..]).is_some_and(|offset| offset < 0));
    }
    match value.rfind('W') {
        Some(at) if at != 0 && at == value.len() - 1 => parse_int(&value[..at])
            .and_then(|day| Field::DayOfMonth.check(day))
            .is_some(),
        _ => false,
    }
}

/// `QuartzCronField.parseDaysOfWeek`: `dL` (the last such day of the month) or `d#n` (its n-th), `d`
/// in 0 to 7.
fn quartz_day_of_week(value: &str) -> bool {
    if let Some(at) = value.rfind('L') {
        return at != 0 && at == value.len() - 1 && day_of_week(&value[..at]);
    }
    match value.rfind('#') {
        Some(at) if at != 0 && at != value.len() - 1 => {
            day_of_week(&value[..at]) && parse_int(&value[at + 1..]).is_some_and(|n| n > 0)
        }
        _ => false,
    }
}

/// `QuartzCronField.parseDayOfWeek`: `DayOfWeek.of`, `0` being Sunday.
fn day_of_week(value: &str) -> bool {
    parse_int(value).is_some_and(|day| (0..=7).contains(&day))
}

/// `Integer.parseInt`, ASCII digits only: an optional sign, then at least one digit, within an `int`.
fn parse_int(value: &str) -> Option<i64> {
    let digits = value.strip_prefix(['+', '-']).unwrap_or(value);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // `str::parse` takes a leading `+` as `parseInt` does, and refuses past `int` as it does.
    value.parse::<i32>().ok().map(i64::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_forms_the_screen_teaches() {
        assert!(is_valid("0 2 * * *"));
        assert!(is_valid("0 */6 * * *"));
        assert!(is_valid("0 0 3 * * *"));
        assert!(!is_valid("nightly"));
        assert!(!is_valid("   "));
        assert!(!is_valid("0 2 * *"));
    }
}
