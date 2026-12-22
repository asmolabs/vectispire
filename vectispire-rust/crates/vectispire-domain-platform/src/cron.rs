//! A target's cron expression — Java's `CronExpressions` over Spring Framework's `CronExpression` (7.0.10,
//! the version Spring Boot 4.1.2 manages): whether one is valid, and when it next fires.
//!
//! **A stored value, read by another program.** The expression is written to `t_repository.scan_cron`
//! and `t_container.scan_cron`, and the Java scheduler parses it with Spring: an expression accepted
//! here that Spring refuses is a target that silently never runs (`CronSchedule.NEVER`), which is the
//! defect `CronExpressions` was written to end. And the scheduler here must fire it when Spring would,
//! or a target scanned "every night at two" moves by a night on the switch. So this is Spring's grammar
//! and Spring's walk, field by field, and the answers are the JVM's (`parity/Cron.java`,
//! `parity/Scheduling.java`, `tests/java_parity_targets.rs`).
//!
//! **UTC, not the machine's zone**, as `CronExpressions.parse` reads it: a fleet whose members sit in
//! different zones must agree on when `0 2 * * *` is.
//!
//! **Two deliberate differences, both on what no crontab holds**: Spring reads numbers with
//! `Integer.parseInt`, which takes any Unicode decimal digit (`٣`, `０`) — this reads ASCII digits only,
//! so such an expression is refused rather than stored; and a walk that would leave the years `time`
//! represents (±9999 — `d#n` with an ordinal in the millions) answers "never" where the JVM throws.
//!
//! Five fields, the crontab form everything in the product teaches, are read with a seconds field of
//! `0` put in front — never `*`, which would fire sixty times a minute. Six are read as written.

use time::{Date, Month, PrimitiveDateTime, Time};
use vectispire_kernel::instant::Instant;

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

/// `CronExpression.MAX_ATTEMPTS`: how far each walk goes before it answers "never".
const MAX_ATTEMPTS: u32 = 366;

/// Whether `expression` is a cron expression a target may carry: `CronExpressions.isValid`.
#[must_use]
pub fn is_valid(expression: &str) -> bool {
    // `isBlank`: Java's whitespace, which is not the set `String.trim` removes.
    !expression
        .chars()
        .all(vectispire_kernel::text::is_java_whitespace)
        && CronSchedule::parse_normalized(&normalize(expression)).is_some()
}

/// `CronExpressions.normalize`: five fields gain a seconds field of `0`. The count splits on Java's
/// `\s+` — ASCII whitespace only — after `String.trim`.
fn normalize(expression: &str) -> String {
    let trimmed = vectispire_kernel::text::java_trim(expression);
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

/// A parsed expression: `CronExpression`'s fields, in the order its walk applies them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronSchedule {
    days_of_week: CronField,
    months: CronField,
    days_of_month: CronField,
    hours: CronField,
    minutes: CronField,
    seconds: CronField,
}

impl CronSchedule {
    /// `CronExpressions.parse` for a target carrying an expression: `None` for one Spring refuses — the
    /// scheduler reads that as **never**, not as "fall back to the interval". A blank expression is no
    /// expression, which the caller decides before asking (`schedule::Scheduled`).
    #[must_use]
    pub fn parse(expression: &str) -> Option<Self> {
        Self::parse_normalized(&normalize(expression))
    }

    /// `CronExpression.parse` on an expression already normalized.
    fn parse_normalized(expression: &str) -> Option<Self> {
        if expression.is_empty() {
            return None;
        }
        let trimmed = vectispire_kernel::text::java_trim(expression);
        let resolved = MACROS
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(trimmed))
            .map_or(trimmed, |(_, six)| six);
        // `StringUtils.tokenizeToStringArray(expression, " ")`: split on the space only, each token
        // trimmed (`String.trim`), empty ones dropped — a tab stays inside its field and fails it.
        let fields: Vec<&str> = resolved
            .split(' ')
            .map(vectispire_kernel::text::java_trim)
            .filter(|t| !t.is_empty())
            .collect();
        let [seconds, minutes, hours, days_of_month, months, days_of_week] = fields.as_slice()
        else {
            return None;
        };
        Some(Self {
            seconds: CronField::Bits(bits(seconds, Kind::Second)?),
            minutes: CronField::Bits(bits(minutes, Kind::Minute)?),
            hours: CronField::Bits(bits(hours, Kind::Hour)?),
            days_of_month: days_of_month_field(days_of_month)?,
            months: CronField::Bits(bits(&replace_names(months, &MONTHS), Kind::Month)?),
            days_of_week: days_of_week_field(&replace_names(days_of_week, &DAYS))?,
        })
    }

    /// `CronExpression.next(from.atZone(UTC))`: the first instant strictly after `from` at which the
    /// expression fires, or `None` when it never does (`0 0 0 30 2 *`) — whole seconds, as Spring's walk
    /// zeroes the nanoseconds.
    #[must_use]
    pub fn next_after(&self, from: Instant) -> Option<Instant> {
        let start = Moment::of(from).plus(Unit::Nanos, 1)?;
        self.next_or_same(start).map(Moment::instant)
    }

    /// `CronExpression.nextOrSame`: the fields applied in turn until a pass changes nothing.
    fn next_or_same(&self, mut moment: Moment) -> Option<Moment> {
        for _ in 0..MAX_ATTEMPTS {
            let result = self.pass(moment)?;
            if result == moment {
                return Some(result);
            }
            moment = result;
        }
        None
    }

    fn pass(&self, moment: Moment) -> Option<Moment> {
        let mut moment = moment;
        for field in [
            &self.days_of_week,
            &self.months,
            &self.days_of_month,
            &self.hours,
            &self.minutes,
            &self.seconds,
        ] {
            moment = field.next_or_same(moment)?;
        }
        ZERO_NANOS.next_or_same(moment)
    }
}

/// `BitsCronField.ZERO_NANOS`.
const ZERO_NANOS: CronField = CronField::Bits(Bits {
    kind: Kind::Nano,
    bits: 1,
});

/// `CronField.Type`: a field of the date, with what is above and below it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Nano,
    Second,
    Minute,
    Hour,
    DayOfMonth,
    Month,
    DayOfWeek,
}

impl Kind {
    /// `ChronoField.range()`: the field's widest range, whatever the date.
    const fn range(self) -> (i64, i64) {
        match self {
            Self::Nano => (0, 999_999_999),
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

    /// `ChronoUnit` that `rollForward` adds one of.
    const fn higher_order(self) -> Unit {
        match self {
            Self::Nano => Unit::Seconds,
            Self::Second => Unit::Minutes,
            Self::Minute => Unit::Hours,
            Self::Hour => Unit::Days,
            Self::DayOfMonth => Unit::Months,
            Self::Month => Unit::Years,
            Self::DayOfWeek => Unit::Weeks,
        }
    }

    /// `ChronoField.getBaseUnit()`.
    const fn base_unit(self) -> Unit {
        match self {
            Self::Nano => Unit::Nanos,
            Self::Second => Unit::Seconds,
            Self::Minute => Unit::Minutes,
            Self::Hour => Unit::Hours,
            Self::DayOfMonth | Self::DayOfWeek => Unit::Days,
            Self::Month => Unit::Months,
        }
    }

    /// `Type.lowerOrders`.
    const fn lower_orders(self) -> &'static [Self] {
        match self {
            Self::Nano => &[],
            Self::Second => &[Self::Nano],
            Self::Minute => &[Self::Second, Self::Nano],
            Self::Hour => &[Self::Minute, Self::Second, Self::Nano],
            Self::DayOfMonth | Self::DayOfWeek => {
                &[Self::Hour, Self::Minute, Self::Second, Self::Nano]
            }
            Self::Month => &[
                Self::DayOfMonth,
                Self::Hour,
                Self::Minute,
                Self::Second,
                Self::Nano,
            ],
        }
    }
}

/// `Type.elapseUntil`, `rollForward` and `reset`, on a [`Moment`].
impl Kind {
    fn elapse_until(self, moment: Moment, goal: i64) -> Option<Moment> {
        let current = moment.get(self);
        let (min, max) = moment.range(self);
        if current < goal {
            if (min..=max).contains(&goal) {
                moment.with(self, goal)
            } else {
                moment.plus(self.base_unit(), max - current + 1)
            }
        } else {
            moment.plus(self.base_unit(), goal + max - current + 1 - min)
        }
    }

    fn roll_forward(self, moment: Moment) -> Option<Moment> {
        let result = moment.plus(self.higher_order(), 1)?;
        let (min, _) = result.range(self);
        result.with(self, min)
    }

    fn reset(self, moment: Moment) -> Option<Moment> {
        self.lower_orders()
            .iter()
            .try_fold(moment, |moment, &lower| {
                let (min, _) = moment.range(lower);
                moment.with(lower, min)
            })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unit {
    Nanos,
    Seconds,
    Minutes,
    Hours,
    Days,
    Weeks,
    Months,
    Years,
}

/// A `ZonedDateTime` at UTC, which behaves as a local date and time: no transition ever moves it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Moment(PrimitiveDateTime);

impl Moment {
    fn of(instant: Instant) -> Self {
        let at = instant.offset_date_time();
        Self(PrimitiveDateTime::new(at.date(), at.time()))
    }

    fn instant(self) -> Instant {
        Instant::from(self.0.assume_utc())
    }

    fn date(self) -> Date {
        self.0.date()
    }

    fn get(self, kind: Kind) -> i64 {
        let at = self.0;
        i64::from(match kind {
            Kind::Nano => at.nanosecond(),
            Kind::Second => u32::from(at.second()),
            Kind::Minute => u32::from(at.minute()),
            Kind::Hour => u32::from(at.hour()),
            Kind::DayOfMonth => u32::from(at.day()),
            Kind::Month => u32::from(u8::from(at.month())),
            Kind::DayOfWeek => u32::from(at.weekday().number_from_monday()),
        })
    }

    /// `temporal.range(field)`: the day of the month ends with this month.
    fn range(self, kind: Kind) -> (i64, i64) {
        match kind {
            Kind::DayOfMonth => (1, i64::from(self.date().month().length(self.date().year()))),
            other => other.range(),
        }
    }

    /// `temporal.with(field, value)`: a month keeps its day where the new month has it, or its last;
    /// a day of the week moves within the same Monday-to-Sunday week.
    fn with(self, kind: Kind, value: i64) -> Option<Self> {
        let at = self.0;
        let narrow = |value: i64| u8::try_from(value).ok();
        Some(Self(match kind {
            Kind::Nano => at.replace_nanosecond(u32::try_from(value).ok()?).ok()?,
            Kind::Second => at.replace_second(narrow(value)?).ok()?,
            Kind::Minute => at.replace_minute(narrow(value)?).ok()?,
            Kind::Hour => at.replace_hour(narrow(value)?).ok()?,
            Kind::DayOfMonth => at.replace_day(narrow(value)?).ok()?,
            Kind::Month => {
                let month = Month::try_from(narrow(value)?).ok()?;
                let day = at.day().min(month.length(at.year()));
                PrimitiveDateTime::new(
                    Date::from_calendar_date(at.year(), month, day).ok()?,
                    at.time(),
                )
            }
            Kind::DayOfWeek => return self.plus(Unit::Days, value - self.get(Kind::DayOfWeek)),
        }))
    }

    /// `unit.addTo(temporal, amount)`: months and years keep the day where they can, or the month's
    /// last (`plusMonths`, `plusYears`).
    fn plus(self, unit: Unit, amount: i64) -> Option<Self> {
        let duration = match unit {
            Unit::Nanos => time::Duration::nanoseconds(amount),
            Unit::Seconds => time::Duration::seconds(amount),
            Unit::Minutes => time::Duration::minutes(amount),
            Unit::Hours => time::Duration::hours(amount),
            Unit::Days => time::Duration::days(amount),
            Unit::Weeks => time::Duration::weeks(amount),
            Unit::Months => return self.plus_months(amount),
            Unit::Years => return self.plus_months(amount.checked_mul(12)?),
        };
        self.0.checked_add(duration).map(Self)
    }

    fn plus_months(self, amount: i64) -> Option<Self> {
        let at = self.0;
        let index = i64::from(at.year())
            .checked_mul(12)?
            .checked_add(i64::from(u8::from(at.month())) - 1)?
            .checked_add(amount)?;
        let year = i32::try_from(index.div_euclid(12)).ok()?;
        let month = Month::try_from(u8::try_from(index.rem_euclid(12) + 1).ok()?).ok()?;
        let day = at.day().min(month.length(year));
        Some(Self(PrimitiveDateTime::new(
            Date::from_calendar_date(year, month, day).ok()?,
            at.time(),
        )))
    }

    fn plus_days(self, days: i64) -> Option<Self> {
        self.plus(Unit::Days, days)
    }

    /// `NANO_OF_DAY` set to zero.
    fn at_midnight(self) -> Self {
        Self(PrimitiveDateTime::new(self.date(), Time::MIDNIGHT))
    }
}

/// A field of a parsed expression: `BitsCronField`, `QuartzCronField` or `CompositeCronField`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CronField {
    Bits(Bits),
    Quartz(Quartz),
    Composite(Vec<Self>),
}

impl CronField {
    fn next_or_same(&self, moment: Moment) -> Option<Moment> {
        match self {
            Self::Bits(bits) => bits.next_or_same(moment),
            Self::Quartz(quartz) => quartz.next_or_same(moment),
            // `CompositeCronField.nextOrSame`, its test written as Spring writes it: a `null` after a
            // value keeps the value, a value after a `null` replaces it.
            Self::Composite(fields) => fields.iter().fold(None, |result, field| {
                let candidate = field.next_or_same(moment);
                match (result, candidate) {
                    (None, candidate) => candidate,
                    (Some(result), Some(candidate)) if candidate < result => Some(candidate),
                    (result, _) => result,
                }
            }),
        }
    }
}

/// `BitsCronField`: the values a field takes, one bit each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Bits {
    kind: Kind,
    bits: u64,
}

impl Bits {
    /// `nextSetBit`: Java's `MASK << fromIndex` shifts by the index modulo 64, and so does
    /// `wrapping_shl` — which matters for the nanosecond field, whose index runs to 999,999,999.
    fn next_set_bit(self, from: i64) -> Option<i64> {
        #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let shift = from as u32;
        let result = self.bits & u64::MAX.wrapping_shl(shift);
        (result != 0).then(|| i64::from(result.trailing_zeros()))
    }

    /// `BitsCronField.nextOrSame`, step for step — its attempt count included, which is what decides
    /// when a walk gives up.
    fn next_or_same(self, moment: Moment) -> Option<Moment> {
        let kind = self.kind;
        let mut moment = moment;
        let current = moment.get(kind);
        let (rolled, next) = self.next_rolling(moment, current)?;
        moment = rolled;
        if next == current {
            return Some(moment);
        }
        let mut next = next;
        let mut count = 0;
        let mut current = moment.get(kind);
        while current != next {
            let within = count < MAX_ATTEMPTS;
            count += 1;
            if !within {
                break;
            }
            moment = kind.elapse_until(moment, next)?;
            current = moment.get(kind);
            let (rolled, found) = self.next_rolling(moment, current)?;
            if rolled != moment {
                moment = rolled;
                current = moment.get(kind);
            }
            next = found;
        }
        if count >= MAX_ATTEMPTS {
            return None;
        }
        kind.reset(moment)
    }

    /// The next set bit from `current`, rolling the higher field forward — twice at most — when none
    /// is left in this one.
    fn next_rolling(self, moment: Moment, current: i64) -> Option<(Moment, i64)> {
        if let Some(next) = self.next_set_bit(current) {
            return Some((moment, next));
        }
        let rolled = self.kind.roll_forward(moment)?;
        if let Some(next) = self.next_set_bit(rolled.get(self.kind)) {
            return Some((rolled, next));
        }
        let rolled = self.kind.roll_forward(rolled)?;
        Some((rolled, self.next_set_bit(0).unwrap_or(-1)))
    }
}

/// `QuartzCronField`: `L`, `W` and `#`, each an adjuster of the date.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Quartz {
    kind: Kind,
    /// The field rolled forward when the adjusted date falls before the one asked: the month, for a
    /// day of the week too.
    roll: Kind,
    adjuster: Adjuster,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Adjuster {
    LastDayOfMonth,
    LastWeekdayOfMonth,
    LastDayWithOffset(i64),
    WeekdayNearestTo(i64),
    /// The last such day of the week in the month, `1` = Monday.
    LastInMonth(i64),
    /// The n-th such day of the week in the month.
    DayOfWeekInMonth {
        ordinal: i64,
        day: i64,
    },
}

impl Quartz {
    fn next_or_same(self, moment: Moment) -> Option<Moment> {
        let result = self.adjuster.adjust(moment)?;
        if result >= moment {
            return Some(result);
        }
        let rolled = self.roll.roll_forward(moment)?;
        let result = self.adjuster.adjust(rolled)?;
        self.kind.reset(result)
    }
}

impl Adjuster {
    fn adjust(self, moment: Moment) -> Option<Moment> {
        match self {
            Self::LastDayOfMonth => {
                let last = last_day_of_month(moment)?;
                Some(rollback_to_midnight(moment, last))
            }
            Self::LastWeekdayOfMonth => {
                let last = last_day_of_month(moment)?;
                let result = match last.get(Kind::DayOfWeek) {
                    6 => last.plus_days(-1)?,
                    7 => last.plus_days(-2)?,
                    _ => last,
                };
                Some(rollback_to_midnight(moment, result))
            }
            Self::LastDayWithOffset(offset) => {
                let result = last_day_of_month(moment)?.plus_days(offset)?;
                Some(rollback_to_midnight(moment, result))
            }
            Self::WeekdayNearestTo(day) => weekday_nearest_to(moment, day),
            Self::LastInMonth(day) => {
                let result = day_of_week_in_month(moment, -1, day)?;
                Some(rollback_to_midnight(moment, result))
            }
            Self::DayOfWeekInMonth { ordinal, day } => {
                let mut moment = moment;
                for _ in 0..12 {
                    let result = day_of_week_in_month(moment, ordinal, day)?;
                    if result.get(Kind::Month) == moment.get(Kind::Month) {
                        return Some(rollback_to_midnight(moment, result));
                    }
                    moment = result;
                }
                None
            }
        }
    }
}

/// `TemporalAdjusters.lastDayOfMonth`, the time kept.
fn last_day_of_month(moment: Moment) -> Option<Moment> {
    let (_, last) = moment.range(Kind::DayOfMonth);
    moment.with(Kind::DayOfMonth, last)
}

/// `QuartzCronField.rollbackToMidnight`: the date asked when the adjuster kept its day, else midnight of
/// the adjusted one.
fn rollback_to_midnight(current: Moment, result: Moment) -> Moment {
    if result.get(Kind::DayOfMonth) == current.get(Kind::DayOfMonth) {
        current
    } else {
        result.at_midnight()
    }
}

/// `TemporalAdjusters.dayOfWeekInMonth(ordinal, day)`.
fn day_of_week_in_month(moment: Moment, ordinal: i64, day: i64) -> Option<Moment> {
    if ordinal >= 0 {
        let first = moment.with(Kind::DayOfMonth, 1)?;
        let current = first.get(Kind::DayOfWeek);
        let difference = (day - current + 7).rem_euclid(7);
        let difference = difference.checked_add(ordinal.checked_sub(1)?.checked_mul(7)?)?;
        first.plus_days(difference)
    } else {
        let last = last_day_of_month(moment)?;
        let current = last.get(Kind::DayOfWeek);
        let difference = day - current;
        let difference = match difference {
            0 => 0,
            d if d > 0 => d - 7,
            d => d,
        };
        let difference = difference.checked_sub((-ordinal - 1).checked_mul(7)?)?;
        last.plus_days(difference)
    }
}

/// `QuartzCronField.weekdayNearestTo`.
fn weekday_nearest_to(moment: Moment, day_of_month: i64) -> Option<Moment> {
    let mut moment = moment;
    let mut current = moment.get(Kind::DayOfMonth);
    let weekday = moment.get(Kind::DayOfWeek);
    let is_weekday = |day: i64| day != 6 && day != 7;
    if (current == day_of_month && is_weekday(weekday))
        || (weekday == 5 && current == day_of_month - 1)
        || (weekday == 1 && current == day_of_month + 1)
        || (weekday == 1 && day_of_month == 1 && current == 3)
    {
        return Some(moment);
    }
    let mut count = 0;
    while count < MAX_ATTEMPTS {
        count += 1;
        if current == day_of_month {
            moment = match moment.get(Kind::DayOfWeek) {
                6 if day_of_month != 1 => moment.plus_days(-1)?,
                6 => moment.plus_days(2)?,
                7 => moment.plus_days(1)?,
                _ => moment,
            };
            return Some(moment.at_midnight());
        }
        moment = Kind::DayOfMonth.elapse_until(moment, day_of_month)?;
        current = moment.get(Kind::DayOfMonth);
    }
    None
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

/// `CronField.parseDaysOfMonth`: `L` and `W` read item by item when any is there.
fn days_of_month_field(value: &str) -> Option<CronField> {
    if !value.contains(['L', 'W']) {
        return Some(CronField::Bits(date_bits(value, Kind::DayOfMonth)?));
    }
    composite(value, |item| {
        if item.contains(['L', 'W']) {
            quartz_day_of_month(item).map(CronField::Quartz)
        } else {
            date_bits(item, Kind::DayOfMonth).map(CronField::Bits)
        }
    })
}

/// `CronField.parseDaysOfWeek`: `L` and `#` read item by item when any is there.
fn days_of_week_field(value: &str) -> Option<CronField> {
    if !value.contains(['L', '#']) {
        return Some(CronField::Bits(days_of_week_bits(value)?));
    }
    composite(value, |item| {
        if item.contains(['L', '#']) {
            quartz_day_of_week(item).map(CronField::Quartz)
        } else {
            days_of_week_bits(item).map(CronField::Bits)
        }
    })
}

/// `CronField.parseList` and `CompositeCronField.compose`: one item is itself.
fn composite(value: &str, parse: impl Fn(&str) -> Option<CronField>) -> Option<CronField> {
    let mut fields = value.split(',').map(parse).collect::<Option<Vec<_>>>()?;
    Some(if fields.len() == 1 {
        fields.remove(0)
    } else {
        CronField::Composite(fields)
    })
}

/// `BitsCronField.parseDaysOfWeek`: Sunday's `0` stored as java.time's `7`.
fn days_of_week_bits(value: &str) -> Option<Bits> {
    let mut parsed = date_bits(value, Kind::DayOfWeek)?;
    if parsed.bits & 1 != 0 {
        parsed.bits = (parsed.bits | 1 << 7) & !1;
    }
    Some(parsed)
}

/// `BitsCronField.parseDate`: `?` alone is `*`.
fn date_bits(value: &str, kind: Kind) -> Option<Bits> {
    bits(if value == "?" { "*" } else { value }, kind)
}

/// `BitsCronField.parseField`: a comma-separated list — empty items included, and refused — of
/// ranges, each with an optional `/step`; a step after a single value runs to the field's end.
fn bits(value: &str, kind: Kind) -> Option<Bits> {
    if value.is_empty() {
        return None;
    }
    let mut parsed = Bits { kind, bits: 0 };
    for item in value.split(',') {
        match item.split_once('/') {
            None => set_bits(&mut parsed, range(item, kind)?, 1),
            Some((range_part, step)) => {
                let (min, max) = range(range_part, kind)?;
                let max = if range_part.contains('-') {
                    max
                } else {
                    kind.range().1
                };
                let step = parse_int(step).filter(|step| *step > 0)?;
                set_bits(&mut parsed, (min, max), step);
            }
        }
    }
    Some(parsed)
}

fn set_bits(field: &mut Bits, (min, max): (i64, i64), step: i64) {
    let mut value = min;
    while value <= max {
        // Every field's values are below 64 (`0..=59`, `1..=31`, `0..=7`).
        if let Ok(bit) = u32::try_from(value) {
            field.bits |= 1_u64.wrapping_shl(bit);
        }
        value += step;
    }
}

/// `BitsCronField.parseRange`: `*`, a value, or `min-max` with `min <= max` (`ValueRange.of`), a
/// day-of-week range starting at 7 starting at Sunday's 0.
fn range(value: &str, kind: Kind) -> Option<(i64, i64)> {
    if value == "*" {
        return Some(kind.range());
    }
    let Some((low, high)) = value.split_once('-') else {
        let single = kind.check(parse_int(value)?)?;
        return Some((single, single));
    };
    let mut min = kind.check(parse_int(low)?)?;
    let max = kind.check(parse_int(high)?)?;
    if kind == Kind::DayOfWeek && min == 7 {
        min = 0;
    }
    (min <= max).then_some((min, max))
}

/// `QuartzCronField.parseDaysOfMonth`: `L`, `LW`, `L-n` (n > 0), or `nW` for a valid day.
fn quartz_day_of_month(value: &str) -> Option<Quartz> {
    let quartz = |adjuster| Quartz {
        kind: Kind::DayOfMonth,
        roll: Kind::DayOfMonth,
        adjuster,
    };
    if let Some(at) = value.rfind('L') {
        if at != 0 {
            return None;
        }
        return Some(quartz(match value {
            "LW" => Adjuster::LastWeekdayOfMonth,
            "L" => Adjuster::LastDayOfMonth,
            _ => Adjuster::LastDayWithOffset(parse_int(&value[1..]).filter(|offset| *offset < 0)?),
        }));
    }
    match value.rfind('W') {
        Some(at) if at != 0 && at == value.len() - 1 => {
            let day = Kind::DayOfMonth.check(parse_int(&value[..at])?)?;
            Some(quartz(Adjuster::WeekdayNearestTo(day)))
        }
        _ => None,
    }
}

/// `QuartzCronField.parseDaysOfWeek`: `dL` (the last such day of the month) or `d#n` (its n-th), `d`
/// in 0 to 7.
fn quartz_day_of_week(value: &str) -> Option<Quartz> {
    let quartz = |adjuster| Quartz {
        kind: Kind::DayOfWeek,
        roll: Kind::DayOfMonth,
        adjuster,
    };
    if let Some(at) = value.rfind('L') {
        if at == 0 || at != value.len() - 1 {
            return None;
        }
        return Some(quartz(Adjuster::LastInMonth(day_of_week(&value[..at])?)));
    }
    match value.rfind('#') {
        Some(at) if at != 0 && at != value.len() - 1 => {
            let day = day_of_week(&value[..at])?;
            let ordinal = parse_int(&value[at + 1..]).filter(|n| *n > 0)?;
            Some(quartz(Adjuster::DayOfWeekInMonth { ordinal, day }))
        }
        _ => None,
    }
}

/// `QuartzCronField.parseDayOfWeek`: `DayOfWeek.of`, `0` being Sunday's `7`.
fn day_of_week(value: &str) -> Option<i64> {
    match parse_int(value)? {
        0 => Some(7),
        day @ 1..=7 => Some(day),
        _ => None,
    }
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

    fn at(text: &str) -> Instant {
        Instant::parse(text).expect("instant")
    }

    #[test]
    fn the_forms_the_screen_teaches() {
        assert!(is_valid("0 2 * * *"));
        assert!(is_valid("0 */6 * * *"));
        assert!(is_valid("0 0 3 * * *"));
        assert!(!is_valid("nightly"));
        assert!(!is_valid("   "));
        assert!(!is_valid("0 2 * *"));
    }

    #[test]
    fn the_next_occurrence_is_strictly_after() {
        let nightly = CronSchedule::parse("0 2 * * *").expect("cron");
        assert_eq!(
            nightly.next_after(at("2026-09-01T01:59:59.999999Z")),
            Some(at("2026-09-01T02:00:00Z"))
        );
        assert_eq!(
            nightly.next_after(at("2026-09-01T02:00:00Z")),
            Some(at("2026-09-02T02:00:00Z"))
        );
        assert_eq!(
            CronSchedule::parse("0 0 0 30 2 *")
                .and_then(|c| c.next_after(at("2026-01-01T00:00:00Z"))),
            None
        );
    }
}
