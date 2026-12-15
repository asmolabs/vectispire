//! A calendar day in UTC — the bucket of every series here. Not the server's zone: two instances in
//! two zones must draw the same chart.

pub use vectispire_contracts::day::Day;

#[cfg(test)]
mod tests {
    use super::*;
    use vectispire_kernel::instant::Instant;

    #[test]
    fn a_day_is_utc_and_walks_inclusively() {
        let late = Instant::utc(2026, 2, 28, 23, 30, 0).expect("instant");
        let day = Day::of(late);
        assert_eq!(day.to_string(), "2026-02-28");
        assert_eq!(day.next().to_string(), "2026-03-01");
        assert_eq!(
            day.start(),
            Instant::utc(2026, 2, 28, 0, 0, 0).expect("instant")
        );
        assert_eq!(day.minus_days(28).to_string(), "2026-01-31");
        assert_eq!(day.through(day.next().next()).count(), 3);
        assert_eq!(day.through(day).count(), 1);
        assert_eq!(day.year_month(), "2026-02");
    }
}
