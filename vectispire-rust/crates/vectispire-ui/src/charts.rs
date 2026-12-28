//! The geometry of the small charts the screens draw in SVG — a sparkline, a line over time, a ring of shares.
//! **Pure arithmetic on the server's figures**, no figure invented: the dashboard reads its counts and points and
//! this turns them into coordinates, so that a test can hold the shapes without a browser.
//!
//! Every chart is drawn by SVG attributes (`d`, `stroke-dasharray`, `width`), never by an inline style: the CSP's
//! `style-src` is `'self'`, and a presentation attribute is not a style.

/// A polyline through `values`, scaled into a `width` × `height` box with `pad` units kept clear on every side —
/// the line's top touches `top` (or the highest value, if larger). Empty for fewer than two points: a single day
/// is no line.
#[must_use]
pub fn line(values: &[u64], width: f64, height: f64, pad: f64, top: u64) -> String {
    if values.len() < 2 {
        return String::new();
    }
    let top = values.iter().copied().max().unwrap_or(0).max(top).max(1);
    #[expect(clippy::cast_precision_loss)]
    let step = 2.0f64.mul_add(-pad, width) / (values.len() - 1) as f64;
    let inner = 2.0f64.mul_add(-pad, height);
    values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            #[expect(clippy::cast_precision_loss)]
            let (x, y) = (
                (i as f64).mul_add(step, pad),
                pad + inner - (*v as f64 / top as f64) * inner,
            );
            format!("{}{x:.1} {y:.1}", if i == 0 { "M" } else { "L" })
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The same line closed down to the baseline, for the tint under it.
#[must_use]
pub fn area(values: &[u64], width: f64, height: f64, pad: f64, top: u64) -> String {
    let path = line(values, width, height, pad, top);
    if path.is_empty() {
        return path;
    }
    let bottom = height - pad;
    format!(
        "{path} L{:.1} {bottom:.1} L{pad:.1} {bottom:.1} Z",
        width - pad
    )
}

/// The coordinates `(x, y)` of the last plotted point, for a terminal marker dot; `None` when no line is drawn.
#[must_use]
pub fn last_point(
    values: &[u64],
    width: f64,
    height: f64,
    pad: f64,
    top: u64,
) -> Option<(f64, f64)> {
    let last = *values.last()?;
    if values.len() < 2 {
        return None;
    }
    let top = values.iter().copied().max().unwrap_or(0).max(top).max(1);
    let inner = 2.0f64.mul_add(-pad, height);
    #[expect(clippy::cast_precision_loss)]
    let y = pad + inner - (last as f64 / top as f64) * inner;
    Some((width - pad, y))
}

/// A running total: the day's resolutions summed from the window's start.
#[must_use]
pub fn cumulative(values: &[u64]) -> Vec<u64> {
    values
        .iter()
        .scan(0_u64, |sum, v| {
            *sum += v;
            Some(*sum)
        })
        .collect()
}

/// A round "top" for an axis: 1, 2 or 5 times a power of ten, at least `max`.
#[must_use]
pub fn nice_top(max: u64) -> u64 {
    let mut unit = 1_u64;
    loop {
        for step in [1, 2, 5] {
            if step * unit >= max.max(1) {
                return step * unit;
            }
        }
        unit *= 10;
    }
}

/// One segment of a ring: where it starts and how long it is, as `stroke-dasharray` and `stroke-dashoffset` on a
/// circle of `circumference` — the order kept, a gap of `gap` between neighbours.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Arc {
    pub length: f64,
    pub offset: f64,
}

impl Arc {
    /// `stroke-dasharray`: the segment, then the rest of the circle blank.
    #[must_use]
    pub fn dasharray(self, circumference: f64) -> String {
        format!("{:.2} {:.2}", self.length, circumference - self.length)
    }

    /// `stroke-dashoffset`: negative, so that each segment starts where the one before it ended.
    #[must_use]
    pub fn dashoffset(self) -> String {
        format!("{:.2}", -self.offset)
    }
}

/// The ring's segments for `counts`, in their order; nothing for a zero total. A segment too small to be seen
/// keeps a visible minimum — its number is in the legend, the ring only orders them.
#[must_use]
pub fn ring(counts: &[u64], circumference: f64, gap: f64) -> Vec<Arc> {
    let total: u64 = counts.iter().sum();
    if total == 0 {
        return Vec::new();
    }
    let shown = counts.iter().filter(|c| **c > 0).count();
    #[expect(clippy::cast_precision_loss)]
    let gaps = if shown > 1 { gap * shown as f64 } else { 0.0 };
    let usable = circumference - gaps;
    let mut offset = 0.0;
    counts
        .iter()
        .map(|count| {
            #[expect(clippy::cast_precision_loss)]
            let length = if *count == 0 {
                0.0
            } else {
                (*count as f64 / total as f64 * usable).max(2.0)
            };
            let arc = Arc { length, offset };
            if *count > 0 {
                offset += length + if shown > 1 { gap } else { 0.0 };
            }
            arc
        })
        .collect()
}

/// Runs on a timeline: each run's bar as `(x, width)` in a `width` box, for runs given as `(start, end)` seconds
/// from the first start; the box spans the last end. A run too short to be seen keeps a visible minimum — its
/// duration is written beside it.
#[must_use]
pub fn timeline(runs: &[(f64, f64)], width: f64) -> Vec<(f64, f64)> {
    let span = runs
        .iter()
        .map(|(_, end)| *end)
        .fold(0.0_f64, f64::max)
        .max(f64::EPSILON);
    runs.iter()
        .map(|(start, end)| {
            let x = (start.max(0.0) / span * width).min(width);
            let w = ((end - start).max(0.0) / span * width)
                .max(2.0)
                .min(width - x);
            (x, w)
        })
        .collect()
}

/// A duration in seconds as a reader says it: `< 1 s`, `36 s`, `10 min`, `2 min 5 s` — the same in both languages.
#[must_use]
pub fn duration(seconds: f64) -> String {
    if seconds < 1.0 {
        return "< 1 s".to_owned();
    }
    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let whole = seconds.round() as u64;
    match (whole / 60, whole % 60) {
        (0, s) => format!("{s} s"),
        (m, 0) => format!("{m} min"),
        (m, s) => format!("{m} min {s} s"),
    }
}

/// One week's bars around the zero line: what grows the backlog upwards — the opened, then the reopened stacked on
/// them — and what shrinks it downwards, the resolved. Each as `(y, height)` in the box.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FlowBar {
    pub x: f64,
    pub width: f64,
    pub up: (f64, f64),
    pub stacked: (f64, f64),
    pub down: (f64, f64),
}

/// The bars of `weeks` given as `(opened, reopened, resolved)` in a `width` × `height` box, the zero line where the
/// two rounded tops put it, and those tops: a resolution drawn below zero, because two bars side by side upwards
/// read as two kinds of growth. A week with nothing has no bar, and the box is never divided by zero.
#[must_use]
pub fn flows(weeks: &[(u64, u64, u64)], width: f64, height: f64) -> (Vec<FlowBar>, f64, u64, u64) {
    let top = nice_top(weeks.iter().map(|(o, r, _)| o + r).max().unwrap_or(0));
    let bottom = nice_top(weeks.iter().map(|(_, _, d)| *d).max().unwrap_or(0));
    #[expect(clippy::cast_precision_loss)]
    let unit = height / (top + bottom) as f64;
    #[expect(clippy::cast_precision_loss)]
    let zero = top as f64 * unit;
    #[expect(clippy::cast_precision_loss)]
    let slot = width / weeks.len().max(1) as f64;
    let bars = weeks
        .iter()
        .enumerate()
        .map(|(i, (opened, reopened, resolved))| {
            #[expect(clippy::cast_precision_loss)]
            let (o, r, d) = (
                *opened as f64 * unit,
                *reopened as f64 * unit,
                *resolved as f64 * unit,
            );
            #[expect(clippy::cast_precision_loss)]
            let x = (i as f64).mul_add(slot, slot * 0.15);
            FlowBar {
                x,
                width: slot * 0.7,
                up: (zero - o, o),
                stacked: (zero - o - r, r),
                down: (zero, d),
            }
        })
        .collect();
    (bars, zero, top, bottom)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_spans_its_box_and_the_top_value_touches_the_top() {
        let d = line(&[0, 5, 10], 100.0, 50.0, 5.0, 0);
        assert_eq!(d, "M5.0 45.0 L50.0 25.0 L95.0 5.0");
        assert_eq!(line(&[3], 100.0, 50.0, 0.0, 0), "");
        // A higher top leaves room above the line.
        assert_eq!(line(&[0, 10], 10.0, 20.0, 0.0, 20), "M0.0 20.0 L10.0 10.0");
    }

    #[test]
    fn the_area_closes_on_the_baseline() {
        assert_eq!(
            area(&[0, 10], 10.0, 20.0, 0.0, 0),
            "M0.0 20.0 L10.0 0.0 L10.0 20.0 L0.0 20.0 Z"
        );
        assert_eq!(last_point(&[0, 10], 10.0, 20.0, 0.0, 0), Some((10.0, 0.0)));
        assert_eq!(last_point(&[5], 10.0, 20.0, 0.0, 0), None);
    }

    #[test]
    fn resolutions_are_summed_from_the_start() {
        assert_eq!(cumulative(&[1, 0, 2, 3]), [1, 1, 3, 6]);
    }

    #[test]
    fn an_axis_tops_at_one_two_or_five() {
        assert_eq!(
            [0, 1, 3, 7, 12, 44, 101].map(nice_top),
            [1, 1, 5, 10, 20, 50, 200]
        );
    }

    #[test]
    fn runs_sit_on_the_span_of_the_whole_scan() {
        let bars = timeline(&[(0.0, 10.0), (10.0, 40.0), (40.0, 40.0)], 400.0);
        assert_eq!(bars[0], (0.0, 100.0));
        assert_eq!(bars[1], (100.0, 300.0));
        // An instant run is still seen, and never past the box.
        assert_eq!(bars[2], (400.0, 0.0));
        assert_eq!(timeline(&[(0.0, 0.0)], 100.0), [(0.0, 2.0)]);
    }

    #[test]
    fn flows_grow_up_and_shrink_down_from_one_zero_line() {
        let (bars, zero, top, bottom) = flows(&[(3, 2, 4), (0, 0, 0)], 100.0, 100.0);
        assert_eq!((top, bottom), (5, 5));
        assert!((zero - 50.0).abs() < 1e-9);
        let first = bars[0];
        assert!((first.up.0 - 20.0).abs() < 1e-9 && (first.up.1 - 30.0).abs() < 1e-9);
        // The reopened sit on the opened.
        assert!((first.stacked.0 - 0.0).abs() < 1e-9 && (first.stacked.1 - 20.0).abs() < 1e-9);
        assert!((first.down.0 - 50.0).abs() < 1e-9 && (first.down.1 - 40.0).abs() < 1e-9);
        assert!((bars[1].x - 57.5).abs() < 1e-9 && bars[1].up.1.abs() < 1e-9);
        // Nothing at all still draws a box.
        let (none, zero, ..) = flows(&[], 10.0, 10.0);
        assert!(none.is_empty() && (zero - 5.0).abs() < 1e-9);
    }

    #[test]
    fn a_duration_reads_as_it_is_said() {
        assert_eq!(
            [0.2, 36.0, 600.0, 125.0].map(duration),
            ["< 1 s", "36 s", "10 min", "2 min 5 s"]
        );
    }

    #[test]
    fn a_ring_keeps_the_order_and_closes_with_its_gaps() {
        let arcs = ring(&[2, 0, 6], 100.0, 2.0);
        assert_eq!(arcs.len(), 3);
        assert!((arcs[0].length - 24.0).abs() < 1e-9);
        assert!((arcs[1].length).abs() < 1e-9);
        assert!((arcs[2].offset - 26.0).abs() < 1e-9);
        assert!((arcs[2].length - 72.0).abs() < 1e-9);
        assert!(ring(&[0, 0], 100.0, 2.0).is_empty());
        // One share alone is the whole ring, without a gap.
        assert!((ring(&[4], 100.0, 2.0)[0].length - 100.0).abs() < 1e-9);
    }
}
