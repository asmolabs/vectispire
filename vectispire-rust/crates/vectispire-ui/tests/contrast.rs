//! WCAG 2.x contrast of the design's colour tokens, **measured** from `public/vectispire.css` in both themes.
//!
//! The stylesheet's header said every pair was checked at AA; nothing checked it, and the light theme's input
//! border (`--border-strong` on `--bg`, 2.84:1) and the warning notice's edge (`--warning-line` on
//! `--warning-soft`, 2.73:1) were below the 3:1 a boundary needs. This test reads the tokens the browser reads
//! and computes the ratio of every pair the stylesheet puts one on the other.
//!
//! **The pair list is written by hand, on purpose.** A rule that sets a `color` over a `background`, an
//! `outline` or a border a reader must see, adds its pair here; and every colour token the stylesheet declares
//! has to appear in a pair or in [`DECORATIVE`] with its reason — a new token in neither fails
//! `every_colour_token_is_measured_or_declared_decorative`, so a colour cannot enter the design unmeasured.
//!
//! **Every accent, in both themes.** The accent is a closed list (`theme::Accent::ALL`); each one declares its
//! light and dark values as `--accent-*-light` / `--accent-*-dark` sources the theme blocks pick from with
//! `var()`. The test resolves those references as the browser does and measures every pair ten times — five accents,
//! two themes — so that an accent cannot be offered before all of its pairs pass.
//!
//! No pair takes the large-text allowance (3:1 for 24px, or 18.66px bold): every text pair is held at 4.5:1, so
//! a token chosen for a heading stays readable when it is used for a sentence.

#![allow(clippy::panic)]

use std::collections::BTreeMap;
use vectispire_ui::theme::Accent;

const CSS: &str = include_str!("../public/vectispire.css");

/// What a pair is, and so the ratio it owes (WCAG 2.2, 1.4.3 and 1.4.11).
#[derive(Debug, Clone, Copy)]
enum Use {
    /// Text at its normal size: 4.5:1.
    Text,
    /// A boundary or a state the reader must perceive — an input's border, the focus ring, a chart's line: 3:1.
    Ui,
}

impl Use {
    const fn minimum(self) -> f64 {
        match self {
            Self::Text => 4.5,
            Self::Ui => 3.0,
        }
    }
}

/// `(foreground, background, use, where the stylesheet puts them together)`.
const PAIRS: &[(&str, &str, Use, &str)] = &[
    // Body text, on every surface it is written on.
    ("text", "bg", Use::Text, "body"),
    (
        "text",
        "surface",
        Use::Text,
        "panels, tables, inputs, buttons",
    ),
    (
        "text",
        "surface-2",
        Use::Text,
        "code, pre, a hovered menu entry",
    ),
    (
        "text",
        "surface-hover",
        Use::Text,
        "a hovered row or button",
    ),
    ("text", "warning-soft", Use::Text, ".secret, .backup-codes"),
    // Muted text: hints, captions, table headings, placeholders, a disabled input.
    ("text-muted", "bg", Use::Text, ".subtitle, .pager"),
    (
        "text-muted",
        "surface",
        Use::Text,
        "form small, ::placeholder, .empty",
    ),
    (
        "text-muted",
        "surface-2",
        Use::Text,
        "thead th, a disabled input",
    ),
    (
        "text-muted",
        "surface-hover",
        Use::Text,
        "small.muted in a hovered row",
    ),
    // Links and link-like buttons.
    ("accent", "bg", Use::Text, "a"),
    (
        "accent",
        "surface",
        Use::Text,
        "a in a panel, summary, button.link",
    ),
    ("accent", "surface-2", Use::Text, "a in a card's list"),
    ("accent", "surface-hover", Use::Text, "a in a hovered row"),
    (
        "accent",
        "accent-soft",
        Use::Text,
        ".menu a.active, button.link:hover, .window a.active",
    ),
    ("accent-hover", "bg", Use::Text, "a:hover"),
    (
        "accent",
        "bg",
        Use::Ui,
        "a view's tab underline, a pressed chip's edge",
    ),
    ("accent-hover", "surface", Use::Text, "a:hover in a panel"),
    // Filled buttons, the skip link, the brand mark.
    (
        "accent-text",
        "accent",
        Use::Text,
        ".button.primary, .skip-link, .brand-mark",
    ),
    (
        "accent-text",
        "accent-hover",
        Use::Text,
        ".button.primary:hover",
    ),
    ("danger-text", "danger", Use::Text, ".button.danger"),
    (
        "danger-text",
        "danger-hover",
        Use::Text,
        ".button.danger:hover",
    ),
    // Notices, statuses and tags.
    (
        "danger-ink",
        "danger-soft",
        Use::Text,
        "div.error, .badge.danger, .tag.scan-failed",
    ),
    ("danger-ink", "bg", Use::Text, "span.error"),
    (
        "danger-ink",
        "surface",
        Use::Text,
        "td.status-failed, .sign-in p.error, p.failing",
    ),
    (
        "danger-ink",
        "surface-hover",
        Use::Text,
        "td.status-failed in a hovered row",
    ),
    (
        "warning-ink",
        "warning-soft",
        Use::Text,
        "p.warning, .badge.warning, .tag.scan-scanning",
    ),
    ("warning-ink", "bg", Use::Text, "li.warning"),
    ("warning-ink", "surface", Use::Text, "td.status-scanning"),
    (
        "warning-ink",
        "surface-hover",
        Use::Text,
        "td.status-scanning in a hovered row",
    ),
    (
        "success-ink",
        "success-soft",
        Use::Text,
        "p.ok, .tag.sla-within",
    ),
    ("success-ink", "bg", Use::Text, "a passing line on the page"),
    (
        "success-ink",
        "surface",
        Use::Text,
        "td.status-completed, p.passing",
    ),
    (
        "success-ink",
        "surface-hover",
        Use::Text,
        "td.status-completed in a hovered row",
    ),
    (
        "info-ink",
        "info-soft",
        Use::Text,
        "div.notice, .tag.triage-will_not_fix",
    ),
    // Severity badges: the word is the badge's text, read on the badge's own colour.
    (
        "sev-critical-ink",
        "sev-critical-bg",
        Use::Text,
        ".severity-critical",
    ),
    ("sev-high-ink", "sev-high-bg", Use::Text, ".severity-high"),
    (
        "sev-medium-ink",
        "sev-medium-bg",
        Use::Text,
        ".severity-medium",
    ),
    ("sev-low-ink", "sev-low-bg", Use::Text, ".severity-low"),
    (
        "sev-none-ink",
        "sev-none-bg",
        Use::Text,
        ".severity-unknown, .badge",
    ),
    // The focus ring, outside the element (offset 2px): against whatever the element sits on.
    ("focus", "bg", Use::Ui, ":focus-visible on the page"),
    (
        "focus",
        "surface",
        Use::Ui,
        ":focus-visible in a panel or the dialog",
    ),
    (
        "focus",
        "surface-2",
        Use::Ui,
        ":focus-visible in a card's list",
    ),
    (
        "focus",
        "accent-soft",
        Use::Ui,
        "the active menu entry focused",
    ),
    ("focus", "warning-soft", Use::Ui, "a button in .secret"),
    ("focus", "danger-soft", Use::Ui, "a button in div.error"),
    // Boundaries a reader must see to find the control.
    (
        "border-strong",
        "bg",
        Use::Ui,
        "an input's or a button's border on the page",
    ),
    (
        "border-strong",
        "surface",
        Use::Ui,
        "an input's or a button's border in a panel",
    ),
    (
        "border-strong",
        "surface-2",
        Use::Ui,
        "an input's border in a card",
    ),
    (
        "danger",
        "surface",
        Use::Ui,
        "input[aria-invalid], the dialog's top edge",
    ),
    (
        "accent",
        "surface",
        Use::Ui,
        "a radio or checkbox (accent-color)",
    ),
    (
        "accent",
        "accent-soft",
        Use::Ui,
        "the active menu entry's bar",
    ),
    ("chart-line", "surface-2", Use::Ui, ".trend svg"),
    // A notice's edge: with its icon, what tells its kind besides the word.
    ("danger", "danger-soft", Use::Ui, "div.error's edge"),
    ("warning-line", "warning-soft", Use::Ui, "p.warning's edge"),
    ("success-line", "success-soft", Use::Ui, "p.ok's edge"),
    ("info-line", "info-soft", Use::Ui, "div.notice's edge"),
    // A severity's or a state's mark: a chart's segment, a status dot, a bar — on its card, or on the track of a
    // bar or a ring (`--surface-2`). Its word or its number is always beside it.
    (
        "mark-critical",
        "surface",
        Use::Ui,
        "the severity ring, a bar",
    ),
    ("mark-high", "surface", Use::Ui, "the severity ring, a bar"),
    (
        "mark-medium",
        "surface",
        Use::Ui,
        "the severity ring, a bar",
    ),
    (
        "mark-low",
        "surface",
        Use::Ui,
        "the severity ring, a bar, a running dot",
    ),
    (
        "mark-ok",
        "surface",
        Use::Ui,
        "a completed dot, the resolved line",
    ),
    (
        "grade-aplus",
        "surface",
        Use::Ui,
        "a grade in the bar and the legend",
    ),
    (
        "grade-aplus",
        "surface-2",
        Use::Ui,
        "a score bar on its track",
    ),
    (
        "grade-ink",
        "grade-aplus",
        Use::Ui,
        "a grade badge's letter, large and bold",
    ),
    (
        "grade-a",
        "surface",
        Use::Ui,
        "a grade in the bar and the legend",
    ),
    ("grade-a", "surface-2", Use::Ui, "a score bar on its track"),
    (
        "grade-ink",
        "grade-a",
        Use::Ui,
        "a grade badge's letter, large and bold",
    ),
    (
        "grade-b",
        "surface",
        Use::Ui,
        "a grade in the bar and the legend",
    ),
    ("grade-b", "surface-2", Use::Ui, "a score bar on its track"),
    (
        "grade-ink",
        "grade-b",
        Use::Ui,
        "a grade badge's letter, large and bold",
    ),
    (
        "grade-c",
        "surface",
        Use::Ui,
        "a grade in the bar and the legend",
    ),
    ("grade-c", "surface-2", Use::Ui, "a score bar on its track"),
    (
        "grade-ink",
        "grade-c",
        Use::Ui,
        "a grade badge's letter, large and bold",
    ),
    (
        "grade-d",
        "surface",
        Use::Ui,
        "a grade in the bar and the legend",
    ),
    ("grade-d", "surface-2", Use::Ui, "a score bar on its track"),
    (
        "grade-ink",
        "grade-d",
        Use::Ui,
        "a grade badge's letter, large and bold",
    ),
    (
        "grade-f",
        "surface",
        Use::Ui,
        "a grade in the bar and the legend",
    ),
    ("grade-f", "surface-2", Use::Ui, "a score bar on its track"),
    (
        "grade-ink",
        "grade-f",
        Use::Ui,
        "a grade badge's letter, large and bold",
    ),
    (
        "grade-nodata",
        "surface",
        Use::Ui,
        "a grade in the bar and the legend",
    ),
    (
        "grade-nodata",
        "surface-2",
        Use::Ui,
        "a score bar on its track",
    ),
    (
        "grade-ink",
        "grade-nodata",
        Use::Ui,
        "a grade badge's letter, large and bold",
    ),
    ("mark-critical", "surface-2", Use::Ui, "a bar on its track"),
    ("mark-high", "surface-2", Use::Ui, "a bar on its track"),
    ("mark-medium", "surface-2", Use::Ui, "a bar on its track"),
    ("mark-low", "surface-2", Use::Ui, "a bar on its track"),
    (
        "mark-ok",
        "surface-2",
        Use::Ui,
        "a scanner's run that exited with zero, on its lane",
    ),
    (
        "mark-ok",
        "surface-2",
        Use::Ui,
        "a deadline's bar on its track",
    ),
    (
        "chart-line",
        "surface",
        Use::Ui,
        "a sparkline, the backlog's line",
    ),
    // The accent's hover and soft states, wherever an action sits.
    (
        "accent-hover",
        "surface-2",
        Use::Text,
        "a:hover in a card's list",
    ),
    (
        "accent",
        "bg",
        Use::Ui,
        "the selected segment's edge, a chip's border",
    ),
    (
        "text",
        "accent-soft",
        Use::Text,
        "::selection, a selected row",
    ),
    (
        "text-muted",
        "accent-soft",
        Use::Text,
        "a selected row's second line",
    ),
    // The accent picker's swatches, on its panel and on its hovered or chosen line: each beside its name.
    ("swatch-indigo", "surface", Use::Ui, ".accent-list .swatch"),
    ("swatch-azur", "surface", Use::Ui, ".accent-list .swatch"),
    ("swatch-teal", "surface", Use::Ui, ".accent-list .swatch"),
    ("swatch-violet", "surface", Use::Ui, ".accent-list .swatch"),
    (
        "swatch-graphite",
        "surface",
        Use::Ui,
        ".accent-list .swatch",
    ),
    (
        "swatch-indigo",
        "surface-2",
        Use::Ui,
        "the chosen accent's line",
    ),
    (
        "swatch-azur",
        "surface-2",
        Use::Ui,
        "the chosen accent's line",
    ),
    (
        "swatch-teal",
        "surface-2",
        Use::Ui,
        "the chosen accent's line",
    ),
    (
        "swatch-violet",
        "surface-2",
        Use::Ui,
        "the chosen accent's line",
    ),
    (
        "swatch-graphite",
        "surface-2",
        Use::Ui,
        "the chosen accent's line",
    ),
];

/// Colour tokens measured in no pair, with the reason they owe no ratio.
const DECORATIVE: &[(&str, &str)] = &[(
    "border",
    "separators between rows, panels and cards: the text and the controls carry the structure (1.4.11 asks \
     nothing of a line that is not needed to understand the content)",
)];

/// The colour tokens of the first block opened by `header`: `--name: #rrggbb;`, or `--name: var(--other);` kept
/// as the reference, resolved by [`resolve`].
fn tokens(header: &str) -> BTreeMap<String, String> {
    let start = CSS
        .find(header)
        .unwrap_or_else(|| panic!("no block {header:?} in the stylesheet"));
    let body = &CSS[start + header.len()..];
    let body = &body[..body.find('}').unwrap_or(body.len())];
    body.lines()
        .filter_map(|line| {
            let (name, value) = line.trim().strip_prefix("--")?.split_once(':')?;
            let value = value.trim().strip_suffix(';')?.trim();
            let colour = value.len() == 7 && value.starts_with('#');
            let reference = value.starts_with("var(--") && value.ends_with(')');
            (colour || reference).then(|| (name.to_owned(), value.to_owned()))
        })
        .collect()
}

/// Every `var(--x)` replaced by what `--x` computes, as the browser does on `<html>`; a reference to nothing, or a
/// cycle, fails.
fn resolve(mut theme: BTreeMap<String, String>) -> BTreeMap<String, String> {
    for _ in 0..8 {
        let snapshot = theme.clone();
        for value in theme.values_mut() {
            if let Some(name) = value
                .strip_prefix("var(--")
                .and_then(|v| v.strip_suffix(')'))
            {
                *value = snapshot
                    .get(name)
                    .unwrap_or_else(|| panic!("var(--{name}) names no token"))
                    .clone();
            }
        }
    }
    for (name, value) in &theme {
        assert!(
            value.starts_with('#'),
            "--{name}: {value} never resolves to a colour"
        );
    }
    theme
}

/// The `data-accent` block of `accent`, empty for the default, which `:root` describes.
fn accent_block(accent: Accent) -> BTreeMap<String, String> {
    accent.stored().map_or_else(BTreeMap::new, |name| {
        tokens(&format!(":root[data-accent=\"{name}\"] {{"))
    })
}

/// What `<html>` computes with `accent` and the light theme.
fn light_with(accent: Accent) -> BTreeMap<String, String> {
    let mut theme = tokens(":root {");
    theme.extend(accent_block(accent));
    resolve(theme)
}

/// The light tokens, the accent's, then the pinned dark theme's — what `data-theme="dark"` computes.
fn dark_with(accent: Accent) -> BTreeMap<String, String> {
    let mut theme = tokens(":root {");
    theme.extend(accent_block(accent));
    theme.extend(tokens(":root[data-theme=\"dark\"] {"));
    resolve(theme)
}

fn light() -> BTreeMap<String, String> {
    light_with(Accent::default())
}

fn dark() -> BTreeMap<String, String> {
    dark_with(Accent::default())
}

/// An accent's own sources: measured through the names the theme gives them (`--accent`, …), not by their own.
fn is_accent_source(name: &str) -> bool {
    name.starts_with("accent") && (name.ends_with("-light") || name.ends_with("-dark"))
}

/// WCAG 2.x relative luminance of `#rrggbb`.
fn luminance(hex: &str) -> f64 {
    let channel = |at: usize| {
        let c =
            f64::from(u8::from_str_radix(&hex[at..at + 2], 16).unwrap_or_else(|_| panic!("{hex}")))
                / 255.0;
        if c <= 0.040_45 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    0.0722_f64.mul_add(
        channel(5),
        0.2126_f64.mul_add(channel(1), 0.7152 * channel(3)),
    )
}

fn ratio(a: &str, b: &str) -> f64 {
    let (la, lb) = (luminance(a), luminance(b));
    (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
}

/// Every pair's ratio in one theme, the worst first.
fn measure(
    theme: &BTreeMap<String, String>,
) -> Vec<(f64, &'static str, &'static str, Use, &'static str)> {
    let colour = |name: &str| {
        theme.get(name).unwrap_or_else(|| {
            panic!("--{name} is in a pair but not a colour token of the stylesheet")
        })
    };
    let mut measured: Vec<_> = PAIRS
        .iter()
        .map(|&(fg, bg, use_, at)| (ratio(colour(fg), colour(bg)), fg, bg, use_, at))
        .collect();
    measured.sort_by(|a, b| a.0.total_cmp(&b.0));
    measured
}

fn assert_aa(name: &str, theme: &BTreeMap<String, String>) {
    let measured = measure(theme);
    let failing: Vec<String> = measured
        .iter()
        .filter(|(r, _, _, use_, _)| *r < use_.minimum())
        .map(|(r, fg, bg, use_, at)| {
            format!(
                "--{fg} on --{bg}: {r:.2}:1 < {}:1 ({use_:?}, {at})",
                use_.minimum()
            )
        })
        .collect();
    assert!(
        failing.is_empty(),
        "{name} theme below WCAG AA:\n{}",
        failing.join("\n")
    );
}

#[test]
fn the_light_theme_meets_aa_on_every_pair_with_every_accent() {
    for accent in Accent::ALL {
        assert_aa(&format!("light, {accent:?}"), &light_with(accent));
    }
}

#[test]
fn the_dark_theme_meets_aa_on_every_pair_with_every_accent() {
    for accent in Accent::ALL {
        assert_aa(&format!("dark, {accent:?}"), &dark_with(accent));
    }
}

/// Every accent but the default has its block, and every block replaces the same eight sources — one forgotten
/// would leave that accent's dark theme, say, on indigo's value without any pair noticing.
#[test]
fn every_accent_declares_both_themes_in_full() {
    let sources: Vec<String> = tokens(":root {")
        .into_keys()
        .filter(|name| is_accent_source(name))
        .collect();
    assert_eq!(sources.len(), 8, "{sources:?}");
    for accent in Accent::ALL.into_iter().filter(|a| a.stored().is_some()) {
        let block = accent_block(accent);
        let declared: Vec<String> = block.keys().cloned().collect();
        assert_eq!(declared, sources, "{accent:?}");
        assert!(block.values().all(|v| v.starts_with('#')), "{accent:?}");
    }
    // Each swatch shows its accent's own colour, in each theme.
    for accent in Accent::ALL {
        let name = accent.stored().unwrap_or("indigo");
        for (theme, side) in [(light_with(accent), "light"), (dark_with(accent), "dark")] {
            let (default_light, default_dark) = (light(), dark());
            let swatch = if side == "light" {
                &default_light
            } else {
                &default_dark
            };
            assert_eq!(
                swatch.get(&format!("swatch-{name}")),
                theme.get("accent"),
                "--swatch-{name} is not {name}'s {side} accent"
            );
        }
    }
    // The stylesheet offers no accent the interface does not: a block nothing can select is a colour unmeasured
    // by anything but this test, and one the picker cannot reach.
    let blocks = CSS.matches(":root[data-accent=").count();
    assert_eq!(blocks, Accent::ALL.len() - 1);
}

/// The dark theme is written twice — once for the system's preference, once pinned — and a token changed in one
/// only would be measured here and shipped different there.
#[test]
fn the_dark_theme_is_the_same_whether_the_system_or_the_reader_chose_it() {
    let system = tokens(":root:not([data-theme=\"light\"]) {");
    let pinned = tokens(":root[data-theme=\"dark\"] {");
    assert!(
        !pinned.is_empty(),
        "the pinned dark theme declares no colour"
    );
    assert_eq!(system, pinned);
}

#[test]
fn every_colour_token_is_measured_or_declared_decorative() {
    for theme in [light(), dark()] {
        for name in theme.keys().filter(|name| !is_accent_source(name)) {
            let measured = PAIRS.iter().any(|(fg, bg, _, _)| fg == name || bg == name);
            let decorative = DECORATIVE.iter().any(|(token, _)| token == name);
            assert!(
                measured != decorative,
                "--{name}: {}",
                if measured {
                    "measured in a pair and listed as decorative"
                } else {
                    "in no pair: add the pairs the stylesheet uses it in, or list it as decorative with its reason"
                }
            );
        }
    }
}

/// The formula itself, against WCAG's own bounds and a well-known value.
#[test]
fn the_ratio_is_wcags() {
    assert!((ratio("#000000", "#ffffff") - 21.0).abs() < 1e-9);
    assert!((ratio("#777777", "#777777") - 1.0).abs() < 1e-9);
    // #767676 on white is the classic lightest grey that passes 4.5:1 (4.54:1).
    assert!((ratio("#767676", "#ffffff") - 4.54).abs() < 0.01);
    assert!(ratio("#777777", "#ffffff") < 4.5);
}
