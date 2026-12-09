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
//! No pair takes the large-text allowance (3:1 for 24px, or 18.66px bold): every text pair is held at 4.5:1, so
//! a token chosen for a heading stays readable when it is used for a sentence.

use std::collections::BTreeMap;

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
];

/// Colour tokens measured in no pair, with the reason they owe no ratio.
const DECORATIVE: &[(&str, &str)] = &[(
    "border",
    "separators between rows, panels and cards: the text and the controls carry the structure (1.4.11 asks \
     nothing of a line that is not needed to understand the content)",
)];

/// The colour tokens (`--name: #rrggbb;`) of the first block opened by `header`.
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
            (value.len() == 7 && value.starts_with('#'))
                .then(|| (name.to_owned(), value.to_owned()))
        })
        .collect()
}

fn light() -> BTreeMap<String, String> {
    tokens(":root {")
}

/// The light tokens with the pinned dark theme's laid over them — what `data-theme="dark"` computes.
fn dark() -> BTreeMap<String, String> {
    let mut theme = light();
    theme.extend(tokens(":root[data-theme=\"dark\"] {"));
    theme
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
fn the_light_theme_meets_aa_on_every_pair() {
    assert_aa("light", &light());
}

#[test]
fn the_dark_theme_meets_aa_on_every_pair() {
    assert_aa("dark", &dark());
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
        for name in theme.keys() {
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
