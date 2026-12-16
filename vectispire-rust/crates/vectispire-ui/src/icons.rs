//! The line icons: 24-unit grid, a 1.8 stroke in `currentColor`, so that an icon takes its control's colour —
//! the accent on the active entry, the muted ink elsewhere — and needs no colour of its own to be measured.
//!
//! **Always decorative** (`aria-hidden`): the word beside an icon is what a reader hears, and an icon alone
//! never names a control — a button with only an icon carries its name in `aria-label`. Drawn as SVG elements
//! of the rsx, never as an inline style or a data URL, so the CSP's `style-src 'self'` and `img-src` have
//! nothing to allow.

use dioxus::prelude::*;

/// What an icon shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Glyph {
    Dashboard,
    Shield,
    Findings,
    Estate,
    Compliance,
    Configuration,
    Administration,
    Search,
    Download,
    Sun,
    Moon,
    Monitor,
    Chevron,
    Check,
}

impl Glyph {
    /// The paths, `(d, round caps and joins)`: the shapes of the visual system's sheet.
    const fn paths(self) -> &'static [&'static str] {
        match self {
            Self::Dashboard => &[
                "M4.5 3h4a1.5 1.5 0 011.5 1.5v6A1.5 1.5 0 018.5 12h-4A1.5 1.5 0 013 10.5v-6A1.5 1.5 0 014.5 3z",
                "M15.5 3h4A1.5 1.5 0 0121 4.5v2A1.5 1.5 0 0119.5 8h-4A1.5 1.5 0 0114 6.5v-2A1.5 1.5 0 0115.5 3z",
                "M15.5 12h4a1.5 1.5 0 011.5 1.5v6a1.5 1.5 0 01-1.5 1.5h-4a1.5 1.5 0 01-1.5-1.5v-6a1.5 1.5 0 011.5-1.5z",
                "M4.5 16h4a1.5 1.5 0 011.5 1.5v2A1.5 1.5 0 018.5 21h-4A1.5 1.5 0 013 19.5v-2A1.5 1.5 0 014.5 16z",
            ],
            Self::Shield => &["M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6z"],
            Self::Findings => &["M12 4l9 16H3z", "M12 10v4M12 17v.5"],
            Self::Estate => &["M12 3l9 5-9 5-9-5z", "M3 13l9 5 9-5"],
            Self::Compliance => &[
                "M7 4h10a3 3 0 013 3v10a3 3 0 01-3 3H7a3 3 0 01-3-3V7a3 3 0 013-3z",
                "M8.5 12l2.5 2.5 4.5-5",
            ],
            Self::Configuration => &["M4 7h10M18 7h2M4 17h4M12 17h8", "M16 5v4M10 15v4"],
            Self::Administration => &[
                "M12 9a3 3 0 110 6 3 3 0 010-6z",
                "M12 3v3M12 18v3M3 12h3M18 12h3M5.6 5.6l2.1 2.1M16.3 16.3l2.1 2.1M5.6 18.4l2.1-2.1M16.3 7.7l2.1-2.1",
            ],
            Self::Search => &["M11 4a7 7 0 110 14 7 7 0 010-14z", "M20 20l-3.5-3.5"],
            Self::Download => &["M12 4v11M7 10l5 5 5-5M5 20h14"],
            Self::Sun => &[
                "M12 8a4 4 0 110 8 4 4 0 010-8z",
                "M12 2v2M12 20v2M2 12h2M20 12h2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4",
            ],
            Self::Moon => &["M20 14.5A8 8 0 019.5 4 8 8 0 1020 14.5z"],
            Self::Monitor => &[
                "M5 4h14a2 2 0 012 2v8a2 2 0 01-2 2H5a2 2 0 01-2-2V6a2 2 0 012-2z",
                "M8 20h8M12 16v4",
            ],
            Self::Chevron => &["M9 6l6 6-6 6"],
            Self::Check => &["M5 12l5 5 9-10"],
        }
    }
}

/// A line icon at the size its class gives it (`.icon`: 1.125rem by default), hidden from assistive technology.
#[component]
pub fn Icon(glyph: Glyph, #[props(default)] class: Option<&'static str>) -> Element {
    let class = class.map_or_else(|| "icon".to_owned(), |more| format!("icon {more}"));
    rsx! {
        svg { class, view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.8",
            stroke_linecap: "round", stroke_linejoin: "round", "aria-hidden": "true", "focusable": "false",
            for d in glyph.paths() {
                path { d: *d }
            }
        }
    }
}

/// Vectispire's geometric vector emblem: a crisp faceted shield around an active prism V, animated by CSS on
/// arrival (respecting `prefers-reduced-motion`) and kept strictly decorative (`aria-hidden`).
#[component]
pub fn BrandMark(#[props(default)] class: Option<&'static str>) -> Element {
    let class = class.map_or_else(
        || "brand-svg".to_owned(),
        |more| format!("brand-svg {more}"),
    );
    rsx! {
        svg { class, view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.9",
            stroke_linecap: "round", stroke_linejoin: "round", "aria-hidden": "true", "focusable": "false",
            path { class: "brand-shield draw", "pathLength": "1",
                d: "M12 2.4L19.8 5.6V11.8C19.8 16.5 16.4 20.3 12 21.6C7.6 20.3 4.2 16.5 4.2 11.8V5.6L12 2.4Z" }
            path { class: "brand-v draw", "pathLength": "1",
                d: "M8.3 8.8L12 15.8L15.7 8.8" }
            circle { class: "brand-node fade", cx: "12", cy: "10.6", r: "1.15" }
        }
    }
}
