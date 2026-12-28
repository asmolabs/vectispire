//! The line icons: 24-unit grid, a 1.8 stroke in `currentColor`, so that an icon takes its control's colour —
//! the accent on the active entry, the muted ink elsewhere — and needs no colour of its own to be measured.
//!
//! **Always decorative** (`aria-hidden`): the word beside an icon is what a reader hears, and an icon alone
//! never names a control — a button with only an icon carries its name in `aria-label`. Drawn as SVG elements
//! of the rsx, never as an inline style or a data URL, so the CSP's `style-src 'self'` and `img-src` have
//! nothing to allow.

use dioxus::prelude::*;

/// What an icon shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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
    Sparkle,
    Wrench,
    Trend,
    Award,
    Bug,
    Exempt,
    Checklist,
    Funnel,
    History,
    Flame,
    Rings,
    Globe,
    Path,
    Bell,
    /// A ticket in the tracker: a stub with its notches and its tear line.
    Ticket,
    Branch,
    Container,
    Layers,
    Scan,
    Archive,
    Queue,
    Grid,
    Flag,
    Clipboard,
    Seal,
    Scale,
    Document,
    Gate,
    Copy,
    Ledger,
    Pie,
    Plug,
    Puzzle,
    Certificate,
    Upload,
    Pulse,
    User,
    Users,
    Key,
    Server,
    Lock,
    Link,
    Sidebar,
    /// An open book: the glossary, and the help it heads.
    Book,
    Eye,
    BarChart,
    HelpCircle,
    FileCode,
    Timeline,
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
            Self::Sparkle => &[
                "M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8z",
                "M18.5 15.5l.6 1.9 1.9.6-1.9.6-.6 1.9-.6-1.9-1.9-.6 1.9-.6z",
            ],
            Self::Wrench => {
                &["M15 4a5 5 0 00-4.6 6.9L4 17.3V20h2.7l6.4-6.4A5 5 0 0020 9l-3 1-2-2 1-3z"]
            }
            Self::Trend => &["M3 17l6-6 4 4 8-8", "M15 7h6v6"],
            Self::Award => &[
                "M12 3a6 6 0 110 12 6 6 0 010-12z",
                "M8.5 13.5L7 21l5-3 5 3-1.5-7.5",
            ],
            Self::Bug => &[
                "M8 9h8v5a4 4 0 01-8 0z",
                "M9.5 9V7.5a2.5 2.5 0 015 0V9",
                "M4 12h4M16 12h4M5 19l3-2M19 19l-3-2",
            ],
            Self::Exempt => &["M12 3a9 9 0 110 18 9 9 0 010-18z", "M5.6 5.6l12.8 12.8"],
            Self::Checklist => &[
                "M10 6h10M10 12h10M10 18h10",
                "M3.5 6l1.2 1.2L7 5M3.5 12l1.2 1.2L7 11M3.5 18l1.2 1.2L7 17",
            ],
            Self::Funnel => &["M4 5h16l-6 7v6l-4 2v-8z"],
            Self::History => &["M3.5 12a8.5 8.5 0 102.5-6", "M3 3.5V8h4.5", "M12 8v4l3 2"],
            Self::Flame => &[
                "M12 3c1 4 5 5.5 5 10a5 5 0 01-10 0c0-2.5 1.5-4 2.5-5 .3 1.8 1.2 2.8 2.5 3-.6-3 .5-5.5 0-8z",
            ],
            Self::Rings => &[
                "M12 3a9 9 0 110 18 9 9 0 010-18z",
                "M12 7.5a4.5 4.5 0 110 9 4.5 4.5 0 010-9z",
                "M12 11.2a.8.8 0 110 1.6.8.8 0 010-1.6z",
            ],
            Self::Globe => &[
                "M12 3a9 9 0 110 18 9 9 0 010-18z",
                "M3 12h18",
                "M12 3c2.5 2.5 3.5 5.5 3.5 9s-1 6.5-3.5 9c-2.5-2.5-3.5-5.5-3.5-9s1-6.5 3.5-9z",
            ],
            Self::Path => &[
                "M6 17a2 2 0 110 4 2 2 0 010-4z",
                "M18 3a2 2 0 110 4 2 2 0 010-4z",
                "M8 19h7.5a3.5 3.5 0 000-7h-7a3.5 3.5 0 010-7H16",
            ],
            Self::Bell => &["M6 16v-5a6 6 0 0112 0v5l1.5 2h-15z", "M10 20.5a2 2 0 004 0"],
            Self::Ticket => &[
                "M4 7a1 1 0 011-1h14a1 1 0 011 1v3a2 2 0 000 4v3a1 1 0 01-1 1H5a1 1 0 01-1-1v-3a2 2 0 000-4z",
                "M14 6v2.5M14 10.75v2.5M14 15.5V18",
            ],
            Self::Branch => &[
                "M6 3.5a2 2 0 110 4 2 2 0 010-4z",
                "M6 16.5a2 2 0 110 4 2 2 0 010-4z",
                "M18 5.5a2 2 0 110 4 2 2 0 010-4z",
                "M6 7.5v9",
                "M18 9.5a6 6 0 01-6 6H8",
            ],
            Self::Container => &[
                "M12 3l8 4.5v9L12 21l-8-4.5v-9z",
                "M4 7.5l8 4.5 8-4.5",
                "M12 12v9",
            ],
            Self::Layers => &[
                "M12 3l9 4.5-9 4.5-9-4.5z",
                "M3 12l9 4.5 9-4.5",
                "M3 16.5L12 21l9-4.5",
            ],
            Self::Scan => &[
                "M4 8V5a1 1 0 011-1h3M16 4h3a1 1 0 011 1v3M20 16v3a1 1 0 01-1 1h-3M8 20H5a1 1 0 01-1-1v-3",
                "M7 12h10",
            ],
            Self::Archive => &["M4 8h16v12H4z", "M3 4h18v4H3z", "M10 12h4"],
            Self::Queue => &["M4 6h16M4 12h16M4 18h9", "M17 15.5v5l3.5-2.5z"],
            Self::Grid => &["M4 4h16v16H4z", "M4 10h16M4 15h16M10 4v16"],
            Self::Flag => &["M5 21V4", "M5 4h12l-2.5 4 2.5 4H5"],
            Self::Clipboard => &["M9 3h6v3H9z", "M9 4.5H6V21h12V4.5h-3", "M9 14l2 2 4-4"],
            Self::Seal => &[
                "M12 3l2.5 2 3-.5.5 3 2 2.5-2 2.5-.5 3-3-.5L12 21l-2.5-2-3 .5-.5-3-2-2.5 2-2.5.5-3 3 .5z",
                "M9 12l2 2 4-4",
            ],
            Self::Scale => &[
                "M12 4v16",
                "M8 20h8",
                "M5 7h14",
                "M5 7l-2.5 6a2.5 2.5 0 005 0zM19 7l-2.5 6a2.5 2.5 0 005 0z",
            ],
            Self::Document => &["M7 3h7l5 5v13H7z", "M14 3v5h5", "M10 13h6M10 17h6"],
            Self::Gate => &[
                "M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6z",
                "M9 12l2 2 4-4",
            ],
            Self::Copy => &["M9 9h11v11H9z", "M15 9V4H4v11h5"],
            Self::Ledger => &[
                "M7 3h10a1 1 0 011 1v16a1 1 0 01-1 1H7a1 1 0 01-1-1V4a1 1 0 011-1z",
                "M9 8h6M9 12h6M9 16h4",
            ],
            Self::Pie => &["M12 3v9h9", "M21 12a9 9 0 11-9-9"],
            Self::Plug => &["M9 3v4M15 3v4", "M7 7h10v4a5 5 0 01-10 0z", "M12 16v5"],
            Self::Puzzle => &[
                "M10 4a2 2 0 014 0v2h4v4h-2a2 2 0 000 4h2v4h-4v-2a2 2 0 00-4 0v2H6v-4h2a2 2 0 000-4H6V6h4z",
            ],
            Self::Certificate => &["M4 4h16v11H4z", "M8 8h8M8 11h5", "M15 14v7l2-1.5 2 1.5v-7"],
            Self::Upload => &["M12 16V5M7 10l5-5 5 5M5 20h14"],
            Self::Pulse => &["M3 12h4l3-7 4 14 3-7h4"],
            Self::User => &["M12 4a4 4 0 110 8 4 4 0 010-8z", "M4 21a8 8 0 0116 0"],
            Self::Users => &[
                "M9 5a3.5 3.5 0 110 7 3.5 3.5 0 010-7z",
                "M2.5 20a6.5 6.5 0 0113 0",
                "M16 5.5a3 3 0 010 6",
                "M18 14a5.5 5.5 0 013.5 6",
            ],
            Self::Key => &[
                "M7.5 10.5a4 4 0 110 8 4 4 0 010-8z",
                "M10.5 12L20 3",
                "M16 7l2.5 2.5M18.5 4.5L21 7",
            ],
            Self::Server => &["M4 4h16v6H4zM4 14h16v6H4z", "M7.5 7h.01M7.5 17h.01"],
            Self::Lock => &["M6 11h12v10H6z", "M8.5 11V8a3.5 3.5 0 017 0v3"],
            Self::Link => &[
                "M10 14a4 4 0 005.7 0l3-3a4 4 0 00-5.7-5.7l-1 1",
                "M14 10a4 4 0 00-5.7 0l-3 3a4 4 0 005.7 5.7l1-1",
            ],
            Self::Sidebar => &[
                "M5 4h14a1 1 0 011 1v14a1 1 0 01-1 1H5a1 1 0 01-1-1V5a1 1 0 011-1z",
                "M9 4v16",
                "M15 10l-2 2 2 2",
            ],
            Self::Book => &[
                "M12 6.5C10.5 5 8 4.5 4 4.5v13c4 0 6.5.5 8 2 1.5-1.5 4-2 8-2v-13c-4 0-6.5.5-8 2z",
                "M12 6.5v13",
            ],
            Self::Eye => &[
                "M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z",
                "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z",
            ],
            Self::BarChart => &["M6 20v-6M12 20V6M18 20v-10"],
            Self::HelpCircle => &[
                "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z",
                "M9.5 9.5a2.5 2.5 0 0 1 4.9.7c0 1.6-2.4 2-2.4 3.3M12 17h.01",
            ],
            Self::FileCode => &[
                "M7 3h7l5 5v13a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z",
                "M10 13l-2 2 2 2M14 13l2 2-2 2",
            ],
            Self::Timeline => &["M4 19h16", "M6 15l4-5 4 3 4-6"],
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
