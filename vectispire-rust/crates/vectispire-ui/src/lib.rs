//! Vectispire's interface, in Dioxus 0.7 — the Angular screens, one for one.
//!
//! The wire types are `vectispire_contracts::api`'s, the very structs the server serialises: a
//! renamed field fails this crate's build instead of a screen in production. Role capabilities
//! are `vectispire_contracts::role::Role`'s methods, never a list of names compared here.

pub mod api;
pub mod app;
pub mod charts;
pub mod clipboard;
pub mod download;
pub mod focus;
pub mod i18n;
pub mod icons;
pub mod menu;
pub mod page;
pub mod pages;
pub mod qr;
pub mod row_menus;
pub mod session;
pub mod shortcuts;
pub mod theme;
pub mod timer;

pub use app::App;
