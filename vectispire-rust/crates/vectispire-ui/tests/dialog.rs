//! The shared modal dialog (`pages::Dialog`, `focus`): what a keyboard does inside it, and the markup a screen
//! reader and the trap rely on. The focus itself moves only in a browser — the wasm build, checked in headless
//! Chromium (ARCHITECTURE.md, interface row); here the decision ([`wrap`]) and the rendered dialog are held.

use dioxus::prelude::*;
use vectispire_ui::focus::{FOCUSABLE, Wrap, wrap};
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::Confirm;

#[test]
fn tab_on_the_last_element_goes_round_to_the_first() {
    assert_eq!(wrap(Some(2), 3, false), Wrap::To(0));
}

#[test]
fn shift_tab_on_the_first_element_goes_round_to_the_last() {
    assert_eq!(wrap(Some(0), 3, true), Wrap::To(2));
}

#[test]
fn between_the_ends_the_browser_moves_the_focus() {
    assert_eq!(wrap(Some(0), 3, false), Wrap::Browser);
    assert_eq!(wrap(Some(1), 3, false), Wrap::Browser);
    assert_eq!(wrap(Some(1), 3, true), Wrap::Browser);
    assert_eq!(wrap(Some(2), 3, true), Wrap::Browser);
}

/// The focus on the dialog's frame (where it opens), or on the backdrop a click focused: Tab enters at the
/// first element, Shift+Tab at the last — never onto the page behind, which is what the browser would do from
/// the frame on Shift+Tab.
#[test]
fn from_the_frame_or_the_backdrop_tab_comes_back_in() {
    assert_eq!(wrap(None, 3, false), Wrap::To(0));
    assert_eq!(wrap(None, 3, true), Wrap::To(2));
}

#[test]
fn a_single_element_keeps_the_focus_both_ways() {
    assert_eq!(wrap(Some(0), 1, false), Wrap::To(0));
    assert_eq!(wrap(Some(0), 1, true), Wrap::To(0));
}

#[test]
fn a_dialog_with_nothing_focusable_holds_the_focus_on_itself() {
    assert_eq!(wrap(None, 0, false), Wrap::Hold);
    assert_eq!(wrap(None, 0, true), Wrap::Hold);
}

/// A list read while it shrank (a button removed as the key was pressed) leaves an index past the end: the focus
/// goes back in, never on to whatever the browser finds after the dialog.
#[test]
fn an_index_past_the_end_comes_back_in() {
    assert_eq!(wrap(Some(5), 3, false), Wrap::To(0));
    assert_eq!(wrap(Some(5), 3, true), Wrap::To(2));
}

#[test]
fn the_focusable_selector_leaves_out_what_tab_skips() {
    for skipped in [
        "button:not([disabled])",
        "[tabindex]:not([tabindex=\"-1\"])",
        "input:not([disabled]):not([type=\"hidden\"])",
    ] {
        assert!(FOCUSABLE.contains(skipped), "{skipped}");
    }
    // A link without a target is not in the focus order.
    assert!(FOCUSABLE.contains("a[href]") && !FOCUSABLE.split(", ").any(|s| s.trim() == "a"));
}

#[expect(non_snake_case)]
fn Asked() -> Element {
    rsx! {
        Confirm {
            lang: Lang::En,
            question: "Delete the key?".to_owned(),
            consequence: "Its pipelines stop.".to_owned(),
            action: "Delete".to_owned(),
            on_confirm: |()| {},
            on_cancel: |()| {},
        }
    }
}

fn rendered() -> String {
    let mut dom = VirtualDom::new(Asked);
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn the_dialog_is_a_labelled_modal_its_frame_and_backdrop_able_to_hold_the_focus() {
    let html = rendered();
    // The backdrop takes the focus a click beside the question gives, so its keys still reach the trap.
    assert!(
        html.contains(r#"<div class="dialog-backdrop" tabindex="-1""#),
        "{html}"
    );
    for attribute in [
        r#"role="alertdialog""#,
        r#"aria-modal="true""#,
        r#"aria-label="Delete the key?""#,
    ] {
        assert!(html.contains(attribute), "{attribute} missing: {html}");
    }
    let frame = html.find("<aside").expect("the dialog's frame");
    let tag = &html[frame
        ..html[frame..]
            .find('>')
            .map_or(html.len(), |end| frame + end)];
    assert!(tag.contains(r#"tabindex="-1""#), "{tag}");
    // Both answers are buttons inside the dialog, so the trap has something to go round.
    let inside = &html[frame..];
    assert_eq!(inside.matches("<button").count(), 2, "{inside}");
}

/// The CSP's `style-src` is `'self'`: a style written inline would be refused by the browser.
#[test]
fn the_dialog_writes_no_inline_style() {
    let html = rendered();
    assert!(!html.contains("style="), "{html}");
}
