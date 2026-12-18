//! A row's "⋯" menu closes once one of its gestures is chosen.
//!
//! The menus are `<details>`: the browser opens and closes them on their summary only. A gesture chosen in the
//! list left the menu open over whatever it had opened — a dialog, a panel, the next row — and every screen has
//! such menus, so the closing is one listener on the document rather than a handler repeated on each item.

#[cfg(target_arch = "wasm32")]
mod browser {
    use std::cell::Cell;
    use web_sys::wasm_bindgen::JsCast;
    use web_sys::wasm_bindgen::closure::Closure;
    use web_sys::{Element, Event};

    thread_local! {
        /// Installed once for the page's life: a second listener would close nothing more.
        static INSTALLED: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn close_on_choice() {
        if INSTALLED.with(Cell::get) {
            return;
        }
        let Some(document) = web_sys::window().and_then(|w| w.document()) else {
            return;
        };
        let listener = Closure::<dyn FnMut(Event)>::new(move |event: Event| {
            let Some(target) = event.target().and_then(|t| t.dyn_into::<Element>().ok()) else {
                return;
            };
            // An item of a menu — a button or a link of its list, never the summary that toggles it. A download's
            // button is not one: the file's "save" link appears under it, in the menu, once the file is read.
            if let Ok(Some(item)) = target.closest(".menu-list .menu-item")
                && let Ok(Some(menu)) = item.closest("details[open]")
            {
                // The item held the focus; closed, the menu hides it and the browser drops the focus to <body> —
                // before the dialog the gesture opens records what to give it back to. Moved to the summary first,
                // the focus has somewhere to come back to.
                let focused = web_sys::window()
                    .and_then(|w| w.document())
                    .and_then(|d| d.active_element())
                    .is_some_and(|active| item.contains(Some(&active)));
                if focused
                    && let Ok(Some(summary)) = menu.query_selector(":scope > summary")
                    && let Ok(summary) = summary.dyn_into::<web_sys::HtmlElement>()
                {
                    let _ = summary.focus();
                }
                let _ = menu.remove_attribute("open");
            }
        });
        if document
            .add_event_listener_with_callback("click", listener.as_ref().unchecked_ref())
            .is_ok()
        {
            // The listener lives as long as the page: leaked once, deliberately, as the guard above allows.
            listener.forget();
            INSTALLED.with(|i| i.set(true));
        }
    }
}

/// Closes a `⋯` menu when one of its items is chosen — in the browser; elsewhere (the tests' SSR) nothing to do.
pub fn close_on_choice() {
    #[cfg(target_arch = "wasm32")]
    browser::close_on_choice();
}
