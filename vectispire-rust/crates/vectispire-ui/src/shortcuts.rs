//! The page's keyboard shortcuts, heard on the document: a handler on the shell's own element hears only the keys
//! pressed while the focus is inside it, and after a click on the page's background the focus is on `<body>` —
//! `[` then folded nothing.
//!
//! `[` presses the menu's fold button, so that the button stays the one place the state changes and its
//! `aria-pressed` cannot disagree with the menu. Never while a field is typed in, never with Control or Command.

#[cfg(target_arch = "wasm32")]
mod browser {
    use std::cell::Cell;
    use web_sys::wasm_bindgen::JsCast;
    use web_sys::wasm_bindgen::closure::Closure;
    use web_sys::{HtmlElement, KeyboardEvent};

    thread_local! {
        /// Installed once for the page's life: a second listener would fold the menu back at once.
        static INSTALLED: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn install() {
        if INSTALLED.with(Cell::get) {
            return;
        }
        let Some(document) = web_sys::window().and_then(|w| w.document()) else {
            return;
        };
        let listener = Closure::<dyn FnMut(KeyboardEvent)>::new(move |event: KeyboardEvent| {
            // Option is not refused: on a French Mac keyboard `[` is typed with Option and Shift, and `key` already
            // says which character came out.
            if event.key() != "["
                || event.ctrl_key()
                || event.meta_key()
                || event.default_prevented()
                || crate::theme::typing()
            {
                return;
            }
            if let Some(button) = web_sys::window()
                .and_then(|w| w.document())
                .and_then(|d| d.query_selector(".menu-fold").ok().flatten())
                .and_then(|e| e.dyn_into::<HtmlElement>().ok())
            {
                button.click();
            }
        });
        if document
            .add_event_listener_with_callback("keydown", listener.as_ref().unchecked_ref())
            .is_ok()
        {
            // Lives as long as the page: leaked once, as the guard above allows.
            listener.forget();
            INSTALLED.with(|i| i.set(true));
        }
    }
}

/// Listens for the page's shortcuts — in the browser; elsewhere (the tests' SSR) nothing to hear.
pub fn install() {
    #[cfg(target_arch = "wasm32")]
    browser::install();
}
