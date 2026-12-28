//! A modal dialog's keyboard focus (the WAI-ARIA dialog pattern): Tab and Shift+Tab go round inside it while it is
//! open, and when it closes the focus goes back to what opened it.
//!
//! Without this the dialog took the focus as it opened and then let Tab walk out of it, onto the page behind —
//! dimmed, under the backdrop, out of reach of the pointer and of sight, yet still reachable by the keyboard,
//! so a reader could act on the page while a question waited over it. And when the dialog closed the focus
//! fell to `<body>`: the next Tab started again from the top of the page.
//!
//! The decision is [`wrap`], a pure function the tests hold; the browser's side (`Trap`) reads the dialog's
//! focusable elements and moves the focus through `web_sys` — no script is inlined, nothing is styled inline.

/// What a Tab inside the dialog does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wrap {
    /// The browser moves the focus to the next element, which is still inside the dialog.
    Browser,
    /// The focus goes to the dialog's focusable element at this index.
    To(usize),
    /// Nothing inside can take the focus: it stays on the dialog itself.
    Hold,
}

/// Where Tab (or Shift+Tab, `backward`) goes in a dialog of `count` focusable elements, the focus on the one at
/// `at` — `None` when it is on none of them: on the dialog's own frame, on the backdrop a click focused, or
/// somewhere it should not be. At either end it goes round; from outside the list it comes back in.
#[must_use]
pub const fn wrap(at: Option<usize>, count: usize, backward: bool) -> Wrap {
    if count == 0 {
        return Wrap::Hold;
    }
    let last = count - 1;
    match (at, backward) {
        (None, false) => Wrap::To(0),
        (None, true) => Wrap::To(last),
        (Some(i), false) if i >= last => Wrap::To(0),
        (Some(0), true) => Wrap::To(last),
        // An index past the end is a list read while it changed: back in at the far end.
        (Some(i), true) if i > last => Wrap::To(last),
        (Some(_), _) => Wrap::Browser,
    }
}

/// What a keyboard reaches inside the dialog, in the order Tab visits them — the elements a browser puts in the
/// sequential focus order by default, less those disabled or taken out of it.
pub const FOCUSABLE: &str = "a[href], area[href], button:not([disabled]), \
     input:not([disabled]):not([type=\"hidden\"]), select:not([disabled]), textarea:not([disabled]), \
     summary, iframe, [contenteditable=\"true\"], [tabindex]:not([tabindex=\"-1\"])";

#[cfg(target_arch = "wasm32")]
mod browser {
    use super::{FOCUSABLE, Wrap, wrap};
    use std::cell::RefCell;
    use std::rc::Rc;
    use web_sys::wasm_bindgen::JsCast;
    use web_sys::wasm_bindgen::closure::Closure;
    use web_sys::{Element, HtmlElement, MutationObserver, MutationObserverInit};

    /// One dialog's focus: the element that had it when the dialog opened, and the dialog once mounted.
    #[derive(Clone, Debug)]
    pub struct Trap {
        opener: Option<HtmlElement>,
        dialog: Rc<RefCell<Option<Element>>>,
    }

    fn document() -> Option<web_sys::Document> {
        web_sys::window().and_then(|w| w.document())
    }

    impl Trap {
        /// Called as the dialog renders for the first time — before it takes the focus, so the focus is still on
        /// the control that opened it.
        #[must_use]
        pub fn opened() -> Self {
            // A new question: the last one's opener no longer matters.
            stop_watching();
            let opener = document()
                .and_then(|d| d.active_element())
                .and_then(|e| e.dyn_into::<HtmlElement>().ok());
            Self {
                opener,
                dialog: Rc::new(RefCell::new(None)),
            }
        }

        /// The dialog's frame, once in the page.
        pub fn mounted(&self, data: &dioxus::prelude::MountedData) {
            *self.dialog.borrow_mut() = data.downcast::<Element>().cloned();
        }

        /// Decides a Tab, and moves the focus when the browser should not. Returns whether the key's default must
        /// be prevented.
        #[must_use]
        pub fn tab(&self, backward: bool) -> bool {
            let Some(dialog) = self.dialog.borrow().clone() else {
                return false;
            };
            let focusable: Vec<HtmlElement> = dialog
                .query_selector_all(FOCUSABLE)
                .map(|list| {
                    (0..list.length())
                        .filter_map(|i| list.item(i))
                        .filter_map(|node| node.dyn_into::<HtmlElement>().ok())
                        // Rendered: an element under `display: none` (a closed `details`, a hidden panel) is in the
                        // list but cannot take the focus, and the wrap would stop on it.
                        .filter(|e| e.get_client_rects().length() > 0)
                        .collect()
                })
                .unwrap_or_default();
            let active = document().and_then(|d| d.active_element());
            let at = active
                .as_ref()
                .and_then(|a| focusable.iter().position(|e| e.is_same_node(Some(a))));
            match wrap(at, focusable.len(), backward) {
                Wrap::Browser => false,
                Wrap::To(i) => {
                    if let Some(target) = focusable.get(i) {
                        let _ = target.focus();
                    }
                    true
                }
                Wrap::Hold => {
                    if let Ok(frame) = dialog.dyn_into::<HtmlElement>() {
                        let _ = frame.focus();
                    }
                    true
                }
            }
        }

        /// The dialog is gone: the focus goes back to what opened it — or, if that left the page with the
        /// question, to the main content, rather than to `<body>`.
        ///
        /// **The opener may leave after the dialog**: a confirmed deletion closes the question first and removes
        /// the row — and the button that asked — only when the server has answered. Given back to a button about
        /// to vanish, the focus would fall to `<body>` a moment later (seen in Chromium), so the opener is
        /// watched until it leaves.
        ///
        /// **The opener may be hidden**: a gesture chosen in a row's `⋯` menu closes the menu (`row_menus`), and
        /// the item that asked is then under a closed `details`, where it cannot take the focus — which fell to
        /// `<body>`. The focus goes to the menu's summary, the control the reader used to reach the gesture.
        pub fn closed(&self) {
            match self.opener.clone().filter(|o| o.is_connected()) {
                Some(opener) => {
                    // Asked of the menu, not of the layout: Chromium lays out a closed `details`' content (hidden
                    // by `content-visibility`), so the item still has boxes and yet cannot take the focus.
                    let closed_menu = opener.closest("details:not([open])").ok().flatten();
                    let target = match closed_menu {
                        None => opener,
                        Some(menu) => menu
                            .query_selector(":scope > summary")
                            .ok()
                            .flatten()
                            .and_then(|summary| summary.dyn_into::<HtmlElement>().ok())
                            .unwrap_or(opener),
                    };
                    let _ = target.focus();
                    watch(target);
                }
                None => focus_content(),
            }
        }
    }

    fn focus_content() {
        if let Some(main) = document()
            .and_then(|d| d.get_element_by_id("content"))
            .and_then(|e| e.dyn_into::<HtmlElement>().ok())
        {
            let _ = main.focus();
        }
    }

    /// An observer of the page and the callback it calls, which must live as long as it observes.
    type Watch = (MutationObserver, Closure<dyn FnMut()>);

    thread_local! {
        /// The one opener watched — the last dialog's; a new dialog replaces it. Held here, not leaked, so that a
        /// page opening a hundred dialogs keeps one observer and one closure.
        static WATCH: RefCell<Option<Watch>> = const { RefCell::new(None) };
    }

    fn stop_watching() {
        if let Some((observer, _)) = WATCH.with(|w| w.borrow_mut().take()) {
            observer.disconnect();
        }
    }

    /// Once `opener` leaves the page, the focus it held — fallen to `<body>` — goes to the main content. Focus the
    /// reader moved elsewhere in the meantime is left where it is.
    fn watch(opener: HtmlElement) {
        stop_watching();
        let Some(body) = document().and_then(|d| d.body()) else {
            return;
        };
        let callback = Closure::<dyn FnMut()>::new(move || {
            if opener.is_connected() {
                return;
            }
            // Disconnected, not dropped: this closure is the one running.
            WATCH.with(|w| {
                if let Some((observer, _)) = w.borrow().as_ref() {
                    observer.disconnect();
                }
            });
            let fallen = document().is_none_or(|d| {
                d.active_element()
                    .is_none_or(|a| d.body().is_some_and(|b| b.is_same_node(Some(&a))))
            });
            if fallen {
                focus_content();
            }
        });
        let Ok(observer) = MutationObserver::new(callback.as_ref().unchecked_ref()) else {
            return;
        };
        let init = MutationObserverInit::new();
        init.set_child_list(true);
        init.set_subtree(true);
        if observer.observe_with_options(&body, &init).is_ok() {
            WATCH.with(|w| *w.borrow_mut() = Some((observer, callback)));
        }
    }
}

#[cfg(target_arch = "wasm32")]
pub use browser::Trap;

/// Outside a browser (the tests' SSR) there is no focus to keep: every step is a no-op.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug, Default)]
pub struct Trap;

#[cfg(not(target_arch = "wasm32"))]
impl Trap {
    #[must_use]
    pub const fn opened() -> Self {
        Self
    }

    pub const fn mounted(&self, _data: &dioxus::prelude::MountedData) {}

    #[must_use]
    pub const fn tab(&self, _backward: bool) -> bool {
        false
    }

    pub const fn closed(&self) {}
}
