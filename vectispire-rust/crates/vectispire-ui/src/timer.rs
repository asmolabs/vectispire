//! A wait and the page's visibility, for the screens that read again on their own (a project's report runs).
//!
//! The browser build has no runtime of its own with a clock: a wait is the window's `setTimeout`, resolved as a
//! promise. Outside the browser — the rendering tests, a host build — a wait never ends, so a screen rendered
//! there never reads again behind the test's back.

/// Waits `millis` milliseconds.
#[cfg(target_arch = "wasm32")]
pub async fn sleep(millis: i32) {
    use wasm_bindgen_futures::js_sys::Promise;
    let promise = Promise::new(&mut |resolve, _reject| {
        if let Some(window) = web_sys::window() {
            // Refused only without a window, which `web_sys::window()` already ruled out: a wait that cannot be
            // set ends at once rather than never.
            if window
                .set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, millis)
                .is_err()
            {
                let _ = resolve.call0(&wasm_bindgen_futures::wasm_bindgen::JsValue::NULL);
            }
        }
    });
    let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
}

/// Waits forever: outside the browser nothing reads again on its own.
#[cfg(not(target_arch = "wasm32"))]
pub async fn sleep(_millis: i32) {
    std::future::pending::<()>().await;
}

/// Whether the tab is out of sight (`document.visibilityState`): a screen reading again on its own pauses then,
/// since nobody is looking and the server would answer for nothing.
#[cfg(target_arch = "wasm32")]
#[must_use]
pub fn page_hidden() -> bool {
    web_sys::window()
        .and_then(|window| window.document())
        .is_some_and(|document| document.visibility_state() == web_sys::VisibilityState::Hidden)
}

#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub const fn page_hidden() -> bool {
    false
}
