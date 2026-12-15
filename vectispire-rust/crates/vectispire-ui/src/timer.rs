//! A wait and the page's visibility, for the screens that read again on their own (a project's report runs).
//!
//! The browser build has no runtime of its own with a clock: a wait is the window's `setTimeout`, resolved as a
//! promise. Outside the browser — the rendering tests, a host build — a wait never ends, so a screen rendered
//! there never reads again behind the test's back.

#[cfg(target_arch = "wasm32")]
struct TimeoutGuard(Option<(web_sys::Window, i32)>);

#[cfg(target_arch = "wasm32")]
impl Drop for TimeoutGuard {
    fn drop(&mut self) {
        if let Some((window, handle)) = self.0.take() {
            window.clear_timeout_with_handle(handle);
        }
    }
}

/// Waits `millis` milliseconds, clearing the browser timer if the future is dropped before it fires.
#[cfg(target_arch = "wasm32")]
pub async fn sleep(millis: i32) {
    use wasm_bindgen_futures::js_sys::Promise;
    let mut guard = TimeoutGuard(None);
    let promise = Promise::new(&mut |resolve, _reject| match web_sys::window() {
        Some(window) => {
            match window.set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, millis) {
                Ok(handle) => guard.0 = Some((window, handle)),
                Err(_) => {
                    let _ = resolve.call0(&wasm_bindgen_futures::wasm_bindgen::JsValue::NULL);
                }
            }
        }
        None => {
            let _ = resolve.call0(&wasm_bindgen_futures::wasm_bindgen::JsValue::NULL);
        }
    });
    let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
    guard.0 = None;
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
