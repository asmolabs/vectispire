//! Copying text through the browser's Clipboard API without assuming a secure context.
//!
//! **`navigator.clipboard` is `undefined` on plain HTTP** (outside loopback), and `web_sys::Navigator::clipboard()`
//! binds an unchecked property read whose `.write_text(…)` throws a `TypeError` in JavaScript and traps WebAssembly.
//! Reading `clipboard` and `writeText` dynamically through `Reflect::get` and awaiting the returned `Promise` lets
//! every copy button report a refusal cleanly instead of crashing the interface.

/// How the last copy through the browser's clipboard went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyOutcome {
    Done,
    Refused,
}

/// Writes `text` to the browser's clipboard — `true` once the browser took it, `false` when the Clipboard API is
/// absent (plain HTTP, host SSR tests) or the browser refused the write.
#[cfg(target_arch = "wasm32")]
pub async fn copy(text: String) -> bool {
    use wasm_bindgen_futures::js_sys::{Array, Function, Promise, Reflect};
    use wasm_bindgen_futures::wasm_bindgen::{JsCast, JsValue};
    let Some(window) = web_sys::window() else {
        return false;
    };
    let Ok(clipboard) = Reflect::get(&window.navigator(), &JsValue::from_str("clipboard")) else {
        return false;
    };
    if clipboard.is_undefined() || clipboard.is_null() {
        return false;
    }
    let Ok(write_text) = Reflect::get(&clipboard, &JsValue::from_str("writeText")) else {
        return false;
    };
    let Ok(func) = write_text.dyn_into::<Function>() else {
        return false;
    };
    let args = Array::of1(&JsValue::from_str(&text));
    let Ok(result) = Reflect::apply(&func, &clipboard, &args) else {
        return false;
    };
    let Ok(promise) = result.dyn_into::<Promise>() else {
        return false;
    };
    wasm_bindgen_futures::JsFuture::from(promise).await.is_ok()
}

#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::unused_async)]
pub async fn copy(_text: String) -> bool {
    false
}
