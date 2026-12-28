//! What a screen reads from the server, shown one way everywhere: loading, then the answer — or the failure,
//! said, with a way to try again.
//!
//! **A failed load is never an empty list** — the interface's form of decision 0007, "absent is not empty".
//! Before this module each screen matched the three states by hand, some seventy times, and several folded the
//! failure into the default: the licence conflicts read "none" when the server could not be reached, the
//! checklist's contacts and versions disappeared without a word. A screen now hands its resource to
//! [`Loaded`], which has no arm that turns a failure into data; `tests/loads.rs` keeps the pages from matching
//! on a resource's states again.

use super::failure_text;
use crate::api::{Api, ApiFailure, Refused};
use crate::i18n::Lang;
use crate::i18n::shell::Words;
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;
use std::future::Future;

/// A read from the server, as a screen holds it: `None` while it runs.
pub type Load<T, E = ApiFailure> = Resource<Result<T, E>>;

/// A read with the client and the session's token, run again when a signal the closure reads changes.
///
/// The token is peeked, not tracked: a screen lives under one session — a new sign-in mounts it again — and
/// a session that ends unmounts it (`Api`'s `exchange`), so there is no later token to follow. A read run as it
/// unmounts is handed [`Bearer::SignedOut`], which `Api` refuses without sending anything.
pub fn use_api<T, E, F>(mut fetch: impl FnMut(Api, Bearer) -> F + 'static) -> Load<T, E>
where
    T: 'static,
    E: 'static,
    F: Future<Output = Result<T, E>> + 'static,
{
    let session = use_session();
    let api = use_context::<Api>();
    use_resource(move || {
        let token = Bearer::of(&session.peek());
        fetch(api.clone(), token)
    })
}

/// A read made only once something is chosen — a target, a revision, a line: `Some(None)` while nothing is.
pub type Asked<T, E = ApiFailure> = Resource<Option<Result<T, E>>>;

/// [`use_api`] for a read that waits for a choice: `fetch` answers `None` while there is nothing to ask.
pub fn use_api_when<T, E, F>(
    mut fetch: impl FnMut(Api, Bearer) -> Option<F> + 'static,
) -> Asked<T, E>
where
    T: 'static,
    E: 'static,
    F: Future<Output = Result<T, E>> + 'static,
{
    let session = use_session();
    let api = use_context::<Api>();
    use_resource(move || {
        let token = Bearer::of(&session.peek());
        let asked = fetch(api.clone(), token);
        async move {
            match asked {
                Some(read) => Some(read.await),
                None => None,
            }
        }
    })
}

/// A failure a screen can say: the client's, or a checklist's refusal with its members.
pub trait Failure {
    fn failure(&self) -> &ApiFailure;
}

impl Failure for ApiFailure {
    fn failure(&self) -> &ApiFailure {
        self
    }
}

impl Failure for Box<Refused> {
    fn failure(&self) -> &ApiFailure {
        &self.failure
    }
}

/// What was loaded, for what is derived from it — a flag, a name, a default — never for what is shown as the
/// answer: `None` until it is loaded, and when it failed.
pub trait LoadedValue<T> {
    fn loaded(&self) -> Option<T>;
}

impl<T: Clone + 'static, E: 'static> LoadedValue<T> for Load<T, E> {
    fn loaded(&self) -> Option<T> {
        self.read().as_ref().and_then(|r| r.as_ref().ok()).cloned()
    }
}

impl<T: Clone + 'static, E: 'static> LoadedValue<T> for Asked<T, E> {
    fn loaded(&self) -> Option<T> {
        self.read()
            .as_ref()
            .and_then(Option::as_ref)
            .and_then(|r| r.as_ref().ok())
            .cloned()
    }
}

/// Where a [`Loaded`] reads its state.
enum Source<T: 'static, E: 'static> {
    Always(Load<T, E>),
    Asked(Asked<T, E>),
}

// By hand: a derive would ask `T: Copy`, and what is copied is the handle, never the value.
impl<T: 'static, E: 'static> Clone for Source<T, E> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: 'static, E: 'static> Copy for Source<T, E> {}

impl<T: 'static, E: 'static> Source<T, E> {
    fn restart(self) {
        match self {
            Self::Always(mut load) => load.restart(),
            Self::Asked(mut asked) => asked.restart(),
        }
    }
}

type Worded<'a, E> = Box<dyn Fn(&E) -> String + 'a>;
type Refusal<'a, E> = Box<dyn Fn(&E) -> Option<Element> + 'a>;

/// A load shown: [`Loaded::of`], the options, then [`Loaded::show`] with what the answer renders.
#[expect(missing_debug_implementations)] // holds closures and an element; built and spent in one render
pub struct Loaded<'a, T: 'static, E: 'static> {
    lang: Lang,
    source: Source<T, E>,
    lead: Option<&'a str>,
    worded: Option<Worded<'a, E>>,
    refusal: Option<Refusal<'a, E>>,
    pending: Option<Element>,
    unasked: Option<Element>,
}

impl<'a, T: 'static, E: Failure + 'static> Loaded<'a, T, E> {
    #[must_use]
    pub fn of(lang: Lang, load: Load<T, E>) -> Self {
        Self::from(lang, Source::Always(load))
    }

    /// A read that waits for a choice: nothing is shown while nothing is chosen.
    #[must_use]
    pub fn asked(lang: Lang, asked: Asked<T, E>) -> Self {
        Self::from(lang, Source::Asked(asked))
    }

    const fn from(lang: Lang, source: Source<T, E>) -> Self {
        Self {
            lang,
            source,
            lead: None,
            worded: None,
            refusal: None,
            pending: None,
            unasked: None,
        }
    }

    /// The sentence before the failure's own: what could not be loaded.
    #[must_use]
    pub const fn lead(mut self, lead: &'a str) -> Self {
        self.lead = Some(lead);
        self
    }

    /// The failure in the screen's own words, instead of the problem's.
    #[must_use]
    pub fn worded(mut self, words: impl Fn(&E) -> String + 'a) -> Self {
        self.worded = Some(Box::new(words));
        self
    }

    /// A refusal that is an answer — a `404` meaning "none yet" —, shown as such. `None`: a failure after all.
    #[must_use]
    pub fn refusal(mut self, answer: impl Fn(&E) -> Option<Element> + 'a) -> Self {
        self.refusal = Some(Box::new(answer));
        self
    }

    /// What is shown while it loads, instead of "Loading…".
    #[must_use]
    pub fn pending(mut self, shown: Element) -> Self {
        self.pending = Some(shown);
        self
    }

    /// What is shown while an [`Asked`] read has nothing to ask, instead of nothing.
    #[must_use]
    pub fn unasked(mut self, shown: Element) -> Self {
        self.unasked = Some(shown);
        self
    }

    /// The answer rendered by `then`; the wait and the failure rendered here.
    pub fn show(self, then: impl FnOnce(&T) -> Element) -> Element {
        match self.source {
            Source::Always(load) => {
                let state = load.read();
                self.state(state.as_ref(), then)
            }
            Source::Asked(asked) => {
                let state = asked.read();
                match state.as_ref() {
                    Some(None) => self.unasked.unwrap_or_else(|| rsx! {}),
                    Some(Some(answer)) => self.state(Some(answer), then),
                    None => self.state(None, then),
                }
            }
        }
    }

    fn state(self, state: Option<&Result<T, E>>, then: impl FnOnce(&T) -> Element) -> Element {
        let Self {
            lang,
            source,
            lead,
            worded,
            refusal,
            pending,
            unasked: _,
        } = self;
        match state {
            None => pending.unwrap_or_else(|| rsx! { Pending { lang } }),
            Some(Ok(value)) => then(value),
            Some(Err(error)) => {
                if let Some(shown) = refusal.and_then(|answer| answer(error)) {
                    return shown;
                }
                let said = worded
                    .map_or_else(|| failure_text(lang, error.failure()), |words| words(error));
                let message = lead.map_or_else(|| said.clone(), |lead| format!("{lead} {said}"));
                rsx! { LoadFailed { lang, message, on_retry: move |()| source.restart() } }
            }
        }
    }
}

/// The wait. A pure component.
#[component]
pub fn Pending(lang: Lang) -> Element {
    rsx! {
        p { class: "loading", role: "status",
            svg { class: "loading-ring", view_box: "0 0 24 24", fill: "none", stroke: "currentColor",
                stroke_width: "2.2", stroke_linecap: "round", "aria-hidden": "true", "focusable": "false",
                circle { class: "loading-track", cx: "12", cy: "12", r: "9" }
                circle { class: "loading-arc", cx: "12", cy: "12", r: "9", "pathLength": "1" }
            }
            span { {Words::Loading.get(lang)} }
        }
    }
}

/// A load that failed: what failed, and the button that asks again. A pure component.
#[component]
pub fn LoadFailed(lang: Lang, message: String, on_retry: EventHandler<()>) -> Element {
    rsx! {
        div { class: "error load-failed", role: "alert",
            span { "{message}" }
            button { r#type: "button", class: "secondary", onclick: move |_| on_retry.call(()),
                {Words::Retry.get(lang)} }
        }
    }
}

/// The answer to something the person ran — a search, a comparison, a simulation —: nothing before it, the
/// failure as the screen worded it, or what `then` renders. No retry: running it again is the person's.
pub fn answered<T>(value: Option<&Result<T, String>>, then: impl FnOnce(&T) -> Element) -> Element {
    match value {
        None => rsx! {},
        Some(Ok(found)) => then(found),
        Some(Err(message)) => rsx! { p { class: "error", role: "alert", "{message}" } },
    }
}

/// A secondary read's failure (`None` while waiting or once answered), worded for [`LoadFailed`] so a screen
/// whose primary table loaded can still report and retry a failed filter facet instead of showing an empty
/// selector.
#[must_use]
pub fn load_failure<T: 'static, E: Failure + 'static>(
    lang: Lang,
    lead: &str,
    load: Load<T, E>,
) -> Option<String> {
    match load.read().as_ref() {
        Some(Err(error)) => Some(format!("{lead} {}", failure_text(lang, error.failure()))),
        None | Some(Ok(_)) => None,
    }
}

/// Asks `load` again only when its last read failed.
pub fn restart_if_failed<T: 'static, E: 'static>(mut load: Load<T, E>) {
    if load.read().as_ref().is_some_and(Result::is_err) {
        load.restart();
    }
}
