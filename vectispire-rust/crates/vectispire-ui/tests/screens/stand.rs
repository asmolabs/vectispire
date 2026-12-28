//! The stand a whole screen is rendered on: the application's own router and shell, signed in with a role, in a
//! language, its client pointed at a local server that answers each route the test names — a body, a refusal, or
//! `404` for any route it was not told about. Then the screen's `<main>`, once every read has answered.
//!
//! What the pure components' tests cannot see is what this one is for: **which answer fills which part of the
//! screen**, which actions a role is offered on it, what an empty answer and a refusal look like there. Events
//! and the browser's own behaviour stay the browser suite's.

#![allow(unreachable_pub)]

use dioxus::prelude::*;
use dioxus_history::MemoryHistory;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use vectispire_domain::api::UserSummary;
use vectispire_domain::role::Role;
use vectispire_ui::api::Api;
use vectispire_ui::app::Route;
use vectispire_ui::i18n::Lang;
use vectispire_ui::session::{NoticeSignal, Session, SessionSignal};
use vectispire_ui::theme::{Accent, Theme};

/// One answer: the route it answers — its path, or its path and query when the test cares which query was
/// sent —, its status and its body.
#[derive(Clone)]
struct Answer {
    route: String,
    status: u16,
    body: String,
}

/// The answers a screen's server gives, and the requests it received.
#[derive(Clone, Default)]
pub struct Server {
    answers: Vec<Answer>,
}

impl Server {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `route` answers `200` with `body`.
    #[must_use]
    pub fn ok(self, route: &str, body: serde_json::Value) -> Self {
        self.status(route, 200, body)
    }

    /// `route` answers `status` with `body`.
    #[must_use]
    pub fn status(mut self, route: &str, status: u16, body: serde_json::Value) -> Self {
        self.answers.push(Answer {
            route: route.to_owned(),
            status,
            body: body.to_string(),
        });
        self
    }

    /// `route` refuses with the server's problem: `403 forbidden` or `404 not-found`, as the server words them.
    #[must_use]
    pub fn refuses(self, route: &str, status: u16) -> Self {
        let body = problem(status);
        self.status(route, status, body)
    }

    /// The answer for a request's target: its path and query exactly, else its path alone; `404` otherwise.
    fn answer(&self, target: &str) -> (u16, String) {
        let path = target.split('?').next().unwrap_or(target);
        self.answers
            .iter()
            .rev()
            .find(|a| a.route == target)
            .or_else(|| self.answers.iter().rev().find(|a| a.route == path))
            .map_or_else(
                || (404, problem(404).to_string()),
                |a| (a.status, a.body.clone()),
            )
    }

    /// Serves on a port of its own until the test's process ends; the base URL, and the requests' log.
    fn start(self) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a local port");
        let base = format!("http://{}", listener.local_addr().expect("its address"));
        let log = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&log);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let server = self.clone();
                let seen = Arc::clone(&seen);
                std::thread::spawn(move || serve(&server, stream, &seen));
            }
        });
        (base, log)
    }
}

/// The server's problem for a refusal, as `vectispire-server` words it.
fn problem(status: u16) -> serde_json::Value {
    let (code, title, detail) = match status {
        403 => ("forbidden", "Forbidden", "Access denied."),
        404 => ("not-found", "Not Found", "Not found."),
        _ => ("internal", "Internal Server Error", "Internal error."),
    };
    serde_json::json!({"type": "about:blank", "title": title, "status": status, "code": code, "detail": detail})
}

/// One request on one connection: its head read, its answer written, the connection closed.
fn serve(server: &Server, mut stream: TcpStream, seen: &Mutex<Vec<String>>) {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => return,
        }
    }
    let head = String::from_utf8_lossy(&head);
    let mut first = head.lines().next().unwrap_or_default().split(' ');
    let method = first.next().unwrap_or_default().to_owned();
    let target = first.next().unwrap_or_default().to_owned();
    seen.lock()
        .expect("the log")
        .push(format!("{method} {target}"));
    let (status, body) = server.answer(&target);
    let kind = if status < 400 {
        "application/json"
    } else {
        "application/problem+json"
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {status} X\r\ncontent-type: {kind}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
}

#[derive(Props, Clone, PartialEq)]
struct HostProps {
    base: String,
    path: String,
    role: Role,
    lang: Lang,
}

/// The application as `App` mounts it, but signed in, in a language, at an address, and against `base`.
#[expect(non_snake_case)]
fn Host(props: HostProps) -> Element {
    let role = props.role;
    use_context_provider::<SessionSignal>(|| {
        Signal::new(Some(Session {
            token: "t".into(),
            user: UserSummary {
                username: "ada".into(),
                display_name: Some("Ada".into()),
                role,
                must_change_password: false,
                mfa_enabled: true,
                second_factor_required: false,
                view: vectispire_contracts::view::ViewMode::Normal,
                language: None,
            },
        }))
    });
    use_context_provider::<NoticeSignal>(|| Signal::new(None));
    use_context_provider(|| Signal::new(props.lang));
    let base = props.base.clone();
    use_context_provider(move || Api::at(base));
    use_context_provider(|| Signal::new(Theme::default()));
    use_context_provider(|| Signal::new(Accent::default()));
    let path = props.path.clone();
    use_hook(move || {
        dioxus_history::provide_history_context(Rc::new(MemoryHistory::with_initial_path(path)));
    });
    rsx! { Router::<Route> {} }
}

/// A screen, rendered once its reads have answered.
pub struct Screen {
    /// The whole page — the shell and the menu around the screen.
    pub page: String,
    /// The requests the page sent, `METHOD /path?query`, in their order.
    pub requests: Vec<String>,
}

impl Screen {
    /// The screen itself: `<main>`'s content, without the menu, the top bar or the footer — whose words would
    /// otherwise answer for the screen's.
    #[must_use]
    pub fn main(&self) -> &str {
        let start = self.page.find("<main").expect("a <main>");
        let end = self.page.rfind("</main>").expect("its end");
        &self.page[start..end]
    }

    /// The buttons the screen offers, by their accessible name (their `aria-label`, else their text), in their order.
    #[must_use]
    pub fn buttons(&self) -> Vec<String> {
        elements(self.main(), "button")
    }

    /// The addresses the screen's links lead to, in their order.
    #[must_use]
    pub fn links(&self) -> Vec<String> {
        let main = self.main();
        main.match_indices("<a ")
            .filter_map(|(at, _)| {
                let tag = &main[at..main[at..].find('>').map_or(main.len(), |end| at + end)];
                let start = tag.find("href=\"")? + 6;
                tag[start..]
                    .split('"')
                    .next()
                    .map(|href| href.replace("&#38;", "&"))
            })
            .collect()
    }

    /// Whether the page asked for `request` (`GET /api/v1/…`).
    #[must_use]
    pub fn asked(&self, request: &str) -> bool {
        self.requests.iter().any(|r| r == request)
    }
}

/// `path`'s screen, signed in as `role`, in `lang`, against `server`.
#[must_use]
pub fn render(path: &str, role: Role, lang: Lang, server: Server) -> Screen {
    let (base, log) = server.start();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let page = runtime.block_on(async {
        let mut dom = VirtualDom::new_with_props(
            Host,
            HostProps {
                base,
                path: path.to_owned(),
                role,
                lang,
            },
        );
        dom.rebuild_in_place();
        // Settled: nothing still loading, and the same page over several waits — a read one answer starts (the
        // account requests once the accounts are in) has had the time to be sent and answered. Bounded, so that a
        // screen whose read never answers fails on what it shows rather than hanging the suite.
        let mut last = String::new();
        let mut unchanged = 0;
        for _ in 0..200 {
            let _ = tokio::time::timeout(Duration::from_millis(25), dom.wait_for_work()).await;
            dom.render_immediate(&mut dioxus::dioxus_core::NoOpMutations);
            let now = dioxus_ssr::render(&dom);
            if now == last && !now.contains(r#"class="loading""#) {
                unchanged += 1;
                if unchanged == 6 {
                    break;
                }
            } else {
                unchanged = 0;
            }
            last = now;
        }
        last
    });
    let requests = log.lock().expect("the log").clone();
    Screen { page, requests }
}

/// Each `<name>` element of `html` by its accessible name: its `aria-label`, else its text.
fn elements(html: &str, name: &str) -> Vec<String> {
    let open = format!("<{name}");
    let close = format!("</{name}>");
    html.match_indices(&open)
        .filter_map(|(at, _)| {
            let rest = &html[at..];
            let end = rest.find(&close)?;
            let head = &rest[..rest.find('>')?];
            if let Some(start) = head.find("aria-label=\"") {
                return head[start + 12..].split('"').next().map(str::to_owned);
            }
            Some(text(&rest[..end]))
        })
        .collect()
}

/// The text a fragment of HTML says, its tags and entities aside: "<b>2</b> open" → "2 open".
#[must_use]
pub fn text(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut inside = false;
    for c in html.chars() {
        match c {
            '<' => {
                inside = true;
                out.push(' ');
            }
            '>' => inside = false,
            _ if !inside => out.push(c),
            _ => {}
        }
    }
    let out = out
        .replace("&#39;", "'")
        .replace("&#34;", "\"")
        .replace("&#38;", "&")
        .replace("&#60;", "<")
        .replace("&#62;", ">")
        .replace("&quot;", "\"")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&");
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}
