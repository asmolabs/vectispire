//! The pinned sender against real sockets — Java's `PinnedHttpSenderTest`, through the door the relay
//! uses ([`OutboundPost`], the guard asked at the send) and through the sender itself.
//!
//! **Servers, not mocks.** The claim is "the connection went to the address the guard checked, and DNS
//! was not consulted a second time": a mocked client can only show a method was called. The proof here
//! is a request reaching a listening socket **through a name that resolves nowhere** (`.invalid`,
//! reserved by RFC 2606): had anything asked the system's resolver, it could not have arrived.
//!
//! The servers are written by hand on a `TcpListener`, so that a test controls every byte: a body with
//! no length, one trickled a byte at a time, a redirect. Nothing leaves 127.0.0.1.

#![expect(clippy::expect_used)] // a test's helpers fail the test

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use vectispire_domain::outbound::{
    Destination, Guard, NoResolution, Policy, ResolveWith, of_datasource,
};
use vectispire_server::outbound::{OutboundGuard, SharedResolver};
use vectispire_server::pinned::{
    DEFAULT_MAX_BODY_BYTES, Exchange, Method, OutboundPost, PinnedSender,
};
use vectispire_server::send::{JsonPost, JsonRequest, SendError};

const UNRESOLVABLE: &str = "rebound.invalid";
const LABEL: &str = "Notification webhook";
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// What a server saw of each request: its head (request line and headers) and its body.
#[derive(Debug, Default)]
struct Seen {
    requests: Mutex<Vec<(String, String)>>,
}

impl Seen {
    fn count(&self) -> usize {
        self.requests.lock().map(|r| r.len()).unwrap_or_default()
    }

    fn first(&self) -> (String, String) {
        self.requests.lock().expect("lock")[0].clone()
    }
}

/// Reads one request: the head, then as many body bytes as its `Content-Length` says.
async fn read_request(stream: &mut TcpStream) -> Option<(String, String)> {
    let mut buffer = Vec::new();
    let mut byte = [0_u8; 4096];
    let end = loop {
        let read = stream.read(&mut byte).await.ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&byte[..read]);
        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break end;
        }
    };
    let head = String::from_utf8_lossy(&buffer[..end]).into_owned();
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    let mut body = buffer[end + 4..].to_vec();
    while body.len() < length {
        let read = stream.read(&mut byte).await.ok()?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&byte[..read]);
    }
    Some((head, String::from_utf8_lossy(&body).into_owned()))
}

/// A server on 127.0.0.1 answering every connection with `answer`, recording what it was sent.
async fn serve<F, Fut>(answer: F) -> (SocketAddr, Arc<Seen>)
where
    F: Fn(TcpStream) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send,
{
    let listener = TcpListener::bind((LOOPBACK, 0)).await.expect("bind");
    let address = listener.local_addr().expect("address");
    let seen = Arc::new(Seen::default());
    let recorded = Arc::clone(&seen);
    let answer = Arc::new(answer);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let recorded = Arc::clone(&recorded);
            let answer = Arc::clone(&answer);
            tokio::spawn(async move {
                if let Some(request) = read_request(&mut stream).await {
                    recorded.requests.lock().expect("lock").push(request);
                    answer(stream).await;
                }
            });
        }
    });
    (address, seen)
}

/// A complete answer with a length.
async fn answer(mut stream: TcpStream, status: &str, headers: &str, body: &str) {
    let head = format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// A guard that resolves the unresolvable name to loopback, and nothing else — the answer the check
/// gets, while the system would answer nothing for it.
fn guard_resolving_to_loopback() -> OutboundGuard {
    let resolver: SharedResolver = Arc::new(ResolveWith(|host: &str| {
        if host == UNRESOLVABLE {
            vec![LOOPBACK]
        } else {
            Vec::new()
        }
    }));
    Arc::new(Guard::new(resolver, Vec::new()))
}

async fn post(sender: &OutboundPost, url: &str, policy: Policy) -> Result<String, SendError> {
    let headers = [("X-Vectispire-Event".to_owned(), "test".to_owned())];
    sender
        .post_json(JsonRequest {
            url,
            body: r#"{"event":"test"}"#,
            policy,
            label: LABEL,
            headers: &headers,
        })
        .await
}

fn loopback_destination(port: u16, path: &str) -> Destination {
    Destination {
        url: format!("http://{UNRESOLVABLE}:{port}{path}"),
        host: UNRESOLVABLE.to_owned(),
        addresses: vec![LOOPBACK],
    }
}

#[tokio::test]
async fn a_name_that_resolves_nowhere_still_reaches_the_checked_address() {
    let (address, seen) = serve(|s| answer(s, "200 OK", "", r#"{"ok":true}"#)).await;
    let sender = OutboundPost::new(guard_resolving_to_loopback());

    let body = post(
        &sender,
        &format!("http://{UNRESOLVABLE}:{}/hook", address.port()),
        Policy::InternalAllowed,
    )
    .await
    .expect("sent");

    assert_eq!(body, r#"{"ok":true}"#);
    let (head, sent) = seen.first();
    assert!(head.starts_with("POST /hook HTTP/1.1"), "{head}");
    // The name still travelled: virtual hosting, SNI and the certificate's check keep working.
    assert!(
        head.lines()
            .any(|l| l.eq_ignore_ascii_case(&format!("host: {UNRESOLVABLE}:{}", address.port()))),
        "{head}"
    );
    assert!(
        head.lines()
            .any(|l| l.eq_ignore_ascii_case("content-type: application/json; charset=UTF-8")),
        "{head}"
    );
    assert!(
        head.lines()
            .any(|l| l.eq_ignore_ascii_case("x-vectispire-event: test")),
        "{head}"
    );
    assert_eq!(sent, r#"{"event":"test"}"#);
}

#[tokio::test]
async fn a_status_outside_2xx_is_a_status_error() {
    let (address, _) = serve(|s| answer(s, "500 Internal Server Error", "", "boom")).await;
    let sender = OutboundPost::new(guard_resolving_to_loopback());

    let refused = post(
        &sender,
        &format!("http://{UNRESOLVABLE}:{}/hook", address.port()),
        Policy::InternalAllowed,
    )
    .await;

    assert_eq!(
        refused,
        Err(SendError::Status {
            label: LABEL.to_owned(),
            status: 500,
            rate_limited: false,
        })
    );
}

/// A 302 to an address literal — which no resolver is asked for, so the pin cannot catch it: the
/// redirect policy is the only layer, and this test is what holds it.
#[tokio::test]
async fn a_redirect_is_not_followed() {
    let (target, loot) = serve(|s| answer(s, "200 OK", "", "REACHED-THE-UNCHECKED-HOST")).await;
    let location = format!("Location: http://127.0.0.1:{}/loot\r\n", target.port());
    let (approved, _) = serve(move |s| {
        let location = location.clone();
        async move { answer(s, "302 Found", &location, "").await }
    })
    .await;
    let sender = OutboundPost::new(guard_resolving_to_loopback());

    let answered = post(
        &sender,
        &format!("http://{UNRESOLVABLE}:{}/redirect", approved.port()),
        Policy::InternalAllowed,
    )
    .await;

    assert_eq!(
        answered,
        Err(SendError::Status {
            label: LABEL.to_owned(),
            status: 302,
            rate_limited: false,
        })
    );
    assert_eq!(loot.count(), 0, "the redirect's target was reached");
}

/// Streamed with no length, as a hostile server would: nothing to pre-size from. A quarter of a
/// gigabyte offered, the call refused at the ceiling and the connection dropped long before the end.
#[tokio::test]
async fn an_answer_past_the_ceiling_fails_the_call_without_being_read_further() {
    let served = Arc::new(AtomicU64::new(0));
    let requests = Arc::new(AtomicUsize::new(0));
    let (counted, number) = (Arc::clone(&served), Arc::clone(&requests));
    let (address, _) = serve(move |mut stream| {
        let counted = Arc::clone(&counted);
        let first = number.fetch_add(1, Ordering::SeqCst) == 0;
        async move {
            let total: u64 = if first { 256 << 20 } else { 6 << 20 };
            let chunk = vec![b'x'; 64 * 1024];
            if stream
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                .await
                .is_err()
            {
                return;
            }
            let mut written = 0_u64;
            while written < total {
                if stream.write_all(&chunk).await.is_err() {
                    return; // the sender stopped reading
                }
                written += chunk.len() as u64;
                if first {
                    counted.fetch_add(chunk.len() as u64, Ordering::SeqCst);
                }
            }
            let _ = stream.shutdown().await;
        }
    })
    .await;
    let sender = OutboundPost::new(guard_resolving_to_loopback());

    let refused = post(
        &sender,
        &format!("http://{UNRESOLVABLE}:{}/large", address.port()),
        Policy::InternalAllowed,
    )
    .await;

    assert_eq!(
        refused,
        Err(SendError::Transport {
            label: LABEL.to_owned(),
            reason: format!(
                "the answer is larger than {DEFAULT_MAX_BODY_BYTES} bytes and was not read further."
            ),
        })
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        served.load(Ordering::SeqCst) < 64 << 20,
        "the rest of the answer was read: {} bytes",
        served.load(Ordering::SeqCst)
    );

    // A caller naming a ceiling of its own gets the whole answer.
    let destination = loopback_destination(address.port(), "/large");
    let whole = PinnedSender
        .send(Exchange {
            method: Method::Get,
            destination: &destination,
            headers: &[],
            body: None,
            timeout: Duration::from_secs(5),
            label: "catalogue",
            max_body_bytes: 8 << 20,
        })
        .await
        .expect("whole");
    assert_eq!(whole.status, 200);
    assert_eq!(whole.body.len(), 6 << 20);
}

/// Each byte arrives well within the one-second read timeout, so no read times out: only the deadline
/// on the whole exchange ends it.
#[tokio::test]
async fn an_answer_trickled_inside_the_read_timeout_is_abandoned_at_the_deadline() {
    let (address, _) = serve(|mut stream| async move {
        if stream
            .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        for _ in 0..600 {
            if stream.write_all(b".").await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    let sender = OutboundPost::with_timeout(guard_resolving_to_loopback(), Duration::from_secs(1));

    let refused = tokio::time::timeout(
        Duration::from_secs(15),
        post(
            &sender,
            &format!("http://{UNRESOLVABLE}:{}/slow", address.port()),
            Policy::InternalAllowed,
        ),
    )
    .await
    .expect("returned within the deadline");

    assert_eq!(
        refused,
        Err(SendError::Transport {
            label: "Notification webhook".to_owned(),
            reason: "no complete answer within 2 s; the request was abandoned.".to_owned(),
        })
    );
}

#[tokio::test]
async fn a_silent_server_is_a_read_timeout() {
    let (address, _) = serve(|stream| async move {
        tokio::time::sleep(Duration::from_secs(30)).await;
        drop(stream);
    })
    .await;
    let sender = OutboundPost::with_timeout(guard_resolving_to_loopback(), Duration::from_secs(1));

    let refused = post(
        &sender,
        &format!("http://{UNRESOLVABLE}:{}/silent", address.port()),
        Policy::InternalAllowed,
    )
    .await;

    match refused {
        Err(SendError::Transport { label, reason }) => {
            assert_eq!(label, LABEL);
            assert_eq!(reason, "Read timed out");
        }
        other => panic!("{other:?}"),
    }
}

/// Nothing listening: Apache's sentence, with the origin and never the path — a webhook's path is often
/// its secret.
#[tokio::test]
async fn a_refused_connection_names_the_origin_and_not_the_path() {
    let listener = TcpListener::bind((LOOPBACK, 0)).await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    drop(listener);
    let sender = OutboundPost::new(guard_resolving_to_loopback());

    let refused = post(
        &sender,
        &format!("http://{UNRESOLVABLE}:{port}/services/T000/B000/secret"),
        Policy::InternalAllowed,
    )
    .await;

    match refused {
        Err(SendError::Transport { label, reason }) => {
            assert_eq!(label, LABEL);
            assert!(
                reason.starts_with(&format!("Connect to http://{UNRESOLVABLE}:{port} failed: ")),
                "{reason}"
            );
            assert!(!reason.contains("secret"), "{reason}");
        }
        other => panic!("{other:?}"),
    }
}

/// The policy a webhook is sent under refuses loopback, with Java's sentence, and nothing is sent.
#[tokio::test]
async fn public_only_refuses_loopback() {
    let (address, seen) = serve(|s| answer(s, "200 OK", "", "")).await;
    let sender = OutboundPost::new(guard_resolving_to_loopback());

    let refused = post(
        &sender,
        &format!("http://{UNRESOLVABLE}:{}/hook", address.port()),
        Policy::PublicOnly,
    )
    .await;

    assert_eq!(
        refused,
        Err(SendError::Refused(
            "Notification webhook: the host resolves to a private or local address (127.0.0.1). \
             A public destination is expected here."
                .to_owned()
        ))
    );
    assert_eq!(seen.count(), 0);
}

/// Vectispire's own endpoints are refused whatever the policy — here the database, on the port the
/// server listens on, so that only the reservation stands between the request and an answer.
#[tokio::test]
async fn a_reserved_endpoint_is_refused() {
    let (address, seen) = serve(|s| answer(s, "200 OK", "", "")).await;
    let reserved = of_datasource(&format!(
        "jdbc:mysql://127.0.0.1:{}/vectispire",
        address.port()
    ))
    .expect("datasource");
    let resolver: SharedResolver = Arc::new(NoResolution);
    let sender = OutboundPost::new(Arc::new(Guard::new(resolver, reserved)));

    let refused = post(
        &sender,
        &format!("http://127.0.0.1:{}/hook", address.port()),
        Policy::InternalAllowed,
    )
    .await;

    assert_eq!(
        refused,
        Err(SendError::Refused(format!(
            "Notification webhook: 127.0.0.1:{} is the database, which no setting may send requests to.",
            address.port()
        )))
    );
    assert_eq!(seen.count(), 0);
}

/// The guard tolerates a name that does not resolve under `PublicOnly`; the sender cannot, having
/// nothing to pin to.
#[tokio::test]
async fn nothing_to_pin_means_nothing_is_sent() {
    let resolver: SharedResolver = Arc::new(NoResolution);
    let sender = OutboundPost::new(Arc::new(Guard::new(resolver, Vec::new())));

    let refused = post(
        &sender,
        &format!("http://{UNRESOLVABLE}/hook"),
        Policy::PublicOnly,
    )
    .await;

    assert_eq!(
        refused,
        Err(SendError::Transport {
            label: LABEL.to_owned(),
            reason: format!(
                "the host {UNRESOLVABLE} does not resolve, so no checked address exists to send to."
            ),
        })
    );
}

/// The URL and the checked host disagree — what a rewritten URL or two parsers reading one URL
/// differently look like from inside the sender. A literal reaches no resolver, so it is held against
/// the guard's host before anything is sent.
#[tokio::test]
async fn a_host_that_was_not_checked_is_refused() {
    let (address, seen) = serve(|s| answer(s, "200 OK", "", "")).await;
    let mismatched = Destination {
        url: format!("http://127.0.0.1:{}/hook", address.port()),
        host: UNRESOLVABLE.to_owned(),
        addresses: vec![LOOPBACK],
    };
    let refused = PinnedSender
        .send(Exchange {
            method: Method::Post,
            destination: &mismatched,
            headers: &[],
            body: Some("{}"),
            timeout: Duration::from_secs(5),
            label: "webhook",
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        })
        .await;

    assert_eq!(
        refused,
        Err(SendError::Transport {
            label: "webhook".to_owned(),
            reason: format!(
                "the request tried to reach a host that was never checked (127.0.0.1 was not the checked host ({UNRESOLVABLE}))."
            ),
        })
    );
    assert_eq!(seen.count(), 0);
}

/// The guard is asked at every send, not once when the URL was saved: a name that answered loopback for
/// the first message and the metadata endpoint for the second is refused the second time, with nothing
/// sent.
#[tokio::test]
async fn the_destination_is_checked_again_at_every_send() {
    let (address, seen) = serve(|s| answer(s, "200 OK", "", "")).await;
    let rebound = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flipped = Arc::clone(&rebound);
    let resolver: SharedResolver = Arc::new(ResolveWith(move |_: &str| {
        if flipped.load(Ordering::SeqCst) {
            vec![IpAddr::from([169, 254, 169, 254])]
        } else {
            vec![LOOPBACK]
        }
    }));
    let sender = OutboundPost::new(Arc::new(Guard::new(resolver, Vec::new())));
    let url = format!("http://{UNRESOLVABLE}:{}/hook", address.port());

    post(&sender, &url, Policy::InternalAllowed)
        .await
        .expect("first");
    rebound.store(true, Ordering::SeqCst);
    let refused = post(&sender, &url, Policy::InternalAllowed).await;

    assert_eq!(
        refused,
        Err(SendError::Refused(
            "Notification webhook: the host resolves to a link-local address (169.254.169.254), \
             used by instance metadata services."
                .to_owned()
        ))
    );
    assert_eq!(seen.count(), 1);
}
