//! A clamd client over TCP: `zPING` and `zINSTREAM`, nothing else — the two commands Vectispire needs, written on
//! tokio's socket so that no client library joins the graph.
//!
//! **The protocol** (clamd(8), "INSTREAM"): the command `zINSTREAM\0`, then the content as chunks, each a 4-byte
//! big-endian length followed by that many bytes, and a chunk of length zero to end it. clamd answers one line ended
//! by a NUL (the `z` prefix asks for that terminator): `stream: OK`, `stream: <signature> FOUND`, or `… ERROR` —
//! `INSTREAM size limit exceeded. ERROR` when the content passes its `StreamMaxLength`, after which it closes the
//! connection. **An empty part is never sent as a chunk**: a zero length is the end of the stream, and clamd would
//! answer for what came before it alone.
//!
//! **No TLS**: clamd has none, and accepts any client. Each file crosses to it in clear, so clamd belongs on the same
//! private network as the control plane — the address must resolve to a private or loopback address, or the
//! outbound guard refuses it (`Policy::InternalRequired`), at start and at every connection; the infrastructure the
//! guard reserves (the daemon, the database, the cluster's API) is refused whatever the policy. The connection goes
//! to the addresses the guard checked and nowhere else.
//!
//! **Bounded**: the connection within its own timeout, the whole exchange — connection, content, answer — within the
//! scan's; an answer longer than [`MAX_REPLY`] is not clamd's.

use crate::outbound::OutboundGuard;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use vectispire_domain::outbound::{Destination, Policy};

/// What the outbound guard's refusals call it.
pub(crate) const LABEL: &str = "ClamAV (VECTISPIRE_CLAMAV_ADDRESS)";

/// clamd's port when the address names none.
pub(crate) const DEFAULT_PORT: u16 = 3310;

/// One chunk of the stream. clamd reads a chunk whole before the next; a quarter of a mebibyte keeps the
/// writes few without holding much of clamd's memory per connection.
const CHUNK: usize = 256 * 1024;

/// The longest answer read. clamd's longest is a signature name, well under it.
pub(crate) const MAX_REPLY: usize = 4096;

/// The longest signature name kept: what reaches the audit log and the problem.
const MAX_SIGNATURE: usize = 256;

/// Where clamd is and how long it is waited for — `VECTISPIRE_CLAMAV_*`, read by [`super::settings`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClamdSettings {
    /// A name or an address, an IPv6 one without its brackets.
    pub host: String,
    pub port: u16,
    /// Each connection attempt (`VECTISPIRE_CLAMAV_CONNECT_TIMEOUT`).
    pub connect_timeout: Duration,
    /// The whole exchange of one file (`VECTISPIRE_CLAMAV_SCAN_TIMEOUT`), the connection included.
    pub scan_timeout: Duration,
}

impl ClamdSettings {
    /// `host:port`, an IPv6 host bracketed — what the log and the refusals say.
    #[must_use]
    pub fn address(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// The name clamd gave what it found: printable ASCII, bounded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature(String);

impl Signature {
    fn read(raw: &str) -> Option<Self> {
        let name: String = raw
            .chars()
            .filter(|c| c.is_ascii_graphic() || *c == ' ')
            .take(MAX_SIGNATURE)
            .collect();
        let name = name.trim();
        (!name.is_empty()).then(|| Self(name.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// clamd's verdict on a stream it scanned whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Clean,
    Infected(Signature),
}

/// Which part of an exchange ran out of time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Connect,
    Exchange,
}

impl std::fmt::Display for Step {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Connect => "connecting",
            Self::Exchange => "scanning",
        })
    }
}

/// Why clamd gave no verdict. Every one of them refuses the upload: nothing is accepted unscanned.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClamdError {
    #[error("{0}")]
    Refused(String),
    #[error("ClamAV at {address} could not be reached: {reason}")]
    Unreachable { address: String, reason: String },
    #[error("ClamAV at {address} did not answer in time ({step}, {} ms allowed)", limit.as_millis())]
    TimedOut {
        address: String,
        step: Step,
        limit: Duration,
    },
    #[error(
        "ClamAV at {address} refused a stream of {bytes} bytes: its StreamMaxLength is smaller. Raise StreamMaxLength in clamd.conf to at least {bytes} bytes."
    )]
    StreamTooLong { address: String, bytes: usize },
    #[error("ClamAV at {address} could not scan the stream: {reply}")]
    Failed { address: String, reply: String },
    #[error("ClamAV at {address} answered {reply:?}, which is not clamd's protocol")]
    Unexpected { address: String, reply: String },
}

/// The client: where clamd is, and the guard asked before every connection.
pub struct Clamd {
    settings: ClamdSettings,
    guard: OutboundGuard,
}

impl std::fmt::Debug for Clamd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Clamd")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl Clamd {
    #[must_use]
    pub fn new(settings: ClamdSettings, guard: OutboundGuard) -> Self {
        Self { settings, guard }
    }

    #[must_use]
    pub(crate) fn settings(&self) -> &ClamdSettings {
        &self.settings
    }

    /// `zPING`: clamd answers `PONG` once its signatures are loaded.
    ///
    /// # Errors
    /// The guard's refusal, no connection, no answer in time, or another answer.
    pub async fn ping(&self) -> Result<(), ClamdError> {
        self.bounded(async {
            let mut stream = self.connect().await?;
            stream
                .write_all(b"zPING\0")
                .await
                .map_err(|e| self.unreachable(&e))?;
            let reply = read_reply(&mut stream)
                .await
                .map_err(|e| self.unreachable(&e))?;
            if reply == "PONG" {
                Ok(())
            } else {
                Err(ClamdError::Unexpected {
                    address: self.settings.address(),
                    reply,
                })
            }
        })
        .await
    }

    /// `zINSTREAM`: `parts`, one after the other, scanned as one stream.
    ///
    /// # Errors
    /// The guard's refusal, no connection, no answer in time, a stream past clamd's `StreamMaxLength`, clamd's own
    /// error, or an answer that is not its protocol. Never a verdict guessed: [`Verdict::Clean`] is clamd's `OK`.
    pub async fn scan(&self, parts: &[&[u8]]) -> Result<Verdict, ClamdError> {
        let bytes = parts.iter().map(|part| part.len()).sum();
        self.bounded(async {
            let mut stream = self.connect().await?;
            let written = write_stream(&mut stream, parts).await;
            // clamd stops reading past its StreamMaxLength, answers and closes: a write that failed may still have an
            // answer behind it, which says why better than the broken pipe does.
            let reply = read_reply(&mut stream).await;
            conclude(reply, written, &self.settings.address(), bytes)
                .map_err(|failure| failure.unwrap_or_else(|io| self.unreachable(&io)))
        })
        .await
    }

    /// The exchange within the scan's timeout.
    async fn bounded<T>(
        &self,
        exchange: impl Future<Output = Result<T, ClamdError>>,
    ) -> Result<T, ClamdError> {
        tokio::time::timeout(self.settings.scan_timeout, exchange)
            .await
            .map_err(|_| ClamdError::TimedOut {
                address: self.settings.address(),
                step: Step::Exchange,
                limit: self.settings.scan_timeout,
            })?
    }

    /// The guard's question, then a connection to the first of the addresses it checked that accepts one.
    async fn connect(&self) -> Result<TcpStream, ClamdError> {
        let destination = self.checked().await?;
        let mut last = None;
        for address in &destination.addresses {
            match tokio::time::timeout(
                self.settings.connect_timeout,
                TcpStream::connect(SocketAddr::new(*address, self.settings.port)),
            )
            .await
            {
                Ok(Ok(stream)) => {
                    // Small writes (the command, a chunk's length) go out at once rather than waiting on an ACK.
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Ok(Err(error)) => last = Some(self.unreachable(&error)),
                Err(_) => {
                    last = Some(ClamdError::TimedOut {
                        address: self.settings.address(),
                        step: Step::Connect,
                        limit: self.settings.connect_timeout,
                    });
                }
            }
        }
        Err(last.unwrap_or_else(|| ClamdError::Unreachable {
            address: self.settings.address(),
            reason: "the name resolves to no address".to_owned(),
        }))
    }

    /// Resolution and the policy, on a blocking thread: the system's resolver blocks.
    async fn checked(&self) -> Result<Destination, ClamdError> {
        let guard = Arc::clone(&self.guard);
        let host = self.settings.host.clone();
        let port = u32::from(self.settings.port);
        tokio::task::spawn_blocking(move || {
            guard.validate_endpoint(&host, port, Policy::InternalRequired, LABEL)
        })
        .await
        .map_err(|e| ClamdError::Unreachable {
            address: self.settings.address(),
            reason: format!("the destination could not be checked ({e})"),
        })?
        .map_err(|refused| ClamdError::Refused(refused.to_string()))
    }

    fn unreachable(&self, error: &std::io::Error) -> ClamdError {
        ClamdError::Unreachable {
            address: self.settings.address(),
            reason: error.to_string(),
        }
    }
}

/// The command, every non-empty part in chunks, and the zero-length chunk that ends the stream.
async fn write_stream(stream: &mut TcpStream, parts: &[&[u8]]) -> std::io::Result<()> {
    stream.write_all(b"zINSTREAM\0").await?;
    for chunk in parts.iter().flat_map(|part| part.chunks(CHUNK)) {
        // `chunks` yields nothing for an empty part: a zero length here would end the stream early.
        let length = u32::try_from(chunk.len())
            .map_err(|_| std::io::Error::other("a chunk longer than 4 GiB"))?;
        stream.write_all(&length.to_be_bytes()).await?;
        stream.write_all(chunk).await?;
    }
    stream.write_all(&0_u32.to_be_bytes()).await?;
    stream.flush().await
}

/// One answer: up to its NUL, or to the end of the connection; refused past [`MAX_REPLY`].
async fn read_reply(stream: &mut TcpStream) -> std::io::Result<String> {
    let mut reply = Vec::new();
    let mut buffer = [0_u8; 512];
    loop {
        let read = stream.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        let received = &buffer[..read];
        if let Some(end) = received.iter().position(|&b| b == 0) {
            reply.extend_from_slice(&received[..end]);
            break;
        }
        reply.extend_from_slice(received);
        if reply.len() > MAX_REPLY {
            return Err(std::io::Error::other(format!(
                "an answer longer than {MAX_REPLY} bytes"
            )));
        }
    }
    if reply.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "the connection was closed without an answer",
        ));
    }
    Ok(String::from_utf8_lossy(&reply)
        .trim_end_matches(['\r', '\n'])
        .to_owned())
}

/// The verdict of an exchange from its reply and its write: **clean only if the whole stream was written** — clamd
/// answering `stream: OK` to a stream it did not receive whole (a connection reset half-way, a clamd closing early)
/// scanned a prefix, and the rest of the file was never looked at. A signature found in the prefix, or clamd's own
/// error, still stands: those say more than the broken write. `Err(Err(io))`: no verdict, the I/O error to report.
fn conclude(
    reply: std::io::Result<String>,
    written: std::io::Result<()>,
    address: &str,
    bytes: usize,
) -> Result<Verdict, Result<ClamdError, std::io::Error>> {
    match (reply, written) {
        (Ok(reply), Ok(())) => interpret(&reply, address, bytes).map_err(Ok),
        (Ok(reply), Err(write)) => match interpret(&reply, address, bytes) {
            Ok(Verdict::Clean) => Err(Err(write)),
            other => other.map_err(Ok),
        },
        (Err(_), Err(write)) | (Err(write), Ok(())) => Err(Err(write)),
    }
}

/// clamd's answer to an `INSTREAM` of `bytes` bytes.
fn interpret(reply: &str, address: &str, bytes: usize) -> Result<Verdict, ClamdError> {
    if reply.contains("size limit exceeded") {
        return Err(ClamdError::StreamTooLong {
            address: address.to_owned(),
            bytes,
        });
    }
    if reply.ends_with(" ERROR") {
        return Err(ClamdError::Failed {
            address: address.to_owned(),
            reply: reply.to_owned(),
        });
    }
    let unexpected = || ClamdError::Unexpected {
        address: address.to_owned(),
        reply: reply.chars().take(200).collect(),
    };
    let verdict = reply.strip_prefix("stream: ").ok_or_else(unexpected)?;
    if verdict == "OK" {
        return Ok(Verdict::Clean);
    }
    verdict
        .strip_suffix(" FOUND")
        .and_then(Signature::read)
        .map(Verdict::Infected)
        .ok_or_else(unexpected)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::outbound::Outbound;
    use tokio::net::TcpListener;

    fn settings(port: u16) -> ClamdSettings {
        ClamdSettings {
            host: "127.0.0.1".to_owned(),
            port,
            connect_timeout: Duration::from_secs(2),
            scan_timeout: Duration::from_secs(2),
        }
    }

    fn client(port: u16) -> Clamd {
        Clamd::new(settings(port), Outbound::unrestricted().guard)
    }

    /// What a fake clamd read: the command, then each chunk's length as sent.
    #[derive(Debug, Default, Clone, PartialEq, Eq)]
    struct Received {
        command: Vec<u8>,
        chunks: Vec<u32>,
        content: Vec<u8>,
    }

    /// A clamd of one connection, which reads the command and the stream exactly as framed and answers `reply`.
    async fn fake(reply: &'static [u8]) -> (u16, tokio::task::JoinHandle<Received>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("address").port();
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut received = Received::default();
            loop {
                let byte = socket.read_u8().await.expect("command");
                if byte == 0 {
                    break;
                }
                received.command.push(byte);
            }
            if received.command == b"zINSTREAM" {
                loop {
                    let length = socket.read_u32().await.expect("length");
                    received.chunks.push(length);
                    if length == 0 {
                        break;
                    }
                    let mut chunk = vec![0; length as usize];
                    socket.read_exact(&mut chunk).await.expect("chunk");
                    received.content.extend_from_slice(&chunk);
                }
            }
            socket.write_all(reply).await.expect("reply");
            received
        });
        (port, task)
    }

    #[tokio::test]
    async fn a_stream_is_framed_in_big_endian_chunks_ended_by_a_zero_and_empty_parts_send_none() {
        let (port, server) = fake(b"stream: OK\0").await;
        let big = vec![7_u8; CHUNK + 10];
        let verdict = client(port)
            .scan(&[b"", &big, b"", b"tail"])
            .await
            .expect("a verdict");
        assert_eq!(verdict, Verdict::Clean);
        let received = server.await.expect("server");
        assert_eq!(received.command, b"zINSTREAM");
        // The empty parts produced no chunk: a zero before the end would have ended the stream there.
        assert_eq!(
            received.chunks,
            [u32::try_from(CHUNK).unwrap(), 10, 4, 0],
            "each chunk's length, big-endian, then the terminator"
        );
        let mut expected = big.clone();
        expected.extend_from_slice(b"tail");
        assert_eq!(received.content, expected);
    }

    #[tokio::test]
    async fn a_signature_is_read_and_an_error_or_another_answer_is_no_verdict() {
        let (port, _server) = fake(b"stream: Win.Test.EICAR_HDB-1 FOUND\0").await;
        assert_eq!(
            client(port).scan(&[b"x"]).await,
            Ok(Verdict::Infected(Signature(
                "Win.Test.EICAR_HDB-1".to_owned()
            )))
        );
        let (port, _server) = fake(b"INSTREAM size limit exceeded. ERROR\0").await;
        assert!(matches!(
            client(port).scan(&[b"abc"]).await,
            Err(ClamdError::StreamTooLong { bytes: 3, .. })
        ));
        let (port, _server) = fake(b"stream: lstat() failed. ERROR\0").await;
        assert!(matches!(
            client(port).scan(&[b"x"]).await,
            Err(ClamdError::Failed { .. })
        ));
        // Not clamd's words: never read as clean.
        for answer in [
            &b"stream: \0"[..],
            b"OK\0",
            b"stream: OKAY\0",
            b"stream:  FOUND\0",
            b"\0",
        ] {
            let (port, _server) = fake(answer).await;
            let outcome = client(port).scan(&[b"x"]).await;
            assert!(
                matches!(
                    outcome,
                    Err(ClamdError::Unexpected { .. } | ClamdError::Unreachable { .. })
                ),
                "{answer:?}: {outcome:?}"
            );
        }
    }

    /// A clamd that reads the command and one chunk's length, answers `reply` at once and resets the connection —
    /// as one closing early does: the rest of the stream is never read.
    async fn closing_early(reply: &'static [u8]) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("address").port();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut command = [0_u8; 10];
            socket.read_exact(&mut command).await.expect("command");
            let _ = socket.read_u32().await;
            socket.write_all(reply).await.expect("reply");
            socket.flush().await.expect("flush");
            // Unread data in the buffer: the close is a reset, and the client's next writes fail.
            let _ = socket.set_zero_linger();
            drop(socket);
        });
        port
    }

    #[tokio::test]
    async fn an_ok_to_a_stream_not_written_whole_is_no_verdict() {
        // Far more than the socket buffers hold: the writes outlive the reset.
        let file = vec![b'a'; 16 * 1024 * 1024];
        for _ in 0..3 {
            let port = closing_early(b"stream: OK\0").await;
            let outcome = client(port).scan(&[&file]).await;
            assert!(
                matches!(outcome, Err(ClamdError::Unreachable { .. })),
                "clean on a prefix: {outcome:?}"
            );
        }
        // A signature found in the prefix still refuses the file.
        let port = closing_early(b"stream: Win.Test.EICAR_HDB-1 FOUND\0").await;
        let outcome = client(port).scan(&[&file]).await;
        assert!(
            matches!(
                outcome,
                Ok(Verdict::Infected(_)) | Err(ClamdError::Unreachable { .. })
            ),
            "{outcome:?}"
        );
    }

    #[test]
    fn only_a_whole_stream_is_clean() {
        let address = "127.0.0.1:3310";
        let broken = || Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        assert_eq!(
            conclude(Ok("stream: OK".to_owned()), Ok(()), address, 1).ok(),
            Some(Verdict::Clean)
        );
        assert!(matches!(
            conclude(Ok("stream: OK".to_owned()), broken(), address, 1),
            Err(Err(_))
        ));
        assert!(matches!(
            conclude(Ok("stream: Eicar FOUND".to_owned()), broken(), address, 1),
            Ok(Verdict::Infected(_))
        ));
        assert!(matches!(
            conclude(
                Ok("INSTREAM size limit exceeded. ERROR".to_owned()),
                broken(),
                address,
                1
            ),
            Err(Ok(ClamdError::StreamTooLong { .. }))
        ));
    }

    #[tokio::test]
    async fn ping_expects_pong() {
        let (port, server) = fake(b"PONG\0").await;
        client(port).ping().await.expect("pong");
        assert_eq!(server.await.expect("server").command, b"zPING");
        let (port, _server) = fake(b"PANG\0").await;
        assert!(matches!(
            client(port).ping().await,
            Err(ClamdError::Unexpected { .. })
        ));
    }

    #[tokio::test]
    async fn nobody_listening_a_silent_server_and_a_public_address_are_no_verdict() {
        // A port nothing listens on: refused at once.
        let port = {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            listener.local_addr().expect("address").port()
        };
        assert!(matches!(
            client(port).scan(&[b"x"]).await,
            Err(ClamdError::Unreachable { .. })
        ));
        // Accepts and never answers: the scan's timeout.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("address").port();
        let _held = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept");
            tokio::time::sleep(Duration::from_secs(30)).await;
            drop(socket);
        });
        let silent = Clamd::new(
            ClamdSettings {
                scan_timeout: Duration::from_millis(300),
                ..settings(port)
            },
            Outbound::unrestricted().guard,
        );
        assert!(matches!(
            silent.scan(&[b"x"]).await,
            Err(ClamdError::TimedOut {
                step: Step::Exchange,
                ..
            })
        ));
        // clamd is unauthenticated and in clear: an address outside the private network is refused before any
        // connection.
        let public = Clamd::new(
            ClamdSettings {
                host: "8.8.8.8".to_owned(),
                ..settings(3310)
            },
            Outbound::unrestricted().guard,
        );
        let refused = public.scan(&[b"x"]).await;
        assert!(
            matches!(&refused, Err(ClamdError::Refused(reason)) if reason.contains("public address")),
            "{refused:?}"
        );
    }

    #[test]
    fn a_signature_keeps_printable_ascii_and_is_bounded() {
        assert_eq!(
            Signature::read("Eicar\u{7}-Test\u{1b}[31m").map(|s| s.0),
            Some("Eicar-Test[31m".to_owned())
        );
        assert_eq!(
            Signature::read(&"A".repeat(1_000)).map(|s| s.0.len()),
            Some(MAX_SIGNATURE)
        );
        assert_eq!(Signature::read("\u{0}\u{1}"), None);
    }
}
