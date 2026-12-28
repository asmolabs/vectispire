//! A mail relay on a socket of 127.0.0.1, written by hand on a `TcpListener` so that a test sees every command
//! it was sent and controls every answer — what crossed the network, which a mocked transport cannot show.
//! STARTTLS with the leaf `common::CA` issued; AUTH PLAIN and LOGIN; nothing is relayed anywhere.

#![allow(dead_code, unreachable_pub, clippy::expect_used, clippy::unwrap_used)]

use base64::Engine as _;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

/// How the relay behaves.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Offers STARTTLS on the plain connection.
    pub starttls: bool,
    /// Answers every RCPT with 550.
    pub reject_recipients: bool,
    /// Accepts the connection and never says a word.
    pub silent: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            starttls: true,
            reject_recipients: false,
            silent: false,
        }
    }
}

/// One connection as the relay saw it.
#[derive(Debug, Clone, Default)]
pub struct Session {
    /// Whether the conversation went on over TLS.
    pub tls: bool,
    /// Every command line, in order — `AUTH`'s with its credential.
    pub commands: Vec<String>,
    /// `user\0password` of an AUTH PLAIN, or the LOGIN's two answers joined the same way.
    pub credential: Option<String>,
    pub mail_from: Option<String>,
    pub recipients: Vec<String>,
    /// The message as sent after DATA, dot-unstuffed, without its final dot line.
    pub data: Option<String>,
}

impl Session {
    /// A header's value as the message states it (first occurrence), unfolded.
    pub fn header(&self, name: &str) -> Option<String> {
        let data = self.data.as_deref()?;
        let head = data.split("\r\n\r\n").next()?;
        let mut found: Option<String> = None;
        for line in head.split("\r\n") {
            if line.starts_with([' ', '\t']) {
                if let Some(value) = found.as_mut() {
                    // Unfolding removes the line break, never the whitespace after it.
                    value.push_str(line);
                    continue;
                }
            } else if found.is_some() {
                break;
            }
            if let Some((key, value)) = line.split_once(':')
                && key.eq_ignore_ascii_case(name)
            {
                found = Some(value.trim().to_owned());
            }
        }
        found
    }

    /// A header's value with its RFC 2047 encoded words decoded (`=?utf-8?b?…?=`, `=?utf-8?q?…?=`): what a
    /// mail client shows.
    pub fn decoded_header(&self, name: &str) -> Option<String> {
        let raw = self.header(name)?;
        let mut out = String::new();
        let mut rest = raw.as_str();
        while let Some(start) = rest.find("=?") {
            let (before, word) = rest.split_at(start);
            // Whitespace between two encoded words is not part of the text.
            if !before.trim().is_empty() || out.is_empty() {
                out.push_str(before);
            }
            let parts: Vec<&str> = word[2..].splitn(3, '?').collect();
            let Some(end) = parts.get(2).and_then(|tail| tail.find("?=")) else {
                out.push_str(word);
                rest = "";
                break;
            };
            let text = &parts[2][..end];
            let bytes = if parts[1].eq_ignore_ascii_case("b") {
                base64::engine::general_purpose::STANDARD
                    .decode(text)
                    .ok()?
            } else {
                let mut bytes = Vec::new();
                let mut chars = text.bytes();
                while let Some(byte) = chars.next() {
                    match byte {
                        b'_' => bytes.push(b' '),
                        b'=' => {
                            let high = chars.next()?;
                            let low = chars.next()?;
                            bytes.push(
                                u8::from_str_radix(&format!("{}{}", high as char, low as char), 16)
                                    .ok()?,
                            );
                        }
                        other => bytes.push(other),
                    }
                }
                bytes
            };
            out.push_str(&String::from_utf8_lossy(&bytes));
            rest = &parts[2][end + 2..];
        }
        out.push_str(rest);
        Some(out)
    }

    /// Every header line's name, in order.
    pub fn header_names(&self) -> Vec<String> {
        let data = self.data.as_deref().unwrap_or_default();
        let head = data.split("\r\n\r\n").next().unwrap_or_default();
        head.split("\r\n")
            .filter(|line| !line.starts_with([' ', '\t']))
            .filter_map(|line| line.split_once(':').map(|(key, _)| key.to_owned()))
            .collect()
    }

    /// The body after the blank line.
    pub fn body(&self) -> String {
        let data = self.data.as_deref().unwrap_or_default();
        let raw = data
            .split_once("\r\n\r\n")
            .map(|(_, body)| body.to_owned())
            .unwrap_or_default();
        match self
            .header("Content-Transfer-Encoding")
            .map(|encoding| encoding.to_ascii_lowercase())
            .as_deref()
        {
            Some("quoted-printable") => {
                let joined = raw.replace("=\r\n", "");
                let mut bytes = Vec::new();
                let mut rest = joined.as_bytes();
                while let Some((&first, tail)) = rest.split_first() {
                    if first == b'='
                        && tail.len() >= 2
                        && let Ok(byte) =
                            u8::from_str_radix(std::str::from_utf8(&tail[..2]).unwrap_or("zz"), 16)
                    {
                        bytes.push(byte);
                        rest = &tail[2..];
                        continue;
                    }
                    bytes.push(first);
                    rest = tail;
                }
                String::from_utf8_lossy(&bytes).replace("\r\n", "\n")
            }
            Some("base64") => {
                let compact: String = raw.split_whitespace().collect();
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(compact)
                    .unwrap_or_default();
                String::from_utf8_lossy(&bytes).replace("\r\n", "\n")
            }
            _ => raw.replace("\r\n", "\n"),
        }
    }
}

pub struct FakeSmtp {
    pub port: u16,
    sessions: Arc<Mutex<Vec<Session>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeSmtp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeSmtp {
    pub async fn start(options: Options) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("address").port();
        let sessions = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&sessions);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let recorded = Arc::clone(&recorded);
                tokio::spawn(async move {
                    let index = {
                        let mut all = recorded.lock().unwrap();
                        all.push(Session::default());
                        all.len() - 1
                    };
                    if options.silent {
                        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                        drop(stream);
                        return;
                    }
                    let mut stream = stream;
                    if stream.write_all(b"220 fake.relay ESMTP\r\n").await.is_err() {
                        return;
                    }
                    let Some(plain) = converse(stream, &recorded, index, options, false).await
                    else {
                        return;
                    };
                    let Ok(secured) = super::common::acceptor().accept(plain).await else {
                        return;
                    };
                    recorded.lock().unwrap()[index].tls = true;
                    let _ = converse(secured, &recorded, index, options, true).await;
                });
            }
        });
        Self {
            port,
            sessions,
            task,
        }
    }

    pub fn sessions(&self) -> Vec<Session> {
        self.sessions.lock().unwrap().clone()
    }

    /// The sessions that carried a message.
    pub fn messages(&self) -> Vec<Session> {
        self.sessions()
            .into_iter()
            .filter(|session| session.data.is_some())
            .collect()
    }
}

/// One conversation; the stream back when the client asked for STARTTLS.
async fn converse<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    recorded: &Arc<Mutex<Vec<Session>>>,
    index: usize,
    options: Options,
    tls: bool,
) -> Option<S> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).await.ok()? == 0 {
            return None;
        }
        let command = line.trim_end_matches(['\r', '\n']).to_owned();
        recorded.lock().unwrap()[index]
            .commands
            .push(command.clone());
        let upper = command.to_ascii_uppercase();
        let answer: String = if upper.starts_with("EHLO") || upper.starts_with("HELO") {
            let mut lines = vec!["250-fake.relay".to_owned()];
            if options.starttls && !tls {
                lines.push("250-STARTTLS".to_owned());
            }
            lines.push("250-AUTH PLAIN LOGIN".to_owned());
            lines.push("250 8BITMIME".to_owned());
            lines.join("\r\n") + "\r\n"
        } else if upper == "STARTTLS" {
            reader
                .get_mut()
                .write_all(b"220 2.0.0 Ready to start TLS\r\n")
                .await
                .ok()?;
            return Some(reader.into_inner());
        } else if let Some(initial) = upper.strip_prefix("AUTH PLAIN ") {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(command[command.len() - initial.len()..].trim())
                .ok()?;
            let text = String::from_utf8_lossy(&decoded).into_owned();
            recorded.lock().unwrap()[index].credential =
                Some(text.trim_start_matches('\0').to_owned());
            "235 2.7.0 Authentication successful\r\n".to_owned()
        } else if upper.starts_with("AUTH LOGIN") {
            let mut answers = Vec::new();
            for prompt in ["VXNlcm5hbWU6", "UGFzc3dvcmQ6"] {
                reader
                    .get_mut()
                    .write_all(format!("334 {prompt}\r\n").as_bytes())
                    .await
                    .ok()?;
                line.clear();
                reader.read_line(&mut line).await.ok()?;
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(line.trim())
                    .ok()?;
                answers.push(String::from_utf8_lossy(&decoded).into_owned());
            }
            recorded.lock().unwrap()[index].credential = Some(answers.join("\0"));
            "235 2.7.0 Authentication successful\r\n".to_owned()
        } else if upper.starts_with("MAIL FROM:") {
            recorded.lock().unwrap()[index].mail_from = Some(command[10..].trim().to_owned());
            "250 2.1.0 Ok\r\n".to_owned()
        } else if upper.starts_with("RCPT TO:") {
            if options.reject_recipients {
                "550 5.1.1 No such user here\r\n".to_owned()
            } else {
                recorded.lock().unwrap()[index]
                    .recipients
                    .push(command[8..].trim().to_owned());
                "250 2.1.5 Ok\r\n".to_owned()
            }
        } else if upper == "DATA" {
            reader
                .get_mut()
                .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                .await
                .ok()?;
            let mut data = String::new();
            loop {
                line.clear();
                if reader.read_line(&mut line).await.ok()? == 0 {
                    return None;
                }
                if line == ".\r\n" {
                    break;
                }
                let unstuffed = line.strip_prefix('.').unwrap_or(&line);
                data.push_str(unstuffed);
            }
            recorded.lock().unwrap()[index].data = Some(data);
            "250 2.0.0 Ok: queued\r\n".to_owned()
        } else if upper == "QUIT" {
            reader
                .get_mut()
                .write_all(b"221 2.0.0 Bye\r\n")
                .await
                .ok()?;
            return None;
        } else if upper == "RSET" || upper == "NOOP" {
            "250 2.0.0 Ok\r\n".to_owned()
        } else {
            "502 5.5.2 Command not recognised\r\n".to_owned()
        };
        reader.get_mut().write_all(answer.as_bytes()).await.ok()?;
    }
}
