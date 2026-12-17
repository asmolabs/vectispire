//! `vectispire probe`: asks this instance's own `/actuator/health` and exits 0 on `200`, 1 otherwise — the image's
//! `HEALTHCHECK`. **The binary probes itself** because the image carries no `curl` and no `wget`: one more client in a
//! container that clones code nobody controls is one more thing to reach for, and Docker's probe needs no more than
//! a status line.
//!
//! Plain HTTP/1.1 over loopback, a request written by hand and nothing read past the status line: the health route
//! is anonymous, answers on the port the instance listens on, and says up or down by its status alone.

use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

/// Longer than the route takes with a database that answers; Docker's own `--timeout` stops a probe that hangs
/// past it anyway.
const WAIT: Duration = Duration::from_secs(4);

/// Whether the instance listening on `port` of this machine says it is up.
pub async fn healthy(port: u16) -> bool {
    tokio::time::timeout(WAIT, ask(SocketAddr::from(([127, 0, 0, 1], port))))
        .await
        .is_ok_and(|answered| answered.unwrap_or(false))
}

async fn ask(address: SocketAddr) -> std::io::Result<bool> {
    let mut stream = TcpStream::connect(address).await?;
    stream
        .write_all(
            b"GET /actuator/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nUser-Agent: vectispire-probe\r\n\r\n",
        )
        .await?;
    let mut status = String::new();
    BufReader::new(stream).read_line(&mut status).await?;
    Ok(status.split(' ').nth(1) == Some("200"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    /// A listener that answers one request with `status_line` and hands back what it was asked.
    async fn answering(status_line: &'static str) -> (u16, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let served = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut asked = vec![0; 1024];
            let read = stream.read(&mut asked).await.unwrap();
            stream.write_all(status_line.as_bytes()).await.unwrap();
            String::from_utf8_lossy(&asked[..read]).into_owned()
        });
        (port, served)
    }

    #[tokio::test]
    async fn up_is_a_200_from_the_health_route() {
        let (port, served) = answering("HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n").await;
        assert!(healthy(port).await);
        assert!(
            served
                .await
                .unwrap()
                .starts_with("GET /actuator/health HTTP/1.1\r\n")
        );
    }

    #[tokio::test]
    async fn a_503_or_nobody_listening_is_down() {
        let (port, _served) =
            answering("HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n").await;
        assert!(!healthy(port).await);
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        assert!(!healthy(port).await);
    }
}
