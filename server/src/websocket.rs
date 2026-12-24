//! Plain VLESS over the HTTP/1.1 WebSocket upgrade on a TLS listener.
//! The WebSocket library owns upgrade validation, masking, fragmentation,
//! control frames and close handling. VLESS receives only ordered bytes.
use crate::relay::Stream;
use anyhow::{ensure, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use bytes::{Buf, Bytes};
use futures_util::{Sink, Stream as _};
use http::{header, uri::Authority, StatusCode};
use serde::Deserialize;
use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf, Take};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::{
    handshake::server::{Callback, ErrorResponse, Request, Response},
    protocol::WebSocketConfig,
    Message,
};
use tokio_tungstenite::{accept_hdr_async_with_config, WebSocketStream};

const MAX_HEADER: u64 = 8192;
const MAX_EARLY: usize = 4096;
const MAX_MESSAGE: usize = 128 * 1024;
const MAX_WRITE: usize = 16 * 1024;
pub const MAX_CONNECTIONS: usize = 2048;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Settings {
    path: String,
    host: String,
}

impl Settings {
    fn path(&self) -> &str {
        if self.path.is_empty() {
            "/"
        } else {
            &self.path
        }
    }

    pub fn check(&self) -> Result<()> {
        ensure!(
            self.path().starts_with('/')
                && !self.path().starts_with("//")
                && crate::http2::simple_path(self.path()),
            "expected an absolute WebSocket path"
        );
        ensure!(
            self.host.is_empty()
                || (self.host.len() <= 253
                    && !self.host.contains('@')
                    && matches!(
                        rustls::pki_types::ServerName::try_from(self.host.as_str()),
                        Ok(rustls::pki_types::ServerName::DnsName(_))
                    )),
            "expected a WebSocket DNS host without a port"
        );
        Ok(())
    }

    fn authorize(&self, req: &Request) -> Option<Bytes> {
        if req.uri().path() != self.path()
            || req.uri().query().is_some()
            || req.uri().scheme().is_some()
            || req.uri().authority().is_some()
        {
            return None;
        }
        let headers = req.headers();
        for field in [
            header::HOST,
            header::SEC_WEBSOCKET_KEY,
            header::SEC_WEBSOCKET_VERSION,
            header::CONNECTION,
            header::UPGRADE,
            header::SEC_WEBSOCKET_PROTOCOL,
        ] {
            if headers.get_all(field).iter().count() > 1 {
                return None;
            }
        }
        if headers.contains_key(header::CONTENT_LENGTH)
            || headers.contains_key(header::TRANSFER_ENCODING)
        {
            return None;
        }
        let host = headers.get(header::HOST)?.to_str().ok()?;
        let authority = host.parse::<Authority>().ok()?;
        if host.contains('@')
            || authority.host().is_empty()
            || (!self.host.is_empty() && !authority.host().eq_ignore_ascii_case(&self.host))
        {
            return None;
        }
        let Some(token) = headers.get(header::SEC_WEBSOCKET_PROTOCOL) else {
            return Some(Bytes::new());
        };
        // Go supplies the initial VLESS bytes as one unpadded base64url token.
        let payload = URL_SAFE_NO_PAD.decode(token.as_bytes()).ok()?;
        if payload.len() > MAX_EARLY || payload.first() != Some(&0) {
            return None;
        }
        Some(Bytes::from(payload))
    }
}

struct Upgrade<'a> {
    settings: &'a Settings,
    early: &'a mut Bytes,
}

impl Callback for Upgrade<'_> {
    fn on_request(self, req: &Request, mut response: Response) -> Result<Response, ErrorResponse> {
        let Some(data) = self.settings.authorize(req) else {
            let mut denied = ErrorResponse::new(None);
            *denied.status_mut() = StatusCode::NOT_FOUND;
            return Err(denied);
        };
        if !data.is_empty() {
            *self.early = data;
            response.headers_mut().insert(
                header::SEC_WEBSOCKET_PROTOCOL,
                req.headers()[header::SEC_WEBSOCKET_PROTOCOL].clone(),
            );
        }
        Ok(response)
    }
}

// Limit bytes before HTTP parsing, including requests that never finish.
struct Limited(Take<Box<dyn Stream>>);
impl AsyncRead for Limited {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, out)
    }
}
impl AsyncWrite for Limited {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.0.get_mut()).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.0.get_mut()).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.0.get_mut()).poll_shutdown(cx)
    }
}

pub async fn accept(io: Box<dyn Stream>, cfg: &Settings) -> Result<Connection> {
    let limits = WebSocketConfig::default()
        .read_buffer_size(4096)
        .write_buffer_size(0)
        .max_write_buffer_size(MAX_WRITE * 2)
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE));
    let mut pending = Bytes::new();
    let callback = Upgrade {
        settings: cfg,
        early: &mut pending,
    };
    let mut ws = timeout(
        Duration::from_secs(4),
        accept_hdr_async_with_config(Limited(io.take(MAX_HEADER)), callback, Some(limits)),
    )
    .await??;
    ws.get_mut().0.set_limit(u64::MAX);
    Ok(Connection {
        ws,
        pending,
        flushing: false,
        eof: false,
    })
}

pub struct Connection {
    ws: WebSocketStream<Limited>,
    pending: Bytes,
    flushing: bool,
    eof: bool,
}

impl AsyncRead for Connection {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // Give the scheduler a chance to run the deadline after bursts of
        // empty messages. A ping or close queues a reply in tungstenite.
        for _ in 0..16 {
            if this.flushing {
                ready!(Pin::new(&mut this.ws).poll_flush(cx)).map_err(io::Error::other)?;
                this.flushing = false;
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if !this.pending.is_empty() {
                let n = this.pending.len().min(out.remaining());
                out.put_slice(&this.pending[..n]);
                this.pending.advance(n);
                if this.pending.is_empty() {
                    this.pending = Bytes::new();
                }
                return Poll::Ready(Ok(()));
            }
            match ready!(Pin::new(&mut this.ws).poll_next(cx)) {
                None => this.eof = true,
                Some(Ok(Message::Close(_))) => {
                    this.eof = true;
                    this.flushing = true;
                }
                Some(Ok(Message::Ping(_))) => this.flushing = true,
                Some(Ok(Message::Pong(_))) => {}
                Some(Ok(Message::Binary(data))) => this.pending = data,
                Some(Ok(_)) => return Poll::Ready(Err(ErrorKind::InvalidData.into())),
                Some(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.eof {
            return Poll::Ready(Err(ErrorKind::BrokenPipe.into()));
        }
        let mut ws = Pin::new(&mut this.ws);
        ready!(ws.as_mut().poll_ready(cx)).map_err(io::Error::other)?;
        let n = src.len().min(MAX_WRITE);
        ws.as_mut()
            .start_send(Message::Binary(Bytes::copy_from_slice(&src[..n])))
            .map_err(io::Error::other)?;
        // Once accepted by the sink these bytes must never be resubmitted.
        if let Poll::Ready(result) = ws.poll_flush(cx) {
            result.map_err(io::Error::other)?;
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.eof && !this.flushing {
            return Poll::Ready(Ok(()));
        }
        ready!(Pin::new(&mut this.ws).poll_flush(cx)).map_err(io::Error::other)?;
        this.flushing = false;
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.eof {
            return self.poll_flush(cx);
        }
        ready!(Pin::new(&mut self.ws).poll_close(cx)).map_err(io::Error::other)?;
        self.eof = true;
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use tokio::io::{duplex, AsyncWriteExt};
    use tokio_tungstenite::client_async;
    use tokio_tungstenite::tungstenite::{
        client::IntoClientRequest,
        protocol::frame::{
            coding::{Data, OpCode},
            Frame,
        },
    };

    #[test]
    fn exact_path_and_host_control_the_upgrade() {
        let config = Settings {
            path: "/ws".into(),
            host: "example.org".into(),
        };
        config.check().unwrap();
        let request = |path| {
            http::Request::builder()
                .uri(path)
                .header(header::HOST, "Example.org:443")
                .body(())
                .unwrap()
        };
        assert_eq!(config.authorize(&request("/ws")), Some(Bytes::new()));
        for invalid in ["/", "/ws/", "/ws?extra", "/WS", "http://example.org/ws"] {
            assert!(config.authorize(&request(invalid)).is_none());
        }
        let mut dup = request("/ws");
        dup.headers_mut()
            .append(header::HOST, "example.org".parse().unwrap());
        assert!(config.authorize(&dup).is_none());
        for path in ["a", "//a", "/a/../b", "/a%2fb", "/a?b"] {
            assert!(Settings {
                path: path.to_owned(),
                host: String::new()
            }
            .check()
            .is_err());
        }
        for token in [
            "bad token".into(),
            URL_SAFE_NO_PAD.encode([1; 20]),
            URL_SAFE_NO_PAD.encode(vec![0; MAX_EARLY + 1]),
        ] {
            let mut r = request("/ws");
            r.headers_mut()
                .insert(header::SEC_WEBSOCKET_PROTOCOL, token.parse().unwrap());
            assert!(config.authorize(&r).is_none());
        }
    }

    #[tokio::test]
    async fn early_data_fragmentation_pong_close_and_backpressure() {
        let (server, client) = duplex(191);
        let mut req = "ws://example.org/".into_client_request().unwrap();
        let early = URL_SAFE_NO_PAD.encode([0, 5, 3]);
        req.headers_mut()
            .insert(header::SEC_WEBSOCKET_PROTOCOL, early.parse().unwrap());
        let client_job = async {
            let (mut client, res) = client_async(req, client).await.unwrap();
            assert_eq!(res.headers()[header::SEC_WEBSOCKET_PROTOCOL], early);
            let f = Frame::message(&b"abc"[..], OpCode::Data(Data::Binary), false);
            client.send(Message::Frame(f)).await.unwrap();
            client
                .send(Message::Ping(Bytes::from_static(b"ping")))
                .await
                .unwrap();
            assert_eq!(
                client.next().await.unwrap().unwrap(),
                Message::Pong(Bytes::from_static(b"ping"))
            );
            let f = Frame::message(&b"def"[..], OpCode::Data(Data::Continue), true);
            client.send(Message::Frame(f)).await.unwrap();
            let mut data = Vec::new();
            while data.len() < 100_001 {
                let frame = client.next().await.unwrap().unwrap();
                assert!(frame.is_binary() && frame.len() <= MAX_WRITE);
                data.extend_from_slice(&frame.into_data());
            }
            assert_eq!(data, vec![39; 100_001]);
            client.close(None).await.unwrap();
            assert!(matches!(client.next().await, Some(Ok(Message::Close(_)))));
        };
        let server_job = async {
            let mut io = accept(Box::new(server), &Settings::default())
                .await
                .unwrap();
            let mut prefix = [0; 9];
            io.read_exact(&mut prefix).await.unwrap();
            assert_eq!(&prefix, b"\x00\x05\x03abcdef");
            io.write_all(&vec![39; 100_001]).await.unwrap();
            io.flush().await.unwrap();
            assert_eq!(io.read(&mut prefix).await.unwrap(), 0);
            io.shutdown().await.unwrap();
        };
        timeout(Duration::from_secs(5), async {
            tokio::join!(server_job, client_job);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn handshake_and_binary_messages_have_hard_limits() {
        let (server, mut client) = duplex(16 * 1024);
        let mut header = Vec::from(&b"GET / HTTP/1.1\r\nHost: example.org\r\nX-Filler: "[..]);
        header.resize(MAX_HEADER as usize + 1, b'x');
        client.write_all(&header).await.unwrap();
        assert!(timeout(
            Duration::from_secs(1),
            accept(Box::new(server), &Settings::default())
        )
        .await
        .unwrap()
        .is_err());
        for msg in [
            Message::text("plain text"),
            Message::Binary(Bytes::from(vec![1; MAX_MESSAGE + 1])),
        ] {
            let (server, client) = duplex(MAX_MESSAGE + 4096);
            let cfg = Settings::default();
            let (server, client) = tokio::join!(
                accept(Box::new(server), &cfg),
                client_async("ws://example.org/", client)
            );
            let (mut conn, mut peer) = (server.unwrap(), client.unwrap().0);
            peer.send(msg).await.unwrap();
            assert!(conn.read(&mut [0u8; 32]).await.is_err());
        }
    }
}
