//! Bounded HTTP/2 data streams. The local management service is independent.
//! The logical stream handed to VLESS never sees HTTP or gRPC framing.
use crate::config::Stream;
use crate::wire_io::Carrier;
use anyhow::{bail, ensure, Result};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use h2::{server::SendResponse, RecvStream, SendStream};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use serde::Deserialize;
use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{timeout_at, Instant};

const MAX_MESSAGE: usize = 256 * 1024;
const MAX_SEND: usize = 16 * 1024;
const HEADER: usize = 5;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Grpc {
    service_name: String,
    multi_mode: bool,
    authority: String,
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Xhttp {
    path: String,
    mode: String,
    host: String,
}

pub enum Mode {
    Grpc {
        single: String,
        multi: String,
        authority: String,
    },
    StreamOne {
        path: String,
        host: String,
    },
}

pub(crate) fn simple_path(path: &str) -> bool {
    path.len() <= 1024
        && path
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"/-._~".contains(&c))
        && !path.split('/').any(|part| matches!(part, "." | ".."))
}

fn names(service: &str) -> Result<(String, String)> {
    if service.starts_with('/') {
        let (single, multi) = service.split_once('|').unwrap_or((service, ""));
        ensure!(
            simple_path(single)
                && !single.ends_with('/')
                && simple_path(multi)
                && !multi.contains('/'),
            "invalid gRPC method"
        );
        let multi = if multi.is_empty() {
            String::new()
        } else {
            format!(
                "{}/{}",
                single.rsplit_once('/').expect("absolute path").0,
                multi
            )
        };
        ensure!(single != multi, "ambiguous gRPC path");
        Ok((single.to_owned(), multi))
    } else {
        ensure!(
            simple_path(service) && !service.contains('/'),
            "unsupported gRPC service name"
        );
        Ok((format!("/{service}/Tun"), format!("/{service}/TunMulti")))
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Framing {
    Raw,
    Single,
    Multi,
}
impl Mode {
    fn after_stream(
        &self,
        previous: Instant,
        idle: Duration,
        authenticated: bool,
        now: Instant,
    ) -> Instant {
        // A rejected request must not buy an idle keep-alive window.
        if !authenticated {
            return previous;
        }
        let ceiling = match self {
            Self::Grpc { .. } => 300,
            Self::StreamOne { .. } => 120,
        };
        now + idle.min(Duration::from_secs(ceiling))
    }

    pub fn parse(stream: &Stream) -> Result<Option<Self>> {
        let mode = match (
            stream.network.as_str(),
            &stream.grpc_settings,
            &stream.xhttp_settings,
        ) {
            ("raw" | "tcp", None, None) => return Ok(None),
            ("ws", None, None) if stream.ws_settings.is_some() => return Ok(None),
            ("grpc", grpc, None) => {
                let default = Grpc::default();
                let g = grpc.as_ref().unwrap_or(&default);
                let (single, multi) = names(&g.service_name)?;
                // Grpc-go clients may use either RPC on a named service.
                // With a custom path containing one method, mode decides its type.
                let (single, multi) = if g.multi_mode && multi.is_empty() {
                    (String::new(), single)
                } else {
                    (single, multi)
                };
                Self::Grpc {
                    single,
                    multi,
                    authority: g.authority.clone(),
                }
            }
            ("xhttp", None, Some(x)) => {
                ensure!(
                    x.mode == "stream-one"
                        || (stream.security == "reality" && matches!(x.mode.as_str(), "" | "auto")),
                    "XHTTP requires stream-one or REALITY auto"
                );
                ensure!(simple_path(&x.path), "unsupported XHTTP path");
                let path = x.path.trim_matches('/');
                let path = if path.is_empty() {
                    "/".to_owned()
                } else {
                    format!("/{path}/")
                };
                Self::StreamOne {
                    path,
                    host: x.host.clone(),
                }
            }
            _ => bail!("unsupported transport or mismatched transport fields"),
        };
        Ok(Some(mode))
    }
    fn matches<B>(&self, request: &Request<B>) -> Option<Framing> {
        if request.method() != Method::POST {
            return None;
        }
        let path = request.uri().path();
        let authority = request.uri().authority().map(|a| a.as_str()).unwrap_or("");
        match self {
            Self::Grpc {
                single,
                multi,
                authority: expected,
            } => {
                let content = request.headers().get("content-type")?.to_str().ok()?;
                if !matches!(content, "application/grpc" | "application/grpc+proto")
                    || !expected.is_empty() && !expected.eq_ignore_ascii_case(authority)
                {
                    return None;
                }
                if path == single {
                    Some(Framing::Single)
                } else if path == multi {
                    Some(Framing::Multi)
                } else {
                    None
                }
            }
            Self::StreamOne {
                path: expected,
                host,
            } => (path == expected && (host.is_empty() || host.eq_ignore_ascii_case(authority)))
                .then_some(Framing::Raw),
        }
    }
}

fn invalid() -> io::Error {
    ErrorKind::InvalidData.into()
}
fn closed() -> io::Error {
    ErrorKind::BrokenPipe.into()
}

// A Hunk contains one field 1, a MultiHunk repeats it. Validate each
// length without allocating a vector of fields for an untrusted message.
fn payload(mut data: Bytes, multi: bool) -> io::Result<Bytes> {
    let mut out = BytesMut::new();
    while data.has_remaining() {
        if data.get_u8() != 0x0a {
            return Err(invalid());
        }
        let len = prost::decode_length_delimiter(&mut data).map_err(|_| invalid())?;
        if len > data.len() {
            return Err(invalid());
        }
        if !multi {
            return if len == data.len() {
                Ok(data)
            } else {
                Err(invalid())
            };
        }
        out.extend_from_slice(&data.split_to(len));
    }
    Ok(out.freeze())
}

fn encode(data: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(data.len() + 16);
    out.put_u8(0);
    out.put_u32(0);
    out.put_u8(0x0a);
    prost::encode_length_delimiter(data.len(), &mut out).expect("reserved gRPC header");
    out.extend_from_slice(data);
    let len = (out.len() - HEADER) as u32;
    out[1..HEADER].copy_from_slice(&len.to_be_bytes());
    out.freeze()
}

#[derive(Default)]
struct Decoder {
    pending: BytesMut,
    budget: Option<OwnedSemaphorePermit>,
}
impl Decoder {
    fn next(&mut self, multi: bool, pool: &Arc<Semaphore>) -> io::Result<Option<Bytes>> {
        if self.pending.len() < HEADER {
            return Ok(None);
        }
        let len = (&self.pending[1..HEADER]).get_u32() as usize;
        if self.pending[0] != 0 || len > MAX_MESSAGE {
            return Err(invalid());
        }
        if len > MAX_SEND && self.budget.is_none() {
            self.budget = Some(
                pool.clone()
                    .try_acquire_many_owned(len as u32)
                    .map_err(|_| io::Error::from(ErrorKind::OutOfMemory))?,
            );
        }
        if self.pending.len() < len + HEADER {
            return Ok(None);
        }
        self.pending.advance(HEADER);
        let message = self.pending.split_to(len).freeze();
        if self.pending.is_empty() {
            self.pending = BytesMut::new()
        } else if len > MAX_SEND {
            // A partial next header cannot retain the previous large message.
            self.pending = BytesMut::from(self.pending.as_ref());
        }
        payload(message, multi).map(Some)
    }
}

pub struct WebStream {
    mode: Framing,
    decoder: Decoder,
    pool: Arc<Semaphore>,
    rx: RecvStream,
    tx: SendStream<Bytes>,
    input: Bytes,
    output: Bytes,
    finished: bool,
}
impl WebStream {
    fn open(
        request: Request<RecvStream>,
        mut response: SendResponse<Bytes>,
        mode: Framing,
        pool: Arc<Semaphore>,
    ) -> Result<Self> {
        let reply = match mode {
            Framing::Raw => Response::builder()
                .header("cache-control", "no-store")
                .header("x-accel-buffering", "no")
                .header("content-type", "text/event-stream"),
            _ => Response::builder().header("content-type", "application/grpc"),
        };
        let tx = response.send_response(reply.body(())?, false)?;
        Ok(Self {
            mode,
            rx: request.into_body(),
            tx,
            pool,
            decoder: Decoder::default(),
            input: Bytes::new(),
            output: Bytes::new(),
            finished: false,
        })
    }

    fn send_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.output.is_empty() {
            self.tx.reserve_capacity(self.output.len());
            let mut n = self.tx.capacity();
            if n == 0 {
                n = ready!(self.tx.poll_capacity(cx))
                    .ok_or_else(closed)?
                    .map_err(io::Error::other)?;
                if n == 0 {
                    continue;
                }
            }
            let bytes = self.output.split_to(n.min(self.output.len()));
            self.tx.send_data(bytes, false).map_err(io::Error::other)?;
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncRead for WebStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // A succession of empty HTTP or gRPC frames also has a work bound.
        for _ in 0..64 {
            if !this.input.is_empty() {
                let n = out.remaining().min(this.input.len());
                out.put_slice(&this.input.split_to(n));
                if this.input.is_empty() {
                    this.decoder.budget = None;
                }
                return Poll::Ready(Ok(()));
            }
            if this.mode != Framing::Raw {
                if let Some(data) = this.decoder.next(this.mode == Framing::Multi, &this.pool)? {
                    this.input = data;
                    if this.input.is_empty() {
                        this.decoder.budget = None;
                    }
                    continue;
                }
            }
            let Some(frame) = ready!(this.rx.poll_data(cx)) else {
                return Poll::Ready(if this.decoder.pending.is_empty() {
                    Ok(())
                } else {
                    Err(ErrorKind::UnexpectedEof.into())
                });
            };
            let data = frame.map_err(io::Error::other)?;
            this.rx
                .flow_control()
                .release_capacity(data.len())
                .map_err(io::Error::other)?;
            if this.mode == Framing::Raw {
                this.input = data
            } else {
                this.decoder.pending.extend_from_slice(&data)
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}
impl AsyncWrite for WebStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.finished {
            return Poll::Ready(Err(closed()));
        }
        ready!(this.send_pending(cx))?;
        let n = buf.len().min(MAX_SEND);
        if n > 0 {
            this.output = if this.mode == Framing::Raw {
                Bytes::copy_from_slice(&buf[..n])
            } else {
                encode(&buf[..n])
            };
            if let Poll::Ready(result) = this.send_pending(cx) {
                result?
            }
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().send_pending(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.finished {
            ready!(this.send_pending(cx))?;
            if this.mode == Framing::Raw {
                this.tx
                    .send_data(Bytes::new(), true)
                    .map_err(io::Error::other)?
            } else {
                let mut trailers = HeaderMap::new();
                trailers.insert("grpc-status", HeaderValue::from_static("0"));
                this.tx.send_trailers(trailers).map_err(io::Error::other)?;
            }
            this.finished = true;
        }
        Poll::Ready(Ok(()))
    }
}

pub struct Limits<'a> {
    pub until: Instant,
    pub idle: Duration,
    pub connections: &'a Arc<Semaphore>,
    pub handshakes: &'a Arc<Semaphore>,
    pub pool: &'a Arc<Semaphore>,
}

pub async fn serve<F, Fut>(
    socket: Carrier,
    mode: &Mode,
    limits: Limits<'_>,
    initial: OwnedSemaphorePermit,
    run: F,
) -> Result<()>
where
    F: Fn(WebStream, OwnedSemaphorePermit) -> Fut,
    Fut: std::future::Future<Output = bool> + Send + 'static,
{
    let mut conn = timeout_at(
        limits.until,
        h2::server::Builder::new()
            .max_concurrent_streams(32)
            .max_header_list_size(16_384)
            .max_send_buffer_size(65536)
            .max_concurrent_reset_streams(64)
            .max_pending_accept_reset_streams(32)
            .max_local_error_reset_streams(Some(16))
            .initial_connection_window_size(1 << 20)
            .initial_window_size(128 << 10)
            .handshake::<_, Bytes>(socket),
    )
    .await??;
    drop(initial);
    let mut tasks = JoinSet::new();
    let mut deadline = limits.until;
    loop {
        tokio::select! {
            _=tokio::time::sleep_until(deadline),if tasks.is_empty()=>break,
            Some(result)=tasks.join_next(),if !tasks.is_empty()=>{
                deadline=mode.after_stream(deadline,limits.idle,result?,Instant::now());
            }
            next=conn.accept()=>{
                let Some(next)=next else{break};
                let (request,mut response)=next?;
                let Some(framing)=mode.matches(&request) else{
                    let _=response.send_response(Response::builder().status(StatusCode::NOT_FOUND).body(())?,true);
                    continue
                };
                let (Ok(slot),Ok(auth))=(limits.connections.clone().try_acquire_owned(),limits.handshakes.clone().try_acquire_owned()) else{
                    response.send_reset(h2::Reason::REFUSED_STREAM);
                    continue
                };
                if let Ok(stream)=WebStream::open(request,response,framing,limits.pool.clone()){
                    let future=run(stream,auth);
                    tasks.spawn(async move{let _slot=slot;future.await});
                }
            }
        }
    }
    tasks.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn grpc_reuses_authenticated_connections_within_idle_policy() {
        let grpc = Mode::Grpc {
            single: "/a".into(),
            multi: "/b".into(),
            authority: String::new(),
        };
        let xhttp = Mode::StreamOne {
            path: "/".into(),
            host: String::new(),
        };
        let now = Instant::now();
        let secs = Duration::from_secs;
        let auth = now + secs(10);
        assert_eq!(grpc.after_stream(auth, secs(300), false, now), auth);
        assert_eq!(grpc.after_stream(auth, secs(32), true, now), now + secs(32));
        assert_eq!(
            grpc.after_stream(auth, secs(600), true, now),
            now + secs(300)
        );
        assert_eq!(
            xhttp.after_stream(auth, secs(300), true, now),
            now + secs(120)
        );
    }

    #[test]
    fn fragmented_and_coalesced_messages_are_delimited() {
        let mut d = Decoder::default();
        let pool = Arc::new(Semaphore::new(MAX_MESSAGE));
        let data = encode(b"hello");
        for byte in &data[..data.len() - 1] {
            d.pending.extend_from_slice(&[*byte]);
            assert!(d.next(false, &pool).unwrap().is_none());
        }
        d.pending.extend_from_slice(&[data[data.len() - 1]]);
        d.pending.extend_from_slice(&data);
        for _ in 0..2 {
            assert_eq!(d.next(false, &pool).unwrap().unwrap(), b"hello"[..])
        }
        assert!(d.next(false, &pool).unwrap().is_none());
        d.pending
            .extend_from_slice(&[0, 0, 0, 0, 6, 10, 1, b'a', 10, 1, b'b']);
        assert_eq!(d.next(true, &pool).unwrap().unwrap(), b"ab"[..]);
        d.pending.extend_from_slice(&[1, 0, 0, 0, 1, 1]);
        assert!(d.next(false, &pool).is_err());
    }
    #[test]
    fn message_budget_is_shared_and_released() {
        let limit = MAX_SEND + 100;
        let pool = Arc::new(Semaphore::new(limit));
        let header = |n: u32| {
            let mut b = BytesMut::new();
            b.put_u8(0);
            b.put_u32(n);
            b
        };
        let mut a = Decoder {
            pending: header(limit as u32),
            ..Default::default()
        };
        let mut b = Decoder {
            pending: header(limit as u32),
            ..Default::default()
        };
        assert!(a.next(false, &pool).unwrap().is_none());
        assert_eq!(pool.available_permits(), 0);
        assert!(b.next(false, &pool).is_err());
        drop(a);
        assert!(b.next(false, &pool).unwrap().is_none());
        drop(b);
        assert_eq!(pool.available_permits(), limit);
        let mut huge = Decoder {
            pending: header(u32::MAX),
            ..Default::default()
        };
        assert!(huge.next(false, &pool).is_err());
        assert!(payload(Bytes::from_static(&[10, 12, 1]), true).is_err());
        assert!(payload(Bytes::from_static(&[10, 1, 1, 10, 1, 2]), false).is_err());
    }
    #[test]
    fn only_selected_service_and_mode() {
        let m = Mode::Grpc {
            single: "/sample/Tun".into(),
            multi: "/sample/TunMulti".into(),
            authority: String::new(),
        };
        for (path, expected) in [
            ("/sample/Tun", Some(Framing::Single)),
            ("/sample/TunMulti", Some(Framing::Multi)),
            ("/wrong/Tun", None),
        ] {
            let r = Request::post(path)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            assert_eq!(m.matches(&r), expected);
        }
        assert_eq!(names("test").unwrap().0, "/test/Tun");
        assert_eq!(names("/foo/bar|baz").unwrap().1, "/foo/baz");
        assert!(names("/../bad").is_err());
    }
}
