//! Hand over the TCP socket to Vision only on a complete outer record.
//! A TLS endpoint may otherwise buffer part of the next, direct payload.
use anyhow::{ensure, Result};
use rustls::{ProtocolVersion, ServerConnection};
use shoes_reality::RealityServerConnection;
use std::io::{self, BufRead, ErrorKind, Read, Write};
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use xray_proxy::vless::VisionStreamIo;

const HEADER: usize = 5;
const MAX_RECORD: usize = 16 * 1024 + 2048;
const CHUNK: usize = 16 * 1024;

pub enum Record {
    Tls(Box<ServerConnection>),
    Reality(Box<RealityServerConnection>),
    Retired,
}

fn record_size(header: &[u8]) -> io::Result<usize> {
    let size = u16::from_be_bytes([header[3], header[4]]) as usize;
    if size > MAX_RECORD || header[1] != 3 {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(size + HEADER)
}

async fn handshake_record(socket: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; HEADER];
    socket.read_exact(&mut bytes).await?;
    if bytes[0] != 22 {
        return Err(ErrorKind::InvalidData.into());
    }
    let size = record_size(&bytes)?;
    if size == HEADER || size > HEADER + CHUNK {
        return Err(ErrorKind::InvalidData.into());
    }
    bytes.resize(size, 0);
    socket.read_exact(&mut bytes[HEADER..]).await?;
    Ok(bytes)
}

/// Keep the exact TLS records for the fallback. The server library accepts
/// one complete ClientHello, which can span several plaintext records.
pub struct FirstFlight {
    pub wire: Vec<u8>,
    joined: Option<Vec<u8>>,
}

impl FirstFlight {
    pub fn record(&self) -> &[u8] {
        self.joined.as_deref().unwrap_or(&self.wire)
    }
}

pub async fn read_first(socket: &mut (impl AsyncRead + Unpin)) -> io::Result<FirstFlight> {
    let mut flight = FirstFlight {
        wire: handshake_record(socket).await?,
        joined: None,
    };
    // At least one byte per record, at most one plaintext record's worth
    // of handshake bytes. The outer handshake deadline covers all reads.
    loop {
        let body = &flight.record()[HEADER..];
        if body[0] != 1 {
            return Err(ErrorKind::InvalidData.into());
        }
        if body.len() >= 4 {
            let size = 4 + u32::from_be_bytes([0, body[1], body[2], body[3]]) as usize;
            if size > CHUNK || body.len() > size {
                return Err(ErrorKind::InvalidData.into());
            }
            if body.len() == size {
                return Ok(flight);
            }
        }
        let next = handshake_record(socket).await?;
        let size = body.len() + next.len() - HEADER;
        if size > CHUNK {
            return Err(ErrorKind::InvalidData.into());
        }
        let joined = flight.joined.get_or_insert_with(|| flight.wire.clone());
        joined[3..5].copy_from_slice(&(size as u16).to_be_bytes());
        joined.extend_from_slice(&next[HEADER..]);
        flight.wire.extend_from_slice(&next);
    }
}

impl Record {
    fn handshaking(&self) -> bool {
        match self {
            Self::Tls(c) => c.is_handshaking(),
            Self::Reality(c) => c.is_handshaking(),
            Self::Retired => false,
        }
    }
    fn feed(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            let n = match self {
                Self::Retired => return Err(ErrorKind::InvalidData.into()),
                Self::Tls(c) => {
                    let n = c.read_tls(&mut bytes)?;
                    c.process_new_packets()
                        .map_err(|_| io::Error::from(ErrorKind::InvalidData))?;
                    n
                }
                Self::Reality(c) => {
                    let n = c.read_tls(&mut bytes)?;
                    c.process_new_packets()?;
                    n
                }
            };
            if n == 0 {
                return Err(ErrorKind::InvalidData.into());
            }
        }
        Ok(())
    }
    fn plaintext(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Retired => Err(ErrorKind::InvalidData.into()),
            Self::Tls(c) => c.reader().read(buf),
            Self::Reality(c) => {
                let mut reader = c.reader();
                let data = reader.fill_buf()?;
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                reader.consume(n);
                Ok(n)
            }
        }
    }
    fn wants_write(&self) -> bool {
        match self {
            Self::Tls(c) => c.wants_write(),
            Self::Reality(c) => c.wants_write(),
            Self::Retired => false,
        }
    }
    fn encrypt(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        while self.wants_write() {
            let n = match self {
                Self::Tls(c) => c.write_tls(out)?,
                Self::Reality(c) => c.write_tls(out)?,
                Self::Retired => return Err(ErrorKind::BrokenPipe.into()),
            };
            if n == 0 {
                return Err(ErrorKind::WriteZero.into());
            }
        }
        Ok(())
    }
    fn queue(&mut self, src: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tls(c) => c.writer().write(src),
            Self::Reality(c) => c.writer().write(src),
            Self::Retired => Err(ErrorKind::BrokenPipe.into()),
        }
    }
    fn close(&mut self) {
        match self {
            Self::Tls(c) => c.send_close_notify(),
            Self::Reality(c) => c.send_close_notify(),
            Self::Retired => {}
        }
    }
}

pub struct Carrier {
    stream: TcpStream,
    codec: Record,
    incoming: Vec<u8>,
    filled: usize,
    outgoing: Vec<u8>,
    sent: usize,
    closed: bool,
    direct_write: bool,
    direct_read: bool,
}

impl Carrier {
    pub async fn handshake(stream: TcpStream, codec: Record) -> Result<Self> {
        let mut this = Self {
            stream,
            codec,
            incoming: vec![0; HEADER],
            filled: 0,
            outgoing: Vec::new(),
            sent: 0,
            closed: false,
            direct_write: false,
            direct_read: false,
        };
        this.flush().await?;
        while this.codec.handshaking() {
            ensure!(
                std::future::poll_fn(|cx| this.poll_record(cx)).await?,
                "EOF during handshake"
            );
            this.flush().await?;
        }
        Ok(this)
    }
    pub fn tls13(&self) -> bool {
        match &self.codec {
            Record::Tls(c) => c.protocol_version() == Some(ProtocolVersion::TLSv1_3),
            Record::Reality(_) => true,
            Record::Retired => false,
        }
    }
    pub fn alpn(&self) -> &[u8] {
        match &self.codec {
            Record::Tls(c) => c.alpn_protocol().unwrap_or_default(),
            Record::Reality(_) | Record::Retired => &[],
        }
    }

    fn poll_record(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        loop {
            if self.filled < self.incoming.len() {
                let mut buf = ReadBuf::new(&mut self.incoming[self.filled..]);
                ready!(Pin::new(&mut self.stream).poll_read(cx, &mut buf))?;
                if buf.filled().is_empty() {
                    if self.filled != 0 {
                        return Poll::Ready(Err(ErrorKind::UnexpectedEof.into()));
                    }
                    return Poll::Ready(Ok(false));
                }
                self.filled += buf.filled().len();
                continue;
            }
            if self.incoming.len() == HEADER {
                let n = record_size(&self.incoming)?;
                if n > HEADER {
                    self.incoming.resize(n, 0);
                    continue;
                }
            }
            self.codec.feed(&self.incoming)?;
            self.filled = 0;
            self.incoming.truncate(HEADER);
            return Poll::Ready(Ok(true));
        }
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            while self.sent < self.outgoing.len() {
                let n =
                    ready!(Pin::new(&mut self.stream).poll_write(cx, &self.outgoing[self.sent..]))?;
                if n == 0 {
                    return Poll::Ready(Err(ErrorKind::WriteZero.into()));
                }
                self.sent += n;
            }
            self.outgoing.clear();
            self.sent = 0;
            if self.direct_write || !self.codec.wants_write() {
                return Poll::Ready(Ok(()));
            }
            self.codec.encrypt(&mut self.outgoing)?;
        }
    }
    // Vision can switch the two directions at different times. Only after
    // both transitions and the final encrypted flush is it safe to release
    // the outer TLS state. Long-lived flows no longer pin a pair of record
    // buffers or an unused TLS/REALITY session.
    fn release_if_direct(&mut self) {
        if self.direct_read && self.direct_write {
            debug_assert_eq!(self.filled, 0);
            debug_assert!(self.outgoing.is_empty());
            self.codec = Record::Retired;
            self.incoming = Vec::new();
            self.outgoing = Vec::new();
        }
    }
    fn switch_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.direct_write {
            ready!(self.drain(cx))?;
            self.direct_write = true;
            self.release_if_direct();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Carrier {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.direct_read {
            return Poll::Ready(Err(ErrorKind::InvalidData.into()));
        }
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if let Poll::Ready(result) = this.drain(cx) {
                result?
            }
            match this.codec.plaintext(out.initialize_unfilled()) {
                Ok(n) => {
                    out.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
            if !ready!(this.poll_record(cx))? {
                return Poll::Ready(Ok(()));
            }
        }
    }
}
impl AsyncWrite for Carrier {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.closed || this.direct_write {
            return Poll::Ready(Err(ErrorKind::BrokenPipe.into()));
        }
        ready!(this.drain(cx))?;
        let n = this.codec.queue(&src[..src.len().min(CHUNK)])?;
        // Once queued, acknowledge exactly these bytes even under backpressure.
        if let Poll::Ready(result) = this.drain(cx) {
            result?
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        Pin::new(&mut this.stream).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        if !this.closed && !this.direct_write {
            this.closed = true;
            this.codec.close();
            ready!(this.drain(cx))?;
        }
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}
impl VisionStreamIo for Carrier {
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.filled != 0 {
            return Poll::Ready(Err(ErrorKind::InvalidData.into()));
        }
        if !this.direct_read {
            this.direct_read = true;
            this.release_if_direct();
        }
        Pin::new(&mut this.stream).poll_read(cx, out)
    }
    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.switch_write(cx))?;
        Pin::new(&mut this.stream).poll_write(cx, src)
    }
    fn poll_flush_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.switch_write(cx))?;
        Pin::new(&mut this.stream).poll_flush(cx)
    }
    fn poll_shutdown_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.switch_write(cx))?;
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(b: &[u8]) -> Vec<u8> {
        let mut r = vec![22, 3, 1];
        r.extend_from_slice(&(b.len() as u16).to_be_bytes());
        r.extend_from_slice(b);
        r
    }

    #[tokio::test]
    async fn split_header_and_body_preserve_wire_and_leave_the_next_record_unread() {
        let msg = b"\x01\x00\x00\x05hello";
        for width in 1..=msg.len() {
            let wire: Vec<_> = msg.chunks(width).flat_map(record).collect();
            let more = [wire.as_slice(), b"tail"].concat();
            let mut socket = more.as_slice();
            let flight = read_first(&mut socket).await.unwrap();
            assert_eq!(flight.record(), record(msg));
            assert_eq!(flight.wire, wire);
            assert_eq!(socket, b"tail");
        }
    }

    #[tokio::test]
    async fn rejects_empty_truncated_oversize_and_interleaved_records() {
        for data in [
            record(b""),
            record(b"\x01\0"),
            record(b"\x01\0\x40\0"),
            record(b"\x01\0\0\x01ab"),
            [record(b"\x01\0\0\x01"), vec![23, 3, 3, 0, 1, 0]].concat(),
        ] {
            assert!(read_first(&mut data.as_slice()).await.is_err());
        }
    }

    #[test]
    fn bounded_records() {
        assert_eq!(super::record_size(&[22, 3, 1, 1, 0]).unwrap(), 261);
        assert!(super::record_size(&[22, 3, 3, 255, 255]).is_err());
        assert!(super::record_size(&[22, 0, 0, 0, 1]).is_err());
    }
}
