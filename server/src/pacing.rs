//! Independent, per-connection byte budgets for fallback writes.
//! The first bytes pass uncharged. After that a token bucket limits each
//! direction, with all waiting performed inside poll_write.
use anyhow::{ensure, Result};
use serde::Deserialize;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{sleep_until, Duration, Instant, Sleep};

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Limit {
    after_bytes: u64,
    bytes_per_sec: u32,
    burst_bytes_per_sec: u32,
}

impl Limit {
    pub(crate) fn check(self) -> Result<()> {
        ensure!(
            self.bytes_per_sec > 0 || (self.after_bytes == 0 && self.burst_bytes_per_sec == 0),
            "fallback limit requires bytesPerSec"
        );
        Ok(())
    }
    pub(crate) fn enabled(self) -> bool {
        self.bytes_per_sec != 0
    }
}

// Tokens are stored in billionths of a byte so the available credit for
// one elapsed nanosecond equals the configured bytes per second.
const BYTE: u64 = 1_000_000_000;
struct Bucket {
    free: u64,
    credit: u64,
    cap: u64,
    rate: u64,
    last: Instant,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl Bucket {
    fn new(limit: Limit) -> Self {
        let cap = u64::from(limit.burst_bytes_per_sec.max(limit.bytes_per_sec)) * BYTE;
        Self {
            free: limit.after_bytes,
            credit: cap,
            cap,
            rate: limit.bytes_per_sec.into(),
            last: Instant::now(),
            sleep: None,
        }
    }

    fn allowance(&mut self, cx: &mut Context<'_>, len: usize) -> Poll<usize> {
        if self.rate == 0 || len == 0 {
            return Poll::Ready(len);
        }
        if self.free != 0 {
            return Poll::Ready(self.free.min(len as u64) as usize);
        }
        // Avoid one syscall and one wakeup per byte at low rates. Never
        // hold a small write to wait for a full buffer.
        let chunk = (len as u64).min(self.rate.div_ceil(40).clamp(1, 16384));
        loop {
            let now = Instant::now();
            let elapsed = now
                .duration_since(self.last)
                .as_nanos()
                .min(u64::MAX.into()) as u64;
            self.credit = self.cap.min(
                self.credit
                    .saturating_add(elapsed.saturating_mul(self.rate)),
            );
            self.last = now;
            let available = self.credit / BYTE;
            if available >= chunk {
                self.sleep = None;
                return Poll::Ready(len.min(available as usize));
            }
            let wait = (chunk * BYTE - self.credit).div_ceil(self.rate);
            let delay = self
                .sleep
                .get_or_insert_with(|| Box::pin(sleep_until(now + Duration::from_nanos(wait))));
            ready!(delay.as_mut().poll(cx));
            self.sleep = None;
        }
    }
    fn charge(&mut self, n: usize) {
        if self.rate == 0 {
            return;
        }
        if self.free != 0 {
            self.free -= n as u64;
        } else {
            self.credit -= n as u64 * BYTE;
        }
    }
}

pub(crate) struct Paced<T> {
    inner: T,
    bucket: Bucket,
}
impl<T> Paced<T> {
    pub(crate) fn new(inner: T, limit: Limit) -> Self {
        Self {
            inner,
            bucket: Bucket::new(limit),
        }
    }
}
impl<T: AsyncRead + Unpin> AsyncRead for Paced<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for Paced<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let allowed = ready!(self.bucket.allowance(cx, buf.len()));
        let written = ready!(Pin::new(&mut self.inner).poll_write(cx, &buf[..allowed]))?;
        self.bucket.charge(written);
        Poll::Ready(Ok(written))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn yields_when_out_of_credit_and_preserves_partial_writes() {
        let limit = Limit {
            after_bytes: 16,
            bytes_per_sec: 512,
            burst_bytes_per_sec: 1024,
        };
        let (inner, mut peer) = tokio::io::duplex(11);
        let mut writer = Paced::new(inner, limit);
        let payload = vec![42u8; 16 + 1024 + 64];
        let mut result = Vec::new();
        let start = Instant::now();
        let ((), ()) = tokio::join!(
            async {
                writer.write_all(&payload).await.unwrap();
                writer.shutdown().await.unwrap();
            },
            async {
                peer.read_to_end(&mut result).await.unwrap();
            }
        );
        assert!(start.elapsed() >= Duration::from_millis(120));
        assert_eq!(result, payload);
    }

    #[tokio::test]
    async fn unconfigured_limit_is_transparent() {
        let mut sink = Paced::new(Vec::new(), Limit::default());
        let src = vec![7u8; 65536];
        sink.write_all(&src).await.unwrap();
        assert_eq!(sink.inner, src);
        assert!(Limit {
            after_bytes: 1,
            ..Default::default()
        }
        .check()
        .is_err());
    }
}
