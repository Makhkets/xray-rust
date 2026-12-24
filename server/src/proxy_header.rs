//! Accept address-only PROXY headers on explicitly configured local TCP listeners.
//! Read exactly the header. The next byte is part of the transport handshake.
use anyhow::{bail, ensure, Context, Result};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt};

const SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";

fn address(src: SocketAddr, dst: SocketAddr) -> Result<SocketAddr> {
    let ip = src.ip().to_canonical();
    ensure!(
        src.port() != 0
            && dst.port() != 0
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && !ip.is_loopback()
            && ip != Ipv4Addr::BROADCAST,
        "invalid PROXY origin"
    );
    Ok(SocketAddr::new(ip, src.port()))
}

fn port(token: &str) -> Result<u16> {
    ensure!(
        (1..=5).contains(&token.len()) && token.bytes().all(|c| c.is_ascii_digit()),
        "invalid PROXY port"
    );
    Ok(token.parse()?)
}

fn v1(line: &[u8]) -> Result<SocketAddr> {
    let line = std::str::from_utf8(line)?
        .strip_suffix("\r\n")
        .context("invalid PROXY termination")?;
    let fields: Vec<_> = line.split(' ').collect();
    let ["PROXY", kind, src, dst, sport, dport] = fields[..] else {
        bail!("invalid PROXY v1 header")
    };
    let (a, b) = (src.parse::<IpAddr>()?, dst.parse::<IpAddr>()?);
    ensure!(
        a.is_ipv4() == b.is_ipv4() && kind == if a.is_ipv4() { "TCP4" } else { "TCP6" },
        "invalid PROXY address family"
    );
    address(
        SocketAddr::new(a, port(sport)?),
        SocketAddr::new(b, port(dport)?),
    )
}

fn v2<const N: usize>(data: &[u8]) -> Result<SocketAddr>
where
    IpAddr: From<[u8; N]>,
{
    ensure!(data.len() == 2 * N + 4, "invalid PROXY v2 body length");
    let host = |i: usize| {
        let mut a = [0u8; N];
        a.copy_from_slice(&data[i..i + N]);
        IpAddr::from(a)
    };
    let port = |i| u16::from_be_bytes([data[i], data[i + 1]]);
    address(
        SocketAddr::new(host(0), port(2 * N)),
        SocketAddr::new(host(N), port(2 * N + 2)),
    )
}

pub(crate) async fn read<R: AsyncRead + Unpin>(io: &mut R, peer: SocketAddr) -> Result<SocketAddr> {
    ensure!(peer.ip().is_loopback(), "nonlocal PROXY sender");
    let mut buf = [0u8; 107];
    io.read_exact(&mut buf[..12]).await?;
    if &buf[..12] == SIGNATURE {
        io.read_exact(&mut buf[12..16]).await?;
        ensure!(buf[12] == 0x21, "PROXY v2 command required");
        let size = u16::from_be_bytes([buf[14], buf[15]]) as usize;
        ensure!(
            matches!((buf[13], size), (0x11, 12) | (0x21, 36)),
            "expected PROXY TCP address only"
        );
        io.read_exact(&mut buf[16..16 + size]).await?;
        if size == 12 {
            v2::<4>(&buf[16..28])
        } else {
            v2::<16>(&buf[16..52])
        }
    } else {
        ensure!(buf.starts_with(b"PROXY TCP"), "PROXY v1 TCP required");
        for i in 12..buf.len() {
            buf[i] = io.read_u8().await?;
            if buf[i] == b'\n' {
                return v1(&buf[..=i]);
            }
        }
        bail!("long PROXY v1 header")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;
    fn local() -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 4000))
    }
    fn binary(v6: bool) -> Vec<u8> {
        let mut data = SIGNATURE.to_vec();
        if v6 {
            data.extend_from_slice(&[0x21, 0x21, 0, 36]);
            for ip in ["2001:db8::1", "2001:db8::2"] {
                data.extend_from_slice(&ip.parse::<Ipv6Addr>().unwrap().octets());
            }
        } else {
            data.extend_from_slice(&[0x21, 0x11, 0, 12, 192, 0, 2, 1, 192, 0, 2, 2]);
        }
        data.extend_from_slice(&[0x12, 0x34, 1, 187]);
        data
    }

    #[tokio::test]
    async fn consumes_only_address_headers() {
        for (mut data, expected) in [
            (
                b"PROXY TCP4 192.0.2.1 192.0.2.2 4660 443\r\n".to_vec(),
                "192.0.2.1:4660",
            ),
            (
                b"PROXY TCP6 2001:db8::1 2001:db8::2 4660 443\r\n".to_vec(),
                "[2001:db8::1]:4660",
            ),
            (binary(false), "192.0.2.1:4660"),
            (binary(true), "[2001:db8::1]:4660"),
        ] {
            data.extend_from_slice(&[22, 3, 1]);
            let mut input = &data[..];
            assert_eq!(
                read(&mut input, local()).await.unwrap(),
                expected.parse::<SocketAddr>().unwrap()
            );
            assert_eq!(input, &[22, 3, 1]);
        }
    }

    #[tokio::test]
    async fn refuses_ambiguous_origins_and_untrusted_senders() {
        for bad in [
            "PROXY UNKNOWN\r\n",
            "PROXY TCP4 192.0.2.1 ::1 1 1\r\n",
            "PROXY TCP4 127.0.0.1 192.0.2.1 1 1\r\n",
            "PROXY TCP4 192.0.2.2 192.0.2.1 0 1\r\n",
            "PROXY TCP4 192.0.2.2 192.0.2.1 1 1\n",
            "PROXY TCP6 ::ffff:127.0.0.1 ::1 1 1\r\n",
            "PROXY TCP4 192.0.2.1 192.0.2.2 1 2 extra\r\n",
        ] {
            assert!(read(&mut bad.as_bytes(), local()).await.is_err());
        }
        for (index, value) in [(0, 0), (12, 0x20), (13, 0x12), (14, 0xff), (15, 0x0b)] {
            let mut data = binary(false);
            data[index] = value;
            assert!(read(&mut &data[..], local()).await.is_err());
        }
        let src = "192.0.2.1:80".parse().unwrap();
        assert!(read(&mut &binary(true)[..], src).await.is_err());
    }
}
