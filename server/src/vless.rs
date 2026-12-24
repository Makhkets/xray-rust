//! Read a single VLESS v0 request without consuming application bytes.
use crate::config::VISION;
use crate::registry::{User, Users};
use anyhow::{bail, ensure, Result};
use prost::Message;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt};
use uuid::Uuid;
use xray_routing::{Network, Target, TargetAddr};

#[derive(Message)]
struct Addons {
    #[prost(string, tag = "1")]
    flow: String,
    #[prost(bytes = "vec", tag = "2")]
    seed: Vec<u8>,
}

pub enum Command {
    Tcp(Target),
    Udp(Target),
    Mux,
}
pub enum Request {
    Fallback(Vec<u8>),
    Authenticated {
        user: Arc<User>,
        wire_id: [u8; 16],
        vision: bool,
        command: Command,
    },
}

pub fn domain(s: &str) -> Result<TargetAddr> {
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(TargetAddr::Ip(ip.to_canonical()));
    }
    let s = s.strip_suffix('.').unwrap_or(s);
    ensure!(
        !s.is_empty()
            && s.len() <= 253
            && s.split('.').all(|label| !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')),
        "invalid domain"
    );
    Ok(TargetAddr::Domain(s.to_owned()))
}

async fn destination<R: AsyncRead + Unpin + ?Sized>(
    io: &mut R,
    network: Network,
) -> Result<Target> {
    let port = io.read_u16().await?;
    ensure!(port != 0, "invalid port");
    let addr = match io.read_u8().await? {
        1 => TargetAddr::Ip(IpAddr::V4(io.read_u32().await?.into())),
        2 => {
            let mut raw = vec![0; io.read_u8().await? as usize];
            io.read_exact(&mut raw).await?;
            domain(std::str::from_utf8(&raw)?)?
        }
        3 => TargetAddr::Ip(IpAddr::V6(io.read_u128().await?.into()).to_canonical()),
        _ => bail!("invalid address type"),
    };
    Ok(Target::new(addr, port, network))
}

pub async fn read<R: AsyncRead + Unpin + ?Sized>(
    io: &mut R,
    users: &Users,
    tls13: bool,
) -> Result<Request> {
    let version = io.read_u8().await?;
    if version != 0 {
        return Ok(Request::Fallback(vec![version]));
    }
    let mut id = [0; 16];
    io.read_exact(&mut id).await?;
    let Some(user) = users.find(&Uuid::from_bytes(id)) else {
        let mut bytes = vec![version];
        bytes.extend_from_slice(&id);
        return Ok(Request::Fallback(bytes));
    };
    let mut raw = vec![0; io.read_u8().await? as usize];
    io.read_exact(&mut raw).await?;
    let addons = Addons::decode(&*raw)?;
    let command = io.read_u8().await?;
    let vision = match addons.flow.as_str() {
        VISION if user.vision && tls13 && matches!(command, 1 | 3) => true,
        "" if !user.vision || matches!(command, 2 | 3) => false,
        _ => bail!("unsupported or unauthorized flow"),
    };
    let command = match command {
        1 => Command::Tcp(destination(io, Network::Tcp).await?),
        2 => Command::Udp(destination(io, Network::Udp).await?),
        3 => Command::Mux,
        _ => bail!("unsupported VLESS command"),
    };
    Ok(Request::Authenticated {
        user,
        wire_id: id,
        vision,
        command,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Client;
    use xray_proxy::vless::{encode_request_header, VlessCommand, VlessRequest};
    #[tokio::test]
    async fn parses_upstream_header_and_preserves_coalesced_payload() {
        let id = Uuid::from_u128(17);
        let users = Users::new(VISION);
        users
            .add(Client {
                id,
                email: "test".into(),
                level: 0,
                flow: String::new(),
            })
            .unwrap();
        let target = Target::new(TargetAddr::Domain("srv.example".into()), 443, Network::Tcp);
        let mut header = VlessRequest {
            user_id: id,
            command: VlessCommand::Tcp,
            target: target.clone(),
            flow: Some(VISION.into()),
        };
        let mut input = encode_request_header(&header).unwrap();
        input.extend_from_slice(b"payload");
        let mut bytes = &*input;
        let Request::Authenticated {
            vision: true,
            command: Command::Tcp(parsed),
            ..
        } = read(&mut bytes, &users, true).await.unwrap()
        else {
            panic!()
        };
        assert_eq!(parsed, target);
        assert_eq!(bytes, b"payload");
        assert!(read(&mut &*input, &users, false).await.is_err());
        header.flow = None;
        assert!(
            read(&mut &*encode_request_header(&header).unwrap(), &users, true)
                .await
                .is_err()
        );
        header.command = VlessCommand::Udp;
        assert!(matches!(
            read(&mut &*encode_request_header(&header).unwrap(), &users, true).await,
            Ok(Request::Authenticated {
                command: Command::Udp(_),
                ..
            })
        ));
    }
    #[tokio::test]
    async fn unrecognized_requests_preserve_local_fallback_prefix() {
        let users = Users::new("");
        for original in [&b"GET /"[..], &[0; 23][..]] {
            let mut rest = original;
            let Request::Fallback(mut prefix) = read(&mut rest, &users, true).await.unwrap() else {
                panic!()
            };
            prefix.extend_from_slice(rest);
            assert_eq!(prefix, original);
        }
    }
}
