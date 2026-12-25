//! Native VLESS UDP and the UDP-only part of Mux.Cool (XUDP).
//! Keep the destination in the association key. A Keep packet changing the
//! destination must be routed and authorized independently.
use crate::registry::Outbound;
use crate::relay::{Session, Stream};
use anyhow::{bail, ensure, Context, Result};
use bytes::{Buf, Bytes, BytesMut};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{timeout, Instant};
use xray_core_rs::server_adapter::{DatagramSession, Sniff};
use xray_proxy::{
    mux::{self, Frame, Status},
    vless::{encode_udp_packet, UdpResponseReader},
};
use xray_routing::{Network, Target};

const LIMIT: usize = 32;
const MAX_UDP: usize = 65507;

enum Input {
    Packet(u16, Target, Bytes),
    End(u16),
    Ignore,
}

#[derive(Default)]
struct Reader {
    native: UdpResponseReader,
    buf: BytesMut,
    defaults: HashMap<u16, Target>,
}

impl Reader {
    async fn read(
        &mut self,
        stream: &mut Box<dyn Stream>,
        native: Option<&Target>,
    ) -> Result<Input> {
        if let Some(target) = native {
            let data = self.native.read_udp_packet(stream).await?;
            ensure!(data.len() <= MAX_UDP, "oversize UDP packet");
            return Ok(Input::Packet(0, target.clone(), data));
        }
        loop {
            if let Some((frame, n)) = mux::decode(&self.buf)? {
                let id = frame.session_id;
                let result = match frame.status {
                    Status::KeepAlive => Input::Ignore,
                    Status::End => {
                        self.defaults.remove(&id);
                        Input::End(id)
                    }
                    Status::New | Status::Keep => {
                        let target = if frame.status == Status::New {
                            ensure!(
                                self.defaults.len() < LIMIT && !self.defaults.contains_key(&id),
                                "invalid session ID"
                            );
                            let target = frame.target.context("missing target")?;
                            self.defaults.insert(id, target.clone());
                            target
                        } else {
                            let default = self.defaults.get(&id).context("unknown XUDP session")?;
                            frame.target.unwrap_or_else(|| default.clone())
                        };
                        ensure!(
                            target.network == Network::Udp && target.port != 0,
                            "only XUDP is supported"
                        );
                        if let Some(data) = frame.payload {
                            Input::Packet(id, target, Bytes::copy_from_slice(data))
                        } else {
                            Input::Ignore
                        }
                    }
                };
                self.buf.advance(n);
                return Ok(result);
            }
            ensure!(self.buf.len() < mux::MAX_FRAME, "oversize Mux frame");
            let mut chunk = [0; 4096];
            let n = stream.read(&mut chunk).await?;
            ensure!(n != 0, "UDP stream ended");
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }
}

type Key = (u16, Target);
struct Reply {
    _budget: tokio::sync::OwnedSemaphorePermit,
    key: Arc<Key>,
    source: Target,
    payload: Vec<u8>,
}
struct Leg {
    key: Arc<Key>,
    socket: Arc<DatagramSession>,
    counter: Outbound,
    reader: AbortHandle,
    last_used: Instant,
}
impl Drop for Leg {
    fn drop(&mut self) {
        self.reader.abort()
    }
}

impl Session<'_> {
    async fn open_leg(
        &self,
        key: &Key,
        first: &[u8],
        tx: mpsc::Sender<Reply>,
        tasks: &mut JoinSet<()>,
    ) -> Result<Leg> {
        let permit = self.udp_slots.clone().try_acquire_owned()?;
        let sniff = Sniff::udp(&self.input.sniffing, &key.1, &[first]).unwrap_or_default();
        let (route, _) = self.route(&key.1, &sniff).await?;
        let counter = self.meters.outbound(&route.tag);
        let socket = Arc::new(self.engine.open_udp(&route).await?);
        let key = Arc::new(key.clone());
        let outbound = socket.clone();
        let lookup = key.clone();
        let bytes = self.udp_bytes.clone();
        let reader = tasks.spawn(async move {
            let _slot = permit;
            while let Ok((source, mut payload)) = outbound.receive().await {
                // A slow reader must not pin the maximum datagram size in
                // every queue. Drop excess UDP responses under pressure.
                let Ok(cost) = u32::try_from(payload.capacity().max(128)) else {
                    continue;
                };
                let Ok(budget) = bytes.clone().try_acquire_many_owned(cost) else {
                    continue;
                };
                if payload.capacity() > payload.len().saturating_mul(2) {
                    payload.shrink_to_fit();
                }
                if tx
                    .send(Reply {
                        _budget: budget,
                        key: lookup.clone(),
                        source,
                        payload,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        Ok(Leg {
            key,
            socket,
            counter,
            reader,
            last_used: Instant::now(),
        })
    }

    pub async fn udp(&self, mut stream: Box<dyn Stream>, native: Option<Target>) -> Result<()> {
        let mut reader = Reader::default();
        let mut tasks = JoinSet::new();
        let (tx, mut rx) = mpsc::channel::<Reply>(32);
        let mut legs = HashMap::<Key, Leg>::new();
        let idle = self.engine.idle_timeout().min(Duration::from_secs(120));
        let deadline = self.engine.handshake_timeout();
        let mut last_packet = Instant::now();
        loop {
            let until = last_packet + idle;
            tokio::select! {
                _=tokio::time::sleep_until(until)=>return Ok(()),
                Some(_)=tasks.join_next(),if !tasks.is_empty()=>{
                    legs.retain(|_,leg|!leg.reader.is_finished());
                }
                result=reader.read(&mut stream,native.as_ref())=>{
                    match result?{
                        Input::Packet(id,target,payload)=>{
                            self.traffic.received(payload.len());
                            let key=(id,target);
                            if !legs.contains_key(&key){
                                legs.retain(|_,leg|leg.last_used.elapsed()<Duration::from_secs(60) && !leg.reader.is_finished());
                                if legs.len()>=LIMIT{bail!("too many XUDP destinations")}
                                let new=timeout(deadline,self.open_leg(&key,&payload,tx.clone(),&mut tasks)).await??;
                                legs.insert(key.clone(),new);
                            }
                            let leg=legs.get_mut(&key).context("missing UDP session")?;
                            timeout(deadline,leg.socket.send(&payload)).await??;
                            leg.counter.record(false,payload.len());
                            last_packet=Instant::now();
                            leg.last_used=last_packet;
                        }
                        Input::End(id)=>legs.retain(|(session,_),_|id!=*session),
                        Input::Ignore=>{}
                    }
                }
                Some(reply)=rx.recv()=>{
                    let Some(leg)=legs.get_mut(&*reply.key) else{continue};
                    // An End followed by a reused session ID cannot inherit replies.
                    if !Arc::ptr_eq(&leg.key,&reply.key){continue}
                    let wire=if native.is_some(){encode_udp_packet(&reply.payload)?}
                    else{
                        if reply.payload.len()>mux::MAX_PAYLOAD{continue}
                        mux::encode(&Frame{session_id:reply.key.0,status:Status::Keep,error:false,target:Some(reply.source),
                            global_id:None,payload:Some(&reply.payload)})?
                    };
                    timeout(idle,async{stream.write_all(&wire).await?;stream.flush().await}).await??;
                    self.traffic.record(true,reply.payload.len(),&leg.counter);
                    last_packet=Instant::now();
                    leg.last_used=last_packet;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xray_routing::TargetAddr;
    #[tokio::test]
    async fn changing_target_is_not_a_free_route() {
        let one = Target::new(TargetAddr::Domain("one.example".into()), 53, Network::Udp);
        let two = Target::new(TargetAddr::Domain("two.example".into()), 53, Network::Udp);
        let mut reader = Reader::default();
        let (mut client, source) = tokio::io::duplex(8192);
        let mut stream: Box<dyn Stream> = Box::new(source);
        for (status, target, expected) in [
            (Status::New, Some(one.clone()), &one),
            (Status::Keep, Some(two.clone()), &two),
            (Status::Keep, None, &one),
        ] {
            let frame = Frame {
                session_id: 17,
                status,
                error: false,
                target,
                global_id: None,
                payload: Some(b"ping"),
            };
            client
                .write_all(&mux::encode(&frame).unwrap())
                .await
                .unwrap();
            let Input::Packet(17, actual, data) = reader.read(&mut stream, None).await.unwrap()
            else {
                panic!()
            };
            assert_eq!(actual, *expected);
            assert_eq!(&data[..], b"ping");
        }
    }
}
