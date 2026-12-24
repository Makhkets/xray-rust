//! Linux server adapter for the xray-rust client core.
#![forbid(unsafe_code)]
pub mod api;
pub mod cli;
pub mod compat;
pub mod config;
pub mod registry;

pub mod handler {
    tonic::include_proto!("xray.app.proxyman.command");
}
pub mod stats {
    tonic::include_proto!("xray.app.stats.command");
}
pub mod router {
    tonic::include_proto!("xray.app.router.command");
}

mod egress;
mod events;
mod fallback;
mod http2;
mod linux;
mod pacing;
mod proxy_header;
pub mod relay;
mod route_ids;
pub mod runtime;
pub mod security;
mod udp;
mod unix_tls;
pub mod vless;
pub mod webhook;
mod websocket;
pub mod wire_io;
