// Only the server record layer from shoes, see ORIGIN.md and LICENSE.
#![allow(dead_code)]
#![forbid(unsafe_code)]
mod buf_reader;
mod slide_buffer;
mod util {
    pub fn allocate_vec(n: usize) -> Vec<u8> { vec![0; n] }
}
mod address {
    #[derive(Clone)]
    pub enum Address { Hostname(String), Unspecified }
    #[derive(Clone)]
    pub struct NetLocation(Address);
    impl Address {
        #[cfg(test)]
        pub const UNSPECIFIED: Self = Self::Unspecified;
    }
    impl NetLocation {
        pub fn new(addr: Address, _: u16) -> Self { Self(addr) }
        pub fn address(&self) -> &Address { &self.0 }
    }
}
mod reality {
    mod common;
    mod reality_aead;
    mod reality_auth;
    mod reality_certificate;
    mod reality_cipher_suite;
    mod reality_io_state;
    mod reality_reader_writer;
    mod reality_records;
    mod reality_server_connection;
    mod reality_tls13_keys;
    mod reality_tls13_messages;
    mod reality_util;
    pub use reality_util::{decode_private_key,decode_short_id};
    pub use reality_server_connection::{RealityServerConfig, RealityServerConnection};
}
pub use address::{Address,NetLocation};
pub use reality::{RealityServerConfig, RealityServerConnection, decode_private_key, decode_short_id};
